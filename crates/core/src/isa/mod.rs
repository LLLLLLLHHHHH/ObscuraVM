//! 指令：解码、编码、PC 相对。
//!
//! 只建模"块边界与位移改写"需要的字段——族、控制流意图、目标、字面量宽度。
//! 不建模完整操作数，不产生汇编文本：那不是引擎需要的东西。
//!
//! 掩码与判定值来自 ARM 架构手册与本项目备份实现的行为对照（`docs` 里记的是契约，
//! 这里记的是实现）。

use crate::image::VAddr;

pub mod defs;
pub mod encode;
pub mod sem;

/// 无条件跳转 B 的基码。
pub const B_OPCODE: u32 = 0x1400_0000;

pub use defs::{base_reg, cmp_imm, index_reg, is_load, is_store, load_signed, load_width, written_reg};
pub use encode::{byte_range, encode_to, field_bits, retarget, roundtrips};

/// 指令族。族决定位移范围与编码方式。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Family {
    B,
    Bl,
    BCond,
    Cbz,
    Tbz,
    LdrLiteral,
    Adr,
    Adrp,
    Br,
    Blr,
    Ret,
    Eret,
    Udf,
    Hint,
    Other,
}

/// 控制流意图。上层只关心这个。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// 无条件直接跳转
    Branch,
    /// 直接调用
    Call,
    /// 条件跳转（两个出口）
    Cond,
    Return,
    /// `BR`：目标未知
    Indirect,
    IndirectCall,
    /// 停机/断言类
    Terminal,
    /// 非控制流的 PC 相对取址
    Pcrel,
    Plain,
}

impl Kind {
    /// 该指令是否终结一个基本块（条件跳转**不**终结，它有两个出口）。
    pub fn ends_block(self) -> bool {
        matches!(
            self,
            Kind::Branch | Kind::Return | Kind::Indirect | Kind::Terminal
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Instruction {
    pub addr: VAddr,
    pub word: u32,
    pub family: Family,
    pub kind: Kind,
    /// PC 相对目标；非 PC 相对指令为 None。
    pub target: Option<VAddr>,
    /// `LDR (literal)` 的真实访问宽度（字节）；`PRFM` 为 0。
    pub literal_size: Option<u8>,
}

impl Instruction {
    pub fn is_pcrel(&self) -> bool {
        self.kind == Kind::Pcrel
    }
}

/// (mask, value, family, kind)，顺序即优先级。
const RULES: [(u32, u32, Family, Kind); 17] = [
    (0xFC00_0000, 0x9400_0000, Family::Bl, Kind::Call),
    (0xFC00_0000, 0x1400_0000, Family::B, Kind::Branch),
    (0xFFFF_FC1F, 0xD63F_0000, Family::Blr, Kind::IndirectCall),
    (0xFFFF_FC1F, 0xD61F_0000, Family::Br, Kind::Indirect),
    // 指针认证版间接分支：BRAA/BRAAZ、BRAB/BRABZ（掩码吃掉 Rn/Rm）。
    // 它们同样"跳到寄存器里的地址"，只是多一步认证，必须当成块终止符，
    // 否则搬家时会把后面的数据当指令一起搬走。
    (0xFFFF_FC00, 0xD71F_0800, Family::Br, Kind::Indirect),
    (0xFFFF_FC00, 0xD71F_0C00, Family::Br, Kind::Indirect),
    (0xFFFF_FC00, 0xD73F_0800, Family::Blr, Kind::IndirectCall),
    (0xFFFF_FC00, 0xD73F_0C00, Family::Blr, Kind::IndirectCall),
    // BRK / HLT：停机，块到此为止（与 UDF 同类）。
    (0xFFE0_001F, 0xD420_0000, Family::Udf, Kind::Terminal),
    (0xFFE0_001F, 0xD440_0000, Family::Udf, Kind::Terminal),
    (0xFFFF_FC1F, 0xD65F_0000, Family::Ret, Kind::Return),
    (0xFF00_0010, 0x5400_0000, Family::BCond, Kind::Cond),
    (0x7E00_0000, 0x3400_0000, Family::Cbz, Kind::Cond),
    (0x7E00_0000, 0x3600_0000, Family::Tbz, Kind::Cond),
    (0x9F00_0000, 0x9000_0000, Family::Adrp, Kind::Pcrel),
    (0x9F00_0000, 0x1000_0000, Family::Adr, Kind::Pcrel),
    (0x3B00_0000, 0x1800_0000, Family::LdrLiteral, Kind::Pcrel),
];

/// RETAA/RETAB 与 ERET/DRPS 的位模式不被通用掩码覆盖，单列。
fn alias(word: u32) -> Option<(Family, Kind)> {
    match word {
        0xD65F_0BFF | 0xD65F_0FFF => Some((Family::Ret, Kind::Return)),
        0xD69F_03E0 | 0xD6BF_03E0 => Some((Family::Eret, Kind::Terminal)),
        _ => None,
    }
}

/// 把 `bits` 位无符号值解释为有符号。
#[inline]
fn sx(value: u32, bits: u32) -> i64 {
    let v = value as i64;
    let sign = 1i64 << (bits - 1);
    if v & sign != 0 {
        v - (1i64 << bits)
    } else {
        v
    }
}

/// ADR/ADRP 的 21 位立即数：immlo(30:29) 为低 2 位，immhi(23:5) 为高位。
#[inline]
pub fn imm21(word: u32) -> u32 {
    (((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 0x3)
}

/// `LDR (literal)` 的访问宽度；`PRFM` 不读内存，返回 0。
#[inline]
pub fn literal_size(word: u32) -> u8 {
    let opc = (word >> 30) & 0x3;
    let v = (word >> 26) & 0x1;
    match (v, opc) {
        (0, 0b00) => 4,
        (0, 0b01) => 8,
        (0, 0b10) => 4,
        (1, 0b00) => 4,
        (1, 0b01) => 8,
        (1, 0b10) => 16,
        _ => 0,
    }
}

#[inline]
fn target_of(family: Family, word: u32, addr: VAddr) -> Option<VAddr> {
    let base = addr.0 as i64;
    let t = match family {
        Family::B | Family::Bl => base + sx(word & 0x03FF_FFFF, 26) * 4,
        Family::BCond | Family::Cbz | Family::LdrLiteral => {
            base + sx((word >> 5) & 0x7_FFFF, 19) * 4
        }
        Family::Tbz => base + sx((word >> 5) & 0x3FFF, 14) * 4,
        Family::Adr => base + sx(imm21(word), 21),
        Family::Adrp => (base & !0xFFF) + (sx(imm21(word), 21) << 12),
        _ => return None,
    };
    Some(VAddr(t as u64))
}

/// 解码一条指令。
pub fn decode(word: u32, addr: VAddr) -> Instruction {
    if let Some((family, kind)) = alias(word) {
        return Instruction {
            addr,
            word,
            family,
            kind,
            target: None,
            literal_size: None,
        };
    }

    for (mask, value, family, kind) in RULES {
        if word & mask == value {
            return Instruction {
                addr,
                word,
                family,
                kind,
                target: target_of(family, word, addr),
                literal_size: if family == Family::LdrLiteral {
                    Some(literal_size(word))
                } else {
                    None
                },
            };
        }
    }

    // 高 16 位为零：UDF / 填充。放在通用规则之后，避免抢走真实指令。
    if word & 0xFFFF_0000 == 0 {
        return Instruction {
            addr,
            word,
            family: Family::Udf,
            kind: Kind::Terminal,
            target: None,
            literal_size: None,
        };
    }
    if word & 0xFFFF_0000 == 0xD503_0000 {
        return Instruction {
            addr,
            word,
            family: Family::Hint,
            kind: Kind::Plain,
            target: None,
            literal_size: None,
        };
    }
    Instruction {
        addr,
        word,
        family: Family::Other,
        kind: Kind::Plain,
        target: None,
        literal_size: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(word: u32) -> Instruction {
        decode(word, VAddr(0x1000))
    }

    #[test]
    fn families() {
        assert_eq!(d(0x1400_0000).family, Family::B);
        assert_eq!(d(0x9400_0000).family, Family::Bl);
        assert_eq!(d(0xD61F_0000).family, Family::Br);
        assert_eq!(d(0xD63F_0000).family, Family::Blr);
        assert_eq!(d(0xD65F_03C0).family, Family::Ret);
        assert_eq!(d(0x5400_0040).family, Family::BCond);
        assert_eq!(d(0x3400_0940).family, Family::Cbz);
        assert_eq!(d(0x3600_0000).family, Family::Tbz);
        assert_eq!(d(0x1800_0000).family, Family::LdrLiteral);
        assert_eq!(d(0x1000_0000).family, Family::Adr);
        assert_eq!(d(0x9000_0000).family, Family::Adrp);
    }

    #[test]
    fn branch_targets() {
        // B +0x10
        assert_eq!(d(0x1400_0004).target, Some(VAddr(0x1010)));
        // B, imm26 = -1（回退一个字）
        assert_eq!(d(0x17FF_FFFF).target, Some(VAddr(0xFFC)));
        // B.EQ +8
        assert_eq!(d(0x5400_0040).target, Some(VAddr(0x1008)));
        // LDR literal +8，宽度 8（LDR X）
        let ldr = d(0x5800_0040);
        assert_eq!(ldr.target, Some(VAddr(0x1008)));
        assert_eq!(ldr.literal_size, Some(8));
    }

    #[test]
    fn adr_and_adrp() {
        // ADR +0x10
        let adr = decode(0x1000_0080, VAddr(0x1000));
        assert_eq!(adr.target, Some(VAddr(0x1010)));
        // ADRP：immlo=1（页号 +1）→ 相对 PC 所在页 +0x1000
        let adrp = decode(0x9000_0000 | (1 << 29), VAddr(0x1ABC));
        assert_eq!(adrp.family, Family::Adrp);
        assert_eq!(adrp.target, Some(VAddr(0x2000)));
    }

    #[test]
    fn block_termination() {
        assert!(d(0x1400_0000).kind.ends_block()); // B
        assert!(d(0xD65F_03C0).kind.ends_block()); // RET
        assert!(d(0xD61F_0000).kind.ends_block()); // BR
        assert!(!d(0x5400_0040).kind.ends_block()); // B.EQ 有两个出口
        assert!(!d(0xD63F_0000).kind.ends_block()); // BLR 继续
    }

    #[test]
    fn aliases_and_fallbacks() {
        assert_eq!(d(0xD65F_0BFF).family, Family::Ret); // RETAA
        assert_eq!(d(0xD65F_0FFF).family, Family::Ret); // RETAB
    // 指针认证版间接分支必须当块终止符，否则搬家会多搬数据
    assert_eq!(d(0xD71F_0800).family, Family::Br); // BRAA
    assert_eq!(d(0xD71F_0A00).family, Family::Br); // BRAAZ
    assert_eq!(d(0xD71F_0C00).family, Family::Br); // BRAB
    assert_eq!(d(0xD71F_0E00).family, Family::Br); // BRABZ
    assert_eq!(d(0xD73F_0800).family, Family::Blr); // BLRAA
    assert!(d(0xD71F_0800).kind.ends_block());
    assert!(!d(0xD73F_0800).kind.ends_block()); // BLR* 之后继续
    // BRK / HLT 也是终止符
    assert!(d(0xD420_0000).kind.ends_block()); // BRK #0
    assert!(d(0xD440_0000).kind.ends_block()); // HLT #0
        assert_eq!(d(0xD69F_03E0).family, Family::Eret);
        assert_eq!(d(0x0000_0000).family, Family::Udf);
        assert_eq!(d(0x0000_0000).kind, Kind::Terminal);
        assert_eq!(d(0xD503_201F).family, Family::Hint); // NOP
        assert_eq!(d(0x1234_5678).family, Family::Other);
    }

    #[test]
    fn literal_widths() {
        assert_eq!(literal_size(0x1800_0000), 4); // LDR W
        assert_eq!(literal_size(0x5800_0000), 8); // LDR X
        assert_eq!(literal_size(0x9800_0000), 4); // LDRSW
        assert_eq!(literal_size(0x1800_0000 | (1 << 26)), 4); // LDR S
        assert_eq!(literal_size(0x5800_0000 | (1 << 26)), 8); // LDR D
        assert_eq!(literal_size(0x9800_0000 | (1 << 26)), 16); // LDR Q
        assert_eq!(literal_size(0xD800_0000), 0); // PRFM
    }
}
