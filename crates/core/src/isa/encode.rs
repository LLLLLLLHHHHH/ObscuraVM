//! 编码：把 PC 相对指令改写到新目标。
//!
//! 两条硬规则：
//!
//! 1. **字段宽度与位移范围是两件事**。`field_bits` 是 imm 字段的位宽，`byte_range` 是
//!    能表示的字节范围；混用会把 imm19 按 20 位截断，溢出到相邻字段（曾把 `CBZ` 写成 `CBNZ`）。
//! 2. **越界与未对齐必须拒绝**，绝不截断——截断等于悄悄跳到别的地址。
//!
//! 统一约定：公开 API 收的是 **(at, target) 两个地址**，不是偏移。
//! 因为 ADRP 的目标是相对**页基址**的，用偏移表达会让两个族共用一套签名时语义分裂。

use super::Family;
use crate::diag::{Refusal, Result};
use crate::image::VAddr;

/// imm 字段的位宽。
pub fn field_bits(family: Family) -> Option<u32> {
    match family {
        Family::B | Family::Bl => Some(26),
        Family::BCond | Family::Cbz | Family::LdrLiteral => Some(19),
        Family::Tbz => Some(14),
        Family::Adr | Family::Adrp => Some(21),
        _ => None,
    }
}

/// 该族能表示的字节范围（对称，闭区间外沿为界）。
pub fn byte_range(family: Family) -> Option<i64> {
    match family {
        Family::B | Family::Bl => Some(1 << 27),
        Family::BCond | Family::Cbz | Family::LdrLiteral | Family::Adr => Some(1 << 20),
        Family::Tbz => Some(1 << 15),
        Family::Adrp => Some(1i64 << 32),
        _ => None,
    }
}

/// 除 imm 字段外必须原样保留的位。
fn preserve_mask(family: Family) -> u32 {
    match family {
        Family::B | Family::Bl => 0xFC00_0000,
        Family::BCond | Family::Cbz | Family::LdrLiteral => 0xFF00_001F,
        Family::Tbz => 0xFFF8_001F,
        Family::Adr | Family::Adrp => 0x9F00_001F,
        _ => 0xFFFF_FFFF,
    }
}

/// 位移的对齐要求（字节）。
fn alignment(family: Family) -> i64 {
    match family {
        Family::Adrp => 0x1000,
        Family::Adr => 1,
        _ => 4,
    }
}

/// 把 `word` 的目标改成 `target`。`at` 必须是这条指令自己的地址。
pub fn encode_to(word: u32, family: Family, at: VAddr, target: VAddr) -> Result<u32> {
    let Some(bits) = field_bits(family) else {
        return Err(Refusal::NotEncodable { family });
    };
    let limit = byte_range(family).expect("field_bits implies byte_range");

    // ADRP 的基准是"PC 所在页"，其余是 PC 本身
    let (base, dest) = if family == Family::Adrp {
        (at.0 & !0xFFF, target.0 & !0xFFF)
    } else {
        (at.0, target.0)
    };
    if family == Family::Adrp && target.0 & 0xFFF != 0 {
        return Err(Refusal::Unaligned {
            offset: target.0 as i64,
        });
    }

    let offset = dest as i64 - base as i64;
    let align = alignment(family);
    if offset % align != 0 {
        return Err(Refusal::Unaligned { offset });
    }
    if offset <= -limit || offset >= limit {
        return Err(Refusal::OutOfRange { offset, limit });
    }

    let keep = word & preserve_mask(family);
    let encoded = match family {
        Family::B | Family::Bl | Family::BCond | Family::Cbz | Family::LdrLiteral | Family::Tbz => {
            // 缩放族：按 4 字节折算；B/BL 的 imm26 在 bit25:0，其余在 bit23:5
            let imm = (offset / 4) as u32;
            let mask = (1u32 << bits) - 1;
            let shift = if matches!(family, Family::B | Family::Bl) {
                0
            } else {
                5
            };
            keep | ((imm & mask) << shift)
        }
        Family::Adr | Family::Adrp => {
            let imm = if family == Family::Adrp {
                (offset >> 12) as u32
            } else {
                offset as u32
            };
            let imm = imm & ((1u32 << bits) - 1);
            let immlo = imm & 0x3;
            let immhi = (imm >> 2) & 0x7_FFFF;
            keep | (immlo << 29) | (immhi << 5)
        }
        _ => return Err(Refusal::NotEncodable { family }),
    };
    Ok(encoded)
}

/// 把一条已解码的 PC 相对指令改指到 `new_target`。
pub fn retarget(ins: &super::Instruction, new_target: VAddr) -> Result<u32> {
    encode_to(ins.word, ins.family, ins.addr, new_target)
}

/// 自检：`encode_to(原目标)` 应当逐位还原原指令。
pub fn roundtrips(word: u32, family: Family, at: VAddr, target: VAddr) -> bool {
    matches!(encode_to(word, family, at, target), Ok(w) if w == word)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isa::decode;

    fn enc(word: u32, family: Family, at: u64, target: u64) -> Result<u32> {
        encode_to(word, family, VAddr(at), VAddr(target))
    }

    #[test]
    fn b_forward_and_backward() {
        assert_eq!(enc(0x1400_0000, Family::B, 0x1000, 0x1010).unwrap(), 0x1400_0004);
        assert_eq!(enc(0x1400_0000, Family::B, 0x1000, 0xFF0).unwrap(), 0x17FF_FFFC);
    }

    #[test]
    fn bl_and_cond_keep_opcode_bits() {
        let w = enc(0x9400_0000, Family::Bl, 0x1000, 0x2000).unwrap();
        assert_eq!(w & 0xFC00_0000, 0x9400_0000);
        let w = enc(0x5400_0040, Family::BCond, 0x1000, 0x1008).unwrap();
        // 条件码在 bit3:0；bit4 是保留位，必须保持 0
        assert_eq!(w & 0xFF00_001F, 0x5400_0000);
    }

    #[test]
    fn range_limits_are_per_family() {
        assert!(enc(0x1400_0000, Family::B, 0x1000, 0x1000 + (1 << 27) - 4).is_ok());
        assert!(enc(0x1400_0000, Family::B, 0x1000, 0x1000 + (1 << 27)).is_err());
        assert!(enc(0x3600_0000, Family::Tbz, 0x1000, 0x1000 + (1 << 15) - 4).is_ok());
        assert!(enc(0x3600_0000, Family::Tbz, 0x1000, 0x1000 + (1 << 15)).is_err());
        assert!(enc(0x3400_0000, Family::Cbz, 0x1000, 0x1000 + (1 << 20) - 4).is_ok());
        assert!(enc(0x3400_0000, Family::Cbz, 0x1000, 0x1000 + (1 << 20)).is_err());
    }

    #[test]
    fn unaligned_is_refused() {
        assert!(matches!(
            enc(0x1400_0000, Family::B, 0x1000, 0x1002),
            Err(Refusal::Unaligned { .. })
        ));
        assert!(matches!(
            enc(0x9000_0000, Family::Adrp, 0x1000, 0x2800),
            Err(Refusal::Unaligned { .. })
        ));
    }

    #[test]
    fn imm19_does_not_leak_into_polarity_bit() {
        let cbz = 0x3400_0940u32;
        let out = enc(cbz, Family::Cbz, 0x1000, 0x1000 - 784).unwrap();
        assert_eq!((out >> 24) & 1, (cbz >> 24) & 1);
        assert_eq!(
            decode(out, VAddr(0x1000)).target,
            Some(VAddr(0x1000 - 784))
        );
    }

    #[test]
    fn tbz_keeps_bit_index() {
        let word = 0x3600_0000u32 | (5 << 19) | (2 << 5) | 3;
        let out = enc(word, Family::Tbz, 0x1000, 0x1000 - 0x800).unwrap();
        assert_eq!(out & 0xFFF8_001F, word & 0xFFF8_001F);
        assert_eq!(
            decode(out, VAddr(0x1000)).target,
            Some(VAddr(0x1000 - 0x800))
        );
    }

    #[test]
    fn adrp_uses_page_base() {
        // PC=0x1ABC 所在页是 0x1000；目标 0x3000 → 页差 0x2000 → imm21 = 2
        let w = enc(0x9000_0000, Family::Adrp, 0x1ABC, 0x3000).unwrap();
        assert_eq!(decode(w, VAddr(0x1ABC)).target, Some(VAddr(0x3000)));
    }

    #[test]
    fn non_pcrel_is_refused() {
        assert!(matches!(
            enc(0xD65F_03C0, Family::Ret, 0x1000, 0x2000),
            Err(Refusal::NotEncodable { .. })
        ));
    }
}
