//! 寄存器读写判定：给定一条指令，它写哪个通用寄存器、读哪些。
//!
//! 这是"往回找定义"的基础原语。判定按**编码位**而不是助记符——助记符要依赖解码表，
//! 而这里只需要知道"这条指令会不会覆盖某寄存器"。
//!
//! 只覆盖本项目实际会遇到的写寄存器类指令；判不出来时返回 `None`，
//! 调用方据此保守处理，不要猜。

use super::{Family, Instruction};

/// 该指令写入的通用寄存器编号（`Rd`），不写寄存器时返回 `None`。
///
/// 注意 `Rd == 31` 表示 `XZR`（丢弃结果），调用方应视为"没有写入"。
pub fn written_reg(ins: &Instruction) -> Option<u32> {
    let w = ins.word;
    let rd = w & 0x1F;

    // MOVZ / MOVN / MOVK
    if matches!(w & 0x7F80_0000, 0x5280_0000 | 0x1280_0000 | 0x7280_0000) {
        return Some(rd);
    }
    // PC 相对与字面量加载
    if matches!(ins.family, Family::Adr | Family::Adrp | Family::LdrLiteral) {
        return Some(rd);
    }
    // 加减（寄存器 / 立即数）
    if matches!(
        w & 0x7F20_0000,
        0x0B00_0000 | 0x4B00_0000 | 0x2B00_0000 | 0x6B00_0000
    ) || matches!(w & 0x7F00_0000, 0x1100_0000 | 0x5100_0000)
    {
        return Some(rd);
    }
    // 逻辑（寄存器 / 立即数）
    if matches!(
        w & 0x7F20_0000,
        0x0A00_0000 | 0x2A00_0000 | 0x4A00_0000 | 0x0A20_0000 | 0x2A20_0000 | 0x4A20_0000
    ) || (w >> 23) & 0x3F == 0x24
    {
        return Some(rd);
    }
    // 位域
    if matches!(
        w & 0xFFC0_0000,
        0xD340_0000 | 0x9340_0000 | 0x5300_0000 | 0x1300_0000
    ) {
        return Some(rd);
    }
    // 条件选择 / 乘加
    if w & 0xFFE0_0C00 == 0x9A80_0000
        || matches!(w & 0xFFE0_8000, 0x9B00_0000 | 0x9B00_8000)
    {
        return Some(rd);
    }
    // 加载（不含存储）
    if is_load(w) {
        return Some(rd);
    }
    None
}

/// 该指令是否是"读内存写入寄存器"的加载类。
pub fn is_load(w: u32) -> bool {
    // 无符号立即数偏移形式：opc 只有 01（零扩展）
    if matches!(
        w & 0xFFC0_0000,
        0x3940_0000 | 0x7940_0000 | 0xB940_0000 | 0xB980_0000 | 0xF940_0000
    ) {
        return true;
    }
    // 寄存器偏移 / 未缩放形式：opc 是两位，00 是 store，其余（01/10/11）都是 load。
    // 漏掉 10 会错过 LDRSW —— 跳转表最常用的就是它。
    (w & 0x3F00_0000 == 0x3800_0000) && (w >> 22) & 3 != 0
}

/// 加载/存储的基址寄存器（`Rn`）。非访存指令返回 `None`。
pub fn base_reg(ins: &Instruction) -> Option<u32> {
    let w = ins.word;
    let rn = (w >> 5) & 0x1F;
    if is_load(w) || is_store(w) || w & 0xFFC0_0000 == 0xF900_0000 {
        return Some(rn);
    }
    None
}

/// 该指令是否是存储类。
pub fn is_store(w: u32) -> bool {
    matches!(
        w & 0xFFC0_0000,
        0x3900_0000 | 0x7900_0000 | 0xB900_0000 | 0xB800_0000 | 0xF900_0000
    )
}

/// 索引寄存器（`Rm`）与缩放：`ldr w, [Xb, Xi, lsl #s]` 的 `Xi` 与 `s`。
///
/// 只识别"寄存器偏移"的加载；其它形态返回 `None`。
pub fn index_reg(ins: &Instruction) -> Option<(u32, u32)> {
    let w = ins.word;
    if !is_load(w) || w & 0x3F00_0000 != 0x3800_0000 {
        return None;
    }
    if (w >> 21) & 1 != 1 || (w >> 10) & 3 != 2 {
        return None;
    }
    let rm = (w >> 16) & 0x1F;
    let shift = if (w >> 12) & 1 == 1 { (w >> 30) & 3 } else { 0 };
    Some((rm, shift))
}

/// 加载的宽度（字节）：按 `size` 字段，1/2/4/8。
pub fn load_width(w: u32) -> u64 {
    1u64 << ((w >> 30) & 3)
}

/// 加载是否有符号扩展（`LDRS*`）。
pub fn load_signed(w: u32) -> bool {
    let opc = (w >> 22) & 3;
    opc == 2 || opc == 3
}

/// 立即数（`ADD/SUB` 立即数形式的 imm12）。
pub fn imm12(w: u32) -> u64 {
    ((w >> 10) & 0xFFF) as u64
}

/// 该 `ADD/SUB` 立即数指令是否带 `lsl #12`。
pub fn imm_shift12(w: u32) -> bool {
    (w >> 22) & 1 == 1
}

/// `CMP/SUBS` 立即数立即值（用于给表索引定界）。
pub fn cmp_imm(w: u32) -> Option<u64> {
    if w & 0x7F00_0000 == 0x7100_0000 {
        let mut v = imm12(w);
        if imm_shift12(w) {
            v <<= 12;
        }
        return Some(v);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::VAddr;
    use crate::isa::decode;

    fn d(w: u32) -> Instruction {
        decode(w, VAddr(0x1000))
    }

    #[test]
    fn movz_writes_rd() {
        assert_eq!(written_reg(&d(0xD2800110)), Some(16)); // movz x16, #8
    }

    #[test]
    fn add_imm_writes_rd() {
        assert_eq!(written_reg(&d(0x910BF129)), Some(9)); // add x9, x9, #0x2fc
    }

    #[test]
    fn load_writes_rd() {
        assert_eq!(written_reg(&d(0xB9800126)), Some(6)); // ldrsw x6, [x9]
    }

    #[test]
    fn store_writes_nothing() {
        assert_eq!(written_reg(&d(0xB9000105)), None); // str w5, [x8]
    }

    #[test]
    fn index_reg_detects_scaled_offset() {
        // ldr w19, [x8, x9, lsl #2]
        let ins = d(0xB8697900);
        assert_eq!(index_reg(&ins), Some((9, 2)));
    }

    #[test]
    fn cmp_imm_extracts_bound() {
        assert_eq!(cmp_imm(0x71002D08), Some(0xB)); // cmp w8, #0xb
    }
}
