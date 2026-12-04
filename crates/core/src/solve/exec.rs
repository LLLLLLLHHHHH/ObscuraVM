//! 单条指令的求值。
//!
//! 指令知识全部来自 [`crate::isa::sem`]：这里只把语义 IR 作用到寄存器、标志位与内存上。
//! 值算不出来就是未知，绝不造值；未建模的指令按 IR 给出的影响上界把相关位置置未知。
//!
//! 两条静态分析的常规取舍，写在明处：地址未知的存储不落在被追踪的槽位上；
//! 被调函数不改写调用者的栈槽。

use crate::image::{ElfImage, VAddr};
use crate::isa::sem::{self, Addr, BitfieldKind, LoadExt, LogicOp, Mem, MoveKind, Operand, Reg, Sem, Shift};
use crate::isa::{decode, Family};

use super::expr::{mask, Op, Value};
use super::mem::Memory;
use super::state::{Flags, Regs};

/// 一条指令执行后控制流的去向。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Control {
    Next,
    /// 跳转（直接跳转，或目标已知的 `BR`）
    Jump(u64),
    /// 条件分支：`taken` 为 None 表示条件未知，两条边都要走
    Cond { taken: Option<bool>, target: u64 },
    Stop(StopReason),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StopReason {
    /// `BR` 的目标未知
    IndirectUnknown,
    Return,
    /// 停机类指令（`UDF/BRK/ERET`）或无法定位的 PC 相对目标
    Unsupported,
    /// 读不到指令
    Undecodable,
    /// 解出的目标不是合法指令地址
    InvalidTarget,
}

/// 调用会破坏的寄存器：x0..x18 与 x30。
const CALL_CLOBBER: u32 = 0x4007_FFFF;

fn known(v: u64) -> Value {
    Value::Known(v)
}

fn cond_holds(code: u32, flags: Option<Flags>) -> Option<bool> {
    let f = flags?;
    let base = match code >> 1 {
        0b000 => f.z,
        0b001 => f.c,
        0b010 => f.n,
        0b011 => f.v,
        0b100 => f.c && !f.z,
        0b101 => f.n == f.v,
        0b110 => f.n == f.v && !f.z,
        _ => return Some(true), // AL / NV
    };
    Some(if code & 1 == 1 { !base } else { base })
}

/// `x + y + carry` 的标志位，按指令宽度计算（手册 `AddWithCarry`）。
fn add_with_carry(x: u64, y: u64, carry: bool, sf: bool) -> Flags {
    if sf {
        let (p, c1) = x.overflowing_add(y);
        let (r, c2) = p.overflowing_add(carry as u64);
        Flags { n: r >> 63 == 1, z: r == 0, c: c1 || c2, v: ((x ^ r) & (y ^ r)) >> 63 == 1 }
    } else {
        let (x, y) = (x as u32, y as u32);
        let (p, c1) = x.overflowing_add(y);
        let (r, c2) = p.overflowing_add(carry as u32);
        Flags { n: r >> 31 == 1, z: r == 0, c: c1 || c2, v: ((x ^ r) & (y ^ r)) >> 31 == 1 }
    }
}

fn arith_flags(a: &Value, b: &Value, sub: bool, sf: bool) -> Option<Flags> {
    let (x, y) = (a.get()?, b.get()?);
    Some(if sub {
        add_with_carry(x, !y, true, sf)
    } else {
        add_with_carry(x, y, false, sf)
    })
}

fn logic_flags(result: &Value, sf: bool) -> Option<Flags> {
    let r = result.get()?;
    Some(Flags { n: r >> if sf { 63 } else { 31 } & 1 == 1, z: r == 0, c: false, v: false })
}

/// 对已按宽度收口的值做定长移位。
fn shifted(v: Value, shift: Shift, amount: u32, sf: bool) -> Value {
    if amount == 0 {
        return v;
    }
    let bits = if sf { 64 } else { 32 };
    let n = known(amount as u64);
    match shift {
        Shift::Lsl => Value::binop(Op::Lsl, v, n).width(sf),
        Shift::Lsr => Value::binop(Op::Lsr, v, n),
        Shift::Asr => Value::binop(Op::Asr, v.sext(bits), n).width(sf),
        Shift::Ror if sf => Value::binop(Op::Ror, v, n),
        Shift::Ror => {
            let low = Value::binop(Op::Lsr, v.clone(), n);
            let high = Value::binop(Op::Lsl, v, known((bits - amount) as u64));
            Value::binop(Op::Or, low, high).width(sf)
        }
    }
}

fn operand(regs: &Regs, src: Operand, sf: bool) -> Value {
    match src {
        Operand::Imm(v) => known(v),
        Operand::Shifted { rm, shift, amount } => shifted(regs.get(rm).width(sf), shift, amount as u32, sf),
        Operand::Extended { rm, extend, shift } => {
            let v = regs.get(rm);
            let v = if extend.signed { v.sext(extend.bits as u32) } else { v.zext(extend.bits as u32) };
            Value::binop(Op::Lsl, v, known(shift as u64)).width(sf)
        }
    }
}

/// 位域搬运（`SBFM/BFM/UBFM`，手册 `BitfieldMove` 的两种情形）。
fn bitfield(regs: &Regs, sf: bool, kind: BitfieldKind, rd: Reg, rn: Reg, immr: u32, imms: u32) -> Value {
    let bits = if sf { 64 } else { 32 };
    let src = regs.get(rn).width(sf);
    let (field, len, lsb) = if imms >= immr {
        let len = imms - immr + 1;
        (Value::binop(Op::Lsr, src, known(immr as u64)).zext(len), len, 0)
    } else {
        let len = imms + 1;
        (src.zext(len), len, bits - immr)
    };
    let place = |v: Value| Value::binop(Op::Lsl, v, known(lsb as u64));
    match kind {
        BitfieldKind::Unsigned => place(field),
        BitfieldKind::Signed => place(field.sext(len)),
        BitfieldKind::Insert => {
            let hole = !(mask(len) << lsb);
            let kept = Value::binop(Op::And, regs.get(rd), known(hole));
            Value::binop(Op::Or, kept, place(field))
        }
    }
    .width(sf)
}

/// 算出访问地址并完成回写。地址未知返回 `None`（回写照常进行）。
fn locate(regs: &mut Regs, mem: &Mem) -> Option<u64> {
    let base = regs.get(mem.base);
    let offset = |v: &Value, imm: i64| Value::binop(Op::Add, v.clone(), known(imm as u64));
    let (access, writeback) = match mem.addr {
        Addr::Offset(imm) => (offset(&base, imm), None),
        Addr::Pre(imm) => {
            let moved = offset(&base, imm);
            (moved.clone(), Some(moved))
        }
        Addr::Post(imm) => (base.clone(), Some(offset(&base, imm))),
        Addr::Index { rm, extend, shift } => {
            let index = regs.get(rm);
            let index = if extend.signed { index.sext(extend.bits as u32) } else { index.zext(extend.bits as u32) };
            let scaled = Value::binop(Op::Lsl, index, known(shift as u64));
            (Value::binop(Op::Add, base, scaled), None)
        }
    };
    if let Some(v) = writeback {
        regs.set(mem.base, v);
    }
    access.get()
}

fn load(img: &ElfImage, memory: &Memory, at: Option<u64>, size: u8) -> Value {
    match at {
        Some(a) if size <= 8 => memory.read(img, a, size as usize),
        _ => Value::Unknown,
    }
}

/// 执行 `pc` 处的一条指令。
pub fn step(img: &ElfImage, memory: &mut Memory, regs: &mut Regs, pc: u64) -> Control {
    let Some(bytes) = img.read(VAddr(pc), 4) else {
        return Control::Stop(StopReason::Undecodable);
    };
    let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let ins = decode(w, VAddr(pc));
    let rt = w & 0x1F;
    let target = ins.target.map(|t| t.0);

    match ins.family {
        Family::B => {
            return target.map_or(Control::Stop(StopReason::Unsupported), Control::Jump);
        }
        Family::Br => {
            return match regs.x(w >> 5).get() {
                Some(t) => Control::Jump(t),
                None => Control::Stop(StopReason::IndirectUnknown),
            };
        }
        Family::Bl | Family::Blr => {
            regs.clobber(CALL_CLOBBER);
            regs.flags = None;
            return Control::Next;
        }
        Family::Ret => return Control::Stop(StopReason::Return),
        Family::Udf | Family::Eret => return Control::Stop(StopReason::Unsupported),
        Family::Hint => return Control::Next,
        Family::BCond => {
            let Some(target) = target else { return Control::Stop(StopReason::Unsupported) };
            return Control::Cond { taken: cond_holds(w & 0xF, regs.flags), target };
        }
        Family::Cbz => {
            let Some(target) = target else { return Control::Stop(StopReason::Unsupported) };
            let zero = regs.x(rt).width(w >> 31 == 1).get().map(|v| v == 0);
            let on_nonzero = w >> 24 & 1 == 1;
            return Control::Cond { taken: zero.map(|z| z != on_nonzero), target };
        }
        Family::Tbz => {
            let Some(target) = target else { return Control::Stop(StopReason::Unsupported) };
            let index = (w >> 31) << 5 | (w >> 19 & 0x1F);
            let set = regs.x(rt).get().map(|v| v >> index & 1 == 1);
            let on_set = w >> 24 & 1 == 1;
            return Control::Cond { taken: set.map(|s| s == on_set), target };
        }
        Family::Adr | Family::Adrp => {
            let Some(target) = target else { return Control::Stop(StopReason::Unsupported) };
            regs.set(Reg::or_zr(rt), known(target));
            return Control::Next;
        }
        Family::LdrLiteral => {
            let Some(target) = target else { return Control::Stop(StopReason::Unsupported) };
            let opc = w >> 30;
            if w >> 26 & 1 == 0 && opc != 3 {
                let size = if opc == 1 { 8 } else { 4 };
                let v = memory.read(img, target, size);
                regs.set(Reg::or_zr(rt), if opc == 2 { v.sext(32) } else { v });
            }
            return Control::Next;
        }
        Family::Other => {}
    }

    match sem::decode(w) {
        Sem::AddSub { sf, sub, set_flags, rd, rn, src } => {
            let a = regs.get(rn).width(sf);
            let b = operand(regs, src, sf);
            if set_flags {
                regs.flags = arith_flags(&a, &b, sub, sf);
            }
            let op = if sub { Op::Sub } else { Op::Add };
            regs.set(rd, Value::binop(op, a, b).width(sf));
        }
        Sem::Logic { sf, op, invert, set_flags, rd, rn, src } => {
            let a = regs.get(rn).width(sf);
            let b = operand(regs, src, sf);
            let b = if invert { b.not().width(sf) } else { b };
            let op = match op {
                LogicOp::And => Op::And,
                LogicOp::Orr => Op::Or,
                LogicOp::Eor => Op::Xor,
            };
            let result = Value::binop(op, a, b).width(sf);
            if set_flags {
                regs.flags = logic_flags(&result, sf);
            }
            regs.set(rd, result);
        }
        Sem::MoveWide { sf, kind, rd, imm, shift } => {
            let placed = imm << shift;
            let v = match kind {
                MoveKind::Zero => known(placed),
                MoveKind::Not => known(!placed),
                MoveKind::Keep => {
                    let kept = Value::binop(Op::And, regs.get(rd), known(!(0xFFFFu64 << shift)));
                    Value::binop(Op::Or, kept, known(placed))
                }
            };
            regs.set(rd, v.width(sf));
        }
        Sem::Bitfield { sf, kind, rd, rn, immr, imms } => {
            let v = bitfield(regs, sf, kind, rd, rn, immr as u32, imms as u32);
            regs.set(rd, v);
        }
        Sem::Extract { sf, rd, rn, rm, lsb } => {
            let bits: u64 = if sf { 64 } else { 32 };
            let low = regs.get(rm).width(sf);
            let v = if lsb == 0 {
                low
            } else {
                let high = regs.get(rn).width(sf);
                Value::binop(
                    Op::Or,
                    Value::binop(Op::Lsr, low, known(lsb as u64)),
                    Value::binop(Op::Lsl, high, known(bits - lsb as u64)),
                )
                .width(sf)
            };
            regs.set(rd, v);
        }
        Sem::CondSelect { sf, rd, rn, rm, cond, invert, increment } => {
            let when_true = regs.get(rn).width(sf);
            let alt = regs.get(rm).width(sf);
            let when_false = match (invert, increment) {
                (false, false) => alt,
                (false, true) => Value::binop(Op::Add, alt, known(1)),
                (true, false) => alt.not(),
                (true, true) => Value::binop(Op::Sub, known(0), alt),
            }
            .width(sf);
            let v = match cond_holds(cond as u32, regs.flags) {
                Some(true) => when_true,
                Some(false) => when_false,
                None if when_true == when_false && when_true != Value::Unknown => when_true,
                None => Value::Unknown,
            };
            regs.set(rd, v);
        }
        Sem::CondCompare { sf, sub, rn, src, cond, nzcv } => {
            regs.flags = match cond_holds(cond as u32, regs.flags) {
                Some(true) => {
                    let a = regs.get(rn).width(sf);
                    let b = operand(regs, src, sf);
                    arith_flags(&a, &b, sub, sf)
                }
                Some(false) => Some(Flags { n: nzcv & 8 != 0, z: nzcv & 4 != 0, c: nzcv & 2 != 0, v: nzcv & 1 != 0 }),
                None => None,
            };
        }
        Sem::ShiftVar { sf, rd, rn, rm, shift } => {
            let bits = if sf { 64 } else { 32 };
            let v = match regs.get(rm).get() {
                Some(amount) => shifted(regs.get(rn).width(sf), shift, (amount % bits) as u32, sf),
                None => Value::Unknown,
            };
            regs.set(rd, v);
        }
        Sem::MulAdd { sf, sub, rd, rn, rm, ra } => {
            let product = Value::binop(Op::Mul, regs.get(rn).width(sf), regs.get(rm).width(sf));
            let op = if sub { Op::Sub } else { Op::Add };
            regs.set(rd, Value::binop(op, regs.get(ra).width(sf), product).width(sf));
        }
        Sem::Load { mem, dst, ext } => {
            let at = locate(regs, &mem);
            if let Some(dst) = dst {
                let v = load(img, memory, at, mem.size);
                let bits = mem.size as u32 * 8;
                regs.set(dst, match ext {
                    LoadExt::Zero => v,
                    LoadExt::Sign64 => v.sext(bits),
                    LoadExt::Sign32 => v.sext(bits).zext(32),
                });
            }
        }
        Sem::Store { mem, src } => {
            let value = src.map_or(Value::Unknown, |r| regs.get(r));
            if let Some(at) = locate(regs, &mem) {
                memory.write(at, &value, mem.size as usize);
            }
        }
        Sem::LoadPair { mem, dst, signed } => {
            let at = locate(regs, &mem);
            if let Some((first, second)) = dst {
                let a = load(img, memory, at, mem.size);
                let b = load(img, memory, at.map(|a| a.wrapping_add(mem.size as u64)), mem.size);
                let fix = |v: Value| if signed { v.sext(32) } else { v };
                regs.set(first, fix(a));
                regs.set(second, fix(b));
            }
        }
        Sem::StorePair { mem, src } => {
            let (a, b) = match src {
                Some((first, second)) => (regs.get(first), regs.get(second)),
                None => (Value::Unknown, Value::Unknown),
            };
            if let Some(at) = locate(regs, &mem) {
                memory.write(at, &a, mem.size as usize);
                memory.write(at.wrapping_add(mem.size as u64), &b, mem.size as usize);
            }
        }
        Sem::Opaque { clobber, flags } => {
            regs.clobber(clobber);
            if flags {
                regs.flags = None;
            }
        }
    }
    Control::Next
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1000;

    fn image(words: &[u32]) -> ElfImage {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        ElfImage::from_flat(bytes, BASE).unwrap()
    }

    fn exec(words: &[u32], setup: impl FnOnce(&mut Regs)) -> (Regs, Control) {
        let img = image(words);
        let mut regs = Regs::default();
        setup(&mut regs);
        let mut memory = Memory::default();
        let mut last = Control::Next;
        for i in 0..words.len() as u64 {
            last = step(&img, &mut memory, &mut regs, BASE + 4 * i);
        }
        (regs, last)
    }

    fn x(regs: &Regs, n: u8) -> Option<u64> {
        regs.get(Reg::X(n)).get()
    }

    #[test]
    fn movz_movk_build_a_constant() {
        let (r, _) = exec(&[0xD282_4681, 0xF2B5_79A1], |_| {});
        assert_eq!(x(&r, 1), Some(0xABCD_1234));
    }

    #[test]
    fn movn_w_is_zero_extended() {
        let (r, _) = exec(&[0x1280_0008], |_| {}); // mov w8, #-1
        assert_eq!(x(&r, 8), Some(0xFFFF_FFFF));
    }

    #[test]
    fn add_immediate_and_br() {
        let (r, last) = exec(&[0x9100_2022, 0xD61F_0040], |r| r.set(Reg::X(1), known(0x2000)));
        assert_eq!(x(&r, 2), Some(0x2008));
        assert_eq!(last, Control::Jump(0x2008));
    }

    #[test]
    fn unknown_branch_stops() {
        let (_, last) = exec(&[0xD61F_0020], |_| {});
        assert_eq!(last, Control::Stop(StopReason::IndirectUnknown));
    }

    #[test]
    fn cbz_with_known_value() {
        let (_, last) = exec(&[0xB400_0041], |r| r.set(Reg::X(1), known(0)));
        assert_eq!(last, Control::Cond { taken: Some(true), target: 0x1008 });
        let (_, last) = exec(&[0xB400_0041], |r| r.set(Reg::X(1), known(5)));
        assert_eq!(last, Control::Cond { taken: Some(false), target: 0x1008 });
    }

    #[test]
    fn cbz_w_ignores_the_high_half() {
        let (_, last) = exec(&[0x3400_0041], |r| r.set(Reg::X(1), known(0xFFFF_FFFF_0000_0000)));
        assert_eq!(last, Control::Cond { taken: Some(true), target: 0x1008 });
    }

    #[test]
    fn load_literal_reads_the_pool() {
        let img = image(&[0x5800_0043, 0xD503_201F, 0x0000_0001, 0x0000_0000]);
        let mut regs = Regs::default();
        step(&img, &mut Memory::default(), &mut regs, BASE);
        assert_eq!(x(&regs, 3), Some(1));
    }

    #[test]
    fn shift_aliases() {
        let (r, _) = exec(&[0xD37D_F108], |r| r.set(Reg::X(8), known(5))); // lsl x8,x8,#3
        assert_eq!(x(&r, 8), Some(40));
        let (r, _) = exec(&[0x9340_7D08], |r| r.set(Reg::X(8), known(0x8000_0000))); // sxtw x8,w8
        assert_eq!(x(&r, 8), Some(0xFFFF_FFFF_8000_0000));
        let (r, _) = exec(&[0xD344_2C20], |r| r.set(Reg::X(1), known(0xABCD))); // ubfx x0,x1,#4,#8
        assert_eq!(x(&r, 0), Some(0xBC));
        let (r, _) = exec(&[0x1304_7C20], |r| r.set(Reg::X(1), known(0x8000_0000))); // asr w0,w1,#4
        assert_eq!(x(&r, 0), Some(0xF800_0000));
    }

    #[test]
    fn extended_register_add() {
        let (r, _) = exec(&[0x8B28_C129], |r| {
            r.set(Reg::X(9), known(0x1000));
            r.set(Reg::X(8), known(0xFFFF_FFFC)); // -4 as w
        });
        assert_eq!(x(&r, 9), Some(0xFFC));
    }

    #[test]
    fn compare_is_done_at_the_instruction_width() {
        let (_, last) = exec(&[0x7100_011F, 0x5400_004B], |r| r.set(Reg::X(8), known(0xFFFF_FFFF)));
        assert_eq!(last, Control::Cond { taken: Some(true), target: 0x100C });
        let (r, _) = exec(&[0x7100_0508], |r| r.set(Reg::X(8), known(0))); // subs w8,w8,#1
        assert_eq!(x(&r, 8), Some(0xFFFF_FFFF));
    }

    #[test]
    fn unmodelled_flag_writers_invalidate_flags() {
        // cmp x1,#0 ; adcs x0,x1,x2 ; b.eq
        let (_, last) = exec(&[0xF100_003F, 0xBA02_0020, 0x5400_0040], |r| r.set(Reg::X(1), known(0)));
        assert_eq!(last, Control::Cond { taken: None, target: 0x1010 });
    }

    #[test]
    fn conditional_compare() {
        let (_, last) = exec(&[0x7100_111F, 0x7A44_1900, 0x5400_0040], |r| r.set(Reg::X(8), known(4)));
        assert_eq!(last, Control::Cond { taken: Some(false), target: 0x1010 });
        let (_, last) = exec(&[0x7100_111F, 0x7A44_1900, 0x5400_0040], |_| {});
        assert_eq!(last, Control::Cond { taken: None, target: 0x1010 });
    }

    #[test]
    fn csel_takes_the_selected_arm() {
        let setup = |v: u64| {
            move |r: &mut Regs| {
                r.set(Reg::X(9), known(v));
                r.set(Reg::X(13), known(0x11));
                r.set(Reg::X(8), known(0x22));
            }
        };
        let (r, _) = exec(&[0x7100_053F, 0x1A88_01A8], setup(1));
        assert_eq!(x(&r, 8), Some(0x11));
        let (r, _) = exec(&[0x7100_053F, 0x1A88_01A8], setup(2));
        assert_eq!(x(&r, 8), Some(0x22));
    }

    #[test]
    fn vector_pair_store_moves_sp_and_touches_no_gpr() {
        let (r, _) = exec(&[0x6DBE_27E8], |r| {
            r.set(Reg::Sp, known(0x8000));
            r.set(Reg::X(8), known(7));
        });
        assert_eq!(r.get(Reg::Sp).get(), Some(0x7FE0));
        assert_eq!(x(&r, 8), Some(7));
    }

    #[test]
    fn pair_load_from_unknown_base_clobbers_both() {
        let (r, _) = exec(&[0xA940_0440], |r| {
            r.set(Reg::X(0), known(1));
            r.set(Reg::X(1), known(2));
        });
        assert_eq!(r.get(Reg::X(0)), Value::Unknown);
        assert_eq!(r.get(Reg::X(1)), Value::Unknown);
    }

    #[test]
    fn store_to_unknown_address_keeps_the_source() {
        let (r, _) = exec(&[0xF900_0040], |r| r.set(Reg::X(0), known(9)));
        assert_eq!(x(&r, 0), Some(9));
    }

    #[test]
    fn stack_round_trip_with_writeback() {
        let (r, _) = exec(&[0xA9BF_7BFD, 0xA8C1_07E0], |r| {
            r.set(Reg::Sp, known(0x8000));
            r.set(Reg::X(29), known(0xAA));
            r.set(Reg::X(30), known(0xBB));
        });
        assert_eq!((x(&r, 0), x(&r, 1)), (Some(0xAA), Some(0xBB)));
        assert_eq!(r.get(Reg::Sp).get(), Some(0x8000));
    }

    #[test]
    fn sign_extending_load() {
        let img = image(&[0x1000_0041, 0xB980_0020, 0xFFFF_FFFC]); // adr x1,+8 ; ldrsw x0,[x1]
        let mut regs = Regs::default();
        let mut memory = Memory::default();
        step(&img, &mut memory, &mut regs, BASE);
        step(&img, &mut memory, &mut regs, BASE + 4);
        assert_eq!(x(&regs, 0), Some(0xFFFF_FFFF_FFFF_FFFC));
    }

    #[test]
    fn call_clobbers_caller_saved_registers_only() {
        let (r, _) = exec(&[0x9400_0001], |r| {
            r.set(Reg::X(8), known(1));
            r.set(Reg::X(19), known(2));
        });
        assert_eq!(r.get(Reg::X(8)), Value::Unknown);
        assert_eq!(x(&r, 19), Some(2));
    }
}
