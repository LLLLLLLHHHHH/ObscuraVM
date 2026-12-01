//! 单条指令的语义。
//!
//! 覆盖范围是"能决定控制流所需的最小集合"：常量装载、整数加减与位运算、PC 相对取址、
//! 比较与条件跳转、字面量装载、直接跳转。**不认识的指令一律让结果变未知**，
//! 未知就停止——不做猜测。

use crate::image::{ElfImage, VAddr};
use crate::isa::{decode, Family};

use super::mem::Memory;
use super::expr::{Op, Value};
use super::state::{Flags, Regs};

/// 一条指令执行后控制流的去向。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Control {
    /// 继续顺序执行
    Next,
    /// 直接跳转
    Jump(u64),
    /// 条件分支：`taken` 为 None 表示标志未知，两条边都要走
    Cond { taken: Option<bool>, target: u64 },
    /// 直接调用：跟进被调函数
    Call(u64),
    /// 停止（附原因）
    Stop(StopReason),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StopReason {
    /// `BR` 的目标未知
    IndirectUnknown,
    /// `RET`
    Return,
    /// 不支持的指令或无法判定的条件
    Unsupported,
    /// 读不到指令
    Undecodable,
    /// 控制流回到已访问过的地址
    Loop,
    /// 解出的目标不是合法指令地址（未对齐或落在可执行段外）
    InvalidTarget,
}

#[inline]
fn rd(w: u32) -> u32 {
    w & 0x1F
}
#[inline]
fn rn(w: u32) -> u32 {
    (w >> 5) & 0x1F
}
#[inline]
fn rm(w: u32) -> u32 {
    (w >> 16) & 0x1F
}
#[inline]
fn imm12(w: u32) -> u64 {
    ((w >> 10) & 0xFFF) as u64
}
#[inline]
fn imm16(w: u32) -> u64 {
    ((w >> 5) & 0xFFFF) as u64
}
#[inline]
fn hw(w: u32) -> u32 {
    (w >> 21) & 0x3
}

/// 32 位形式的结果要零扩展；64 位形式原样。
/// 解位掩码立即数（ARM `DecodeBitMasks`）。返回 None 表示编码非法。
fn decode_bit_masks(n: bool, immr: u32, imms: u32, sf: bool) -> Option<u64> {
    let max_len = if sf { 6 } else { 5 };
    let combined = (u32::from(n) << 6) | (!imms & 0x3F);
    if combined == 0 {
        return None;
    }
    let len = 31 - combined.leading_zeros();
    if !(1..=max_len).contains(&len) {
        return None;
    }
    let levels = (1u32 << len) - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let esize = 1u32 << len;
    let emask: u64 = if esize >= 64 {
        u64::MAX
    } else {
        (1u64 << esize) - 1
    };
    let wmask_bits = if s + 1 >= 64 {
        u64::MAX
    } else {
        (1u64 << (s + 1)) - 1
    };
    let mut welem = wmask_bits & emask;
    if r != 0 {
        let rot = r % esize;
        welem = ((welem >> rot) | (welem << (esize - rot))) & emask;
    }
    let mut out = 0u64;
    let mut shift = 0u32;
    while shift < 64 {
        out |= welem << shift;
        shift += esize;
    }
    Some(out)
}

fn alu(op: u32, a: Value, b: Value) -> Value {
    let symbol = match op {
        0 => Op::Add,
        1 => Op::Sub,
        2 | 5 => Op::And,
        3 | 6 => Op::Or,
        _ => Op::Xor,
    };
    Value::binop(symbol, a, b)
}

fn narrow_value(v: Value, sf: bool) -> Value {
    if sf {
        v
    } else {
        Value::binop(Op::And, v, Value::Known(0xFFFF_FFFF))
    }
}

fn shift_value(v: Value, kind: u32, amount: u32, sf: bool) -> Value {
    let amount = if sf { amount } else { amount & 0x1F };
    let op = match kind {
        0 => Op::Lsl,
        1 => Op::Lsr,
        2 => Op::Asr,
        _ => Op::Ror,
    };
    Value::binop(op, narrow_value(v, sf), Value::Known(amount as u64))
}

fn cond_holds(code: u32, f: Option<Flags>) -> Option<bool> {
    let f = f?;
    Some(match code {
        0b0000 => f.z,                    // EQ
        0b0001 => !f.z,                   // NE
        0b0010 => f.c,                    // CS
        0b0011 => !f.c,                   // CC
        0b0100 => f.n,                    // MI
        0b0101 => !f.n,                   // PL
        0b0110 => f.v,                    // VS
        0b0111 => !f.v,                   // VC
        0b1000 => f.c && !f.z,            // HI
        0b1001 => !f.c || f.z,            // LS
        0b1010 => f.n == f.v,             // GE
        0b1011 => f.n != f.v,             // LT
        0b1100 => !f.z && f.n == f.v,     // GT
        0b1101 => f.z || f.n != f.v,      // LE
        _ => true,                        // AL / NV
    })
}

fn flags_sub(a: u64, b: u64) -> Flags {
    let r = a.wrapping_sub(b);
    Flags {
        n: (r as i64) < 0,
        z: r == 0,
        c: a >= b,
        v: ((a ^ b) & (a ^ r)) >> 63 != 0,
    }
}

fn flags_add(a: u64, b: u64) -> Flags {
    let r = a.wrapping_add(b);
    Flags {
        n: (r as i64) < 0,
        z: r == 0,
        c: r < a,
        v: (!(a ^ b) & (a ^ r)) >> 63 != 0,
    }
}

fn flags_logic(r: u64) -> Flags {
    Flags {
        n: (r as i64) < 0,
        z: r == 0,
        c: false,
        v: false,
    }
}

/// 执行 `pc` 处的一条指令。
pub fn step(img: &ElfImage, mem: &mut Memory, regs: &mut Regs, pc: u64) -> Control {
    let Some(bytes) = img.read(VAddr(pc), 4) else {
        return Control::Stop(StopReason::Undecodable);
    };
    let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let ins = decode(w, VAddr(pc));

    // --- PC 相对取址 ---
    match ins.family {
        Family::B => return Control::Jump(ins.target.map_or(pc + 4, |t| t.0)),
        Family::Br => {
            return match regs.x(rn(w)).get() {
                Some(t) => Control::Jump(t),
                None => Control::Stop(StopReason::IndirectUnknown),
            }
        }
        Family::Bl => {
            // 不跟进被调函数：预算会被吃掉，且返回后调用者寄存器无法恢复。
            // 派发器状态通常在 x19+ 这类被调者保存寄存器里，清 x0..x18 即可。
            for i in 0..19 {
                regs.x[i] = Value::Unknown;
            }
            regs.flags = None;
            return Control::Next;
        }
        Family::Blr => {
            for i in 0..19 {
                regs.x[i] = Value::Unknown;
            }
            regs.flags = None;
            return Control::Next;
        }
        Family::Ret => return Control::Stop(StopReason::Return),
        Family::BCond => {
            let code = w & 0xF;
            let taken = cond_holds(code, regs.flags);
            return Control::Cond {
                taken,
                target: ins.target.map_or(pc + 4, |t| t.0),
            };
        }
        Family::Adr | Family::Adrp => {
            let Some(t) = ins.target else {
                return Control::Stop(StopReason::Unsupported);
            };
            regs.set_x(rd(w), Value::Known(t.0));
            return Control::Next;
        }
        Family::LdrLiteral => {
            let Some(t) = ins.target else {
                return Control::Stop(StopReason::Unsupported);
            };
            let size = ins.literal_size.unwrap_or(8) as usize;
            let signed = w & 0xFF00_0000 == 0x9800_0000;
            let raw = mem.read(img, t.0, size);
            let value = match (raw.get(), signed) {
                (Some(v), true) => Value::Known(((v as u32) as i32) as i64 as u64),
                _ => raw,
            };
            regs.set_x(rd(w), value);
            return Control::Next;
        }
        Family::Hint => return Control::Next,
        Family::Udf | Family::Eret => return Control::Stop(StopReason::Unsupported),
        _ => {}
    }

    // --- 条件跳转（CBZ/CBNZ/TBZ/TBNZ）---
    if w & 0x7E00_0000 == 0x3400_0000 {
        let value = regs.x(rd(w));
        let zero = match value.get() {
            Some(v) => Some(if (w >> 31) & 1 == 1 { v == 0 } else { (v as u32) == 0 }),
            None => None,
        };
        let is_cbnz = (w >> 24) & 1 == 1;
        let taken = zero.map(|z| if is_cbnz { !z } else { z });
        return Control::Cond {
            taken,
            target: ins.target.map_or(pc + 4, |t| t.0),
        };
    }
    if w & 0x7E00_0000 == 0x3600_0000 {
        let bit = ((w >> 26) & 0x20) | ((w >> 19) & 0x1F);
        let set = regs.x(rd(w)).get().map(|v| (v >> bit) & 1 == 1);
        let is_tbnz = (w >> 24) & 1 == 1;
        let taken = set.map(|s| if is_tbnz { s } else { !s });
        return Control::Cond {
            taken,
            target: ins.target.map_or(pc + 4, |t| t.0),
        };
    }

    // --- 数据搬运 ---
    if w & 0x7F80_0000 == 0x5280_0000 {
        // MOVZ
        let v = imm16(w) << (hw(w) * 16);
        regs.set_x(rd(w), Value::Known(v));
        return Control::Next;
    }
    if w & 0x7F80_0000 == 0x1280_0000 {
        // MOVN
        let v = !(imm16(w) << (hw(w) * 16));
        regs.set_x(rd(w), Value::Known(v));
        return Control::Next;
    }
    if w & 0x7F80_0000 == 0x7280_0000 {
        // MOVK：保留其余位，替换 16 位窗口（目标寄存器是 Rd，不是 Rn）
        let shift = hw(w) * 16;
        let mask = 0xFFFFu64 << shift;
        let cur = regs.x(rd(w));
        let cleared = Value::binop(Op::And, cur, Value::Known(!mask));
        let v = Value::binop(Op::Or, cleared, Value::Known((imm16(w) << shift) & mask));
        regs.set_x(rd(w), v);
        return Control::Next;
    }

    // --- 加减（立即数）---
    if w & 0x7F00_0000 == 0x1100_0000 || w & 0x7F00_0000 == 0x5100_0000 {
        let sub = w & 0x4000_0000 != 0;
        let sf = (w >> 31) & 1 == 1;
        let mut imm = imm12(w);
        if (w >> 22) & 1 == 1 {
            imm <<= 12;
        }
        let imm = if sf { imm } else { imm & 0xFFFF_FFFF };
        let a = narrow_value(regs.read_rn(rn(w)), sf);
        let v = alu(if sub { 1 } else { 0 }, a, Value::Known(imm));
        regs.set_rd(rd(w), narrow_value(v, sf));
        return Control::Next;
    }

    // --- 加减 / 逻辑（寄存器）---
    let logic_op = match w & 0x7F20_0000 {
        0x0B00_0000 => Some(0u32), // ADD
        0x4B00_0000 => Some(1),    // SUB
        0x0A00_0000 => Some(2),    // AND
        0x2A00_0000 => Some(3),    // ORR
        0x4A00_0000 => Some(4),    // EOR
        0x0A20_0000 => Some(5),    // BIC = a & !b
        0x2A20_0000 => Some(6),    // ORN = a | !b
        0x4A20_0000 => Some(7),    // EON = a ^ !b
        _ => None,
    };
    if let Some(op) = logic_op {
        let sf = (w >> 31) & 1 == 1; // 0 = 32 位形式，结果要零扩展到 64 位
        let shift_type = (w >> 22) & 0x3;
        let amount = (w >> 10) & 0x3F;
        let a = if rn(w) & 0x1F == 31 { Value::Known(0) } else { regs.read_rn(rn(w)) };
        let mut b = shift_value(regs.x(rm(w)), shift_type, amount, sf);
        if matches!(op, 5..=7) {
            // BIC/ORN/EON：对第二个操作数取反
            b = Value::binop(Op::Xor, b, Value::Known(u64::MAX));
        }
        let a = narrow_value(a, sf);
        let v = narrow_value(alu(op, a, b), sf);
        regs.set_x(rd(w), v);
        return Control::Next;
    }

    // --- 带标志的加减（ADDS/SUBS，`cmp` 只是 rd=31 的特例）---
    if w & 0x7F00_0000 == 0x7100_0000 {
        let sub = (w >> 30) & 1 == 1;
        let a = regs.read_rn(rn(w));
        let mut imm = imm12(w);
        if (w >> 22) & 1 == 1 {
            imm <<= 12;
        }
        if let (Some(x), Some(y)) = (a.get(), Some(imm)) {
            regs.flags = Some(if sub { flags_sub(x, y) } else { flags_add(x, y) });
        } else {
            regs.flags = None;
        }
        if rd(w) != 31 {
            let v = alu(if sub { 1 } else { 0 }, a, Value::Known(imm));
            regs.set_x(rd(w), v);
        }
        return Control::Next;
    }
    if w & 0x7F20_0000 == 0x6B00_0000 {
        let sub = (w >> 30) & 1 == 1;
        let a = regs.read_rn(rn(w));
        let b = shift_value(
            regs.x(rm(w)),
            (w >> 22) & 3,
            (w >> 10) & 0x3F,
            (w >> 31) & 1 == 1,
        );
        if let (Some(x), Some(y)) = (a.get(), b.get()) {
            regs.flags = Some(if sub { flags_sub(x, y) } else { flags_add(x, y) });
        } else {
            regs.flags = None;
        }
        if rd(w) != 31 {
            regs.set_x(rd(w), alu(if sub { 1 } else { 0 }, a, b));
        }
        return Control::Next;
    }
    // 逻辑操作写标志位（ANDS）：置 N/Z，清 C/V
    if w & 0x7F20_0000 == 0x6A00_0000 {
        let a = regs.read_rn(rn(w));
        let b = shift_value(
            regs.x(rm(w)),
            (w >> 22) & 3,
            (w >> 10) & 0x3F,
            (w >> 31) & 1 == 1,
        );
        let v = alu(2, a.clone(), b);
        regs.flags = v.get().map(flags_logic);
        if rd(w) != 31 {
            regs.set_x(rd(w), v);
        }
        return Control::Next;
    }

    // --- 逻辑运算（位掩码立即数）---
    if (w >> 23) & 0x3F == 0x24 {
        let sf = (w >> 31) & 1 == 1;
        let opc = (w >> 29) & 0x3;
        if let Some(mask) = decode_bit_masks((w >> 22) & 1 == 1, (w >> 16) & 0x3F, (w >> 10) & 0x3F, sf) {
            let a = narrow_value(regs.read_rn(rn(w)), sf);
            let op = match opc {
                1 => Op::Or,
                2 => Op::Xor,
                _ => Op::And,
            };
            let v = narrow_value(Value::binop(op, a, Value::Known(mask)), sf);
            if opc == 3 {
                regs.flags = v.get().map(flags_logic);
            }
            regs.set_x(rd(w), v);
            return Control::Next;
        }
    }

    // --- 访存：LDR/STR（前索引 / 后索引，含回写）---
    if w & 0x3F00_0000 == 0x3800_0000 {
        let idx = (w >> 10) & 3;
        if idx == 1 || idx == 3 {
            let size = 1usize << ((w >> 30) & 3);
            let load = (w >> 22) & 1 == 1;
            let imm9 = ((((w >> 12) & 0x1FF) as i64) << 55) >> 55;
            let Some(base) = regs.read_rn(rn(w)).get() else {
                // 存储指令的 rd 是源寄存器，不能被清掉
                if load {
                    regs.set_x(rd(w), Value::Unknown);
                } else {
                    regs.set_rd(rn(w), Value::Unknown);
                }
                return Control::Next;
            };
            let addr = if idx == 3 { base.wrapping_add(imm9 as u64) } else { base };
            if load {
                regs.set_x(rd(w), mem.read(img, addr, size));
            } else {
                mem.write(addr, &regs.x(rd(w)), size);
            }
            regs.set_rd(rn(w), Value::Known(base.wrapping_add(imm9 as u64)));
            return Control::Next;
        }

        // 未缩放立即数（LDUR/STUR）：不回写
        if idx == 0 && (w >> 21) & 1 == 0 {
            let size = 1usize << ((w >> 30) & 3);
            let load = (w >> 22) & 1 == 1;
            let imm9 = ((((w >> 12) & 0x1FF) as i64) << 55) >> 55;
            if let Some(base) = regs.read_rn(rn(w)).get() {
                let addr = base.wrapping_add(imm9 as u64);
                if load {
                    regs.set_x(rd(w), mem.read(img, addr, size));
                } else {
                    mem.write(addr, &regs.x(rd(w)), size);
                }
            } else if load {
                regs.set_x(rd(w), Value::Unknown);
            }
            return Control::Next;
        }

        // 寄存器偏移：地址 = base + (Rm << (S ? size_log2 : 0))
        if idx == 2 && (w >> 21) & 1 == 1 {
            let size = 1usize << ((w >> 30) & 3);
            let load = (w >> 22) & 1 == 1;
            let rm = (w >> 16) & 0x1F;
            let shift = if (w >> 12) & 1 == 1 { (w >> 30) & 3 } else { 0 };
            let base = regs.read_rn(rn(w)).get();
            let index = regs.x(rm).get();
            match (base, index) {
                (Some(b), Some(i)) => {
                    let addr = b.wrapping_add(i.wrapping_shl(shift));
                    if load {
                        regs.set_x(rd(w), mem.read(img, addr, size));
                    } else {
                        mem.write(addr, &regs.x(rd(w)), size);
                    }
                }
                _ => {
                    if load {
                        regs.set_x(rd(w), Value::Unknown);
                    }
                }
            }
            return Control::Next;
        }
    }

    // --- 访存：LDR/STR（无符号立即数偏移）---
    let (size, is_load) = match w & 0xFFC0_0000 {
        0x3900_0000 => (1usize, false),
        0x3940_0000 => (1, true),
        0x7900_0000 => (2, false),
        0x7940_0000 => (2, true),
        0xB900_0000 => (4, false),
        0xB940_0000 => (4, true),
        0xB980_0000 => (4, true),
        0xF900_0000 => (8, false),
        0xF940_0000 => (8, true),
        _ => (0, false),
    };
    if size != 0 {
        let Some(base) = regs.read_rn(rn(w)).get() else {
            regs.set_x(rd(w), Value::Unknown);
            return Control::Next;
        };
        let offset = ((w >> 10) & 0xFFF) as u64 * size as u64;
        let addr = base.wrapping_add(offset);
        if is_load {
            // LDRSW：32 位带符号加载
            let signed = w & 0xFFC0_0000 == 0xB980_0000;
            let loaded = mem.read(img, addr, size);
            let value = if signed {
                match loaded.get() {
                    Some(v) => Value::Known((v as u32 as i32) as i64 as u64),
                    None => loaded,
                }
            } else {
                loaded
            };
            regs.set_x(rd(w), value);
        } else {
            mem.write(addr, &regs.x(rd(w)), size);
        }
        return Control::Next;
    }

    // --- 成对访存：STP/LDP（64 位，偏移 / 前索引 / 后索引）---
    // (load, writeback, post_index, width)
    let pair = match w & 0xFFC0_0000 {
        0xA900_0000 => Some((false, false, false, 8)),
        0xA980_0000 => Some((false, true, false, 8)),
        0xA880_0000 => Some((false, true, true, 8)),
        0xA940_0000 => Some((true, false, false, 8)),
        0xA9C0_0000 => Some((true, true, false, 8)),
        0xA8C0_0000 => Some((true, true, true, 8)),
        // 32 位成对（imm7 按 4 缩放）
        0x2900_0000 => Some((false, false, false, 4)),
        0x2980_0000 => Some((false, true, false, 4)),
        0x2880_0000 => Some((false, true, true, 4)),
        0x2940_0000 => Some((true, false, false, 4)),
        0x29C0_0000 => Some((true, true, false, 4)),
        0x28C0_0000 => Some((true, true, true, 4)),
        _ => None,
    };
    if let Some((load, writeback, post, width)) = pair {
        let off = (((w >> 15) & 0x7F) as i64) * width as i64;
        let wbytes = width as usize;
        let Some(base) = regs.read_rn(rn(w)).get() else {
            return Control::Next;
        };
        let addr = if post {
            base
        } else {
            base.wrapping_add(off as u64)
        };
        let rt = rd(w);
        let rt2 = (w >> 10) & 0x1F;
        if load {
            let a = mem.read(img, addr, wbytes);
            let b = mem.read(img, addr + width, wbytes);
            // 32 位加载零扩展到 64 位
            let a = if width == 4 { zext32(a) } else { a };
            let b = if width == 4 { zext32(b) } else { b };
            regs.set_x(rt, a);
            regs.set_x(rt2, b);
        } else {
            let a = regs.x(rt);
            let b = regs.x(rt2);
            let a = if width == 4 { zext32(a) } else { a };
            mem.write(addr, &a, wbytes);
            let b = if width == 4 { zext32(b) } else { b };
            mem.write(addr + width, &b, wbytes);
        }
        if writeback {
            let new = if post {
                base.wrapping_add(off as u64)
            } else {
                addr
            };
            regs.set_rd(rn(w), Value::Known(new));
        }
        return Control::Next;
    }

    // --- 移位（UBFM/SBFM 立即数形式，仅 64 位）---
    if matches!(w & 0xFFC0_0000, 0xD340_0000 | 0x9340_0000 | 0x5300_0000 | 0x1300_0000) {
        let sf = (w >> 31) & 1 == 1;
        let is_signed = (w >> 30) & 1 == 1;
        let immr = ((w >> 16) & 0x3F) as u32;
        let imms = ((w >> 10) & 0x3F) as u32;
        let bits = if sf { 64 } else { 32 };
        let res = match regs.read_rn(rn(w)).get() {
            Some(x) => {
                let x = if sf { x } else { x & 0xFFFF_FFFF };
                if imms == bits - 1 {
                    Some(if is_signed {
                        if sf {
                            ((x as i64) >> immr) as u64
                        } else {
                            (((x as u32) as i32) >> immr) as u32 as u64
                        }
                    } else {
                        x >> immr
                    })
                } else if imms + 1 == bits - immr {
                    Some(if sf { x << (bits - immr) } else { (x << (bits - immr)) & 0xFFFF_FFFF })
                } else {
                    None
                }
            }
            None => None,
        };
        regs.set_x(rd(w), Value::from(res));
        return Control::Next;
    }

    // --- 条件选择全家桶：CSEL / CSINC / CSINV / CSNEG（32/64 位）---
    //
    // 32 位的 csel 极其常见（`csel w8, w13, w8, eq`），早先只匹配 64 位掩码，
    // 导致整条链在索引寄存器处断成未知。
    if matches!(w & 0x1FE0_0C00, 0x1A80_0000 | 0x1A80_0400 | 0x5A80_0000 | 0x5A80_0400) {
        let sf = (w >> 31) & 1 == 1;
        let op = (w >> 30) & 1 == 1; // 0 = CSEL/CSINC, 1 = CSINV/CSNEG
        let o2 = (w >> 10) & 1 == 1; // 0 = CSEL/CSINV, 1 = CSINC/CSNEG
        // 条件码在 bit 15-12；早先误用 w & 0xF（那是 Rd 的低 4 位），
        // 会把 LS/GT 之类的错码当成真条件，导致选错手臂。
        let taken = cond_holds((w >> 12) & 0xF, regs.flags);
        let arm = |v: u64| -> u64 {
            let v = match (op, o2) {
                (false, false) => v,                // CSEL
                (false, true) => v.wrapping_add(1), // CSINC
                (true, false) => !v,                // CSINV
                (true, true) => v.wrapping_neg(),   // CSNEG
            };
            if sf { v } else { v & 0xFFFF_FFFF }
        };
        match taken {
            Some(true) => {
                regs.set_x(rd(w), regs.read_rn(rn(w)));
                return Control::Next;
            }
            Some(false) => {
                if let Some(v) = regs.x(rm(w)).get() {
                    regs.set_x(rd(w), Value::Known(arm(v)));
                } else {
                    regs.set_x(rd(w), Value::Unknown);
                }
                return Control::Next;
            }
            None => {
                // 条件未知：**不猜**。
                //
                // 曾尝试分叉（两条手臂各走一条路径），默认预算下分叉会让状态翻倍、
                // 迅速撞上状态上限，导致"另一条手臂没跑到"被误当成"不存在"——
                // 实测冲突从 1 升到 23。要正确分叉必须保证探索完整，代价是几乎
                // 所有派发器都超出预算，解出数反而从 277 掉到 188。故维持置未知。
                regs.set_x(rd(w), Value::Unknown);
                return Control::Next;
            }
        }
    }

    // --- 乘加/乘减（MADD/MSUB，仅 64 位）---
    if matches!(w & 0xFFE0_8000, 0x9B00_0000 | 0x9B00_8000 | 0x1B00_0000 | 0x1B00_8000) {
        let sf = (w >> 31) & 1 == 1;
        let sub = (w >> 15) & 1 == 1;
        let ra = (w >> 10) & 0x1F;
        let (a, b, c) = (
            regs.read_rn(rn(w)).get(),
            regs.x(rm(w)).get(),
            if ra == 31 { Some(0) } else { regs.x(ra).get() },
        );
        let res = match (a, b, c) {
            (Some(x), Some(y), Some(z)) => {
                let prod = x.wrapping_mul(y);
                Some(if sub { z.wrapping_sub(prod) } else { z.wrapping_add(prod) })
            }
            _ => None,
        };
        let res = res.map(|v| if sf { v } else { v & 0xFFFF_FFFF });
        regs.set_x(rd(w), Value::from(res));
        return Control::Next;
    }

    // 未建模的指令：保守处理——把目的寄存器（Rd）置未知后继续。
    // "继续"比"停下"重要：派发器块里混着大量算术与访存指令，停下就什么都解不出；
    // 而置未知只损失知识，绝不凭空造值。
    regs.set_x(rd(w), Value::Unknown);
    Control::Next
}

/// 32 位语义：把值零扩展到 64 位（AArch64 的 W 寄存器写入会清高 32 位）。
fn zext32(v: Value) -> Value {
    match v.get() {
        Some(x) => Value::Known(x & 0xFFFF_FFFF),
        None => match v {
            Value::Unknown => Value::Unknown,
            other => Value::Op(Op::And, std::rc::Rc::new(other), std::rc::Rc::new(Value::Known(0xFFFF_FFFF))),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::ElfImage;

    fn img(words: &[u32]) -> ElfImage {
        let mut b = vec![0u8; 0x200];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[0x12..0x14].copy_from_slice(&183u16.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
        let base = 64;
        b[base..base + 4].copy_from_slice(&1u32.to_le_bytes());
        b[base + 4..base + 8].copy_from_slice(&5u32.to_le_bytes());
        b[base + 8..base + 16].copy_from_slice(&0x100u64.to_le_bytes());
        b[base + 16..base + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        let len = (words.len() * 4) as u64;
        b[base + 32..base + 40].copy_from_slice(&len.to_le_bytes());
        b[base + 40..base + 48].copy_from_slice(&len.to_le_bytes());
        for (i, w) in words.iter().enumerate() {
            let off = 0x100 + i * 4;
            b[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        ElfImage::parse(b).unwrap()
    }

    #[test]
    fn movz_movk_build_a_constant() {
        // movz x1, #0x1234 ; movk x1, #0xabcd, lsl #16
        let im = img(&[0xD282_4681, 0xF2B5_79A1]);
        let mut r = Regs::default();
        let mut mem = Memory::default();
        assert_eq!(step(&im, &mut mem, &mut r, 0x1000), Control::Next);
        assert_eq!(step(&im, &mut mem, &mut r, 0x1004), Control::Next);
        assert_eq!(r.x(1), Value::Known(0xABCD_1234));
    }

    #[test]
    fn add_immediate_and_br() {
        // add x2, x1, #8 ; br x2
        let im = img(&[0x9100_2022, 0xD61F_0040]);
        let mut r = Regs::default();
        let mut mem = Memory::default();
        r.set_x(1, Value::Known(0x2000));
        step(&im, &mut mem, &mut r, 0x1000);
        assert_eq!(r.x(2), Value::Known(0x2008));
        assert_eq!(step(&im, &mut mem, &mut r, 0x1004), Control::Jump(0x2008));
    }

    #[test]
    fn cbz_with_known_value() {
        // cbz x1, +8 ; nop
        let im = img(&[0xB400_0041, 0xD503_201F]);
        let mut r = Regs::default();
        let mut mem = Memory::default();
        r.set_x(1, Value::Known(0));
        assert_eq!(
            step(&im, &mut mem, &mut r, 0x1000),
            Control::Cond { taken: Some(true), target: 0x1008 }
        );
        r.set_x(1, Value::Known(5));
        assert_eq!(
            step(&im, &mut mem, &mut r, 0x1000),
            Control::Cond { taken: Some(false), target: 0x1008 }
        );
    }

    #[test]
    fn load_literal() {
        // ldr x3, +8  (在 0x1008 处放一个 8 字节常量)
        let mut im = img(&[0x5800_0043, 0xD503_201F, 0x0000_0001, 0x0000_0000]);
        let _ = &mut im;
        let mut r = Regs::default();
        let mut mem = Memory::default();
        assert_eq!(step(&im, &mut mem, &mut r, 0x1000), Control::Next);
        assert_eq!(r.x(3), Value::Known(1));
    }

    #[test]
    fn unknown_branch_stops() {
        let im = img(&[0xD61F_0020]); // br x1
        let mut r = Regs::default();
        let mut mem = Memory::default();
        assert_eq!(
            step(&im, &mut mem, &mut r, 0x1000),
            Control::Stop(StopReason::IndirectUnknown)
        );
    }
}
