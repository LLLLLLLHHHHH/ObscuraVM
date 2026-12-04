//! 值域：常量、符号、二元运算、未知。
//!
//! 为什么需要符号：函数入口处的寄存器不是"未知"，而是"某个确定但当前不知道的值"。
//! 记为唯一符号后，`x ^ x`、`x - x` 这类**代数上的自我抵消**才能被约简掉——
//! 这正是常量传播做不到、而备份实现（miasm）能做到的那部分。
//!
//! 表达式有深度上限：超过就退化为 Unknown。宁可解不出，也不让表达式无限膨胀。

use std::rc::Rc;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Add,
    Sub,
    And,
    Or,
    Xor,
    Lsl,
    Lsr,
    Asr,
    Ror,
    Mul,
}

/// 表达式深度上限。超过后退化为 Unknown。
const MAX_DEPTH: u16 = 24;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// 已知常量
    Known(u64),
    /// 唯一符号（通常代表"入口时的某个寄存器"）
    Sym(u32),
    /// 二元运算
    Op(Op, Rc<Value>, Rc<Value>),
    /// 未知且不可约简
    Unknown,
}

impl Value {
    pub fn sym(id: u32) -> Self {
        Value::Sym(id)
    }

    /// 只有常量才有值；符号与表达式都返回 None。
    pub fn get(&self) -> Option<u64> {
        match self {
            Value::Known(v) => Some(*v),
            _ => None,
        }
    }

    pub fn is_known(&self) -> bool {
        matches!(self, Value::Known(_))
    }

    pub fn depth(&self) -> u16 {
        match self {
            Value::Op(_, a, b) => 1 + a.depth().max(b.depth()),
            _ => 0,
        }
    }

    /// 只保留低 `bits` 位（零扩展到 64 位）。
    pub fn zext(self, bits: u32) -> Value {
        if bits >= 64 {
            self
        } else {
            Value::binop(Op::And, self, Value::Known(mask(bits)))
        }
    }

    /// 把低 `bits` 位按符号扩展到 64 位。
    pub fn sext(self, bits: u32) -> Value {
        if bits >= 64 {
            return self;
        }
        let shift = Value::Known(64 - bits as u64);
        Value::binop(Op::Asr, Value::binop(Op::Lsl, self, shift.clone()), shift)
    }

    /// 按位取反。
    pub fn not(self) -> Value {
        Value::binop(Op::Xor, self, Value::Known(u64::MAX))
    }

    /// 按指令宽度收口：32 位形式的结果零扩展到 64 位。
    pub fn width(self, sf: bool) -> Value {
        if sf {
            self
        } else {
            self.zext(32)
        }
    }

    /// 构造二元运算，带代数化简。
    pub fn binop(op: Op, a: Value, b: Value) -> Value {
        // 常量折叠
        if let (Value::Known(x), Value::Known(y)) = (&a, &b) {
            return Value::Known(fold(op, *x, *y));
        }
        // 只要有一边是"真未知"，结果就是未知。
        // 注意不能让它参与相等抵消：两个 Unknown 并不代表同一个值。
        if matches!(a, Value::Unknown) || matches!(b, Value::Unknown) {
            return Value::Unknown;
        }
        match op {
            Op::Add => {
                if is_zero(&b) {
                    return a;
                }
                if is_zero(&a) {
                    return b;
                }
            }
            Op::Sub => {
                if is_zero(&b) {
                    return a;
                }
                if a == b {
                    return Value::Known(0);
                }
            }
            Op::Xor => {
                if a == b {
                    return Value::Known(0);
                }
                if is_zero(&b) {
                    return a;
                }
                if is_zero(&a) {
                    return b;
                }
            }
            Op::And => {
                if is_zero(&a) || is_zero(&b) {
                    return Value::Known(0);
                }
                if a == b {
                    return a;
                }
                if b == Value::Known(u64::MAX) {
                    return a;
                }
                if a == Value::Known(u64::MAX) {
                    return b;
                }
                // (x & m1) & m2 = x & (m1 & m2)：宽度收口会反复套掩码，不合并就白白吃掉深度
                if let (Value::Op(Op::And, inner, m1), Value::Known(m2)) = (&a, &b) {
                    if let Value::Known(m1) = **m1 {
                        return Value::binop(Op::And, (**inner).clone(), Value::Known(m1 & m2));
                    }
                }
            }
            Op::Or => {
                if is_zero(&a) {
                    return b;
                }
                if is_zero(&b) {
                    return a;
                }
                if a == b {
                    return a;
                }
            }
            Op::Lsl | Op::Lsr | Op::Asr | Op::Ror => {
                if is_zero(&b) {
                    return a;
                }
            }
            Op::Mul => {
                if is_zero(&a) || is_zero(&b) {
                    return Value::Known(0);
                }
            }
        }

        let ra = Rc::new(a);
        let rb = Rc::new(b);
        let depth = 1 + ra.depth().max(rb.depth());
        if depth > MAX_DEPTH {
            return Value::Unknown;
        }
        Value::Op(op, ra, rb)
    }
}

/// 低 `bits` 位全 1 的掩码。
pub fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

fn is_zero(v: &Value) -> bool {
    matches!(v, Value::Known(0))
}

fn fold(op: Op, x: u64, y: u64) -> u64 {
    match op {
        Op::Add => x.wrapping_add(y),
        Op::Sub => x.wrapping_sub(y),
        Op::And => x & y,
        Op::Or => x | y,
        Op::Xor => x ^ y,
        Op::Lsl => if y >= 64 { 0 } else { x << y },
        Op::Lsr => if y >= 64 { 0 } else { x >> y },
        Op::Asr => ((x as i64) >> y.min(63)) as u64,
        Op::Ror => x.rotate_right(y as u32 & 63),
        Op::Mul => x.wrapping_mul(y),
    }
}

impl From<Option<u64>> for Value {
    fn from(v: Option<u64>) -> Self {
        v.map_or(Value::Unknown, Value::Known)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_folding() {
        let v = Value::binop(Op::Add, Value::Known(2), Value::Known(3));
        assert_eq!(v.get(), Some(5));
    }

    #[test]
    fn identity_elements() {
        let s = Value::sym(1);
        assert_eq!(Value::binop(Op::Add, s.clone(), Value::Known(0)), s);
        assert_eq!(Value::binop(Op::Xor, s.clone(), Value::Known(0)), s);
        assert_eq!(Value::binop(Op::And, s.clone(), Value::Known(0)).get(), Some(0));
        assert_eq!(Value::binop(Op::Or, s.clone(), s.clone()), s);
    }

    #[test]
    fn self_cancellation() {
        // 这是符号表示的全部意义：x ^ x 和 x - x 必须约简成 0
        let s = Value::sym(7);
        assert_eq!(Value::binop(Op::Xor, s.clone(), s.clone()).get(), Some(0));
        assert_eq!(Value::binop(Op::Sub, s.clone(), s.clone()).get(), Some(0));
    }

    #[test]
    fn different_symbols_do_not_cancel() {
        let v = Value::binop(Op::Xor, Value::sym(1), Value::sym(2));
        assert_eq!(v.get(), None);
        assert!(matches!(v, Value::Op(Op::Xor, _, _)));
    }

    #[test]
    fn width_helpers() {
        assert_eq!(Value::Known(0xFFFF_FFFF_8000_0001).zext(32).get(), Some(0x8000_0001));
        assert_eq!(Value::Known(0x8000_0001).sext(32).get(), Some(0xFFFF_FFFF_8000_0001));
        assert_eq!(Value::Known(0x7F).sext(8).get(), Some(0x7F));
        assert_eq!(Value::Known(0).not().get(), Some(u64::MAX));
        // 反复收口不增加深度
        let once = Value::sym(1).zext(32);
        assert_eq!(once.clone().zext(32), once);
        assert_eq!(Value::sym(1).zext(32).zext(8), Value::sym(1).zext(8));
    }

    #[test]
    fn shifts_past_the_register_width() {
        assert_eq!(Value::binop(Op::Lsl, Value::Known(1), Value::Known(64)).get(), Some(0));
        assert_eq!(Value::binop(Op::Lsr, Value::Known(u64::MAX), Value::Known(64)).get(), Some(0));
        assert_eq!(Value::binop(Op::Asr, Value::Known(1 << 63), Value::Known(70)).get(), Some(u64::MAX));
    }

    #[test]
    fn depth_is_bounded() {
        let mut v = Value::sym(0);
        for _ in 0..(MAX_DEPTH + 5) {
            v = Value::binop(Op::Xor, v, Value::sym(1));
        }
        assert_eq!(v, Value::Unknown);
    }

    #[test]
    fn cancellation_survives_nesting() {
        // (a - b) ^ (a - b) = 0：中间表达式不相等时靠结构相等兜底
        let a = Value::sym(1);
        let b = Value::sym(2);
        let d1 = Value::binop(Op::Sub, a.clone(), b.clone());
        let d2 = Value::binop(Op::Sub, a, b);
        assert_eq!(Value::binop(Op::Xor, d1, d2).get(), Some(0));
    }
}
