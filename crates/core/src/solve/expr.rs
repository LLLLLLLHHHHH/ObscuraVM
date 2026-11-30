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
        Op::Lsl => x.wrapping_shl(y as u32),
        Op::Lsr => x.wrapping_shr(y as u32),
        Op::Asr => ((x as i64) >> (y as u32 & 63)) as u64,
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
