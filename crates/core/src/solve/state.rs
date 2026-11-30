//! 寄存器与标志位状态。

pub use super::expr::Value;

/// NZCV 标志。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Flags {
    pub n: bool,
    pub z: bool,
    pub c: bool,
    pub v: bool,
}

/// 通用寄存器组。x31 按上下文读作 SP 或 XZR，由指令自己决定（见 `exec`）。
///
/// 初值是**唯一符号**而不是"未知"：入口处的寄存器有确定值，只是当前不知道。
/// 记成符号后，`x ^ x` 这类自我抵消才能被约简。
#[derive(Clone, Debug)]
pub struct Regs {
    pub x: [Value; 31],
    pub sp: Value,
    pub flags: Option<Flags>,
}

impl Default for Regs {
    fn default() -> Self {
        let x: [Value; 31] = std::array::from_fn(|i| Value::sym(i as u32));
        Self {
            x,
            sp: Value::sym(31),
            flags: None,
        }
    }
}

impl Regs {
    /// 读通用寄存器。编号 31 是 XZR（恒 0），不是 x0，也不是 SP——
    /// SP 只能通过 `read_rn` 读到（仅加/减立即数与访存基址用它）。
    pub fn x(&self, i: u32) -> Value {
        let n = (i & 0x1F) as usize;
        if n == 31 {
            Value::Known(0)
        } else {
            self.x[n].clone()
        }
    }

    pub fn set_x(&mut self, i: u32, v: Value) {
        if i & 0x1F == 31 {
            return;
        }
        self.x[(i & 0x1F) as usize] = v;
    }

    pub fn read_rn(&self, i: u32) -> Value {
        if i & 0x1F == 31 {
            self.sp.clone()
        } else {
            self.x(i)
        }
    }

    pub fn set_rd(&mut self, i: u32, v: Value) {
        if i & 0x1F == 31 {
            self.sp = v;
        } else {
            self.set_x(i, v);
        }
    }
}

/// 执行预算。确定性：只按步数与状态数计，不看时间。
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    /// 单条路径的最大步数（与备份实现的阶梯预算同口径）
    pub max_steps: u32,
    /// 一次求解最多探索多少条路径，防止分支爆炸
    pub max_states: u32,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_steps: 64,
            max_states: 8,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xzr_writes_are_dropped() {
        let mut r = Regs::default();
        let before = r.x(31);
        r.set_x(31, Value::Known(7));
        assert_eq!(r.x(31), before); // 没写进别的寄存器
    }

    #[test]
    fn sp_is_separate_from_x31() {
        let mut r = Regs::default();
        r.set_rd(31, Value::Known(0x1000));
        assert_eq!(r.sp, Value::Known(0x1000));
        assert_eq!(r.read_rn(31), Value::Known(0x1000));
    }

    #[test]
    fn registers_start_as_distinct_symbols() {
        let r = Regs::default();
        assert_ne!(r.x(1), r.x(2)); // 不同寄存器不相等，否则会互相抵消
        assert_eq!(r.x(1).get(), None);
    }
}
