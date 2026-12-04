//! 寄存器与标志位状态。

pub use super::expr::Value;
use crate::isa::sem::Reg;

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
    /// 按编号读通用寄存器。编号 31 读作 XZR（恒 0）——`BR/BLR` 的操作数就是这个语义。
    pub fn x(&self, i: u32) -> Value {
        self.get(if i & 0x1F == 31 { Reg::Zr } else { Reg::X((i & 0x1F) as u8) })
    }

    pub fn get(&self, r: Reg) -> Value {
        match r {
            Reg::X(n) => self.x[n as usize].clone(),
            Reg::Sp => self.sp.clone(),
            Reg::Zr => Value::Known(0),
        }
    }

    /// 写寄存器。写 XZR 被丢弃。
    pub fn set(&mut self, r: Reg, v: Value) {
        match r {
            Reg::X(n) => self.x[n as usize] = v,
            Reg::Sp => self.sp = v,
            Reg::Zr => {}
        }
    }

    /// 把位图里的通用寄存器置未知（bit n = Xn）。
    pub fn clobber(&mut self, mask: u32) {
        for n in 0..31 {
            if mask >> n & 1 == 1 {
                self.x[n] = Value::Unknown;
            }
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
    fn xzr_reads_zero_and_drops_writes() {
        let mut r = Regs::default();
        r.set(Reg::Zr, Value::Known(7));
        assert_eq!(r.get(Reg::Zr), Value::Known(0));
        assert_eq!(r.x(31), Value::Known(0));
    }

    #[test]
    fn sp_is_separate_from_xzr() {
        let mut r = Regs::default();
        r.set(Reg::Sp, Value::Known(0x1000));
        assert_eq!(r.get(Reg::Sp), Value::Known(0x1000));
        assert_eq!(r.get(Reg::Zr), Value::Known(0));
    }

    #[test]
    fn registers_start_as_distinct_symbols() {
        let r = Regs::default();
        assert_ne!(r.x(1), r.x(2)); // 不同寄存器不相等，否则会互相抵消
        assert_eq!(r.x(1).get(), None);
    }

    #[test]
    fn clobber_hits_only_the_masked_registers() {
        let mut r = Regs::default();
        r.clobber(0b101);
        assert_eq!(r.x(0), Value::Unknown);
        assert_ne!(r.x(1), Value::Unknown);
        assert_eq!(r.x(2), Value::Unknown);
    }
}
