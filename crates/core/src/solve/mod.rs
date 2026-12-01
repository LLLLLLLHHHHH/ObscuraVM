//! 取值：寄存器/内存模型与路径追踪。
//!
//! 设计取舍：**不做完整符号执行**。值只有"已知常量/未知"两种，未知即停止。
//! 这足以覆盖 CFF 派发器（目标由常量算出），又不会引入表达式爆炸——
//! 备份实现需要墙钟超时正是因为它用了完整符号引擎。

pub mod exec;
pub mod expr;
pub mod mem;
pub mod state;

pub use exec::{step, Control, StopReason};
pub use mem::Memory;
pub use expr::{Op, Value};
pub use state::{Budget, Flags, Regs};

use std::collections::BTreeSet;

use crate::image::{ElfImage, VAddr};
use crate::isa::{decode, Family};

/// 一次追踪的结果。
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// 站点 → 该站点解出的目标集合（同一个 BR 可能因路径不同得到多个候选）
    pub targets: std::collections::BTreeMap<u64, BTreeSet<u64>>,
    /// 走了多少条指令
    pub steps: u32,
    /// 探索了多少条路径
    pub states: u32,
    /// 停止点与原因
    pub stops: Vec<(u64, StopReason)>,
    /// 是否撞上预算
    pub exhausted: bool,
    /// 探索是否**完整**：没有路径被步数上限截断、也没有状态被丢弃。
    ///
    /// 只有完整的探索才能据"某站点只出现一个目标"下结论——否则可能只是
    /// 另一条分支还没跑到（分叉后的常见情况）。
    pub complete: bool,
    /// 站点 → 该站点处 BR 寄存器的**值**（含符号表达式）。
    /// 常量已在 `targets` 里；这里保留符号形态，供过程间代入使用。
    pub br_values: std::collections::BTreeMap<u64, Value>,
}

impl Outcome {
    /// 某个站点解出的目标。
    pub fn target_of(&self, br: u64) -> Option<&BTreeSet<u64>> {
        self.targets.get(&br)
    }

    /// 所有站点解出的目标并集（仅用于统计）。
    pub fn all(&self) -> BTreeSet<u64> {
        self.targets.values().flatten().copied().collect()
    }
}

/// 从 `entry` 开始追踪控制流，跟随直接跳转，收集 `BR` 的目标。
///
/// 这是"直线 + 直接跳转"的追踪，不做条件分支的路径分裂：条件无法判定时停止。
/// 目标是否是合法的指令地址：4 字节对齐且落在某个可执行段内。
///
/// 不满足就不是"解出一个地址"，而是"算出来的东西不是地址"。这类值必须丢弃，
/// 否则会把跳转改到数据上——比漏解危险得多。
pub fn is_instruction_address(img: &ElfImage, target: u64) -> bool {
    use crate::image::SegKind;
    if target % 4 != 0 {
        return false;
    }
    img.segments
        .iter()
        .filter(|s| s.kind == SegKind::Load && s.is_exec())
        .any(|s| target >= s.vaddr.0 && target < s.vaddr.0 + s.filesz)
}

pub fn run(img: &ElfImage, entry: u64, budget: Budget) -> Outcome {
    let mut out = Outcome { complete: true, ..Default::default() };

    let mut regs = Regs::default();
    regs.sp = Value::Known(mem::STACK_BASE);
    // 入口处帧指针通常就是栈指针（序言里 mov x29, sp），先按此假设播种
    regs.set_rd(29, Value::Known(mem::STACK_BASE));

    // 调用栈深度上限：跟进被调函数是备份实现的关键能力，但无限制会爆
    const MAX_CALL_DEPTH: usize = 2;

    let mut work: std::collections::VecDeque<(u64, Regs, mem::Memory, Vec<u64>)> =
        std::collections::VecDeque::new();
    work.push_back((entry, regs, mem::Memory::new(img), Vec::new()));

    while let Some((mut pc, mut regs, mut memory, mut stack)) = work.pop_front() {
        if out.states >= budget.max_states {
            out.exhausted = true;
            // 还有状态没跑完：任何"唯一目标"的结论都不再可靠
            out.complete = false;
            break;
        }
        out.states += 1;

        // 预算按路径计：每条路径都有完整的 max_steps
        let mut path_steps = 0u32;
        while path_steps < budget.max_steps {
            let Some(bytes) = img.read(VAddr(pc), 4) else {
                out.stops.push((pc, StopReason::Undecodable));
                break;
            };
            let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let ins = decode(word, VAddr(pc));
            // BR 的值要在执行前取：step 会改写寄存器
            let br_value = if ins.family == Family::Br {
                Some(regs.x((word >> 5) & 0x1F))
            } else {
                None
            };
            let control = step(img, &mut memory, &mut regs, pc);
            // 只要执行到 BR 就记下值形态（常量 / 符号 / 未知），
            // 不解出目标的分支同样要留档——过程间代入需要的正是这些。
            if let Some(v) = br_value {
                out.br_values.entry(pc).or_insert(v);
            }
            out.steps += 1;
            path_steps += 1;

            match control {
                Control::Next => pc += 4,
                Control::Jump(t) => {
                    if ins.family == Family::Br {
                        if is_instruction_address(img, t) {
                            out.targets.entry(pc).or_default().insert(t);
                        } else {
                            out.stops.push((pc, StopReason::InvalidTarget));
                            break;
                        }
                    }
                    if !is_instruction_address(img, t) {
                        out.stops.push((pc, StopReason::Undecodable));
                        break;
                    }
                    pc = t;
                }
                Control::Cond { taken, target } => match taken {
                    Some(true) => pc = target,
                    Some(false) => pc += 4,
                    None => {
                        // 标志未知：两条边都走，各自带着当前状态
                        work.push_back((target, regs.clone(), memory.clone(), stack.clone()));
                        pc += 4;
                    }
                },
                Control::Call(target) => {
                    if stack.len() < MAX_CALL_DEPTH && is_instruction_address(img, target) {
                        stack.push(pc + 4);
                        pc = target;
                    } else {
                        // 不再跟进：按调用约定把调用者寄存器置未知
                        for i in 0..19 {
                            regs.x[i] = Value::Unknown;
                        }
                        regs.flags = None;
                        pc += 4;
                    }
                }
                Control::Stop(StopReason::Return) => match stack.pop() {
                    Some(ret) => pc = ret,
                    None => {
                        out.stops.push((pc, StopReason::Return));
                        break;
                    }
                },
                Control::Stop(reason) => {
                    out.stops.push((pc, reason));
                    break;
                }
            }
        }
        // 循环因步数上限退出（而不是 break）：这条路径被截断，
        // 它没走到的分支不能当作"不存在"。
        if path_steps >= budget.max_steps {
            out.complete = false;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn img(words: &[(u64, u32)], size: usize) -> ElfImage {
        let mut b = vec![0u8; size];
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
        let len = (size - 0x100) as u64;
        b[base + 32..base + 40].copy_from_slice(&len.to_le_bytes());
        b[base + 40..base + 48].copy_from_slice(&len.to_le_bytes());
        for (va, w) in words {
            let off = 0x100 + (*va as usize - 0x1000);
            b[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        ElfImage::parse(b).unwrap()
    }

    #[test]
    fn resolves_branch_register_from_constants() {
        // movz x1, #0x100 ; add x1, x1, #0x20 ; br x1
        let im = img(
            &[
                (0x1000, 0xD28020_01), // movz x1, #0x100
                (0x1004, 0x913C_0021), // add x1, x1, #0xf00
                (0x1008, 0xD61F_0020), // br x1
            ],
            0x200,
        );
        let out = run(&im, 0x1000, Budget { max_steps: 32, ..Default::default() });
        assert_eq!(out.target_of(0x1008).map(|s| s.iter().copied().collect::<Vec<_>>()), Some(vec![0x1000]));
        assert!(out.stops.iter().all(|(_, r)| *r == StopReason::Loop || *r == StopReason::Undecodable));
    }

    #[test]
    fn stops_when_register_unknown() {
        let im = img(&[(0x1000, 0xD61F_0020)], 0x200); // br x1，x1 未知
        let out = run(&im, 0x1000, Budget { max_steps: 8, ..Default::default() });
        assert!(out.all().is_empty());
        assert_eq!(out.stops, vec![(0x1000, StopReason::IndirectUnknown)]);
    }
}
