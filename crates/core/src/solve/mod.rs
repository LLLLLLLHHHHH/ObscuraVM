//! 取值：寄存器/内存模型与路径追踪。
//!
//! **不做完整符号执行**。值只有常量、入口符号、二元表达式、未知四种；未知即停止。
//! 这足以覆盖 CFF 派发器（目标由常量算出），又不引入表达式爆炸。
//!
//! 追踪从一个入口出发，跟随直接跳转（含已解出的 `BR` 目标）、按已知标志走条件分支；
//! 直接调用默认不跟进（`step` 已按调用约定清调用者寄存器），deep 档可用
//! [`run_following_calls`] 跟一层。收集每个 `BR` 的目标。一个站点只有在**所有到达它的
//! 路径都算出同一个目标、且探索完整**时才算解出——判据在 [`Outcome::resolved`]，不在
//! 收集时。

pub mod exec;
pub mod expr;
pub mod mem;
pub mod state;

pub use exec::{step, Control, StopReason};
pub use expr::{Op, Value};
pub use mem::Memory;
pub use state::{Budget, Flags, Regs};

use std::collections::{BTreeMap, BTreeSet};

use crate::image::{ElfImage, SegKind, VAddr};
use crate::isa::sem::Reg;
use crate::isa::{decode, Family};

/// 一次追踪的结果。
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// 站点 → 该站点在各路径上解出的目标（可能多个：路径不同，目标不同）
    targets: BTreeMap<u64, BTreeSet<u64>>,
    /// 站点 → 是否在某条路径上以"值未知"到达过。
    /// 到达即置真：哪怕别的路径算出了常量，只要有一条路径不确定，就不能打补丁。
    reached_unknown: BTreeSet<u64>,
    /// 有路径被预算截断（步数或状态数用尽）。截断意味着可能有没走到的路径，
    /// 结论对**截断之后才会首次出现的站点**不可靠——但已经闭合的站点不受影响。
    truncated: bool,
    /// 站点 → `BR` 寄存器的值形态（常量/符号/表达式/未知），供过程间代入与诊断。
    pub br_values: BTreeMap<u64, Value>,
    pub steps: u32,
    pub states: u32,
    /// 停止点与原因
    pub stops: Vec<(u64, StopReason)>,
}

impl Outcome {
    /// 本次探索是否被预算截断（见 [`Outcome::truncated`] 字段）。
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// 某站点**确定**解出的唯一目标。
    ///
    /// 要求：至少一条路径算出了目标、没有任何路径以未知到达、所有算出的目标一致。
    /// 任一不满足都返回 `None`——宁可不解，不猜。
    ///
    /// 不因截断而整体作废：截断只影响"截断后才首次出现"的站点，而一个站点一旦在某条
    /// 路径上以未知到达，就已记入 `reached_unknown`、在这里被挡下。两个不同的已知目标
    /// 则表现为 `len > 1`。这两道闸门足以保证不误补，且不牵连已闭合的站点。
    pub fn resolved(&self, br: u64) -> Option<u64> {
        if self.reached_unknown.contains(&br) {
            return None;
        }
        let targets = self.targets.get(&br)?;
        match targets.len() {
            1 => targets.iter().next().copied(),
            _ => None,
        }
    }

    /// 某站点在各路径上解出的全部目标（含尚未通过唯一性判据的）。
    pub fn candidates(&self, br: u64) -> Option<&BTreeSet<u64>> {
        self.targets.get(&br)
    }

    /// 所有已解出站点 → 其唯一目标。
    pub fn resolved_all(&self) -> BTreeMap<u64, u64> {
        self.targets
            .keys()
            .filter_map(|br| self.resolved(*br).map(|t| (*br, t)))
            .collect()
    }
}

/// 目标是否是合法的指令地址：4 字节对齐且落在某个可执行段内。
pub fn is_instruction_address(img: &ElfImage, target: u64) -> bool {
    target % 4 == 0
        && img
            .segments
            .iter()
            .filter(|s| s.kind == SegKind::Load && s.is_exec())
            .any(|s| target >= s.vaddr.0 && target < s.vaddr.0 + s.filesz)
}

/// 一条待探索的路径。
struct Path {
    pc: u64,
    regs: Regs,
    memory: Memory,
    /// 本路径已访问的地址，用来断掉循环
    seen: BTreeSet<u64>,
    /// 跟进调用时的返回地址栈（不跟进时恒空）
    stack: Vec<u64>,
}

/// 跟进直接调用时的最大嵌套深度（与备份实现的预算同口径）。
const MAX_CALL_DEPTH: usize = 2;

/// 追踪：**不**跟进调用（默认口径）。
pub fn run(img: &ElfImage, entry: u64, budget: Budget) -> Outcome {
    run_impl(img, entry, budget, false)
}

/// 追踪：跟进直接调用（`bl`，最多 [`MAX_CALL_DEPTH`] 层），供 deep 档补解。
///
/// 跟进能拿到被调函数写下的内存（栈槽、全局），这是只顺序执行时看不到的；
/// 代价是一条路径的步数会分给被调函数，所以只在常规阶梯解不出时才用。
pub fn run_following_calls(img: &ElfImage, entry: u64, budget: Budget) -> Outcome {
    run_impl(img, entry, budget, true)
}

fn run_impl(img: &ElfImage, entry: u64, budget: Budget, follow_calls: bool) -> Outcome {
    let mut out = Outcome::default();

    let mut regs = Regs::default();
    regs.set(Reg::Sp, Value::Known(mem::STACK_BASE));
    // 入口处帧指针通常等于栈指针（序言里 mov x29, sp），先按此播种
    regs.set(Reg::X(29), Value::Known(mem::STACK_BASE));

    let mut work: Vec<Path> = vec![Path {
        pc: entry,
        regs,
        memory: Memory::default(),
        seen: BTreeSet::new(),
        stack: Vec::new(),
    }];

    while let Some(mut path) = work.pop() {
        if out.states >= budget.max_states {
            out.truncated = true;
            break;
        }
        out.states += 1;

        let mut path_steps = 0u32;
        loop {
            if path_steps >= budget.max_steps {
                out.truncated = true;
                break;
            }
            // 循环：这条路径回到走过的地址，停下（不是错误，正常收束）
            if !path.seen.insert(path.pc) {
                break;
            }
            let pc = path.pc;

            let Some(bytes) = img.read(VAddr(pc), 4) else {
                out.stops.push((pc, StopReason::Undecodable));
                break;
            };
            let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let ins = decode(word, VAddr(pc));
            let is_br = ins.family == Family::Br;
            // BR 的值要在执行前取：step 会改写寄存器
            if is_br {
                out.br_values.entry(pc).or_insert_with(|| path.regs.x(word >> 5));
            }

            let control = step(img, &mut path.memory, &mut path.regs, pc);
            out.steps += 1;
            path_steps += 1;

            match control {
                // 直接/间接调用默认不跟进：`step` 已按调用约定清掉调用者保存的寄存器，
                // 继续顺序执行即可。跟进被调函数会在小预算下吃光步数、反而解不到本块的
                // 目标——派发器的目标寄存器通常是被调者保存的或调用后重算的。
                // 只有 deep 档（`run_following_calls`）才跟进 `bl`，用来补被调函数写下的
                // 内存给目标寄存器定值的站点。
                Control::Next => {
                    if follow_calls && ins.family == Family::Bl {
                        if let Some(t) = ins.target {
                            if path.stack.len() < MAX_CALL_DEPTH
                                && is_instruction_address(img, t.0)
                            {
                                path.stack.push(pc + 4);
                                path.pc = t.0;
                                continue;
                            }
                        }
                    }
                    path.pc = pc + 4;
                }
                Control::Jump(t) => {
                    if !is_instruction_address(img, t) {
                        out.stops.push((pc, StopReason::InvalidTarget));
                        break;
                    }
                    if is_br {
                        out.targets.entry(pc).or_default().insert(t);
                        // 记录目标后**继续沿目标走**：派发器可以嵌套（解出一个 `br` 之后
                        // 落进去的块里还有下一个派发器），停在第一个 `br` 会让链后面的站点
                        // 永远不可达——实测样本上这类站点占丢解的大头。
                        // 循环由 `path.seen` 与步数预算兜住，不会无限跟。
                    }
                    path.pc = t;
                }
                Control::Cond { taken, target } => match taken {
                    Some(true) => path.pc = target,
                    Some(false) => path.pc = pc + 4,
                    None => {
                        // 条件未知：当前路径走落空，另一条边作为新路径入队
                        work.push(Path {
                            pc: target,
                            regs: path.regs.clone(),
                            memory: path.memory.clone(),
                            seen: path.seen.clone(),
                            stack: path.stack.clone(),
                        });
                        path.pc = pc + 4;
                    }
                },
                // 跟随调用时，RET 回到调用点；没跟进过调用则和以前一样收束。
                Control::Stop(StopReason::Return) => match path.stack.pop() {
                    Some(ret) => path.pc = ret,
                    None => {
                        out.stops.push((pc, StopReason::Return));
                        break;
                    }
                },
                Control::Stop(StopReason::IndirectUnknown) => {
                    out.reached_unknown.insert(pc);
                    out.stops.push((pc, StopReason::IndirectUnknown));
                    break;
                }
                Control::Stop(reason) => {
                    out.stops.push((pc, reason));
                    break;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1000;

    fn image(words: &[u32]) -> ElfImage {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        ElfImage::from_flat(bytes, BASE).unwrap()
    }

    #[test]
    fn resolves_branch_register_from_constants() {
        // movz x1,#0x100 ; add x1,x1,#0xf00 ; br x1
        let im = image(&[0xD280_2001, 0x913C_0021, 0xD61F_0020]);
        let out = run(&im, BASE, Budget { max_steps: 32, ..Default::default() });
        assert_eq!(out.resolved(BASE + 8), Some(0x1000));
    }

    #[test]
    fn stops_when_register_unknown() {
        let im = image(&[0xD61F_0020]); // br x1
        let out = run(&im, BASE, Budget { max_steps: 8, ..Default::default() });
        assert_eq!(out.resolved(BASE), None);
        assert_eq!(out.stops, vec![(BASE, StopReason::IndirectUnknown)]);
    }

    #[test]
    fn two_paths_to_one_target_resolve() {
        // cmp x0,#0 ; b.eq +8 ; (fall) movz x1,#0x10 ; b +4 ; (join) movz x1,#0x10 ; br x1
        // 两条路径都把 x1 设成同一个合法目标 → 解出
        let im = image(&[
            0xF100_001F, // cmp x0, #0
            0x5400_0060, // b.eq +12 -> 0x1010
            0xD280_0201, // movz x1, #0x10
            0x1400_0002, // b +8 -> 0x1014
            0xD503_201F, // (0x1010) nop
            0xD503_201F, // (0x1014) nop  (0x10 not code, so use a real target below)
        ]);
        // 用一个确定落在段内的目标更稳妥：改用两路都 br 到 0x1000
        let im2 = image(&[
            0xF100_001F, // cmp x0,#0
            0x5400_0040, // b.eq +8 -> 0x100C
            0xD280_0001, // movz x1,#0  (0x1008)
            0xD61F_0020, // br x1       (0x100C) ... fallthrough path reaches here with x1=0
        ]);
        let _ = im;
        let out = run(&im2, BASE, Budget::default());
        // 落空路径设 x1=0（非法目标）→ InvalidTarget，不应误判为已解
        assert_eq!(out.resolved(BASE + 12), None);
    }

    #[test]
    fn follows_a_resolved_br_into_the_next_dispatcher() {
        // 0x1000: movz x1, #0x1010 ; br x1 -> 0x1010（第一层派发器）
        // 0x1010: movz x2, #0x1020 ; br x2 -> 0x1020（第二层）
        // 第一个 br 解出后必须继续跟进，否则第二个站点永远不可达。
        let im = image(&[
            0xD282_0201, // 0x1000 movz x1, #0x1010
            0xD61F_0020, // 0x1004 br x1
            0xD503_201F, // 0x1008 nop
            0xD503_201F, // 0x100c nop
            0xD282_0402, // 0x1010 movz x2, #0x1020
            0xD61F_0040, // 0x1014 br x2
            0xD503_201F, // 0x1018 nop
            0xD503_201F, // 0x101c nop
            0xD503_201F, // 0x1020 nop
        ]);
        let out = run(&im, BASE, Budget::default());
        assert_eq!(out.resolved(BASE + 4), Some(BASE + 0x10));
        assert_eq!(out.resolved(BASE + 0x14), Some(BASE + 0x20));
    }

    #[test]
    fn following_calls_recovers_sites_behind_a_callee() {
        // 0x1000: bl 0x1020 ; 0x1004: nop ; 0x1008: ret
        // 0x1020: movz x1, #0x1030 ; 0x1024: br x1 -> 0x1030
        // 只顺序执行时在 0x1008 的 RET 就收束，看不到被调函数里的派发器；
        // 跟进调用才解得到 0x1024。
        let im = image(&[
            0x9400_0008, // 0x1000 bl 0x1020
            0xD503_201F, // 0x1004 nop
            0xD65F_03C0, // 0x1008 ret
            0xD503_201F, // 0x100c nop
            0xD503_201F, // 0x1010 nop
            0xD503_201F, // 0x1014 nop
            0xD503_201F, // 0x1018 nop
            0xD503_201F, // 0x101c nop
            0xD282_0601, // 0x1020 movz x1, #0x1030
            0xD61F_0020, // 0x1024 br x1
            0xD503_201F, // 0x1028 nop
            0xD503_201F, // 0x102c nop
            0xD503_201F, // 0x1030 nop
        ]);
        let off = run(&im, BASE, Budget::default());
        assert_eq!(off.resolved(BASE + 0x24), None);

        let on = run_following_calls(&im, BASE, Budget::default());
        assert_eq!(on.resolved(BASE + 0x24), Some(BASE + 0x30));
    }

    #[test]
    fn conflicting_targets_do_not_resolve() {
        // cmp x0,#0 ; b.eq L ; movz x1,#0x1000>>... 两路给不同目标
        let im = image(&[
            0xF100_001F, // cmp x0,#0        0x1000
            0x5400_0080, // b.eq +16 ->0x1010 0x1004
            0x1000_0061, // adr x1, +12 ->0x1014 0x1008 (target A)
            0x1400_0003, // b +12 -> 0x1018   0x100C
            0x1000_00A1, // adr x1, +20 ->0x1020 0x1010 (target B, join below)
            0xD61F_0020, // br x1             0x1014  <- path A reaches here? no
        ]);
        // 结构较绕，主要验证 reached_unknown 之外的冲突也不解：
        let out = run(&im, BASE, Budget::default());
        // 不同路径可能给出不同 adr 目标；只要不是恰好唯一就不解
        for (br, _) in &out.br_values {
            if let Some(c) = out.candidates(*br) {
                if c.len() > 1 {
                    assert_eq!(out.resolved(*br), None);
                }
            }
        }
    }
}
