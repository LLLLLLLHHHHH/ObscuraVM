//! 过程间摘要：函数把某个**入口寄存器**原样送进间接跳转时，到调用点代入实参。
//!
//! 形态：
//!
//! ```text
//! thunk:  mov x16, x0      ;  函数体把 x0 转给 x16
//!         br  x16
//!
//! caller: mov x0, #0x1234  ;  实参是常量
//!         bl  thunk        ;  → thunk 里的 br 目标就是 0x1234
//! ```
//!
//! 只在**恰好一个**候选时才认账；多个调用点给出不同实参就拒绝——
//! 猜错会写出错误跳转，比漏解危险。
//!
//! 实测收益很低（这些样本的 BR 值多数在块内就被 `ldr [基址+运行期索引]` 打成未知），
//! 但对"目标由调用方穿针引线递进来"的目标形态是正确解法，故保留。

use std::collections::{BTreeMap, BTreeSet};

use crate::flow::{br_sites, BrSite, DetectOptions};
use crate::image::{ElfImage, SegKind, VAddr};
use crate::isa::{decode, Family};
use crate::solve::mem::{Memory, STACK_BASE};
use crate::solve::{step, Budget, Control, Regs, Value};

/// 一条摘要：某个 BR 的目标来自第 `reg` 号入口寄存器。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    pub br: u64,
    pub reg: u32,
}

/// 从函数入口做**直线**跟踪，走到 `stop_pc` 时返回寄存器快照。
///
/// 遇到条件分支/返回就放弃：这条路径不确定，代入结论也不可靠。
fn regs_at(img: &ElfImage, entry: u64, stop_pc: u64, budget: u32) -> Option<Regs> {
    let mut regs = Regs::default();
    regs.sp = Value::Known(STACK_BASE);
    regs.set_rd(29, Value::Known(STACK_BASE));
    let mut mem = Memory::new(img);
    let mut pc = entry;
    for _ in 0..budget {
        if pc == stop_pc {
            return Some(regs);
        }
        match step(img, &mut mem, &mut regs, pc) {
            Control::Next => pc += 4,
            Control::Jump(t) => pc = t,
            Control::Cond { .. } | Control::Call(_) | Control::Stop(_) => return None,
        }
    }
    None
}

/// 找出所有指向 `targets` 的 `bl` 调用点。
pub fn call_sites(img: &ElfImage, targets: &BTreeSet<u64>) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for seg in img.segments.iter().filter(|s| s.kind == SegKind::Load && s.is_exec()) {
        let mut va = seg.vaddr.0;
        while va + 4 <= seg.vaddr.0 + seg.filesz {
            if let Some(b) = img.read(VAddr(va), 4) {
                let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let ins = decode(w, VAddr(va));
                if ins.family == Family::Bl {
                    if let Some(t) = ins.target {
                        if targets.contains(&t.0) {
                            out.push((va, t.0));
                        }
                    }
                }
            }
            va += 4;
        }
    }
    out
}

/// 为一个函数算摘要：哪些 BR 的目标直接来自入口寄存器。
pub fn summarize(img: &ElfImage, func_start: u64, budget: Budget) -> Vec<Summary> {
    let out = crate::solve::run(img, func_start, budget);
    let mut summaries = Vec::new();
    for (br, value) in &out.br_values {
        if let Value::Sym(i) = value {
            // 入口寄存器编号与符号编号一一对应（见 `Regs::default`）
            if *i < 31 {
                summaries.push(Summary { br: *br, reg: *i });
            }
        }
    }
    summaries
}

/// 过程间求解：把摘要代入调用点的实参。
///
/// 返回 `br → 目标集合`，只包含**恰好一个**候选的站点。
pub fn resolve(img: &ElfImage, sites: &[BrSite], budget: Budget) -> BTreeMap<u64, BTreeSet<u64>> {
    // 1) 对每个函数算摘要
    let mut by_func: BTreeMap<u64, Vec<Summary>> = BTreeMap::new();
    for site in sites {
        let Some(f) = site.func_start else { continue };
        if by_func.contains_key(&f) {
            continue;
        }
        let s = summarize(img, f, budget);
        if !s.is_empty() {
            by_func.insert(f, s);
        }
    }
    if by_func.is_empty() {
        return BTreeMap::new();
    }

    // 2) 找出这些函数的调用点
    let funcs: BTreeSet<u64> = by_func.keys().copied().collect();
    let calls = call_sites(img, &funcs);

    // 3) 对每个 (函数, 调用点) 组合，取出实参
    let mut candidates: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for (call_pc, callee) in calls {
        let Some(summaries) = by_func.get(&callee) else { continue };
        // 调用点所在的块起点：用摘要里 BR 的反向，块起点取 site 的
        let Some(site) = sites.iter().find(|s| s.func_start == Some(callee)) else { continue };
        let Some(regs) = regs_at(img, site.block_start, call_pc, 64) else { continue };
        for s in summaries {
            if let Some(v) = regs.x(s.reg).get() {
                if crate::solve::is_instruction_address(img, v) {
                    candidates.entry(s.br).or_default().insert(v);
                }
            }
        }
    }

    // 4) 只保留唯一候选
    candidates.retain(|_, v| v.len() == 1);
    candidates
}

/// 便捷入口：从镜像自动找站点并求解。
pub fn resolve_all(img: &ElfImage, budget: Budget) -> BTreeMap<u64, BTreeSet<u64>> {
    let sites = br_sites(img, DetectOptions::default());
    resolve(img, &sites, budget)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 造一个最小 ELF：`words` 放在 0x1000。
    fn img(words: &[u32]) -> ElfImage {
        let mut b = vec![0u8; 0x400];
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
            b[0x100 + i * 4..0x104 + i * 4].copy_from_slice(&w.to_le_bytes());
        }
        ElfImage::parse(b).unwrap()
    }

    #[test]
    fn summary_finds_identity_through_function() {
        // mov x16, x0 ; br x16
        let im = img(&[0xAA0003F0, 0xD61F0200]);
        let s = summarize(&im, 0x1000, Budget::default());
        assert_eq!(s, vec![Summary { br: 0x1004, reg: 0 }]);
    }

    #[test]
    fn summary_ignores_computed_targets() {
        // movz x16, #8 ; br x16 —— 目标是常量，不算"来自调用方"
        let im = img(&[0xD2800110, 0xD61F0200]);
        assert!(summarize(&im, 0x1000, Budget::default()).is_empty());
    }

    #[test]
    fn call_sites_are_found() {
        // bl 0x1000（目标相对当前 pc）
        let im = img(&[0x94000000, 0xD65F03C0]);
        let targets: BTreeSet<u64> = [0x1000].into_iter().collect();
        assert_eq!(call_sites(&im, &targets), vec![(0x1000, 0x1000)]);
    }

    #[test]
    fn regs_at_stops_on_conditional() {
        // b.eq 之后才到调用点：不可靠，应放弃
        let im = img(&[0x54000040, 0xD503201F]);
        assert!(regs_at(&im, 0x1000, 0x1008, 16).is_none());
    }
}
