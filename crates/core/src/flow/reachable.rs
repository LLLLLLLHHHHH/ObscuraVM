//! 可达性传播与入口选择。
//!
//! 为什么需要它：`BL` 目标里混着大量数据（字面量池里"长得像 BL"的 4 字节）。
//! 把全部 `BL` 目标都当函数入口，会去"还原"数据并把常量改坏。
//! 只有从可信序言确实走到的地址才算数。

use std::collections::BTreeSet;

use super::blocks::BlockBuilder;

/// 从可信入口走一遍控制流，收集确实作为指令被执行到的地址。
pub fn discover_reached(bb: &mut BlockBuilder<'_>, starts: &BTreeSet<u64>) -> BTreeSet<u64> {
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    let mut reached: BTreeSet<u64> = BTreeSet::new();
    let mut stack: Vec<u64> = starts.iter().rev().copied().collect();

    while let Some(addr) = stack.pop() {
        if !seen.insert(addr) {
            continue;
        }
        let Some(blk) = bb.block(addr, 1024) else {
            continue;
        };
        for ins in &blk.insns {
            reached.insert(ins.addr.0);
        }
        for (target, _kind) in bb.successors(&blk) {
            if !seen.contains(&target) {
                stack.push(target);
            }
        }
    }
    reached
}

/// 入口选择的统计。
#[derive(Clone, Debug, Default)]
pub struct Selection {
    pub entries: Vec<u64>,
    pub prologues: usize,
    pub called: usize,
    pub reached: usize,
    pub skipped_unreached: usize,
}

/// 入口 = 序言 ∪ (调用目标 ∩ 可达)。
pub fn select_entries(
    bb: &mut BlockBuilder<'_>,
    prologues: &BTreeSet<u64>,
    called: &BTreeSet<u64>,
) -> Selection {
    let reached = discover_reached(bb, prologues);
    let base: BTreeSet<u64> = prologues.union(called).copied().collect();
    let entries: Vec<u64> = base
        .iter()
        .copied()
        .filter(|e| prologues.contains(e) || reached.contains(e))
        .collect();

    Selection {
        skipped_unreached: base.len() - entries.len(),
        entries,
        prologues: prologues.len(),
        called: called.len(),
        reached: reached.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::ElfImage;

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
    fn reached_excludes_unreachable_calls() {
        // 0x1000: nop ; 0x1004: ret   —— 0x1008 不可达
        let im = img(&[0xD503_201F, 0xD65F_03C0, 0xD503_201F, 0xD503_201F]);
        let mut bb = BlockBuilder::new(&im, []);
        let prologues: BTreeSet<u64> = [0x1000].into_iter().collect();
        // 0x1008 是"长得像 BL 目标"的数据
        let called: BTreeSet<u64> = [0x1008].into_iter().collect();
        let sel = select_entries(&mut bb, &prologues, &called);
        assert_eq!(sel.entries, vec![0x1000]);
        assert_eq!(sel.skipped_unreached, 1);
        assert!(!sel.entries.contains(&0x1008));
    }
}
