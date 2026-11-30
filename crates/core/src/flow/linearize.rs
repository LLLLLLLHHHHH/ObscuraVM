//! 线性化：把一个逻辑函数内的块收集起来，并给出连续布局顺序。
//!
//! 三件事必须与备份实现一致，否则产物对不上：
//!
//! 1. DFS 时撞到**别的函数入口**就停（保持外部跳转），跳板桩整块跳过；
//! 2. 以"所有块起点 + 所有分支目标"为 leader 重新切分，保证任一地址只属于一个块；
//! 3. 布局顺序从入口 BFS，未被访问到的尾部块追加在最后。

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::blocks::{Block, BlockBuilder};
use crate::isa::Family;

/// 收集结果。
#[derive(Clone, Debug, Default)]
pub struct Collected {
    pub entry: u64,
    pub blocks: Vec<Block>,
    pub problems: Vec<(String, u64)>,
    pub warnings: Vec<(String, u64)>,
}

/// 导入跳板桩：短块 + 以 B/BR 结尾 + 用到 X16/X17。
pub fn is_plt_block(blk: &Block) -> bool {
    if blk.insns.len() > 8 {
        return false;
    }
    let Some(last) = blk.last() else { return false };
    if !matches!(last.family, Family::B | Family::Br) {
        return false;
    }
    blk.insns.iter().any(|ins| {
        let w = ins.word;
        (w & 0x1F) == 16 || (w & 0x1F) == 17 || ((w >> 5) & 0x1F) == 16 || ((w >> 5) & 0x1F) == 17
    })
}

/// 收集 `entry` 可达的块并线性化。
pub fn collect(
    bb: &mut BlockBuilder<'_>,
    entry: u64,
    real_prologues: &BTreeSet<u64>,
    max_blocks: usize,
) -> Collected {
    let mut out = Collected {
        entry,
        ..Default::default()
    };

    let mut raw: BTreeMap<u64, Block> = BTreeMap::new();
    let mut stack = vec![entry];
    while let Some(addr) = stack.pop() {
        if raw.contains_key(&addr) {
            continue;
        }
        if raw.len() > max_blocks {
            out.problems.push(("too_many_blocks".into(), addr));
            break;
        }
        let Some(blk) = bb.block(addr, 1024) else {
            if addr == entry {
                out.problems.push(("undecodable_entry".into(), addr));
            } else {
                out.warnings.push(("undecodable_exit".into(), addr));
            };
            continue;
        };
        if is_plt_block(&blk) {
            continue;
        }
        if blk.last().is_some_and(|l| l.family == Family::Br) {
            out.warnings.push(("indirect_BR".into(), addr));
        }
        let succ = bb.successors(&blk);
        raw.insert(addr, blk);
        for (t, _kind) in succ {
            if t != entry && real_prologues.contains(&t) {
                continue;
            }
            stack.push(t);
        }
    }

    // leader = 所有块起点 + 所有分支目标
    let mut leaders: BTreeSet<u64> = raw.keys().copied().collect();
    for blk in raw.values() {
        for (t, _kind) in bb.successors(blk) {
            leaders.insert(t);
        }
    }

    // 按 leader 切分
    let mut split: BTreeMap<u64, Block> = BTreeMap::new();
    for blk in raw.values() {
        let mut cur: Vec<crate::isa::Instruction> = Vec::new();
        for ins in &blk.insns {
            if !cur.is_empty() && leaders.contains(&ins.addr.0) {
                let start = cur[0].addr.0;
                split.insert(start, Block { insns: std::mem::take(&mut cur) });
            }
            cur.push(ins.clone());
        }
        if !cur.is_empty() {
            let start = cur[0].addr.0;
            split.insert(start, Block { insns: cur });
        }
    }

    // 从入口 BFS 得到布局顺序
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    let mut queue: VecDeque<u64> = VecDeque::new();
    queue.push_back(entry);
    while let Some(b) = queue.pop_front() {
        if seen.contains(&b) || !split.contains_key(&b) {
            continue;
        }
        seen.insert(b);
        out.blocks.push(split[&b].clone());
        for (t, _kind) in bb.successors(&split[&b]) {
            if split.contains_key(&t) {
                queue.push_back(t);
            }
        }
    }
    for (start, blk) in &split {
        if !seen.contains(start) {
            out.blocks.push(blk.clone());
            seen.insert(*start);
        }
    }

    out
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
    fn linearizes_two_blocks_in_order() {
        // 0x1000: nop ; 0x1004: b +8 (→0x100c) ; 0x1008: ret ; 0x100c: ret
        let im = img(&[0xD503_201F, 0x1400_0002, 0xD65F_03C0, 0xD65F_03C0]);
        let mut bb = BlockBuilder::new(&im, []);
        let prologues = BTreeSet::new();
        let c = collect(&mut bb, 0x1000, &prologues, 100);
        assert_eq!(c.blocks.len(), 2);
        assert_eq!(c.blocks[0].start(), 0x1000);
        assert_eq!(c.blocks[1].start(), 0x100c);
    }

    #[test]
    fn stops_at_other_prologue() {
        // 0x1000: b +8 (→0x1008)；0x1008 是别的函数入口，应保持外部跳转
        let im = img(&[0x1400_0002, 0xD65F_03C0, 0xD65F_03C0, 0xD65F_03C0]);
        let mut bb = BlockBuilder::new(&im, []);
        let prologues: BTreeSet<u64> = [0x1008].into_iter().collect();
        let c = collect(&mut bb, 0x1000, &prologues, 100);
        assert!(c.blocks.iter().all(|b| b.start() != 0x1008));
    }

    #[test]
    fn plt_stub_is_skipped() {
        // adrp x16 ; br x17 —— 跳板桩
        let im = img(&[0x9000_0010, 0xD61F_0220]);
        let mut bb = BlockBuilder::new(&im, []);
        let blk = bb.block(0x1000, 64).unwrap();
        assert!(is_plt_block(&blk));
    }
}
