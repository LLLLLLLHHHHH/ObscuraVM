//! 分支岛：一片连续的 `B` 指令本身就是跳转表。
//!
//! **实测结论（重要）**：在本项目的样本集上，这个形态**不是**它们的派发方式。
//! libblade 检出 76 座、libkwsgmain 检出 5 座，但没有任何 `B` 或 `BR` 引用它们——
//! 那些连续 `b` 是密集条件分支里偶然出现的，不是跳转表。
//! 因此本模块**没有**接进 `dispatch::recognize`；保留它是作为通用原语，
//! 换到真正使用该形态的目标上可以直接用。
//!
//! 形态（加固样本里很常见，用来把长跳转压成 4 字节表项）：
//!
//! ```text
//! island:
//!   0xa1a0: b real_1
//!   0xa1a4: b real_2
//!   0xa1a8: b real_3
//!   ...
//! dispatcher:
//!   adr  x9, island          ; 岛基址
//!   add  x9, x9, x8, lsl #2  ; 索引 ×4
//!   br   x9                  ; 落到岛上某一条
//! ```
//!
//! 对派发点来说，可能的目标就是**整座岛的所有出口**——这比逐条求值可靠：
//! 索引是运行期值也没关系，边集是完备的。

use std::collections::BTreeSet;

use crate::image::{ElfImage, SegKind, VAddr};
use crate::isa::{decode, Family};

/// 一座分支岛。
#[derive(Clone, Debug)]
pub struct Island {
    /// 岛起始地址
    pub start: u64,
    /// 岛结束（不含）
    pub end: u64,
    /// 每个条目的目标（去重、升序）
    pub targets: Vec<u64>,
}

impl Island {
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.start && addr < self.end
    }

    pub fn len(&self) -> u64 {
        (self.end - self.start) / 4
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// 连续多少个 `B` 才算一座岛。
const MIN_RUN: u64 = 3;
/// 单座岛最多接受多少条目，避免把整段代码当成一座岛。
const MAX_RUN: u64 = 4096;

/// 扫描全部可执行段，找出所有分支岛。
pub fn find(img: &ElfImage) -> Vec<Island> {
    let mut islands = Vec::new();

    for seg in img
        .segments
        .iter()
        .filter(|s| s.kind == SegKind::Load && s.is_exec())
    {
        let lo = seg.vaddr.0;
        let hi = lo + seg.filesz;
        let mut va = lo;
        let mut run_start: Option<u64> = None;

        while va + 4 <= hi {
            let is_b = img
                .read(VAddr(va), 4)
                .map(|b| decode(u32::from_le_bytes([b[0], b[1], b[2], b[3]]), VAddr(va)).family == Family::B)
                .unwrap_or(false);

            if is_b {
                run_start.get_or_insert(va);
            } else if let Some(start) = run_start.take() {
                push_island(img, start, va, &mut islands);
            }
            va += 4;
        }
        if let Some(start) = run_start.take() {
            push_island(img, start, hi, &mut islands);
        }
    }

    islands
}

fn push_island(img: &ElfImage, start: u64, end: u64, out: &mut Vec<Island>) {
    let count = (end - start) / 4;
    if count < MIN_RUN || count > MAX_RUN {
        return;
    }
    let mut targets: BTreeSet<u64> = BTreeSet::new();
    let mut va = start;
    while va < end {
        let Some(b) = img.read(VAddr(va), 4) else { return };
        let ins = decode(u32::from_le_bytes([b[0], b[1], b[2], b[3]]), VAddr(va));
        let Some(t) = ins.target else { return };
        if !crate::solve::is_instruction_address(img, t.0) {
            return;
        }
        targets.insert(t.0);
        va += 4;
    }
    // 全部出口都指向岛内自己 → 不是派发岛（通常是循环尾部）
    if targets.iter().all(|t| *t >= start && *t < end) {
        return;
    }
    out.push(Island {
        start,
        end,
        targets: targets.into_iter().collect(),
    });
}

/// 包含 `addr` 的岛。
pub fn island_at(islands: &[Island], addr: u64) -> Option<&Island> {
    islands.iter().find(|i| i.contains(addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(words: &[(u64, u32)]) -> ElfImage {
        let mut b = vec![0u8; 0x4000];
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
        b[base + 8..base + 16].copy_from_slice(&0x400u64.to_le_bytes());
        b[base + 16..base + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        let len = 0x400u64;
        b[base + 32..base + 40].copy_from_slice(&len.to_le_bytes());
        b[base + 40..base + 48].copy_from_slice(&len.to_le_bytes());
        for (va, w) in words {
            let off = 0x400 + (*va - 0x1000) as usize;
            b[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        ElfImage::parse(b).unwrap()
    }

    fn b_to(from: u64, to: u64) -> u32 {
        let off = (to as i64 - from as i64) / 4;
        0x1400_0000 | ((off as u32) & 0x03FF_FFFF)
    }

    #[test]
    fn detects_run_of_branches() {
        let img = image(&[
            (0x1000, b_to(0x1000, 0x1100)),
            (0x1004, b_to(0x1004, 0x1110)),
            (0x1008, b_to(0x1008, 0x1120)),
            (0x100C, 0xD65F_03C0), // ret 结束岛
            (0x1100, 0xD65F_03C0),
            (0x1110, 0xD65F_03C0),
            (0x1120, 0xD65F_03C0),
        ]);
        let islands = find(&img);
        assert_eq!(islands.len(), 1);
        assert_eq!(islands[0].start, 0x1000);
        assert_eq!(islands[0].end, 0x100C);
        assert_eq!(islands[0].targets, vec![0x1100, 0x1110, 0x1120]);
    }

    #[test]
    fn ignores_short_runs() {
        let img = image(&[
            (0x1000, b_to(0x1000, 0x1100)),
            (0x1004, b_to(0x1004, 0x1110)),
            (0x1008, 0xD65F_03C0),
            (0x1100, 0xD65F_03C0),
            (0x1110, 0xD65F_03C0),
        ]);
        assert!(find(&img).is_empty());
    }

    #[test]
    fn ignores_self_loop_runs() {
        // 三条都跳回岛内 → 不是派发岛
        let img = image(&[
            (0x1000, b_to(0x1000, 0x1000)),
            (0x1004, b_to(0x1004, 0x1000)),
            (0x1008, b_to(0x1008, 0x1004)),
        ]);
        assert!(find(&img).is_empty());
    }
}
