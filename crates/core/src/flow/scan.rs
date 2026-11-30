//! 可执行段的线性扫描：候选入口、尾跳边、调用目标。
//!
//! 扫描的边界是**参数**，不是循环里的隐式行为：`include_last_word` 控制是否扫到段内
//! 最后一个字（备份实现写死少扫一个字，复刻时显式关掉）。
//!
//! 所有结果用有序容器，顺序稳定，可直接序列化做对拍。

use crate::diag::Result;
use crate::image::{ElfImage, SegKind, VAddr};
use crate::isa::{decode, Family};

use super::prologue::ProloguePolicy;

/// 扫描选项。
#[derive(Clone, Copy, Debug)]
pub struct ScanOptions {
    /// 是否扫描段内最后一个字。备份实现是 `false`（少扫一个字）。
    pub include_last_word: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        // 默认扫全：少扫一个字是备份实现的缺陷，不是正确行为
        Self {
            include_last_word: true,
        }
    }
}

/// 扫描结果。
#[derive(Clone, Debug, Default)]
pub struct ScanResult {
    pub prologues: std::collections::BTreeSet<u64>,
    pub tail_edges: Vec<(u64, u64)>,
    pub call_targets: std::collections::BTreeSet<u64>,
}

impl ScanResult {
    /// 尾跳目标 → 前驱集合。自指尾跳（`B .`）不算"被谁进入"。
    pub fn tail_preds(&self) -> std::collections::BTreeMap<u64, std::collections::BTreeSet<u64>> {
        let mut preds: std::collections::BTreeMap<u64, std::collections::BTreeSet<u64>> =
            std::collections::BTreeMap::new();
        for &(src, dst) in &self.tail_edges {
            if src != dst {
                preds.entry(dst).or_default().insert(src);
            }
        }
        preds
    }

    pub fn tail_sources(&self) -> std::collections::BTreeSet<u64> {
        self.tail_edges.iter().map(|&(s, _)| s).collect()
    }
}

/// 遍历可执行段里的每个字。
pub fn iter_words(
    img: &ElfImage,
    options: ScanOptions,
) -> impl Iterator<Item = (VAddr, u32)> + '_ {
    img.segments
        .iter()
        .filter(|s| s.kind == SegKind::Load && s.is_exec())
        .flat_map(move |seg| {
            let end = seg.vaddr.0 + seg.filesz;
            let last = if options.include_last_word { end } else { end - 4 };
            let limit = if last > seg.vaddr.0 {
                (last - seg.vaddr.0) / 4
            } else {
                0
            };
            (0..limit).filter_map(move |i| {
                let va = VAddr(seg.vaddr.0 + i * 4);
                img.read(va, 4).map(|b| {
                    (
                        va,
                        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                    )
                })
            })
        })
}

/// 扫描。`skip` 用于排除外部判定的指令（例如厂商的导入跳板）。
pub fn scan(
    img: &ElfImage,
    policy: ProloguePolicy,
    options: ScanOptions,
    skip: Option<&dyn Fn(VAddr, u32) -> bool>,
) -> Result<ScanResult> {
    let exec: Vec<(u64, u64)> = img
        .segments
        .iter()
        .filter(|s| s.kind == SegKind::Load && s.is_exec())
        .map(|s| (s.vaddr.0, s.vaddr.0 + s.filesz))
        .collect();
    let in_exec = |va: u64| exec.iter().any(|&(lo, hi)| lo <= va && va < hi);

    let mut prologues = std::collections::BTreeSet::new();
    let mut tails = Vec::new();
    let mut calls = std::collections::BTreeSet::new();

    for (va, word) in iter_words(img, options) {
        if let Some(skip) = skip {
            if skip(va, word) {
                continue;
            }
        }
        if policy.hit(word) {
            prologues.insert(va.0);
        }
        let ins = decode(word, va);
        match ins.family {
            Family::B => {
                if let Some(t) = ins.target {
                    if in_exec(t.0) {
                        tails.push((va.0, t.0));
                    }
                }
            }
            Family::Bl => {
                if let Some(t) = ins.target {
                    if in_exec(t.0) {
                        calls.insert(t.0);
                    }
                }
            }
            _ => {}
        }
    }

    tails.sort_unstable();
    Ok(ScanResult {
        prologues,
        tail_edges: tails,
        call_targets: calls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::ElfImage;

    /// 造一个只有一个可执行段的镜像：入口在文件偏移 0x100，vaddr 0x1000。
    fn synth(words: &[u32]) -> ElfImage {
        let mut b = vec![0u8; 0x200];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[0x12..0x14].copy_from_slice(&183u16.to_le_bytes()); // AArch64
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
        // PT_LOAD RX：文件 0x100.. 映射到 vaddr 0x1000..
        let base = 64;
        b[base..base + 4].copy_from_slice(&1u32.to_le_bytes());
        b[base + 4..base + 8].copy_from_slice(&5u32.to_le_bytes());
        b[base + 8..base + 16].copy_from_slice(&0x100u64.to_le_bytes());
        b[base + 16..base + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        b[base + 32..base + 40].copy_from_slice(&((words.len() * 4) as u64).to_le_bytes());
        b[base + 40..base + 48].copy_from_slice(&((words.len() * 4) as u64).to_le_bytes());
        for (i, w) in words.iter().enumerate() {
            let off = 0x100 + i * 4;
            b[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        ElfImage::parse(b).unwrap()
    }

    #[test]
    fn finds_prologue_and_edges() {
        // 0x1000: stp x29,x30,[sp,#-16]!
        // 0x1004: b +0x10  (→ 0x1014)
        // 0x1008: bl +0x8  (→ 0x1010)
        // 0x100c: ret
        // 后面补 3 个字，让段覆盖到 0x1014（尾跳只收落在段内的目标）
        let img = synth(&[
            0xA9BF_7BFD,
            0x1400_0004,
            0x9400_0002,
            0xD65F_03C0,
            0x0000_0000,
            0x0000_0000,
            0x0000_0000,
            0x0000_0000,
        ]);
        let r = scan(&img, super::super::prologue::PRECISE, ScanOptions::default(), None).unwrap();
        assert!(r.prologues.contains(&0x1000));
        assert_eq!(r.tail_edges, vec![(0x1004, 0x1014)]);
        assert!(r.call_targets.contains(&0x1010));
    }

    #[test]
    fn last_word_option_changes_extent() {
        let words = [0x1400_0000u32, 0xD61F_0220]; // B . / BR x17
        let img = synth(&words);
        let all = scan(&img, super::super::prologue::DEFAULT, ScanOptions { include_last_word: true }, None).unwrap();
        let less = scan(&img, super::super::prologue::DEFAULT, ScanOptions { include_last_word: false }, None).unwrap();
        assert_eq!(all.tail_edges.len(), 1);
        assert_eq!(less.tail_edges.len(), 1); // 少扫的是最后一个字，不影响这条边
    }
}
