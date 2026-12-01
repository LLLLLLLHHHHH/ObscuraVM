//! BR 站点识别：定位间接跳转，并回溯出它所在的基本块与函数起点。
//!
//! 回溯窗口是**策略参数**，不是隐式常量：块起点 0x80、函数起点 0x1000。
//! 导入跳板过滤（`BR x17` 且前 12 字节是 `ADRP x16`）也只影响播种，不影响后续打补丁。

use crate::image::{ElfImage, SegKind, VAddr};
use crate::isa::Family;

/// 一个间接跳转站点。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BrSite {
    pub br: u64,
    /// 回溯到的基本块起点
    pub block_start: u64,
    /// 回溯到的函数起点（找不到则为 None）
    pub func_start: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub struct DetectOptions {
    /// 是否过滤导入跳板（`BR x17` + 前置 `ADRP x16`）
    pub plt_filter: bool,
    pub block_window: u64,
    pub func_window: u64,
}

impl Default for DetectOptions {
    fn default() -> Self {
        Self {
            plt_filter: true,
            block_window: 0x80,
            func_window: 0x1000,
        }
    }
}

/// 该字是否构成基本块边界（与指令族同源，避免第二套掩码）。
fn is_boundary(word: u32, at: VAddr) -> bool {
    if word == 0 {
        return true;
    }
    let ins = crate::isa::decode(word, at);
    matches!(
        ins.family,
        Family::Ret
            | Family::Br
            | Family::B
            | Family::BCond
            | Family::Cbz
            | Family::Tbz
            | Family::Blr
            // 数据字（高 16 位为零）也是边界：它之前不可能是指令流的起点，
            // 若不在此停下，回溯会穿进数据区，块起点落在数据上。
            | Family::Udf
    )
}

fn is_stub(img: &ElfImage, br: u64, seg_start: u64) -> bool {
    if br < seg_start + 12 {
        return false;
    }
    let Some(b) = img.read(VAddr(br), 4) else {
        return false;
    };
    let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    if (w >> 5) & 0x1F != 17 {
        return false;
    }
    let Some(prev) = img.read(VAddr(br - 12), 4) else {
        return false;
    };
    let p = u32::from_le_bytes([prev[0], prev[1], prev[2], prev[3]]);
    p & 0x9F00_001F == 0x9000_0010
}

/// 间接分支：`BR` 与其指针认证版 `BRAA/BRAAZ/BRAB/BRABZ`。
///
/// 掩码 `0xFFFF_FC00` 同时覆盖 `...0800/..0A00` 与 `...0C00/..0E00`——
/// 认证修饰寄存器位（Rm）被吃掉，剩下的是操作码。
fn is_indirect_branch(w: u32) -> bool {
    w & 0xFFFF_FC1F == 0xD61F_0000 || w & 0xFFFF_FC00 == 0xD71F_0800 || w & 0xFFFF_FC00 == 0xD71F_0C00
}
/// 扫描可执行段，找出所有 `BR` 站点。
pub fn br_sites(img: &ElfImage, options: DetectOptions) -> Vec<BrSite> {
    let mut out = Vec::new();
    for seg in img.segments.iter().filter(|s| s.kind == SegKind::Load && s.is_exec()) {
        let start = seg.vaddr.0;
        let end = seg.vaddr.0 + seg.filesz;
        let mut va = start;
        while va < end {
            let Some(b) = img.read(VAddr(va), 4) else {
                va += 4;
                continue;
            };
            let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            if is_indirect_branch(w) {
                if !(options.plt_filter && is_stub(img, va, start)) {
                    out.push(BrSite {
                        br: va,
                        block_start: backtrack_block(img, va, start, options.block_window),
                        func_start: backtrack_func(img, va, start, options.func_window),
                    });
                }
            }
            va += 4;
        }
    }
    out
}

fn backtrack_block(img: &ElfImage, br: u64, seg_start: u64, window: u64) -> u64 {
    let floor = seg_start.max(br.saturating_sub(window));
    let mut start = br;
    let mut va = br.saturating_sub(4);
    while va >= floor && va >= seg_start {
        let Some(b) = img.read(VAddr(va), 4) else {
            break;
        };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if is_boundary(w, VAddr(va)) {
            break;
        }
        start = va;
        if va < 4 {
            break;
        }
        va -= 4;
    }
    start
}

fn backtrack_func(img: &ElfImage, br: u64, seg_start: u64, window: u64) -> Option<u64> {
    let floor = seg_start.max(br.saturating_sub(window));
    let mut va = br.saturating_sub(4);
    while va >= floor && va >= seg_start {
        let Some(b) = img.read(VAddr(va), 4) else {
            return None;
        };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        // stp x29,x30,[sp,#-imm]! 或 sub sp,sp,#imm
        if w & 0xFF80_03FF == 0xD100_03FF || w & 0xFFC0_7FFF == 0xA980_7BFD {
            return Some(va);
        }
        if va < 4 {
            return None;
        }
        va -= 4;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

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
            let off = 0x100 + i * 4;
            b[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        ElfImage::parse(b).unwrap()
    }

    #[test]
    fn finds_br_and_backtracks_block() {
        // movz x1,#1 ; adds x2,x1,#1 ; br x2
        let im = img(&[0xD280_0021, 0x9100_0422, 0xD61F_0040]);
        let sites = br_sites(&im, DetectOptions::default());
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].br, 0x1008);
        assert_eq!(sites[0].block_start, 0x1000);
    }

    #[test]
    fn block_boundary_stops_backtrack() {
        // nop ; ret ; movz x1,#1 ; br x1  → 块起点应停在 ret 之后
        let im = img(&[0xD503_201F, 0xD65F_03C0, 0xD280_0021, 0xD61F_0020]);
        let sites = br_sites(&im, DetectOptions::default());
        assert_eq!(sites[0].br, 0x100c);
        assert_eq!(sites[0].block_start, 0x1008);
    }

    #[test]
    fn function_start_from_stp() {
        // stp x29,x30,[sp,#-16]! ; nop ; br x1
        let im = img(&[0xA9BF_7BFD, 0xD503_201F, 0xD61F_0020]);
        let sites = br_sites(&im, DetectOptions::default());
        assert_eq!(sites[0].func_start, Some(0x1000));
    }
}
