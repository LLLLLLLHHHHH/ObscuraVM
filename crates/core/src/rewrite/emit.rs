//! 落盘：把布局结果拼成新的 `.so`。
//!
//! 三个坑，都是原作者踩过的：
//!
//! 1. **文件必须覆盖到新段末尾所在页**，否则 mmap 最后一页会 SIGBUS；
//! 2. **新段的 `p_vaddr ≡ p_offset (mod p_align)`** 不能破；
//! 3. 入口改写 `B 新入口` 必须 4 字节对齐且在 ±128MB 内，否则拒绝该入口而不是硬写。
//!
//! 复用顺序是参数：默认 `RELRO → NOTE → EH_FRAME`（与备份一致），
//! 传 `NOTE` 优先则是更保守的策略（保住 RELRO 保护）。

use crate::diag::{Refusal, Result};
use crate::image::{ElfImage, VAddr};
use crate::isa::{encode_to, Family, B_OPCODE};
use crate::rewrite::relocate::{align_up, Built};

pub const PT_LOAD: u32 = 1;
pub const PT_NOTE: u32 = 4;
pub const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;

/// 默认复用顺序：与备份实现一致（先牺牲 RELRO）。
pub const DEFAULT_REUSE_ORDER: [u32; 3] = [PT_GNU_RELRO, PT_NOTE, PT_GNU_EH_FRAME];
/// 保守顺序：优先牺牲 build-id（NOTE），保住 RELRO。
pub const RELRO_SAFE_REUSE_ORDER: [u32; 3] = [PT_NOTE, PT_GNU_EH_FRAME, PT_GNU_RELRO];

#[derive(Clone, Debug)]
pub struct EmitResult {
    pub data: Vec<u8>,
    pub cave_vaddr: u64,
    pub cave_file: u64,
    pub cave_size: u64,
    pub phdr_index: usize,
    pub phdr_type: u32,
    pub patched_entries: usize,
}

/// 新段放在哪：虚拟地址接在所有 PT_LOAD 之后，文件偏移接在文件末尾之后。
pub fn compute_cave(img: &ElfImage) -> (u64, u64) {
    let max_end = img
        .segments
        .iter()
        .filter(|s| s.kind == crate::image::SegKind::Load)
        .map(|s| s.vaddr.0 + s.memsz)
        .max()
        .unwrap_or(0);
    (align_up(max_end, 0x1000), align_up(img.bytes().len() as u64, 0x1000))
}

fn build_blob(results: &[Built], cave_base: u64) -> Vec<u8> {
    let mut blob: Vec<u8> = Vec::new();
    for r in results {
        let at = (r.cave_base - cave_base) as usize;
        if blob.len() < at {
            blob.resize(at, 0);
        }
        blob.extend_from_slice(&r.code);
        let at = (r.island_base - cave_base) as usize;
        if blob.len() < at {
            blob.resize(at, 0);
        }
        blob.extend_from_slice(&r.island_blob);
    }
    blob
}

/// 程序头表在文件中的偏移与条目大小。
fn phdr_table(img: &ElfImage) -> (usize, usize, usize) {
    let b = img.bytes();
    let phoff = u64::from_le_bytes(b[0x20..0x28].try_into().unwrap()) as usize;
    let phentsize = u16::from_le_bytes(b[0x36..0x38].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(b[0x38..0x3a].try_into().unwrap()) as usize;
    (phoff, phentsize, phnum)
}

/// 按顺序找出第一个可复用的程序头下标。
pub fn pick_phdr(img: &ElfImage, order: &[u32]) -> Option<(usize, u32)> {
    let (phoff, phentsize, phnum) = phdr_table(img);
    for wanted in order {
        for i in 0..phnum {
            let at = phoff + i * phentsize;
            let ty = u32::from_le_bytes(img.bytes()[at..at + 4].try_into().unwrap());
            if ty == *wanted {
                return Some((i, ty));
            }
        }
    }
    None
}

/// 拼装新镜像。
pub fn emit(img: &ElfImage, results: &[Built], reuse_order: &[u32]) -> Result<EmitResult> {
    if results.is_empty() {
        return Err(Refusal::NotEncodable { family: Family::Other });
    }
    let (cave_base, cave_file) = compute_cave(img);
    let blob = build_blob(results, cave_base);
    let seg_size = align_up(blob.len() as u64, 0x10);

    let mut out = img.bytes().to_vec();
    if (out.len() as u64) < cave_file {
        out.resize(cave_file as usize, 0);
    }
    out.extend_from_slice(&blob);
    if (out.len() as u64) < cave_file + seg_size {
        out.resize((cave_file + seg_size) as usize, 0);
    }
    let page_end = align_up(out.len() as u64, 0x1000);
    if (out.len() as u64) < page_end {
        out.resize(page_end as usize, 0);
    }

    // 入口改写
    let mut patched = 0usize;
    for r in results {
        let Some(off) = img.vaddr_to_offset(VAddr(r.entry)) else {
            continue;
        };
        let Ok(w) = encode_to(B_OPCODE, Family::B, VAddr(r.entry), VAddr(r.new_entry())) else {
            continue;
        };
        let off = off as usize;
        out[off..off + 4].copy_from_slice(&w.to_le_bytes());
        patched += 1;
    }

    // 复用程序头
    let Some((index, ptype)) = pick_phdr(img, reuse_order) else {
        return Err(Refusal::BadProgramHeader);
    };
    let (phoff, phentsize, _) = phdr_table(img);
    let at = phoff + index * phentsize;
    out[at..at + 4].copy_from_slice(&PT_LOAD.to_le_bytes()); // p_type
    out[at + 4..at + 8].copy_from_slice(&5u32.to_le_bytes()); // p_flags = R|X
    out[at + 8..at + 16].copy_from_slice(&cave_file.to_le_bytes()); // p_offset
    out[at + 16..at + 24].copy_from_slice(&cave_base.to_le_bytes()); // p_vaddr
    out[at + 24..at + 32].copy_from_slice(&cave_base.to_le_bytes()); // p_paddr
    out[at + 32..at + 40].copy_from_slice(&seg_size.to_le_bytes()); // p_filesz
    out[at + 40..at + 48].copy_from_slice(&seg_size.to_le_bytes()); // p_memsz
    out[at + 48..at + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    Ok(EmitResult {
        data: out,
        cave_vaddr: cave_base,
        cave_file,
        cave_size: seg_size,
        phdr_index: index,
        phdr_type: ptype,
        patched_entries: patched,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_helpers() {
        assert_eq!(align_up(0x1001, 0x1000), 0x2000);
        assert_eq!(align_up(0x1000, 0x1000), 0x1000);
    }
}
