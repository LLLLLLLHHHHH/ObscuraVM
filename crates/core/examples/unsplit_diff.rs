//! 搬块产物与快照的逐字节差异分析：确认改动是否只落在"字面量岛 / 搬家代码"区域。
//!
//! 用法：`unsplit_diff <fixture.so> <golden_unsplit.so>`
//! 环境可用 OBSCURAVM_FIXTURE / OBSCURAVM_UNSPLIT_GOLDEN 代替参数。

use obscuravm_core::flow::{collect, is_plt_block, scan, select_entries, BlockBuilder, ScanOptions, PRECISE};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::{decode, Family};
use obscuravm_core::rewrite::emit::{compute_cave, emit, DEFAULT_REUSE_ORDER};
use obscuravm_core::rewrite::relocate::{align_up, build_function, Built};

const MIN_INSNS: usize = 8;
const MAX_INSNS: usize = 20000;

fn build_all(img: &ElfImage) -> Vec<u8> {
    let scanned = scan(img, PRECISE, ScanOptions::default(), None).expect("scan");
    let mut bb = BlockBuilder::new(img, scanned.prologues.iter().copied());
    let sel = select_entries(&mut bb, &scanned.prologues, &scanned.call_targets);
    let (cave_base, _) = compute_cave(img);
    let mut results: Vec<Built> = Vec::new();
    let mut cursor = cave_base;
    for entry in &sel.entries {
        let Some(blk) = bb.block(*entry, 1024) else { continue };
        if is_plt_block(&blk) {
            continue;
        }
        let c = collect(&mut bb, *entry, &scanned.prologues, 8000);
        let mut outcome = build_function(img, &mut bb, &c, cursor, true, false);
        if let Err(problems) = &outcome {
            if problems.iter().any(|(k, _)| k == "cond_range") {
                let c2 = collect(&mut bb, *entry, &scanned.prologues, 8000);
                if let Ok(alt) = build_function(img, &mut bb, &c2, cursor, true, true) {
                    outcome = Ok(alt);
                }
            }
        }
        if let Ok(b) = outcome {
            let n = b.addr_map.len();
            if n < MIN_INSNS || n > MAX_INSNS {
                continue;
            }
            cursor = align_up(b.end(), 0x10);
            results.push(b);
        }
    }
    emit(img, &results, &DEFAULT_REUSE_ORDER).expect("emit").data
}

fn main() {
    let mut a = std::env::args().skip(1);
    let fixture = a.next().or_else(|| std::env::var("OBSCURAVM_FIXTURE").ok()).expect("fixture");
    let golden = a.next().or_else(|| std::env::var("OBSCURAVM_UNSPLIT_GOLDEN").ok()).expect("golden");

    let img = ElfImage::open(&fixture).expect("open fixture");
    let orig_len = std::fs::metadata(&fixture).expect("stat fixture").len() as usize;
    let ours = build_all(&img);
    let theirs = std::fs::read(&golden).expect("read golden");

    println!("orig_file_len : {orig_len}");
    println!("ours/golden   : {} / {}", ours.len(), theirs.len());

    // 收集差异字节偏移，合并成连续区段
    let n = ours.len().min(theirs.len());
    let mut runs: Vec<(usize, usize)> = Vec::new(); // (start, len)
    let mut i = 0usize;
    while i < n {
        if ours[i] != theirs[i] {
            let s = i;
            while i < n && ours[i] != theirs[i] {
                i += 1;
            }
            runs.push((s, i - s));
        } else {
            i += 1;
        }
    }
    let total: usize = runs.iter().map(|(_, l)| l).sum();
    let below = runs.iter().filter(|(s, _)| *s < orig_len).count();
    let below_bytes: usize = runs.iter().filter(|(s, _)| *s < orig_len).map(|(_, l)| l).sum();
    println!("diff runs     : {} ({} bytes)", runs.len(), total);
    println!("  < orig_len  : {below} runs ({below_bytes} bytes)  <-- 原文件区，期望为 0");
    println!("  >= orig_len : {} runs ({} bytes)  <-- 追加区(cave/岛)", runs.len() - below, total - below_bytes);

    // 对每个落在 cave 的 4 字节对齐差异，尝试按指令解码，分类是不是 ldr-literal / adrp 的重编码
    // cave 的 vaddr == file offset（新段 p_offset==p_vaddr 对齐），这里用 golden 的字节判断族。
    let mut kinds: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for &(s, l) in &runs {
        let mut off = s;
        let end = s + l;
        while off + 4 <= end {
            if off % 4 == 0 {
                let w_new = u32::from_le_bytes([ours[off], ours[off + 1], ours[off + 2], ours[off + 3]]);
                let w_old = u32::from_le_bytes([theirs[off], theirs[off + 1], theirs[off + 2], theirs[off + 3]]);
                let fam_new = decode(w_new, VAddr(off as u64)).family;
                let fam_old = decode(w_old, VAddr(off as u64)).family;
                let key = match (fam_old, fam_new) {
                    (Family::LdrLiteral, Family::LdrLiteral) => "ldr-literal reencode",
                    (Family::Adrp, Family::Adrp) => "adrp reencode",
                    (Family::Adr, _) | (_, Family::Adr) => "adr",
                    _ => "data/island-bytes",
                };
                *kinds.entry(key).or_default() += 1;
            }
            off += 4;
        }
    }
    println!("--- 4B-aligned changed words by kind ---");
    for (k, c) in &kinds {
        println!("  {k:<22}: {c}");
    }

    // 打印前若干差异区段，附 golden/ours 的头 8 字节，便于人工核对
    println!("--- first diff runs ---");
    for (s, l) in runs.iter().take(12) {
        let take = (*l).min(16);
        let a: Vec<String> = theirs[*s..*s + take].iter().map(|b| format!("{b:02x}")).collect();
        let b: Vec<String> = ours[*s..*s + take].iter().map(|b| format!("{b:02x}")).collect();
        println!("  @{s:#x} len={l:<4} old=[{}] new=[{}]", a.join(" "), b.join(" "));
    }
}
