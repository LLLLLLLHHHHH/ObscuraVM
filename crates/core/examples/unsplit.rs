//! 端到端搬块重建：入口选择 → 批量过滤 → 逐函数布局 → 拼装落盘。
//!
//! 用法：`unsplit <in.so> <out.so>`

use obscuravm_core::flow::{collect, is_plt_block, scan, select_entries, BlockBuilder, ScanOptions, PRECISE};
use obscuravm_core::image::ElfImage;
use obscuravm_core::rewrite::emit::{compute_cave, emit, DEFAULT_REUSE_ORDER};
use obscuravm_core::rewrite::relocate::{build_function, Built};

/// 与备份一致的过滤阈值：少于 8 条指令的函数不搬。
const MIN_INSNS: usize = 8;
const MAX_INSNS: usize = 20000;

fn main() {
    let mut a = std::env::args().skip(1);
    let src = a.next().expect("src");
    let out_path = a.next().expect("out");

    let img = ElfImage::open(&src).unwrap();
    let scanned = scan(&img, PRECISE, ScanOptions::default(), None).unwrap();
    let mut bb = BlockBuilder::new(&img, scanned.prologues.iter().copied());
    let sel = select_entries(&mut bb, &scanned.prologues, &scanned.call_targets);

    let (cave_base, _file) = compute_cave(&img);
    let mut results: Vec<Built> = Vec::new();
    let mut cursor = cave_base;
    let (mut small, mut plt, mut failed) = (0usize, 0usize, 0usize);

    for entry in &sel.entries {
        let Some(blk) = bb.block(*entry, 1024) else { continue };
        if is_plt_block(&blk) {
            plt += 1;
            continue;
        }
        let c = collect(&mut bb, *entry, &scanned.prologues, 8000);
        let mut outcome = build_function(&img, &mut bb, &c, cursor, true, false);
        // 条件越界时改用「宽模式」重试一次：两个出口都走 B
        if let Err(problems) = &outcome {
            if problems.iter().any(|(k, _)| k == "cond_range") {
                let c2 = collect(&mut bb, *entry, &scanned.prologues, 8000);
                if let Ok(alt) = build_function(&img, &mut bb, &c2, cursor, true, true) {
                    outcome = Ok(alt);
                }
            }
        }
        match outcome {
            Ok(b) => {
                let n = b.addr_map.len();
                if n < MIN_INSNS {
                    small += 1;
                    continue;
                }
                if n > MAX_INSNS {
                    continue;
                }
                cursor = obscuravm_core::rewrite::relocate::align_up(b.end(), 0x10);
                results.push(b);
            }
            Err(_) => failed += 1,
        }
    }

    let mut lines = String::new();
    for r in &results {
        lines.push_str(&format!("{:x} {:x} {:x}\n", r.entry, r.new_entry(), r.code_end));
    }
    let _ = std::fs::write(format!("{out_path}.entries"), lines);

    let emitted = emit(&img, &results, &DEFAULT_REUSE_ORDER).expect("emit");
    std::fs::write(&out_path, &emitted.data).unwrap();
    println!(
        "candidates={} built={} small={} plt={} failed={} cave={:#x} size={:#x} patched={}",
        sel.entries.len(),
        results.len(),
        small,
        plt,
        failed,
        emitted.cave_vaddr,
        emitted.cave_size,
        emitted.patched_entries
    );
}
