//! 诊断：打印 unsplit 里每个"重建失败"的函数及其原因。

use obscuravm_core::flow::{collect, is_plt_block, scan, select_entries, BlockBuilder, ScanOptions, PRECISE};
use obscuravm_core::image::ElfImage;
use obscuravm_core::rewrite::emit::compute_cave;
use obscuravm_core::rewrite::relocate::{align_up, build_function};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let scanned = scan(&img, PRECISE, ScanOptions::default(), None).unwrap();
    let mut bb = BlockBuilder::new(&img, scanned.prologues.iter().copied());
    let sel = select_entries(&mut bb, &scanned.prologues, &scanned.call_targets);
    let (cave_base, _) = compute_cave(&img);

    let mut cursor = cave_base;
    let mut fails = 0;
    let mut reasons: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for entry in &sel.entries {
        let Some(blk) = bb.block(*entry, 1024) else { continue };
        if is_plt_block(&blk) { continue }
        let c = collect(&mut bb, *entry, &scanned.prologues, 8000);
        let mut outcome = build_function(&img, &mut bb, &c, cursor, true, false);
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
                if n >= 8 && n <= 20000 { cursor = align_up(b.end(), 0x10) }
            }
            Err(problems) => {
                fails += 1;
                for (k, at) in &problems {
                    *reasons.entry(format!("{k}")).or_default() += 1;
                    println!("{entry:#x}  {k} @ {at:#x}");
                }
            }
        }
    }
    println!("候选 {}  失败 {fails}", sel.entries.len());
    for (k, v) in reasons { println!("  {k:<20} {v}"); }
}
