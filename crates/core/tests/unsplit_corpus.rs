//! 语料级自回归：搬块重建的产物必须与**已核验的快照逐字节相同**。
//!
//! 需要两个外部输入（都不入库）：
//!   `OBSCURAVM_FIXTURE` —— 被分析的镜像
//!   `OBSCURAVM_UNSPLIT_GOLDEN` —— 本引擎产出、经静态核验的搬块快照
//!
//! 快照是本引擎自己的输出，不是备份实现的产物（两者本就不同字节）。它冻结的是
//! 一份**已核验正确**的输出：对齐、编码、字面量岛（按真实宽度整段搬运）、
//! adrp 绝对页基址、落盘、程序头复用，任何一处回归都会让字节不同。
//! 刻意改进输出时（如本次修掉 adrp 自页错编码与 8 字节字面量截断），
//! 先静态核验差异只落在预期区域，再用新输出刷新这份快照。

use obscuravm_core::flow::{collect, is_plt_block, scan, select_entries, BlockBuilder, ScanOptions, PRECISE};
use obscuravm_core::image::ElfImage;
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

#[test]
fn unsplit_matches_snapshot_bytes() {
    let (Ok(fixture), Ok(golden)) = (
        std::env::var("OBSCURAVM_FIXTURE"),
        std::env::var("OBSCURAVM_UNSPLIT_GOLDEN"),
    ) else {
        return;
    };
    if !std::path::Path::new(&fixture).exists() || !std::path::Path::new(&golden).exists() {
        return;
    }

    let img = ElfImage::open(&fixture).expect("open fixture");
    let ours = build_all(&img);
    let theirs = std::fs::read(&golden).expect("read golden");

    assert_eq!(ours.len(), theirs.len(), "size differs");
    let diff = ours.iter().zip(&theirs).filter(|(a, b)| a != b).count();
    assert_eq!(diff, 0, "{diff} bytes differ");
}
