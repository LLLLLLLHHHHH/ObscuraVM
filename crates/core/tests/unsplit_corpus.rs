//! 语料级对拍：搬块重建的产物必须与备份实现**逐字节相同**。
//!
//! 需要两个外部输入（都不入库）：
//!   `OBSCURAVM_FIXTURE` —— 被分析的镜像
//!   `OBSCURAVM_UNSPLIT_GOLDEN` —— 备份实现产出的搬块镜像
//!
//! 这条断言是整条搬块链路的最终门禁：布局、编码、字面量岛、落盘、程序头复用，
//! 任何一处错都会让字节不同。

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
fn unsplit_matches_backup_bytes() {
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
