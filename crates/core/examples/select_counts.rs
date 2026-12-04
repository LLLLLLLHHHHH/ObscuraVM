//! 入口选择对拍：先把 BR 站点解出来，再让可达性跟随这些间接跳转。
//!
//! 用法：`select_counts <elf>`

use std::collections::{BTreeMap, BTreeSet};

use obscuravm_core::flow::{
    br_sites, scan, select_entries, BlockBuilder, DetectOptions, ScanOptions, PRECISE,
};
use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::{run, Budget};

const LADDER: [(u32, bool); 2] = [(64, false), (150, true)];

fn main() {
    let path = std::env::args().nth(1).expect("usage: select_counts <elf>");
    let img = ElfImage::open(&path).expect("open");

    let scanned = scan(&img, PRECISE, ScanOptions::default(), None).expect("scan");
    let sites = br_sites(&img, DetectOptions::default());

    let mut resolved: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for (max_steps, use_func) in LADDER {
        for site in &sites {
            if resolved.contains_key(&site.br) {
                continue;
            }
            let entry = if use_func {
                match site.func_start {
                    Some(f) => f,
                    None => continue,
                }
            } else {
                site.block_start
            };
            let out = run(&img, entry, Budget { max_steps, ..Default::default() });
            if let Some(t) = out.candidates(site.br) {
                resolved.insert(site.br, t.clone());
            }
        }
    }

    let br_targets: BTreeMap<u64, Vec<u64>> = resolved
        .iter()
        .map(|(k, v)| (*k, v.iter().copied().collect()))
        .collect();

    let mut bb = BlockBuilder::new(&img, scanned.prologues.iter().copied());
    // 实验：不回填 br_targets（备份的选择阶段可能也没有它们）
    let sel = select_entries(&mut bb, &scanned.prologues, &scanned.call_targets);

    println!("prologues        : {}", sel.prologues);
    println!("called           : {}", sel.called);
    println!("reached insns    : {}", sel.reached);
    println!("candidates       : {}", sel.entries.len());
    println!("skipped unreacted: {}", sel.skipped_unreached);
}
