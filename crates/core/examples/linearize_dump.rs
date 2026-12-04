//! 对每个候选入口做线性化，输出 `entry<TAB>blocks<TAB>insns`，用于与黄金数据比对。
//!
//! 用法：`linearize_dump <elf>`

use std::collections::{BTreeMap, BTreeSet};

use obscuravm_core::flow::{
    br_sites, collect, scan, select_entries, BlockBuilder, DetectOptions, ScanOptions, PRECISE,
};
use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::{run, Budget};

const LADDER: [(u32, bool); 2] = [(64, false), (150, true)];

fn main() {
    let path = std::env::args().nth(1).expect("usage: linearize_dump <elf>");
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
    bb.set_br_targets(br_targets);
    let sel = select_entries(&mut bb, &scanned.prologues, &scanned.call_targets);

    for entry in &sel.entries {
        let c = collect(&mut bb, *entry, &scanned.prologues, 8000);
        let insns: usize = c.blocks.iter().map(|b| b.insns.len()).sum();
        println!("{entry:x}\t{}\t{insns}", c.blocks.len());
    }
}
