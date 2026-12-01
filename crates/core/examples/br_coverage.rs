use std::collections::BTreeSet;
use obscuravm_core::flow::{br_sites, iter_words, DetectOptions, ScanOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::{decode, Family};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let sites = br_sites(&img, DetectOptions::default());
    let set: BTreeSet<u64> = sites.iter().map(|s| s.br).collect();

    let mut all_br: BTreeSet<u64> = BTreeSet::new();
    for (va, w) in iter_words(&img, ScanOptions::default()) {
        if decode(w, va).family == Family::Br {
            all_br.insert(va.0);
        }
    }
    let missing: Vec<u64> = all_br.iter().copied().filter(|a| !set.contains(a)).collect();
    println!("全段 BR 指令={}  站点集={}  漏掉={}", all_br.len(), set.len(), missing.len());
    println!("漏掉的示例: {:x?}", &missing[..missing.len().min(6)]);
    for probe in [0x76d70u64, 0x543d0] {
        println!("  {probe:x}: BR={} 在站点集={}", all_br.contains(&probe), set.contains(&probe));
    }
    let _ = VAddr(0);
}
