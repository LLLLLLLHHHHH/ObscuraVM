use std::collections::BTreeMap;

use obscuravm_core::flow::{br_sites, BrSite, DetectOptions};
use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::{run, Budget, StopReason};

fn main() {
    let path = std::env::args().nth(1).expect("usage: resolve_corpus <elf>");
    let img = ElfImage::open(&path).expect("open failed");
    let sites = br_sites(&img, DetectOptions::default());

    let mut resolved: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut pending: Vec<&BrSite> = sites.iter().collect();

    // 常规阶梯
    for (max_steps, use_func) in [(64u32, false), (150, true)] {
        let mut still: Vec<&BrSite> = Vec::new();
        for site in pending {
            let entry = if use_func {
                match site.func_start { Some(f) => f, None => { still.push(site); continue } }
            } else { site.block_start };
            let out = run(&img, entry, Budget { max_steps, ..Default::default() });
            match out.candidates(site.br) {
                Some(t) => { resolved.insert(site.br, t.iter().copied().collect()); }
                None => still.push(site),
            }
        }
        pending = still;
    }

    // 深度重试：只对"走到 RET"或"预算耗尽"的站点——这类是路径搜索问题，不是数据依赖
    let mut deep_candidates: Vec<&BrSite> = Vec::new();
    for site in &pending {
        let entry = site.func_start.unwrap_or(site.block_start);
        let out = run(&img, entry, Budget { max_steps: 150, ..Default::default() });
        let ret = matches!(out.stops.last(), Some((_, StopReason::Return)));
        if ret || out.is_truncated() {
            deep_candidates.push(site);
        }
    }
    let deep_total = deep_candidates.len();
    for site in deep_candidates {
        for entry in [site.block_start, site.func_start.unwrap_or(site.block_start)] {
            let out = run(&img, entry, Budget { max_steps: 400, max_states: 64 });
            if let Some(t) = out.candidates(site.br) {
                resolved.insert(site.br, t.iter().copied().collect());
                break;
            }
        }
    }

    for (br, targets) in &resolved {
        let rendered: Vec<String> = targets.iter().map(|t| format!("{t:x}")).collect();
        println!("{br:x}\t{}", rendered.join(","));
    }
    eprintln!("br sites: {}  resolved: {}  unresolved: {}  deep-retried: {}",
        sites.len(), resolved.len(), sites.len() - resolved.len(), deep_total);
}
