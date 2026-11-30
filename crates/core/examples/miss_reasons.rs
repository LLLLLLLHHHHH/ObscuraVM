//! 统计"漏掉的站点"卡在什么原因上。
//!
//! 用法：`miss_reasons <elf> [budget]`，输出各停止原因的次数（按次数降序）。

use std::collections::BTreeMap;

use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::{run, Budget, StopReason};

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().expect("usage: miss_reasons <elf> [budget]");
    let budget: u32 = args.next().map(|s| s.parse().unwrap()).unwrap_or(64);

    let img = ElfImage::open(&path).expect("open failed");
    let sites = br_sites(&img, DetectOptions::default());

    let mut hist: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut missed = 0usize;
    for site in &sites {
        let out = run(
            &img,
            site.block_start,
            Budget {
                max_steps: budget,
                ..Default::default()
            },
        );
        if out.target_of(site.br).is_some() {
            continue;
        }
        missed += 1;
        let reason = match out.stops.last() {
            Some((_, StopReason::IndirectUnknown)) => "indirect_unknown",
            Some((_, StopReason::Return)) => "return",
            Some((_, StopReason::Unsupported)) => "unsupported",
            Some((_, StopReason::Undecodable)) => "undecodable",
            Some((_, StopReason::Loop)) => "loop",
            Some((_, StopReason::InvalidTarget)) => "invalid_target",
            None if out.exhausted => "budget",
            None => "no_stop",
        };
        *hist.entry(reason).or_default() += 1;
    }

    println!("missed: {missed}");
    let mut rows: Vec<_> = hist.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1));
    for (reason, n) in rows {
        println!("  {reason:<18} {n}");
    }
}
