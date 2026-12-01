use std::collections::BTreeSet;
use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::{run, Budget};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let img = ElfImage::open(&args[1]).unwrap();
    let ours = std::fs::read_to_string(&args[2]).unwrap();
    let ours_set: BTreeSet<u64> = ours.lines()
        .filter_map(|l| l.split('\t').next().and_then(|s| u64::from_str_radix(s, 16).ok())).collect();

    let sites = br_sites(&img, DetectOptions::default());
    let gap: Vec<_> = sites.iter().filter(|s| !ours_set.contains(&s.br)).collect();
    println!("缺口站点 {} 个，逐个跑深度阶梯（200 步 / 16 状态）", gap.len());

    let mut gained = 0;
    for s in &gap {
        for (steps, use_func, states) in [(200u32, false, 16u32), (200, true, 16)] {
            let entry = if use_func { match s.func_start { Some(f) => f, None => continue } } else { s.block_start };
            let o = run(&img, entry, Budget { max_steps: steps, max_states: states });
            if let Some(ts) = o.target_of(s.br) {
                if ts.len() == 1 { gained += 1; println!("  {:#x} -> {:#x}", s.br, ts.iter().next().unwrap()); }
                break;
            }
        }
    }
    println!("深度阶梯额外解出（单目标）: {gained}");
}
