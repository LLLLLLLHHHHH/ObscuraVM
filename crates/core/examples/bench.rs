//! 基准：解出数、与参考补丁报告的一致/冲突、耗时。
//!
//! ```text
//! cargo run --release --example bench -- <lib.so> [patch-report.txt] [--deep]
//! ```
//!
//! 每次改求解器都跑它：`resolved` 是能力，`conflict` 是正确性，两个数都要看。

use std::collections::BTreeMap;
use std::time::Instant;

use obscuravm_core::flow::resolve;
use obscuravm_core::image::ElfImage;

fn parse_golden(text: &str) -> BTreeMap<u64, u64> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("[PATCH] 0x") else { continue };
        let Some((a, rest)) = rest.split_once(" ---> 0x") else { continue };
        let Some((b, _)) = rest.split_once(' ') else { continue };
        if let (Ok(a), Ok(b)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) {
            out.insert(a, b);
        }
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let deep = args.iter().any(|a| a == "--deep");
    let paths: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let Some(lib) = paths.first() else {
        eprintln!("usage: bench <lib.so> [patch-report.txt] [--deep]");
        std::process::exit(2);
    };
    let img = ElfImage::open(lib).expect("open image");
    let golden = paths
        .get(1)
        .map(|p| parse_golden(&std::fs::read_to_string(p).expect("read golden")))
        .unwrap_or_default();

    let started = Instant::now();
    let (sites, resolved) = resolve(&img, deep);
    let elapsed = started.elapsed();

    let (mut agree, mut conflict, mut ours_only) = (0usize, 0usize, 0usize);
    let mut conflicts = Vec::new();
    for (br, target) in &resolved {
        match golden.get(br) {
            Some(want) if want == target => agree += 1,
            Some(want) => {
                conflict += 1;
                conflicts.push((*br, *target, *want));
            }
            None => ours_only += 1,
        }
    }
    let golden_only = golden.keys().filter(|k| !resolved.contains_key(k)).count();

    println!("sites        : {}", sites.len());
    println!("resolved     : {}", resolved.len());
    println!("golden       : {}", golden.len());
    println!("  agree      : {agree}");
    println!("  conflict   : {conflict}");
    println!("  ours only  : {ours_only}");
    println!("  golden only: {golden_only}");
    println!("elapsed      : {:.1}s", elapsed.as_secs_f64());
    for (br, target, want) in conflicts.iter().take(20) {
        println!("  conflict at {br:#x}: ours {target:#x} golden {want:#x}");
    }
}
