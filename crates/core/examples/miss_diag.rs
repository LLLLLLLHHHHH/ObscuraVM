use std::collections::{BTreeMap, BTreeSet};

use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::decode;
use obscuravm_core::solve::{run, Budget};

/// 深度阶梯：与 CLI 的 --deep 一致
const LADDER: [(u32, bool, u32); 4] = [(64, false, 8), (150, true, 8), (400, false, 64), (400, true, 64)];

fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().unwrap();
    let report = a.next().unwrap();
    let img = ElfImage::open(&path).unwrap();

    let mut oracle: BTreeMap<u64, u64> = BTreeMap::new();
    for line in std::fs::read_to_string(&report).unwrap().lines() {
        let Some(rest) = line.strip_prefix("[PATCH] 0x") else { continue };
        let Some((br, rest)) = rest.split_once(" ---> 0x") else { continue };
        let Some((tgt, _)) = rest.split_once(' ') else { continue };
        if let (Ok(b), Ok(t)) = (u64::from_str_radix(br, 16), u64::from_str_radix(tgt, 16)) {
            oracle.insert(b, t);
        }
    }

    let sites = br_sites(&img, DetectOptions::default());
    let mut resolved: BTreeSet<u64> = BTreeSet::new();
    for (steps, use_func, states) in LADDER {
        for s in &sites {
            if resolved.contains(&s.br) { continue; }
            let entry = if use_func { match s.func_start { Some(f) => f, None => continue } } else { s.block_start };
            let out = run(&img, entry, Budget { max_steps: steps, max_states: states });
            if out.candidates(s.br).is_some() { resolved.insert(s.br); }
        }
    }

    let missed: Vec<u64> = oracle.keys().copied().filter(|b| !resolved.contains(b)).collect();
    println!("missed (deep): {}", missed.len());

    for br in &missed {
        let Some(site) = sites.iter().find(|s| s.br == *br) else { continue };
        let entry = site.func_start.unwrap_or(site.block_start);
        let out = run(&img, entry, Budget { max_steps: 400, max_states: 64 });
        let (reason, at) = match out.stops.last() {
            Some((at, r)) => (format!("{r:?}"), *at),
            None => (if out.is_truncated() { "budget".to_string() } else { "no_stop".to_string() }, *br),
        };
        let word = img.read(VAddr(at), 4).map(|b| u32::from_le_bytes([b[0],b[1],b[2],b[3]])).unwrap_or(0);
        let fam = decode(word, VAddr(at)).family;
        println!("  br={br:x} -> gold={:x}  stop@{at:x} {word:#010x} {fam:?} {reason}", oracle[br]);
    }
}
