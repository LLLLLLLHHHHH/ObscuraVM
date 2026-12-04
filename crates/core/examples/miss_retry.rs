use std::collections::{BTreeMap, BTreeSet};

use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::{run, Budget};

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
        if let (Ok(b), Ok(t)) = (u64::from_str_radix(br,16), u64::from_str_radix(tgt,16)) { oracle.insert(b,t); }
    }
    let sites = br_sites(&img, DetectOptions::default());
    let mut resolved: BTreeSet<u64> = BTreeSet::new();
    for (steps, use_func) in [(64u32,false),(150,true)] {
        for s in &sites {
            if resolved.contains(&s.br) { continue; }
            let entry = if use_func { match s.func_start { Some(f)=>f, None=>continue } } else { s.block_start };
            let out = run(&img, entry, Budget{max_steps: steps, ..Default::default()});
            if out.candidates(s.br).is_some() { resolved.insert(s.br); }
        }
    }
    let missed: Vec<u64> = oracle.keys().copied().filter(|b| !resolved.contains(b)).collect();
    println!("missed now: {}", missed.len());

    // 加大预算 + 更多路径再试
    let mut extra = 0usize;
    for br in &missed {
        let Some(site) = sites.iter().find(|s| s.br == *br) else { continue };
        let mut fixed = false;
        for (steps, states) in [(400u32, 64u32), (1500, 256)] {
            for entry in [Some(site.block_start), site.func_start].into_iter().flatten() {
                let out = run(&img, entry, Budget{max_steps: steps, max_states: states});
                if out.candidates(*br).is_some() { fixed = true; break; }
            }
            if fixed { break; }
        }
        if fixed { extra += 1; }
    }
    println!("recoverable with bigger budget: {extra}");
}
