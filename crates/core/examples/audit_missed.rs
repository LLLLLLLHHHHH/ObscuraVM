//! 审计导出：把"备份解出、我们没解出"的站点逐个摊开。
//!
//! 用法：`audit_missed <elf> <patch-report.txt> <out.md>`

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use obscuravm_core::flow::{br_sites, BlockBuilder, DetectOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::decode;
use obscuravm_core::solve::{run, Budget};

const LADDER: [(u32, bool, u32); 4] = [
    (64, false, 8),
    (150, true, 8),
    (400, false, 64),
    (400, true, 64),
];

fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().expect("elf");
    let report = a.next().expect("patch-report");
    let out_path = a.next().expect("out.md");

    let img = ElfImage::open(&path).expect("open");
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
            if resolved.contains(&s.br) {
                continue;
            }
            let entry = if use_func {
                match s.func_start { Some(f) => f, None => continue }
            } else {
                s.block_start
            };
            let out = run(&img, entry, Budget { max_steps: steps, max_states: states });
            if out.candidates(s.br).is_some() {
                resolved.insert(s.br);
            }
        }
    }

    let missed: Vec<u64> = oracle
        .keys()
        .copied()
        .filter(|b| !resolved.contains(b))
        .collect();

    let mut md = String::new();
    let _ = writeln!(md, "# 未解出的间接跳转站点\n");
    let _ = writeln!(md, "共 {} 个（备份解出、我们没有）。\n", missed.len());

    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for br in &missed {
        let Some(site) = sites.iter().find(|s| s.br == *br) else { continue };
        let entry = site.func_start.unwrap_or(site.block_start);
        let out = run(&img, entry, Budget { max_steps: 400, max_states: 64 });
        let (reason, at) = match out.stops.last() {
            Some((at, r)) => (format!("{r:?}"), *at),
            None => (
                if out.is_truncated() { "Budget".to_string() } else { "NoStop".to_string() },
                *br,
            ),
        };
        *kinds.entry(reason.clone()).or_default() += 1;

        // BR 用的是哪个寄存器，以及它是否已知
        let br_word = img
            .read(VAddr(*br), 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .unwrap_or(0);
        let rn = (br_word >> 5) & 0x1F;

        let _ = writeln!(
            md,
            "## br={br:#x} → 备份 {:#x}\n\n- 块起点 {:#x}，函数起点 {:?}\n- 停止 {reason} @ {at:#x}，BR 用 `x{rn}`\n",
            oracle[br], site.block_start, site.func_start
        );

        // BR 前 12 条指令
        let _ = writeln!(md, "```");
        let start = site.block_start;
        let mut cur = start;
        let mut shown = 0;
        while cur <= *br && shown < 16 {
            if let Some(b) = img.read(VAddr(cur), 4) {
                let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let ins = decode(w, VAddr(cur));
                let mark = if cur == *br { " <<< BR" } else { "" };
                let _ = writeln!(md, "{cur:#x}: {w:#010x} {:?}{mark}", ins.family);
            }
            cur += 4;
            shown += 1;
        }
        let _ = writeln!(md, "```\n");
    }

    std::fs::write(&out_path, md).unwrap();
    println!("missed={} → {out_path}", missed.len());
    for (k, v) in kinds {
        println!("  {k:<18} {v}");
    }
}
