//! 语料级对拍：新引擎解出的 `BR` 目标必须与备份实现的补丁报告一致。
//!
//! 需要两个外部输入（都不入库）：
//!   `OBSCURAVM_FIXTURE` —— 被分析的镜像
//!   `OBSCURAVM_GOLDEN`  —— 备份实现写出的 patch-report.txt
//!
//! 断言的是**共享部分的目标一致率**，不是覆盖率：覆盖率是能力问题，一致率是正确性问题。

use std::collections::{BTreeMap, BTreeSet};

use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::{run, Budget};

/// 阶梯：先块起点（小预算），再从函数起点（大预算）。
const LADDER: [(u32, bool); 2] = [(64, false), (150, true)];

fn parse_golden(text: &str) -> BTreeMap<u64, u64> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("[PATCH] 0x") else {
            continue;
        };
        let Some((a, rest)) = rest.split_once(" ---> 0x") else {
            continue;
        };
        let Some((b, _)) = rest.split_once(' ') else {
            continue;
        };
        if let (Ok(a), Ok(b)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) {
            out.insert(a, b);
        }
    }
    out
}

#[test]
fn shared_targets_match_backup() {
    let (Ok(fixture), Ok(golden)) = (
        std::env::var("OBSCURAVM_FIXTURE"),
        std::env::var("OBSCURAVM_GOLDEN"),
    ) else {
        return;
    };
    if !std::path::Path::new(&fixture).exists() || !std::path::Path::new(&golden).exists() {
        return;
    }

    let img = ElfImage::open(&fixture).expect("open fixture");
    let oracle = parse_golden(&std::fs::read_to_string(&golden).expect("read golden"));
    let sites = br_sites(&img, DetectOptions::default());

    let mut resolved: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for (max_steps, use_func) in LADDER {
        for site in &sites {
            if resolved.contains_key(&site.br) || !oracle.contains_key(&site.br) {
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
            let out = run(
                &img,
                entry,
                Budget {
                    max_steps,
                    ..Default::default()
                },
            );
            if let Some(targets) = out.target_of(site.br) {
                resolved.insert(site.br, targets.clone());
            }
        }
    }

    let mut hit = 0usize;
    let mut wrong = Vec::new();
    for (br, targets) in &resolved {
        match oracle.get(br) {
            Some(&want) if targets.contains(&want) => hit += 1,
            Some(&want) => wrong.push((*br, targets.clone(), want)),
            None => {}
        }
    }
    let total = hit + wrong.len();
    assert!(total > 0, "no overlap with golden");
    let ratio = hit as f64 / total as f64;
    assert!(
        ratio >= 0.999,
        "target agreement {hit}/{total} = {ratio:.5}; first wrong: {:?}",
        &wrong[..wrong.len().min(5)]
    );
}
