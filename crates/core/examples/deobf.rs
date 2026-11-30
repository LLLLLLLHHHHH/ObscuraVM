//! 端到端：打开镜像 → 识别 BR 站点 → 阶梯求解 → 就地补丁 → 写出新镜像。
//!
//! 用法：`deobf <in.so> <out.so>`

use std::collections::{BTreeMap, BTreeSet};

use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::ElfImage;
use obscuravm_core::rewrite::{apply, plan};
use obscuravm_core::solve::{run, Budget};

/// 阶梯：先块起点（小预算），再从函数起点（大预算）。
const LADDER: [(u32, bool); 2] = [(64, false), (150, true)];

fn main() {
    let mut args = std::env::args().skip(1);
    let input = args.next().expect("usage: deobf <in.so> <out.so>");
    let output = args.next().expect("usage: deobf <in.so> <out.so>");

    let img = ElfImage::open(&input).expect("open input");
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

    let patches = plan(&img, &sites, &resolved);
    let bytes = apply(&img, &patches).expect("apply");
    std::fs::write(&output, &bytes).expect("write output");

    println!("br sites   : {}", sites.len());
    println!("resolved   : {}", resolved.len());
    println!("patched    : {}", patches.patches.len());
    println!("refused    : {}", patches.refusals.len());
    println!("output     : {} ({} bytes)", output, bytes.len());
}
