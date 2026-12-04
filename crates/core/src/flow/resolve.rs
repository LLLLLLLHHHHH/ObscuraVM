//! 求解驱动：把 `BR` 站点集合跑成「站点 → 唯一目标」。
//!
//! 一条预算阶梯，逐级放宽，站点一旦解出就不再重跑：
//!
//! 1. 从**块起点**小预算追踪——绝大多数派发器的目标在块内就算全了；
//! 2. 从**函数起点**放宽步数——目标依赖更早的块时需要；
//! 3. `deep` 再加两档更大的步数与状态预算。
//!
//! 解出的判据在 [`Outcome::resolved`]：所有到达路径同值、无未知到达、探索完整。
//! 这里只负责"换入口、换预算、换着再试"，不改判据。

use std::collections::BTreeMap;

use crate::image::ElfImage;
use crate::solve::{run, Budget};

use super::detect::{br_sites, BrSite, DetectOptions};

/// (单路径步数上限, 是否从函数起点, 并发路径上限)
type Rung = (u32, bool, u32);

const BASE_LADDER: [Rung; 2] = [(64, false, 8), (150, true, 8)];
const DEEP_LADDER: [Rung; 2] = [(200, false, 16), (200, true, 16)];

/// 对一批站点求解，返回「站点 → 唯一目标」。只含确定解出的站点。
pub fn resolve_sites(img: &ElfImage, sites: &[BrSite], deep: bool) -> BTreeMap<u64, u64> {
    let mut resolved: BTreeMap<u64, u64> = BTreeMap::new();
    let ladder = BASE_LADDER.iter().chain(if deep { &DEEP_LADDER[..] } else { &[] });

    for &(max_steps, use_func, max_states) in ladder {
        for site in sites {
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
            let out = run(img, entry, Budget { max_steps, max_states });
            if let Some(target) = out.resolved(site.br) {
                resolved.insert(site.br, target);
            }
        }
    }
    resolved
}

/// 便捷入口：自动找站点并求解。
pub fn resolve(img: &ElfImage, deep: bool) -> (Vec<BrSite>, BTreeMap<u64, u64>) {
    let sites = br_sites(img, DetectOptions::default());
    let resolved = resolve_sites(img, &sites, deep);
    (sites, resolved)
}
