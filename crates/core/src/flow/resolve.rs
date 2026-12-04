//! 求解驱动：把 `BR` 站点集合跑成「站点 → 唯一目标」。
//!
//! 一条预算阶梯，逐级放宽，站点一旦解出就不再重跑：
//!
//! 1. 从**块起点**小预算追踪——绝大多数派发器的目标在块内就算全了；
//! 2. 从**函数起点**放宽步数——目标依赖更早的块时需要；
//! 3. `deep` 再加两档更大的预算，最后两档**跟进 `bl`**——目标值来自被调函数写下的
//!    内存时（栈槽/全局），顺序执行看不到，只能跟进去。
//!
//! 解出的判据在 [`Outcome::resolved`]：所有到达路径同值、无未知到达、探索完整。
//! 这里只负责"换入口、换预算、换着再试"，不改判据。

use std::collections::BTreeMap;

use crate::image::ElfImage;
use crate::solve::{run, run_following_calls, Budget};

use super::detect::{br_sites, BrSite, DetectOptions};

/// (单路径步数上限, 是否从函数起点, 并发路径上限, 是否跟进调用)
type Rung = (u32, bool, u32, bool);

const BASE_LADDER: [Rung; 2] = [(64, false, 8, false), (150, true, 8, false)];
const DEEP_LADDER: [Rung; 5] = [
    (200, false, 16, false),
    (200, true, 16, false),
    (200, false, 16, true),
    (200, true, 16, true),
    (400, true, 32, true),
];

/// 对一批站点求解，返回「站点 → 唯一目标」。只含确定解出的站点。
pub fn resolve_sites(img: &ElfImage, sites: &[BrSite], deep: bool) -> BTreeMap<u64, u64> {
    let mut resolved: BTreeMap<u64, u64> = BTreeMap::new();
    let ladder = BASE_LADDER.iter().chain(if deep { &DEEP_LADDER[..] } else { &[] });

    for &(max_steps, use_func, max_states, follow_calls) in ladder {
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
            let budget = Budget { max_steps, max_states };
            let out = if follow_calls {
                run_following_calls(img, entry, budget)
            } else {
                run(img, entry, budget)
            };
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
