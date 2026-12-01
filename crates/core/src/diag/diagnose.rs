//! 诊断：把"解出了多少、没解出的为什么"变成可复现的报告。
//!
//! 换一个样本时，第一个该问的问题不是"覆盖率高不高"，而是"没解出的那些卡在哪"。
//! 这里把三类信息一次给全：
//!
//! * 分母：站点总数、解出数、未解数；
//! * 未解站点的**停止原因**（值未知 / 路径遇到 RET / 块起点是数据 / 预算耗尽）；
//! * 未解站点处 BR 寄存器的**值形态**（常量 / 入口符号 / 表达式 / 未知）。

use std::collections::BTreeMap;

use crate::flow::{br_sites, DetectOptions};
use crate::image::ElfImage;
use crate::solve::{run, Budget, StopReason, Value};

/// 一条路径阶梯：预算逐级放宽，够用就停。
pub const LADDER: [(u32, bool, u32); 4] = [
    (64, false, 8),
    (150, true, 8),
    (200, false, 16),
    (200, true, 16),
];

/// 诊断报告。
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub sites: usize,
    pub resolved: usize,
    /// 停止原因 → 站点数
    pub stops: BTreeMap<String, usize>,
    /// BR 处的值形态 → 站点数
    pub values: BTreeMap<String, usize>,
    /// 未解站点的**成因** → 站点数（区分"能救"与"静态无解"）
    pub causes: BTreeMap<String, usize>,
}

impl Report {
    pub fn unresolved(&self) -> usize {
        self.sites - self.resolved
    }
}

/// 跑一遍完整阶梯并统计未解站点的成因。
pub fn diagnose(img: &ElfImage, deep: bool) -> Report {
    let sites = br_sites(img, DetectOptions::default());
    let mut resolved = std::collections::BTreeSet::new();
    let mut last: BTreeMap<u64, Value> = BTreeMap::new();
    // 未解站点的停止原因：阶梯每一轮顺带记下，最后用最后一次的结果。
    // 不再为每个站点单独重跑——那是 O(未解数) 的完整轨迹，代价过高。
    let mut reason: BTreeMap<u64, String> = BTreeMap::new();

    let ladder: &[(u32, bool, u32)] = if deep { &LADDER } else { &LADDER[..2] };
    for &(steps, use_func, states) in ladder {
        for s in &sites {
            if resolved.contains(&s.br) {
                continue;
            }
            let entry = if use_func {
                match s.func_start {
                    Some(f) => f,
                    None => continue,
                }
            } else {
                s.block_start
            };
            let out = run(img, entry, Budget { max_steps: steps, max_states: states });
            if out.target_of(s.br).is_some() {
                resolved.insert(s.br);
                continue;
            }
            if let Some(v) = out.br_values.get(&s.br) {
                last.insert(s.br, v.clone());
            }
            let r = match out.stops.last() {
                Some((_, StopReason::Return)) => "path_hits_ret",
                Some((_, StopReason::Unsupported)) => "block_start_is_data",
                Some((_, StopReason::IndirectUnknown)) => "value_unknown",
                Some((_, StopReason::InvalidTarget)) => "target_not_code",
                Some((_, StopReason::Undecodable)) => "undecodable",
                Some((_, StopReason::Loop)) => "loop",
                None if out.exhausted => "budget",
                None => "not_reached",
            };
            reason.insert(s.br, r.to_string());
        }
    }

    let mut out = Report {
        sites: sites.len(),
        resolved: resolved.len(),
        ..Default::default()
    };

    for s in &sites {
        if resolved.contains(&s.br) {
            continue;
        }
        let r = reason.get(&s.br).map(|x| x.as_str()).unwrap_or("not_reached");
        *out.stops.entry(r.to_string()).or_default() += 1;

        let form = match last.get(&s.br) {
            Some(Value::Known(_)) => "constant",
            Some(Value::Sym(_)) => "entry_register",
            Some(Value::Op(..)) => "expression",
            _ => "unknown",
        };
        *out.values.entry(form.to_string()).or_default() += 1;

        let cause = super::cause::classify(img, s.br);
        *out.causes.entry(cause.to_string()).or_default() += 1;
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_image_reports_no_sites() {
        let mut b = vec![0u8; 0x400];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[0x12..0x14].copy_from_slice(&183u16.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
        let base = 64;
        b[base..base + 4].copy_from_slice(&1u32.to_le_bytes());
        b[base + 4..base + 8].copy_from_slice(&5u32.to_le_bytes());
        b[base + 8..base + 16].copy_from_slice(&0x100u64.to_le_bytes());
        b[base + 16..base + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        b[base + 32..base + 40].copy_from_slice(&8u64.to_le_bytes());
        b[base + 40..base + 48].copy_from_slice(&8u64.to_le_bytes());
        b[0x100..0x104].copy_from_slice(&0xD503201Fu32.to_le_bytes());
        b[0x104..0x108].copy_from_slice(&0xD65F03C0u32.to_le_bytes());

        let img = ElfImage::parse(b).unwrap();
        let r = diagnose(&img, false);
        assert_eq!(r.sites, 0);
        assert_eq!(r.unresolved(), 0);
    }
}
