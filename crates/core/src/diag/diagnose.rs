//! 诊断：把"解出了多少、没解出的为什么"变成可复现的报告。
//!
//! 换样本时第一个该问的不是"覆盖率高不高"，而是"没解出的卡在哪"。这里一次给全：
//! 分母（站点 / 解出 / 未解）、未解站点的停止原因、`BR` 寄存器的值形态、以及成因分类
//! （区分"引擎缺口"与"静态无解"）。

use std::collections::{BTreeMap, BTreeSet};

use crate::flow::{br_sites, resolve_sites, DetectOptions};
use crate::image::ElfImage;
use crate::solve::{run, Budget, StopReason, Value};

/// 诊断报告。
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub sites: usize,
    pub resolved: usize,
    /// 停止原因 → 站点数
    pub stops: BTreeMap<String, usize>,
    /// BR 处的值形态 → 站点数
    pub values: BTreeMap<String, usize>,
    /// 未解站点的成因 → 站点数
    pub causes: BTreeMap<String, usize>,
}

impl Report {
    pub fn unresolved(&self) -> usize {
        self.sites - self.resolved
    }
}

fn stop_label(reason: Option<StopReason>, exhausted: bool) -> &'static str {
    match reason {
        Some(StopReason::Return) => "path_hits_ret",
        Some(StopReason::IndirectUnknown) => "value_unknown",
        Some(StopReason::InvalidTarget) => "target_not_code",
        Some(StopReason::Undecodable) => "undecodable",
        Some(StopReason::Unsupported) => "stop_instruction",
        None if exhausted => "budget",
        None => "not_reached",
    }
}

/// 跑完求解阶梯并统计未解站点的成因。
pub fn diagnose(img: &ElfImage, deep: bool) -> Report {
    let sites = br_sites(img, DetectOptions::default());
    let resolved: BTreeSet<u64> = resolve_sites(img, &sites, deep).into_keys().collect();

    let mut report = Report {
        sites: sites.len(),
        resolved: resolved.len(),
        ..Default::default()
    };

    // 未解站点：从函数起点（没有就块起点）放宽预算再跑一次，取停止原因与值形态。
    let budget = Budget { max_steps: 200, max_states: 16 };
    for site in &sites {
        if resolved.contains(&site.br) {
            continue;
        }
        let entry = site.func_start.unwrap_or(site.block_start);
        let out = run(img, entry, budget);
        let reason = out.stops.iter().rev().find(|(at, _)| *at == site.br).map(|(_, r)| *r);
        *report.stops.entry(stop_label(reason, out.is_truncated()).to_string()).or_default() += 1;

        let form = match out.br_values.get(&site.br) {
            Some(Value::Known(_)) => "constant",
            Some(Value::Sym(_)) => "entry_register",
            Some(Value::Op(..)) => "expression",
            _ => "unknown",
        };
        *report.values.entry(form.to_string()).or_default() += 1;
        *report.causes.entry(super::cause::classify(img, site.br).to_string()).or_default() += 1;
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_image_reports_no_sites() {
        let img = ElfImage::from_flat(vec![0x1F, 0x20, 0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6], 0x1000).unwrap();
        let r = diagnose(&img, false);
        assert_eq!(r.sites, 0);
        assert_eq!(r.unresolved(), 0);
    }
}
