//! 入口分类：function / slice / shared-tail。
//!
//! 离线口径，不依赖符号表也不依赖 IDA 的函数边界：
//!
//! * `function`    —— 命中序言模式（强证据）
//! * `slice`       —— 只被尾跳进入、本身不是序言、也不是 `BL` 的目标
//! * `shared_tail` —— `slice` 中被**多个不同**来源尾跳进入的那部分
//!
//! 已知限制：`slice` 与"函数内 goto 目标"在当前口径下无法区分（没有函数边界）。
//! 要区分需要支配关系分析，属于后续能力，不是实现缺陷。

use std::collections::{BTreeMap, BTreeSet};

use super::scan::ScanResult;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EntryKind {
    Function,
    Slice,
    SharedTail,
}

impl EntryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EntryKind::Function => "function",
            EntryKind::Slice => "slice",
            EntryKind::SharedTail => "shared_tail",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Classification {
    pub prologues: BTreeSet<u64>,
    pub called: BTreeSet<u64>,
    pub tail_targets: BTreeSet<u64>,
    pub fragments: BTreeSet<u64>,
    pub shared: BTreeSet<u64>,
    pub preds: BTreeMap<u64, BTreeSet<u64>>,
}

impl Classification {
    pub fn kind_of(&self, addr: u64) -> Option<EntryKind> {
        if self.prologues.contains(&addr) {
            return Some(EntryKind::Function);
        }
        if self.shared.contains(&addr) {
            return Some(EntryKind::SharedTail);
        }
        if self.fragments.contains(&addr) {
            return Some(EntryKind::Slice);
        }
        None
    }

    /// 批量还原的候选入口：序言 + 非序言的调用目标 + 切片入口，按地址排序。
    pub fn expansions(&self) -> Vec<u64> {
        let mut out: BTreeSet<u64> = self.prologues.clone();
        out.extend(self.called.difference(&self.prologues).copied());
        out.extend(self.fragments.iter().copied());
        out.into_iter().collect()
    }
}

pub fn classify(scan: &ScanResult) -> Classification {
    let preds = scan.tail_preds();
    let tail_targets: BTreeSet<u64> = preds.keys().copied().collect();

    let fragments: BTreeSet<u64> = tail_targets
        .iter()
        .copied()
        .filter(|t| !scan.prologues.contains(t) && !scan.call_targets.contains(t))
        .collect();

    let shared: BTreeSet<u64> = fragments
        .iter()
        .copied()
        .filter(|t| preds.get(t).is_some_and(|p| p.len() > 1))
        .collect();

    Classification {
        prologues: scan.prologues.clone(),
        called: scan.call_targets.clone(),
        tail_targets,
        fragments,
        shared,
        preds,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(prologues: &[u64], edges: &[(u64, u64)], calls: &[u64]) -> ScanResult {
        ScanResult {
            prologues: prologues.iter().copied().collect(),
            tail_edges: edges.to_vec(),
            call_targets: calls.iter().copied().collect(),
        }
    }

    #[test]
    fn three_kinds() {
        // 0x100 是序言；0x200 被两个不同来源尾跳进入（shared）；0x300 只被一个来源进入
        let s = scan(
            &[0x100],
            &[(0x110, 0x200), (0x220, 0x200), (0x310, 0x300)],
            &[0x400],
        );
        let c = classify(&s);
        assert_eq!(c.kind_of(0x100), Some(EntryKind::Function));
        assert_eq!(c.kind_of(0x200), Some(EntryKind::SharedTail));
        assert_eq!(c.kind_of(0x300), Some(EntryKind::Slice));
        assert_eq!(c.kind_of(0x400), None); // 调用目标但没人尾跳进入
        assert_eq!(c.fragments.len(), 2);
        assert_eq!(c.shared.len(), 1);
    }

    #[test]
    fn self_loop_does_not_imply_shared() {
        let s = scan(&[], &[(0x100, 0x100)], &[]);
        let c = classify(&s);
        assert!(c.fragments.is_empty());
        assert!(c.shared.is_empty());
        assert!(c.tail_targets.is_empty());
    }

    #[test]
    fn expansions_are_sorted_and_deduplicated() {
        let s = scan(&[0x300, 0x100], &[(0x110, 0x200)], &[0x300, 0x500]);
        let c = classify(&s);
        assert_eq!(c.expansions(), vec![0x100, 0x200, 0x300, 0x500]);
    }

    #[test]
    fn prologue_wins_over_shared() {
        // 一个地址既命中序言又被多个来源尾跳进入：按 FUNCTION 归类
        let s = scan(&[0x200], &[(0x110, 0x200), (0x220, 0x200)], &[]);
        let c = classify(&s);
        assert_eq!(c.kind_of(0x200), Some(EntryKind::Function));
        assert!(!c.fragments.contains(&0x200));
    }
}
