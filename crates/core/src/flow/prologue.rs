//! 序言（候选函数入口）判定 —— 策略化。
//!
//! 备份实现里这件事有两套互相矛盾的定义：一处把 `SUB SP` 也算入口（宽网），
//! 另一处排除它但接受 `BTI`（窄网）。两者都不是错的——扫描候选要宽，判定可信入口要窄。
//! 这里把"用途"显式命名成策略，而不是把两套掩码硬编码进扫描循环。

use crate::image::VAddr;

/// 可识别的序言模式。名字是给 profile 用的稳定标识。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pattern {
    StpX29X30Preindex,
    SubSpSpImm,
    Paciasp,
    Pacibsp,
    BtiC,
}

impl Pattern {
    pub fn matches(self, word: u32) -> bool {
        match self {
            Pattern::StpX29X30Preindex => word & 0xFFC0_7FFF == 0xA980_7BFD,
            Pattern::SubSpSpImm => word & 0xFFC0_03FF == 0xD100_03FF,
            Pattern::Paciasp => word == 0xD503_233F,
            Pattern::Pacibsp => word == 0xD503_237F,
            Pattern::BtiC => word == 0xD503_245F,
        }
    }
}

pub const ALL_PATTERNS: [Pattern; 5] = [
    Pattern::StpX29X30Preindex,
    Pattern::SubSpSpImm,
    Pattern::Paciasp,
    Pattern::Pacibsp,
    Pattern::BtiC,
];

/// 一组被认作入口的指令模式。
///
/// `strong`：单独即可确认（栈帧建立、PAC、BTI）。
/// `weak`：只是候选，必须由调用者佐证（`SUB SP` 在函数体内也大量出现）。
#[derive(Clone, Copy, Debug)]
pub struct ProloguePolicy {
    pub name: &'static str,
    pub strong: &'static [Pattern],
    pub weak: &'static [Pattern],
}

impl ProloguePolicy {
    /// 该字是否命中任一模式。
    pub fn hit(&self, word: u32) -> bool {
        self.strong.iter().chain(self.weak).any(|p| p.matches(word))
    }

    /// 是否命中强证据（判定"确实是入口"时只看这个）。
    pub fn strong_hit(&self, word: u32) -> bool {
        self.strong.iter().any(|p| p.matches(word))
    }

    /// 命中的模式名，按 `ALL_PATTERNS` 顺序，便于对拍。
    pub fn hits(&self, word: u32) -> Vec<Pattern> {
        ALL_PATTERNS
            .iter()
            .copied()
            .filter(|p| {
                (self.strong.contains(p) || self.weak.contains(p)) && p.matches(word)
            })
            .collect()
    }
}

/// 宽网：把 `SUB SP` 也算候选。
pub const RECALL: ProloguePolicy = ProloguePolicy {
    name: "recall",
    strong: &[
        Pattern::StpX29X30Preindex,
        Pattern::Paciasp,
        Pattern::Pacibsp,
    ],
    weak: &[Pattern::SubSpSpImm],
};

/// 窄网：接受 `BTI`，但排除 `SUB SP`。
pub const PRECISE: ProloguePolicy = ProloguePolicy {
    name: "precise",
    strong: &[
        Pattern::StpX29X30Preindex,
        Pattern::Paciasp,
        Pattern::Pacibsp,
        Pattern::BtiC,
    ],
    weak: &[],
};

pub const DEFAULT: ProloguePolicy = PRECISE;

/// 判定一个地址是否为序言（按给定策略）。
pub fn is_prologue_at(words: impl Fn(VAddr) -> Option<u32>, policy: ProloguePolicy, at: VAddr) -> bool {
    words(at).is_some_and(|w| policy.hit(w))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match_intended_words() {
        assert!(Pattern::StpX29X30Preindex.matches(0xA9BF_7BFD)); // stp x29,x30,[sp,#-16]!
        assert!(Pattern::SubSpSpImm.matches(0xD100_43FF)); // sub sp,sp,#0x10
        assert!(Pattern::Paciasp.matches(0xD503_233F));
        assert!(Pattern::Pacibsp.matches(0xD503_237F));
        assert!(Pattern::BtiC.matches(0xD503_245F));
        assert!(!Pattern::Paciasp.matches(0xD503_201F)); // NOP 不是 PAC
    }

    #[test]
    fn recall_is_wider_than_precise() {
        let sub_sp = 0xD100_43FF;
        let bti = 0xD503_245F;
        assert!(RECALL.hit(sub_sp) && !PRECISE.hit(sub_sp));
        assert!(PRECISE.hit(bti) && !RECALL.hit(bti));
        assert!(RECALL.strong_hit(0xA9BF_7BFD));
        assert!(!RECALL.strong_hit(sub_sp)); // 只是弱证据
    }
}
