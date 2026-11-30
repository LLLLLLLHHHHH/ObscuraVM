//! 基本块构建：按控制流切块，供搬块重建使用。
//!
//! 与 `solve` 的区别：这里**不执行**，只按位模式把连续的 4 字节切成块。
//! PAC/BTI 与被混淆过的"非控制流字"一律按 4 字节处理——不认识的指令不该中断切块，
//! 否则块边界会碎。

use std::collections::{BTreeMap, BTreeSet};

use crate::image::{ElfImage, SegKind, VAddr};
use crate::isa::{decode, Family, Instruction, Kind};

/// 布局用的终结类别。注意它与 `Kind` 不是一回事：
/// 备份实现按**助记符**判断，于是 `BLR` 被当作 `plain`（块不在此终结），
/// 而 `Kind` 把 `BLR` 归为 `IndirectCall`（块终结）。两者必须分开保留。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Term {
    Branch,
    Call,
    Cond,
    End,
    Plain,
}

pub fn term_of(family: Family) -> Term {
    match family {
        Family::B => Term::Branch,
        Family::Ret | Family::Br | Family::Udf => Term::End,
        Family::Bl => Term::Call,
        Family::BCond | Family::Cbz | Family::Tbz => Term::Cond,
        _ => Term::Plain,
    }
}

#[derive(Clone, Debug)]
pub struct Block {
    pub insns: Vec<Instruction>,
}

impl Block {
    pub fn start(&self) -> u64 {
        self.insns.first().map(|i| i.addr.0).unwrap_or(0)
    }
    pub fn last(&self) -> Option<&Instruction> {
        self.insns.last()
    }
}

/// 后继边的类型。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SuccKind {
    Jump,
    Cond,
    Fallthrough,
    Br,
}

pub struct BlockBuilder<'a> {
    img: &'a ElfImage,
    stop_at: BTreeSet<u64>,
    cache: BTreeMap<u64, Option<Block>>,
    /// 间接跳转站点 → 已知目标（来自就地补丁的求解结果）
    br_targets: BTreeMap<u64, Vec<u64>>,
}

impl<'a> BlockBuilder<'a> {
    pub fn new(img: &'a ElfImage, stop_at: impl IntoIterator<Item = u64>) -> Self {
        Self {
            img,
            stop_at: stop_at.into_iter().collect(),
            cache: BTreeMap::new(),
            br_targets: BTreeMap::new(),
        }
    }

    pub fn set_br_targets(&mut self, targets: BTreeMap<u64, Vec<u64>>) {
        self.br_targets = targets;
    }

    pub fn in_exec(&self, addr: u64) -> bool {
        self.img
            .segments
            .iter()
            .filter(|s| s.kind == SegKind::Load && s.is_exec())
            .any(|s| addr >= s.vaddr.0 && addr < s.vaddr.0 + s.filesz)
    }

    /// 从 `addr` 起切一个块。遇到其它 `stop_at` 地址、控制流终结或取不到字就停。
    pub fn block(&mut self, addr: u64, limit: usize) -> Option<Block> {
        if let Some(hit) = self.cache.get(&addr) {
            return hit.clone();
        }
        let mut out: Vec<Instruction> = Vec::new();
        let mut cur = addr;
        for step in 0..limit {
            if step > 0 && self.stop_at.contains(&cur) {
                break;
            }
            let Some(bytes) = self.img.read(VAddr(cur), 4) else {
                break;
            };
            let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let ins = decode(w, VAddr(cur));
            let terminal = matches!(
                ins.kind,
                Kind::Branch
                    | Kind::Call
                    | Kind::IndirectCall
                    | Kind::Cond
                    | Kind::Indirect
                    | Kind::Return
                    | Kind::Terminal
            );
            out.push(ins);
            if terminal {
                break;
            }
            cur += 4;
        }
        let blk = if out.is_empty() { None } else { Some(Block { insns: out }) };
        self.cache.insert(addr, blk.clone());
        blk
    }

    /// 块的后继。顺序固定：条件跳转先目标、后落空。
    pub fn successors(&self, blk: &Block) -> Vec<(u64, SuccKind)> {
        let Some(last) = blk.last() else {
            return Vec::new();
        };
        match last.kind {
            Kind::Branch => match last.target {
                Some(t) if self.in_exec(t.0) => vec![(t.0, SuccKind::Jump)],
                _ => Vec::new(),
            },
            Kind::Cond => {
                let mut out = Vec::new();
                if let Some(t) = last.target {
                    if self.in_exec(t.0) {
                        out.push((t.0, SuccKind::Cond));
                    }
                }
                let fall = last.addr.0 + 4;
                if self.in_exec(fall) {
                    out.push((fall, SuccKind::Fallthrough));
                }
                out
            }
            Kind::Indirect => self
                .br_targets
                .get(&last.addr.0)
                .map(|ts| ts.iter().map(|t| (*t, SuccKind::Br)).collect())
                .unwrap_or_default(),
            // 调用：后继是返回后的下一条指令
            Kind::Call | Kind::IndirectCall => {
                let fall = last.addr.0 + 4;
                if self.in_exec(fall) {
                    vec![(fall, SuccKind::Fallthrough)]
                } else {
                    Vec::new()
                }
            }
            // 返回 / 停机：没有后继
            Kind::Return | Kind::Terminal => Vec::new(),
            // 其余（plain / pcrel）：块被 limit 或不可解码截断，按落空处理
            _ => {
                let fall = last.addr.0 + 4;
                if self.in_exec(fall) {
                    vec![(fall, SuccKind::Fallthrough)]
                } else {
                    Vec::new()
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn img(words: &[u32]) -> ElfImage {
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
        let len = (words.len() * 4) as u64;
        b[base + 32..base + 40].copy_from_slice(&len.to_le_bytes());
        b[base + 40..base + 48].copy_from_slice(&len.to_le_bytes());
        for (i, w) in words.iter().enumerate() {
            b[0x100 + i * 4..0x104 + i * 4].copy_from_slice(&w.to_le_bytes());
        }
        ElfImage::parse(b).unwrap()
    }

    #[test]
    fn block_ends_at_branch() {
        let im = img(&[0xD503_201F, 0x1400_0001, 0xD503_201F]);
        let mut bb = BlockBuilder::new(&im, []);
        let blk = bb.block(0x1000, 64).unwrap();
        assert_eq!(blk.insns.len(), 2); // nop + b
        assert_eq!(blk.last().unwrap().family, Family::B);
    }

    #[test]
    fn stop_at_splits_blocks() {
        let im = img(&[0xD503_201F, 0xD503_201F, 0xD503_201F]);
        let mut bb = BlockBuilder::new(&im, [0x1004]);
        let blk = bb.block(0x1000, 64).unwrap();
        assert_eq!(blk.insns.len(), 1);
    }

    #[test]
    fn cond_has_two_successors() {
        let im = img(&[0x5400_0040, 0xD503_201F, 0xD503_201F]); // b.eq +8（段要覆盖到 0x1008）
        let mut bb = BlockBuilder::new(&im, []);
        let blk = bb.block(0x1000, 64).unwrap();
        let succ = bb.successors(&blk);
        assert_eq!(succ.len(), 2);
        assert_eq!(succ[0], (0x1008, SuccKind::Cond));
        assert_eq!(succ[1], (0x1004, SuccKind::Fallthrough));
    }

    #[test]
    fn indirect_uses_supplied_targets() {
        let im = img(&[0xD61F_0020]); // br x1
        let mut bb = BlockBuilder::new(&im, []);
        let mut map = BTreeMap::new();
        map.insert(0x1000u64, vec![0x1004u64]);
        bb.set_br_targets(map);
        let blk = bb.block(0x1000, 64).unwrap();
        assert_eq!(bb.successors(&blk), vec![(0x1004, SuccKind::Br)]);
    }
}
