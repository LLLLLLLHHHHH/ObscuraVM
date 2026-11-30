//! 改字节：把间接跳转就地改写成直接跳转。
//!
//! 只做**就地补丁**（同地址、同长度）。搬块重建是另一条策略，不在这里。
//!
//! 两条纪律：
//!
//! 1. 一个站点解出多个候选时**拒绝**——猜一个等于把控制流改错；
//! 2. 编码失败（越界/未对齐）也**拒绝**，绝不截断位移。

use std::collections::{BTreeMap, BTreeSet};

use crate::diag::{Refusal, Result};
use crate::flow::BrSite;
use crate::image::{ElfImage, VAddr};
use crate::isa::{encode_to, Family, B_OPCODE};

pub mod emit;
pub mod relocate;
use crate::solve::is_instruction_address;

/// 一条已规划的就地补丁。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Patch {
    /// 被改写的指令地址
    pub at: u64,
    /// 新指令字
    pub word: u32,
    /// 跳转目标
    pub target: u64,
}

/// 补丁计划：成功的补丁与拒绝理由。
#[derive(Clone, Debug, Default)]
pub struct PatchPlan {
    pub patches: Vec<Patch>,
    pub refusals: Vec<(u64, Refusal)>,
}

impl PatchPlan {
    pub fn is_empty(&self) -> bool {
        self.patches.is_empty()
    }
}

/// 根据求解结果规划补丁。
///
/// `resolved` 是「站点 → 候选目标集合」。只要候选不唯一就拒绝。
pub fn plan(img: &ElfImage, sites: &[BrSite], resolved: &BTreeMap<u64, BTreeSet<u64>>) -> PatchPlan {
    let mut plan = PatchPlan::default();

    for site in sites {
        let Some(targets) = resolved.get(&site.br) else {
            continue;
        };
        if targets.len() != 1 {
            plan.refusals.push((
                site.br,
                Refusal::Unresolved {
                    at: site.br,
                    candidates: targets.len(),
                },
            ));
            continue;
        }
        let target = *targets.iter().next().expect("len == 1");

        if !is_instruction_address(img, target) {
            plan.refusals
                .push((site.br, Refusal::BadTarget { at: site.br, target }));
            continue;
        }

        match encode_to(B_OPCODE, Family::B, VAddr(site.br), VAddr(target)) {
            Ok(word) => plan.patches.push(Patch {
                at: site.br,
                word,
                target,
            }),
            Err(refusal) => plan.refusals.push((site.br, refusal)),
        }
    }

    plan.patches.sort_unstable_by_key(|p| p.at);
    plan
}

/// 把补丁应用到镜像字节上，返回新镜像。原镜像不变。
pub fn apply(img: &ElfImage, plan: &PatchPlan) -> Result<Vec<u8>> {
    let mut bytes = img.bytes().to_vec();
    for patch in &plan.patches {
        let Some(offset) = img.vaddr_to_offset(VAddr(patch.at)) else {
            return Err(Refusal::Truncated {
                at: patch.at,
                want: 4,
            });
        };
        let offset = offset as usize;
        if offset + 4 > bytes.len() {
            return Err(Refusal::Truncated {
                at: patch.at,
                want: 4,
            });
        }
        bytes[offset..offset + 4].copy_from_slice(&patch.word.to_le_bytes());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn img(words: &[u32]) -> ElfImage {
        let mut b = vec![0u8; 0x200];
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

    fn site(br: u64) -> BrSite {
        BrSite {
            br,
            block_start: br,
            func_start: None,
        }
    }

    #[test]
    fn patches_br_into_b() {
        let im = img(&[0xD61F_0020, 0x0000_0000]);
        let mut resolved = BTreeMap::new();
        resolved.insert(0x1000u64, BTreeSet::from([0x1004u64]));
        let plan = plan(&im, &[site(0x1000)], &resolved);
        assert_eq!(plan.patches.len(), 1);
        let out = apply(&im, &plan).unwrap();
        let w = u32::from_le_bytes([out[0x100], out[0x101], out[0x102], out[0x103]]);
        assert_eq!(w & 0xFC00_0000, 0x1400_0000);
    }

    #[test]
    fn multiple_candidates_are_refused() {
        let im = img(&[0xD61F_0020]);
        let mut resolved = BTreeMap::new();
        resolved.insert(0x1000u64, BTreeSet::from([0x1004u64, 0x1008u64]));
        let plan = plan(&im, &[site(0x1000)], &resolved);
        assert!(plan.patches.is_empty());
        assert_eq!(plan.refusals.len(), 1);
    }

    #[test]
    fn out_of_range_is_refused() {
        let im = img(&[0xD61F_0020]);
        let mut resolved = BTreeMap::new();
        // 段只有 8 字节，0x10000000 不在可执行段内
        resolved.insert(0x1000u64, BTreeSet::from([0x1000_0000u64]));
        let plan = plan(&im, &[site(0x1000)], &resolved);
        assert!(plan.patches.is_empty());
        assert!(matches!(plan.refusals[0].1, Refusal::BadTarget { .. }));
    }

    #[test]
    fn applies_only_at_the_patch_site() {
        let im = img(&[0xD61F_0020, 0x1234_5678]);
        let mut resolved = BTreeMap::new();
        resolved.insert(0x1000u64, BTreeSet::from([0x1004u64]));
        let out = apply(&im, &plan(&im, &[site(0x1000)], &resolved)).unwrap();
        assert_eq!(&out[0x104..0x108], &0x1234_5678u32.to_le_bytes());
        // 原镜像未变（仍是 0xD61F0020）
        assert_eq!(&im.bytes()[0x100..0x104], &0xD61F_0020u32.to_le_bytes());
    }
}
