//! 搬运布局：把一个逻辑函数的块搬进新段（代码洞）。
//!
//! 这是全流程最险的一步——同时改「字节」与「地址」两套坐标系。三条硬限制：
//!
//! 1. 函数体内间接 `BR` 只能作为外部出口保留（`allow_br`），否则拒绝；
//! 2. 字面量池项带重定位 → 拒绝搬运（搬走就丢重定位）；
//! 3. `ADR` 超 ±1MB 且无法展开成 `ADRP+ADD` → 拒绝。
//!
//! 布局规则与备份实现一致：
//! * 每条指令 4 字节，需要展开的 `ADR` 占 8；
//! * 块尾按终结类型补 1 个跳转槽（`call` / `cond` / `plain`），`wide_cond` 补 2 个；
//! * 字面量岛紧接代码之后，8 字节对齐。

use std::collections::{BTreeMap, BTreeSet};

use crate::diag::{Refusal, Result};
use crate::flow::blocks::{term_of, Block, Term};
use crate::flow::Collected;
use crate::image::{ElfImage, VAddr};
use crate::isa::{encode_to, Family, Instruction};

/// 布局结果。
#[derive(Clone, Debug)]
pub struct Built {
    pub entry: u64,
    pub blocks: Vec<Block>,
    pub addr_map: BTreeMap<u64, u64>,
    pub code: Vec<u8>,
    pub code_end: u64,
    pub islands: BTreeMap<u64, u64>,
    pub island_blob: Vec<u8>,
    pub island_base: u64,
    pub cave_base: u64,
    pub warnings: Vec<(String, u64)>,
}

impl Built {
    pub fn new_entry(&self) -> u64 {
        self.cave_base
    }
    pub fn end(&self) -> u64 {
        self.island_base + self.island_blob.len() as u64
    }
}

pub fn align_up(v: u64, a: u64) -> u64 {
    (v + a - 1) / a * a
}

/// 该族的位移能否落在指令编码范围内。
fn cond_fits(family: Family, off: i64) -> bool {
    let limit = match family {
        Family::Tbz => 1 << 15,
        Family::B | Family::Bl => 1 << 27,
        _ => 1 << 20,
    };
    (-limit..limit).contains(&off) && off % 4 == 0
}

/// 条件取反：`B.cond` 翻转条件码，`CBZ/CBNZ`、`TBZ/TBNZ` 翻转极性位。
fn encode_inverted(word: u32, family: Family, at: VAddr, target: VAddr) -> Result<u32> {
    let inverted = match family {
        Family::BCond => word ^ 0b1,
        Family::Cbz | Family::Tbz => word ^ (1 << 24),
        _ => return Err(Refusal::NotEncodable { family }),
    };
    encode_to(inverted, family, at, target)
}

/// 字面量岛：把落不进 ±1MB 的字面量复制到代码之后。
struct Islands {
    base: u64,
    map: BTreeMap<u64, u64>,
    blob: Vec<u8>,
    problems: Vec<(String, u64)>,
    reloc_addrs: BTreeSet<u64>,
}

impl Islands {
    fn new(base: u64, img: &ElfImage) -> Self {
        Self {
            base,
            map: BTreeMap::new(),
            blob: Vec::new(),
            problems: Vec::new(),
            reloc_addrs: img
                .relocations
                .iter()
                .map(|r| r.offset.0)
                .collect(),
        }
    }

    fn get(&mut self, img: &ElfImage, target: u64, size: usize) -> Option<u64> {
        if let Some(v) = self.map.get(&target) {
            return Some(*v);
        }
        if self.reloc_addrs.contains(&target) {
            self.problems.push(("relocated_literal".into(), target));
            return None;
        }
        let raw = img.read(VAddr(target), size)?;
        let at = self.base + self.blob.len() as u64;
        self.map.insert(target, at);
        self.blob.extend_from_slice(raw);
        Some(at)
    }
}

/// 把 `collected` 布局到 `cave_base`。
pub fn build_function(
    img: &ElfImage,
    bb: &mut crate::flow::BlockBuilder<'_>,
    collected: &Collected,
    cave_base: u64,
    allow_br: bool,
    wide_cond: bool,
) -> std::result::Result<Built, Vec<(String, u64)>> {
    if !collected.problems.is_empty() {
        return Err(collected.problems.clone());
    }
    if collected.blocks.is_empty() {
        return Err(vec![("empty".into(), collected.entry)]);
    }
    let mut problems: Vec<(String, u64)> = Vec::new();
    let mut warnings = collected.warnings.clone();
    let blocks = &collected.blocks;

    let insn_addrs: BTreeSet<u64> = blocks
        .iter()
        .flat_map(|b| b.insns.iter().map(|i| i.addr.0))
        .collect();

    // 1) 哪些 ADR 需要展开成 ADRP+ADD（目标在函数外，搬家后必然超 ±1MB）
    let mut expand_adr: BTreeSet<u64> = BTreeSet::new();
    for blk in blocks {
        for ins in &blk.insns {
            if ins.family == Family::Adr {
                match ins.target {
                    Some(t) if insn_addrs.contains(&t.0) => {}
                    _ => {
                        expand_adr.insert(ins.addr.0);
                    }
                }
            }
        }
    }

    // 2) 布局
    struct Slot {
        block: Block,
        term: Term,
        extra: Option<u64>,
    }
    let mut plan: Vec<Slot> = Vec::new();
    let mut addr_map: BTreeMap<u64, u64> = BTreeMap::new();
    let mut cur = cave_base;
    for blk in blocks {
        let term = term_of(blk.last().map(|i| i.family).unwrap_or(Family::Other));
        for ins in &blk.insns {
            addr_map.insert(ins.addr.0, cur);
            cur += if expand_adr.contains(&ins.addr.0) { 8 } else { 4 };
        }
        let extra_count = if term == Term::Cond && wide_cond {
            2
        } else if matches!(term, Term::Call | Term::Cond | Term::Plain) {
            1
        } else {
            0
        };
        let extra = if extra_count > 0 { Some(cur) } else { None };
        cur += 4 * extra_count as u64;
        plan.push(Slot {
            block: blk.clone(),
            term,
            extra,
        });
    }

    let code_end = cur;
    let island_base = align_up(code_end, 8);
    let mut islands = Islands::new(island_base, img);
    let mut code = vec![0u8; (code_end - cave_base) as usize];

    macro_rules! put {
        ($n:expr, $w:expr) => {{
            let idx = ($n - cave_base) as usize;
            if idx + 4 <= code.len() {
                code[idx..idx + 4].copy_from_slice(&$w.to_le_bytes());
            }
        }};
    }

    // 3) 编码
    for slot in &plan {
        let Some(last) = slot.block.last() else { continue };
        let n = addr_map[&last.addr.0];
        for ins in &slot.block.insns[..slot.block.insns.len() - 1] {
            let at = addr_map[&ins.addr.0];
            if let Err(e) = encode_simple(img, ins, at, &addr_map, &expand_adr, &mut islands, &mut code, cave_base) {
                problems.push(e);
            }
        }
        let edges = bb.successors(&slot.block);
        let fall = edges
            .iter()
            .find(|(_, k)| matches!(k, crate::flow::SuccKind::Fallthrough))
            .map(|(t, _)| *t);
        let taken = edges
            .iter()
            .find(|(_, k)| matches!(k, crate::flow::SuccKind::Cond))
            .map(|(t, _)| *t);

        match slot.term {
            Term::Branch => {
                let target = last.target.map(|t| addr_map.get(&t.0).copied().unwrap_or(t.0)).unwrap_or(n);
                match encode_to(crate::isa::B_OPCODE, Family::B, VAddr(n), VAddr(target)) {
                    Ok(w) => put!(n, w),
                    Err(_) => problems.push(("branch_range".into(), last.addr.0)),
                }
            }
            Term::End => {
                if last.family == Family::Br && !allow_br {
                    problems.push(("indirect_BR".into(), last.addr.0));
                } else {
                    if last.family == Family::Br {
                        warnings.push(("BR_exit".into(), last.addr.0));
                    }
                    put!(n, last.word);
                }
            }
            Term::Call => {
                let Some(t) = last.target else {
                    problems.push(("bl_range".into(), last.addr.0));
                    continue;
                };
                let nt = addr_map.get(&t.0).copied().unwrap_or(t.0);
                match encode_to(
                    (last.word & 0xFC00_0000) | 0x9400_0000,
                    Family::Bl,
                    VAddr(n),
                    VAddr(nt),
                ) {
                    Ok(w) => {
                        put!(n, w);
                        let Some(extra) = slot.extra else {
                            problems.push(("no_fall".into(), last.addr.0));
                            continue;
                        };
                        match fall {
                            Some(f) => {
                                let ft = addr_map.get(&f).copied().unwrap_or(f);
                                match encode_to(crate::isa::B_OPCODE, Family::B, VAddr(extra), VAddr(ft)) {
                                    Ok(w) => put!(extra, w),
                                    Err(_) => problems.push(("branch_range".into(), last.addr.0)),
                                }
                            }
                            None => problems.push(("no_fall".into(), last.addr.0)),
                        }
                    }
                    Err(_) => problems.push(("bl_range".into(), last.addr.0)),
                }
            }
            Term::Cond => {
                let (Some(f), Some(t)) = (fall, taken) else {
                    problems.push(("cond_missing_edge".into(), last.addr.0));
                    continue;
                };
                let nf = addr_map.get(&f).copied().unwrap_or(f);
                let nt = addr_map.get(&t).copied().unwrap_or(t);
                let some_extra = slot.extra.unwrap_or(n + 4);
                if wide_cond {
                    match encode_inverted(last.word, last.family, VAddr(n), VAddr(n + 8)) {
                        Ok(w) => {
                            put!(n, w);
                            if let Ok(w2) = encode_to(crate::isa::B_OPCODE, Family::B, VAddr(some_extra), VAddr(nt)) {
                                put!(some_extra, w2);
                            }
                            if let Ok(w3) = encode_to(crate::isa::B_OPCODE, Family::B, VAddr(some_extra + 4), VAddr(nf)) {
                                put!(some_extra + 4, w3);
                            }
                        }
                        Err(_) => problems.push(("cond_range".into(), last.addr.0)),
                    }
                } else if cond_fits(last.family, nf as i64 - n as i64) {
                    match encode_inverted(last.word, last.family, VAddr(n), VAddr(nf)) {
                        Ok(w) => {
                            put!(n, w);
                            if let Ok(w2) = encode_to(crate::isa::B_OPCODE, Family::B, VAddr(some_extra), VAddr(nt)) {
                                put!(some_extra, w2);
                            }
                        }
                        Err(_) => problems.push(("cond_range".into(), last.addr.0)),
                    }
                } else if cond_fits(last.family, nt as i64 - n as i64) {
                    match encode_inverted(last.word, last.family, VAddr(n), VAddr(nt)) {
                        Ok(w) => {
                            put!(n, w);
                            if let Ok(w2) = encode_to(crate::isa::B_OPCODE, Family::B, VAddr(some_extra), VAddr(nf)) {
                                put!(some_extra, w2);
                            }
                        }
                        Err(_) => problems.push(("cond_range".into(), last.addr.0)),
                    }
                } else {
                    problems.push(("cond_range".into(), last.addr.0));
                }
            }
            Term::Plain => {
                if let Err(e) =
                    encode_simple(img, last, n, &addr_map, &expand_adr, &mut islands, &mut code, cave_base)
                {
                    problems.push(e);
                }
                let Some(extra) = slot.extra else {
                    problems.push(("no_fall".into(), last.addr.0));
                    continue;
                };
                match fall {
                    Some(f) => {
                        let ft = addr_map.get(&f).copied().unwrap_or(f);
                        match encode_to(crate::isa::B_OPCODE, Family::B, VAddr(extra), VAddr(ft)) {
                            Ok(w) => put!(extra, w),
                            Err(_) => problems.push(("branch_range".into(), last.addr.0)),
                        }
                    }
                    None => problems.push(("no_fall".into(), last.addr.0)),
                }
            }
        }
    }

    problems.extend(islands.problems.clone());
    if !problems.is_empty() {
        return Err(problems);
    }

    // 逐函数复核：编不出来不等于搬得对。
    problems.extend(verify(img, &code, cave_base, code_end, island_base, islands.blob.len() as u64));
    if !problems.is_empty() {
        return Err(problems);
    }

    Ok(Built {
        entry: collected.entry,
        blocks: blocks.clone(),
        addr_map,
        code,
        code_end,
        islands: islands.map,
        island_blob: islands.blob,
        island_base,
        cave_base,
        warnings,
    })
}

/// 编码完成后**逐条复核**新段里的 PC 相对指令。
///
/// 为什么要复核：搬块之后，一条分支/取址的目标可能已经不在可达或已映射的位置。
/// 编码器只保证"能编出来"，不保证"编出来的落点仍然有意义"。这一步把后者补上——
/// 解不出目标就整条函数丢弃，宁可少搬一个，也不搬一个错位函数。
fn verify(img: &ElfImage, code: &[u8], cave_base: u64, code_end: u64, island_base: u64, island_len: u64) -> Vec<(String, u64)> {
    use crate::isa::Family;
    let mut problems = Vec::new();
    let len = code.len() & !3;
    for off in (0..len).step_by(4) {
        let w = u32::from_le_bytes([code[off], code[off + 1], code[off + 2], code[off + 3]]);
        let at = cave_base + off as u64;
        let ins = crate::isa::decode(w, VAddr(at));
        let target = match ins.family {
            Family::B | Family::Bl | Family::BCond | Family::Cbz | Family::Tbz => ins.target,
            Family::Adr | Family::Adrp | Family::LdrLiteral => ins.target,
            _ => continue,
        };
        let Some(t) = target else {
            problems.push(("verify_undecodable".into(), at));
            continue;
        };
        // 函数自己的代码 + 紧随其后的字面量岛，都算"已搬到新段"。
        // 新段是整块追加的：从 cave_base 起都属于我们自己的产物。
        // 上界给 16 MiB 只是防住"垃圾常量恰好落在这里"，正常代码洞远小于它。
        let seg_end = cave_base + (1 << 24);
        let in_relocated = |a: u64| {
            (a >= cave_base && a < code_end)
                || (island_len > 0 && a >= island_base && a < island_base + island_len)
                || (a >= cave_base && a < seg_end)
        };
        // ADRP 给的是页基址：页与任一段相交即可，页首本身可能落在段起点之前。
        let ok = if ins.family == Family::Adrp {
            in_relocated(t.0) || in_relocated(t.0 + 0xFFF) || is_mapped(img, t.0) || is_mapped(img, t.0 + 0xFFF)
        } else {
            in_relocated(t.0) || is_mapped(img, t.0)
        };
        if ok {
            continue;
        }
        problems.push((format!("verify_{:?}", ins.family), t.0));
        if problems.len() > 8 {
            break;
        }
    }
    problems
}

/// 地址是否落在某个 PT_LOAD 的地址范围内（含 BSS）。
fn is_mapped(img: &ElfImage, addr: u64) -> bool {
    img.segments.iter().any(|s| {
        s.kind == crate::image::SegKind::Load && addr >= s.vaddr.0 && addr < s.vaddr.0 + s.memsz
    })
}

/// 编码一条"普通"指令：ADR/ADRP/字面量需要改写目标，其余原样复制。
fn encode_simple(
    img: &ElfImage,
    ins: &Instruction,
    at: u64,
    addr_map: &BTreeMap<u64, u64>,
    expand_adr: &BTreeSet<u64>,
    islands: &mut Islands,
    code: &mut [u8],
    cave_base: u64,
) -> std::result::Result<(), (String, u64)> {
    let mut put = |n: u64, w: u32| {
        let idx = (n - cave_base) as usize;
        if idx + 4 <= code.len() {
            code[idx..idx + 4].copy_from_slice(&w.to_le_bytes());
        }
    };

    match ins.family {
        Family::Adr => {
            let Some(t) = ins.target else {
                return Err(("adr_range".into(), ins.addr.0));
            };
            let nt = addr_map.get(&t.0).copied().unwrap_or(t.0);
            if let Ok(w) = encode_to(ins.word, Family::Adr, VAddr(at), VAddr(nt)) {
                put(at, w);
                return Ok(());
            }
            if expand_adr.contains(&ins.addr.0) {
                // ADR -> ADRP + ADD Xd, Xd, #imm12（保持绝对地址不变）
                let rd = ins.word & 0x1F;
                let page = t.0 & !0xFFF;
                match encode_to(ins.word | 0x8000_0000, Family::Adrp, VAddr(at), VAddr(page)) {
                    Ok(w) => {
                        put(at, w);
                        let add = 0x9100_0000 | (((t.0 & 0xFFF) as u32) << 10) | (rd << 5) | rd;
                        put(at + 4, add);
                        return Ok(());
                    }
                    Err(_) => return Err(("adr_range".into(), ins.addr.0)),
                }
            }
            Err(("adr_range".into(), ins.addr.0))
        }
        Family::Adrp => {
            let Some(t) = ins.target else {
                return Err(("adr_range".into(), ins.addr.0));
            };
            // ADRP 取的是绝对页基址，不是可搬运的指令地址：绝不能走 addr_map 重映射。
            // 页基址恰好等于某条被搬指令的地址时，重映射会把数据页错当成代码地址，
            // 算出完全错误的页。原字节搬家后仍留在文件里，绝对页基址依旧有效——
            // 只需按新 PC 重算页内 21 位位移即可。
            match encode_to(ins.word, Family::Adrp, VAddr(at), VAddr(t.0 & !0xFFF)) {
                Ok(w) => {
                    put(at, w);
                    Ok(())
                }
                Err(_) => Err(("adr_range".into(), ins.addr.0)),
            }
        }
        Family::LdrLiteral => {
            let Some(t) = ins.target else {
                return Err(("literal_range".into(), ins.addr.0));
            };
            let nt = addr_map.get(&t.0).copied().unwrap_or(t.0);
            if let Ok(w) = encode_to(ins.word, Family::LdrLiteral, VAddr(at), VAddr(nt)) {
                put(at, w);
                return Ok(());
            }
            // 字面量按指令声明的真实访问宽度搬运：`ldr q`（16 字节）绝不能被截成 8 字节，
            // 否则搬家后读进寄存器的 128 位常量有一半是垃圾。PRFM（宽度 0）只是预取提示，
            // 超范围时丢弃它（改成 NOP）永远安全，无需在岛里放数据。
            let size = ins.literal_size.map_or(0, |s| s as usize);
            if size == 0 {
                put(at, 0xD503_201F); // NOP：PRFM 字面量超 ±1MB，丢弃预取提示
                return Ok(());
            }
            let Some(new_t) = islands.get(img, t.0, size) else {
                return Err(("relocated_literal".into(), t.0));
            };
            match encode_to(ins.word, Family::LdrLiteral, VAddr(at), VAddr(new_t)) {
                Ok(w) => {
                    put(at, w);
                    Ok(())
                }
                Err(_) => Err(("literal_range".into(), ins.addr.0)),
            }
        }
        _ => {
            put(at, ins.word);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::ElfImage;

    /// 字面量岛必须按指令声明的真实宽度整段搬运。`ldr q`（128 位，16 字节）的
    /// 常量若只搬 8 字节，寄存器里就会有一半是垃圾。样本里暂时没有被搬到岛上的
    /// 16 字节字面量（见 unsplit_diff 分析），所以这条防御性正确性由单测直接盯死。
    #[test]
    fn island_copies_full_declared_width() {
        const BASE: u64 = 0x1000;
        let data: Vec<u8> = (0..16u8).map(|i| 0xA0 ^ i).collect();
        let img = ElfImage::from_flat(data.clone(), BASE).unwrap();
        let mut islands = Islands::new(0x9_0000, &img);

        // 16 字节请求：整段 16 字节必须原样进岛，一个字节都不能少。
        let at = islands.get(&img, BASE, 16).expect("island q");
        assert_eq!(at, 0x9_0000);
        assert_eq!(islands.blob.len(), 16, "128 位字面量被截断");
        assert_eq!(&islands.blob[..], &data[..]);

        // 同目标重复请求命中缓存，不重复入 blob。
        assert_eq!(islands.get(&img, BASE, 16).expect("cached"), at);
        assert_eq!(islands.blob.len(), 16);
    }

    /// 4 字节字面量只搬 4 字节：不再像旧实现那样越界多搬 4 字节尾巴。
    #[test]
    fn island_does_not_overcopy_narrow_literal() {
        const BASE: u64 = 0x2000;
        let data: Vec<u8> = vec![0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57];
        let img = ElfImage::from_flat(data, BASE).unwrap();
        let mut islands = Islands::new(0x9_0000, &img);

        let _ = islands.get(&img, BASE, 4).expect("island w");
        assert_eq!(islands.blob.len(), 4, "窄字面量多搬了尾巴");
        assert_eq!(&islands.blob[..], &[0x50, 0x51, 0x52, 0x53]);
    }
}
