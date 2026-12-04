//! 逐站点定性：找出"写 BR 所用寄存器"的那条指令，据此判断可解性。
//!
//! 判定口径：
//! * 块内找到生产者 → 记录它（族 + 源操作数）；
//! * 块内找不到 → 寄存器来自调用方，静态不可确定；
//! * 生产者依赖的寄存器同样来自调用方 → 不可确定。
//!
//! 用法：`audit_producers <elf> <patch-report.txt>`

use std::collections::{BTreeMap, BTreeSet};

use obscuravm_core::flow::{br_sites, BlockBuilder, DetectOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::{decode, Family, Instruction};
use obscuravm_core::solve::{run, Budget};

const LADDER: [(u32, bool, u32); 4] = [
    (64, false, 8),
    (150, true, 8),
    (400, false, 64),
    (400, true, 64),
];

/// 该指令写哪个通用寄存器（若它确实是写寄存器类指令）。
fn written_reg(ins: &Instruction) -> Option<u32> {
    let w = ins.word;
    let rd = w & 0x1F;
    // MOVZ / MOVN / MOVK
    if w & 0x7F80_0000 == 0x5280_0000
        || w & 0x7F80_0000 == 0x1280_0000
        || w & 0x7F80_0000 == 0x7280_0000
    {
        return Some(rd);
    }
    // ADR / ADRP / LDR 字面量 / 各种 LDR 变体 / 加减 / 逻辑 / 移位 / CSEL / MADD
    if matches!(
        ins.family,
        Family::Adr | Family::Adrp | Family::LdrLiteral
    ) {
        return Some(rd);
    }
    let m = w & 0x7F20_0000;
    if matches!(m, 0x0B00_0000 | 0x4B00_0000 | 0x0A00_0000 | 0x2A00_0000 | 0x4A00_0000
        | 0x0A20_0000 | 0x2A20_0000 | 0x4A20_0000)
    {
        return Some(rd);
    }
    if w & 0x7F00_0000 == 0x1100_0000 || w & 0x7F00_0000 == 0x5100_0000 {
        return Some(rd);
    }
    if matches!(w & 0xFFC0_0000, 0xD340_0000 | 0x9340_0000 | 0x5300_0000 | 0x1300_0000) {
        return Some(rd);
    }
    if w & 0xFFE0_0C00 == 0x9A80_0000 {
        return Some(rd);
    }
    if w & 0xFFE0_8000 == 0x9B00_0000 || w & 0xFFE0_8000 == 0x9B00_8000 {
        return Some(rd);
    }
    if (w >> 23) & 0x3F == 0x24 {
        return Some(rd);
    }
    // 访存：仅 load 写寄存器
    let is_load = |w: u32| -> bool {
        matches!(
            w & 0xFFC0_0000,
            0x3940_0000 | 0x7940_0000 | 0xB940_0000 | 0xB980_0000 | 0xF940_0000
        ) || ((w & 0x3F00_0000 == 0x3800_0000) && (w >> 22) & 1 == 1)
    };
    if is_load(w) {
        return Some(rd);
    }
    None
}

/// 该指令读哪些寄存器（粗略：rn 与 rm）。
fn read_regs(ins: &Instruction) -> Vec<u32> {
    let w = ins.word;
    let rn = (w >> 5) & 0x1F;
    let rm = (w >> 16) & 0x1F;
    let mut out = vec![rn];
    if matches!(
        w & 0x7F20_0000,
        0x0B00_0000 | 0x4B00_0000 | 0x0A00_0000 | 0x2A00_0000 | 0x4A00_0000
    ) {
        out.push(rm);
    }
    if w & 0x3F00_0000 == 0x3800_0000 {
        out.push(rm);
    }
    out
}

fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().expect("elf");
    let report = a.next().expect("patch-report");

    let img = ElfImage::open(&path).expect("open");
    let mut oracle: BTreeMap<u64, u64> = BTreeMap::new();
    for line in std::fs::read_to_string(&report).unwrap().lines() {
        let Some(rest) = line.strip_prefix("[PATCH] 0x") else { continue };
        let Some((br, rest)) = rest.split_once(" ---> 0x") else { continue };
        let Some((tgt, _)) = rest.split_once(' ') else { continue };
        if let (Ok(b), Ok(t)) = (u64::from_str_radix(br, 16), u64::from_str_radix(tgt, 16)) {
            oracle.insert(b, t);
        }
    }

    let sites = br_sites(&img, DetectOptions::default());
    let mut resolved: BTreeSet<u64> = BTreeSet::new();
    for (steps, use_func, states) in LADDER {
        for s in &sites {
            if resolved.contains(&s.br) { continue; }
            let entry = if use_func {
                match s.func_start { Some(f) => f, None => continue }
            } else { s.block_start };
            let out = run(&img, entry, Budget { max_steps: steps, max_states: states });
            if out.candidates(s.br).is_some() { resolved.insert(s.br); }
        }
    }

    let missed: Vec<u64> = oracle.keys().copied().filter(|b| !resolved.contains(b)).collect();
    let mut bb = BlockBuilder::new(&img, std::iter::empty());
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();

    println!("{:<10} {:<10} {:<8} {:<10} {}", "br", "gold", "reg", "producer", "kind");
    for br in &missed {
        let site = match sites.iter().find(|s| s.br == *br) { Some(s) => s, None => continue };
        let blk = bb.block(site.block_start, 1024);
        let Some(blk) = blk else { continue };
        let br_word = img.read(VAddr(*br), 4).map(|b| u32::from_le_bytes([b[0],b[1],b[2],b[3]])).unwrap_or(0);
        let rn = (br_word >> 5) & 0x1F;

        // 在块内向前找写 rn 的指令
        let mut producer: Option<&Instruction> = None;
        for ins in blk.insns.iter().rev() {
            if ins.addr.0 >= *br { continue; }
            if written_reg(ins) == Some(rn) { producer = Some(ins); break; }
        }

        let (kind, desc) = match producer {
            None => ("from_caller", "-".to_string()),
            Some(ins) => {
                let deps: Vec<String> = read_regs(ins)
                    .into_iter()
                    .filter(|r| *r != rn && *r != 31)
                    .map(|r| format!("x{r}"))
                    .collect();
                let fam = format!("{:?}", ins.family);
                // 依赖的寄存器在块内有没有来源
                let any_dep_written = deps.iter().any(|d| {
                    let r: u32 = d[1..].parse().unwrap_or(99);
                    blk.insns.iter().any(|i| written_reg(i) == Some(r))
                });
                let k = if fam == "LdrLiteral" || fam == "Adr" || fam == "Adrp" {
                    "self_contained"
                } else if any_dep_written {
                    "dep_in_block"
                } else {
                    "dep_from_caller"
                };
                (k, format!("{} @{:#x} {}", fam, ins.addr.0, deps.join(",")))
            }
        };
        *kinds.entry(kind.to_string()).or_default() += 1;
        println!("{:<10x} {:<10x} {:<8} {:<10} {}", br, oracle[br], format!("x{rn}"), desc, kind);
    }

    println!("\n汇总：");
    for (k, v) in &kinds {
        println!("  {k:<18} {v}");
    }
}
