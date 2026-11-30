//! 统计可执行段里哪些指令落在"未建模"分支上，按高字节分组。
//!
//! 这是给实现排优先级的工具：不是看谁出现得多，而是看谁出现得多**且**还没实现。

use std::collections::BTreeMap;

use obscuravm_core::flow::iter_words;
use obscuravm_core::flow::ScanOptions;
use obscuravm_core::image::ElfImage;
use obscuravm_core::isa::{decode, Family};

/// 与 `solve::exec` 的判定链保持同序：命中即已建模。
fn modeled(w: u32) -> bool {
    let fam = decode(w, obscuravm_core::image::VAddr(0)).family;
    if !matches!(
        fam,
        Family::Other | Family::Hint | Family::Udf | Family::Eret
    ) {
        return true; // 控制流与 PC 相对指令都在 family 分支里处理
    }
    if w & 0x7F80_0000 == 0x5280_0000 || w & 0x7F80_0000 == 0x1280_0000 {
        return true; // MOVZ / MOVN
    }
    if w & 0x7F80_0000 == 0x7280_0000 {
        return true; // MOVK
    }
    if w & 0x7F00_0000 == 0x1100_0000 || w & 0x7F00_0000 == 0x5100_0000 {
        return true; // ADD/SUB 立即数
    }
    if w & 0xFFC0_0000 == 0xD340_0000 || w & 0xFFC0_0000 == 0x9340_0000 {
        return true; // UBFM/SBFM
    }
    if w & 0xFFE0_0C00 == 0x9A80_0000 {
        return true; // CSEL
    }
    if w & 0xFFE0_8000 == 0x9B00_0000 || w & 0xFFE0_8000 == 0x9B00_8000 {
        return true; // MADD/MSUB
    }
    if (w >> 23) & 0x3F == 0x24 {
        return true; // 逻辑立即数
    }
    if matches!(
        w & 0xFFC0_0000,
        0x3900_0000
            | 0x3940_0000
            | 0x7900_0000
            | 0x7940_0000
            | 0xB900_0000
            | 0xB940_0000
            | 0xB980_0000
            | 0xF900_0000
            | 0xF940_0000
            | 0xA900_0000
            | 0xA980_0000
            | 0xA880_0000
            | 0xA940_0000
            | 0xA9C0_0000
            | 0xA8C0_0000
    ) {
        return true; // 访存
    }
    matches!(
        w & 0x7F20_0000,
        0x0B00_0000
            | 0x4B00_0000
            | 0x0A00_0000
            | 0x2A00_0000
            | 0x4A00_0000
            | 0x0A20_0000
            | 0x2A20_0000
            | 0x4A20_0000
    ) || w & 0x7F00_0000 == 0x7100_0000
        || w & 0x7F20_0000 == 0x6B00_0000
        || w & 0x7F20_0000 == 0x6A00_0000
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: handler_histogram <elf>");
    let img = ElfImage::open(&path).unwrap();

    let mut hist: BTreeMap<u32, (u32, u32)> = BTreeMap::new(); // 高 10 位 -> (未建模数, 总数)
    let (mut unmodeled, mut total) = (0u32, 0u32);
    for (_va, w) in iter_words(&img, ScanOptions::default()) {
        let slot = hist.entry(w >> 22).or_default();
        slot.1 += 1;
        total += 1;
        if !modeled(w) {
            slot.0 += 1;
            unmodeled += 1;
        }
    }

    println!("total words : {total}");
    println!("unmodeled   : {unmodeled} ({:.1}%)", unmodeled as f64 / total as f64 * 100.0);
    println!("top buckets :");
    let mut rows: Vec<_> = hist.into_iter().filter(|(_, (u, _))| *u > 0).collect();
    rows.sort_by_key(|(_, (u, _))| std::cmp::Reverse(*u));
    for (bucket, (u, t)) in rows.into_iter().take(15) {
        println!("  top10={bucket:#05x}  unmodeled={u:<6} total={t}");
    }
}
