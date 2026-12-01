use std::collections::BTreeMap;
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::defs;

fn classify(w: u32) -> Option<&'static str> {
    if (w & 0x1FE0_0000) == 0x1A80_0000 { return Some("条件选择(csel/csinc…)") }
    if (w & 0x1F00_0000) == 0x0A00_0000 { return Some("逻辑(and/orr/eor)") }
    if (w & 0x1F20_0000) == 0x0B00_0000 { return Some("加减(寄存器)") }
    if (w & 0x1F00_0000) == 0x1100_0000 { return Some("加减(立即数)") }
    if defs::is_load(w) { return Some("加载") }
    if (w & 0x7F80_0000) == 0x5280_0000 { return Some("movz/movk") }
    if (w & 0x1F00_0000) == 0x0B00_0000 { return Some("加减") }
    None
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let img = ElfImage::open(&args[1]).unwrap();
    let text = std::fs::read_to_string(&args[2]).unwrap();
    let mut hist: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut total = 0;
    for line in text.lines() {
        if !line.starts_with("[PATCH]") || !line.contains("(B ") { continue }
        let Some(site) = line.split_whitespace().nth(1)
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()) else { continue };
        total += 1;
        let mut kind = "其它";
        for k in 1..=3u64 {
            if let Some(b) = img.read(VAddr(site - 4 * k), 4) {
                let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                if let Some(c) = classify(w) { kind = c; break }
            }
        }
        *hist.entry(kind).or_default() += 1;
    }
    println!("他们单目标 B patch 共 {total} 处，br 前最近的相关指令：");
    let mut rows: Vec<_> = hist.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1));
    for (k, v) in rows {
        println!("  {k:<22} {v:>4}  {:.1}%", v as f64 / total as f64 * 100.0);
    }
}