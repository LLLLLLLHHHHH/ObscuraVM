use std::collections::BTreeMap;
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::defs;

fn classify(w: u32) -> &'static str {
    if (w & 0x1FE0_0000) == 0x1A80_0000 { return "条件选择" }
    if (w & 0x1F00_0000) == 0x0A00_0000 { return "逻辑" }
    if (w & 0x1F20_0000) == 0x0B00_0000 { return "加减(寄存器)" }
    if (w & 0x1F00_0000) == 0x1100_0000 { return "加减(立即数)" }
    if (w & 0x7F80_0000) == 0x5280_0000 { return "movz/movk" }
    if w & 0x3F00_0000 == 0x3800_0000 || matches!(w & 0xFFC0_0000, 0xF940_0000 | 0xB940_0000) { return "加载" }
    if (w & 0xFFC0_0000) == 0xA940_0000 || (w & 0xFFC0_0000) == 0x2940_0000 { return "LDP" }
    if (w & 0x1FE0_8000) == 0x1A00_8000 { return "乘加" }
    "其它"
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let img = ElfImage::open(&args[1]).unwrap();
    let text = std::fs::read_to_string(&args[2]).unwrap();
    let ours = std::fs::read_to_string(&args[3]).unwrap();
    let ours_set: std::collections::BTreeSet<u64> = ours.lines()
        .filter_map(|l| l.split('\t').next().and_then(|s| u64::from_str_radix(s, 16).ok()))
        .collect();

    let mut hist: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut n = 0;
    for line in text.lines() {
        if !line.starts_with("[PATCH]") { continue }
        let site = line.split_whitespace().nth(1).unwrap().trim_start_matches("0x");
        let Some(site) = u64::from_str_radix(site, 16).ok() else { continue };
        if ours_set.contains(&site) { continue }
        n += 1;
        let mut kind = "其它";
        for k in 1..=3u64 {
            if let Some(b) = img.read(VAddr(site - 4 * k), 4) {
                let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let c = classify(w);
                if c != "其它" { kind = c; break }
            }
        }
        *hist.entry(kind).or_default() += 1;
    }
    println!("他们解出、我们未解的 {n} 处，按 br 前的指令分类：");
    let mut rows: Vec<_> = hist.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1));
    for (k, v) in rows {
        println!("  {k:<16} {v:>4}  {:.1}%", v as f64 / n as f64 * 100.0);
    }
}
