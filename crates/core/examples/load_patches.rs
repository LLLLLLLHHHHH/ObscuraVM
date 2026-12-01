use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::defs;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let img = ElfImage::open(&args[1]).unwrap();
    let text = std::fs::read_to_string(&args[2]).unwrap();
    let mut out = Vec::new();
    for line in text.lines() {
        if !line.starts_with("[PATCH]") || !line.contains("(B ") { continue }
        let mut it = line.split_whitespace();
        let site = it.nth(1).unwrap().trim_start_matches("0x");
        let Some(site) = u64::from_str_radix(site, 16).ok() else { continue };
        let target = line.split("--->").nth(1).unwrap().split_whitespace().next().unwrap().trim_start_matches("0x");
        let target = u64::from_str_radix(target, 16).unwrap_or(0);
        if let Some(b) = img.read(VAddr(site - 4), 4) {
            let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            if defs::is_load(w) {
                out.push((site, target, w));
            }
        }
    }
    println!("加载型单目标 patch 共 {} 处，取前 6 个：", out.len());
    for (site, target, w) in out.iter().take(6) {
        println!("  br={site:#x} -> {target:#x}   前一条={w:#010x}");
    }
}
