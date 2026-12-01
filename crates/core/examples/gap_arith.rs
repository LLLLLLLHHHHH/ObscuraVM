fn main() {
    let so = std::env::args().nth(1).unwrap();
    let list = std::env::args().nth(2).unwrap();
    let img = obscuravm_core::image::ElfImage::open(&so).unwrap();
    let text = std::fs::read_to_string(&list).unwrap();
    let mut shown = 0;
    for line in text.lines() {
        let Ok(site) = u64::from_str_radix(line.trim(), 16) else { continue };
        if !obscuravm_core::diag::cause::classify(&img, site).starts_with("算术合成") { continue }
        println!("--- {site:#x}");
        let mut va = site.saturating_sub(4 * 6);
        while va <= site {
            if let Some(b) = img.read(obscuravm_core::image::VAddr(va), 4) {
                let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                println!("    {va:>7x}: {w:#010x}");
            }
            va += 4;
        }
        shown += 1;
        if shown >= 3 { break }
    }
}
