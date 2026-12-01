fn main() {
    let so = std::env::args().nth(1).unwrap();
    let list = std::env::args().nth(2).unwrap();
    let img = obscuravm_core::image::ElfImage::open(&so).unwrap();
    let text = std::fs::read_to_string(&list).unwrap();
    for line in text.lines() {
        let Ok(site) = u64::from_str_radix(line.trim(), 16) else { continue };
        let c = obscuravm_core::diag::cause::classify(&img, site);
        if c != "其它定义" { continue }
        let Some(b) = img.read(obscuravm_core::image::VAddr(site), 4) else { continue };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let reg = (w >> 5) & 0x1F;
        // 找定义
        let mut va = site.saturating_sub(4*32);
        let mut defw = 0u32;
        while va < site {
            if let Some(x) = img.read(obscuravm_core::image::VAddr(va), 4) {
                let ww = u32::from_le_bytes([x[0], x[1], x[2], x[3]]);
                let ins = obscuravm_core::isa::decode(ww, obscuravm_core::image::VAddr(va));
                if obscuravm_core::isa::defs::written_reg(&ins) == Some(reg) { defw = ww }
            }
            va += 4;
        }
        println!("{site:#x}  br x{reg}  定义={defw:#010x}");
    }
}
