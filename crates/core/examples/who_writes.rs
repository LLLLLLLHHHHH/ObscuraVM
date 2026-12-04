fn main() {
    let so = std::env::args().nth(1).unwrap();
    let site = u64::from_str_radix(std::env::args().nth(2).unwrap().trim_start_matches("0x"), 16).unwrap();
    let reg: u32 = std::env::args().nth(3).unwrap().parse().unwrap();
    let img = obscuravm_core::image::ElfImage::open(&so).unwrap();
    let mut va = site.saturating_sub(4 * 60);
    println!("找最后写 x{reg} 的指令（从 {va:#x} 到 {site:#x}）：");
    let mut last = None;
    while va < site {
        if let Some(b) = img.read(obscuravm_core::image::VAddr(va), 4) {
            let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            let ins = obscuravm_core::isa::decode(w, obscuravm_core::image::VAddr(va));
            if obscuravm_core::isa::defs::written_reg(&ins) == Some(reg) {
                last = Some((va, w, format!("{:?}", ins.family)));
            }
        }
        va += 4;
    }
    match last {
        Some((at, w, f)) => println!("  最后写 x{reg}: {at:#x} = {w:#010x} ({f})"),
        None => println!("  这一段里没有写 x{reg}（来自更早或函数入口）"),
    }
}
