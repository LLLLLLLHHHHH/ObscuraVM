fn main() {
    let so = std::env::args().nth(1).unwrap();
    let reg: u32 = std::env::args().nth(2).unwrap().parse().unwrap();
    let img = obscuravm_core::image::ElfImage::open(&so).unwrap();
    let sites = obscuravm_core::flow::br_sites(&img, obscuravm_core::flow::DetectOptions::default());
    let mut same_shape = 0;
    let mut list = Vec::new();
    for s in sites {
        let Some(b) = img.read(obscuravm_core::image::VAddr(s.br), 4) else { continue };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if (w >> 5) & 0x1F != reg { continue }
        let mut hit = None;
        for (steps, use_func, states) in [(64u32, false, 8u32), (150, true, 8), (200, false, 16), (200, true, 16)] {
            let entry = if use_func { match s.func_start { Some(f) => f, None => continue } } else { s.block_start };
            let o = obscuravm_core::solve::run(&img, entry, obscuravm_core::solve::Budget { max_steps: steps, max_states: states });
            if let Some(ts) = o.candidates(s.br) { if ts.len() == 1 { hit = Some(()) } break }
        }
        if hit.is_some() { continue }
        // 形状：前 6 条是否 ldrsw/ldrliteral + add + ldrsw + eor + add + mov
        let mut fams = Vec::new();
        for k in (1..=6).rev() {
            if let Some(bb) = img.read(obscuravm_core::image::VAddr(s.br - 4 * k), 4) {
                let ww = u32::from_le_bytes([bb[0], bb[1], bb[2], bb[3]]);
                fams.push((ww >> 24) as u8);
            }
        }
        let swizzle = fams.iter().filter(|f| **f == 0x98 || **f == 0x91 || **f == 0xb9 || **f == 0xca || **f == 0x8b || **f == 0xd2).count();
        if swizzle >= 5 { same_shape += 1 }
        list.push(s.br);
    }
    println!("未解 {reg} 号寄存器共 {} 处，其中 {} 处是同一 XOR 混淆形态", list.len(), same_shape);
    for s in list { println!("  {s:#x}"); }
}
