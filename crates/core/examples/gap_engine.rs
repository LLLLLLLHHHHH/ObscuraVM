fn main() {
    let so = std::env::args().nth(1).unwrap();
    let list = std::env::args().nth(2).unwrap();
    let img = obscuravm_core::image::ElfImage::open(&so).unwrap();
    for line in std::fs::read_to_string(&list).unwrap().lines() {
        let Ok(site) = u64::from_str_radix(line.trim(), 16) else { continue };
        let c = obscuravm_core::diag::cause::classify(&img, site);
        if c.contains("引擎缺口") { println!("{site:#x}  {c}"); }
    }
}
