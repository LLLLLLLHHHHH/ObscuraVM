use obscuravm_core::flow::{iter_words, ScanOptions};
use obscuravm_core::image::ElfImage;
use obscuravm_core::isa::{decode, Family};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let (mut br_family, mut mask_hit) = (0usize, 0usize);
    for (va, w) in iter_words(&img, ScanOptions::default()) {
        if decode(w, va).family == Family::Br { br_family += 1 }
        if w & 0xFFFF_FC1F == 0xD61F_0000 { mask_hit += 1 }
    }
    println!("decode=Br {br_family}   掩码命中 {mask_hit}");
    // 找出 decode 说 Br 但掩码不匹配的实际编码
    let mut seen: std::collections::BTreeMap<u32, usize> = std::collections::BTreeMap::new();
    for (va, w) in iter_words(&img, ScanOptions::default()) {
        if decode(w, va).family == Family::Br && (w & 0xFFFF_FC1F) != 0xD61F_0000 {
            *seen.entry(w & 0xFFFF_FC1F).or_default() += 1;
        }
    }
    println!("decode=Br 但掩码不匹配的编码形态（前 6）:");
    for (k, v) in seen.iter().take(6) { println!("  {k:#010x}  {v}"); }
}
