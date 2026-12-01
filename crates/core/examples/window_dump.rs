use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa;

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let want: usize = std::env::args().nth(2).map(|s| s.parse().unwrap()).unwrap_or(2);
    let img = ElfImage::open(&path).unwrap();
    let sites = br_sites(&img, DetectOptions::default());
    let mut shown = 0;
    for s in &sites {
        let Some(b) = img.read(VAddr(s.br), 4) else { continue };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if w >> 21 != 0x6B0 { continue } // 只看 br 形式
        println!("--- br={:x} block={:x} ---", s.br, s.block_start);
        let mut va = s.br.saturating_sub(4 * 8);
        while va <= s.br {
            if let Some(bs) = img.read(VAddr(va), 4) {
                let ww = u32::from_le_bytes([bs[0], bs[1], bs[2], bs[3]]);
                let ins = isa::decode(ww, VAddr(va));
                println!("  {va:>6x}: {ww:#010x} {:?} target={:?}", ins.family, ins.target);
            }
            va += 4;
        }
        shown += 1;
        if shown >= want { break }
    }
}
