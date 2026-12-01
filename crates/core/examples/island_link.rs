use obscuravm_core::flow::{br_sites, islands, DetectOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::{self, defs, Family};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let isl = islands::find(&img);
    println!("islands={}", isl.len());
    let sites = br_sites(&img, DetectOptions::default());
    let mut with_const = 0usize;
    let mut with_adr = 0usize;
    for s in &sites {
        let mut va = s.br;
        let mut hit = false;
        let mut adr_hit = false;
        for _ in 0..16 {
            if va < 4 { break }
            va -= 4;
            let Some(bs) = img.read(VAddr(va), 4) else { break };
            let w = u32::from_le_bytes([bs[0], bs[1], bs[2], bs[3]]);
            let ins = isa::decode(w, VAddr(va));
            if matches!(ins.family, Family::Adr | Family::Adrp) {
                adr_hit = true;
                if let Some(t) = ins.target {
                    if islands::island_at(&isl, t.0).is_some() { hit = true }
                }
            }
        }
        if adr_hit { with_adr += 1 }
        if hit { with_const += 1 }
    }
    println!("sites={} 窗口内有adr/adrp={} 命中岛内地址={}", sites.len(), with_adr, with_const);
    let _ = defs::written_reg;
}
