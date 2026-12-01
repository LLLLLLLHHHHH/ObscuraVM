use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa;
use obscuravm_core::solve::{run, Budget, Value};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let sites = br_sites(&img, DetectOptions::default());
    for s in &sites {
        let entry = s.func_start.unwrap_or(s.block_start);
        let out = run(&img, entry, Budget { max_steps: 150, ..Default::default() });
        if let Some(Value::Sym(i)) = out.br_values.get(&s.br) {
            println!("br={:x} <- x{} (入口)  block={:x}", s.br, i, s.block_start);
            let mut va = s.br.saturating_sub(4 * 6);
            while va <= s.br {
                if let Some(b) = img.read(VAddr(va), 4) {
                    let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    let ins = isa::decode(w, VAddr(va));
                    println!("   {va:>7x}: {w:#010x} {:?}", ins.family);
                }
                va += 4;
            }
            return;
        }
    }
    println!("没有入口寄存器形态");
}
