//! 统计特定寄存器的间接分支解出率（例如 `br x25`）。

use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::{run, Budget};

fn main() {
    let so = std::env::args().nth(1).unwrap();
    let reg: u32 = std::env::args().nth(2).unwrap().parse().unwrap();
    let img = ElfImage::open(&so).unwrap();
    let mut total = 0;
    let mut resolved = 0;
    let mut samples = Vec::new();
    for s in br_sites(&img, DetectOptions::default()) {
        let Some(b) = img.read(obscuravm_core::image::VAddr(s.br), 4) else { continue };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if (w >> 5) & 0x1F != reg { continue }
        total += 1;
        let mut hit = None;
        for (steps, use_func, states) in [(64u32, false, 8u32), (150, true, 8), (200, false, 16), (200, true, 16)] {
            let entry = if use_func { match s.func_start { Some(f) => f, None => continue } } else { s.block_start };
            let o = run(&img, entry, Budget { max_steps: steps, max_states: states });
            if let Some(ts) = o.candidates(s.br) {
                if ts.len() == 1 { hit = Some(*ts.iter().next().unwrap()); }
                break;
            }
        }
        if hit.is_some() { resolved += 1 } else if samples.len() < 8 { samples.push(s.br) }
    }
    println!("br x{reg}: 共 {total} 处，解出 {resolved}，未解 {}", total - resolved);
    for s in samples { println!("  未解 {s:#x}"); }
}
