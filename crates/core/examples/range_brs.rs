//! 列出某个地址区间内的 BR 站点及其解出情况。

use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::{run, Budget};

fn main() {
    let so = std::env::args().nth(1).unwrap();
    let lo = u64::from_str_radix(std::env::args().nth(2).unwrap().trim_start_matches("0x"), 16).unwrap();
    let hi = u64::from_str_radix(std::env::args().nth(3).unwrap().trim_start_matches("0x"), 16).unwrap();
    let img = ElfImage::open(&so).unwrap();
    for s in br_sites(&img, DetectOptions::default()) {
        if s.br < lo || s.br >= hi { continue }
        let Some(b) = img.read(obscuravm_core::image::VAddr(s.br), 4) else { continue };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let reg = (w >> 5) & 0x1F;
        let mut got = None;
        for (steps, use_func, states) in [(64u32, false, 8u32), (150, true, 8), (200, false, 16), (200, true, 16)] {
            let entry = if use_func { match s.func_start { Some(f) => f, None => continue } } else { s.block_start };
            let o = run(&img, entry, Budget { max_steps: steps, max_states: states });
            if let Some(ts) = o.candidates(s.br) {
                got = Some(ts.iter().map(|t| format!("{t:#x}")).collect::<Vec<_>>());
                break;
            }
        }
        match got {
            Some(ts) => println!("{:#x}  br x{reg}  -> {}", s.br, ts.join(",")),
            None => println!("{:#x}  br x{reg}  -> 未解", s.br),
        }
    }
}
