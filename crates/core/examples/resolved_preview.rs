use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::solve::{run, Budget};

fn main() {
    let so = std::env::args().nth(1).unwrap();
    let reg: u32 = std::env::args().nth(2).unwrap().parse().unwrap();
    let img = ElfImage::open(&so).unwrap();
    let mut shown = 0;
    for s in br_sites(&img, DetectOptions::default()) {
        let Some(b) = img.read(VAddr(s.br), 4) else { continue };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if (w >> 5) & 0x1F != reg { continue }
        for (steps, use_func, states) in [(64u32, false, 8u32), (150, true, 8), (200, false, 16), (200, true, 16)] {
            let entry = if use_func { match s.func_start { Some(f) => f, None => continue } } else { s.block_start };
            let o = run(&img, entry, Budget { max_steps: steps, max_states: states });
            if let Some(ts) = o.candidates(s.br) {
                if ts.len() == 1 {
                    println!("=== {:#x} br x{reg} -> {:#x}（第 {steps} 步档）", s.br, ts.iter().next().unwrap());
                    for k in (1..=10).rev() {
                        let va = s.br - 4 * k;
                        if let Some(bb) = img.read(VAddr(va), 4) {
                            let ww = u32::from_le_bytes([bb[0], bb[1], bb[2], bb[3]]);
                            println!("    {va:#09x}: {ww:#010x}");
                        }
                    }
                    shown += 1;
                }
                break;
            }
        }
        if shown >= 2 { break }
    }
}
