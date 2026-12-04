use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::solve::{run, Budget};

fn main() {
    let so = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&so).unwrap();
    let (mut total, mut un, mut tls) = (0, 0, 0);
    for s in br_sites(&img, DetectOptions::default()) {
        let Some(b) = img.read(VAddr(s.br), 4) else { continue };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if (w >> 5) & 0x1F != 25 { continue }
        total += 1;
        let mut got = false;
        for (steps, use_func, states) in [(64u32, false, 8u32), (150, true, 8), (200, false, 16), (200, true, 16)] {
            let entry = if use_func { match s.func_start { Some(f) => f, None => continue } } else { s.block_start };
            let o = run(&img, entry, Budget { max_steps: steps, max_states: states });
            if o.candidates(s.br).is_some() { got = true; break }
        }
        if got { continue }
        un += 1;
        // 往回 256 条指令里找 mrs Xt, TPIDR_EL0
        let mut va = s.br.saturating_sub(4 * 256);
        while va < s.br {
            if let Some(bb) = img.read(VAddr(va), 4) {
                let ww = u32::from_le_bytes([bb[0], bb[1], bb[2], bb[3]]);
                if ww & 0xFFFF_FFE0 == 0xD53B_D040 { tls += 1; break }
            }
            va += 4;
        }
    }
    println!("br x25 共 {total}，未解 {un}，其中函数内有 mrs TPIDR_EL0 的 {tls}");
}
