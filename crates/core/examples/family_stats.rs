//! 统计"adr + ldrsw 字面量 + 加减密钥"这一族的规模与解出率。

use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::{decode, Family};
use obscuravm_core::solve::{run, Budget};

fn main() {
    let so = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&so).unwrap();
    let (mut fam, mut fam_solved, mut tls) = (0, 0, 0);
    for s in br_sites(&img, DetectOptions::default()) {
        let mut has_adr = false;
        let mut has_lit = false;
        let mut has_mrs = false;
        for k in 1..=10u64 {
            let at = s.br - 4 * k;
            let Some(b) = img.read(VAddr(at), 4) else { break };
            let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            let ins = decode(w, VAddr(at));
            match ins.family {
                Family::Adr => has_adr = true,
                Family::LdrLiteral => has_lit = true,
                _ => { if w & 0xFFFF_FFE0 == 0xD53B_D040 { has_mrs = true } }
            }
        }
        if !(has_adr && has_lit) { continue }
        fam += 1;
        if has_mrs { tls += 1 }
        for (steps, use_func, states) in [(64u32, false, 8u32), (150, true, 8), (200, false, 16), (200, true, 16)] {
            let entry = if use_func { match s.func_start { Some(f) => f, None => continue } } else { s.block_start };
            let o = run(&img, entry, Budget { max_steps: steps, max_states: states });
            if o.candidates(s.br).is_some() { fam_solved += 1; break }
        }
    }
    println!("adr+字面量 这一族: {fam} 处，解出 {fam_solved}，未解 {}", fam - fam_solved);
    println!("  其中函数内有 mrs TPIDR_EL0 的: {tls}");
}
