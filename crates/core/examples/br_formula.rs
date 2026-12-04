//! 对区间内每个 BR 站点，输出"目标 = 基址 + 字面量 + 立即数 + 密钥"的拆解。

use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::{decode, Family};

fn main() {
    let so = std::env::args().nth(1).unwrap();
    let lo = u64::from_str_radix(std::env::args().nth(2).unwrap().trim_start_matches("0x"), 16).unwrap();
    let hi = u64::from_str_radix(std::env::args().nth(3).unwrap().trim_start_matches("0x"), 16).unwrap();
    let img = ElfImage::open(&so).unwrap();
    let mut va = lo;
    while va < hi {
        let Some(b) = img.read(VAddr(va), 4) else { va += 4; continue };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if w & 0xFFFF_FC1F != 0xD61F_0000 { va += 4; continue }
        let (mut base, mut lit) = (None::<u64>, None::<i64>);
        let mut tls = false;
        for k in 1..=40u64 {
            let at = va - 4 * k;
            let Some(bb) = img.read(VAddr(at), 4) else { continue };
            let ww = u32::from_le_bytes([bb[0], bb[1], bb[2], bb[3]]);
            let ins = decode(ww, VAddr(at));
            match ins.family {
                Family::Adr => { if base.is_none() { base = ins.target.map(|t| t.0) } }
                // 注意：从近到远，先命中的就是最近的定义
                Family::LdrLiteral => {
                    if lit.is_none() && base.is_some() {
                        if let Some(t) = ins.target {
                            if let Some(x) = img.read(VAddr(t.0), 4) {
                                lit = Some(i32::from_le_bytes([x[0], x[1], x[2], x[3]]) as i64);
                            }
                        }
                    }
                }
                _ => { if ww & 0xFFFF_FFE0 == 0xD53B_D040 { tls = true } }
            }
        }
        let key_src = if tls { "TLS+0x84".to_string() } else { "运行期内存".to_string() };
        match (base, lit) {
            (Some(b0), Some(l)) => {
                let upto = (b0 as i64 + l + 4) as u64;
                println!("{va:#x}  br x{}  = {b0:#x} + ({l}) + 4 + key  →  {upto:#x} + key   [{key_src}]",
                    (w >> 5) & 0x1F);
            }
            _ => println!("{va:#x}  br x{}  拆解不完整  base={base:?} lit={lit:?}", (w >> 5) & 0x1F),
        }
        va += 4;
    }
}
