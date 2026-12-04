//! 把某区间里每个 BR 站点的"目标表达式"拆开：adr 基址、字面量、密钥来源。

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
        let reg = (w >> 5) & 0x1F;
        println!("=== {va:#x}  br x{reg}");
        // 往回 10 条
        for k in (1..=10).rev() {
            let at = va - 4 * k;
            let Some(bb) = img.read(VAddr(at), 4) else { continue };
            let ww = u32::from_le_bytes([bb[0], bb[1], bb[2], bb[3]]);
            let ins = decode(ww, VAddr(at));
            let note = match ins.family {
                Family::Adr => format!("adr x{} = {:#x}", ww & 0x1F, ins.target.map(|t| t.0).unwrap_or(0)),
                Family::LdrLiteral => {
                    let t = ins.target.map(|t| t.0).unwrap_or(0);
                    let lit = img.read(VAddr(t), 4).map(|x| i32::from_le_bytes([x[0], x[1], x[2], x[3]]));
                    format!("ldrsw x{} , [{t:#x}] = {lit:?}", ww & 0x1F)
                }
                Family::Br => format!("br x{}", (ww >> 5) & 0x1F),
                _ => {
                    if ww & 0xFFFF_FFE0 == 0xD53B_D040 { format!("mrs x{}, TPIDR_EL0", ww & 0x1F) }
                    else if ww & 0x7F00_0000 == 0x1100_0000 { format!("add x{}, x{}, #{:#x}", ww & 0x1F, (ww >> 5) & 0x1F, (ww >> 10) & 0xFFF) }
                    else { String::new() }
                }
            };
            println!("    {at:#09x}: {ww:#010x}  {note}");
        }
        va += 4;
    }
}
