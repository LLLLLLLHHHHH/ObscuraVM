use obscuravm_core::flow::{br_sites, dispatch, DetectOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::{self, defs};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let sites = br_sites(&img, DetectOptions::default());
    let found = dispatch::recognize(&img, &sites);
    println!("br sites={}  dispatches(multi)={}", sites.len(), found.len());

    // 失败原因分类
    let (mut no_def, mut def_not_load, mut load_no_const, mut no_index, mut single) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    for s in &sites {
        let Some(b) = img.read(VAddr(s.br), 4) else { continue };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let reg = (w >> 5) & 0x1F;
        // 往回 16 条
        let mut win = Vec::new();
        let mut va = s.br;
        for _ in 0..16 {
            if va < 4 { break }
            va -= 4;
            let Some(bs) = img.read(VAddr(va), 4) else { break };
            let ww = u32::from_le_bytes([bs[0], bs[1], bs[2], bs[3]]);
            win.push(isa::decode(ww, VAddr(va)));
        }
        win.reverse();
        let mut def = None;
        for (i, ins) in win.iter().enumerate().rev() {
            if defs::written_reg(ins) == Some(reg) { def = Some((i, ins)); break }
        }
        let Some((i, ins)) = def else { no_def += 1; continue };
        if !defs::is_load(ins.word) {
            // add xT, xA, xV 形态：看 rm 是不是 load
            let rm = ((ins.word >> 16) & 0x1F) as u32;
            let mut via_load = false;
            for j in (0..i).rev() {
                if defs::written_reg(&win[j]) == Some(rm) && defs::is_load(win[j].word) { via_load = true; break }
            }
            if via_load { def_not_load += 0; } else { def_not_load += 1 }
            continue;
        }
        let Some(br_reg) = defs::base_reg(ins) else { load_no_const += 1; continue };
        let _ = br_reg;
        match defs::index_reg(ins) {
            Some(_) => {
                // 基址是否常量：看更早的 adrp/add
                let mut const_base = false;
                let mut seen = false;
                for j in (0..i).rev() {
                    if defs::written_reg(&win[j]) == Some(br_reg) {
                        if win[j].family == isa::Family::Adrp || win[j].family == isa::Family::Adr { const_base = true }
                        else if seen { const_base = true }
                        break;
                    }
                    seen = true;
                }
                if const_base { single += 1 } else { load_no_const += 1 }
            }
            None => no_index += 1,
        }
    }
    println!("无定义={no_def} 定义非加载={def_not_load} 有加载但基址非常量={load_no_const} 非寄存器偏移={no_index} 形态符合但未多目标={single}");
}
