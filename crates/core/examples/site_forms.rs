use std::collections::BTreeMap;

use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::{self, defs, Family};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let sites = br_sites(&img, DetectOptions::default());
    let mut hist: BTreeMap<&str, usize> = BTreeMap::new();

    for s in &sites {
        let Some(b) = img.read(VAddr(s.br), 4) else { continue };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let reg = (w >> 5) & 0x1F;

        // 往回 32 条找定义
        let mut win: Vec<(u64, u32, isa::Instruction)> = Vec::new();
        let mut va = s.br;
        for _ in 0..32 {
            if va < 4 { break }
            va -= 4;
            let Some(bs) = img.read(VAddr(va), 4) else { break };
            let ww = u32::from_le_bytes([bs[0], bs[1], bs[2], bs[3]]);
            win.push((va, ww, isa::decode(ww, VAddr(va))));
        }
        win.reverse();

        let mut def = None;
        for (i, (_, ww, ins)) in win.iter().enumerate().rev() {
            if defs::written_reg(ins) == Some(reg) { def = Some((i, *ww)); break }
        }
        let Some((i, dw)) = def else {
            *hist.entry("无定义（来自调用方）").or_default() += 1;
            continue;
        };
        if defs::is_load(dw) {
            let base = ((dw >> 5) & 0x1F) as u32;
            // 基址是否来自常量：往回找 adrp/add
            let mut const_base = false;
            for (_, w2, ins2) in win.iter().take(i).rev() {
                if defs::written_reg(ins2) == Some(base) {
                    const_base = matches!(ins2.family, Family::Adrp | Family::Adr)
                        || (*w2 & 0x7F00_0000 == 0x1100_0000);
                    break;
                }
            }
            let kind = if defs::index_reg(&isa::decode(dw, VAddr(0))).is_some() {
                "加载(寄存器索引)"
            } else { "加载(固定偏移)" };
            let key: &str = match (kind, const_base) {
                ("加载(寄存器索引)", true) => "加载+常量基址+索引 [表派发]",
                ("加载(寄存器索引)", false) => "加载+运行期基址+索引",
                ("加载(固定偏移)", true) => "加载+常量基址 [可能单层表]",
                _ => "加载+运行期基址",
            };
            *hist.entry(key).or_default() += 1;
        } else if matches!(dw & 0x7F20_0000, 0x0B00_0000 | 0x2B00_0000) {
            *hist.entry("add（算术合成）").or_default() += 1;
        } else if dw & 0x1F_0000 == 0 || (dw & 0x7FE0_0000) == 0x2A00_0000 {
            *hist.entry("mov/逻辑（寄存器搬运）").or_default() += 1;
        } else {
            *hist.entry("其它").or_default() += 1;
        }
    }

    let total: usize = hist.values().sum();
    println!("br 站点总数 {total}");
    let mut rows: Vec<_> = hist.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1));
    for (k, v) in rows {
        println!("  {k:<28} {v:>5}  {:.1}%", v as f64 / total as f64 * 100.0);
    }
}
