use std::collections::BTreeMap;
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::{self, defs, Family};

/// 在窗口里做一次前向常量传播。
fn consts(win: &[isa::Instruction]) -> Vec<[Option<u64>; 31]> {
    let mut st = [None; 31];
    let mut out = Vec::new();
    for ins in win {
        match ins.family {
            Family::Adrp | Family::Adr => { if let Some(t) = ins.target { let r=(ins.word & 0x1F) as usize; if r!=31 { st[r]=Some(t.0) } } }
            _ => {
                let w = ins.word;
                if w & 0x7F80_0000 == 0x5280_0000 {
                    let rd=(w & 0x1F) as usize; let imm=((w>>5)&0xFFFF) as u64; let sh=((w>>21)&3)*16;
                    if rd!=31 { st[rd]=Some(imm<<sh) }
                } else if w & 0x7F00_0000 == 0x1100_0000 {
                    let rd=(w & 0x1F) as usize; let rn=((w>>5)&0x1F) as usize;
                    let mut imm=((w>>10)&0xFFF) as u64; if (w>>22)&1==1 { imm<<=12 }
                    if rd!=31 && rd==rn { st[rd]=st[rd].map(|v| v.wrapping_add(imm)) } else if rd!=31 { st[rd]=None }
                } else if let Some(rd)=defs::written_reg(ins) { if rd!=31 { st[rd as usize]=None } }
            }
        }
        out.push(st);
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let img = ElfImage::open(&args[1]).unwrap();
    let text = std::fs::read_to_string(&args[2]).unwrap();
    let ours = std::fs::read_to_string(&args[3]).unwrap();
    let ours_set: std::collections::BTreeSet<u64> = ours.lines()
        .filter_map(|l| l.split('\t').next().and_then(|s| u64::from_str_radix(s, 16).ok())).collect();

    let mut hist: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut n = 0;
    for line in text.lines() {
        if !line.starts_with("[PATCH]") { continue }
        let Some(site) = line.split_whitespace().nth(1).and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()) else { continue };
        if ours_set.contains(&site) { continue }
        n += 1;

        let mut win = Vec::new();
        let mut va = site;
        for _ in 0..32 {
            if va < 4 { break }
            va -= 4;
            let Some(b) = img.read(VAddr(va), 4) else { break };
            let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            win.push(isa::decode(w, VAddr(va)));
        }
        win.reverse();
        let c = consts(&win);

        let Some(b) = img.read(VAddr(site), 4) else { continue };
        let bw = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let reg = (bw >> 5) & 0x1F;
        let mut def = None;
        for (i, ins) in win.iter().enumerate().rev() {
            if defs::written_reg(ins) == Some(reg) { def = Some(i); break }
        }
        let Some(i) = def else { *hist.entry("无定义(来自调用方)").or_default() += 1; continue };
        let dw = win[i].word;
        if !defs::is_load(dw) {
            *hist.entry("非加载定义").or_default() += 1;
            continue;
        }
        let base = (dw >> 5) & 0x1F;
        let base_known = c.get(i.saturating_sub(1)).and_then(|s| if base < 31 { s[base as usize] } else { None }).is_some();
        let idx = defs::index_reg(&win[i]);
        let idx_known = idx.map(|(r, _)| {
            c.get(i.saturating_sub(1)).and_then(|s| if r < 31 { s[r as usize] } else { None }).is_some()
        }).unwrap_or(true);
        let key = match (base_known, idx_known) {
            (true, true) => "加载：基址+索引都已知（地址可算）",
            (true, false) => "加载：基址已知、索引未知 → 表派发",
            (false, true) => "加载：基址未知（运行期指针）",
            (false, false) => "加载：基址与索引都未知",
        };
                *hist.entry(key).or_default() += 1;
        if key.starts_with("加载：基址+索引都已知") {
            println!("  可算地址却未解: {site:#x}  定义={dw:#010x}");
        }
        if key == "非加载定义" {
            println!("  非加载定义: {site:#x}  {dw:#010x}");
        }
    }
    println!("他们解出、我们未解 {n} 处的加载链状态：");
    let mut rows: Vec<_> = hist.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1));
    for (k, v) in rows { println!("  {k:<40} {v:>4}  {:.1}%", v as f64 / n as f64 * 100.0); }
}
