use std::collections::BTreeSet;

use obscuravm_core::flow::{br_sites, interproc, DetectOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa;
use obscuravm_core::solve::mem::{Memory, STACK_BASE};
use obscuravm_core::solve::{step, Budget, Control, Regs, Value};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let sites = br_sites(&img, DetectOptions::default());

    // 找一个"入口寄存器"形态的站点
    let mut target = None;
    for s in &sites {
        let entry = s.func_start.unwrap_or(s.block_start);
        let out = obscuravm_core::solve::run(&img, entry, Budget { max_steps: 150, ..Default::default() });
        if let Some(Value::Sym(_)) = out.br_values.get(&s.br) {
            target = Some(*s);
            break;
        }
    }
    let Some(site) = target else { println!("没有入口寄存器形态"); return };
    println!("站点 {:x}（块 {:x}，函数 {:?}）", site.br, site.block_start, site.func_start);

    // 找它的调用者
    let func = site.func_start.unwrap_or(site.block_start);
    let mut want = BTreeSet::new();
    want.insert(func);
    let calls = interproc::call_sites(&img, &want);
    println!("指向该函数的 bl 调用点: {}", calls.len());

    for &(call_pc, _) in calls.iter().take(4) {
        println!("--- 调用点 {call_pc:x} 之前的窗口 ---");
        let mut va = call_pc.saturating_sub(4 * 8);
        while va <= call_pc {
            if let Some(b) = img.read(VAddr(va), 4) {
                let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let ins = isa::decode(w, VAddr(va));
                println!("   {va:>7x}: {w:#010x} {:?} target={:?}", ins.family, ins.target);
            }
            va += 4;
        }
    }
    let _ = (Memory::new(&img), STACK_BASE, Regs::default(), step, Control::Next);
}
