//! 单路径跟踪器：打印每条条件分支的判定依据，用于定位"判反方向"。
//!
//! 用法：`trace_branches <elf> <entry-hex> [max-steps]`

use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::{decode, Family};
use obscuravm_core::solve::mem::{Memory, STACK_BASE};
use obscuravm_core::solve::{step, Control, Regs, Value};

fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().expect("elf");
    let entry = u64::from_str_radix(a.next().expect("entry").trim_start_matches("0x"), 16).unwrap();
    let max_steps: u32 = a.next().map(|s| s.parse().unwrap()).unwrap_or(200);

    let img = ElfImage::open(&path).unwrap();
    let mut regs = Regs::default();
    regs.sp = Value::Known(STACK_BASE);
    let mut mem = Memory::new(&img);
    let mut pc = entry;

    for step_no in 0..max_steps {
        let Some(b) = img.read(VAddr(pc), 4) else {
            println!("{step_no:>3} {pc:x}: <undecodable>");
            break;
        };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let ins = decode(w, VAddr(pc));
        let before = regs.clone();
        let trace_detail = step_no >= 44;
        if trace_detail {
            let r = (w & 0x1F) as u32;
            println!("   {step_no:>3} {pc:>6x}: {w:#010x} {:?} rd=x{r} before={:?} after_step=..", ins.family, before.x(r).get().map(|v| format!("{v:x}")));
        }
        let c = step(&img, &mut mem, &mut regs, pc);

        match c {
            Control::Cond { taken, target } => {
                let rn = (w >> 5) & 0x1F;
                let flags = before.flags;
                println!(
                    "{step_no:>3} {pc:>6x}: {w:#010x} cond rn=x{rn}={:?} flags={:?} -> {:?}",
                    before.read_rn(rn).get().map(|v| format!("{v:x}")),
                    flags,
                    taken
                );
                match taken {
                    Some(true) => pc = target,
                    Some(false) => pc += 4,
                    None => {
                        println!("      unknown -> fallthrough");
                        pc += 4;
                    }
                }
            }
            Control::Jump(t) => {
                if ins.family == Family::Br {
                    println!("{step_no:>3} {pc:>6x}: br -> {t:x}");
                }
                pc = t;
            }
            Control::Next => {
                if matches!(ins.family, Family::Bl) {
                    println!("{step_no:>3} {pc:>6x}: bl");
                }
                pc += 4;
            }
            Control::Call(t) => {
                println!("{step_no:>3} {pc:>6x}: call {t:x}");
                pc = t;
            }
            Control::Stop(r) => {
                println!("{step_no:>3} {pc:>6x}: stop {r:?}");
                break;
            }
        }
    }
}
