//! 单路径跑到指定地址，打印当时的寄存器快照。
//!
//! 用法：`peek <elf> <entry-hex> <stop-pc-hex> [max-steps]`

use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::solve::mem::{Memory, STACK_BASE};
use obscuravm_core::solve::{step, Control, Regs, Value};

fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().expect("elf");
    let entry = u64::from_str_radix(a.next().expect("entry").trim_start_matches("0x"), 16).unwrap();
    let stop_pc =
        u64::from_str_radix(a.next().expect("stop").trim_start_matches("0x"), 16).unwrap();
    let max_steps: u32 = a.next().map(|s| s.parse().unwrap()).unwrap_or(400);

    let img = ElfImage::open(&path).unwrap();
    let mut regs = Regs::default();
    regs.sp = Value::Known(STACK_BASE);
    let mut mem = Memory::new(&img);
    let mut pc = entry;

    for _ in 0..max_steps {
        if pc == stop_pc {
            println!("reached {pc:x}");
            for i in 0..31u32 {
                if let Some(v) = regs.x(i).get() {
                    println!("  x{i:<2} = {v:#x}");
                }
            }
            return;
        }
        match step(&img, &mut mem, &mut regs, pc) {
            Control::Next => pc += 4,
            Control::Jump(t) => pc = t,
            Control::Cond { taken, target } => match taken {
                Some(true) => pc = target,
                Some(false) => pc += 4,
                None => pc += 4, // 单路径：未知条件按 fallthrough 走
            },
            Control::Call(t) => pc = t,
            Control::Stop(r) => {
                println!("stopped at {pc:x}: {r:?} (never reached {stop_pc:x})");
                return;
            }
        }
    }
    println!("budget exhausted before reaching {stop_pc:x}");
}
