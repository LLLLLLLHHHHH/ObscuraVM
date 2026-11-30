//! 逐条打印一个站点的执行轨迹：寄存器写入、访存地址与读到的值。
//!
//! 用法：`trace_verbose <elf> <br-addr>`

use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::decode;
use obscuravm_core::solve::mem::Memory;
use obscuravm_core::solve::{step, Control, Regs, Value};

fn rd(w: u32) -> u32 {
    w & 0x1F
}
fn rn(w: u32) -> u32 {
    (w >> 5) & 0x1F
}

fn kind_of(w: u32) -> &'static str {
    match w & 0xFFC0_0000 {
        0x3900_0000 => "STRB",
        0x3940_0000 => "LDRB",
        0x7900_0000 => "STRH",
        0x7940_0000 => "LDRH",
        0xB900_0000 => "STRw",
        0xB940_0000 => "LDRw",
        0xF900_0000 => "STRx",
        0xF940_0000 => "LDRx",
        0xA900_0000 => "STP.o",
        0xA980_0000 => "STP.pre",
        0xA880_0000 => "STP.post",
        0xA940_0000 => "LDP.o",
        0xA9C0_0000 => "LDP.pre",
        0xA8C0_0000 => "LDP.post",
        _ => "",
    }
}

fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().expect("elf");
    let br = u64::from_str_radix(a.next().expect("br").trim_start_matches("0x"), 16).unwrap();

    let img = ElfImage::open(&path).expect("open");
    let sites = br_sites(&img, DetectOptions::default());
    let site = sites.iter().find(|s| s.br == br).expect("site");
    println!(
        "br={:x} block={:x} func={:?}",
        site.br, site.block_start, site.func_start
    );

    let mut regs = Regs::default();
    regs.sp = Value::Known(obscuravm_core::solve::mem::STACK_BASE);
    let mut mem = Memory::new(&img);
    let override_start = std::env::args().nth(3);
    let mut pc = match override_start {
        Some(s) => u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap(),
        None => site.block_start,
    };

    for _ in 0..80 {
        let Some(b) = img.read(VAddr(pc), 4) else { break };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let ins = decode(w, VAddr(pc));
        let tag = kind_of(w);
        let before_rd = regs.x(rd(w));
        let before_rn = regs.read_rn(rn(w));
        let c = step(&img, &mut mem, &mut regs, pc);

        let mut note = String::new();
        if !tag.is_empty() {
            if let Some(base) = before_rn.get() {
                let size = match tag {
                    "LDRB" | "STRB" => 1,
                    "LDRH" | "STRH" => 2,
                    "LDRw" | "STRw" => 4,
                    _ => 8,
                };
                let off = ((w >> 10) & 0xFFF) as u64 * size as u64;
                note = format!(" {tag} base={base:x} addr={:x}", base.wrapping_add(off));
            } else {
                note = format!(" {tag} base=?");
            }
        }
        println!(
            "{:x}: {:#010x} {:?} rn={:?} rd_before={:?} rd_after={:?} -> {:?}{}",
            pc,
            w,
            ins.family,
            before_rn.get().map(|v| format!("{v:x}")),
            before_rd.get().map(|v| format!("{v:x}")),
            regs.x(rd(w)).get().map(|v| format!("{v:x}")),
            c,
            note
        );

        match c {
            Control::Next => pc += 4,
            Control::Jump(t) => {
                println!("  => jump {t:x}");
                break;
            }
            Control::Cond { taken, target } => match taken {
                Some(true) => {
                    println!("  => cond taken -> {target:x}");
                    pc = target;
                }
                Some(false) => {
                    println!("  => cond not taken");
                    pc += 4;
                }
                None => {
                    println!("  => cond unknown, stop (target {target:x})");
                    break;
                }
            },
            Control::Call(t) => {
                println!("  => call {t:x}");
                pc = t;
            }
            Control::Stop(r) => {
                println!("  => stop {r:?}");
                break;
            }
        }
    }
}
