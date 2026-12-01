use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa;
use obscuravm_core::solve::mem::{Memory, STACK_BASE};
use obscuravm_core::solve::{step, Budget, Control, Regs, Value};

fn show(v: &Value) -> String {
    match v {
        Value::Known(x) => format!("{x:#x}"),
        Value::Sym(i) => format!("x{i}(入口)"),
        Value::Op(op, a, b) => format!("{op:?}({}, {})", show(a), show(b)),
        Value::Unknown => "未知".into(),
    }
}

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let site = u64::from_str_radix(std::env::args().nth(2).unwrap().trim_start_matches("0x"), 16).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let sites = br_sites(&img, DetectOptions::default());
    let s = sites.iter().find(|s| s.br == site).expect("站点不存在");
    println!("site={:x} block={:x} func={:?}", s.br, s.block_start, s.func_start);

    let mut regs = Regs::default();
    regs.sp = Value::Known(STACK_BASE);
    regs.set_rd(29, Value::Known(STACK_BASE));
    let mut mem = Memory::new(&img);
    let mut pc = std::env::args().nth(3).map(|x| u64::from_str_radix(x.trim_start_matches("0x"),16).unwrap()).unwrap_or(s.block_start);
    for _ in 0..60 {
        let b = img.read(VAddr(pc), 4).unwrap();
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let ins = isa::decode(w, VAddr(pc));
        let br_reg = (w >> 5) & 0x1F;
        let before = if pc == s.br { Some(show(&regs.x(br_reg))) } else { None };
        let ctl = step(&img, &mut mem, &mut regs, pc);
        if let Some(v) = before {
            println!("  {pc:#x}: br x{br_reg} <- {v}   x10={:?} x11={:?} x12={:?} flags={:?}", regs.x(10).get(), regs.x(11).get(), regs.x(12).get(), regs.flags);
        } else {
            println!("  {pc:#x}: {w:#010x} {:?}  flags={:?}", ins.family, regs.flags);
        }
        match ctl {
            Control::Next => pc += 4,
            Control::Jump(t) => { println!("  -> 跳转 {t:#x}（出块，停止跟踪）"); break }
            Control::Cond { .. } => { println!("  -> 条件分支（出块）"); break }
            Control::Call(_) => { println!("  -> 调用"); break }
            Control::Stop(r) => { println!("  -> 停止 {r:?}"); break }
        }
        if pc == s.br + 4 { break }
    }
    let _ = Budget::default();
}
