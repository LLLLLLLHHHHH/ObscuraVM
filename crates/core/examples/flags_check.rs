use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::solve::mem::Memory;
use obscuravm_core::solve::{step, Control, Regs, Value};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let words: Vec<u32> = [0x5280c4c9u32, 0x7128993fu32, 0x7128993f].to_vec();
    let _ = words;
    let mut regs = Regs::default();
    let mut mem = Memory::new(&img);
    for (pc, w) in [(0x2281a8u64, 0x5280c4c9u32), (0x2281d4, 0x7128993f)] {
        let b = img.read(VAddr(pc), 4).unwrap();
        let real = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        println!("pc={pc:#x} 期望 {w:#010x} 实际 {real:#010x}");
        let ctl = step(&img, &mut mem, &mut regs, pc);
        println!("   -> x9={:?} flags={:?}", regs.x(9).get(), regs.flags);
        let _ = ctl;
        let _ = Control::Next;
    }
    // 直接验证 flags 公式
    let a: u64 = 0x626;
    let b: u64 = 0x264;
    println!("手算: {} - {} = {:#x}", a, b, a.wrapping_sub(b));
    let _ = Value::Unknown;
}
