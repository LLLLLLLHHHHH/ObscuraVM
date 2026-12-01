use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa;

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let site = u64::from_str_radix(std::env::args().nth(2).unwrap().trim_start_matches("0x"), 16).unwrap();
    let img = ElfImage::open(&path).unwrap();
    println!("--- window ---");
    let mut va = site.saturating_sub(4 * 12);
    while va <= site {
        if let Some(b) = img.read(VAddr(va), 4) {
            let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            let ins = isa::decode(w, VAddr(va));
            println!("  {va:>7x}: {w:#010x} {:?} target={:?}", ins.family, ins.target);
        }
        va += 4;
    }
    println!("--- 表内容探针（0x222fc 附近）---");
    for off in (0..24).step_by(4) {
        if let Some(b) = img.read(VAddr(0x222fc + off), 4) {
            let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            println!("  [0x{:x}] = {:#x}  (+adr基址后 = {:#x})", 0x222fc + off, v, 0x76d6cu64.wrapping_add(v as i32 as i64 as u64));
        }
    }
}
