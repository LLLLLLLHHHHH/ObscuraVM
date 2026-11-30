use obscuravm_core::flow::prologue::PRECISE;
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::decode;

fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().unwrap();
    let start = u64::from_str_radix(a.next().unwrap().trim_start_matches("0x"), 16).unwrap();
    let n: u64 = a.next().unwrap().parse().unwrap();
    let img = ElfImage::open(&path).unwrap();
    for i in 0..n {
        let va = start + i*4;
        if let Some(b) = img.read(VAddr(va), 4) {
            let w = u32::from_le_bytes([b[0],b[1],b[2],b[3]]);
            let ins = decode(w, VAddr(va));
            let pro = if PRECISE.hit(w) { " PROLOGUE" } else { "" };
            println!("{:x}: {:#010x} {:?}{}", va, w, ins.family, pro);
        }
    }
}
