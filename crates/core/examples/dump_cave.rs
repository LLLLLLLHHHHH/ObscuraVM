use obscuravm_core::image::{ElfImage, VAddr};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let cave: u64 = u64::from_str_radix(std::env::args().nth(2).unwrap().trim_start_matches("0x"), 16).unwrap();
    let img = ElfImage::open(&path).unwrap();
    for i in 0..16u64 {
        let at = cave + i * 4;
        let Some(b) = img.read(VAddr(at), 4) else { break };
        let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let ins = obscuravm_core::isa::decode(w, VAddr(at));
        println!("{at:#x}: {w:#010x}  {:?}  target={:?}", ins.family, ins.target.map(|t| format!("{:#x}", t.0)));
    }
    println!("--- 段范围 ---");
    for s in &img.segments {
        if s.kind == obscuravm_core::image::SegKind::Load {
            println!("  {:#x}..{:#x} (mem) filesz={:#x}", s.vaddr.0, s.vaddr.0 + s.memsz, s.filesz);
        }
    }
}
