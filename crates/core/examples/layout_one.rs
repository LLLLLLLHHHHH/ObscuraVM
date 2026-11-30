use obscuravm_core::flow::{collect, BlockBuilder, ScanOptions, scan, PRECISE};
use obscuravm_core::image::ElfImage;
use obscuravm_core::rewrite::relocate::build_function;

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let entry = u64::from_str_radix(
        std::env::args().nth(2).unwrap().trim_start_matches("0x"), 16).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let scanned = scan(&img, PRECISE, ScanOptions::default(), None).unwrap();
    let mut bb = BlockBuilder::new(&img, scanned.prologues.iter().copied());
    let c = collect(&mut bb, entry, &scanned.prologues, 8000);
    println!("blocks={} insns={}", c.blocks.len(), c.blocks.iter().map(|b| b.insns.len()).sum::<usize>());
    match build_function(&img, &mut bb, &c, 0x2F5000, true, false) {
        Ok(b) => println!("new_entry={:#x} code_end={:#x} islands={} blob={}",
            b.new_entry(), b.code_end, b.islands.len(), b.island_blob.len()),
        Err(p) => println!("problems: {:?}", &p[..p.len().min(5)]),
    }
}
