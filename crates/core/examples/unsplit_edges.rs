use std::collections::BTreeSet;

use obscuravm_core::flow::{br_sites, collect, dispatch, scan, select_entries, BlockBuilder, DetectOptions, ScanOptions, PRECISE};
use obscuravm_core::image::ElfImage;
use obscuravm_core::rewrite::relocate::build_function;

fn run(img: &ElfImage, use_dispatch: bool) -> (usize, usize, u64) {
    let scanned = scan(img, PRECISE, ScanOptions::default(), None).unwrap();
    let mut bb = BlockBuilder::new(img, scanned.prologues.iter().copied());
    if use_dispatch {
        let sites = br_sites(img, DetectOptions::default());
        let items = dispatch::recognize(img, &sites);
        bb.set_br_targets(dispatch::to_br_targets(&items));
    }
    let sel = select_entries(&mut bb, &scanned.prologues, &scanned.call_targets);
    let mut built = 0usize;
    let mut cursor = 0x2F5000u64;
    for e in &sel.entries {
        let c = collect(&mut bb, *e, &scanned.prologues, 8000);
        if let Ok(b) = build_function(img, &mut bb, &c, cursor, true, false) {
            if b.addr_map.len() >= 8 {
                cursor = obscuravm_core::rewrite::relocate::align_up(b.end(), 0x10);
                built += 1;
            }
        }
    }
    (sel.entries.len(), built, cursor - 0x2F5000)
}

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let a = run(&img, false);
    let b = run(&img, true);
    println!("{:<26} 默认: candidates={:<6} built={:<5} cave={:#x}", std::path::Path::new(&path).file_name().unwrap().to_string_lossy(), a.0, a.1, a.2);
    println!("{:<26} 开派发: candidates={:<6} built={:<5} cave={:#x}", "", b.0, b.1, b.2);
}
