use obscuravm_core::flow::{islands, iter_words, islands::Island};
use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::{decode, Family};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let isl: Vec<Island> = islands::find(&img);
    if isl.is_empty() { println!("无岛"); return }
    let mut via_b = 0usize;
    let mut via_br_unknown = 0usize;
    for (_va, w) in iter_words(&img, Default::default()) {
        let ins = decode(w, VAddr(0));
        if ins.family == Family::B {
            if let Some(t) = ins.target {
                if islands::island_at(&isl, t.0).is_some() { via_b += 1 }
            }
        }
    }
    let _ = &mut via_br_unknown;
    println!("islands={} 被 B 指向的次数={}", isl.len(), via_b);
    println!("岛内条目总数={}", isl.iter().map(|i| i.len()).sum::<u64>());
}
