use obscuravm_core::flow::islands;
use obscuravm_core::image::ElfImage;

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let isl = islands::find(&img);
    let entries: u64 = isl.iter().map(|i| i.len()).sum();
    println!("islands={} entries={}", isl.len(), entries);
    for i in isl.iter().take(5) {
        println!("  {:x}..{:x} len={} targets={}", i.start, i.end, i.len(), i.targets.len());
    }
}
