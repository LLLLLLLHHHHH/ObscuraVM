use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::ElfImage;

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let limit: usize = std::env::args().nth(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let img = ElfImage::open(&path).unwrap();
    let sites = br_sites(&img, DetectOptions::default());
    println!("total br sites: {}", sites.len());
    for s in sites.iter().take(limit) {
        println!("br={:x} block={:x} func={:?}", s.br, s.block_start, s.func_start);
    }
}
