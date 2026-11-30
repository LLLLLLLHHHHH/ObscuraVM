use obscuravm_core::flow::{br_sites, interproc, DetectOptions};
use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::Budget;

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let sites = br_sites(&img, DetectOptions::default());
    let t0 = std::time::Instant::now();
    let extra = interproc::resolve(&img, &sites, Budget { max_steps: 150, ..Default::default() });
    println!(
        "sites={}  interproc_resolved={}  elapsed={:?}",
        sites.len(),
        extra.len(),
        t0.elapsed()
    );
    for (br, tgts) in extra.iter().take(10) {
        println!("  br={br:x} -> {:x?}", tgts);
    }
}
