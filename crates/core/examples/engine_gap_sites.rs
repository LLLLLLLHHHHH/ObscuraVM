use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::{run, Budget};

fn main() {
    let so = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&so).unwrap();
    for s in &br_sites(&img, DetectOptions::default()) {
        let entry = s.func_start.unwrap_or(s.block_start);
        let o = run(&img, entry, Budget { max_steps: 150, max_states: 8 });
        if o.candidates(s.br).is_some() { continue }
        let c = obscuravm_core::diag::cause::classify(&img, s.br);
        if c.contains("引擎缺口") { println!("{:#x}  {}", s.br, c); }
    }
}
