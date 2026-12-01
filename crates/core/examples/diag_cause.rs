fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = obscuravm_core::image::ElfImage::open(&path).unwrap();
    let r = obscuravm_core::diag::diagnose::diagnose(&img, false);
    println!("站点 {}  解出 {}  未解 {}", r.sites, r.resolved, r.unresolved());
    for (k, v) in &r.causes { println!("  {k:<34} {v:>5}"); }
}
