//! 端到端：打开镜像 → 识别 BR 站点 → 阶梯求解 → 就地补丁 → 写出新镜像。
//!
//! 用法：`deobf <in.so> <out.so> [--deep]`

use obscuravm_core::flow::resolve;
use obscuravm_core::image::ElfImage;
use obscuravm_core::rewrite::{apply, plan};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let deep = args.iter().any(|a| a == "--deep");
    let paths: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let (Some(input), Some(output)) = (paths.first(), paths.get(1)) else {
        eprintln!("usage: deobf <in.so> <out.so> [--deep]");
        std::process::exit(2);
    };

    let img = ElfImage::open(input).expect("open input");
    let (sites, resolved) = resolve(&img, deep);

    let patches = plan(&img, &sites, &resolved);
    let bytes = apply(&img, &patches).expect("apply");
    std::fs::write(output, &bytes).expect("write output");

    println!("br sites   : {}", sites.len());
    println!("resolved   : {}", resolved.len());
    println!("patched    : {}", patches.patches.len());
    println!("refused    : {}", patches.refusals.len());
    println!("output     : {} ({} bytes)", output, bytes.len());
}
