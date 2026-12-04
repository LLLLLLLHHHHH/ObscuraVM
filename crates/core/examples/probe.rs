//! 从任意起点跑一次，报告某个 BR 的解与停止原因。
//!
//! 用法：`probe <elf> <entry-hex> <br-hex> [budget]`

use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::{run, Budget};

fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().expect("elf");
    let entry = u64::from_str_radix(a.next().expect("entry").trim_start_matches("0x"), 16).unwrap();
    let br = u64::from_str_radix(a.next().expect("br").trim_start_matches("0x"), 16).unwrap();
    let budget: u32 = a.next().map(|s| s.parse().unwrap()).unwrap_or(150);

    let img = ElfImage::open(&path).unwrap();
    let out = run(
        &img,
        entry,
        Budget {
            max_steps: budget,
            ..Default::default()
        },
    );
    println!(
        "entry={entry:x} br={br:x} steps={} states={} truncated={}",
        out.steps, out.states, out.is_truncated()
    );
    println!("resolved(br)   = {:?}", out.resolved(br).map(|t| format!("{t:x}")));
    println!("candidates(br) = {:?}", out.candidates(br).map(|s| {
        s.iter().map(|t| format!("{t:x}")).collect::<Vec<_>>()
    }));
    println!("resolved all   = {}", out.resolved_all().len());
    println!("stops          = {:?}", out.stops);
}
