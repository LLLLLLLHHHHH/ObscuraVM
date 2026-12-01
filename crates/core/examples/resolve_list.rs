use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::{run, Budget};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let img = ElfImage::open(&path).unwrap();
    let sites = br_sites(&img, DetectOptions::default());
    // 默认阶梯（与 CLI deobf 一致）
    let mut ladder: Vec<(u32, bool, u32)> = vec![(64, false, 8), (150, true, 8)];
    if std::env::args().nth(2).as_deref() == Some("deep") {
        ladder.push((200, false, 16));
        ladder.push((200, true, 16));
    }
    for s in &sites {
        for &(steps, use_func, states) in &ladder {
            let entry = if use_func { match s.func_start { Some(f) => f, None => continue } } else { s.block_start };
            let o = run(&img, entry, Budget { max_steps: steps, max_states: states });
            if !o.complete { continue }
            if let Some(ts) = o.target_of(s.br) {
                let joined: Vec<String> = ts.iter().map(|t| format!("{t:x}")).collect();
                println!("{:x}\t{}", s.br, joined.join(","));
                break;
            }
        }
    }
}