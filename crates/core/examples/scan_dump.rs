//! 导出扫描结果（逐项），用于与备份实现做集合级对拍。
//!
//! 输出：`<policy>\tP|T|C\t<addr>[\t<dst>]`，按 policy、类型、地址排序。

use obscuravm_core::flow::{scan, ScanOptions, PRECISE, RECALL};
use obscuravm_core::image::ElfImage;

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().expect("usage: scan_dump <elf> [include_last=0|1]");
    let include_last = args.next().map(|s| s != "0").unwrap_or(true);
    let img = ElfImage::open(&path).expect("open failed");

    for policy in [RECALL, PRECISE] {
        let r = scan(&img, policy, ScanOptions { include_last_word: include_last }, None)
            .expect("scan");
        for a in &r.prologues {
            println!("{}\tP\t{:x}", policy.name, a);
        }
        for (s, d) in &r.tail_edges {
            println!("{}\tT\t{:x}\t{:x}", policy.name, s, d);
        }
        for a in &r.call_targets {
            println!("{}\tC\t{:x}", policy.name, a);
        }
    }
}
