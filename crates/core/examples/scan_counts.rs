use obscuravm_core::flow::{classify, scan, ScanOptions, PRECISE, RECALL};
use obscuravm_core::image::ElfImage;
fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().unwrap();
    let include_last: bool = a.next().map(|s| s == "1").unwrap_or(true);
    let img = ElfImage::open(&path).unwrap();
    for policy in [RECALL, PRECISE] {
        let s = scan(&img, policy, ScanOptions { include_last_word: include_last }, None).unwrap();
        let c = classify(&s);
        println!("{}\t{}\t{}\t{}\t{}\t{}\t{}", policy.name, s.prologues.len(), s.tail_edges.len(), s.call_targets.len(), c.fragments.len(), c.shared.len(), c.expansions().len());
    }
}
