use std::collections::BTreeMap;

fn main() {
    let so = std::env::args().nth(1).unwrap();
    let list = std::env::args().nth(2).unwrap();
    let img = obscuravm_core::image::ElfImage::open(&so).unwrap();
    let text = std::fs::read_to_string(&list).unwrap();
    let mut hist: BTreeMap<String, usize> = BTreeMap::new();
    for line in text.lines() {
        let Ok(site) = u64::from_str_radix(line.trim(), 16) else { continue };
        let c = obscuravm_core::diag::cause::classify(&img, site);
        *hist.entry(c.to_string()).or_default() += 1;
    }
    println!("他们解出、我们未解 {} 处的成因：", hist.values().sum::<usize>());
    let mut rows: Vec<_> = hist.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1));
    for (k, v) in rows { println!("  {k:<34} {v:>4}"); }
}
