use obscuravm_core::image::{ElfImage, VAddr};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let img = ElfImage::open(&args[1]).unwrap();
    let text = std::fs::read_to_string(&args[2]).unwrap();
    let (mut total, mut bad, mut zero) = (0, 0, 0);
    let mut samples = Vec::new();
    for line in text.lines() {
        if !line.starts_with("[PATCH]") || !line.contains("(B ") { continue }
        let site = line.split_whitespace().nth(1).unwrap().trim_start_matches("0x");
        let Some(_site) = u64::from_str_radix(site, 16).ok() else { continue };
        let t = line.split("--->").nth(1).unwrap().split_whitespace().next().unwrap().trim_start_matches("0x");
        let Some(target) = u64::from_str_radix(t, 16).ok() else { continue };
        total += 1;
        if target == 0 { zero += 1; }
        if !obscuravm_core::solve::is_instruction_address(&img, target) {
            bad += 1;
            if samples.len() < 5 { samples.push((line.split_whitespace().nth(1).unwrap().to_string(), t.to_string())) }
        }
    }
    println!("单目标 B patch {total} 处：");
    println!("  目标 = 0      : {zero}");
    println!("  目标非合法指令: {bad}  ({:.1}%)", bad as f64 / total as f64 * 100.0);
    for (s, t) in samples { println!("    例: {s} -> 0x{t}"); }
    let _ = VAddr(0);
}
