use obscuravm_core::flow::{collect, BlockBuilder, ScanOptions, PRECISE, scan};
use obscuravm_core::image::ElfImage;
use obscuravm_core::rewrite::relocate::build_function;

fn main() {
    let mut a = std::env::args().skip(1);
    let src = a.next().unwrap();
    let golden = a.next().unwrap();
    let tsv = a.next().unwrap();

    let img = ElfImage::open(&src).unwrap();
    let gold = std::fs::read(&golden).unwrap();
    let scanned = scan(&img, PRECISE, ScanOptions::default(), None).unwrap();
    let mut bb = BlockBuilder::new(&img, scanned.prologues.iter().copied());

    let (mut ok, mut bad, mut err) = (0usize, 0usize, 0usize);
    let mut first_bad: Option<String> = None;

    for line in std::fs::read_to_string(&tsv).unwrap().lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let entry = u64::from_str_radix(f[0], 16).unwrap();
        let new_entry = u64::from_str_radix(f[1], 16).unwrap();
        let code_end = u64::from_str_radix(f[2], 16).unwrap();

        let c = collect(&mut bb, entry, &scanned.prologues, 8000);
        match build_function(&img, &mut bb, &c, new_entry, true, false) {
            Ok(built) => {
                if built.code_end != code_end {
                    bad += 1;
                    if first_bad.is_none() {
                        first_bad = Some(format!("entry={entry:x} code_end ours={:#x} gold={code_end:#x}", built.code_end));
                    }
                    continue;
                }
                let start = (new_entry - 0x2F5000) as usize + 0x2D9000;
                let end = start + built.code.len();
                if gold.len() >= end && gold[start..end] == built.code[..] {
                    ok += 1;
                } else {
                    bad += 1;
                    if first_bad.is_none() {
                        let mut diff = 0;
                        for i in 0..built.code.len().min(gold.len() - start) {
                            if gold[start + i] != built.code[i] { diff += 1; }
                        }
                        first_bad = Some(format!("entry={entry:x} bytes differ: {diff}/{}", built.code.len()));
                    }
                }
            }
            Err(_) => err += 1,
        }
    }
    println!("exact={ok} differ={bad} refused={err}");
    if let Some(b) = first_bad { println!("first: {b}"); }
}
