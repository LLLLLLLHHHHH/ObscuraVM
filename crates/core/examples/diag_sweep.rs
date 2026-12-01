use std::path::{Path, PathBuf};

fn main() {
    let Some(root) = std::env::args().nth(1) else {
        eprintln!("用法: diag_sweep <样本目录>");
        return;
    };
    let mut files: Vec<PathBuf> = Vec::new();
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() { walk(&p, out) }
                else if p.extension().map(|x| x == "so").unwrap_or(false) { out.push(p) }
            }
        }
    }
    walk(Path::new(&root), &mut files);
    files.sort();
    for f in files {
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        println!("--- {name}");
        let bytes = std::fs::read(&f).unwrap();
        let v = obscuravm_core::triage::verdict(&obscuravm_core::triage::probe(&bytes));
        if v != "static-ok" { println!("  跳过: {v}"); continue }
        let Ok(img) = obscuravm_core::image::ElfImage::open(&f) else { println!("  打不开"); continue };
        let r = obscuravm_core::diag::diagnose::diagnose(&img, false);
        println!("  sites={} resolved={}", r.sites, r.resolved);
    }
}
