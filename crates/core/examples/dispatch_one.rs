use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::flow::{dispatch, br_sites, DetectOptions};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let site = u64::from_str_radix(std::env::args().nth(2).unwrap().trim_start_matches("0x"), 16).unwrap();
    let img = ElfImage::open(&path).unwrap();

    // 表内容（按 adr 基址 + 表地址推算）
    println!("--- 表 0x25430 ---");
    for off in (0..40).step_by(4) {
        if let Some(b) = img.read(VAddr(0x25430 + off), 4) {
            let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i32;
            let t = 0x76d64u64.wrapping_add(v as i64 as u64);
            let ok = obscuravm_core::solve::is_instruction_address(&img, t);
            println!("  [{:#x}] = {:#x} -> {:#x} 合法={}", 0x25430 + off, v, t, ok);
        }
    }

    println!("--- 识别结果 ---");
    let sites = br_sites(&img, DetectOptions::default());
    let s = sites.iter().find(|s| s.br == site).unwrap();
    println!("site: br={:x} block={:x} func={:?}", s.br, s.block_start, s.func_start);
    match dispatch::recognize_site(&img, s) {
        Some(d) => println!("识别成功: table={:#x} bound={:?} targets={:x?}", d.table, d.bound, d.targets),
        None => println!("识别失败"),
    }
}
