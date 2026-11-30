//! 往返验证：把 ELF 按**内存映射**摊平成 dump，再读回来，扫描结果必须完全一致。
//!
//! 这是"运行期解密后再分析"这条路的可行性证明：dumper 交给我们的是扁平内存 +
//! 一组映射（地址/长度/权限），只要按原样重建，剩下的管线不需要任何改动。
//!
//! 用法：`flat_roundtrip <elf>`

use obscuravm_core::flow::{scan, ScanOptions, PRECISE};
use obscuravm_core::image::{ElfImage, FileOff, SegKind, Segment, VAddr};

/// 模拟 dumper：把每个 PT_LOAD 摊到一段连续缓冲区，记录它在 dump 里的偏移。
fn dump_like_proc_mem(img: &ElfImage) -> (Vec<u8>, Vec<Segment>) {
    let mut buf: Vec<u8> = Vec::new();
    let mut regions: Vec<Segment> = Vec::new();

    for seg in &img.segments {
        let at = buf.len() as u64;
        if at % 0x1000 != 0 {
            buf.resize(((at / 0x1000) + 1) as usize * 0x1000, 0);
        }
        let at = buf.len() as u64;
        let n = seg.filesz as usize;
        buf.extend_from_slice(&img.bytes()[seg.offset.0 as usize..seg.offset.0 as usize + n]);
        // bss 部分补零，模拟已映射但未落盘的页
        let extra = (seg.memsz - seg.filesz) as usize;
        buf.resize(buf.len() + extra, 0);
        regions.push(Segment {
            kind: SegKind::Load,
            vaddr: seg.vaddr,
            offset: FileOff(at),
            filesz: seg.filesz,
            memsz: seg.memsz,
            flags: seg.flags,
        });
    }
    let _ = VAddr(0);
    (buf, regions)
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: flat_roundtrip <elf>");
    let img = ElfImage::open(&path).expect("open");

    let (dump, regions) = dump_like_proc_mem(&img);
    println!("dump: {} bytes, {} regions", dump.len(), regions.len());

    let flat = ElfImage::from_regions(dump, regions).expect("flat");

    let a = scan(&img, PRECISE, ScanOptions::default(), None).expect("scan elf");
    let b = scan(&flat, PRECISE, ScanOptions::default(), None).expect("scan flat");

    println!(
        "elf  : prologues={} tails={} calls={}",
        a.prologues.len(),
        a.tail_edges.len(),
        a.call_targets.len()
    );
    println!(
        "flat : prologues={} tails={} calls={}",
        b.prologues.len(),
        b.tail_edges.len(),
        b.call_targets.len()
    );

    let same = a.prologues == b.prologues
        && a.tail_edges == b.tail_edges
        && a.call_targets == b.call_targets;
    println!("identical: {same}");
    if !same {
        std::process::exit(1);
    }
}
