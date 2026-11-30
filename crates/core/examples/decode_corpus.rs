//! 把可执行段里每个字的解码结果按固定格式导出，供与备份实现逐行比对。
//!
//! 输出：`<vaddr hex>\t<family>\t<kind>\t<target hex 或空>`
//! family/kind 用的是与备份实现枚举 **值** 相同的字符串，便于直接 diff。

use std::io::Write;

use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::{decode, Family, Kind};

fn family_value(f: Family) -> &'static str {
    match f {
        Family::B => "b",
        Family::Bl => "bl",
        Family::Br => "br",
        Family::Blr => "blr",
        Family::BCond => "b.cond",
        Family::Cbz => "cbz",
        Family::Tbz => "tbz",
        Family::LdrLiteral => "ldr_literal",
        Family::Adr => "adr",
        Family::Adrp => "adrp",
        Family::Ret => "ret",
        Family::Eret => "eret",
        Family::Udf => "udf",
        Family::Hint => "hint",
        Family::Other => "other",
    }
}

fn kind_value(k: Kind) -> &'static str {
    match k {
        Kind::Branch => "branch",
        Kind::Call => "call",
        Kind::Cond => "cond",
        Kind::Return => "return",
        Kind::Indirect => "indirect",
        Kind::IndirectCall => "indirect_call",
        Kind::Terminal => "terminal",
        Kind::Pcrel => "pcrel",
        Kind::Plain => "plain",
    }
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: decode_corpus <elf>");
    let img = ElfImage::open(&path).expect("open failed");
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());

    for seg in img.exec_segments() {
        let Ok(data) = usize::try_from(seg.filesz).map(|n| img.read(seg.vaddr, n)) else {
            continue;
        };
        let Some(data) = data else { continue };
        for (i, word) in data.chunks_exact(4).enumerate() {
            let w = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
            let va = VAddr(seg.vaddr.0 + i as u64 * 4);
            let ins = decode(w, va);
            let target = ins
                .target
                .map(|t| format!("{:x}", t.0))
                .unwrap_or_default();
            writeln!(
                out,
                "{:x}\t{}\t{}\t{}",
                va.0,
                family_value(ins.family),
                kind_value(ins.kind),
                target
            )
            .expect("write");
        }
    }
}
