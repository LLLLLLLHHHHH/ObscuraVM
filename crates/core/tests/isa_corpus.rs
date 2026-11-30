//! 语料级自检：每一个 PC 相对字的"解码 → 重编码"必须逐位还原。
//!
//! 这条断言不需要任何外部基准：如果编码器的保留掩码写错，round-trip 立刻不成立。
//! 需要 `OBSCURAVM_FIXTURE` 指向样本；缺失时跳过（不在仓库里放样本）。

use obscuravm_core::image::{ElfImage, VAddr};
use obscuravm_core::isa::{decode, roundtrips};

#[test]
fn every_pcrel_word_roundtrips() {
    let Ok(path) = std::env::var("OBSCURAVM_FIXTURE") else {
        return;
    };
    if !std::path::Path::new(&path).exists() {
        return;
    }
    let img = ElfImage::open(&path).expect("open fixture");

    let (mut checked, mut bad) = (0usize, 0usize);
    let mut first_bad = String::new();
    for seg in img.exec_segments() {
        let Some(data) = img.read(seg.vaddr, seg.filesz as usize) else {
            continue;
        };
        for (i, chunk) in data.chunks_exact(4).enumerate() {
            let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let at = VAddr(seg.vaddr.0 + i as u64 * 4);
            let ins = decode(word, at);
            let Some(target) = ins.target else { continue };
            checked += 1;
            if !roundtrips(word, ins.family, at, target) {
                bad += 1;
                if first_bad.is_empty() {
                    first_bad = format!("{at:?} {word:#010x} {:?}", ins.family);
                }
            }
        }
    }

    assert!(checked > 0, "no PC-relative instruction found");
    assert_eq!(bad, 0, "{bad}/{checked} failed; first: {first_bad}");
}
