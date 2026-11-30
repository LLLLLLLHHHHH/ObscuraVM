//! 内存区间描述：把 dump 里的每一块贴回它的虚拟地址与权限。
//!
//! 格式（每行一块，`#` 开头为注释）：
//!
//! ```text
//! # offset  vaddr  size  flags
//! 0x0       0x7f00000000  0x1000  rx
//! 0x1000    0x7f00001000  0x800   rw
//! ```
//!
//! 为什么需要它：dump 通常把多个映射拼成一段连续字节，如果整段都当可执行，
//! 数据区里"长得像 BR"的字会被算成站点，分类结果就与真实执行权限不一致。

use crate::diag::{Refusal, Result};
use crate::image::{FileOff, SegKind, Segment, VAddr};

/// 把权限文本（`r-x` / `rw` / `rx` …）解析成 `PT_LOAD` 的 flags 位。
fn parse_flags(text: &str) -> u32 {
    let mut flags = 4; // R：几乎所有映射都至少可读
    if text.contains('w') {
        flags |= 2;
    }
    if text.contains('x') {
        flags |= 1;
    }
    flags
}

/// 解析区间描述。空行与 `#` 注释被忽略。
pub fn parse(text: &str) -> Result<Vec<Segment>> {
    let mut out = Vec::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            return Err(Refusal::BadRegions {
                line: lineno as u32 + 1,
            });
        }
        let num = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16);
        let (Ok(offset), Ok(vaddr), Ok(size)) = (num(parts[0]), num(parts[1]), num(parts[2])) else {
            return Err(Refusal::BadRegions {
                line: lineno as u32 + 1,
            });
        };
        // 空块直接跳过：真实 dump 的段表里会带 memsz=0 的条目，
        // 为一条空记录否定整份描述并不合适。
        if size == 0 {
            continue;
        }
        out.push(Segment {
            kind: SegKind::Load,
            offset: FileOff(offset),
            vaddr: VAddr(vaddr),
            filesz: size,
            memsz: size,
            flags: parse_flags(parts[3]),
        });
    }
    if out.is_empty() {
        return Err(Refusal::BadRegions { line: 0 });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ranges_with_permissions() {
        let text = "\
# offset vaddr size flags
0x0     0x1000  0x800  rx
0x800   0x2000  0x400  rw
";
        let regions = parse(text).unwrap();
        assert_eq!(regions.len(), 2);
        assert!(regions[0].is_exec());
        assert!(!regions[1].is_exec());
        assert_eq!(regions[1].vaddr.0, 0x2000);
        assert_eq!(regions[1].offset.0, 0x800);
    }

    #[test]
    fn skips_zero_size_entries() {
        let text = "0x0 0x1000 0x800 rx\n0x800 0x2000 0x0 rw\n";
        assert_eq!(parse(text).unwrap().len(), 1);
    }

    #[test]
    fn rejects_malformed_line() {
        assert!(parse("0x0 0x1000\n").is_err());
        assert!(parse("0x0 0x1000 0x800 rx\n0xzz 0x2000 0x400 rw\n").is_err());
    }

    #[test]
    fn empty_is_error() {
        assert!(parse("# nothing\n").is_err());
    }
}
