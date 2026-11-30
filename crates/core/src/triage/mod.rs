//! 分诊：不打开引擎，先判断"这是什么、能不能处理"。
//!
//! 判决只用通用特征——魔数、熵、ELF 结构，不含任何厂商知识：
//!
//! * `Elf`：标准 ELF，可走完整管线；
//! * `Dex`：`dex\n0xx` 魔数（常见于把 DEX 塞进 .so 的保护方案）；
//! * `Custom`：可打印的版本串开头（自定义容器）；
//! * `Unknown`：其余。
//!
//! 熵用来判断"内容是否被加密"：接近 8 bit/byte 基本可判定为密文。

use crate::image::ElfImage;

#[derive(Clone, Debug, PartialEq)]
pub enum Container {
    Elf { class: u8, machine: u16 },
    Dex { version: String },
    Custom { tag: String },
    Unknown,
}

impl Container {
    pub fn label(&self) -> String {
        match self {
            Container::Elf { class, machine } => {
                let c = match class {
                    1 => "ELF32",
                    2 => "ELF64",
                    _ => "ELF?",
                };
                let m = match machine {
                    40 => "ARM",
                    183 => "AArch64",
                    3 => "x86",
                    62 => "x86_64",
                    other => return format!("{c} machine={other}"),
                };
                format!("{c}/{m}")
            }
            Container::Dex { version } => format!("DEX {version}"),
            Container::Custom { tag } => format!("custom({tag})"),
            Container::Unknown => "unknown".to_string(),
        }
    }
}

/// 分诊结果。
#[derive(Clone, Debug)]
pub struct Probe {
    pub container: Container,
    /// 整文件熵（bit/byte），0..8
    pub entropy: f64,
    pub size: usize,
    /// ELF 专属：段数、可执行字节数、段表是否健康
    pub elf: Option<ElfFacts>,
}

#[derive(Clone, Debug)]
pub struct ElfFacts {
    pub segments: usize,
    pub exec_bytes: u64,
    pub relocations: usize,
    pub section_headers_ok: bool,
    pub bss: Option<(u64, u64)>,
}

/// Shannon 熵（bit/byte）。
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for b in bytes {
        freq[*b as usize] += 1;
    }
    let n = bytes.len() as f64;
    freq.iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

fn ascii_tag(bytes: &[u8]) -> Option<String> {
    let head = bytes.get(..16)?;
    let end = head.iter().position(|b| *b == 0).unwrap_or(head.len());
    if end < 3 {
        return None;
    }
    let s = &head[..end];
    if s.iter().all(|b| (0x20..0x7f).contains(b)) {
        Some(String::from_utf8_lossy(s).into_owned())
    } else {
        None
    }
}

/// 对一段字节做分诊。
pub fn probe(bytes: &[u8]) -> Probe {
    let container = if bytes.starts_with(b"\x7fELF") && bytes.len() >= 20 {
        Container::Elf {
            class: bytes[4],
            machine: u16::from_le_bytes([bytes[18], bytes[19]]),
        }
    } else if bytes.starts_with(b"dex\n") {
        let version = bytes
            .get(4..7)
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_default();
        Container::Dex { version }
    } else if let Some(tag) = ascii_tag(bytes) {
        Container::Custom { tag }
    } else {
        Container::Unknown
    };

    let elf = if bytes.starts_with(b"\x7fELF") {
        ElfImage::parse(bytes.to_vec()).ok().map(|img| ElfFacts {
            segments: img.segments.len(),
            exec_bytes: img
                .segments
                .iter()
                .filter(|s| s.is_exec())
                .map(|s| s.filesz)
                .sum(),
            relocations: img.relocations.len(),
            section_headers_ok: section_headers_ok(bytes),
            bss: img.bss.map(|(lo, hi)| (lo.0, hi.0)),
        })
    } else {
        None
    };

    Probe {
        container,
        entropy: entropy(bytes),
        size: bytes.len(),
        elf,
    }
}

/// 段表是否健康：`e_shoff/e_shnum/e_shentsize` 自洽且落在文件内。
///
/// 加固样本常把段表清零或指向文件外——这正是我们要先探测的事实。
pub fn section_headers_ok(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 {
        return false;
    }
    let shoff = u64::from_le_bytes(bytes[0x28..0x30].try_into().unwrap()) as usize;
    let shentsize = u16::from_le_bytes(bytes[0x3a..0x3c].try_into().unwrap()) as usize;
    let shnum = u16::from_le_bytes(bytes[0x3c..0x3e].try_into().unwrap()) as usize;
    shnum > 0
        && shentsize >= 0x40
        && shoff > 0
        && shoff.saturating_add(shnum.saturating_mul(shentsize)) <= bytes.len()
}

/// 一句话判定"能不能处理"。
pub fn verdict(p: &Probe) -> &'static str {
    match (&p.container, &p.elf) {
        (Container::Elf { .. }, Some(_)) if p.entropy < 7.5 => "static-ok",
        (Container::Elf { .. }, Some(_)) => "elf-but-high-entropy",
        (Container::Elf { .. }, None) => "elf-unparsable",
        (Container::Dex { .. }, _) => "dex-payload",
        (Container::Custom { .. }, _) => "custom-container",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_is_zero_for_constant() {
        assert_eq!(entropy(&[0u8; 1024]), 0.0);
    }

    #[test]
    fn entropy_approaches_eight_for_random() {
        let mut buf = Vec::new();
        let mut x: u32 = 12345;
        for _ in 0..65536 {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            buf.push((x >> 24) as u8);
        }
        assert!(entropy(&buf) > 7.9);
    }

    #[test]
    fn detects_dex_magic() {
        let mut b = b"dex\n035\0".to_vec();
        b.resize(64, 0);
        assert!(matches!(probe(&b).container, Container::Dex { .. }));
    }

    #[test]
    fn detects_version_string_container() {
        let mut b = b"1.1.4\0\0\0\0\0\0\0\0\0\0\0".to_vec();
        b.extend_from_slice(&[0xaa; 32]);
        match probe(&b).container {
            Container::Custom { tag } => assert_eq!(tag, "1.1.4"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn rejects_random_as_unknown() {
        let b: Vec<u8> = (0..64).map(|i| (i * 37 + 11) as u8).collect();
        assert!(matches!(probe(&b).container, Container::Unknown));
    }
}
