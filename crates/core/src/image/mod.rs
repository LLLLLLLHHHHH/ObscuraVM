//! 镜像：字节 ↔ 布局。
//!
//! 前提：目标镜像的 Section Header 已被有意破坏，因此**只读 program header**。
//! 这一层不理解"函数"、不反汇编，只回答"这段虚拟地址对应文件哪一块"。

pub mod regions;

use crate::diag::{Refusal, Result};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

pub const EM_AARCH64: u16 = 183;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;

const DT_NULL: i64 = 0;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;

/// 虚拟地址。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct VAddr(pub u64);

/// 文件偏移。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FileOff(pub u64);

impl fmt::Debug for VAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VAddr(0x{:x})", self.0)
    }
}

impl fmt::Debug for FileOff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FileOff(0x{:x})", self.0)
    }
}

impl fmt::Display for VAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:x}", self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SegKind {
    Load,
    Dynamic,
    Other(u32),
}

#[derive(Clone, Copy, Debug)]
pub struct Segment {
    pub kind: SegKind,
    pub offset: FileOff,
    pub vaddr: VAddr,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: u32,
}

impl Segment {
    pub fn is_exec(&self) -> bool {
        self.flags & 0b001 != 0
    }
    pub fn is_write(&self) -> bool {
        self.flags & 0b010 != 0
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Relocation {
    pub offset: VAddr,
    pub kind: u32,
    pub addend: i64,
}

/// `R_AARCH64_RELATIVE` 的编码值。
pub const R_AARCH64_RELATIVE: u32 = 1027;

/// 解析后的镜像。持有原始字节，派生数据按需计算。
pub struct ElfImage {
    bytes: Vec<u8>,
    pub entry: VAddr,
    pub machine: u16,
    pub segments: Vec<Segment>,
    pub relocations: Vec<Relocation>,
    /// 最后一个 `memsz > filesz` 的 PT_LOAD 的尾部区间
    pub bss: Option<(VAddr, VAddr)>,
    /// 重定位槽地址 → `relocations` 下标。按地址查槽是求值的热路径，不能线性扫。
    reloc_index: BTreeMap<u64, usize>,
}

impl fmt::Debug for ElfImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ElfImage")
            .field("size", &self.bytes.len())
            .field("entry", &self.entry)
            .field("machine", &self.machine)
            .field("segments", &self.segments.len())
            .field("relocations", &self.relocations.len())
            .field("bss", &self.bss)
            .finish()
    }
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(v)
}

impl ElfImage {
    /// 从磁盘读取。
    /// 按**内存映射**构造镜像：`regions` 给出每块在 dump 中的位置、虚拟地址与权限。
    ///
    /// 用途：加固壳在运行期解密 `.text` 后才给出真正的代码。静态解析看到的是密文，
    /// 但把解密后的内存按 `/proc/pid/maps` dump 出来，贴回原地址后整条管线照常工作。
    ///
    /// **必须带上权限**：若把整段当成可执行，数据区里"长得像 BR"的字也会被算成站点，
    /// 分类结果就会和真实执行权限不一致。`from_flat` 是"只有一段 RX"的简化版。
    pub fn from_regions(bytes: Vec<u8>, regions: Vec<Segment>) -> Result<Self> {
        if bytes.is_empty() {
            return Err(Refusal::Truncated { at: 0, want: 1 });
        }
        if regions.is_empty() {
            return Err(Refusal::Truncated { at: 0, want: 1 });
        }
        Ok(Self {
            bytes,
            entry: VAddr(0),
            machine: 183, // AArch64
            segments: regions,
            relocations: Vec::new(),
            bss: None,
            reloc_index: BTreeMap::new(),
        })
    }

    /// 把一段扁平内存 dump 当作镜像：整段映射到 `base`，可读可执行。
    ///
    /// 只在"确定整段都是代码"时使用；否则用 `from_regions` 带上真实权限。
    pub fn from_flat(bytes: Vec<u8>, base: u64) -> Result<Self> {
        let size = bytes.len() as u64;
        Self::from_regions(
            bytes,
            vec![Segment {
                kind: SegKind::Load,
                vaddr: VAddr(base),
                offset: FileOff(0),
                filesz: size,
                memsz: size,
                flags: 5, // R|X
            }],
        )
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let bytes = std::fs::read(path)
            .map_err(|_| Refusal::NotElf("unreadable"))?;
        Self::parse(bytes)
    }

    /// 从内存字节解析。
    pub fn parse(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() < 64 {
            return Err(Refusal::NotElf("too small"));
        }
        if &bytes[0..4] != b"\x7fELF" {
            return Err(Refusal::NotElf("bad magic"));
        }
        if bytes[4] != 2 {
            return Err(Refusal::NotElf("not elf64"));
        }
        if bytes[5] != 1 {
            return Err(Refusal::NotElf("not little endian"));
        }
        let machine = u16_at(&bytes, 0x12);
        if machine != EM_AARCH64 {
            return Err(Refusal::UnsupportedMachine(machine));
        }

        let entry = VAddr(u64_at(&bytes, 0x18));
        let phoff = u64_at(&bytes, 0x20) as usize;
        let phentsize = u16_at(&bytes, 0x36) as usize;
        let phnum = u16_at(&bytes, 0x38) as usize;
        if phentsize < 56 || phnum == 0 {
            return Err(Refusal::BadProgramHeader);
        }
        if phoff + phentsize * phnum > bytes.len() {
            return Err(Refusal::Truncated {
                at: phoff as u64,
                want: (phentsize * phnum) as u64,
            });
        }

        let mut segments = Vec::with_capacity(phnum);
        for i in 0..phnum {
            let base = phoff + i * phentsize;
            let p_type = u32_at(&bytes, base);
            let flags = u32_at(&bytes, base + 4);
            let offset = u64_at(&bytes, base + 8);
            let vaddr = u64_at(&bytes, base + 16);
            let filesz = u64_at(&bytes, base + 32);
            let memsz = u64_at(&bytes, base + 40);
            let kind = match p_type {
                PT_LOAD => SegKind::Load,
                PT_DYNAMIC => SegKind::Dynamic,
                other => SegKind::Other(other),
            };
            segments.push(Segment {
                kind,
                offset: FileOff(offset),
                vaddr: VAddr(vaddr),
                filesz,
                memsz,
                flags,
            });
        }

        let bss = segments
            .iter()
            .filter(|s| s.kind == SegKind::Load && s.memsz > s.filesz)
            .next_back()
            .map(|s| (VAddr(s.vaddr.0 + s.filesz), VAddr(s.vaddr.0 + s.memsz)));

        let mut img = ElfImage {
            bytes,
            entry,
            machine,
            segments,
            relocations: Vec::new(),
            bss,
            reloc_index: BTreeMap::new(),
        };
        img.relocations = img.parse_relocations()?;
        img.reloc_index = img
            .relocations
            .iter()
            .enumerate()
            .map(|(i, r)| (r.offset.0, i))
            .collect();
        Ok(img)
    }

    fn parse_relocations(&self) -> Result<Vec<Relocation>> {
        let Some(dynseg) = self.segments.iter().find(|s| s.kind == SegKind::Dynamic) else {
            return Ok(Vec::new());
        };
        let base = dynseg.offset.0 as usize;
        let count = (dynseg.filesz / 16) as usize;
        if base + count * 16 > self.bytes.len() {
            return Err(Refusal::Truncated {
                at: dynseg.offset.0,
                want: dynseg.filesz,
            });
        }

        let (mut rela, mut relasz, mut relaent) = (0u64, 0u64, 24u64);
        for i in 0..count {
            let off = base + i * 16;
            let tag = u64_at(&self.bytes, off) as i64;
            let val = u64_at(&self.bytes, off + 8);
            match tag {
                DT_NULL => break,
                DT_RELA => rela = val,
                DT_RELASZ => relasz = val,
                DT_RELAENT => relaent = val,
                _ => {}
            }
        }
        if rela == 0 || relasz == 0 || relaent == 0 {
            return Ok(Vec::new());
        }

        let Some(file_off) = self.vaddr_to_offset(VAddr(rela)) else {
            return Ok(Vec::new());
        };
        let n = (relasz / relaent) as usize;
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let off = file_off as usize + i * relaent as usize;
            if off + 24 > self.bytes.len() {
                break;
            }
            out.push(Relocation {
                offset: VAddr(u64_at(&self.bytes, off)),
                kind: (u64_at(&self.bytes, off + 8) & 0xffff_ffff) as u32,
                addend: u64_at(&self.bytes, off + 16) as i64,
            });
        }
        Ok(out)
    }

    /// 虚拟地址 → 文件偏移。只回答落在哪个 PT_LOAD 的文件区间内。
    pub fn vaddr_to_offset(&self, va: VAddr) -> Option<u64> {
        self.segments
            .iter()
            .filter(|s| s.kind == SegKind::Load)
            .find(|s| va.0 >= s.vaddr.0 && va.0 < s.vaddr.0 + s.filesz)
            .map(|s| s.offset.0 + (va.0 - s.vaddr.0))
    }

    /// 读取虚拟地址处的字节；越界或落在未初始化区返回 None。
    pub fn read(&self, va: VAddr, len: usize) -> Option<&[u8]> {
        let off = self.vaddr_to_offset(va)? as usize;
        self.bytes.get(off..off + len)
    }

    /// 覆盖 `addr` 的重定位槽（槽宽 8 字节）。
    pub fn relocation_covering(&self, addr: u64) -> Option<&Relocation> {
        let (slot, index) = self.reloc_index.range(..=addr).next_back()?;
        (addr - slot < 8).then(|| &self.relocations[*index])
    }

    /// 装载完成后 `addr` 处的字节：重定位槽取重定位结果，其余取文件内容，BSS 为 0。
    ///
    /// 只有 `R_AARCH64_RELATIVE` 的结果静态可知（镜像基址按 0 计）；其它类型的槽要等
    /// 符号解析，返回 `None`——文件里那 8 个字节不是它运行时的值。
    pub fn loaded_byte(&self, addr: u64) -> Option<u8> {
        if let Some(r) = self.relocation_covering(addr) {
            return (r.kind == R_AARCH64_RELATIVE)
                .then(|| (r.addend as u64 >> (8 * (addr - r.offset.0))) as u8);
        }
        if let Some(b) = self.read(VAddr(addr), 1) {
            return Some(b[0]);
        }
        self.bss
            .is_some_and(|(lo, hi)| addr >= lo.0 && addr < hi.0)
            .then_some(0)
    }

    /// 可变字节视图。用于构造测试固件与就地改写；分析路径不应使用。
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn exec_segments(&self) -> impl Iterator<Item = &Segment> {
        self.segments
            .iter()
            .filter(|s| s.kind == SegKind::Load && s.is_exec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 合成 ELF64：一个 PT_LOAD（RX，尾部为 bss）+ 一个只有 DT_NULL 的 PT_DYNAMIC。
    fn synth() -> Vec<u8> {
        let mut b = vec![0u8; 0x600];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[0x12..0x14].copy_from_slice(&EM_AARCH64.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&0x1000u64.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3a].copy_from_slice(&3u16.to_le_bytes());

        let mut ph = |i: usize, ty: u32, flags: u32, off: u64, va: u64, filesz: u64, memsz: u64| {
            let base = 64 + i * 56;
            b[base..base + 4].copy_from_slice(&ty.to_le_bytes());
            b[base + 4..base + 8].copy_from_slice(&flags.to_le_bytes());
            b[base + 8..base + 16].copy_from_slice(&off.to_le_bytes());
            b[base + 16..base + 24].copy_from_slice(&va.to_le_bytes());
            b[base + 32..base + 40].copy_from_slice(&filesz.to_le_bytes());
            b[base + 40..base + 48].copy_from_slice(&memsz.to_le_bytes());
        };
        ph(0, PT_LOAD, 5, 0x0, 0x1000, 0x400, 0x480);
        ph(1, PT_DYNAMIC, 6, 0x500, 0x1400, 0x10, 0x10);
        ph(2, 0, 0, 0, 0, 0, 0);
        b
    }

    #[test]
    fn parses_segments_and_bss() {
        let img = ElfImage::parse(synth()).unwrap();
        assert_eq!(img.machine, EM_AARCH64);
        assert_eq!(img.entry.0, 0x1000);
        assert_eq!(img.segments.len(), 3);
        assert_eq!(img.exec_segments().count(), 1);
        assert_eq!(img.bss, Some((VAddr(0x1400), VAddr(0x1480))));
        assert!(img.relocations.is_empty());
    }

    #[test]
    fn maps_vaddr_to_file_offset() {
        let img = ElfImage::parse(synth()).unwrap();
        assert_eq!(img.vaddr_to_offset(VAddr(0x1000)), Some(0x0));
        assert_eq!(img.vaddr_to_offset(VAddr(0x13ff)), Some(0x3ff));
        assert_eq!(img.vaddr_to_offset(VAddr(0x1400)), None);
        assert_eq!(img.read(VAddr(0x1000), 4).map(|b| b.len()), Some(4));
    }

    #[test]
    fn refuses_non_elf_and_bad_machine() {
        assert!(matches!(
            ElfImage::parse(vec![0; 8]).unwrap_err(),
            Refusal::NotElf(_)
        ));
        let mut b = synth();
        b[0] = 0;
        assert!(matches!(
            ElfImage::parse(b).unwrap_err(),
            Refusal::NotElf(_)
        ));
        let mut b = synth();
        b[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
        assert_eq!(ElfImage::parse(b).unwrap_err(), Refusal::UnsupportedMachine(62));
    }
    #[test]
    fn flat_image_maps_at_base() {
        let mut b = vec![0u8; 0x200];
        b[0..4].copy_from_slice(&0xD503201Fu32.to_le_bytes());
        let img = ElfImage::from_flat(b, 0x4000).unwrap();
        assert_eq!(img.segments.len(), 1);
        assert_eq!(img.segments[0].vaddr.0, 0x4000);
        assert!(img.segments[0].is_exec());
        // 虚拟地址 → 文件偏移：减去基址
        assert_eq!(img.vaddr_to_offset(VAddr(0x4004)), Some(4));
        assert_eq!(img.read(VAddr(0x4000), 4).map(|b| b[0]), Some(0x1F));
    }

    #[test]
    fn regions_keep_permissions() {
        // 一个 RX 代码区 + 一个 RW 数据区：数据区里"长得像 BR"的字不算代码
        let mut b = vec![0u8; 0x1000];
        b[0..4].copy_from_slice(&0xD61F0020u32.to_le_bytes()); // br x1
        b[0x800..0x804].copy_from_slice(&0xD61F0020u32.to_le_bytes()); // 数据区里的同一字
        let regions = vec![
            Segment {
                kind: SegKind::Load,
                vaddr: VAddr(0x1000),
                offset: FileOff(0),
                filesz: 0x800,
                memsz: 0x800,
                flags: 5,
            },
            Segment {
                kind: SegKind::Load,
                vaddr: VAddr(0x2000),
                offset: FileOff(0x800),
                filesz: 0x800,
                memsz: 0x800,
                flags: 6, // RW
            },
        ];
        let img = ElfImage::from_regions(b, regions).unwrap();
        assert!(img.segments[0].is_exec());
        assert!(!img.segments[1].is_exec());
    }
}