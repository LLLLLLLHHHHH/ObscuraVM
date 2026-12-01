//! 追踪期的内存模型。
//!
//! 四层，优先级从高到低：
//!
//! 1. **八字节表达式槽**：地址已知且 8 字节对齐时，非恒量值（符号/表达式）整槽保存，
//!    读回来还是同一个表达式——这样 `str/ldr` 往返不会丢信息；
//! 2. **栈字节**：其余写入，值为未知时写入毒化标记，读到即未知（不能回落读旧值）；
//! 3. **重定位槽**：`R_AARCH64_RELATIVE` 的 addend（文件里是 0）；
//! 4. **镜像**：文件字节与 BSS 零。

use std::collections::BTreeMap;

use crate::image::{ElfImage, R_AARCH64_RELATIVE};

use super::expr::Value;

/// 人造栈基址。只要远离镜像地址空间即可。
pub const STACK_BASE: u64 = 0x7FFF_0000_0000;

#[derive(Clone, Debug, Default)]
pub struct Memory {
    /// None 表示"这里被写过，但值未知"。
    stack: BTreeMap<u64, Option<u8>>,
    /// 八字节表达式槽。
    expr: BTreeMap<u64, Value>,
    reloc: BTreeMap<u64, u8>,
}

impl Memory {
    pub fn new(img: &ElfImage) -> Self {
        let mut reloc = BTreeMap::new();
        for r in &img.relocations {
            if r.kind == R_AARCH64_RELATIVE {
                let v = r.addend as u64;
                for i in 0..8u64 {
                    reloc.insert(r.offset.0 + i, (v >> (8 * i)) as u8);
                }
            }
        }
        Self {
            stack: BTreeMap::new(),
            expr: BTreeMap::new(),
            reloc,
        }
    }

    /// 写入。非恒量且整槽对齐时保存表达式，否则按字节写（未知则毒化）。
    pub fn write(&mut self, at: u64, value: &Value, size: usize) {
        // 地址可能来自任意计算出的常量：加法必须饱和，否则回绕会让
        // `range(大..小)` 直接 panic（实测在 libosmss3rdc 上崩过一次）。
        let end = at.saturating_add(size as u64);
        let lo = at.saturating_sub(7);
        // 任何覆盖到的表达式槽都必须作废
        let hit: Vec<u64> = if lo <= end {
            self.expr
                .range(lo..end)
                .filter(|(k, _)| **k < end && **k + 8 > at)
                .map(|(k, _)| *k)
                .collect()
        } else {
            Vec::new()
        };
        for k in hit {
            self.expr.remove(&k);
        }

        if size == 8 && at % 8 == 0 && !value.is_known() {
            if matches!(value, Value::Unknown) {
                for i in 0..8 {
                    self.stack.insert(at.saturating_add(i), None);
                }
            } else {
                self.expr.insert(at, value.clone());
            }
            return;
        }

        for i in 0..size.min(8) {
            let byte = value.get().map(|v| (v >> (8 * i)) as u8);
            self.stack.insert(at.saturating_add(i as u64), byte);
        }
    }

    /// 读取。整槽表达式优先；否则逐字节，任何一格未知则整体未知。
    pub fn read(&self, img: &ElfImage, at: u64, size: usize) -> Value {
        if size == 8 && at % 8 == 0 {
            if let Some(v) = self.expr.get(&at) {
                return v.clone();
            }
        }
        let mut value = 0u64;
        for i in 0..size.min(8) {
            let addr = at.saturating_add(i as u64);
            let byte = if let Some(slot) = self.stack.get(&addr) {
                match slot {
                    Some(b) => *b,
                    None => return Value::Unknown,
                }
            } else if let Some(b) = self.reloc.get(&addr) {
                *b
            } else if let Some(file) = img.read(crate::image::VAddr(addr), 1) {
                file[0]
            } else if img
                .bss
                .is_some_and(|(lo, hi)| addr >= lo.0 && addr < hi.0)
            {
                0
            } else {
                return Value::Unknown;
            };
            value |= (byte as u64) << (8 * i);
        }
        Value::Known(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synth_with_reloc(addend: u64) -> ElfImage {
        let mut b = vec![0u8; 0x400];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[0x12..0x14].copy_from_slice(&183u16.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3a].copy_from_slice(&2u16.to_le_bytes());

        let mut ph = |i: usize, ty: u32, flags: u32, off: u64, va: u64, filesz: u64| {
            let base = 64 + i * 56;
            b[base..base + 4].copy_from_slice(&ty.to_le_bytes());
            b[base + 4..base + 8].copy_from_slice(&flags.to_le_bytes());
            b[base + 8..base + 16].copy_from_slice(&off.to_le_bytes());
            b[base + 16..base + 24].copy_from_slice(&va.to_le_bytes());
            b[base + 32..base + 40].copy_from_slice(&filesz.to_le_bytes());
            b[base + 40..base + 48].copy_from_slice(&filesz.to_le_bytes());
        };
        ph(0, 1, 6, 0x0, 0x1000, 0x200);
        ph(1, 2, 6, 0x200, 0x1200, 0x30);

        let d = 0x200;
        b[d..d + 8].copy_from_slice(&7u64.to_le_bytes());
        b[d + 8..d + 16].copy_from_slice(&0x1180u64.to_le_bytes());
        b[d + 16..d + 24].copy_from_slice(&8u64.to_le_bytes());
        b[d + 24..d + 32].copy_from_slice(&24u64.to_le_bytes());
        b[d + 32..d + 40].copy_from_slice(&9u64.to_le_bytes());
        b[d + 40..d + 48].copy_from_slice(&24u64.to_le_bytes());

        let r = 0x180;
        b[r..r + 8].copy_from_slice(&0x1100u64.to_le_bytes());
        b[r + 8..r + 16].copy_from_slice(&(R_AARCH64_RELATIVE as u64).to_le_bytes());
        b[r + 16..r + 24].copy_from_slice(&addend.to_le_bytes());

        ElfImage::parse(b).unwrap()
    }

    #[test]
    fn relocative_slot_reads_as_addend() {
        let img = synth_with_reloc(0x1124_20);
        let mem = Memory::new(&img);
        assert_eq!(mem.read(&img, 0x1100, 8).get(), Some(0x1124_20));
    }

    #[test]
    fn huge_address_write_does_not_panic() {
        // 地址来自任意常量计算时可能接近 u64::MAX；
        // 早先 `at + size` 会回绕成小值，导致 `range(大..小)` panic
        // （实测在 libosmss3rdc-0.0.1.so 上崩过一次）。
        let img = synth_with_reloc(0x10);
        let mut mem = Memory::new(&img);
        mem.write(u64::MAX - 3, &Value::Known(1), 8);
        let _ = mem.read(&img, u64::MAX - 3, 8);
        mem.write(u64::MAX, &Value::Unknown, 8);
        let _ = mem.read(&img, u64::MAX, 8);
    }

    #[test]
    fn stack_bytes_win_over_image() {
        let img = synth_with_reloc(0x10);
        let mut mem = Memory::new(&img);
        mem.write(0x1100, &Value::Known(0xCAFE), 8);
        assert_eq!(mem.read(&img, 0x1100, 8).get(), Some(0xCAFE));
    }

    #[test]
    fn poisoning_makes_reads_unknown() {
        let img = synth_with_reloc(0x10);
        let mut mem = Memory::new(&img);
        mem.write(0x1100, &Value::Known(0xAA), 8);
        assert_eq!(mem.read(&img, 0x1100, 8).get(), Some(0xAA));
        mem.write(0x1100, &Value::Unknown, 8);
        assert_eq!(mem.read(&img, 0x1100, 8), Value::Unknown);
    }

    #[test]
    fn symbolic_slot_round_trips() {
        // 这是符号内存的意义：str/ldr 往返后表达式不丢
        let img = synth_with_reloc(0);
        let mut mem = Memory::new(&img);
        let v = Value::binop(super::super::expr::Op::Add, Value::sym(3), Value::Known(8));
        mem.write(STACK_BASE, &v, 8);
        assert_eq!(mem.read(&img, STACK_BASE, 8), v);
    }

    #[test]
    fn partial_write_invalidates_symbolic_slot() {
        let img = synth_with_reloc(0);
        let mut mem = Memory::new(&img);
        let v = Value::sym(5);
        mem.write(STACK_BASE, &v, 8);
        mem.write(STACK_BASE, &Value::Known(7), 4);
        assert_eq!(mem.read(&img, STACK_BASE, 8).get(), None);
    }
}
