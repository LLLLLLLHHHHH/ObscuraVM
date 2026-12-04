//! 追踪期的内存模型：镜像之上的一层写入覆盖。
//!
//! 读的优先级：
//!
//! 1. **表达式槽**：8 字节对齐的整槽写入，值是符号/表达式时原样保存，读回来还是同一个
//!    表达式——`str/ldr` 往返不丢信息；
//! 2. **字节覆盖**：其余写入逐字节记录；值未知时记毒化标记，读到即未知（不回落读旧值）；
//! 3. **镜像**：装载完成后的内容（见 [`ElfImage::loaded_byte`]）。
//!
//! 镜像本身不复制：覆盖层只装这条路径写过的东西，分叉时克隆的代价与写入量成正比。

use std::collections::BTreeMap;

use crate::image::ElfImage;

use super::expr::Value;

/// 人造栈基址。只要远离镜像地址空间即可。
pub const STACK_BASE: u64 = 0x7FFF_0000_0000;

#[derive(Clone, Debug, Default)]
pub struct Memory {
    /// `None` 表示"这里被写过，但值未知"。
    bytes: BTreeMap<u64, Option<u8>>,
    /// 八字节表达式槽。槽下面的字节同时被毒化：槽作废后不会露出更早的旧值。
    slots: BTreeMap<u64, Value>,
}

impl Memory {
    /// 写入 `size` 字节。只有低 8 字节可能有已知值，其余（向量存储）一律未知。
    pub fn write(&mut self, at: u64, value: &Value, size: usize) {
        // 地址来自任意算出的常量，可能贴着 u64 上界：全程用饱和/回绕算术。
        let end = at.saturating_add(size as u64);
        let stale: Vec<u64> = self
            .slots
            .range(at.saturating_sub(7)..end)
            .map(|(k, _)| *k)
            .collect();
        for k in stale {
            self.slots.remove(&k);
        }

        let symbolic = !matches!(value, Value::Known(_) | Value::Unknown);
        let whole_slot = size == 8 && at % 8 == 0 && symbolic;
        let known = if whole_slot { None } else { value.get() };
        for i in 0..size as u64 {
            let byte = match known {
                Some(v) if i < 8 => Some((v >> (8 * i)) as u8),
                _ => None,
            };
            self.bytes.insert(at.wrapping_add(i), byte);
        }
        if whole_slot {
            self.slots.insert(at, value.clone());
        }
    }

    /// 读取至多 8 字节。任何一个字节未知则整体未知。
    pub fn read(&self, img: &ElfImage, at: u64, size: usize) -> Value {
        if size == 8 && at % 8 == 0 {
            if let Some(v) = self.slots.get(&at) {
                return v.clone();
            }
        }
        let mut value = 0u64;
        for i in 0..size.min(8) as u64 {
            let addr = at.wrapping_add(i);
            let byte = match self.bytes.get(&addr) {
                Some(written) => *written,
                None => img.loaded_byte(addr),
            };
            let Some(byte) = byte else {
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
    use crate::image::R_AARCH64_RELATIVE;
    use crate::solve::expr::Op;

    /// 一个 RW 段（0x1000 起）+ 一个 PT_DYNAMIC，带一条指向 0x1100 的重定位。
    fn synth_with_reloc(kind: u32, addend: u64) -> ElfImage {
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
        b[r + 8..r + 16].copy_from_slice(&(kind as u64).to_le_bytes());
        b[r + 16..r + 24].copy_from_slice(&addend.to_le_bytes());

        ElfImage::parse(b).unwrap()
    }

    fn synth() -> ElfImage {
        synth_with_reloc(R_AARCH64_RELATIVE, 0x10)
    }

    #[test]
    fn relative_slot_reads_as_addend() {
        let img = synth_with_reloc(R_AARCH64_RELATIVE, 0x11_2420);
        let mem = Memory::default();
        assert_eq!(mem.read(&img, 0x1100, 8).get(), Some(0x11_2420));
        // 槽内的部分读取也取重定位结果，而不是文件里的 0
        assert_eq!(mem.read(&img, 0x1101, 2).get(), Some(0x1124));
    }

    #[test]
    fn symbol_relocation_slot_is_unknown() {
        // R_AARCH64_GLOB_DAT：值要等符号解析，文件里的字节不是它运行时的值
        let img = synth_with_reloc(1025, 0);
        assert_eq!(Memory::default().read(&img, 0x1100, 8), Value::Unknown);
    }

    #[test]
    fn huge_address_write_does_not_panic() {
        let img = synth();
        let mut mem = Memory::default();
        mem.write(u64::MAX - 3, &Value::Known(1), 8);
        let _ = mem.read(&img, u64::MAX - 3, 8);
        mem.write(u64::MAX, &Value::Unknown, 8);
        let _ = mem.read(&img, u64::MAX, 8);
    }

    #[test]
    fn written_bytes_win_over_image() {
        let img = synth();
        let mut mem = Memory::default();
        mem.write(0x1100, &Value::Known(0xCAFE), 8);
        assert_eq!(mem.read(&img, 0x1100, 8).get(), Some(0xCAFE));
    }

    #[test]
    fn poisoning_makes_reads_unknown() {
        let img = synth();
        let mut mem = Memory::default();
        mem.write(0x1100, &Value::Known(0xAA), 8);
        mem.write(0x1100, &Value::Unknown, 8);
        assert_eq!(mem.read(&img, 0x1100, 8), Value::Unknown);
    }

    #[test]
    fn symbolic_slot_round_trips() {
        let img = synth();
        let mut mem = Memory::default();
        let v = Value::binop(Op::Add, Value::sym(3), Value::Known(8));
        mem.write(STACK_BASE, &v, 8);
        assert_eq!(mem.read(&img, STACK_BASE, 8), v);
    }

    #[test]
    fn partial_write_invalidates_symbolic_slot() {
        let img = synth();
        let mut mem = Memory::default();
        mem.write(STACK_BASE, &Value::sym(5), 8);
        mem.write(STACK_BASE, &Value::Known(7), 4);
        assert_eq!(mem.read(&img, STACK_BASE, 8), Value::Unknown);
        assert_eq!(mem.read(&img, STACK_BASE, 4).get(), Some(7));
    }

    #[test]
    fn dead_slot_does_not_expose_older_bytes() {
        // 已知值 → 表达式 → 部分覆盖：表达式盖住的那半必须是未知，不能露出最早的已知值
        let img = synth();
        let mut mem = Memory::default();
        mem.write(STACK_BASE, &Value::Known(0x1111_1111_2222_2222), 8);
        mem.write(STACK_BASE, &Value::sym(5), 8);
        mem.write(STACK_BASE, &Value::Known(7), 4);
        assert_eq!(mem.read(&img, STACK_BASE + 4, 4), Value::Unknown);
    }

    #[test]
    fn wide_store_poisons_every_byte() {
        // 向量存储 16 字节：值未知，整段都要作废
        let img = synth();
        let mut mem = Memory::default();
        mem.write(STACK_BASE, &Value::Known(1), 8);
        mem.write(STACK_BASE + 8, &Value::Known(2), 8);
        mem.write(STACK_BASE, &Value::Unknown, 16);
        assert_eq!(mem.read(&img, STACK_BASE + 8, 8), Value::Unknown);
    }
}
