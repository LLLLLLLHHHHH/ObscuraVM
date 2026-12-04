//! 控制流重建：识别"跳转表派发"并还原边集。
//!
//! 典型形态（OLLVM 之类扁平化派发的常见写法）：
//!
//! ```text
//! adrp  x9, page            ; 表基址
//! add   x9, x9, #off
//! cmp   w8, #N              ; 索引上界（可选，没有就用扫描停止条件）
//! ldrsw x11, [x9, x8, lsl #2]   ; 表项（相对偏移）
//! adr   x10, .+8            ; 相对基址
//! add   x10, x10, x11
//! br    x10
//! ```
//!
//! 两种表项都支持：
//! * **绝对**：`ldr xT, [base, idx]; br xT`
//! * **相对**：`ldr xT, [base, idx]; add xT, xA, xT; br xT`
//!
//! 还原不出来的宁可返回空，不猜——一个错误的边集会把控制流图画歪。

use std::collections::BTreeSet;

use super::BrSite;
use crate::image::{ElfImage, VAddr};
use crate::isa::{self, defs, Family, Instruction};

/// 表项语义。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TableKind {
    /// 表项就是目标地址
    Absolute,
    /// 表项是相对某个基址的偏移
    Relative,
}

impl TableKind {
    pub fn label(&self) -> &'static str {
        match self {
            TableKind::Absolute => "absolute",
            TableKind::Relative => "relative",
        }
    }
}

/// 一处已还原的派发。
#[derive(Clone, Debug)]
pub struct Dispatch {
    /// `br` 站点
    pub site: u64,
    /// 表基址
    pub table: u64,
    /// 表项宽度（字节）
    pub width: u64,
    /// 索引缩放（`lsl #n`）
    pub scale: u32,
    pub kind: TableKind,
    /// 索引上界（来自 `cmp idx, #imm`）；`None` 表示靠扫描停止条件
    pub bound: Option<u64>,
    /// 还原出的目标（去重、升序）
    pub targets: Vec<u64>,
    /// 没有守卫、且读到安全上限为止 —— 结果**未经确认**，可能读进了相邻数据。
    /// 有守卫的派发为 false。
    pub truncated: bool,
}

impl Dispatch {
    /// 是否真的"多目标"——单目标的派发已经由 `deobf` 处理，不算重建成果。
    pub fn is_multi(&self) -> bool {
        self.targets.len() > 1
    }
}

/// 往回看的指令条数上限。
/// 往回看的指令条数上限。
///
/// 取 32 而不是 16：守卫用的 `cmp idx, #imm` 常在 17~32 条之前，
/// 窗口太小会找不到守卫、一路读到相邻数据（实测某站点因此从 10 个目标膨胀到 65 个）。
/// 放大窗口的代价只是多扫几条指令。
const WINDOW: usize = 32;
/// 没有 `cmp` 定界时最多扫描多少项。
const MAX_ENTRIES: u64 = 4096;

/// 常量状态：每条指令执行后的寄存器常量（未知为 None）。
/// 取"某条指令执行前"的状态用 `state_before`。
fn forward_consts(insns: &[Instruction]) -> Vec<[Option<u64>; 31]> {
    let mut state = [None; 31];
    let mut out = Vec::with_capacity(insns.len());
    for ins in insns {
        match ins.family {
            Family::Adrp | Family::Adr => {
                if let Some(t) = ins.target {
                    let rd = (ins.word & 0x1F) as usize;
                    if rd != 31 {
                        state[rd] = Some(t.0);
                    }
                }
            }
            _ => {
                let w = ins.word;
                // movz xD, #imm[, lsl #16|32|48]
                if w & 0x7F80_0000 == 0x5280_0000 {
                    let rd = (w & 0x1F) as usize;
                    let imm = ((w >> 5) & 0xFFFF) as u64;
                    let shift = ((w >> 21) & 3) * 16;
                    if rd != 31 {
                        state[rd] = Some(imm << shift);
                    }
                } else if w & 0x7F00_0000 == 0x1100_0000 {
                    // add xD, xN, #imm
                    let rd = (w & 0x1F) as usize;
                    let rn = ((w >> 5) & 0x1F) as usize;
                    let mut imm = defs::imm12(w);
                    if defs::imm_shift12(w) {
                        imm <<= 12;
                    }
                    if rd != 31 && rd == rn {
                        state[rd] = state[rd].map(|v| v.wrapping_add(imm));
                    } else if rd != 31 {
                        state[rd] = None;
                    }
                } else if let Some(rd) = defs::written_reg(ins) {
                    if rd != 31 {
                        state[rd as usize] = None;
                    }
                }
            }
        }
        out.push(state);
    }
    out
}

/// 读一个表项：优先取重定位 addend（`.data.rel.ro` 里文件内容是 0）。
fn slot_value(img: &ElfImage, addr: u64, width: u64) -> Option<u64> {
    if let Some(r) = img.relocations.iter().find(|r| r.offset.0 == addr) {
        return Some(r.addend as u64);
    }
    let bytes = img.read(VAddr(addr), width as usize)?;
    let mut v = 0u64;
    for (i, b) in bytes.iter().enumerate() {
        v |= (*b as u64) << (8 * i);
    }
    Some(v)
}

/// 安全读取寄存器常量：31 号（SP/XZR）没有对应槽位，一律视为未知。
fn reg(state: &[Option<u64>; 31], i: u32) -> Option<u64> {
    if i >= 31 {
        None
    } else {
        state[i as usize]
    }
}

/// 第 `i` 条指令**执行前**的常量状态。
fn state_before(consts: &[[Option<u64>; 31]], i: usize) -> [Option<u64>; 31] {
    if i == 0 {
        [None; 31]
    } else {
        consts[i - 1]
    }
}

fn sign_extend(v: u64, width: u64) -> i64 {
    match width {
        4 => (v as u32 as i32) as i64,
        1 => (v as u8 as i8) as i64,
        2 => (v as u16 as i16) as i64,
        _ => v as i64,
    }
}

/// 识别一个站点处的派发。不是表派发时返回 `None`。
pub fn recognize_site(img: &ElfImage, site: &BrSite) -> Option<Dispatch> {
    let site_va = site.br;

    // 1) 取往回看的窗口（按 4 字节线性回溯）
    let mut window: Vec<Instruction> = Vec::new();
    let mut va = site_va;
    for _ in 0..WINDOW {
        if va < 4 {
            break;
        }
        va -= 4;
        // 回溯走出段边界就停：继续往回没有意义，但不该因此放弃整个识别
        let Some(bytes) = img.read(VAddr(va), 4) else { break };
        let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        window.push(isa::decode(w, VAddr(va)));
    }
    window.reverse();

    let consts = forward_consts(&window);

    // 2) `br` 用的寄存器
    let br_bytes = img.read(VAddr(site_va), 4)?;
    let br_word = u32::from_le_bytes([br_bytes[0], br_bytes[1], br_bytes[2], br_bytes[3]]);
    let target_reg = (br_word >> 5) & 0x1F;

    // 3) 往回找它的定义
    let mut def_idx = None;
    for (i, ins) in window.iter().enumerate().rev() {
        if defs::written_reg(ins) == Some(target_reg) {
            def_idx = Some(i);
            break;
        }
    }
    let def_idx = def_idx?;
    let def = &window[def_idx];

    // 形态 A：br xT <- ldr xT, [base, idx]
    // 形态 B：br xT <- add xT, xA, xV，其中 xV <- ldr
    let (load_idx, addend_base) = if defs::is_load(def.word) {
        (def_idx, 0u64)
    } else {
        // add xT, xA, xV
        let w = def.word;
        if !matches!(w & 0x7F20_0000, 0x0B00_0000 | 0x2B00_0000) {
            return None;
        }
        let rn = ((w >> 5) & 0x1F) as usize;
        let rm = ((w >> 16) & 0x1F) as usize;
        let base = reg(&state_before(&consts, def_idx), rn as u32)?;
        // 谁是表项寄存器：往回找 ldr 写 rm
        let mut found = None;
        for (i, ins) in window.iter().enumerate().take(def_idx).rev() {
            if defs::written_reg(ins) == Some(rm as u32) && defs::is_load(ins.word) {
                found = Some(i);
                break;
            }
        }
        (found?, base)
    };

    // 4) 解析加载：基址、索引、宽度、符号
    //
    // 两种写法都要支持：
    //   A) ldr Xt, [Xtable, Xidx, lsl #s]      —— 索引在加载指令里
    //   B) add Xb, Xtable, Xidx, lsl #s
    //      ldr Xt, [Xb]                        —— 索引先算进基址
    let load = &window[load_idx];
    let lw = load.word;
    let base_reg = defs::base_reg(load)?;
    let width = defs::load_width(lw);
    let signed = defs::load_signed(lw);

    let (table, index_reg, scale) = match defs::index_reg(load) {
        Some((idx, sc)) => (reg(&state_before(&consts, load_idx), base_reg)?, idx, sc),
        None => {
            // 变体 B：往回找基址的定义，必须是 add Xd, Xn, Xm{, lsl #s}
            let mut def_b = None;
            for (i, ins) in window.iter().enumerate().take(load_idx).rev() {
                if defs::written_reg(ins) == Some(base_reg) {
                    def_b = Some(i);
                    break;
                }
            }
            let i = def_b?;
            let w = window[i].word;
            if !matches!(w & 0x7F20_0000, 0x0B00_0000 | 0x2B00_0000) {
                return None;
            }
            let rn = ((w >> 5) & 0x1F) as u32;
            let rm = ((w >> 16) & 0x1F) as u32;
            let shift = if (w >> 22) & 3 == 0 || (w >> 22) & 3 == 3 { 0 } else { (w >> 10) & 0x3F };
            (reg(&state_before(&consts, i), rn)?, rm, shift)
        }
    };
    let kind = if addend_base == 0 {
        TableKind::Absolute
    } else {
        TableKind::Relative
    };

    // 5) 形态约束：跳转表必然是字宽、按宽度对齐、且不放在可执行段里。
    //    没有这三条，代码里任何"基址+索引"的字节读取都会被误判成派发。
    if !matches!(width, 4 | 8) {
        return None;
    }
    if table % width != 0 {
        return None;
    }
    // 注意：不校验"表是否在可执行段"。加固样本常把只读表塞进第一个 RX 段内，
    // 按段权限排除会误杀合法表。宽度与对齐（上面两条）已经能滤掉绝大多数误报。

    // 6) 索引上界：往前找 cmp idx, #imm
    let mut bound = None;
    for ins in window.iter().take(load_idx) {
        if ins.word & 0x7F00_0000 == 0x7100_0000 {
            let rn = ((ins.word >> 5) & 0x1F) as u32;
            if rn == index_reg {
                if let Some(imm) = defs::cmp_imm(ins.word) {
                    bound = Some(imm + 1);
                }
            }
        }
    }

    // 7) 读表
    let cap = bound.unwrap_or(MAX_ENTRIES).min(MAX_ENTRIES);
    // 无守卫时不要无限读：撞到上限就停，并标记"未经确认"
    let unguided_cap = 64u64;
    let mut truncated = false;
    let mut targets: BTreeSet<u64> = BTreeSet::new();
    for i in 0..cap {
        let at = table.wrapping_add(i * width);
        let Some(raw) = slot_value(img, at, width) else { break };
        let value = if signed {
            sign_extend(raw, width) as u64
        } else {
            raw
        };
        let target = if kind == TableKind::Relative {
            addend_base.wrapping_add(value)
        } else {
            value
        };
        if !crate::solve::is_instruction_address(img, target) {
            // 表尾或无效项：有 `cmp` 定界时说明表本身有问题，直接停
            break;
        }
        targets.insert(target);
        if bound.is_none() && (i + 1) >= unguided_cap {
            truncated = true;
            break;
        }
    }

    if targets.is_empty() {
        return None;
    }

    Some(Dispatch {
        site: site_va,
        table,
        width,
        scale,
        kind,
        bound,
        targets: targets.into_iter().collect(),
        truncated,
    })
}

/// 对一批站点做识别，只保留**多目标**（单目标归 `deobf` 管）。
pub fn recognize(img: &ElfImage, sites: &[BrSite]) -> Vec<Dispatch> {
    sites
        .iter()
        .filter_map(|s| recognize_site(img, s))
        .filter(|d| d.is_multi())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 造一个含跳转表的镜像：代码在 0x1000，表在 0x2000（数据段）。
    fn image_with_table(entries: &[u64], table_at: u64) -> ElfImage {
        let mut b = vec![0u8; 0x4000];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[0x12..0x14].copy_from_slice(&183u16.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3a].copy_from_slice(&2u16.to_le_bytes());
        let mut ph = |i: usize, ty: u32, flags: u32, off: u64, va: u64, size: u64| {
            let base = 64 + i * 56;
            b[base..base + 4].copy_from_slice(&ty.to_le_bytes());
            b[base + 4..base + 8].copy_from_slice(&flags.to_le_bytes());
            b[base + 8..base + 16].copy_from_slice(&off.to_le_bytes());
            b[base + 16..base + 24].copy_from_slice(&va.to_le_bytes());
            b[base + 32..base + 40].copy_from_slice(&size.to_le_bytes());
            b[base + 40..base + 48].copy_from_slice(&size.to_le_bytes());
        };
        ph(0, 1, 5, 0x400, 0x1000, 0x400); // 代码
        ph(1, 1, 6, 0x800, 0x2000, 0x400); // 数据

        for (i, e) in entries.iter().enumerate() {
            let off = 0x800 + (table_at - 0x2000) as usize + i * 8;
            b[off..off + 8].copy_from_slice(&e.to_le_bytes());
        }
        ElfImage::parse(b).unwrap()
    }

    fn put(img: &mut ElfImage, va: u64, w: u32) {
        let off = img.vaddr_to_offset(VAddr(va)).unwrap() as usize;
        img.bytes_mut()[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }

    #[test]
    fn reads_absolute_table() {
        // adrp x9, 0x2000 ; add x9, x9, #0 ; ldr x10, [x9, x1, lsl #3] ; br x10
        let mut img = image_with_table(&[0x1004, 0x1008, 0x100C], 0x2000);
        put(&mut img, 0x1000, 0xB000_0009); // adrp x9, 0x2000
        put(&mut img, 0x1004, 0x9100_0129); // add x9, x9, #0
        put(&mut img, 0x1008, 0xF861_792A); // ldr x10, [x9, x1, lsl #3]
        put(&mut img, 0x100C, 0xD61F_0140); // br x10
        put(&mut img, 0x1010, 0xD65F_03C0); // ret

        let site = BrSite { br: 0x100C, block_start: 0x1000, func_start: Some(0x1000) };
        let d = recognize_site(&img, &site).expect("应识别出表");
        assert_eq!(d.kind, TableKind::Absolute);
        assert_eq!(d.table, 0x2000);
        assert_eq!(d.targets, vec![0x1004, 0x1008, 0x100C]);
    }

    #[test]
    fn single_target_is_not_multi() {
        let mut img = image_with_table(&[0x1004], 0x2000);
        put(&mut img, 0x1000, 0xB000_0009);
        put(&mut img, 0x1004, 0x9100_0129);
        put(&mut img, 0x1008, 0xF861_792A);
        put(&mut img, 0x100C, 0xD61F_0140);
        let site = BrSite { br: 0x100C, block_start: 0x1000, func_start: Some(0x1000) };
        let d = recognize_site(&img, &site).unwrap();
        assert!(!d.is_multi());
    }

    #[test]
    fn plain_computed_br_is_not_a_table() {
        // mov x10, x0 ; br x10 —— 不是表
        let mut img = image_with_table(&[], 0x2000);
        put(&mut img, 0x1000, 0xAA00_03EA); // mov x10, x0
        put(&mut img, 0x1004, 0xD61F_0140); // br x10
        let site = BrSite { br: 0x1004, block_start: 0x1000, func_start: Some(0x1000) };
        assert!(recognize_site(&img, &site).is_none());
    }
}
/// 把还原出的派发边转成 `BlockBuilder` 能吃的形态（站点 → 目标列表）。
///
/// 用途：`unsplit` 的可达性传播默认不跟随间接跳转（那是与自回归快照逐字节一致的前提；
/// 该快照是本引擎自己核验过的输出，与参考实现字节本就不同）。
/// 打开这个开关后用重建出的边去扩展可达集，能多认出一批函数。
pub fn to_br_targets(items: &[Dispatch]) -> std::collections::BTreeMap<u64, Vec<u64>> {
    items
        .iter()
        .map(|d| (d.site, d.targets.clone()))
        .collect()
}