//! 语义解码：把一条指令字翻成"它对通用寄存器、标志位、内存做了什么"。
//!
//! 这是求值器唯一的指令知识来源。结构跟着 ARM 手册的编码树走（先按 bit 28:25 分组，
//! 再逐级细分），而不是一串互相遮挡的掩码——后者漏一位就会把加载认成存储。
//!
//! 两条纪律：
//!
//! 1. **寄存器 31 在解码时就定性**：是 `SP` 还是 `XZR` 由指令形态决定，求值器不再猜。
//! 2. **不认识的指令也要给出影响上界**（[`Sem::Opaque`]）：它可能写哪些寄存器、会不会改标志位。
//!    求值器据此把这些位置置未知。"只清 Rd" 不够——标志位、回写的基址、成对加载的第二个
//!    寄存器留着旧值，后面就会凭旧值得出确定结论。
//!
//! 分支、`ADR/ADRP`、字面量加载由 [`super::decode`] 的指令族处理，不在这里。

/// 寄存器操作数。31 号的含义已按指令形态定好。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reg {
    X(u8),
    Sp,
    Zr,
}

impl Reg {
    /// 31 号读作 `SP` 的操作数位置。
    pub fn or_sp(n: u32) -> Reg {
        if n == 31 {
            Reg::Sp
        } else {
            Reg::X(n as u8)
        }
    }
    /// 31 号读作 `XZR` 的操作数位置。
    pub fn or_zr(n: u32) -> Reg {
        if n == 31 {
            Reg::Zr
        } else {
            Reg::X(n as u8)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shift {
    Lsl,
    Lsr,
    Asr,
    Ror,
}

impl Shift {
    fn from_bits(v: u32) -> Shift {
        match v & 3 {
            0 => Shift::Lsl,
            1 => Shift::Lsr,
            2 => Shift::Asr,
            _ => Shift::Ror,
        }
    }
}

/// 扩展方式：取低 `bits` 位，按 `signed` 扩展到 64 位。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Extend {
    pub bits: u8,
    pub signed: bool,
}

impl Extend {
    fn from_option(option: u32) -> Extend {
        Extend {
            bits: 8 << (option & 3),
            signed: option & 4 != 0,
        }
    }
}

/// 第二操作数。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Operand {
    Imm(u64),
    Shifted { rm: Reg, shift: Shift, amount: u8 },
    Extended { rm: Reg, extend: Extend, shift: u8 },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogicOp {
    And,
    Orr,
    Eor,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MoveKind {
    /// 清零后写入
    Zero,
    /// 取反后写入
    Not,
    /// 保留其余位
    Keep,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BitfieldKind {
    Signed,
    Insert,
    Unsigned,
}

/// 寻址方式。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Addr {
    /// `[base, #imm]`
    Offset(i64),
    /// `[base, #imm]!`：先回写再访问
    Pre(i64),
    /// `[base], #imm`：先访问再回写
    Post(i64),
    /// `[base, Rm, <extend> #shift]`
    Index { rm: Reg, extend: Extend, shift: u8 },
}

/// 一次访存：基址、寻址方式、单个元素的字节数。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Mem {
    pub base: Reg,
    pub addr: Addr,
    pub size: u8,
}

/// 加载后的扩展。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LoadExt {
    Zero,
    /// 符号扩展到 32 位，再零扩展到 64 位（`LDRSB/LDRSH Wt`）
    Sign32,
    /// 符号扩展到 64 位（`LDRSB/LDRSH/LDRSW Xt`）
    Sign64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sem {
    AddSub {
        sf: bool,
        sub: bool,
        set_flags: bool,
        rd: Reg,
        rn: Reg,
        src: Operand,
    },
    Logic {
        sf: bool,
        op: LogicOp,
        /// 第二操作数取反（`BIC/ORN/EON/BICS`）
        invert: bool,
        set_flags: bool,
        rd: Reg,
        rn: Reg,
        src: Operand,
    },
    MoveWide {
        sf: bool,
        kind: MoveKind,
        rd: Reg,
        imm: u64,
        shift: u8,
    },
    Bitfield {
        sf: bool,
        kind: BitfieldKind,
        rd: Reg,
        rn: Reg,
        immr: u8,
        imms: u8,
    },
    /// `EXTR`：`(Rn:Rm) >> lsb` 的低位。`Rn == Rm` 时就是 `ROR`。
    Extract {
        sf: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        lsb: u8,
    },
    /// `CSEL/CSINC/CSINV/CSNEG`：条件成立取 `Rn`，否则取变换后的 `Rm`。
    CondSelect {
        sf: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        cond: u8,
        invert: bool,
        increment: bool,
    },
    /// `CCMP/CCMN`：条件成立则比较，否则标志位直接取 `nzcv`。
    CondCompare {
        sf: bool,
        sub: bool,
        rn: Reg,
        src: Operand,
        cond: u8,
        nzcv: u8,
    },
    /// `LSLV/LSRV/ASRV/RORV`
    ShiftVar {
        sf: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        shift: Shift,
    },
    /// `MADD/MSUB`：`Ra ± Rn * Rm`
    MulAdd {
        sf: bool,
        sub: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        ra: Reg,
    },
    /// 加载。`dst == None` 表示目的不是通用寄存器（浮点/向量加载、预取）。
    Load {
        mem: Mem,
        dst: Option<Reg>,
        ext: LoadExt,
    },
    /// 存储。`src == None` 表示源不是通用寄存器：写入的字节未知。
    Store { mem: Mem, src: Option<Reg> },
    /// 成对加载：两个元素相邻，各 `mem.size` 字节。
    LoadPair {
        mem: Mem,
        dst: Option<(Reg, Reg)>,
        signed: bool,
    },
    StorePair { mem: Mem, src: Option<(Reg, Reg)> },
    /// 未建模：给出影响上界。`clobber` 是可能被写的通用寄存器位图（bit n = Xn）。
    Opaque { clobber: u32, flags: bool },
}

#[inline]
fn bits(w: u32, hi: u32, lo: u32) -> u32 {
    (w >> lo) & ((1u32 << (hi - lo + 1)) - 1)
}

#[inline]
fn bit(w: u32, n: u32) -> bool {
    (w >> n) & 1 == 1
}

#[inline]
fn sext(value: u32, width: u32) -> i64 {
    let shift = 64 - width;
    ((value as i64) << shift) >> shift
}

/// 寄存器位图里的一位；31 号不是通用寄存器，不占位。
#[inline]
fn x(n: u32) -> u32 {
    if n >= 31 {
        0
    } else {
        1 << n
    }
}

fn opaque(clobber: u32, flags: bool) -> Sem {
    Sem::Opaque { clobber, flags }
}

/// 解位掩码立即数（手册 `DecodeBitMasks`）。编码非法返回 `None`。
pub fn decode_bit_masks(n: bool, immr: u32, imms: u32, sf: bool) -> Option<u64> {
    if !sf && n {
        return None;
    }
    let combined = (u32::from(n) << 6) | (!imms & 0x3F);
    if combined == 0 {
        return None;
    }
    let len = 31 - combined.leading_zeros();
    if len == 0 {
        return None;
    }
    let levels = (1u32 << len) - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let esize = 1u32 << len;
    let emask = if esize == 64 { u64::MAX } else { (1u64 << esize) - 1 };
    let mut welem = (1u64 << (s + 1)) - 1;
    if r != 0 {
        welem = ((welem >> r) | (welem << (esize - r))) & emask;
    }
    let mut out = 0u64;
    let mut shift = 0u32;
    while shift < 64 {
        out |= welem << shift;
        shift += esize;
    }
    Some(if sf { out } else { out & 0xFFFF_FFFF })
}

/// 解码一条非分支、非 PC 相对的指令。
pub fn decode(w: u32) -> Sem {
    let rd = bits(w, 4, 0);
    match bits(w, 28, 25) {
        0b1000 | 0b1001 => data_imm(w),
        0b1010 | 0b1011 => system(w),
        0b0100 | 0b0110 | 0b1100 | 0b1110 => load_store(w),
        0b0101 | 0b1101 => data_reg(w),
        0b0111 | 0b1111 => simd_fp(w),
        // 未分配 / SVE / SME：按最坏情况处理
        _ => opaque(x(rd), true),
    }
}

fn data_imm(w: u32) -> Sem {
    let sf = bit(w, 31);
    let rd = bits(w, 4, 0);
    let rn = bits(w, 9, 5);
    let unknown = opaque(x(rd), true);
    match bits(w, 25, 23) {
        0b010 => {
            let set_flags = bit(w, 29);
            let imm = (bits(w, 21, 10) as u64) << if bit(w, 22) { 12 } else { 0 };
            Sem::AddSub {
                sf,
                sub: bit(w, 30),
                set_flags,
                rd: if set_flags { Reg::or_zr(rd) } else { Reg::or_sp(rd) },
                rn: Reg::or_sp(rn),
                src: Operand::Imm(imm),
            }
        }
        0b100 => {
            let opc = bits(w, 30, 29);
            let Some(mask) = decode_bit_masks(bit(w, 22), bits(w, 21, 16), bits(w, 15, 10), sf) else {
                return unknown;
            };
            let set_flags = opc == 3;
            Sem::Logic {
                sf,
                op: match opc {
                    1 => LogicOp::Orr,
                    2 => LogicOp::Eor,
                    _ => LogicOp::And,
                },
                invert: false,
                set_flags,
                rd: if set_flags { Reg::or_zr(rd) } else { Reg::or_sp(rd) },
                rn: Reg::or_zr(rn),
                src: Operand::Imm(mask),
            }
        }
        0b101 => {
            let hw = bits(w, 22, 21);
            if !sf && hw >= 2 {
                return unknown;
            }
            let kind = match bits(w, 30, 29) {
                0 => MoveKind::Not,
                2 => MoveKind::Zero,
                3 => MoveKind::Keep,
                _ => return unknown,
            };
            Sem::MoveWide {
                sf,
                kind,
                rd: Reg::or_zr(rd),
                imm: bits(w, 20, 5) as u64,
                shift: (hw * 16) as u8,
            }
        }
        0b110 => {
            let (immr, imms) = (bits(w, 21, 16), bits(w, 15, 10));
            if bit(w, 22) != sf || (!sf && (immr >= 32 || imms >= 32)) {
                return unknown;
            }
            let kind = match bits(w, 30, 29) {
                0 => BitfieldKind::Signed,
                1 => BitfieldKind::Insert,
                2 => BitfieldKind::Unsigned,
                _ => return unknown,
            };
            Sem::Bitfield {
                sf,
                kind,
                rd: Reg::or_zr(rd),
                rn: Reg::or_zr(rn),
                immr: immr as u8,
                imms: imms as u8,
            }
        }
        0b111 => {
            let imms = bits(w, 15, 10);
            if bits(w, 30, 29) != 0 || bit(w, 21) || bit(w, 22) != sf || (!sf && imms >= 32) {
                return unknown;
            }
            Sem::Extract {
                sf,
                rd: Reg::or_zr(rd),
                rn: Reg::or_zr(rn),
                rm: Reg::or_zr(bits(w, 20, 16)),
                lsb: imms as u8,
            }
        }
        // 带标签的加减（MTE）等
        _ => unknown,
    }
}

fn data_reg(w: u32) -> Sem {
    let sf = bit(w, 31);
    let rd = bits(w, 4, 0);
    let rn = bits(w, 9, 5);
    let rm = bits(w, 20, 16);
    let unknown = opaque(x(rd), true);

    if !bit(w, 28) {
        let imm6 = bits(w, 15, 10);
        if !bit(w, 24) {
            // 逻辑（移位寄存器）
            if !sf && imm6 >= 32 {
                return unknown;
            }
            let opc = bits(w, 30, 29);
            return Sem::Logic {
                sf,
                op: match opc {
                    1 => LogicOp::Orr,
                    2 => LogicOp::Eor,
                    _ => LogicOp::And,
                },
                invert: bit(w, 21),
                set_flags: opc == 3,
                rd: Reg::or_zr(rd),
                rn: Reg::or_zr(rn),
                src: Operand::Shifted {
                    rm: Reg::or_zr(rm),
                    shift: Shift::from_bits(bits(w, 23, 22)),
                    amount: imm6 as u8,
                },
            };
        }
        let set_flags = bit(w, 29);
        if !bit(w, 21) {
            // 加减（移位寄存器）
            if bits(w, 23, 22) == 3 || (!sf && imm6 >= 32) {
                return unknown;
            }
            return Sem::AddSub {
                sf,
                sub: bit(w, 30),
                set_flags,
                rd: Reg::or_zr(rd),
                rn: Reg::or_zr(rn),
                src: Operand::Shifted {
                    rm: Reg::or_zr(rm),
                    shift: Shift::from_bits(bits(w, 23, 22)),
                    amount: imm6 as u8,
                },
            };
        }
        // 加减（扩展寄存器）
        let shift = bits(w, 12, 10);
        if bits(w, 23, 22) != 0 || shift > 4 {
            return unknown;
        }
        return Sem::AddSub {
            sf,
            sub: bit(w, 30),
            set_flags,
            rd: if set_flags { Reg::or_zr(rd) } else { Reg::or_sp(rd) },
            rn: Reg::or_sp(rn),
            src: Operand::Extended {
                rm: Reg::or_zr(rm),
                extend: Extend::from_option(bits(w, 15, 13)),
                shift: shift as u8,
            },
        };
    }

    match bits(w, 24, 21) {
        0b0010 => {
            // 条件比较
            if !bit(w, 29) || bit(w, 10) || bit(w, 4) {
                return unknown;
            }
            Sem::CondCompare {
                sf,
                sub: bit(w, 30),
                rn: Reg::or_zr(rn),
                src: if bit(w, 11) {
                    Operand::Imm(rm as u64)
                } else {
                    Operand::Shifted { rm: Reg::or_zr(rm), shift: Shift::Lsl, amount: 0 }
                },
                cond: bits(w, 15, 12) as u8,
                nzcv: bits(w, 3, 0) as u8,
            }
        }
        0b0100 => {
            // 条件选择
            if bit(w, 29) || bit(w, 11) {
                return unknown;
            }
            Sem::CondSelect {
                sf,
                rd: Reg::or_zr(rd),
                rn: Reg::or_zr(rn),
                rm: Reg::or_zr(rm),
                cond: bits(w, 15, 12) as u8,
                invert: bit(w, 30),
                increment: bit(w, 10),
            }
        }
        0b0110 if !bit(w, 30) && !bit(w, 29) => {
            // 双源：只建模变量移位；除法等只写 Rd、不改标志位
            let shift = match bits(w, 15, 10) {
                0b001000 => Shift::Lsl,
                0b001001 => Shift::Lsr,
                0b001010 => Shift::Asr,
                0b001011 => Shift::Ror,
                _ => return opaque(x(rd), false),
            };
            Sem::ShiftVar {
                sf,
                rd: Reg::or_zr(rd),
                rn: Reg::or_zr(rn),
                rm: Reg::or_zr(rm),
                shift,
            }
        }
        0b1000..=0b1111 => {
            // 三源：只建模 MADD/MSUB；长乘、高位乘只写 Rd
            if bits(w, 30, 29) != 0 || bits(w, 23, 21) != 0 {
                return opaque(x(rd), false);
            }
            Sem::MulAdd {
                sf,
                sub: bit(w, 15),
                rd: Reg::or_zr(rd),
                rn: Reg::or_zr(rn),
                rm: Reg::or_zr(rm),
                ra: Reg::or_zr(bits(w, 14, 10)),
            }
        }
        // 带进位加减、单源运算、标志位操作等
        _ => unknown,
    }
}

fn load_store(w: u32) -> Sem {
    let rt = bits(w, 4, 0);
    let rn = bits(w, 9, 5);
    let rt2 = bits(w, 14, 10);
    let rs = bits(w, 20, 16);
    let vector = bit(w, 26);
    let base = Reg::or_sp(rn);

    match bits(w, 29, 28) {
        0b00 => {
            if vector {
                // 向量结构体加载/存储：只有后索引形式回写基址
                opaque(if bit(w, 23) { x(rn) } else { 0 }, false)
            } else {
                // 独占 / 有序访问 / 比较交换：状态寄存器、数据寄存器都可能被写
                opaque(x(rt) | x(rt2) | x(rs), false)
            }
        }
        0b01 => {
            // 字面量加载由指令族处理；落到这里的是 LDAPUR/STLUR、内存拷贝之类
            opaque(x(rt) | x(rn) | x(rs), false)
        }
        0b10 => {
            let opc = bits(w, 31, 30);
            let load = bit(w, 22);
            let (size, signed) = if vector {
                if opc == 3 {
                    return opaque(x(rn), false);
                }
                (4u8 << opc, false)
            } else {
                match opc {
                    0 => (4, false),
                    2 => (8, false),
                    1 if load => (4, true),
                    // STGP 等
                    _ => return opaque(x(rt) | x(rt2) | x(rn), false),
                }
            };
            let imm = sext(bits(w, 21, 15), 7) * size as i64;
            let addr = match bits(w, 24, 23) {
                0b01 => Addr::Post(imm),
                0b11 => Addr::Pre(imm),
                _ => Addr::Offset(imm),
            };
            let mem = Mem { base, addr, size };
            let pair = if vector { None } else { Some((Reg::or_zr(rt), Reg::or_zr(rt2))) };
            if load {
                Sem::LoadPair { mem, dst: pair, signed }
            } else {
                Sem::StorePair { mem, src: pair }
            }
        }
        _ => {
            let size_bits = bits(w, 31, 30);
            let opc = bits(w, 23, 22);
            // 访问宽度：向量的 opc<1> 把 size==00 提升为 128 位
            let scale = if vector && opc & 2 != 0 {
                if size_bits != 0 {
                    return opaque(x(rn), false);
                }
                4
            } else {
                size_bits
            };
            let size = 1u8 << scale;

            let addr = if bit(w, 24) {
                Addr::Offset((bits(w, 21, 10) as i64) << scale)
            } else if !bit(w, 21) {
                let imm = sext(bits(w, 20, 12), 9);
                match bits(w, 11, 10) {
                    0b01 => Addr::Post(imm),
                    0b11 => Addr::Pre(imm),
                    // 未缩放与非特权访问都是纯偏移
                    _ => Addr::Offset(imm),
                }
            } else if bits(w, 11, 10) == 0b10 {
                let option = bits(w, 15, 13);
                if option & 2 == 0 {
                    return opaque(x(rt), false);
                }
                Addr::Index {
                    rm: Reg::or_zr(rs),
                    extend: Extend::from_option(option),
                    shift: if bit(w, 12) { scale as u8 } else { 0 },
                }
            } else {
                // 原子内存操作、带认证的加载（可能回写基址）
                return opaque(x(rt) | x(rs) | x(rn), false);
            };
            let mem = Mem { base, addr, size };

            if vector {
                return if opc & 1 == 1 {
                    Sem::Load { mem, dst: None, ext: LoadExt::Zero }
                } else {
                    Sem::Store { mem, src: None }
                };
            }
            match opc {
                0 => Sem::Store { mem, src: Some(Reg::or_zr(rt)) },
                1 => Sem::Load { mem, dst: Some(Reg::or_zr(rt)), ext: LoadExt::Zero },
                // size==11 的 opc==10 是预取：不写任何寄存器
                2 if size_bits == 3 => Sem::Load { mem, dst: None, ext: LoadExt::Zero },
                2 => Sem::Load { mem, dst: Some(Reg::or_zr(rt)), ext: LoadExt::Sign64 },
                _ if size_bits < 2 => Sem::Load { mem, dst: Some(Reg::or_zr(rt)), ext: LoadExt::Sign32 },
                _ => opaque(x(rt) | x(rn), false),
            }
        }
    }
}

/// 落到这里的是异常产生与系统指令（分支族已被 `isa::decode` 取走）。
fn system(w: u32) -> Sem {
    let rt = bits(w, 4, 0);
    match bits(w, 31, 24) {
        // SVC/HVC/SMC：内核只保证返回值在 x0
        0xD4 => opaque(x(0), false),
        // MRS/SYSL 写 Rt；MSR/SYS 可能改 PSTATE
        0xD5 => {
            if bit(w, 21) {
                opaque(x(rt), false)
            } else {
                opaque(0, true)
            }
        }
        _ => opaque(x(rt), true),
    }
}

/// 浮点 / 向量：只关心它会不会写通用寄存器或标志位。
fn simd_fp(w: u32) -> Sem {
    let rd = bits(w, 4, 0);
    let scalar_fp = bits(w, 28, 24) == 0b11110 && !bit(w, 30);
    if scalar_fp {
        if !bit(w, 21) {
            // 定点转换：FCVTZS/FCVTZU 写通用寄存器
            return opaque(if bits(w, 18, 17) == 0 { x(rd) } else { 0 }, false);
        }
        if bits(w, 15, 10) == 0 {
            // 整数转换 / FMOV：opcode 010、011、111 的目的是浮点寄存器
            let to_gpr = !matches!(bits(w, 18, 16), 0b010 | 0b011 | 0b111);
            return opaque(if to_gpr { x(rd) } else { 0 }, false);
        }
        // FCMP / FCCMP 写标志位
        if bits(w, 13, 10) == 0b1000 || bits(w, 11, 10) == 0b01 {
            return opaque(0, true);
        }
        return opaque(0, false);
    }
    // 向量 → 通用寄存器：UMOV / SMOV
    if !bit(w, 31) && bits(w, 28, 21) == 0b0111_0000 && !bit(w, 15) && bit(w, 10) {
        let to_gpr = matches!(bits(w, 14, 11), 0b0101 | 0b0111);
        return opaque(if to_gpr { x(rd) } else { 0 }, false);
    }
    opaque(0, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UXTX: Extend = Extend { bits: 64, signed: false };

    #[test]
    fn ldrsw_register_offset_is_a_load() {
        // ldrsw x11, [x9, x8] —— 跳转表最常见的取项指令
        assert_eq!(
            decode(0xB8A8_692B),
            Sem::Load {
                mem: Mem {
                    base: Reg::X(9),
                    addr: Addr::Index { rm: Reg::X(8), extend: UXTX, shift: 0 },
                    size: 4,
                },
                dst: Some(Reg::X(11)),
                ext: LoadExt::Sign64,
            }
        );
        // ldrsw x11, [x9, x8, lsl #2]
        assert!(matches!(
            decode(0xB8A8_792B),
            Sem::Load { mem: Mem { addr: Addr::Index { shift: 2, .. }, .. }, ext: LoadExt::Sign64, .. }
        ));
    }

    #[test]
    fn post_index_load_writes_back() {
        // ldrsw x0, [x1], #4
        assert_eq!(
            decode(0xB880_4420),
            Sem::Load {
                mem: Mem { base: Reg::X(1), addr: Addr::Post(4), size: 4 },
                dst: Some(Reg::X(0)),
                ext: LoadExt::Sign64,
            }
        );
    }

    #[test]
    fn sign_extending_byte_load_to_w() {
        // ldrsb w0, [x1, x2]
        assert!(matches!(decode(0x38E2_6820), Sem::Load { ext: LoadExt::Sign32, mem: Mem { size: 1, .. }, .. }));
    }

    #[test]
    fn unsigned_offset_scales_by_size() {
        // ldr x10, [x9, #16]
        assert_eq!(
            decode(0xF940_092A),
            Sem::Load {
                mem: Mem { base: Reg::X(9), addr: Addr::Offset(16), size: 8 },
                dst: Some(Reg::X(10)),
                ext: LoadExt::Zero,
            }
        );
    }

    #[test]
    fn vector_pair_keeps_writeback_and_touches_no_gpr() {
        // stp d8, d9, [sp, #-0x20]!
        assert_eq!(
            decode(0x6DBE_27E8),
            Sem::StorePair { mem: Mem { base: Reg::Sp, addr: Addr::Pre(-0x20), size: 8 }, src: None }
        );
        // stp x29, x30, [sp, #-0x10]!
        assert_eq!(
            decode(0xA9BF_7BFD),
            Sem::StorePair {
                mem: Mem { base: Reg::Sp, addr: Addr::Pre(-0x10), size: 8 },
                src: Some((Reg::X(29), Reg::X(30))),
            }
        );
    }

    #[test]
    fn ldpsw_writes_both_registers() {
        // ldpsw x0, x1, [x2]
        assert_eq!(
            decode(0x6940_0440),
            Sem::LoadPair {
                mem: Mem { base: Reg::X(2), addr: Addr::Offset(0), size: 4 },
                dst: Some((Reg::X(0), Reg::X(1))),
                signed: true,
            }
        );
    }

    #[test]
    fn bitfield_aliases_decode_with_their_fields() {
        // lsl x8, x8, #3 = ubfm x8, x8, #61, #60
        assert_eq!(
            decode(0xD37D_F108),
            Sem::Bitfield { sf: true, kind: BitfieldKind::Unsigned, rd: Reg::X(8), rn: Reg::X(8), immr: 61, imms: 60 }
        );
        // sxtw x8, w8 = sbfm x8, x8, #0, #31
        assert_eq!(
            decode(0x9340_7D08),
            Sem::Bitfield { sf: true, kind: BitfieldKind::Signed, rd: Reg::X(8), rn: Reg::X(8), immr: 0, imms: 31 }
        );
    }

    #[test]
    fn compare_forms_set_flags_and_discard_result() {
        // cmp w8, #0xb
        assert_eq!(
            decode(0x7100_2D1F),
            Sem::AddSub {
                sf: false,
                sub: true,
                set_flags: true,
                rd: Reg::Zr,
                rn: Reg::X(8),
                src: Operand::Imm(0xB),
            }
        );
        // cmp w8, w9, uxtb
        assert!(matches!(
            decode(0x6B29_011F),
            Sem::AddSub { set_flags: true, rd: Reg::Zr, src: Operand::Extended { extend: Extend { bits: 8, signed: false }, .. }, .. }
        ));
    }

    #[test]
    fn extended_add_decodes_the_extension() {
        // add x9, x9, w8, sxtw
        assert_eq!(
            decode(0x8B28_C129),
            Sem::AddSub {
                sf: true,
                sub: false,
                set_flags: false,
                rd: Reg::X(9),
                rn: Reg::X(9),
                src: Operand::Extended { rm: Reg::X(8), extend: Extend { bits: 32, signed: true }, shift: 0 },
            }
        );
    }

    #[test]
    fn flag_writers_are_never_reduced_to_a_register_clobber() {
        // ccmp w8, #4, #0, ne
        assert_eq!(
            decode(0x7A44_1900),
            Sem::CondCompare { sf: false, sub: true, rn: Reg::X(8), src: Operand::Imm(4), cond: 1, nzcv: 0 }
        );
        // bics w0, w1, w2
        assert!(matches!(decode(0x6A22_0020), Sem::Logic { set_flags: true, invert: true, .. }));
        // adcs x0, x1, x2 —— 未建模，但必须声明会改标志位
        assert_eq!(decode(0xBA02_0020), Sem::Opaque { clobber: 1, flags: true });
        // fcmp d0, d1
        assert_eq!(decode(0x1E61_2000), Sem::Opaque { clobber: 0, flags: true });
    }

    #[test]
    fn fp_instructions_only_clobber_a_gpr_when_they_target_one() {
        // fmov x8, d0
        assert_eq!(decode(0x9E66_0008), Sem::Opaque { clobber: 1 << 8, flags: false });
        // fmov d29, x8 —— 目的是浮点寄存器，x29 不受影响
        assert_eq!(decode(0x9E67_011D), Sem::Opaque { clobber: 0, flags: false });
        // fadd d29, d1, d2
        assert_eq!(decode(0x1E62_283D), Sem::Opaque { clobber: 0, flags: false });
    }

    #[test]
    fn stack_pointer_versus_zero_register() {
        // mov x29, sp = add x29, sp, #0
        assert!(matches!(decode(0x9100_03FD), Sem::AddSub { rn: Reg::Sp, rd: Reg::X(29), .. }));
        // mov x0, x1 = orr x0, xzr, x1
        assert!(matches!(decode(0xAA01_03E0), Sem::Logic { rn: Reg::Zr, rd: Reg::X(0), .. }));
        // and sp, x9, #0xfffffffffffffff0
        assert!(matches!(decode(0x927C_ED3F), Sem::Logic { rd: Reg::Sp, .. }));
    }

    #[test]
    fn bit_masks() {
        assert_eq!(decode_bit_masks(true, 0, 0, true), Some(1));
        assert_eq!(decode_bit_masks(false, 0, 0b111100, true), Some(0x5555_5555_5555_5555));
        assert_eq!(decode_bit_masks(true, 60, 59, true), Some(0xFFFF_FFFF_FFFF_FFF0));
        assert_eq!(decode_bit_masks(false, 0, 7, false), Some(0xFF));
        assert_eq!(decode_bit_masks(true, 0, 0, false), None);
        assert_eq!(decode_bit_masks(false, 0, 0b111111, true), None);
    }
}
