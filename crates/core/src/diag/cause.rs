//! 未解站点的成因分类：不只看"值未知"，还看这个值**本来能不能算出来**。
//!
//! 为什么需要它：`value_unknown` 是个过于笼统的结论。同样是"值未知"，
//!
//! * 表基址是常量、只是索引没算出来 → 可能还能救；
//! * 表基址来自运行期指针（参数、堆） → 静态就是解不了，要动态 dump；
//! * 寄存器根本没有块内定义 → 目标由调用方决定。
//!
//! 把这三类分开，用户才知道该修引擎还是该换手段。

use super::super::image::{ElfImage, VAddr};
use super::super::isa::{self, defs, Family, Instruction};

/// 往回看多少条指令来找定义。
const WINDOW: usize = 32;

/// 一次成因分类需要的上下文。
pub struct Ctx {
    window: Vec<Instruction>,
    pub constants: Vec<[Option<u64>; 31]>,
}

impl Ctx {
    /// 采集 `site` 之前 `WINDOW` 条指令，并做一次前向常量传播。
    pub fn at(img: &ElfImage, site: u64) -> Self {
        let mut window = Vec::new();
        let mut va = site;
        for _ in 0..WINDOW {
            if va < 4 {
                break;
            }
            va -= 4;
            let Some(b) = img.read(VAddr(va), 4) else { break };
            let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            let ins = isa::decode(w, VAddr(va));
            // 基本块边界之外的知识不属于这里：跨块取到的常量会把
            // "由调用方传入的指针"误判成"地址可算"。
            if ins.kind.ends_block() {
                break;
            }
            window.push(ins);
        }
        window.reverse();
        let constants = forward_consts(&window);
        Ctx { window, constants }
    }

    /// `br` 寄存器的定义位置。
    pub fn def_of(&self, reg: u32) -> Option<usize> {
        self.window
            .iter()
            .enumerate()
            .rev()
            .find(|(_, ins)| defs::written_reg(ins) == Some(reg))
            .map(|(i, _)| i)
    }

    fn const_before(&self, i: usize, reg: u32) -> Option<u64> {
        if reg >= 31 {
            return None;
        }
        let state = if i == 0 { [None; 31] } else { self.constants[i - 1] };
        state[reg as usize]
    }
}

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
                if w & 0x7F80_0000 == 0x5280_0000 {
                    let rd = (w & 0x1F) as usize;
                    let imm = ((w >> 5) & 0xFFFF) as u64;
                    let shift = ((w >> 21) & 3) * 16;
                    if rd != 31 {
                        state[rd] = Some(imm << shift);
                    }
                } else if w & 0x7F00_0000 == 0x1100_0000 {
                    let rd = (w & 0x1F) as usize;
                    let rn = ((w >> 5) & 0x1F) as usize;
                    let mut imm = ((w >> 10) & 0xFFF) as u64;
                    if (w >> 22) & 1 == 1 {
                        imm <<= 12;
                    }
                    if rd != 31 {
                        state[rd] = if rd == rn {
                            state[rd].map(|v| v.wrapping_add(imm))
                        } else {
                            None
                        };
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

/// 给一个未解站点定性。
pub fn classify(img: &ElfImage, site: u64) -> &'static str {
    let Some(b) = img.read(VAddr(site), 4) else {
        return "读不到指令";
    };
    let bw = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);

    // PLT 桩：`br x17` 且 12 字节前是 `adrp x16`。这类站点按设计跳过
    // （打补丁没有意义——桩跳的是 GOT 里解析出来的地址）。
    if (bw >> 5) & 0x1F == 17 && site >= 12 {
        if let Some(prev) = img.read(VAddr(site - 12), 4) {
            let p = u32::from_le_bytes([prev[0], prev[1], prev[2], prev[3]]);
            if p & 0x9F00_001F == 0x9000_0010 {
                return "PLT 桩（按设计跳过）";
            }
        }
    }

    let reg = (bw >> 5) & 0x1F;
    let ctx = Ctx::at(img, site);

    let Some(i) = ctx.def_of(reg) else {
        return "无块内定义（目标由调用方给出）";
    };
    let w = ctx.window[i].word;

    // 条件选择：条件或手臂算不出来
    if matches!(w & 0x1FE0_0C00, 0x1A80_0000 | 0x1A80_0400 | 0x5A80_0000 | 0x5A80_0400) {
        return "条件选择（条件未知）";
    }

    if !defs::is_load(w) {
        if matches!(w & 0x7F20_0000, 0x0B00_0000 | 0x2B00_0000) {
            return "算术合成（操作数未知）";
        }
        return "其它定义";
    }

    // 加载：看基址与索引是否可算
    let base = (w >> 5) & 0x1F;
    let base_known = ctx.const_before(i, base).is_some();
    let index = defs::index_reg(&ctx.window[i]);
    let index_known = index
        .map(|(r, _)| ctx.const_before(i, r).is_some())
        .unwrap_or_else(|| {
            // 基址由 add 算出来的情形，索引在更早的指令里
            true
        });

    match (base_known, index_known) {
        (false, _) => "加载：基址是运行期指针（需动态）",
        (true, false) => "加载：表派发但索引未知",
        (true, true) => {
            // 地址能算出来，但槽位里未必有东西：文件里是 0 的槽位通常是
            // 运行期由初始化代码写入的。这种情况静态同样无解，不能算引擎缺口。
            let Some(base_v) = ctx.const_before(i, base) else {
                return "加载：地址可算却未解（引擎缺口）";
            };
            let addr = match index {
                Some((r, scale)) => match ctx.const_before(i, r) {
                    Some(idx) => base_v.wrapping_add(idx.wrapping_shl(scale)),
                    None => return "加载：表派发但索引未知",
                },
                None => {
                    let imm = (((w >> 10) & 0xFFF) as u64).wrapping_mul(1);
                    let _ = imm;
                    base_v
                }
            };
            // 算出来的"地址"必须像个指针。寄存器装的是小整数（如 1）时，
            // 它根本不是指针，读出来的字节也没有意义。
            if addr < 0x1000 {
                return "加载：基址不是指针（小整数）";
            }
            let width = 1usize << ((w >> 30) & 3);
            match img.read(VAddr(addr), width) {
                None => "加载：地址未映射（需动态）",
                Some(bytes) if bytes.iter().all(|b| *b == 0) => {
                    "加载：槽位在文件里为空（运行期写入）"
                }
                Some(_) => "加载：地址可算却未解（引擎缺口）",
            }
        }
    }
}
