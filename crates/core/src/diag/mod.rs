//! 诊断：拒绝原因与报告。
//!
//! 规则：对外函数一律返回 `Result<T, Refusal>`，不 panic。
//! 批量操作返回「结果 + 拒绝列表」——部分成功是常态。

pub mod cause;
pub mod diagnose;

use std::fmt;

/// 拒绝原因。每个变体都带定位信息，便于汇总成报告。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// 不是可识别的 ELF64 小端镜像。
    NotElf(&'static str),
    /// 机器类型不是 AArch64。
    UnsupportedMachine(u16),
    /// 文件在偏移处被截断。
    Truncated { at: u64, want: u64 },
    /// 区间描述文件格式错误（行号，0 表示整体为空）
    BadRegions { line: u32 },
    /// program header 表不可用。
    BadProgramHeader,
    /// 该地址无法解码成指令。
    Undecodable { at: u64 },
    /// 目标未对齐 / 超出该指令族的位移范围。
    BranchOutOfRange { at: u64, target: u64 },
    /// 未解出，或解出了多个候选。candidates 为候选数量。
    Unresolved { at: u64, candidates: usize },
    /// 解出的目标不是合法指令地址。
    BadTarget { at: u64, target: u64 },
    /// 字面量池项带重定位，搬走即丢失。
    LiteralRelocated { at: u64 },
    /// 该指令族没有可编码的位移字段。
    NotEncodable { family: crate::isa::Family },
    /// 位移未满足该族的对齐要求。
    Unaligned { offset: i64 },
    /// 位移超出该族范围。
    OutOfRange { offset: i64, limit: i64 },
}

impl Refusal {
    /// 稳定的机器可读码，用于跨语言传输与报告聚合。
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::NotElf(_) => "not_elf",
            Refusal::UnsupportedMachine(_) => "unsupported_machine",
            Refusal::Truncated { .. } => "truncated",
            Refusal::BadRegions { .. } => "bad_regions",
            Refusal::BadProgramHeader => "bad_program_header",
            Refusal::Undecodable { .. } => "undecodable",
            Refusal::BranchOutOfRange { .. } => "branch_out_of_range",
            Refusal::Unresolved { .. } => "unresolved",
            Refusal::BadTarget { .. } => "bad_target",
            Refusal::LiteralRelocated { .. } => "literal_relocated",
            Refusal::NotEncodable { .. } => "not_encodable",
            Refusal::Unaligned { .. } => "unaligned",
            Refusal::OutOfRange { .. } => "out_of_range",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NotElf(why) => write!(f, "not_elf: {why}"),
            Refusal::UnsupportedMachine(m) => write!(f, "unsupported_machine: e_machine={m}"),
            Refusal::BadRegions { line: 0 } => write!(f, "bad regions: empty description"),
            Refusal::BadRegions { line } => write!(f, "bad regions: malformed line {line}"),
            Refusal::Truncated { at, want } => {
                write!(f, "truncated: need {want} bytes at offset 0x{at:x}")
            }
            Refusal::BadProgramHeader => write!(f, "bad_program_header"),
            Refusal::Undecodable { at } => write!(f, "undecodable at 0x{at:x}"),
            Refusal::BranchOutOfRange { at, target } => {
                write!(f, "branch_out_of_range: 0x{at:x} -> 0x{target:x}")
            }
            Refusal::Unresolved { at, candidates } => {
                write!(f, "unresolved at 0x{at:x} ({candidates} candidates)")
            }
            Refusal::BadTarget { at, target } => {
                write!(f, "bad_target: 0x{at:x} -> 0x{target:x}")
            }
            Refusal::LiteralRelocated { at } => write!(f, "literal_relocated at 0x{at:x}"),
            Refusal::NotEncodable { family } => write!(f, "not_encodable: {family:?}"),
            Refusal::Unaligned { offset } => write!(f, "unaligned offset: {offset}"),
            Refusal::OutOfRange { offset, limit } => {
                write!(f, "out_of_range: offset {offset} exceeds ±{limit}")
            }
        }
    }
}

impl std::error::Error for Refusal {}

pub type Result<T> = std::result::Result<T, Refusal>;
