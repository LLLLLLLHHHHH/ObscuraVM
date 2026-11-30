//! ObscuraVM 引擎核心。
//!
//! 目录按**领域名词**划分，不按"层"：
//! `image`（字节↔布局）、`isa`（指令）、`flow`（块与图）、
//! `solve`（取值）、`rewrite`（改字节）、`diag`（诊断）。
//!
//! 依赖只向右：image ← isa ← flow ← solve ← rewrite；`diag` 谁都能用。
//! 对外只暴露本文件里的门面，其余模块内部私有。

pub mod diag;
pub mod flow;
pub mod image;
pub mod isa;
pub mod rewrite;
pub mod solve;
pub mod triage;

pub use diag::{Refusal, Result};
pub use flow::{classify, scan, Classification, EntryKind, ProloguePolicy, ScanOptions, ScanResult};
pub use image::{ElfImage, FileOff, Relocation, SegKind, Segment, VAddr};
pub use isa::{decode, Family, Instruction, Kind};
