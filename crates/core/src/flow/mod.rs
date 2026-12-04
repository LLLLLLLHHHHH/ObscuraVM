//! 块与图：序言判定、线性扫描、入口分类。
//!
//! 这一层只做"看"，不改任何字节。所有输出都是有序容器，可序列化对拍。

pub mod blocks;
pub mod classify;
pub mod detect;
pub mod dispatch;
pub mod islands;
pub mod linearize;
pub mod prologue;
pub mod reachable;
pub mod resolve;
pub mod scan;

pub use blocks::{Block, BlockBuilder, SuccKind, Term};
pub use classify::{classify, Classification, EntryKind};
pub use dispatch::{recognize, Dispatch, TableKind};
pub use detect::{br_sites, BrSite, DetectOptions};
pub use resolve::{resolve, resolve_sites};
pub use linearize::{collect, is_plt_block, Collected};
pub use prologue::{ProloguePolicy, Pattern, DEFAULT, PRECISE, RECALL};
pub use reachable::{discover_reached, select_entries, Selection};
pub use scan::{iter_words, scan, ScanOptions, ScanResult};
