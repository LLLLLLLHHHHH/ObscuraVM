//! C ABI —— 唯一的跨语言契约。
//!
//! 规则（改这个文件前先读）：
//!
//! 1. 只传 POD 与**不透明句柄**，绝不把 Rust 结构体布局暴露出去；
//! 2. 每个句柄配一个 `*_free`，所有权明确；
//! 3. 错误用 `(code, message)` 返回值，**不跨边界 panic、不跨边界抛异常**；
//! 4. 结构体首字段是 `struct_size`，加字段不破坏老 SDK；
//! 5. 具体错误通过 `ObscuraError` 回传，消息由本库分配，调用方用
//!    `obscuravm_error_free` 释放。
//!
//! 头文件由 `build.rs` + cbindgen 从本文件生成，不要手写。

use obscuravm_core::diag::Refusal;
use obscuravm_core::flow::{classify, scan as flow_scan, Classification, ScanOptions, PRECISE, RECALL};
use obscuravm_core::image::{ElfImage, SegKind, VAddr};
use obscuravm_core::flow::{collect, is_plt_block, select_entries, BlockBuilder};
use obscuravm_core::rewrite::emit::{compute_cave, emit, DEFAULT_REUSE_ORDER};
use obscuravm_core::rewrite::relocate::{align_up, build_function, Built};
use obscuravm_core::rewrite::{apply as rewrite_apply, plan as rewrite_plan, PatchPlan};
use obscuravm_core::solve::{run, Budget};
use std::ffi::{c_char, CStr, CString};

/// 返回码。
pub const OBSCURA_OK: i32 = 0;
/// 参数非法（空指针、长度不匹配等）：调用方 bug。
pub const OBSCURA_E_ARG: i32 = -1;
/// 引擎拒绝处理该输入，详情见 `ObscuraError`。
pub const OBSCURA_E_REFUSED: i32 = -2;
/// I/O 失败。
pub const OBSCURA_E_IO: i32 = -3;

/// 内部错误：核心 panic 被边界捕获（引擎 bug，不是输入问题）。
pub const OBSCURA_E_INTERNAL: i32 = -4;

/// ABI 版本。任何不兼容变更都必须递增。
pub const OBSCURA_ABI_VERSION: u32 = 1;

/// 错误详情。`message` 由本库分配，调用方负责 `obscuravm_error_free`。
#[repr(C)]
pub struct ObscuraError {
    pub code: i32,
    pub message: *mut c_char,
}

impl ObscuraError {
    fn clear(&mut self) {
        self.code = 0;
        self.message = std::ptr::null_mut();
    }

    fn set(&mut self, code: i32, msg: &str) {
        self.code = code;
        self.message = CString::new(msg)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut());
    }
}

/// 段描述。`kind`：0 = load，1 = dynamic，2 = 其它。
#[repr(C)]
pub struct ObscuraSegment {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: u32,
    pub kind: u32,
}

/// 镜像概览。首字段是自身大小，便于后续无痛加字段。
#[repr(C)]
pub struct ObscuraImageInfo {
    pub struct_size: u32,
    pub abi_version: u32,
    pub entry: u64,
    pub size_bytes: u64,
    pub machine: u32,
    pub segment_count: u32,
    pub relocation_count: u32,
    pub has_bss: u8,
    pub _pad0: [u8; 7],
    pub bss_start: u64,
    pub bss_end: u64,
}

/// 不透明镜像句柄（布局是实现细节）。
/// cbindgen:opaque
pub struct ObscuraImage {
    inner: ElfImage,
}

/// 补丁计划统计。
#[repr(C)]
pub struct ObscuraPlanStats {
    pub struct_size: u32,
    pub br_sites: u32,
    pub resolved: u32,
    pub patched: u32,
    pub refused: u32,
}

/// 搬块重建统计。
#[repr(C)]
pub struct ObscuraUnsplitStats {
    pub struct_size: u32,
    pub candidates: u32,
    pub built: u32,
    pub skipped_small: u32,
    pub skipped_plt: u32,
    pub failed: u32,
    pub cave_vaddr: u64,
    pub cave_size: u64,
    pub patched_entries: u32,
}

/// 不透明搬块结果句柄（内部持有整份新镜像）。
/// cbindgen:opaque
pub struct ObscuraUnsplit {
    data: Vec<u8>,
}

/// 不透明补丁计划句柄。
/// cbindgen:opaque
pub struct ObscuraPlan {
    plan: PatchPlan,
}

/// 不透明扫描结果句柄。
/// cbindgen:opaque
pub struct ObscuraScan {
    scan: obscuravm_core::flow::ScanResult,
    class: Classification,
}

/// 扫描计数。
#[repr(C)]
pub struct ObscuraScanCounts {
    pub struct_size: u32,
    pub prologues: u32,
    pub tail_edges: u32,
    pub call_targets: u32,
    pub fragments: u32,
    pub shared: u32,
    pub candidates: u32,
}

/// 统一的边界保护：把内部 panic 转成 `OBSCURA_E_INTERNAL`。
///
/// 为什么必须做：panic 跨 `extern "C"` 边界会直接 abort 进程——
/// 批量分析时一个畸形样本就能带走整个任务。
fn caught<F: FnOnce() -> i32>(err: *mut ObscuraError, f: F) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            let msg = panic_text(&payload);
            unsafe { write_error(err, OBSCURA_E_INTERNAL, &msg) };
            OBSCURA_E_INTERNAL
        }
    }
}

/// 从 panic 载荷里取一段可读文本。
fn panic_text(payload: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        return format!("internal panic: {s}");
    }
    if let Some(s) = payload.downcast_ref::<String>() {
        return format!("internal panic: {s}");
    }
    "internal panic".to_string()
}

unsafe fn write_error(err: *mut ObscuraError, code: i32, msg: &str) {
    if let Some(e) = err.as_mut() {
        e.set(code, msg);
    }
}

/// ABI 版本；SDK 加载后先比对，避免头文件与二进制不一致。
#[no_mangle]
pub extern "C" fn obscuravm_abi_version() -> u32 {
    OBSCURA_ABI_VERSION
}

/// 打开镜像。成功时写入 `*out`（调用方负责 `obscuravm_image_free`）。
///
/// # Safety
/// `path` 必须是 NUL 结尾的合法 C 字符串；`out` 必须可写。
unsafe fn obscuravm_open__inner(
    path: *const c_char,
    out: *mut *mut ObscuraImage,
    err: *mut ObscuraError,
) -> i32 {
    if !err.is_null() {
        (*err).clear();
    }
    if path.is_null() || out.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let Ok(text) = CStr::from_ptr(path).to_str() else {
        write_error(err, OBSCURA_E_ARG, "path is not valid UTF-8");
        return OBSCURA_E_ARG;
    };

    match ElfImage::open(text) {
        Ok(image) => {
            let boxed = Box::new(ObscuraImage { inner: image });
            *out = Box::into_raw(boxed);
            OBSCURA_OK
        }
        Err(refusal) => {
            write_error(err, OBSCURA_E_REFUSED, &refusal_text(&refusal));
            OBSCURA_E_REFUSED
        }
    }
}

fn refusal_text(r: &Refusal) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let _ = write!(s, "{r}");
    s
}

/// 读取镜像概览。
///
/// # Safety
/// `img` 来自 `obscuravm_open`；`out` 必须可写。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_image_info(
    img: *const ObscuraImage,
    out: *mut ObscuraImageInfo,
    err: *mut ObscuraError,
) -> i32 {
    if img.is_null() || out.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let image = &(*img).inner;
    let (has_bss, bss_start, bss_end) = match image.bss {
        Some((a, b)) => (1u8, a.0, b.0),
        None => (0u8, 0, 0),
    };
    *out = ObscuraImageInfo {
        struct_size: std::mem::size_of::<ObscuraImageInfo>() as u32,
        abi_version: OBSCURA_ABI_VERSION,
        entry: image.entry.0,
        size_bytes: image.bytes().len() as u64,
        machine: image.machine as u32,
        segment_count: image.segments.len() as u32,
        relocation_count: image.relocations.len() as u32,
        has_bss,
        _pad0: [0; 7],
        bss_start,
        bss_end,
    };
    OBSCURA_OK
}

/// 列出段。`cap` 不足时返回 `OBSCURA_E_ARG` 并把所需数量写入目标参数。
///
/// # Safety
/// `buf` 至少可写 `cap` 个元素。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_image_segments(
    img: *const ObscuraImage,
    buf: *mut ObscuraSegment,
    cap: u32,
    need: *mut u32,
    err: *mut ObscuraError,
) -> i32 {
    if img.is_null() || need.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let image = &(*img).inner;
    let count = image.segments.len() as u32;
    *need = count;
    if count == 0 || cap == 0 {
        // cap == 0 是"只问数量"的查询模式，不是错误
        return OBSCURA_OK;
    }
    if buf.is_null() || cap < count {
        write_error(err, OBSCURA_E_ARG, "segment buffer too small");
        return OBSCURA_E_ARG;
    }
    for (i, s) in image.segments.iter().enumerate() {
        let kind = match s.kind {
            SegKind::Load => 0,
            SegKind::Dynamic => 1,
            SegKind::Other(_) => 2,
        };
        *buf.add(i) = ObscuraSegment {
            vaddr: s.vaddr.0,
            offset: s.offset.0,
            filesz: s.filesz,
            memsz: s.memsz,
            flags: s.flags,
            kind,
        };
    }
    OBSCURA_OK
}

/// 虚拟地址 → 文件偏移。`*found` 置 1 表示命中。
///
/// 不用返回值表示"找到/没找到"：返回码 0 已经是 `OBSCURA_OK`，两套语义会撞。
///
/// # Safety
/// `out` 与 `found` 必须可写。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_image_offset_of(
    img: *const ObscuraImage,
    vaddr: u64,
    out: *mut u64,
    found: *mut u8,
    err: *mut ObscuraError,
) -> i32 {
    if img.is_null() || out.is_null() || found.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    match (*img).inner.vaddr_to_offset(VAddr(vaddr)) {
        Some(off) => {
            *out = off;
            *found = 1;
        }
        None => {
            *found = 0;
        }
    }
    OBSCURA_OK
}

/// 读取虚拟地址处的字节，返回实际读到的长度；未映射返回 0。
///
/// # Safety
/// `buf` 至少可写 `len` 字节。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_image_read(
    img: *const ObscuraImage,
    vaddr: u64,
    buf: *mut u8,
    len: u32,
    got: *mut u32,
    err: *mut ObscuraError,
) -> i32 {
    if img.is_null() || buf.is_null() || got.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    match (*img).inner.read(VAddr(vaddr), len as usize) {
        Some(slice) => {
            std::ptr::copy_nonoverlapping(slice.as_ptr(), buf, slice.len());
            *got = slice.len() as u32;
            OBSCURA_OK
        }
        None => {
            *got = 0;
            OBSCURA_OK
        }
    }
}

/// 释放镜像句柄。传 NULL 安全。
///
/// # Safety
/// `img` 必须来自 `obscuravm_open`，且只能释放一次。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_image_free(img: *mut ObscuraImage) {
    if !img.is_null() {
        drop(Box::from_raw(img));
    }
}

/// 释放错误消息。传 NULL 安全。
///
/// # Safety
/// `err` 必须来自本库的回调，且只能释放一次。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_error_free(err: *mut ObscuraError) {
    if err.is_null() {
        return;
    }
    let e = &mut *err;
    if !e.message.is_null() {
        drop(CString::from_raw(e.message));
        e.message = std::ptr::null_mut();
    }
}

/// 扫描可执行段。`policy`：0 = precise，1 = recall。
///
/// # Safety
/// `img` 来自 `obscuravm_open`；`out` 必须可写。
unsafe fn obscuravm_scan__inner(
    img: *const ObscuraImage,
    policy: u32,
    include_last_word: u8,
    out: *mut *mut ObscuraScan,
    err: *mut ObscuraError,
) -> i32 {
    if !err.is_null() {
        (*err).clear();
    }
    if img.is_null() || out.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let policy = match policy {
        0 => PRECISE,
        1 => RECALL,
        other => {
            write_error(err, OBSCURA_E_ARG, &format!("unknown policy {other}"));
            return OBSCURA_E_ARG;
        }
    };
    let options = ScanOptions {
        include_last_word: include_last_word != 0,
    };
    match flow_scan(&(*img).inner, policy, options, None) {
        Ok(scan) => {
            let class = classify(&scan);
            *out = Box::into_raw(Box::new(ObscuraScan { scan, class }));
            OBSCURA_OK
        }
        Err(refusal) => {
            write_error(err, OBSCURA_E_REFUSED, &refusal_text(&refusal));
            OBSCURA_E_REFUSED
        }
    }
}

/// 扫描计数（含分类结果）。
///
/// # Safety
/// `scan` 来自 `obscuravm_scan`；`out` 必须可写。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_scan_counts(
    scan: *const ObscuraScan,
    out: *mut ObscuraScanCounts,
    err: *mut ObscuraError,
) -> i32 {
    if scan.is_null() || out.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let s = &(*scan);
    *out = ObscuraScanCounts {
        struct_size: std::mem::size_of::<ObscuraScanCounts>() as u32,
        prologues: s.scan.prologues.len() as u32,
        tail_edges: s.scan.tail_edges.len() as u32,
        call_targets: s.scan.call_targets.len() as u32,
        fragments: s.class.fragments.len() as u32,
        shared: s.class.shared.len() as u32,
        candidates: s.class.expansions().len() as u32,
    };
    OBSCURA_OK
}

/// 导出序言集合。
///
/// # Safety
/// `buf` 至少可写 `cap` 个 u64；`cap == 0` 是只问数量的查询模式。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_scan_prologues(
    scan: *const ObscuraScan,
    buf: *mut u64,
    cap: u32,
    need: *mut u32,
    err: *mut ObscuraError,
) -> i32 {
    if scan.is_null() || need.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let items = &(*scan).scan.prologues;
    *need = items.len() as u32;
    if cap == 0 || items.is_empty() {
        return OBSCURA_OK;
    }
    if buf.is_null() || cap < *need {
        write_error(err, OBSCURA_E_ARG, "buffer too small");
        return OBSCURA_E_ARG;
    }
    for (i, a) in items.iter().enumerate() {
        *buf.add(i) = *a;
    }
    OBSCURA_OK
}

/// 导出调用目标集合。
///
/// # Safety
/// 同 `obscuravm_scan_prologues`。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_scan_calls(
    scan: *const ObscuraScan,
    buf: *mut u64,
    cap: u32,
    need: *mut u32,
    err: *mut ObscuraError,
) -> i32 {
    if scan.is_null() || need.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let items = &(*scan).scan.call_targets;
    *need = items.len() as u32;
    if cap == 0 || items.is_empty() {
        return OBSCURA_OK;
    }
    if buf.is_null() || cap < *need {
        write_error(err, OBSCURA_E_ARG, "buffer too small");
        return OBSCURA_E_ARG;
    }
    for (i, a) in items.iter().enumerate() {
        *buf.add(i) = *a;
    }
    OBSCURA_OK
}

/// 导出尾跳边（`src[i] -> dst[i]`）。
///
/// # Safety
/// 两个缓冲区都至少可写 `cap` 个 u64。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_scan_tails(
    scan: *const ObscuraScan,
    src: *mut u64,
    dst: *mut u64,
    cap: u32,
    need: *mut u32,
    err: *mut ObscuraError,
) -> i32 {
    if scan.is_null() || need.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let items = &(*scan).scan.tail_edges;
    *need = items.len() as u32;
    if cap == 0 || items.is_empty() {
        return OBSCURA_OK;
    }
    if src.is_null() || dst.is_null() || cap < *need {
        write_error(err, OBSCURA_E_ARG, "buffer too small");
        return OBSCURA_E_ARG;
    }
    for (i, (s, d)) in items.iter().enumerate() {
        *src.add(i) = *s;
        *dst.add(i) = *d;
    }
    OBSCURA_OK
}

/// 释放扫描结果。传 NULL 安全。
///
/// # Safety
/// `scan` 必须来自 `obscuravm_scan`，且只能释放一次。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_scan_free(scan: *mut ObscuraScan) {
    if !scan.is_null() {
        drop(Box::from_raw(scan));
    }
}

/// 规划就地补丁：识别 `BR` 站点、阶梯求解、生成补丁。
///
/// `policy`：0 = precise，1 = recall。
///
/// # Safety
/// `img` 来自 `obscuravm_open`；`out` 与 `stats` 必须可写。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_deobf_plan(
    img: *const ObscuraImage,
    policy: u32,
    out: *mut *mut ObscuraPlan,
    stats: *mut ObscuraPlanStats,
    err: *mut ObscuraError,
) -> i32 {
    obscuravm_deobf_plan_impl(img, policy, false, out, stats, err)
}

/// 规划就地补丁（可开深度重试）。`deep` 非 0 时对未解出的站点用更大预算再试一轮。
///
/// # Safety
/// 同 `obscuravm_deobf_plan`。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_deobf_plan_deep(
    img: *const ObscuraImage,
    policy: u32,
    deep: u8,
    out: *mut *mut ObscuraPlan,
    stats: *mut ObscuraPlanStats,
    err: *mut ObscuraError,
) -> i32 {
    obscuravm_deobf_plan_impl(img, policy, deep != 0, out, stats, err)
}

unsafe fn obscuravm_deobf_plan_impl__inner(
    img: *const ObscuraImage,
    policy: u32,
    deep: bool,
    out: *mut *mut ObscuraPlan,
    stats: *mut ObscuraPlanStats,
    err: *mut ObscuraError,
) -> i32 {
    if !err.is_null() {
        (*err).clear();
    }
    if img.is_null() || out.is_null() || stats.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let policy = match policy {
        0 => PRECISE,
        1 => RECALL,
        other => {
            write_error(err, OBSCURA_E_ARG, &format!("unknown policy {other}"));
            return OBSCURA_E_ARG;
        }
    };

    let image = &(*img).inner;
    let sites = obscuravm_core::flow::br_sites(image, Default::default());

    // 阶梯：块起点 → 函数起点
    let mut resolved: std::collections::BTreeMap<u64, std::collections::BTreeSet<u64>> =
        std::collections::BTreeMap::new();
    let mut ladder: Vec<(u32, bool, u32)> = vec![(64, false, 8), (150, true, 8)];
    if deep {
        // 深挖档：200 步 / 16 状态。
        // 原先用 400/64，在大型加固库上单站点状态爆炸，
        // 实测占用 8 GB 以上内存；200/16 在缺口站点上多解出 96 处
        // （其中 91 处与参考实现目标一致、零冲突），内存稳定。
        ladder.push((200, false, 16));
        ladder.push((200, true, 16));
    }
    for (max_steps, use_func, max_states) in ladder {
        for site in &sites {
            if resolved.contains_key(&site.br) {
                continue;
            }
            let entry = if use_func {
                match site.func_start {
                    Some(f) => f,
                    None => continue,
                }
            } else {
                site.block_start
            };
            let outcome = run(
                image,
                entry,
                Budget { max_steps, max_states },
            );
            if let Some(targets) = outcome.target_of(site.br) {
                resolved.insert(site.br, targets.clone());
            }
        }
    }

    let _ = policy;
    let plan = rewrite_plan(image, &sites, &resolved);
    *stats = ObscuraPlanStats {
        struct_size: std::mem::size_of::<ObscuraPlanStats>() as u32,
        br_sites: sites.len() as u32,
        resolved: resolved.len() as u32,
        patched: plan.patches.len() as u32,
        refused: plan.refusals.len() as u32,
    };
    *out = Box::into_raw(Box::new(ObscuraPlan { plan }));
    OBSCURA_OK
}

/// 把补丁应用到镜像上，写出新字节。`cap == 0` 时只查询所需长度。
///
/// # Safety
/// `plan` 来自 `obscuravm_deobf_plan`；`buf` 至少可写 `cap` 字节。
unsafe fn obscuravm_deobf_apply__inner(
    plan: *const ObscuraPlan,
    img: *const ObscuraImage,
    buf: *mut u8,
    cap: u32,
    need: *mut u32,
    err: *mut ObscuraError,
) -> i32 {
    if plan.is_null() || img.is_null() || need.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let image = &(*img).inner;
    *need = image.bytes().len() as u32;
    if cap == 0 {
        return OBSCURA_OK;
    }
    if buf.is_null() || cap < *need {
        write_error(err, OBSCURA_E_ARG, "buffer too small");
        return OBSCURA_E_ARG;
    }
    match rewrite_apply(image, &(*plan).plan) {
        Ok(bytes) => {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
            OBSCURA_OK
        }
        Err(refusal) => {
            write_error(err, OBSCURA_E_REFUSED, &refusal_text(&refusal));
            OBSCURA_E_REFUSED
        }
    }
}

/// 释放补丁计划。传 NULL 安全。
///
/// # Safety
/// `plan` 必须来自 `obscuravm_deobf_plan`，且只能释放一次。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_plan_free(plan: *mut ObscuraPlan) {
    if !plan.is_null() {
        drop(Box::from_raw(plan));
    }
}

/// 搬块重建：把拆碎的切片搬进新段，返回整份新镜像。
///
/// `policy`：0 = precise，1 = recall。
///
/// # Safety
/// `img` 来自 `obscuravm_open`；`out` 与 `stats` 必须可写。
unsafe fn obscuravm_unsplit__inner(
    img: *const ObscuraImage,
    policy: u32,
    out: *mut *mut ObscuraUnsplit,
    stats: *mut ObscuraUnsplitStats,
    err: *mut ObscuraError,
) -> i32 {
    if !err.is_null() {
        (*err).clear();
    }
    if img.is_null() || out.is_null() || stats.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let policy = match policy {
        0 => PRECISE,
        1 => RECALL,
        other => {
            write_error(err, OBSCURA_E_ARG, &format!("unknown policy {other}"));
            return OBSCURA_E_ARG;
        }
    };

    const MIN_INSNS: usize = 8;
    const MAX_INSNS: usize = 20000;

    let image = &(*img).inner;
    let scanned = match flow_scan(image, policy, ScanOptions::default(), None) {
        Ok(s) => s,
        Err(r) => {
            write_error(err, OBSCURA_E_REFUSED, &refusal_text(&r));
            return OBSCURA_E_REFUSED;
        }
    };
    let mut bb = BlockBuilder::new(image, scanned.prologues.iter().copied());
    let sel = select_entries(&mut bb, &scanned.prologues, &scanned.call_targets);

    let (cave_base, _) = compute_cave(image);
    let mut results: Vec<Built> = Vec::new();
    let mut cursor = cave_base;
    let (mut small, mut plt, mut failed) = (0u32, 0u32, 0u32);

    for entry in &sel.entries {
        let Some(blk) = bb.block(*entry, 1024) else { continue };
        if is_plt_block(&blk) {
            plt += 1;
            continue;
        }
        let c = collect(&mut bb, *entry, &scanned.prologues, 8000);
        let mut outcome = build_function(image, &mut bb, &c, cursor, true, false);
        if let Err(problems) = &outcome {
            if problems.iter().any(|(k, _)| k == "cond_range") {
                let c2 = collect(&mut bb, *entry, &scanned.prologues, 8000);
                if let Ok(alt) = build_function(image, &mut bb, &c2, cursor, true, true) {
                    outcome = Ok(alt);
                }
            }
        }
        match outcome {
            Ok(b) => {
                let n = b.addr_map.len();
                if n < MIN_INSNS {
                    small += 1;
                    continue;
                }
                if n > MAX_INSNS {
                    continue;
                }
                cursor = align_up(b.end(), 0x10);
                results.push(b);
            }
            Err(_) => failed += 1,
        }
    }

    let emitted = match emit(image, &results, &DEFAULT_REUSE_ORDER) {
        Ok(e) => e,
        Err(r) => {
            write_error(err, OBSCURA_E_REFUSED, &refusal_text(&r));
            return OBSCURA_E_REFUSED;
        }
    };

    *stats = ObscuraUnsplitStats {
        struct_size: std::mem::size_of::<ObscuraUnsplitStats>() as u32,
        candidates: sel.entries.len() as u32,
        built: results.len() as u32,
        skipped_small: small,
        skipped_plt: plt,
        failed,
        cave_vaddr: emitted.cave_vaddr,
        cave_size: emitted.cave_size,
        patched_entries: emitted.patched_entries as u32,
    };
    *out = Box::into_raw(Box::new(ObscuraUnsplit { data: emitted.data }));
    OBSCURA_OK
}

/// 取搬块结果字节。`cap == 0` 时只查询长度。
///
/// # Safety
/// `plan` 来自 `obscuravm_unsplit`；`buf` 至少可写 `cap` 字节。
unsafe fn obscuravm_unsplit_apply__inner(
    plan: *const ObscuraUnsplit,
    buf: *mut u8,
    cap: u32,
    need: *mut u32,
    err: *mut ObscuraError,
) -> i32 {
    if plan.is_null() || need.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let data = &(*plan).data;
    *need = data.len() as u32;
    if cap == 0 {
        return OBSCURA_OK;
    }
    if buf.is_null() || (cap as usize) < data.len() {
        write_error(err, OBSCURA_E_ARG, "buffer too small");
        return OBSCURA_E_ARG;
    }
    std::ptr::copy_nonoverlapping(data.as_ptr(), buf, data.len());
    OBSCURA_OK
}

/// 释放搬块结果。传 NULL 安全。
///
/// # Safety
/// `plan` 必须来自 `obscuravm_unsplit`，且只能释放一次。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_unsplit_free(plan: *mut ObscuraUnsplit) {
    if !plan.is_null() {
        drop(Box::from_raw(plan));
    }
}
/// 分诊结果。
#[repr(C)]
pub struct ObscuraTriage {
    pub struct_size: u32,
    /// 0=unknown 1=elf 2=dex 3=custom
    pub container: u32,
    pub elf_class: u8,
    pub machine: u16,
    /// 整文件熵 ×1000（bit/byte）
    pub entropy_milli: u32,
    pub size: u64,
    pub segments: u32,
    pub exec_bytes: u64,
    pub relocations: u32,
    pub section_headers_ok: u8,
    /// 0=static-ok 1=elf-high-entropy 2=elf-unparsable 3=dex-payload 4=custom 5=unknown
    pub verdict: u32,
}

/// 分诊：判断这是什么容器、内容是否被加密。
///
/// # Safety
/// `path` 必须是以 NUL 结尾的合法 UTF-8；`out` 必须可写。
unsafe fn obscuravm_triage__inner(
    path: *const std::os::raw::c_char,
    out: *mut ObscuraTriage,
    err: *mut ObscuraError,
) -> i32 {
    if !err.is_null() {
        (*err).clear();
    }
    if path.is_null() || out.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let Ok(text) = std::ffi::CStr::from_ptr(path).to_str() else {
        write_error(err, OBSCURA_E_ARG, "path is not valid UTF-8");
        return OBSCURA_E_ARG;
    };
    let bytes = match std::fs::read(text) {
        Ok(b) => b,
        Err(e) => {
            write_error(err, OBSCURA_E_IO, &format!("read failed: {e}"));
            return OBSCURA_E_IO;
        }
    };
    let p = obscuravm_core::triage::probe(&bytes);
    let (container, elf_class, machine) = match &p.container {
        obscuravm_core::triage::Container::Elf { class, machine } => (1u32, *class, *machine),
        obscuravm_core::triage::Container::Dex { .. } => (2, 0, 0),
        obscuravm_core::triage::Container::Custom { .. } => (3, 0, 0),
        obscuravm_core::triage::Container::Unknown => (0, 0, 0),
    };
    let verdict = match obscuravm_core::triage::verdict(&p) {
        "static-ok" => 0,
        "elf-but-high-entropy" => 1,
        "elf-unparsable" => 2,
        "dex-payload" => 3,
        "custom-container" => 4,
        _ => 5,
    };
    *out = ObscuraTriage {
        struct_size: std::mem::size_of::<ObscuraTriage>() as u32,
        container,
        elf_class,
        machine,
        entropy_milli: (p.entropy * 1000.0) as u32,
        size: p.size as u64,
        segments: p.elf.as_ref().map_or(0, |e| e.segments as u32),
        exec_bytes: p.elf.as_ref().map_or(0, |e| e.exec_bytes),
        relocations: p.elf.as_ref().map_or(0, |e| e.relocations as u32),
        section_headers_ok: p.elf.as_ref().map_or(0, |e| e.section_headers_ok as u8),
        verdict,
    };
    OBSCURA_OK
}
/// 把一段扁平内存 dump 当作镜像打开：整段映射到 `base`，可读可执行。
///
/// 用途：壳在运行期解密后才给出真正的代码，静态文件里是密文。
/// 把解密后的内存 dump 出来、给出它的原地址，后续分析与普通 ELF 完全相同。
///
/// 注意：这里只有一个 RX 区。若 dump 里混有数据区，请用带 mapping 的 Rust API
/// （`ElfImage::from_regions`）以保留真实权限，否则数据区会被误算成代码。
///
/// # Safety
/// `path` 必须是以 NUL 结尾的合法 UTF-8；`out` 必须可写。
unsafe fn obscuravm_open_flat__inner(
    path: *const std::os::raw::c_char,
    base: u64,
    out: *mut *mut ObscuraImage,
    err: *mut ObscuraError,
) -> i32 {
    if !err.is_null() {
        (*err).clear();
    }
    if path.is_null() || out.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let Ok(text) = std::ffi::CStr::from_ptr(path).to_str() else {
        write_error(err, OBSCURA_E_ARG, "path is not valid UTF-8");
        return OBSCURA_E_ARG;
    };
    let bytes = match std::fs::read(text) {
        Ok(b) => b,
        Err(e) => {
            write_error(err, OBSCURA_E_IO, &format!("read failed: {e}"));
            return OBSCURA_E_IO;
        }
    };
    match obscuravm_core::image::ElfImage::from_flat(bytes, base) {
        Ok(img) => {
            *out = Box::into_raw(Box::new(ObscuraImage { inner: img }));
            OBSCURA_OK
        }
        Err(r) => {
            write_error(err, OBSCURA_E_REFUSED, &refusal_text(&r));
            OBSCURA_E_REFUSED
        }
    }
}
/// 按区间描述文件打开内存 dump：每块贴回它自己的虚拟地址与权限。
///
/// 比 `obscuravm_open_flat` 精确：dump 里混有数据区时，数据区不会被当成可执行，
/// 分类结果才与真实执行权限一致。
///
/// 区间文件格式（每行一块，`#` 注释）：
/// ```text
/// # offset  vaddr  size  flags
/// 0x0       0x7f00000000  0x1000  rx
/// 0x1000    0x7f00001000  0x800   rw
/// ```
///
/// # Safety
/// 两个路径都必须是以 NUL 结尾的合法 UTF-8；`out` 必须可写。
unsafe fn obscuravm_open_regions__inner(
    dump_path: *const std::os::raw::c_char,
    regions_path: *const std::os::raw::c_char,
    out: *mut *mut ObscuraImage,
    err: *mut ObscuraError,
) -> i32 {
    if !err.is_null() {
        (*err).clear();
    }
    if dump_path.is_null() || regions_path.is_null() || out.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let read = |p: *const std::os::raw::c_char| -> Option<String> {
        std::ffi::CStr::from_ptr(p).to_str().ok().map(|s| s.to_string())
    };
    let (Some(dump), Some(regions)) = (read(dump_path), read(regions_path)) else {
        write_error(err, OBSCURA_E_ARG, "path is not valid UTF-8");
        return OBSCURA_E_ARG;
    };
    let bytes = match std::fs::read(&dump) {
        Ok(b) => b,
        Err(e) => {
            write_error(err, OBSCURA_E_IO, &format!("read dump failed: {e}"));
            return OBSCURA_E_IO;
        }
    };
    let text = match std::fs::read_to_string(&regions) {
        Ok(t) => t,
        Err(e) => {
            write_error(err, OBSCURA_E_IO, &format!("read regions failed: {e}"));
            return OBSCURA_E_IO;
        }
    };
    let segments = match obscuravm_core::image::regions::parse(&text) {
        Ok(s) => s,
        Err(r) => {
            write_error(err, OBSCURA_E_REFUSED, &refusal_text(&r));
            return OBSCURA_E_REFUSED;
        }
    };
    // 区间必须落在 dump 内
    let len = bytes.len() as u64;
    if segments.iter().any(|s| s.offset.0 + s.filesz > len) {
        write_error(err, OBSCURA_E_REFUSED, "region exceeds dump size");
        return OBSCURA_E_REFUSED;
    }
    match obscuravm_core::image::ElfImage::from_regions(bytes, segments) {
        Ok(img) => {
            *out = Box::into_raw(Box::new(ObscuraImage { inner: img }));
            OBSCURA_OK
        }
        Err(r) => {
            write_error(err, OBSCURA_E_REFUSED, &refusal_text(&r));
            OBSCURA_E_REFUSED
        }
    }
}
/// 诊断报告：分母 + 未解站点的成因分布。
#[repr(C)]
pub struct ObscuraDiagnose {
    pub struct_size: u32,
    pub sites: u32,
    pub resolved: u32,
    pub stops_value_unknown: u32,
    pub stops_path_hits_ret: u32,
    pub stops_block_is_data: u32,
    pub stops_budget_or_loop: u32,
    pub stops_other: u32,
    pub values_constant: u32,
    pub values_entry_register: u32,
    pub values_expression: u32,
    pub values_unknown: u32,
    /// 未解成因：基址是运行期指针（静态无解，需动态）
    pub cause_runtime_base: u32,
    /// 未解成因：条件选择的条件未知
    pub cause_unknown_select: u32,
    /// 未解成因：块内没有定义（目标由调用方给出）
    pub cause_no_def: u32,
    /// 未解成因：算术合成但操作数未知
    pub cause_arith: u32,
    /// 未解成因：表派发但索引未知
    pub cause_table_index: u32,
    /// 未解成因：地址可算却未解（引擎缺口）
    pub cause_engine_gap: u32,
    /// 未解成因：其它
    pub cause_other: u32,
    /// 未解成因：PLT 桩（按设计跳过）
    pub cause_plt: u32,
}

/// 诊断：跑完整阶梯，统计"没解出的为什么"。
///
/// `deep` 非 0 时使用更大的预算（慢约 5 倍）。
///
/// # Safety
/// `img` 来自 `obscuravm_open*`；`out` 必须可写。
unsafe fn obscuravm_diagnose__inner(
    img: *const ObscuraImage,
    deep: u8,
    out: *mut ObscuraDiagnose,
    err: *mut ObscuraError,
) -> i32 {
    if !err.is_null() {
        (*err).clear();
    }
    if img.is_null() || out.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let report = obscuravm_core::diag::diagnose::diagnose(&(*img).inner, deep != 0);
    let n = |m: &std::collections::BTreeMap<String, usize>, k: &str| -> u32 {
        m.get(k).copied().unwrap_or(0) as u32
    };
    let budget_or_loop = n(&report.stops, "budget") + n(&report.stops, "loop");
    let known = n(&report.stops, "value_unknown")
        + n(&report.stops, "path_hits_ret")
        + n(&report.stops, "block_start_is_data")
        + budget_or_loop;
    *out = ObscuraDiagnose {
        struct_size: std::mem::size_of::<ObscuraDiagnose>() as u32,
        sites: report.sites as u32,
        resolved: report.resolved as u32,
        stops_value_unknown: n(&report.stops, "value_unknown"),
        stops_path_hits_ret: n(&report.stops, "path_hits_ret"),
        stops_block_is_data: n(&report.stops, "block_start_is_data"),
        stops_budget_or_loop: budget_or_loop,
        stops_other: (report.unresolved() as u32).saturating_sub(known),
        values_constant: n(&report.values, "constant"),
        values_entry_register: n(&report.values, "entry_register"),
        values_expression: n(&report.values, "expression"),
        values_unknown: n(&report.values, "unknown"),
        cause_runtime_base: n(&report.causes, "加载：基址是运行期指针（需动态）")
            + n(&report.causes, "加载：槽位在文件里为空（运行期写入）")
            + n(&report.causes, "加载：地址未映射（需动态）"),
        cause_unknown_select: n(&report.causes, "条件选择（条件未知）"),
        cause_no_def: n(&report.causes, "无块内定义（目标由调用方给出）"),
        cause_arith: n(&report.causes, "算术合成（操作数未知）"),
        cause_table_index: n(&report.causes, "加载：表派发但索引未知"),
        cause_engine_gap: n(&report.causes, "加载：地址可算却未解（引擎缺口）"),
        // 兜底：其它 = 未解总数 − 已归类。这样新增成因类别时不会漏统计，
        // 也不会破坏"各成因之和 == 未解数"这条不变量。
        cause_other: (report.unresolved() as u32
            - n(&report.causes, "加载：基址是运行期指针（需动态）")
            - n(&report.causes, "加载：槽位在文件里为空（运行期写入）")
            - n(&report.causes, "加载：地址未映射（需动态）")
            - n(&report.causes, "条件选择（条件未知）")
            - n(&report.causes, "无块内定义（目标由调用方给出）")
            - n(&report.causes, "算术合成（操作数未知）")
            - n(&report.causes, "加载：表派发但索引未知")
            - n(&report.causes, "加载：地址可算却未解（引擎缺口）")
            - n(&report.causes, "PLT 桩（按设计跳过）")) as u32,
        cause_plt: n(&report.causes, "PLT 桩（按设计跳过）"),
    };
    OBSCURA_OK
}
/// 一处派发的定长描述。
#[repr(C)]
pub struct ObscuraDispatchEntry {
    pub struct_size: u32,
    pub site: u64,
    pub table: u64,
    pub width: u32,
    pub scale: u32,
    /// 0=绝对 1=相对
    pub kind: u32,
    pub bound: u64,
    pub has_bound: u8,
    /// 1 = 未经确认（无守卫且读到上限）
    pub truncated: u8,
    pub target_count: u32,
}

/// 派发识别统计。
#[repr(C)]
pub struct ObscuraDispatchStats {
    pub struct_size: u32,
    pub sites: u32,
    pub dispatches: u32,
    pub total_targets: u32,
}

/// 派发集合（不透明）。
/// cbindgen:opaque
pub struct ObscuraDispatchSet {
    items: Vec<obscuravm_core::flow::Dispatch>,
}

/// 控制流重建：识别跳转表派发。
///
/// # Safety
/// `img` 来自 `obscuravm_open*`；`out` 与 `stats` 必须可写。
unsafe fn obscuravm_dispatch__inner(
    img: *const ObscuraImage,
    _policy: u32,
    out: *mut *mut ObscuraDispatchSet,
    stats: *mut ObscuraDispatchStats,
    err: *mut ObscuraError,
) -> i32 {
    if !err.is_null() {
        (*err).clear();
    }
    if img.is_null() || out.is_null() || stats.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let image = &(*img).inner;
    let sites = obscuravm_core::flow::br_sites(image, obscuravm_core::flow::DetectOptions::default());
    let items = obscuravm_core::flow::dispatch::recognize(image, &sites);
    let total: usize = items.iter().map(|d| d.targets.len()).sum();
    *stats = ObscuraDispatchStats {
        struct_size: std::mem::size_of::<ObscuraDispatchStats>() as u32,
        sites: sites.len() as u32,
        dispatches: items.len() as u32,
        total_targets: total as u32,
    };
    *out = Box::into_raw(Box::new(ObscuraDispatchSet { items }));
    OBSCURA_OK
}

/// 取第 `index` 处派发的描述。
///
/// # Safety
/// `set` 来自 `obscuravm_dispatch`；`out` 必须可写。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_dispatch_entry(
    set: *const ObscuraDispatchSet,
    index: u32,
    out: *mut ObscuraDispatchEntry,
    err: *mut ObscuraError,
) -> i32 {
    if set.is_null() || out.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let items = &(*set).items;
    let i = index as usize;
    if i >= items.len() {
        write_error(err, OBSCURA_E_ARG, "index out of range");
        return OBSCURA_E_ARG;
    }
    let d = &items[i];
    *out = ObscuraDispatchEntry {
        struct_size: std::mem::size_of::<ObscuraDispatchEntry>() as u32,
        site: d.site,
        table: d.table,
        width: d.width as u32,
        scale: d.scale,
        kind: if matches!(d.kind, obscuravm_core::flow::TableKind::Relative) { 1 } else { 0 },
        bound: d.bound.unwrap_or(0),
        has_bound: d.bound.is_some() as u8,
        truncated: d.truncated as u8,
        target_count: d.targets.len() as u32,
    };
    OBSCURA_OK
}

/// 取第 `index` 处派发的目标地址列表。`cap == 0` 时只查询长度。
///
/// # Safety
/// `set` 来自 `obscuravm_dispatch`；`buf` 至少可写 `cap` 个 u64。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_dispatch_targets(
    set: *const ObscuraDispatchSet,
    index: u32,
    buf: *mut u64,
    cap: u32,
    need: *mut u32,
    err: *mut ObscuraError,
) -> i32 {
    if set.is_null() || need.is_null() {
        write_error(err, OBSCURA_E_ARG, "null pointer");
        return OBSCURA_E_ARG;
    }
    let items = &(*set).items;
    let i = index as usize;
    if i >= items.len() {
        write_error(err, OBSCURA_E_ARG, "index out of range");
        return OBSCURA_E_ARG;
    }
    let targets = &items[i].targets;
    *need = targets.len() as u32;
    if cap == 0 {
        return OBSCURA_OK;
    }
    if buf.is_null() || (cap as usize) < targets.len() {
        write_error(err, OBSCURA_E_ARG, "buffer too small");
        return OBSCURA_E_ARG;
    }
    for (k, t) in targets.iter().enumerate() {
        *buf.add(k) = *t;
    }
    OBSCURA_OK
}

/// 释放派发集合。传 NULL 安全。
///
/// # Safety
/// `set` 必须来自 `obscuravm_dispatch`，且只释放一次。
#[no_mangle]
pub unsafe extern "C" fn obscuravm_dispatch_free(set: *mut ObscuraDispatchSet) {
    if !set.is_null() {
        drop(Box::from_raw(set));
    }
}

#[no_mangle]
pub unsafe extern "C" fn obscuravm_open(
    path: *const c_char,
    out: *mut *mut ObscuraImage,
    err: *mut ObscuraError,
) -> i32 {
    caught(err, || obscuravm_open__inner(path, out, err))
}

#[no_mangle]
pub unsafe extern "C" fn obscuravm_open_flat(
    path: *const std::os::raw::c_char,
    base: u64,
    out: *mut *mut ObscuraImage,
    err: *mut ObscuraError,
) -> i32 {
    caught(err, || obscuravm_open_flat__inner(path, base, out, err))
}

#[no_mangle]
pub unsafe extern "C" fn obscuravm_open_regions(
    dump_path: *const std::os::raw::c_char,
    regions_path: *const std::os::raw::c_char,
    out: *mut *mut ObscuraImage,
    err: *mut ObscuraError,
) -> i32 {
    caught(err, || obscuravm_open_regions__inner(dump_path, regions_path, out, err))
}

#[no_mangle]
pub unsafe extern "C" fn obscuravm_scan(
    img: *const ObscuraImage,
    policy: u32,
    include_last_word: u8,
    out: *mut *mut ObscuraScan,
    err: *mut ObscuraError,
) -> i32 {
    caught(err, || obscuravm_scan__inner(img, policy, include_last_word, out, err))
}

unsafe fn obscuravm_deobf_plan_impl(
    img: *const ObscuraImage,
    policy: u32,
    deep: bool,
    out: *mut *mut ObscuraPlan,
    stats: *mut ObscuraPlanStats,
    err: *mut ObscuraError,
) -> i32 {
    caught(err, || obscuravm_deobf_plan_impl__inner(img, policy, deep, out, stats, err))
}

#[no_mangle]
pub unsafe extern "C" fn obscuravm_deobf_apply(
    plan: *const ObscuraPlan,
    img: *const ObscuraImage,
    buf: *mut u8,
    cap: u32,
    need: *mut u32,
    err: *mut ObscuraError,
) -> i32 {
    caught(err, || obscuravm_deobf_apply__inner(plan, img, buf, cap, need, err))
}

#[no_mangle]
pub unsafe extern "C" fn obscuravm_unsplit(
    img: *const ObscuraImage,
    policy: u32,
    out: *mut *mut ObscuraUnsplit,
    stats: *mut ObscuraUnsplitStats,
    err: *mut ObscuraError,
) -> i32 {
    caught(err, || obscuravm_unsplit__inner(img, policy, out, stats, err))
}

#[no_mangle]
pub unsafe extern "C" fn obscuravm_unsplit_apply(
    plan: *const ObscuraUnsplit,
    buf: *mut u8,
    cap: u32,
    need: *mut u32,
    err: *mut ObscuraError,
) -> i32 {
    caught(err, || obscuravm_unsplit_apply__inner(plan, buf, cap, need, err))
}

#[no_mangle]
pub unsafe extern "C" fn obscuravm_triage(
    path: *const std::os::raw::c_char,
    out: *mut ObscuraTriage,
    err: *mut ObscuraError,
) -> i32 {
    caught(err, || obscuravm_triage__inner(path, out, err))
}

#[no_mangle]
pub unsafe extern "C" fn obscuravm_diagnose(
    img: *const ObscuraImage,
    deep: u8,
    out: *mut ObscuraDiagnose,
    err: *mut ObscuraError,
) -> i32 {
    caught(err, || obscuravm_diagnose__inner(img, deep, out, err))
}

#[no_mangle]
pub unsafe extern "C" fn obscuravm_dispatch(
    img: *const ObscuraImage,
    _policy: u32,
    out: *mut *mut ObscuraDispatchSet,
    stats: *mut ObscuraDispatchStats,
    err: *mut ObscuraError,
) -> i32 {
    caught(err, || obscuravm_dispatch__inner(img, _policy, out, stats, err))
}

#[cfg(test)]
mod boundary_tests {
    use super::*;

    #[test]
    fn panic_becomes_error_code() {
        // 边界保护的核心契约：内部 panic 不得穿透到 C/Python 调用方。
        let mut err = ObscuraError { code: 0, message: std::ptr::null_mut() };
        let code = caught(&mut err as *mut _, || -> i32 { panic!("boom") });
        assert_eq!(code, OBSCURA_E_INTERNAL);
        assert_eq!(err.code, OBSCURA_E_INTERNAL);
        assert!(!err.message.is_null());
        unsafe { obscuravm_error_free(&mut err) };
    }

    #[test]
    fn normal_path_passes_through() {
        let mut err = ObscuraError { code: 0, message: std::ptr::null_mut() };
        let code = caught(&mut err as *mut _, || OBSCURA_OK);
        assert_eq!(code, OBSCURA_OK);
        assert_eq!(err.code, 0);
    }
}
