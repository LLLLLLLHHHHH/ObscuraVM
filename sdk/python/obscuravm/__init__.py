"""ObscuraVM Python SDK。

薄壳：把 C ABI 的句柄包装成普通对象，把返回码包装成异常。
反混淆逻辑全在 Rust 核心里。

    >>> import obscuravm
    >>> img = obscuravm.open("target.so")
    >>> img.segments, img.bss
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass, field
from pathlib import Path

from . import _ffi
from ._ffi import OBSCURA_OK, Refusal

__all__ = [
    "unsplit",
    "UnsplitResult",
    "UnsplitStats",
    "deobf",
    "DeobfResult",
    "DeobfStats",
    "open",
    "scan",
    "Image",
    "Segment",
    "Scan",
    "ScanCounts",
    "Refusal",
    "abi_version",
    "__version__",
]

__version__ = "0.3.8"

_SEG_KIND = {0: "load", 1: "dynamic", 2: "other"}


@dataclass(frozen=True, slots=True)
class Segment:
    kind: str
    vaddr: int
    offset: int
    filesz: int
    memsz: int
    flags: int

    @property
    def executable(self) -> bool:
        return bool(self.flags & 0b001)

    @property
    def writable(self) -> bool:
        return bool(self.flags & 0b010)


class Image:
    """已解析的镜像。持有原生句柄，用 `with` 或 `close()` 释放。"""

    __slots__ = ("_handle", "_free")

    def __init__(self, handle: int) -> None:
        self._handle = handle
        self._free = _ffi.LIB.obscuravm_image_free

    # ---- 生命周期 ----

    def close(self) -> None:
        if self._handle:
            self._free(ctypes.c_void_p(self._handle))
            self._handle = 0

    def __enter__(self) -> "Image":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def __del__(self) -> None:  # 兜底，不保证时机
        try:
            self.close()
        except Exception:
            pass

    # ---- 视图 ----

    @property
    def info(self) -> _ffi.ObscuraImageInfo:
        out = _ffi.ObscuraImageInfo()
        err = _ffi.ObscuraError()
        status = _ffi.LIB.obscuravm_image_info(
            ctypes.c_void_p(self._handle), ctypes.byref(out), ctypes.byref(err)
        )
        _ffi.check(status, err)
        return out

    @property
    def entry(self) -> int:
        return int(self.info.entry)

    @property
    def size(self) -> int:
        return int(self.info.size_bytes)

    @property
    def machine(self) -> int:
        return int(self.info.machine)

    @property
    def bss(self) -> tuple[int, int] | None:
        info = self.info
        return (int(info.bss_start), int(info.bss_end)) if info.has_bss else None

    @property
    def relocation_count(self) -> int:
        return int(self.info.relocation_count)

    @property
    def segments(self) -> list[Segment]:
        err = _ffi.ObscuraError()
        need = ctypes.c_uint32(0)
        status = _ffi.LIB.obscuravm_image_segments(
            ctypes.c_void_p(self._handle), None, 0, ctypes.byref(need), ctypes.byref(err)
        )
        if status != OBSCURA_OK:
            _ffi.check(status, err)
        count = int(need.value)
        if count == 0:
            return []
        buf = (_ffi.ObscuraSegment * count)()
        status = _ffi.LIB.obscuravm_image_segments(
            ctypes.c_void_p(self._handle), buf, count, ctypes.byref(need), ctypes.byref(err)
        )
        _ffi.check(status, err)
        return [
            Segment(
                kind=_SEG_KIND.get(int(s.kind), "other"),
                vaddr=int(s.vaddr),
                offset=int(s.offset),
                filesz=int(s.filesz),
                memsz=int(s.memsz),
                flags=int(s.flags),
            )
            for s in buf
        ]

    # ---- 地址 ----

    def offset_of(self, vaddr: int) -> int | None:
        out = ctypes.c_uint64(0)
        found = ctypes.c_uint8(0)
        err = _ffi.ObscuraError()
        status = _ffi.LIB.obscuravm_image_offset_of(
            ctypes.c_void_p(self._handle),
            vaddr,
            ctypes.byref(out),
            ctypes.byref(found),
            ctypes.byref(err),
        )
        _ffi.check(status, err)
        return int(out.value) if found.value else None

    def read(self, vaddr: int, length: int) -> bytes | None:
        buf = (ctypes.c_uint8 * length)()
        got = ctypes.c_uint32(0)
        err = _ffi.ObscuraError()
        status = _ffi.LIB.obscuravm_image_read(
            ctypes.c_void_p(self._handle),
            vaddr,
            buf,
            length,
            ctypes.byref(got),
            ctypes.byref(err),
        )
        _ffi.check(status, err)
        return bytes(buf[: got.value]) if got.value else None

    def __repr__(self) -> str:
        info = self.info
        return (
            f"Image(entry=0x{info.entry:x}, segments={info.segment_count}, "
            f"relocations={info.relocation_count}, size={info.size_bytes})"
        )


def open(path: str | Path, base: int | None = None) -> Image:
    """打开并解析一个被分析的镜像（不是本库自己的 .so）。

    `base` 为 None 时按 ELF 解析。
    给定时把文件当作**扁平内存 dump**，整段映射到 `base`（可读可执行）——
    用于分析壳在运行期解密后 dump 出来的内存。
    """
    err = _ffi.ObscuraError()
    handle = ctypes.c_void_p()
    if base is None:
        status = _ffi.LIB.obscuravm_open(
            str(path).encode("utf-8"), ctypes.byref(handle), ctypes.byref(err)
        )
    else:
        status = _ffi.LIB.obscuravm_open_flat(
            str(path).encode("utf-8"),
            ctypes.c_uint64(base),
            ctypes.byref(handle),
            ctypes.byref(err),
        )
    _ffi.check(status, err)
    return Image(handle.value)


def open_dump(dump: str | Path, regions: str | Path) -> Image:
    """按区间描述打开内存 dump：每块贴回自己的地址与权限。

    区间文件每行 `offset vaddr size flags`（十六进制，`#` 注释）。
    比 `open(..., base=)` 精确：数据区不会被当成可执行。
    """
    err = _ffi.ObscuraError()
    handle = ctypes.c_void_p()
    status = _ffi.LIB.obscuravm_open_regions(
        str(dump).encode("utf-8"),
        str(regions).encode("utf-8"),
        ctypes.byref(handle),
        ctypes.byref(err),
    )
    _ffi.check(status, err)
    return Image(handle.value)


@dataclass(frozen=True, slots=True)
class Diagnose:
    """未解站点的成因分布。换样本时先看这个，再看覆盖率。"""

    sites: int
    resolved: int
    stops: dict[str, int]
    values: dict[str, int]
    causes: dict[str, int] = field(default_factory=dict)

    @property
    def unresolved(self) -> int:
        return self.sites - self.resolved


def diagnose(img: Image, deep: bool = False) -> Diagnose:
    """跑完整阶梯，统计"没解出的为什么"。"""
    err = _ffi.ObscuraError()
    out = _ffi.ObscuraDiagnose()
    status = _ffi.LIB.obscuravm_diagnose(
        ctypes.c_void_p(img._handle), 1 if deep else 0, ctypes.byref(out), ctypes.byref(err)
    )
    _ffi.check(status, err)
    return Diagnose(
        sites=int(out.sites),
        resolved=int(out.resolved),
        stops={
            "value_unknown": int(out.stops_value_unknown),
            "path_hits_ret": int(out.stops_path_hits_ret),
            "block_start_is_data": int(out.stops_block_is_data),
            "budget_or_loop": int(out.stops_budget_or_loop),
            "other": int(out.stops_other),
        },
        causes={
            "runtime_base": int(out.cause_runtime_base),
            "unknown_select": int(out.cause_unknown_select),
            "no_def": int(out.cause_no_def),
            "arith": int(out.cause_arith),
            "table_index": int(out.cause_table_index),
            "engine_gap": int(out.cause_engine_gap),
            "other": int(out.cause_other),
            "plt_stub": int(out.cause_plt),
        },
        values={
            "constant": int(out.values_constant),
            "entry_register": int(out.values_entry_register),
            "expression": int(out.values_expression),
            "unknown": int(out.values_unknown),
        },
    )


@dataclass(frozen=True, slots=True)
class DispatchItem:
    """一处还原出来的派发。"""

    site: int
    table: int
    width: int
    scale: int
    kind: str
    bound: int | None
    targets: tuple[int, ...]
    truncated: bool = False


@dataclass(frozen=True, slots=True)
class DispatchReport:
    sites: int
    items: tuple[DispatchItem, ...]

    @property
    def dispatches(self) -> int:
        return len(self.items)

    @property
    def total_targets(self) -> int:
        return sum(len(d.targets) for d in self.items)

    @property
    def confirmed(self) -> tuple[DispatchItem, ...]:
        """有 `cmp` 守卫、边界确定的派发。"""
        return tuple(d for d in self.items if not d.truncated)

    @property
    def unverified(self) -> tuple[DispatchItem, ...]:
        """无守卫、读到安全上限为止，可能读进相邻数据。"""
        return tuple(d for d in self.items if d.truncated)


def dispatch(img: Image) -> DispatchReport:
    """控制流重建：识别跳转表派发，返回「派发站点 → 目标集合」。

    只返回**多目标**的派发——单目标属于普通间接跳转，由 `deobf` 处理。
    """
    err = _ffi.ObscuraError()
    handle = ctypes.c_void_p()
    stats = _ffi.ObscuraDispatchStats()
    status = _ffi.LIB.obscuravm_dispatch(
        ctypes.c_void_p(img._handle), 0, ctypes.byref(handle), ctypes.byref(stats), ctypes.byref(err)
    )
    _ffi.check(status, err)
    items: list[DispatchItem] = []
    try:
        for i in range(int(stats.dispatches)):
            entry = _ffi.ObscuraDispatchEntry()
            status = _ffi.LIB.obscuravm_dispatch_entry(handle, i, ctypes.byref(entry), ctypes.byref(err))
            _ffi.check(status, err)
            need = ctypes.c_uint32(0)
            _ffi.LIB.obscuravm_dispatch_targets(handle, i, None, 0, ctypes.byref(need), ctypes.byref(err))
            _ffi.check(status, err)
            buf = (ctypes.c_uint64 * int(need.value))()
            status = _ffi.LIB.obscuravm_dispatch_targets(
                handle, i, buf, int(need.value), ctypes.byref(need), ctypes.byref(err)
            )
            _ffi.check(status, err)
            items.append(
                DispatchItem(
                    site=int(entry.site),
                    table=int(entry.table),
                    width=int(entry.width),
                    scale=int(entry.scale),
                    kind="relative" if entry.kind else "absolute",
                    bound=int(entry.bound) if entry.has_bound else None,
                    targets=tuple(int(x) for x in buf),
                    truncated=bool(entry.truncated),
                )
            )
    finally:
        _ffi.LIB.obscuravm_dispatch_free(handle)
    return DispatchReport(sites=int(stats.sites), items=tuple(items))


def abi_version() -> int:
    return _ffi.abi_version()


@dataclass(frozen=True, slots=True)
class ScanCounts:
    prologues: int
    tail_edges: int
    call_targets: int
    fragments: int
    shared: int
    candidates: int


_POLICIES = {"precise": 0, "recall": 1}


class Scan:
    """扫描与分类结果。持有原生句柄，用 `with` 或 `close()` 释放。"""

    __slots__ = ("_handle", "_free")

    def __init__(self, handle: int) -> None:
        self._handle = handle
        self._free = _ffi.LIB.obscuravm_scan_free

    def close(self) -> None:
        if self._handle:
            self._free(ctypes.c_void_p(self._handle))
            self._handle = 0

    def __enter__(self) -> "Scan":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    @property
    def counts(self) -> ScanCounts:
        out = _ffi.ObscuraScanCounts()
        err = _ffi.ObscuraError()
        status = _ffi.LIB.obscuravm_scan_counts(
            ctypes.c_void_p(self._handle), ctypes.byref(out), ctypes.byref(err)
        )
        _ffi.check(status, err)
        return ScanCounts(
            prologues=int(out.prologues),
            tail_edges=int(out.tail_edges),
            call_targets=int(out.call_targets),
            fragments=int(out.fragments),
            shared=int(out.shared),
            candidates=int(out.candidates),
        )

    def _array(self, fn_name: str) -> list[int]:
        fn = getattr(_ffi.LIB, fn_name)
        err = _ffi.ObscuraError()
        need = ctypes.c_uint32(0)
        status = fn(ctypes.c_void_p(self._handle), None, 0, ctypes.byref(need), ctypes.byref(err))
        _ffi.check(status, err)
        count = int(need.value)
        if count == 0:
            return []
        buf = (ctypes.c_uint64 * count)()
        status = fn(
            ctypes.c_void_p(self._handle), buf, count, ctypes.byref(need), ctypes.byref(err)
        )
        _ffi.check(status, err)
        return [int(x) for x in buf]

    @property
    def prologues(self) -> list[int]:
        return self._array("obscuravm_scan_prologues")

    @property
    def call_targets(self) -> list[int]:
        return self._array("obscuravm_scan_calls")

    @property
    def tail_edges(self) -> list[tuple[int, int]]:
        err = _ffi.ObscuraError()
        need = ctypes.c_uint32(0)
        fn = _ffi.LIB.obscuravm_scan_tails
        status = fn(
            ctypes.c_void_p(self._handle), None, None, 0, ctypes.byref(need), ctypes.byref(err)
        )
        _ffi.check(status, err)
        count = int(need.value)
        if count == 0:
            return []
        src = (ctypes.c_uint64 * count)()
        dst = (ctypes.c_uint64 * count)()
        status = fn(
            ctypes.c_void_p(self._handle),
            src,
            dst,
            count,
            ctypes.byref(need),
            ctypes.byref(err),
        )
        _ffi.check(status, err)
        return [(int(src[i]), int(dst[i])) for i in range(count)]

    def __repr__(self) -> str:
        c = self.counts
        return (
            f"Scan(prologues={c.prologues}, tails={c.tail_edges}, calls={c.call_targets}, "
            f"fragments={c.fragments}, shared={c.shared})"
        )


def scan(img: Image, policy: str = "precise", include_last_word: bool = True) -> Scan:
    """扫描可执行段并分类。`policy` 取 `"precise"`（窄网）或 `"recall"`（宽网）。"""
    if policy not in _POLICIES:
        raise ValueError(f"unknown policy: {policy!r}")
    err = _ffi.ObscuraError()
    handle = ctypes.c_void_p()
    status = _ffi.LIB.obscuravm_scan(
        ctypes.c_void_p(img._handle),
        _POLICIES[policy],
        1 if include_last_word else 0,
        ctypes.byref(handle),
        ctypes.byref(err),
    )
    _ffi.check(status, err)
    return Scan(handle.value)

@dataclass(frozen=True, slots=True)
class DeobfStats:
    br_sites: int
    resolved: int
    patched: int
    refused: int


@dataclass(frozen=True, slots=True)
class DeobfResult:
    """一次就地补丁的结果：新镜像字节 + 统计。"""

    data: bytes
    stats: DeobfStats


def deobf(img: Image, policy: str = "precise", deep: bool = False) -> DeobfResult:
    """把解出的间接跳转就地改写成直接跳转，返回新镜像字节。

    不落盘：写文件由调用方决定。
    """
    if policy not in _POLICIES:
        raise ValueError(f"unknown policy: {policy!r}")

    err = _ffi.ObscuraError()
    plan = ctypes.c_void_p()
    stats = _ffi.ObscuraPlanStats()
    status = _ffi.LIB.obscuravm_deobf_plan_deep(
        ctypes.c_void_p(img._handle),
        _POLICIES[policy],
        1 if deep else 0,
        ctypes.byref(plan),
        ctypes.byref(stats),
        ctypes.byref(err),
    )
    _ffi.check(status, err)
    try:
        need = ctypes.c_uint32(0)
        status = _ffi.LIB.obscuravm_deobf_apply(
            plan,
            ctypes.c_void_p(img._handle),
            None,
            0,
            ctypes.byref(need),
            ctypes.byref(err),
        )
        _ffi.check(status, err)
        size = int(need.value)
        buf = (ctypes.c_uint8 * size)()
        status = _ffi.LIB.obscuravm_deobf_apply(
            plan,
            ctypes.c_void_p(img._handle),
            buf,
            size,
            ctypes.byref(need),
            ctypes.byref(err),
        )
        _ffi.check(status, err)
        return DeobfResult(
            data=bytes(buf[: int(need.value)]),
            stats=DeobfStats(
                br_sites=int(stats.br_sites),
                resolved=int(stats.resolved),
                patched=int(stats.patched),
                refused=int(stats.refused),
            ),
        )
    finally:
        _ffi.LIB.obscuravm_plan_free(plan)

@dataclass(frozen=True, slots=True)
class UnsplitStats:
    candidates: int
    built: int
    skipped_small: int
    skipped_plt: int
    failed: int
    cave_vaddr: int
    cave_size: int
    patched_entries: int


@dataclass(frozen=True, slots=True)
class UnsplitResult:
    """搬块重建的结果：整份新镜像字节 + 统计。"""

    data: bytes
    stats: UnsplitStats


def unsplit(img: Image, policy: str = "precise") -> UnsplitResult:
    """把拆碎的切片搬进新段，返回新镜像字节。不落盘。"""
    if policy not in _POLICIES:
        raise ValueError(f"unknown policy: {policy!r}")

    err = _ffi.ObscuraError()
    handle = ctypes.c_void_p()
    stats = _ffi.ObscuraUnsplitStats()
    status = _ffi.LIB.obscuravm_unsplit(
        ctypes.c_void_p(img._handle),
        _POLICIES[policy],
        ctypes.byref(handle),
        ctypes.byref(stats),
        ctypes.byref(err),
    )
    _ffi.check(status, err)
    try:
        need = ctypes.c_uint32(0)
        status = _ffi.LIB.obscuravm_unsplit_apply(handle, None, 0, ctypes.byref(need), ctypes.byref(err))
        _ffi.check(status, err)
        size = int(need.value)
        buf = (ctypes.c_uint8 * size)()
        status = _ffi.LIB.obscuravm_unsplit_apply(handle, buf, size, ctypes.byref(need), ctypes.byref(err))
        _ffi.check(status, err)
        return UnsplitResult(
            data=bytes(buf[: int(need.value)]),
            stats=UnsplitStats(
                candidates=int(stats.candidates),
                built=int(stats.built),
                skipped_small=int(stats.skipped_small),
                skipped_plt=int(stats.skipped_plt),
                failed=int(stats.failed),
                cave_vaddr=int(stats.cave_vaddr),
                cave_size=int(stats.cave_size),
                patched_entries=int(stats.patched_entries),
            ),
        )
    finally:
        _ffi.LIB.obscuravm_unsplit_free(handle)

@dataclass(frozen=True, slots=True)
class Triage:
    """一个文件的"身份"：容器类型、熵、能否被静态管线处理。"""

    path: str
    container: str
    size: int
    entropy: float
    verdict: str
    segments: int
    exec_bytes: int
    relocations: int
    section_headers_ok: bool


_CONTAINERS = {0: "unknown", 1: "elf", 2: "dex", 3: "custom"}
_VERDICTS = {
    0: "static-ok",
    1: "elf-but-high-entropy",
    2: "elf-unparsable",
    3: "dex-payload",
    4: "custom-container",
    5: "unknown",
}


def triage(path: str | Path) -> Triage:
    """分诊：不开引擎，先判断这是什么、能不能处理。"""
    p = Path(path)
    err = _ffi.ObscuraError()
    out = _ffi.ObscuraTriage()
    status = _ffi.LIB.obscuravm_triage(
        str(p).encode("utf-8"), ctypes.byref(out), ctypes.byref(err)
    )
    _ffi.check(status, err)
    return Triage(
        path=str(p),
        container=_CONTAINERS.get(int(out.container), "unknown"),
        size=int(out.size),
        entropy=int(out.entropy_milli) / 1000.0,
        verdict=_VERDICTS.get(int(out.verdict), "unknown"),
        segments=int(out.segments),
        exec_bytes=int(out.exec_bytes),
        relocations=int(out.relocations),
        section_headers_ok=bool(out.section_headers_ok),
    )
