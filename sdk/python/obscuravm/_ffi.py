"""ctypes 绑定 —— 把 C ABI 变成 Python 能用的东西。

这一层只做三件事：加载动态库、声明结构体、把返回码转成异常。
**不包含任何反混淆逻辑。**
"""

from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path

OBSCURA_OK = 0
OBSCURA_E_ARG = -1
OBSCURA_E_REFUSED = -2
OBSCURA_E_IO = -3
OBSCURA_ABI_VERSION = 1

# 按平台只认对应的库名：包里若混入别的平台二进制，不能被误加载
if sys.platform == "win32":
    _LIB_NAMES = ("obscuravm.dll",)
elif sys.platform == "darwin":
    _LIB_NAMES = ("libobscuravm.dylib",)
else:
    _LIB_NAMES = ("libobscuravm.so",)


class ObscuraError(ctypes.Structure):
    _fields_ = [("code", ctypes.c_int32), ("message", ctypes.c_char_p)]


class ObscuraSegment(ctypes.Structure):
    _fields_ = [
        ("vaddr", ctypes.c_uint64),
        ("offset", ctypes.c_uint64),
        ("filesz", ctypes.c_uint64),
        ("memsz", ctypes.c_uint64),
        ("flags", ctypes.c_uint32),
        ("kind", ctypes.c_uint32),
    ]


class ObscuraImageInfo(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("abi_version", ctypes.c_uint32),
        ("entry", ctypes.c_uint64),
        ("size_bytes", ctypes.c_uint64),
        ("machine", ctypes.c_uint32),
        ("segment_count", ctypes.c_uint32),
        ("relocation_count", ctypes.c_uint32),
        ("has_bss", ctypes.c_uint8),
        ("_pad0", ctypes.c_uint8 * 7),
        ("bss_start", ctypes.c_uint64),
        ("bss_end", ctypes.c_uint64),
    ]


class ObscuraScanCounts(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("prologues", ctypes.c_uint32),
        ("tail_edges", ctypes.c_uint32),
        ("call_targets", ctypes.c_uint32),
        ("fragments", ctypes.c_uint32),
        ("shared", ctypes.c_uint32),
        ("candidates", ctypes.c_uint32),
    ]


class ObscuraPlanStats(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("br_sites", ctypes.c_uint32),
        ("resolved", ctypes.c_uint32),
        ("patched", ctypes.c_uint32),
        ("refused", ctypes.c_uint32),
    ]


class ObscuraDispatchEntry(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("site", ctypes.c_uint64),
        ("table", ctypes.c_uint64),
        ("width", ctypes.c_uint32),
        ("scale", ctypes.c_uint32),
        ("kind", ctypes.c_uint32),
        ("bound", ctypes.c_uint64),
        ("has_bound", ctypes.c_uint8),
        ("truncated", ctypes.c_uint8),
        ("target_count", ctypes.c_uint32),
    ]


class ObscuraDispatchStats(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("sites", ctypes.c_uint32),
        ("dispatches", ctypes.c_uint32),
        ("total_targets", ctypes.c_uint32),
    ]


class ObscuraDiagnose(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("sites", ctypes.c_uint32),
        ("resolved", ctypes.c_uint32),
        ("stops_value_unknown", ctypes.c_uint32),
        ("stops_path_hits_ret", ctypes.c_uint32),
        ("stops_block_is_data", ctypes.c_uint32),
        ("stops_budget_or_loop", ctypes.c_uint32),
        ("stops_other", ctypes.c_uint32),
        ("values_constant", ctypes.c_uint32),
        ("values_entry_register", ctypes.c_uint32),
        ("values_expression", ctypes.c_uint32),
        ("values_unknown", ctypes.c_uint32),
        ("cause_runtime_base", ctypes.c_uint32),
        ("cause_unknown_select", ctypes.c_uint32),
        ("cause_no_def", ctypes.c_uint32),
        ("cause_arith", ctypes.c_uint32),
        ("cause_table_index", ctypes.c_uint32),
        ("cause_engine_gap", ctypes.c_uint32),
        ("cause_other", ctypes.c_uint32),
        ("cause_plt", ctypes.c_uint32),
    ]


class ObscuraTriage(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("container", ctypes.c_uint32),
        ("elf_class", ctypes.c_uint8),
        ("machine", ctypes.c_uint16),
        ("entropy_milli", ctypes.c_uint32),
        ("size", ctypes.c_uint64),
        ("segments", ctypes.c_uint32),
        ("exec_bytes", ctypes.c_uint64),
        ("relocations", ctypes.c_uint32),
        ("section_headers_ok", ctypes.c_uint8),
        ("verdict", ctypes.c_uint32),
    ]


class ObscuraUnsplitStats(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("candidates", ctypes.c_uint32),
        ("built", ctypes.c_uint32),
        ("skipped_small", ctypes.c_uint32),
        ("skipped_plt", ctypes.c_uint32),
        ("failed", ctypes.c_uint32),
        ("cave_vaddr", ctypes.c_uint64),
        ("cave_size", ctypes.c_uint64),
        ("patched_entries", ctypes.c_uint32),
    ]


class Refusal(Exception):
    """引擎拒绝处理该输入。`code` 是稳定的机器可读码。"""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _candidates() -> list[Path]:
    out: list[Path] = []
    env = os.environ.get("OBSCURAVM_LIB")
    if env:
        out.append(Path(env))
    here = Path(__file__).resolve().parent
    out.extend(here / "_lib" / n for n in _LIB_NAMES)
    root = here.parents[2]
    out.extend(root / "target" / "release" / n for n in _LIB_NAMES)
    out.extend(root / "target" / "debug" / n for n in _LIB_NAMES)
    return out


def _load() -> ctypes.CDLL:
    tried: list[str] = []
    for path in _candidates():
        tried.append(str(path))
        if not path.exists():
            continue
        lib = ctypes.CDLL(str(path))
        lib.obscuravm_abi_version.restype = ctypes.c_uint32
        if lib.obscuravm_abi_version() != OBSCURA_ABI_VERSION:
            raise ImportError(
                f"obscuravm ABI mismatch at {path}: "
                f"library={lib.obscuravm_abi_version()} sdk={OBSCURA_ABI_VERSION}"
            )
        lib.obscuravm_open.restype = ctypes.c_int32
        lib.obscuravm_open.argtypes = [
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ObscuraError),
        ]
        lib.obscuravm_image_info.restype = ctypes.c_int32
        lib.obscuravm_image_info.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ObscuraImageInfo),
            ctypes.POINTER(ObscuraError),
        ]
        lib.obscuravm_image_segments.restype = ctypes.c_int32
        lib.obscuravm_image_segments.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ObscuraSegment),
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ObscuraError),
        ]
        lib.obscuravm_image_offset_of.restype = ctypes.c_int32
        lib.obscuravm_image_offset_of.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ObscuraError),
        ]
        lib.obscuravm_image_read.restype = ctypes.c_int32
        lib.obscuravm_image_read.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ObscuraError),
        ]
        lib.obscuravm_image_free.restype = None
        lib.obscuravm_image_free.argtypes = [ctypes.c_void_p]
        lib.obscuravm_scan.restype = ctypes.c_int32
        lib.obscuravm_scan.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint8,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ObscuraError),
        ]
        lib.obscuravm_scan_counts.restype = ctypes.c_int32
        lib.obscuravm_scan_counts.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ObscuraScanCounts),
            ctypes.POINTER(ObscuraError),
        ]
        for name in (
            "obscuravm_scan_prologues",
            "obscuravm_scan_calls",
        ):
            fn = getattr(lib, name)
            fn.restype = ctypes.c_int32
            fn.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_uint64),
                ctypes.c_uint32,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(ObscuraError),
            ]
        lib.obscuravm_scan_tails.restype = ctypes.c_int32
        lib.obscuravm_scan_tails.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ObscuraError),
        ]
        lib.obscuravm_scan_free.restype = None
        lib.obscuravm_scan_free.argtypes = [ctypes.c_void_p]
        lib.obscuravm_deobf_plan.restype = ctypes.c_int32
        lib.obscuravm_deobf_plan.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ObscuraPlanStats),
            ctypes.POINTER(ObscuraError),
        ]
        lib.obscuravm_deobf_plan_deep.restype = ctypes.c_int32
        lib.obscuravm_deobf_plan_deep.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint8,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ObscuraPlanStats),
            ctypes.POINTER(ObscuraError),
        ]
        lib.obscuravm_deobf_apply.restype = ctypes.c_int32
        lib.obscuravm_deobf_apply.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ObscuraError),
        ]
        lib.obscuravm_triage.restype = ctypes.c_int32
        lib.obscuravm_triage.argtypes = [
            ctypes.c_char_p,
            ctypes.POINTER(ObscuraTriage),
            ctypes.POINTER(ObscuraError),
        ]
        lib.obscuravm_unsplit.restype = ctypes.c_int32
        lib.obscuravm_unsplit.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ObscuraUnsplitStats),
            ctypes.POINTER(ObscuraError),
        ]
        lib.obscuravm_unsplit_apply.restype = ctypes.c_int32
        lib.obscuravm_unsplit_apply.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ObscuraError),
        ]
        lib.obscuravm_unsplit_free.restype = None
        lib.obscuravm_unsplit_free.argtypes = [ctypes.c_void_p]
        lib.obscuravm_plan_free.restype = None
        lib.obscuravm_plan_free.argtypes = [ctypes.c_void_p]
        lib.obscuravm_error_free.restype = None
        lib.obscuravm_error_free.argtypes = [ctypes.POINTER(ObscuraError)]
        return lib
    raise ImportError(
        "obscuravm native library not found; tried:\n  "
        + "\n  ".join(tried)
        + "\n\nwheel 自带预编译库，正常情况下不会走到这里。若你是从 sdist 或源码安装：\n"
        "  1) 需要 Rust 1.75+；\n"
        "  2) 运行 python scripts/build_wheel.py 生成带库的 wheel，再 pip install 它。"
    )


LIB = _load()


def check(status: int, err: ObscuraError) -> None:
    """把返回码转成异常；错误消息由 Rust 分配，这里负责释放。"""
    if status == OBSCURA_OK:
        return
    message = ""
    code = int(err.code)
    if err.message:
        message = err.message.decode("utf-8", "replace")
    LIB.obscuravm_error_free(ctypes.byref(err))
    if status == OBSCURA_E_ARG:
        raise ValueError(message or "invalid argument")
    if status == OBSCURA_E_IO:
        raise OSError(message or "io error")
    raise Refusal(code, message or "refused")


def abi_version() -> int:
    return int(LIB.obscuravm_abi_version())


if sys.version_info < (3, 11):  # pragma: no cover
    raise ImportError("obscuravm requires Python 3.11+")
