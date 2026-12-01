"""SDK 冒烟测试：Python → C ABI → Rust 核心。

基准不随仓库分发。设置 `OBSCURAVM_FIXTURE` 指向样本即可运行，否则整组跳过。

本文件只断言**与样本无关的不变量**（自洽性、结构合法），不内置任何样本的具体
数值——换个样本应当照样成立。需要钉住某个样本时用环境变量：

    OBSCURAVM_EXPECT_BSS        期望的 BSS 区间 `起始,结束`（可选）
    OBSCURAVM_EXPECT_RELOCS     期望的重定位条数（可选）
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import obscuravm

FIXTURE = os.environ.get("OBSCURAVM_FIXTURE")
EXPECT_BSS = os.environ.get("OBSCURAVM_EXPECT_BSS")
EXPECT_RELOCS = os.environ.get("OBSCURAVM_EXPECT_RELOCS")

pytestmark = pytest.mark.skipif(
    not FIXTURE or not Path(FIXTURE).exists(),
    reason="set OBSCURAVM_FIXTURE to a hardened AArch64 ELF",
)


def test_abi_version_matches():
    assert obscuravm.abi_version() == 1


def test_header_facts():
    with obscuravm.open(FIXTURE) as img:
        # 架构常量，不是样本数据
        assert img.machine == 183  # EM_AARCH64
        assert img.entry >= 0
        # 镜像长度就是文件长度：加载视图不裁掉尾部
        assert img.size == Path(FIXTURE).stat().st_size


def test_segments_and_relocations():
    with obscuravm.open(FIXTURE) as img:
        segs = img.segments
        load = [s for s in segs if s.kind == "load"]
        assert load, "没有 PT_LOAD"
        assert any(s.executable for s in load), "没有可执行段"
        for s in load:
            assert s.filesz >= 0
            assert s.vaddr > 0 or s.offset == 0
        assert img.relocation_count >= 0

        if EXPECT_RELOCS:
            assert img.relocation_count == int(EXPECT_RELOCS, 0)

        if EXPECT_BSS:
            start, end = (int(x, 0) for x in EXPECT_BSS.split(","))
            assert img.bss == (start, end)


def test_bss_is_not_file_backed():
    """BSS 必须在文件之外：否则就是布局解析错了。"""
    with obscuravm.open(FIXTURE) as img:
        start, end = img.bss
        assert start <= end
        if start != end:
            assert img.offset_of(start) is None


def test_address_mapping():
    with obscuravm.open(FIXTURE) as img:
        # 首个可执行 LOAD 的 vaddr 与文件偏移一致时，映射应当自反
        head = img.read(0, 4)
        assert head == b"\x7fELF"
        assert img.offset_of(img.entry) is not None or img.entry == 0


def test_refusal_for_non_elf(tmp_path):
    bogus = tmp_path / "bogus.so"
    bogus.write_bytes(b"not an elf at all" * 8)
    with pytest.raises(obscuravm.Refusal) as exc:
        obscuravm.open(bogus)
    assert exc.value.code == -2
    assert "not_elf" in exc.value.message


def test_missing_file(tmp_path):
    with pytest.raises(obscuravm.Refusal):
        obscuravm.open(tmp_path / "nope.so")
