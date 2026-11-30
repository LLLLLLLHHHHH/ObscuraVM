"""SDK 冒烟测试：Python → C ABI → Rust 核心。

基准不随仓库分发。设置 `OBSCURAVM_FIXTURE` 指向样本即可运行，否则整组跳过。
期望值来自独立工具（readelf）与旧实现的实测，不是从本实现反推的。
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import obscuravm

FIXTURE = os.environ.get("OBSCURAVM_FIXTURE")

pytestmark = pytest.mark.skipif(
    not FIXTURE or not Path(FIXTURE).exists(),
    reason="set OBSCURAVM_FIXTURE to a hardened AArch64 ELF",
)


def test_abi_version_matches():
    assert obscuravm.abi_version() == 1


def test_header_facts():
    with obscuravm.open(FIXTURE) as img:
        assert img.machine == 183
        assert img.entry == 0
        assert img.size == 2985052


def test_segments_and_relocations():
    with obscuravm.open(FIXTURE) as img:
        segs = img.segments
        load = [s for s in segs if s.kind == "load"]
        assert len(load) == 3
        assert sum(1 for s in load if s.executable) == 1
        assert len(segs) == 9
        assert img.relocation_count == 5265
        assert img.bss == (0x2E02D0, 0x2F49B1)


def test_address_mapping():
    with obscuravm.open(FIXTURE) as img:
        assert img.offset_of(0x1000) == 0x1000
        assert img.offset_of(0x2E02D0) is None
        assert img.read(0, 4) == b"\x7fELF"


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
