"""搬块重建：产物必须与备份实现逐字节相同。

需要 `OBSCURAVM_FIXTURE`；缺失则跳过。哈希是硬门禁——布局、编码、字面量岛、
落盘、程序头复用，任何一处错都会让它变。
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

import obscuravm

FIXTURE = os.environ.get("OBSCURAVM_FIXTURE")

pytestmark = pytest.mark.skipif(
    not FIXTURE or not Path(FIXTURE).exists(),
    reason="set OBSCURAVM_FIXTURE to a hardened AArch64 ELF",
)

GOLDEN_SHA256 = "d39151862f1c51f3bdf1120af0d5cfa06a1694243ea306070db9c8f8bd1b3c13"


@pytest.fixture(scope="module")
def result():
    img = obscuravm.open(FIXTURE)
    out = obscuravm.unsplit(img)
    yield img, out
    img.close()


def test_stats_match_backup(result):
    _, out = result
    s = out.stats
    assert s.candidates == 1028
    assert s.built == 952
    assert s.patched_entries == 952
    assert s.failed == 0
    assert s.cave_vaddr == 0x2F5000
    assert s.cave_size == 0x43820


def test_output_is_byte_identical(result):
    _, out = result
    assert hashlib.sha256(out.data).hexdigest() == GOLDEN_SHA256


def test_entries_are_rewritten_to_the_cave(result):
    img, out = result
    import struct

    # 抽查：搬走的函数入口应变成指向代码洞的 B
    entry = 0x520DC
    off = img.offset_of(entry)
    word = struct.unpack_from("<I", out.data, off)[0]
    assert word & 0xFC000000 == 0x14000000
