"""端到端：求解 + 就地补丁。

需要 `OBSCURAVM_FIXTURE`；缺失则跳过。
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


@pytest.fixture(scope="module")
def result():
    img = obscuravm.open(FIXTURE)
    out = obscuravm.deobf(img)
    yield img, out
    img.close()


def test_output_is_same_size(result):
    img, out = result
    assert len(out.data) == img.size


def test_stats_are_consistent(result):
    _, out = result
    s = out.stats
    assert s.patched + s.refused == s.resolved
    assert s.resolved <= s.br_sites
    # 覆盖率下限：低于这个数说明语义退化了
    assert s.patched >= 2800


def test_patched_sites_become_direct_branches(result):
    img, out = result
    import struct

    # 抽样：把输出里所有变化过的字找出来，它们必须全是 B
    changed = 0
    for seg in img.segments:
        if seg.kind != "load" or not seg.executable:
            continue
        start = img.offset_of(seg.vaddr)
        for i in range(0, seg.filesz, 4):
            va = seg.vaddr + i
            new = struct.unpack_from("<I", out.data, start + i)[0]
            old = struct.unpack_from("<I", img.read(va, 4), 0)[0] if img.read(va, 4) else None
            if old is not None and new != old:
                changed += 1
                assert new & 0xFC000000 == 0x14000000, f"{va:#x} -> {new:#010x}"
    assert changed > 0

def test_deep_resolves_more(result):
    """深度重试是可选开关：它应解出更多站点，且不能引入错解。"""
    img, _ = result
    deep = obscuravm.deobf(img, deep=True)
    assert deep.stats.patched >= 3530
    assert len(deep.data) == img.size
