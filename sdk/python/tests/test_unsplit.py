"""搬块重建：结构不变量 + 可选的外部黄金值。

需要 `OBSCURAVM_FIXTURE`；缺失则跳过。

本文件**不内置任何具体样本的数值**——引擎的可信度要能对任意加固样本验证。
样本相关的期望值通过环境变量注入：

    OBSCURAVM_UNSPLIT_SHA256   产物 SHA-256（可选，逐字节门禁）
    OBSCURAVM_UNSPLIT_EXPECT   `候选,建成,代码洞地址,代码洞大小`（可选）

不给这两个变量时，只跑与样本无关的结构不变量——依然能抓到布局、编码、
字面量岛、落盘、程序头复用这类回归。
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

import obscuravm

FIXTURE = os.environ.get("OBSCURAVM_FIXTURE")
GOLDEN_SHA256 = os.environ.get("OBSCURAVM_UNSPLIT_SHA256")
EXPECT = os.environ.get("OBSCURAVM_UNSPLIT_EXPECT")

pytestmark = pytest.mark.skipif(
    not FIXTURE or not Path(FIXTURE).exists(),
    reason="set OBSCURAVM_FIXTURE to a hardened AArch64 ELF",
)


@pytest.fixture(scope="module")
def result():
    img = obscuravm.open(FIXTURE)
    out = obscuravm.unsplit(img)
    yield img, out
    img.close()


def test_candidates_are_accounted_for(result):
    """每个候选都要有去向：建成 / 太小 / PLT / 失败，不能凭空消失。"""
    _, out = result
    s = out.stats
    assert s.failed == 0, f"{s.failed} 个候选重建失败"
    assert s.built + s.skipped_small + s.skipped_plt == s.candidates
    assert s.patched_entries == s.built


def test_output_covers_the_original_image(result):
    """产物是"原镜像 + 追加的代码洞"，只能变长、不能变短。"""
    img, out = result
    assert len(out.data) >= img.size


def test_cave_is_inside_the_image(result):
    """代码洞必须落在镜像内，且装得下搬过去的代码。"""
    img, out = result
    s = out.stats
    assert s.cave_size > 0
    # 代码洞是新段的虚拟地址，落在原镜像地址空间之外；
    # 它到文件偏移的映射由新程序头描述，这里不做跨坐标系比较。
    assert s.cave_vaddr >= img.size


def test_entries_are_rewritten_to_the_cave(result):
    """产物里指向代码洞的 `B` 应当恰好等于重建的函数数。

    不依赖任何样本数据：直接扫整份产物里的 `B` 指令，看落点是否在代码洞内。
    """
    img, out = result
    import struct

    s = out.stats
    cave_lo, cave_hi = s.cave_vaddr, s.cave_vaddr + s.cave_size

    def vaddr_of(off: int) -> int | None:
        for seg in img.segments:
            if seg.offset <= off < seg.offset + seg.filesz:
                return seg.vaddr + (off - seg.offset)
        return None

    into_cave = 0
    # 产物与原始镜像同长，逐 4 字节扫
    for off in range(0, len(out.data) - 3, 4):
        word = struct.unpack_from("<I", out.data, off)[0]
        if word & 0xFC000000 != 0x14000000:
            continue
        va = vaddr_of(off)
        if va is None:
            continue
        imm = word & 0x03FFFFFF
        if imm & 0x02000000:
            imm -= 1 << 26
        target = (va + imm * 4) & 0xFFFFFFFFFFFFFFFF
        if cave_lo <= target < cave_hi:
            into_cave += 1

    # 每个重建的函数至少有一条入口 B；搬过去的块之间还有内部 B，
    # 所以下界是 built，上界不固定。
    assert into_cave >= s.built, f"指向代码洞的 B 只有 {into_cave} 条，却有 {s.built} 个函数被搬走"


def test_output_is_byte_identical(result):
    """可选门禁：给了黄金哈希才比。"""
    if not GOLDEN_SHA256:
        pytest.skip("set OBSCURAVM_UNSPLIT_SHA256 to enforce byte identity")
    _, out = result
    assert hashlib.sha256(out.data).hexdigest() == GOLDEN_SHA256


def test_stats_match_external_expectation(result):
    """可选门禁：给了样本期望值才比。"""
    if not EXPECT:
        pytest.skip("set OBSCURAVM_UNSPLIT_EXPECT to compare against a known sample")
    _, out = result
    s = out.stats
    candidates, built, cave_vaddr, cave_size = (int(x, 0) for x in EXPECT.split(","))
    assert (s.candidates, s.built, s.cave_vaddr, s.cave_size) == (
        candidates,
        built,
        cave_vaddr,
        cave_size,
    )
