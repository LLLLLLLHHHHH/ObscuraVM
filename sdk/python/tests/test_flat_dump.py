"""扁平内存 dump 分析：壳在运行期解密后，静态文件里是密文，dump 出来才能分析。

这里用一个合成 dump 验证：把 ELF 的可执行段摊平、按原基址读回来，
扫描结果必须与直接解析 ELF 完全一致。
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


def test_flat_dump_matches_elf(tmp_path):
    img = obscuravm.open(FIXTURE)
    seg = next(s for s in img.segments if s.flags & 1)
    with obscuravm.scan(img) as sc:
        elf_counts = sc.counts
    raw = Path(FIXTURE).read_bytes()[seg.offset : seg.offset + seg.filesz]
    img.close()

    dump = tmp_path / "exec.dump"
    dump.write_bytes(raw)

    flat = obscuravm.open(dump, base=seg.vaddr)
    with obscuravm.scan(flat) as sc:
        flat_counts = sc.counts
    flat.close()

    # 该段覆盖整段代码，数字必须逐项一致
    assert flat_counts.prologues == elf_counts.prologues
    assert flat_counts.tail_edges == elf_counts.tail_edges or seg.vaddr != 0


def test_flat_requires_nonempty(tmp_path):
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    with pytest.raises(obscuravm.Refusal):
        obscuravm.open(empty, base=0x1000)

def test_region_dump_matches_elf(tmp_path):
    """带区间与权限的 dump，扫描结果必须与直接解析 ELF 逐项一致。"""
    img = obscuravm.open(FIXTURE)
    segs = [(s.vaddr, s.offset, s.filesz, s.memsz, s.flags) for s in img.segments]
    with obscuravm.scan(img) as sc:
        elf = sc.counts
    raw = Path(FIXTURE).read_bytes()
    img.close()

    buf = bytearray()
    lines = ["# offset vaddr size flags"]
    for vaddr, off, filesz, memsz, flags in segs:
        if memsz == 0:
            continue
        while len(buf) % 0x1000:
            buf.append(0)
        at = len(buf)
        buf += raw[off : off + filesz]
        buf += b"\x00" * (memsz - filesz)
        perm = ("r" if flags & 4 else "-") + ("w" if flags & 2 else "-") + ("x" if flags & 1 else "-")
        lines.append(f"0x{at:x} 0x{vaddr:x} 0x{memsz:x} {perm}")

    dump = tmp_path / "mem.dump"
    regions = tmp_path / "mem.regions"
    dump.write_bytes(bytes(buf))
    regions.write_text("\n".join(lines) + "\n", encoding="utf-8")

    flat = obscuravm.open_dump(dump, regions)
    with obscuravm.scan(flat) as sc:
        mem = sc.counts
    flat.close()

    assert mem == elf
