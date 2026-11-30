"""扫描与分类：计数必须与备份实现逐项相同。

期望值来自备份实现在同一样本上的实测（`include_last_word=False`，即旧口径）。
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
def img():
    with obscuravm.open(FIXTURE) as image:
        yield image


EXPECTED = {
    # policy: (prologues, tails, calls, fragments, shared, candidates)
    "precise": (925, 11844, 3675, 5747, 1644, 9868),
    "recall": (2393, 11844, 3675, 5730, 1643, 10550),
}


@pytest.mark.parametrize("policy", ["precise", "recall"])
def test_counts_match_backup(img, policy):
    with obscuravm.scan(img, policy=policy, include_last_word=False) as s:
        c = s.counts
    assert (
        c.prologues,
        c.tail_edges,
        c.call_targets,
        c.fragments,
        c.shared,
        c.candidates,
    ) == EXPECTED[policy]


def test_arrays_match_counts(img):
    with obscuravm.scan(img, policy="precise", include_last_word=False) as s:
        c = s.counts
        assert len(s.prologues) == c.prologues
        assert len(s.call_targets) == c.call_targets
        assert len(s.tail_edges) == c.tail_edges
        # 序言集合按地址有序
        prologues = s.prologues
        assert prologues == sorted(prologues)


def test_unknown_policy_is_rejected(img):
    with pytest.raises(ValueError):
        obscuravm.scan(img, policy="nope")
