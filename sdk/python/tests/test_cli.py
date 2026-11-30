"""CLI 冒烟测试：只验证参数解析与输出形状，不重复跑完整求解。"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from obscuravm import cli

FIXTURE = os.environ.get("OBSCURAVM_FIXTURE")

pytestmark = pytest.mark.skipif(
    not FIXTURE or not Path(FIXTURE).exists(),
    reason="set OBSCURAVM_FIXTURE to a hardened AArch64 ELF",
)


def test_info(capsys):
    assert cli.main(["info", FIXTURE]) == 0
    out = capsys.readouterr().out
    assert "relocations" in out
    assert "segments:" in out


def test_scan(capsys):
    assert cli.main(["scan", FIXTURE, "--policy", "recall"]) == 0
    out = capsys.readouterr().out
    assert "prologues" in out
    assert "policy      : recall" in out


def test_bad_policy_is_rejected():
    with pytest.raises(SystemExit):
        cli.main(["scan", FIXTURE, "--policy", "nope"])


def test_missing_file_reports_cleanly(capsys, tmp_path):
    rc = cli.main(["info", str(tmp_path / "nope.so")])
    assert rc == 2
    assert "error:" in capsys.readouterr().err
