"""诊断：换样本时先看"没解出的为什么"，而不是先看覆盖率。"""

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
def report():
    img = obscuravm.open(FIXTURE)
    d = obscuravm.diagnose(img)
    img.close()
    return d


def test_diagnose_partitions_sites(report):
    assert report.sites > 0
    assert 0 <= report.resolved <= report.sites
    # 未解站点必须被归类，不能有"漏统计"
    assert sum(report.stops.values()) == report.unresolved
    assert sum(report.values.values()) == report.unresolved
    # 每个未解站点都必须被归到一个成因，不能有漏统计
    assert sum(report.causes.values()) == report.unresolved


def test_diagnose_reports_unknown_values(report):
    """这个样本的未解站点以"值未知"为主——判断"引擎缺口还是数据依赖"的依据。"""
    assert report.stops["value_unknown"] > 0

def test_diagnose_separates_actionable_from_hopeless(report):
    """成因要能区分"引擎还能修"和"静态无解"。"""
    # 这批样本的主体应该是运行期指针，而不是引擎缺口
    assert report.causes["runtime_base"] > 0
    assert report.causes["engine_gap"] == 0