"""一条命令发版：改版本 → 编译 → 打包 → 校验 → 上传 PyPI。

为什么需要它：发布链路上有几个踩过的坑，脚本替人记住：

1. **三处版本必须一致**（Cargo workspace / pyproject / `__version__`），漏一处就会
   出现"装到的是旧版"这种假象；
2. **PyPI 对已删除的文件名永久锁定**——同一个版本第二次发布会被 400 拒绝，
   脚本会在上传前先查一次，被拒时直接告诉你换版本号；
3. **上传前必须校验元数据**，否则 license/readme 渲染问题要等页面出来才发现。

用法：
    python scripts/release.py               # 补丁位 +1
    python scripts/release.py --version 0.3.0
    python scripts/release.py --dry-run     # 只打包与校验，不上传
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_wheel  # noqa: E402  同目录脚本

ROOT = build_wheel.ROOT
PYPROJECT = ROOT / "sdk" / "python" / "pyproject.toml"
CARGO = ROOT / "Cargo.toml"
VERSION_PY = ROOT / "sdk" / "python" / "obscuravm" / "__init__.py"


def current_version() -> str:
    text = PYPROJECT.read_text(encoding="utf-8")
    m = re.search(r'(?m)^version = "([^"]+)"', text)
    if not m:
        raise SystemExit("pyproject.toml 里找不到 version")
    return m.group(1)


def bump(version: str, part: str = "patch") -> str:
    major, minor, patch = (int(x) for x in version.split("."))
    if part == "major":
        return f"{major + 1}.0.0"
    if part == "minor":
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def set_version(new: str) -> None:
    for path, pattern in (
        (CARGO, r'(?m)^(version = ")[^"]+(")$'),
        (PYPROJECT, r'(?m)^(version = ")[^"]+(")$'),
        (VERSION_PY, r'(?m)^(__version__ = ")[^"]+(")$'),
    ):
        text = path.read_text(encoding="utf-8")
        updated, n = re.subn(pattern, lambda m: m.group(1) + new + m.group(2), text, count=1)
        if n != 1:
            raise SystemExit(f"{path.name}: 版本占位没有唯一匹配")
        path.write_text(updated, encoding="utf-8")
    print(f"[0/5] 版本 → {new}")


def published_files(version: str) -> list[str]:
    """PyPI 上这个版本已有哪些文件（空表示版本还没有）。"""
    url = f"https://pypi.org/pypi/obscuravm/{version}/json"
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
            data = json.load(r)
        return [u["filename"] for u in data.get("urls", [])]
    except Exception:
        return []


def build(version: str) -> list[Path]:
    lib = build_wheel.build_native()
    build_wheel.stage(lib)
    wheel = build_wheel.retag(build_wheel.build_wheel())
    build_wheel.verify(wheel)

    sdist = build_wheel.DIST / f"obscuravm-{version}.tar.gz"
    subprocess.run(
        [sys.executable, "-m", "build", "--sdist", "--outdir", str(build_wheel.DIST), str(build_wheel.SDK)],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    return [wheel, sdist]


def check(artifacts: list[Path]) -> None:
    subprocess.run(
        [sys.executable, "-m", "twine", "check", *[str(a) for a in artifacts]],
        check=True,
    )


def upload(artifacts: list[Path]) -> int:
    failures = 0
    for a in artifacts:
        r = subprocess.run(
            [sys.executable, "-m", "twine", "upload", str(a), "--non-interactive"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if r.returncode == 0:
            print(f"    ✔ {a.name}")
            continue
        out = (r.stdout or "") + (r.stderr or "")
        failures += 1
        if "previously used by a file that has since been deleted" in out:
            print(f"    ✘ {a.name}: 该文件名在 PyPI 上已永久锁定（历史上传后删除）")
            print("      → 换一个从未用过的版本号重发")
        else:
            print(f"    ✘ {a.name}: 上传失败")
            print("      " + out.strip().splitlines()[-1] if out.strip() else "")
    return failures


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version")
    ap.add_argument("--part", choices=["major", "minor", "patch"], default="patch")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    old = current_version()
    new = args.version or bump(old, args.part)
    print(f"当前版本 {old} → 目标 {new}")

    existing = published_files(new)
    if existing:
        raise SystemExit(f"PyPI 上已存在 {new}：{existing}；换个版本号")

    set_version(new)
    artifacts = build(new)
    print("[4/5] twine check")
    check(artifacts)

    if args.dry_run:
        print("[5/5] dry-run，跳过上传")
        for a in artifacts:
            print(f"    {a.name}")
        return

    print("[5/5] 上传 PyPI")
    failures = upload(artifacts)
    if failures:
        print(f"\n{failures} 个文件上传失败（代码已经改了版本，注意是否要回退）")
        sys.exit(1)
    print(f"\n完成：https://pypi.org/project/obscuravm/{new}/")


if __name__ == "__main__":
    main()
