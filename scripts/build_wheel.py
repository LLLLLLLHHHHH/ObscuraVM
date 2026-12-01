"""构建可分发的 wheel：编译原生库 → 塞进包内 → 打平台标签。

为什么需要它：**用户不该装 Rust**。`pip install obscuravm` 之后就能用，
原生库必须随 wheel 一起分发，而不是让用户自己 `cargo build`。

用法：
    python scripts/build_wheel.py

产物：
    dist/obscuravm-<ver>-py3-none-<platform>.whl
    内含 obscuravm/_lib/obscuravm.dll（或 libobscuravm.so / .dylib）
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT / "sdk" / "python"
LIB_DIR = SDK / "obscuravm" / "_lib"
DIST = ROOT / "dist"

LIB_NAMES = ("obscuravm.dll", "libobscuravm.so", "libobscuravm.dylib")


def build_native() -> Path:
    print("[1/4] cargo build --release")
    subprocess.run(
        ["cargo", "build", "--release", "-p", "obscuravm-ffi"],
        cwd=ROOT,
        check=True,
    )
    for name in LIB_NAMES:
        # 尊重 CARGO_TARGET_DIR：目标目录被别的进程占用时可换目录构建
        target_dir = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
        candidate = target_dir / "release" / name
        if candidate.exists():
            return candidate
    raise SystemExit("native library not found in target/release")


def stage(lib: Path) -> None:
    print(f"[2/4] staging {lib.name} -> {LIB_DIR.relative_to(ROOT)}")
    LIB_DIR.mkdir(parents=True, exist_ok=True)
    for stale in LIB_DIR.iterdir():
        stale.unlink()
    shutil.copy2(lib, LIB_DIR / lib.name)


def platform_tag() -> str:
    """当前平台的 wheel 平台标签（如 win_amd64 / manylinux_2_17_x86_64）。"""
    from packaging.tags import sys_tags

    for tag in sys_tags():
        if tag.platform != "any":
            return tag.platform
    return "any"


def _version() -> str:
    import re

    text = (SDK / "pyproject.toml").read_text(encoding="utf-8")
    return re.search(r'(?m)^version = "([^"]+)"', text).group(1)


def build_wheel() -> Path:
    print("[3/4] python -m build --wheel")
    DIST.mkdir(exist_ok=True)
    # 只删本平台、本版本的旧 wheel：dist/ 里可能还有别的平台的产物
    version = _version()
    for old in DIST.glob(f"obscuravm-{version}-py3-none-*"):
        if platform_tag() in old.name:
            old.unlink()
    subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--outdir", str(DIST), str(SDK)],
        cwd=ROOT,
        check=True,
    )
    # 只取本次版本产出的 wheel：dist/ 里可能还有别的版本/平台
    version = _version()
    wheels = sorted(DIST.glob(f"obscuravm-{version}-*.whl"))
    if not wheels:
        raise SystemExit("no wheel produced")
    return wheels[0]


def retag(wheel: Path) -> Path:
    """把 py3-none-any 改成平台标签，否则会被装到不匹配的平台。

    直接重写 wheel：改 `*.dist-info/WHEEL` 里的 Tag 行并重命名文件。
    不依赖 `wheel` 命令行工具，避免多一层外部依赖。
    """
    import zipfile

    tag = platform_tag()
    if tag == "any":
        return wheel
    print(f"[4/4] tagging as py3-none-{tag}")

    old_tag = "py3-none-any"
    new_tag = f"py3-none-{tag}"
    if old_tag not in wheel.name:
        # 已经是平台标签了，不要重写：否则新旧同名会把源文件截断
        return wheel
    target = wheel.with_name(wheel.name.replace(old_tag, new_tag))

    with zipfile.ZipFile(wheel) as src, zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            data = src.read(item.filename)
            if item.filename.endswith(".dist-info/WHEEL"):
                data = data.replace(old_tag.encode(), new_tag.encode())
            dst.writestr(item, data)
    wheel.unlink()
    return target


def verify(wheel: Path) -> None:
    import zipfile

    with zipfile.ZipFile(wheel) as z:
        libs = [n for n in z.namelist() if "_lib/" in n]
    if not libs:
        raise SystemExit("wheel 里没有原生库——检查 pyproject 的 artifacts 配置")
    print(f"    {wheel.name}")
    for lib in libs:
        print(f"    └─ {lib}")


def main() -> None:
    lib = build_native()
    stage(lib)
    wheel = retag(build_wheel())
    verify(wheel)


if __name__ == "__main__":
    main()