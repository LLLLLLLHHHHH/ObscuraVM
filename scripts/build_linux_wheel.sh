#!/usr/bin/env bash
# 在 Linux 上构建 wheel，并按**真实的 glibc 版本**打 manylinux 标签。
#
# 为什么不是 Linux 就完事：wheel 里的 .so 链接宿主 glibc。在 Ubuntu 24.04（glibc 2.39）
# 上编出来的库，在 22.04（2.35）上会因符号版本不足而起不来。
# 按真实版本打 `manylinux_2_39_x86_64` 而不是 `linux_x86_64`，pip 会在旧系统上
# 明确报"无匹配分发"，而不是装上一个导入即崩的包。
#
# 想要更广的兼容性，用 zig 交叉编译把符号钉在 2.17（见文末说明）。
#
# 用法（Linux / WSL）：
#   bash scripts/build_linux_wheel.sh
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${HOME}/ovm-linux"
MIRROR=https://pypi.tuna.tsinghua.edu.cn/simple

say() { printf '\n[%s] %s\n' "$1" "$2"; }

say 1/6 "检测工具链"
if ! command -v cargo >/dev/null 2>&1 && [ -f "${HOME}/.cargo/env" ]; then
    # shellcheck disable=SC1091
    . "${HOME}/.cargo/env"
fi
command -v cargo >/dev/null || { echo "需要 Rust：https://rustup.rs"; exit 1; }
GLIBC=$(ldd --version | head -1 | grep -oE '[0-9]+\.[0-9]+$')
echo "cargo $(cargo --version | awk '{print $2}')  glibc ${GLIBC}"

say 2/6 "同步源码"
rm -rf "${WORK}"; mkdir -p "${WORK}"
tar -C "${REPO}" --exclude=target --exclude=.venv --exclude=.zigvenv --exclude=dist \
    --exclude=.git --exclude=docs --exclude=fixtures -cf - . | tar -C "${WORK}" -xf -

say 3/6 "编译"
cd "${WORK}"
cargo build --release -p obscuravm-ffi
SO="${WORK}/target/release/libobscuravm.so"
test -f "${SO}" || { echo "未产出 ${SO}"; exit 1; }
echo "体积: $(stat -c %s "${SO}") 字节"

say 4/6 "核对 GLIBC 符号版本"
MAXV=$(objdump -T "${SO}" 2>/dev/null | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -V | tail -1 || echo "${GLIBC}")
echo "最高所需 GLIBC: ${MAXV:-${GLIBC}}"

say 5/6 "打 wheel"
python3 -m venv "${WORK}/.venv"
"${WORK}/.venv/bin/pip" install -q -i "${MIRROR}" --upgrade pip build
mkdir -p "${WORK}/sdk/python/obscuravm/_lib"
rm -f "${WORK}"/sdk/python/obscuravm/_lib/*   # 清掉 Windows 构建残留的 .dll
cp "${SO}" "${WORK}/sdk/python/obscuravm/_lib/libobscuravm.so"
rm -rf "${WORK}/dist"
"${WORK}/.venv/bin/python" -m build --wheel --outdir "${WORK}/dist" "${WORK}/sdk/python"

say 6/6 "打平台标签并回传"
TAG="manylinux_${MAXV:-${GLIBC}}_x86_64"
TAG="${TAG//./_}"   # PEP 600：标签里用下划线，2.34 → 2_34
WHEEL=$(ls "${WORK}"/dist/*.whl | head -1)
NEW="${WHEEL/py3-none-any/py3-none-${TAG}}"
"${WORK}/.venv/bin/python" - "${WHEEL}" "${NEW}" "${TAG}" <<'PY'
import sys, zipfile
src, dst, tag = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(src) as s, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as d:
    for item in s.infolist():
        data = s.read(item.filename)
        if item.filename.endswith(".dist-info/WHEEL"):
            data = data.replace(b"py3-none-any", f"py3-none-{tag}".encode())
        d.writestr(item, data)
PY
rm -f "${WHEEL}"
mkdir -p "${REPO}/dist"
cp "${NEW}" "${REPO}/dist/"
echo "完成: ${REPO}/dist/$(basename "${NEW}")"
echo
echo "注：要兼容更旧的发行版，可用 zig 交叉编译把符号钉在 glibc 2.17："
echo "    pip install ziglang cargo-zigbuild"
echo "    cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.17 -p obscuravm-ffi"
echo "    然后把标签改成 manylinux_2_17_x86_64。"
