# ObscuraVM

ARM64 混淆对抗引擎。**Rust 核心 + C ABI + 按语言分发的 SDK。**

[English](README.en.md)

处理对象：Section Header 已被破坏的加固 AArch64 ELF——所有结构信息只从 program header 取。

## 两条策略

| 策略 | 做什么 | 适用 |
| --- | --- | --- |
| `deobf` | 解出间接跳转的真实目标，**就地**把 `BR` 改写成 `B` | 控制流扁平化（CFF）派发器 |
| `unsplit` | 把被拆碎的函数切片**搬进新段**，重建连续布局 | 函数切片 / 共用尾块 |

两者互不依赖，可分别使用。

## 状态

| 能力 | 结果 |
| --- | --- |
| ELF 结构（段表 / 重定位 / BSS） | 与独立基准一致 |
| 指令解码 | 整段语料逐字一致 |
| 扫描与分类 | 与参考实现**集合级完全一致** |
| 间接跳转求解 | 3,570 个（`--deep`），**共享部分 100% 命中、零错解** |
| 就地补丁 | 端到端可用，补丁与参考实现逐条一致 |
| 搬块重建 | 产物与参考实现**逐字节相同** |

## 能力边界

有 92 个间接跳转的目标依赖运行期数据（函数入参、线程指针、查表结果），静态不可确定。
引擎**显式拒绝**而不是猜测：产物里这些 `BR` 保持原样，报告里逐个带原因。

代价说明：猜一个值能把这 92 个"补上"，但猜错会写出错误的跳转——漏解比错解安全。
判定过程与复现命令见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#已知边界)。

## 安装

```bash
pip install obscuravm
```

wheel 里自带预编译原生库，**不需要 Rust，也不需要编译器**。

> PyPI 上提供 **Windows** 与 **Linux (x86_64)** wheel；Linux 版把原生库静态链接了 musl，
> 不依赖宿主 glibc。macOS 需要在本机构建（`python scripts/build_wheel.py`）。
> 各平台 wheel 也可由 `.github/workflows/wheels.yml` 在 runner 上批量构建。

```python
import obscuravm
```

装完即有 `obscuravm` 命令（见下）。

## 从源码构建（开发用）

需要 Rust 1.75+ 与 Python 3.11+。

```bash
python scripts/build_wheel.py     # 编译原生库 → 打进 wheel → dist/*.whl
pip install dist/*.whl
```

`scripts/build_wheel.py` 会先 `cargo build --release`，把原生库放进包内，
再打成带平台标签的 wheel（`py3-none-win_amd64` 之类）——这样用户侧无需构建。

只想本地跑测试的话：

```bash
cargo build --release
cd sdk/python && pip install -e .
```

Windows 上若默认 toolchain 是 GNU：

```powershell
$env:RUSTUP_TOOLCHAIN = 'stable-x86_64-pc-windows-msvc'
```

`include/obscuravm.h` 是 C 契约，由 cbindgen 在构建时从实现重新生成（已入库，便于直接审阅）。

## 命令行

```bash
obscuravm info    target.so                    # 段表 / 入口 / BSS / 重定位
obscuravm scan    target.so --policy recall    # 序言 / 尾跳 / 分类计数
obscuravm deobf   target.so -o target.out.so   # 就地补丁
obscuravm unsplit target.so -o target.new.so   # 搬块重建
obscuravm diagnose target.so                   # 未解站点的成因分布
```

换一个样本时,**先跑 `diagnose`**:

```
br sites    : 815
resolved    : 0 (0.0%)
unresolved  : 815
stops       :
  value_unknown        815
br values   :
  entry_register       1
  unknown              814
```

它直接回答"是引擎还没实现,还是这些值根本不在二进制里"。

`deobf --deep` 对未解出的站点用更大预算重试：覆盖从 98.4% 提到 99.3%，
代价是耗时约 5 倍（3 MB 库：34 s → 194 s）。

## 内存镜像（应对壳）

壳在运行期才解密 `.text`，静态文件里是密文。把解密后的内存 dump 出来、给出原地址，就能直接分析：

```bash
obscuravm scan dump.bin --base 0x7f00000000
```

```python
img = obscuravm.open("dump.bin", base=0x7f00000000)
```

整段按 R|X 映射。**dump 里混有数据区时必须用区间文件**，否则数据区里"长得像 BR"
的字会被算成站点，结果对不上：

```bash
obscuravm scan dump.bin --regions mem.regions
```

```python
img = obscuravm.open_dump("dump.bin", "mem.regions")
```

区间文件每行 `offset vaddr size flags`（十六进制，`#` 注释）：

```text
# offset  vaddr           size    flags
0x0       0x7f00000000    0x1000  rx
0x1000    0x7f00001000    0x800   rw
```

## Python 用法

```python
import obscuravm

with obscuravm.open("target.so") as img:
    print(img.entry, img.bss, img.segments)
    print(img.offset_of(0x1000), img.read(0, 4))

    patched = obscuravm.deobf(img)          # -> DeobfResult(data, stats)
    rebuilt = obscuravm.unsplit(img)        # -> UnsplitResult(data, stats)

open("target.out.so", "wb").write(patched.data)
open("target.new.so", "wb").write(rebuilt.data)
```

SDK 通过 `OBSCURAVM_LIB` 或 `target/release/` 找到动态库；找不到时抛 `ImportError`。

## C

```c
#include "obscuravm.h"

ObscuraError err = {0};
ObscuraImage *img = NULL;
if (obscuravm_open("target.so", &img, &err) != OBSCURA_OK) {
    fprintf(stderr, "%s\n", err.message);
    obscuravm_error_free(&err);
    return 1;
}

ObscuraPlan *plan = NULL;
ObscuraPlanStats stats;
obscuravm_deobf_plan(img, 0, &plan, &stats, &err);

uint32_t need = 0;
obscuravm_deobf_apply(plan, img, NULL, 0, &need, &err);   /* 先问长度 */
uint8_t *buf = malloc(need);
obscuravm_deobf_apply(plan, img, buf, need, &need, &err);

obscuravm_plan_free(plan);
obscuravm_image_free(img);
free(buf);
```

ABI 规则、错误模型、目录与分层见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。

## 许可

GPL-3.0。
