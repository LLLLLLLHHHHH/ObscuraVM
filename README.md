# ObscuraVM

ARM64 混淆对抗引擎：把被打散、被扁平化的控制流还原回可读形态。

Rust 核心 + C ABI + 多语言 SDK。处理对象是**加固过的 AArch64 ELF**（Android 上常见）——
段表被破坏、控制流被扁平化、函数被切成碎片重排。

[English](README.en.md)

## 能做什么

| 策略 | 效果 |
| --- | --- |
| `deobf` | 把间接跳转 `br xN` 还原成直接跳转 `b target`，恢复控制流 |
| `unsplit` | 把被拆碎的函数切片搬回连续布局，让反汇编器/反编译器重新识别出函数 |
| `dispatch` | 识别跳转表派发，还原「派发站点 → 目标集合」的边集 |

前两者产出**新文件**，原文件不动。`dispatch` 只做分析，不产出镜像——
一处 `br` 可能有 N 个目标，改写不成一条跳转。

## 安装

```bash
pip install obscuravm
```

wheel 自带预编译原生库，**不需要 Rust，也不需要编译器**。

| 平台 | 状态 |
| --- | --- |
| Windows x86_64 | ✅ |
| Linux x86_64 | ✅（glibc ≥ 2.34） |
| macOS | 需本机构建，见[从源码构建](#从源码构建) |

## 上手

```python
import obscuravm

with obscuravm.open("target.so") as img:
    print(img.entry, img.segments, img.bss)

    patched = obscuravm.deobf(img)      # 就地补丁：BR → B
    rebuilt = obscuravm.unsplit(img)    # 搬块重建

open("target.deobf.so", "wb").write(patched.data)
open("target.new.so", "wb").write(rebuilt.data)
```

命令行等价：

```bash
obscuravm deobf   target.so -o target.deobf.so
obscuravm unsplit target.so -o target.new.so
```

## 先确认它对你的样本有没有用

拿到一个不认识的样本，别急着跑修补，先看两件事：

```bash
obscuravm triage   target.so    # 这是什么容器？内容是不是密文？
obscuravm diagnose target.so    # 跳转解出了多少？没解出的卡在哪？
```

`triage` 的输出（真实样本）：

```
container   : elf
size        : 2985052
entropy     : 7.255
verdict     : static-ok
segments    : 9
exec bytes  : 1723232
relocations : 5265
section hdr : ok
```

加密的自定义容器长这样，`verdict` 会直接告诉你走不通静态管线：

```
container   : custom
size        : 28736
entropy     : 7.993
verdict     : custom-container
```

`diagnose` 逐项说明未解站点的成因：

```
br sites    : 815
resolved    : 0 (0.0%)
unresolved  : 815
stops       :
  value_unknown        815
```

这条输出的意思是：815 个间接跳转的目标在静态层面不可确定（值不在二进制里），
**不是引擎漏了指令**。这种情况改用动态方式取镜像，见下一节。

## 控制流重建（跳转表派发）

扁平化派发器常把下一步算成一次查表：

```text
adrp  x9, table        ; 表基址
add   x9, x9, #0x2fc
cmp   w8, #0xb         ; 索引上界
ldrsw x11, [x9, x8]    ; 表项
adr   x10, .+8
add   x10, x10, x11
br    x10              ; 12 个可能目标之一
```

`dispatch` 把这类结构还原成边集：

```bash
obscuravm dispatch target.so
```

```
br sites    : 4220
dispatches  : 169   (multi-target; single-target is handled by deobf)
targets     : 10872   avg 64.3 per dispatch
  site=0x53ae8 table=0x21f20 relative width=4 bound=9 targets=2
```

支持两种写法（索引写在加载里，或先算进基址）、绝对与相对表项；
表长度用 `cmp idx, #imm` 定界，没有守卫就按「目标是否为合法指令地址」停止。

只认**字宽（4/8 字节）且按宽度对齐**的表——这条约束把代码里"长得像表"的
字节读取全部滤掉，宁可少报。

`--json` 输出结构化结果，便于喂给 IDA / Ghidra 脚本。

## 什么时候它帮不上忙

- **目标依赖运行期数据**：`br xN` 里的 `xN` 来自函数入参、线程指针或查表结果。
  静态无法确定，引擎**显式拒绝**而不是猜——猜错会写出错误的跳转，比漏解危险。
- **静态文件是密文**：壳在运行期才解密 `.text`。这时要先把内存 dump 出来，见下一节。
- **字符串/常量加密**：本引擎只还原控制流，不处理数据解密。

## 内存镜像（应对壳）

壳解密后的代码只存在于内存里。把那段内存 dump 出来、给出它的原地址，其余分析完全一样：

```bash
obscuravm scan dump.bin --base 0x7f00000000
```

```python
img = obscuravm.open("dump.bin", base=0x7f00000000)
```

这样整段按可读可执行映射。**dump 里混有数据区时必须改用区间文件**，否则数据区里
"长得像 BR" 的字会被当成代码，结果对不上：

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

## 命令一览

```bash
obscuravm triage   target.so                  # 容器 / 熵 / ELF 结构
obscuravm info     target.so                  # 段表 / 入口 / BSS / 重定位
obscuravm scan     target.so --policy recall  # 序言 / 尾跳 / 分类计数
obscuravm diagnose target.so [--deep]         # 未解站点的成因分布
obscuravm dispatch target.so [--json]         # 跳转表派发与目标集合
obscuravm deobf    target.so -o out.so [--deep]
obscuravm unsplit  target.so -o new.so
```

注意两个口径不同，不要混：`scan` 数的是**尾跳边**（同一个函数的多个切片可能指向同一处），
`diagnose` / `deobf` 数的是**经检测确认的间接跳转站点**，后者才是求解的分母。
同一个样本上两个数字通常是「尾跳边 11,844 / 跳转站点 5,489」这种关系。

`--deep` 用更大的搜索预算重试未解站点：覆盖率提升有限，耗时约为默认的 5 倍。
是否值得看 `diagnose` 的结果——如果成因是 `value_unknown`，加深预算也救不回来。

## 从源码构建

需要 Rust 1.75+ 与 Python 3.11+。

```bash
python scripts/build_wheel.py     # 编译原生库 → 打进 wheel → dist/*.whl
pip install dist/*.whl
```

Linux 上另有 `scripts/build_linux_wheel.sh`，按 `.so` 实际需要的 GLIBC 符号版本
打 `manylinux_*` 标签，并核对符号版本。

只跑测试的话：

```bash
cargo build --release
cd sdk/python && pip install -e .
```

Windows 上若默认 toolchain 是 GNU：

```powershell
$env:RUSTUP_TOOLCHAIN = 'stable-x86_64-pc-windows-msvc'
```

## C 接口

`include/obscuravm.h` 是唯一的契约，由 cbindgen 在构建时从实现生成（已入库便于审阅）。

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
if (obscuravm_deobf_plan(img, 0, &plan, &stats, &err) == OBSCURA_OK) {
    uint32_t need = 0;
    obscuravm_deobf_apply(plan, img, NULL, 0, &need, &err);   /* 先问长度 */
    uint8_t *buf = malloc(need);
    obscuravm_deobf_apply(plan, img, buf, need, &need, &err);
    fwrite(buf, 1, need, stdout);
    free(buf);
    obscuravm_plan_free(plan);
}
obscuravm_image_free(img);
```

## 文档

架构、ABI 规则、各阶段的对拍方式见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。

## 许可

GPL-3.0。
