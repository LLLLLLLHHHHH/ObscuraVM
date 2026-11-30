# ObscuraVM

An ARM64 deobfuscation engine. **Rust core + C ABI + per-language SDKs.**

[中文](README.md)

Target: hardened AArch64 ELF files whose section headers have been destroyed —
all structural facts are taken from the program headers only.

## Two strategies

| Strategy | What it does | Fits |
| --- | --- | --- |
| `deobf` | Resolves indirect branch targets and rewrites `BR` into `B` **in place** | Control-flow flattening dispatchers |
| `unsplit` | **Relocates** split function slices into a new segment and rebuilds a linear layout | Function slicing / shared tails |

They are independent and can be used separately.

## Status

| Capability | Result |
| --- | --- |
| ELF structure (segments / relocations / BSS) | Matches an independent baseline |
| Instruction decoding | Word-for-word identical over the whole corpus |
| Scan and classification | **Set-identical** to the reference implementation |
| Indirect-branch resolution | 3,570 with `--deep`, **100% of shared targets hit, zero wrong** |
| In-place patching | End-to-end usable; patches match the reference one by one |
| Block relocation | Output is **byte-identical** to the reference |

## Capability boundary

92 indirect branches have targets that depend on runtime data (function arguments,
thread pointer, table lookups). They cannot be determined statically, so the engine
**refuses explicitly** instead of guessing: those `BR` stay untouched and each one is
reported with a reason.

Guessing a value would "recover" all 92, but a wrong guess writes a wrong branch —
a missed site is safer than a wrong one. The audit method and reproduction commands
are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Install

```bash
pip install obscuravm
```

The wheel bundles the prebuilt native library, so **no Rust and no compiler** are needed.

> PyPI carries **Windows** and **Linux (x86_64)** wheels; the Linux one links the native
> library statically against musl, so it does not depend on the host glibc. macOS needs a
> local build (`python scripts/build_wheel.py`). Per-platform wheels can also be produced
> by `.github/workflows/wheels.yml` on the matching runners.

```python
import obscuravm
```

Installing also provides the `obscuravm` command (see below).

## Build from source (development)

Rust 1.75+ and Python 3.11+.

```bash
python scripts/build_wheel.py     # build native lib → pack into wheel → dist/*.whl
pip install dist/*.whl
```

The script runs `cargo build --release`, copies the native library into the package,
and produces a platform-tagged wheel (`py3-none-win_amd64` and friends) so end users
never need a toolchain.

For local testing only:

```bash
cargo build --release
cd sdk/python && pip install -e .
```

On Windows, if the default toolchain is GNU:

```powershell
$env:RUSTUP_TOOLCHAIN = 'stable-x86_64-pc-windows-msvc'
```

`include/obscuravm.h` is the C contract. cbindgen regenerates it from the
implementation on every build; it is committed so the ABI can be reviewed directly.

## Command line

```bash
obscuravm info    target.so                    # segments / entry / BSS / relocations
obscuravm scan    target.so --policy recall    # prologues / tail edges / classification
obscuravm deobf   target.so -o target.out.so   # in-place patching
obscuravm unsplit target.so -o target.new.so   # block relocation
obscuravm diagnose target.so                   # why sites stay unresolved
```

On a new sample, **run `diagnose` first**:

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

It answers "is this an engine gap, or are these values simply not in the binary".

`deobf --deep` retries unresolved sites with a larger budget: coverage goes from
98.4% to 99.3% at roughly 5x the runtime (34 s → 194 s for a 3 MB library).

## Memory images (packers)

Packers decrypt `.text` at runtime, so the static file holds ciphertext. Dump the
decrypted memory and pass its original address:

```bash
obscuravm scan dump.bin --base 0x7f00000000
```

```python
img = obscuravm.open("dump.bin", base=0x7f00000000)
```

The whole file is mapped R|X. **When the dump mixes in data regions you must use a
regions file**, otherwise data that looks like `BR` is counted as code and the
numbers will not match:

```bash
obscuravm scan dump.bin --regions mem.regions
```

```python
img = obscuravm.open_dump("dump.bin", "mem.regions")
```

Each line is `offset vaddr size flags` (hex, `#` comments):

```text
# offset  vaddr           size    flags
0x0       0x7f00000000    0x1000  rx
0x1000    0x7f00001000    0x800   rw
```

## Python usage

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

The SDK locates the shared library via `OBSCURAVM_LIB` or `target/release/`,
and raises `ImportError` when it cannot find one.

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
obscuravm_deobf_apply(plan, img, NULL, 0, &need, &err);   /* ask for the size first */
uint8_t *buf = malloc(need);
obscuravm_deobf_apply(plan, img, buf, need, &need, &err);

obscuravm_plan_free(plan);
obscuravm_image_free(img);
free(buf);
```

ABI rules, error model, layout and layering: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## License

GPL-3.0.
