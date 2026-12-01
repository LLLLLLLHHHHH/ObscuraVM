# ObscuraVM

An ARM64 deobfuscation engine that turns flattened, shredded control flow back into
something readable.

Rust core + C ABI + per-language SDKs. The target is a **hardened AArch64 ELF**
(common on Android): destroyed section headers, flattened control flow, functions split
into relocated fragments.

[中文](README.md)

## What it does

| Strategy | Effect |
| --- | --- |
| `deobf` | Rewrites indirect branches `br xN` into direct jumps `b target`, restoring control flow |
| `unsplit` | Moves the split function slices back into a contiguous layout so disassemblers can see whole functions again |
| `dispatch` | Recognises jump-table dispatchers and recovers the dispatch site → target set edges |

The first two produce a **new file**; the input is never modified. `dispatch` is analysis
only — a single `br` may have N targets, which cannot be rewritten into one jump.

## Install

```bash
pip install obscuravm
```

The wheel bundles the prebuilt native library, so **no Rust and no compiler** are needed.

| Platform | Status |
| --- | --- |
| Windows x86_64 | ✅ |
| Linux x86_64 | ✅ (glibc ≥ 2.34) |
| macOS | build locally, see [Build from source](#build-from-source) |

## Quick start

```python
import obscuravm

with obscuravm.open("target.so") as img:
    print(img.entry, img.segments, img.bss)

    patched = obscuravm.deobf(img)      # in place: BR → B
    rebuilt = obscuravm.unsplit(img)    # block relocation

open("target.deobf.so", "wb").write(patched.data)
open("target.new.so", "wb").write(rebuilt.data)
```

The command line is equivalent:

```bash
obscuravm deobf   target.so -o target.deobf.so
obscuravm unsplit target.so -o target.new.so
```

## Check whether it applies to your sample

Before patching anything, look at two things:

```bash
obscuravm triage   target.so    # what container is this? is the content encrypted?
obscuravm diagnose target.so    # how many branches resolved, and why the rest did not
```

`triage` (real output):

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

An encrypted custom container looks like this — `verdict` tells you the static pipeline
cannot run:

```
container   : custom
size        : 28736
entropy     : 7.993
verdict     : custom-container
```

`diagnose` breaks down the unresolved sites:

```
br sites    : 815
resolved    : 0 (0.0%)
unresolved  : 815
stops       :
  value_unknown        815
```

That means the targets of those 815 branches are not statically determinable — the
values are simply not in the binary. It is **not** a missing instruction in the engine.
For that case, dump the memory instead (next section).

## Control-flow reconstruction (jump tables)

Flattening dispatchers often compute the next block through a table:

```text
adrp  x9, table        ; table base
add   x9, x9, #0x2fc
cmp   w8, #0xb         ; index bound
ldrsw x11, [x9, x8]    ; entry
adr   x10, .+8
add   x10, x10, x11
br    x10              ; one of 12 possible targets
```

`dispatch` turns that back into an edge set:

```bash
obscuravm dispatch target.so
```

```
br sites    : 4220
dispatches  : 169   (multi-target; single-target is handled by deobf)
targets     : 10872   avg 64.3 per dispatch
  site=0x53ae8 table=0x21f20 relative width=4 bound=9 targets=2
```

Both spellings are supported (index inside the load, or folded into the base),
with absolute and relative entries. The table length comes from `cmp idx, #imm`;
without a guard it stops at the first entry that is not a valid instruction address.

Only **word-sized (4/8 byte) and width-aligned** tables are accepted — that constraint
filters out byte reads in code that merely look like tables. Under-report rather than
over-report.

`--json` emits structured output for IDA / Ghidra scripts.

## When it will not help

- **Targets that depend on runtime data**: `xN` in `br xN` comes from a function
  argument, the thread pointer, or a table lookup. The engine **refuses explicitly**
  instead of guessing — a wrong guess writes a wrong branch, which is worse than a miss.
- **The file is ciphertext**: packers decrypt `.text` at runtime. Dump the memory first
  (next section).
- **String/constant encryption**: this engine restores control flow only.

## Memory images (packers)

Decrypted code exists only in memory. Dump that region, give its original address, and
everything else works the same:

```bash
obscuravm scan dump.bin --base 0x7f00000000
```

```python
img = obscuravm.open("dump.bin", base=0x7f00000000)
```

This maps the whole file read+execute. **When the dump mixes in data regions you must
use a regions file**, otherwise data that looks like `BR` is taken as code and the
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

## Commands

```bash
obscuravm triage   target.so                  # container / entropy / ELF facts
obscuravm info     target.so                  # segments / entry / BSS / relocations
obscuravm scan     target.so --policy recall  # prologues / tail edges / classification
obscuravm diagnose target.so [--deep]         # why sites stay unresolved
obscuravm dispatch target.so [--json]         # jump-table dispatchers and their targets
obscuravm deobf    target.so -o out.so [--deep]
obscuravm unsplit  target.so -o new.so
```

Note the two counts differ: `scan` counts **tail edges** (several slices of one function
may point at the same place), while `diagnose` / `deobf` count **confirmed indirect
branch sites**, which is the denominator for resolution. On the same sample you will
typically see "tail edges 11,844 / branch sites 5,489".

`--deep` retries unresolved sites with a larger search budget: a small coverage gain at
roughly 5x the runtime. Check `diagnose` first — if the reason is `value_unknown`, a
bigger budget will not recover them.

## Build from source

Rust 1.75+ and Python 3.11+.

```bash
python scripts/build_wheel.py     # build native lib → pack into wheel → dist/*.whl
pip install dist/*.whl
```

On Linux there is also `scripts/build_linux_wheel.sh`, which tags the wheel with the
`manylinux_*` level the `.so` actually requires and verifies the symbol versions.

For tests only:

```bash
cargo build --release
cd sdk/python && pip install -e .
```

On Windows, if the default toolchain is GNU:

```powershell
$env:RUSTUP_TOOLCHAIN = 'stable-x86_64-pc-windows-msvc'
```

## C interface

`include/obscuravm.h` is the single contract, generated from the implementation by
cbindgen at build time (committed so it can be reviewed directly).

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
    obscuravm_deobf_apply(plan, img, NULL, 0, &need, &err);   /* ask for the size */
    uint8_t *buf = malloc(need);
    obscuravm_deobf_apply(plan, img, buf, need, &need, &err);
    fwrite(buf, 1, need, stdout);
    free(buf);
    obscuravm_plan_free(plan);
}
obscuravm_image_free(img);
```

## Documentation

Architecture, ABI rules and how each stage is verified: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## License

GPL-3.0.
