# obscuravm (Python)

Python SDK for the **ObscuraVM** ARM64 deobfuscation engine.
Native core is bundled in the wheel — no compiler needed.

```bash
pip install obscuravm
```

```python
import obscuravm

with obscuravm.open("target.so") as img:
    patched = obscuravm.deobf(img)      # in-place BR → B patching
    rebuilt = obscuravm.unsplit(img)    # block relocation into a new segment

open("target.out.so", "wb").write(patched.data)
open("target.new.so", "wb").write(rebuilt.data)
```

Also provides the `obscuravm` command:

```bash
obscuravm info target.so
obscuravm scan target.so --policy recall
obscuravm deobf target.so -o out.so [--deep]
obscuravm unsplit target.so -o new.so
```

Targets are hardened AArch64 ELF files whose section headers have been destroyed;
all structural facts are read from the program headers.

Full documentation, ABI and design notes: <https://github.com/LLLLLLLHHHHH/ObscuraVM>

License: GPL-3.0.
