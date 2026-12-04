#!/usr/bin/env python3
"""用 unicorn 为求值器生成差分测试向量。

从样本 .so 的可执行段采样真实指令，只保留"数据处理类"（写通用寄存器、不碰内存、
非控制流、非 FP/SIMD），给随机输入寄存器与 NZCV，单步执行，记录输出寄存器与标志位。

产物 JSON 行：{w, in:{x..,nzcv}, out:{x..,nzcv}}，交给 Rust 测试对拍。
Rust 侧只要求：凡本引擎给出具体值的寄存器/标志位，必须与此处一致；给未知可以放过。

用法：
  python gen_diff_vectors.py <lib.so> <out.jsonl> [--trials N] [--limit M]
依赖：unicorn、capstone（dev39 的 D:\\Tools\\emulation\\venv 已装）。
"""
import json
import random
import sys

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN, UcError
from unicorn.arm64_const import (
    UC_ARM64_REG_X0, UC_ARM64_REG_X29, UC_ARM64_REG_X30,
    UC_ARM64_REG_NZCV, UC_ARM64_REG_PC, UC_ARM64_REG_SP,
)
import capstone

CODE = 0x40000000          # 指令所在页
STACK = 0x7F000000         # 无关内存，避免和指令页冲突
# X0..X28 在枚举里连续，但 X29/X30 另有枚举值（= FP/LR），不能用 X0+i。
X = [UC_ARM64_REG_X0 + i for i in range(29)] + [UC_ARM64_REG_X29, UC_ARM64_REG_X30]


def regs_written(cs, w):
    """capstone 报告的被写寄存器集合（用于比较时只看这些）。返回 x 下标集合，含 'nzcv'。"""
    data = w.to_bytes(4, "little")
    insn = next(cs.disasm(data, CODE), None)
    if insn is None:
        return None, None, None
    _, regs_write = insn.regs_access()
    names = {insn.reg_name(r) for r in regs_write}
    xs = set()
    for n in list(names):
        if n is None:
            continue
        if n in ("w" + str(i) for i in range(31)):
            xs.add(int(n[1:]))
        elif n in ("x" + str(i) for i in range(31)):
            xs.add(int(n[1:]))
    touches_flags = "nzcv" in names
    return insn, xs, touches_flags


def is_candidate(insn):
    """只要数据处理类：有寄存器写、不访存、不跳转、不碰 FP/SIMD/sp/pc。"""
    g = set(insn.groups)
    # capstone arm64 group ids: branch_relative(6), call(2), ret(3), jump(1) 等；用助记符更稳
    m = insn.mnemonic
    bad_prefix = ("b", "cb", "tb", "ret", "br", "blr", "bl", "svc", "hvc", "smc",
                  "ld", "st", "prfm", "cas", "swp", "dmb", "dsb", "isb", "msr", "mrs",
                  "f", "s", "u", "mov i", "dup", "ins", "tbl", "ext", "zip", "uzip")
    # 允许的助记符白名单更干净
    allow = ("add", "adds", "sub", "subs", "and", "ands", "orr", "orn", "eor", "eon",
             "bic", "bics", "mov", "movz", "movn", "movk", "mvn", "lsl", "lsr", "asr",
             "ror", "lslv", "lsrv", "asrv", "rorv", "ubfm", "sbfm", "bfm", "ubfx",
             "sbfx", "ubfiz", "sbfiz", "bfi", "bfxil", "ubfx", "extr", "csel", "csinc",
             "csinv", "csneg", "cinc", "cinv", "cneg", "cset", "csetm", "ccmp", "ccmn",
             "madd", "msub", "mul", "mneg", "sxtw", "sxtb", "sxth", "uxtb", "uxth",
             "lsl", "asr", "neg", "negs", "ngc", "cmp", "cmn", "tst", "extr")
    if m not in allow:
        return False
    # 操作数里不能有内存、浮点/向量寄存器
    for op in insn.operands:
        if op.type == capstone.arm64.ARM64_OP_MEM:
            return False
    txt = insn.op_str
    if any(tok in txt for tok in ("sp", "[", "d", "q", "v", "s", "h")):
        # 'sp' 或向量/浮点寄存器出现：跳过（sp 作为 XZR 之外的语义本引擎单测已覆盖）
        # 但 'sxtw'/'lsl' 里的字母不该误伤——只在寄存器 token 边界判断
        toks = txt.replace(",", " ").split()
        for t in toks:
            if t in ("sp", "wsp") or (t and t[0] in "dqvsh" and t[1:].isdigit()):
                return False
    return True


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    lib, out = sys.argv[1], sys.argv[2]
    trials = int(sys.argv[sys.argv.index("--trials") + 1]) if "--trials" in sys.argv else 4
    limit = int(sys.argv[sys.argv.index("--limit") + 1]) if "--limit" in sys.argv else 4000
    rnd = random.Random(0xB17B00)

    # 读 .so 的可执行字节：直接按 ELF program header 取第一个 RX 段
    data = open(lib, "rb").read()
    import struct
    phoff = struct.unpack_from("<Q", data, 0x20)[0]
    phentsize = struct.unpack_from("<H", data, 0x36)[0]
    phnum = struct.unpack_from("<H", data, 0x38)[0]
    words = []
    for i in range(phnum):
        base = phoff + i * phentsize
        p_type, p_flags = struct.unpack_from("<II", data, base)
        p_off, p_vaddr = struct.unpack_from("<QQ", data, base + 8)
        p_filesz = struct.unpack_from("<Q", data, base + 32)[0]
        if p_type == 1 and (p_flags & 1):
            seg = data[p_off:p_off + p_filesz]
            for o in range(0, len(seg) - 3, 4):
                words.append(int.from_bytes(seg[o:o + 4], "little"))
            break

    cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    cs.detail = True

    # 去重后采样
    seen = set()
    picked = []
    rnd.shuffle(words)
    for w in words:
        if w in seen:
            continue
        seen.add(w)
        insn, xs, _ = regs_written(cs, w)
        if insn is None or not xs:
            continue
        if not is_candidate(insn):
            continue
        picked.append((w, insn))
        if len(picked) >= limit:
            break

    fout = open(out, "w")
    n = 0
    for w, insn in picked:
        _, xs, flags = regs_written(cs, w)
        for _ in range(trials):
            inp = {i: rnd.getrandbits(64) for i in range(31)}
            nzcv = rnd.getrandbits(4) << 28
            try:
                uc = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
                uc.mem_map(CODE, 0x1000)
                uc.mem_write(CODE, w.to_bytes(4, "little"))
                for i in range(31):
                    uc.reg_write(X[i], inp[i])
                uc.reg_write(UC_ARM64_REG_NZCV, nzcv)
                uc.reg_write(UC_ARM64_REG_SP, STACK)
                uc.emu_start(CODE, CODE + 4, count=1)
                outregs = {i: uc.reg_read(X[i]) for i in range(31)}
                outnzcv = uc.reg_read(UC_ARM64_REG_NZCV) & 0xF0000000
            except UcError:
                continue
            rec = {
                "w": w,
                "asm": f"{insn.mnemonic} {insn.op_str}",
                "in": {"x": [inp[i] for i in range(31)], "nzcv": nzcv},
                "out": {
                    "x": [outregs[i] for i in range(31)],
                    "nzcv": outnzcv,
                    "wrote": sorted(xs),
                    "flags": bool(flags),
                },
            }
            fout.write(json.dumps(rec) + "\n")
            n += 1
    fout.close()
    print(f"{len(picked)} distinct insns, {n} vectors -> {out}")


if __name__ == "__main__":
    main()
