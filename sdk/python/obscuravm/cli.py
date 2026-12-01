"""命令行入口。

三条子命令对应管线的三个阶段，输出都稳定、可截取：

    obscuravm info  <elf>            结构：段表、入口、BSS、重定位数
    obscuravm scan  <elf>            扫描：序言 / 尾跳 / 调用目标 / 分类计数
    obscuravm deobf <elf> -o <out>   就地补丁并写出新镜像
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

import obscuravm


def _cmd_dispatch(args: argparse.Namespace) -> int:
    """控制流重建：识别跳转表派发并列出还原出的目标。"""
    with _open(args) as img:
        rep = obscuravm.dispatch(img)
    print(f"br sites    : {rep.sites}")
    conf, unver = rep.confirmed, rep.unverified
    print(f"dispatches  : {rep.dispatches}   (multi-target; single-target is handled by deobf)")
    print(f"  confirmed : {len(conf):<4} {sum(len(d.targets) for d in conf)} edges   (bounded by cmp guard)")
    print(f"  unverified: {len(unver):<4} {sum(len(d.targets) for d in unver)} edges   (no guard, stopped at safety cap)")

    if args.json:
        import json

        print(json.dumps([d.__dict__ for d in rep.items], ensure_ascii=False, indent=2))
        return 0
    for d in rep.items[: args.limit]:
        mark = "?" if d.truncated else " "
        print(
            f" {mark}site={d.site:#x} table={d.table:#x} {d.kind:<8} width={d.width} "
            f"bound={d.bound} targets={len(d.targets)}"
        )
        print("     " + " ".join(f"{t:#x}" for t in d.targets[:8]) + (" ..." if len(d.targets) > 8 else ""))
    return 0


def _cmd_diagnose(args: argparse.Namespace) -> int:
    with _open(args) as img:
        d = obscuravm.diagnose(img, deep=args.deep)
    rate = d.resolved / d.sites * 100 if d.sites else 0.0
    print(f"br sites    : {d.sites}")
    print(f"resolved    : {d.resolved} ({rate:.1f}%)")
    print(f"unresolved  : {d.unresolved}")
    print("stops       :")
    for k, v in d.stops.items():
        if v:
            print(f"  {k:<20} {v}")
    print("causes      :")
    for k, v in d.causes.items():
        if v:
            print(f"  {k:<16} {v}")
    print("br values   :")
    for k, v in d.values.items():
        if v:
            print(f"  {k:<20} {v}")
    return 0


def _open(args: argparse.Namespace):
    """按参数选择打开方式：区间文件 > 扁平基址 > 普通 ELF。"""
    if getattr(args, "regions", None):
        return obscuravm.open_dump(args.path, args.regions)
    return obscuravm.open(args.path, base=getattr(args, "base", None))


def _cmd_triage(args: argparse.Namespace) -> int:
    t = obscuravm.triage(args.path)
    print(f"container   : {t.container}")
    print(f"size        : {t.size}")
    print(f"entropy     : {t.entropy:.3f}")
    print(f"verdict     : {t.verdict}")
    if t.container == "elf":
        print(f"segments    : {t.segments}")
        print(f"exec bytes  : {t.exec_bytes}")
        print(f"relocations : {t.relocations}")
        print(f"section hdr : {'ok' if t.section_headers_ok else 'broken'}")
    return 0


def _cmd_info(args: argparse.Namespace) -> int:
    with _open(args) as img:
        print(f"file        : {args.path}")
        print(f"size        : {img.size}")
        print(f"machine     : {img.machine}")
        print(f"entry       : 0x{img.entry:x}")
        print(f"relocations : {img.relocation_count}")
        bss = img.bss
        print(f"bss         : {f'0x{bss[0]:x}..0x{bss[1]:x}' if bss else '-'}")
        print("segments:")
        for seg in img.segments:
            perms = ("r" if seg.flags & 4 else "-") + ("w" if seg.writable else "-") + (
                "x" if seg.executable else "-"
            )
            print(
                f"  {seg.kind:<8} 0x{seg.vaddr:08x} off=0x{seg.offset:08x} "
                f"filesz={seg.filesz} memsz={seg.memsz} {perms}"
            )
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    with _open(args) as img:
        with obscuravm.scan(img, policy=args.policy) as scan:
            c = scan.counts
            print(f"policy      : {args.policy}")
            print(f"tail edges  : {c.tail_edges}")
            print(f"prologues   : {c.prologues}")
            print(f"call targets: {c.call_targets}")
            print(f"slices      : {c.fragments}")
            print(f"shared tails: {c.shared}")
            print(f"candidates  : {c.candidates}")
    return 0


def _cmd_deobf(args: argparse.Namespace) -> int:
    with _open(args) as img:
        result = obscuravm.deobf(img, policy=args.policy, deep=args.deep)
    out = Path(args.output)
    out.write_bytes(result.data)
    digest = hashlib.sha256(result.data).hexdigest()
    s = result.stats
    print(f"br sites    : {s.br_sites}")
    print(f"resolved    : {s.resolved}")
    print(f"patched     : {s.patched}")
    print(f"refused     : {s.refused}")
    print(f"output      : {out} ({len(result.data)} bytes)")
    print(f"sha256      : {digest}")
    return 0


def _cmd_unsplit(args: argparse.Namespace) -> int:
    with _open(args) as img:
        result = obscuravm.unsplit(img, policy=args.policy)
    out = Path(args.output)
    out.write_bytes(result.data)
    digest = hashlib.sha256(result.data).hexdigest()
    s = result.stats
    print(f"candidates  : {s.candidates}")
    print(f"built       : {s.built}")
    print(f"skipped     : small={s.skipped_small} plt={s.skipped_plt} failed={s.failed}")
    print(f"cave        : 0x{s.cave_vaddr:x} size=0x{s.cave_size:x}")
    print(f"patched     : {s.patched_entries}")
    print(f"output      : {out} ({len(result.data)} bytes)")
    print(f"sha256      : {digest}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="obscuravm", description=__doc__)
    parser.add_argument("--version", action="version", version=f"obscuravm {obscuravm.__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_triage = sub.add_parser("triage", help="判断容器类型与内容是否加密")
    p_triage.add_argument("path")
    p_triage.set_defaults(func=_cmd_triage)

    p_info = sub.add_parser("info", help="打印镜像结构")
    p_info.add_argument("path")
    p_info.add_argument('--base', type=lambda s: int(s, 0), default=None, help='扁平内存 dump 的基址')
    p_info.add_argument('--regions', default=None, help='区间描述文件（每块地址与权限）')
    p_info.set_defaults(func=_cmd_info)

    p_scan = sub.add_parser("scan", help="扫描并分类")
    p_scan.add_argument("path")
    p_scan.add_argument('--base', type=lambda s: int(s, 0), default=None, help='扁平内存 dump 的基址')
    p_scan.add_argument('--regions', default=None, help='区间描述文件（每块地址与权限）')
    p_scan.add_argument("--policy", choices=["precise", "recall"], default="precise")
    p_scan.set_defaults(func=_cmd_scan)

    p_deobf = sub.add_parser("deobf", help="就地补丁并写出新镜像")
    p_deobf.add_argument("path")
    p_deobf.add_argument('--base', type=lambda s: int(s, 0), default=None, help='扁平内存 dump 的基址')
    p_deobf.add_argument('--regions', default=None, help='区间描述文件（每块地址与权限）')
    p_deobf.add_argument("-o", "--output", required=True)
    p_deobf.add_argument("--policy", choices=["precise", "recall"], default="precise")
    p_deobf.add_argument("--deep", action="store_true", help="对未解出站点用更大预算重试（慢约 5 倍）")
    p_deobf.set_defaults(func=_cmd_deobf)

    p_disp = sub.add_parser("dispatch", help="控制流重建：跳转表派发与目标集合")
    p_disp.add_argument("path")
    p_disp.add_argument("--base", type=lambda s: int(s, 0), default=None, help="扁平内存 dump 的基址")
    p_disp.add_argument("--regions", default=None, help="区间描述文件（每块地址与权限）")
    p_disp.add_argument("--json", action="store_true", help="输出 JSON")
    p_disp.add_argument("--limit", type=int, default=20, help="最多列出多少处")
    p_disp.set_defaults(func=_cmd_dispatch)

    p_diag = sub.add_parser("diagnose", help="统计未解站点的成因")
    p_diag.add_argument("path")
    p_diag.add_argument("--base", type=lambda s: int(s, 0), default=None, help="扁平内存 dump 的基址")
    p_diag.add_argument("--regions", default=None, help="区间描述文件（每块地址与权限）")
    p_diag.add_argument("--deep", action="store_true", help="用更大预算重试（慢约 5 倍）")
    p_diag.set_defaults(func=_cmd_diagnose)

    p_unsplit = sub.add_parser("unsplit", help="搬块重建并写出新镜像")
    p_unsplit.add_argument("path")
    p_unsplit.add_argument('--base', type=lambda s: int(s, 0), default=None, help='扁平内存 dump 的基址')
    p_unsplit.add_argument('--regions', default=None, help='区间描述文件（每块地址与权限）')
    p_unsplit.add_argument("-o", "--output", required=True)
    p_unsplit.add_argument("--policy", choices=["precise", "recall"], default="precise")
    p_unsplit.set_defaults(func=_cmd_unsplit)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (obscuravm.Refusal, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
