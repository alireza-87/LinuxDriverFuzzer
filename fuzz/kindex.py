#!/usr/bin/env python3
"""Index of the kernel image's code by source directory (subsystem).

Coverage can include any kernel subsystem, built in or a module: the user
picks source directories (net/core, net/mac80211, net/bluetooth, fs/ext4, ...).
Modules are handled by leaders.py at their runtime load addresses; this
indexes the code built into the kernel image (vmlinux), which -- booted with
nokaslr -- runs at its link addresses:

  * every function of the image's .text with its source directory (from the
    DWARF line table: the file of the function's outermost frame at its first
    instruction),
  * the static basic-block leaders of all of .text (function starts, branch
    targets, the instruction after every branch/call/return/trap), as in
    leaders.py,
  * each module's source directory (modules.order),
  * the SHA-1 of .text, so a campaign can check that its kernel is this one.

    kindex.py <kernel-build-dir> <kernel-src-dir> <out-dir>   (builder container)

Writes <out-dir>/kindex.json and <out-dir>/kleaders.bin (sorted u32 offsets
from the start of .text).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from array import array
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from leaders import BRANCH, PREFIX, TARGET  # noqa: E402

INSN = re.compile(r"^\s*([0-9a-f]+):\s+(\S.*)$")
VERSION = 2


def text_section(vmlinux: Path) -> tuple[int, int]:
    txt = subprocess.run(["readelf", "-SW", str(vmlinux)], capture_output=True, text=True, check=True).stdout
    for line in txt.splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+\.text\s+\S+\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)", line)
        if m:
            return int(m.group(1), 16), int(m.group(2), 16)
    raise SystemExit("no .text section in vmlinux")


def text_sha1(vmlinux: Path) -> str:
    with tempfile.NamedTemporaryFile() as t:
        subprocess.run(["objcopy", "-O", "binary", "--only-section=.text", str(vmlinux), t.name], check=True)
        h = hashlib.sha1()
        with open(t.name, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()


def functions(vmlinux: Path, lo: int, hi: int) -> tuple[list[tuple[int, int, str]], int]:
    """(address, size, name) of the functions in .text, sorted, one per
    address (not the __pfx_ padding before each); and the address of _stext"""
    out = {}
    stext = 0
    p = subprocess.run(["nm", "-S", "--defined-only", str(vmlinux)], capture_output=True, text=True, check=True)
    for line in p.stdout.splitlines():
        f = line.split()
        if len(f) >= 3 and f[-1] == "_stext":
            stext = int(f[0], 16)
        if len(f) != 4 or f[2] not in "tTwW":
            continue
        a, size = int(f[0], 16), int(f[1], 16)
        if lo <= a < hi and size and a not in out and not f[3].startswith("__pfx_"):
            out[a] = (a, size, f[3])
    return sorted(out.values()), stext


def source_dirs(vmlinux: Path, addrs: list[int], srcroot: str) -> list[str]:
    """source directory of each address (outermost inline frame), relative
    to the kernel tree; '' when unknown"""
    p = subprocess.Popen(["addr2line", "-a", "-i", "-e", str(vmlinux)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    out, _ = p.communicate("".join(f"{a:x}\n" for a in addrs))
    files: list[str] = []
    cur = None
    for line in out.splitlines():
        if line.startswith("0x"):
            if cur is not None:
                files.append(cur)
            cur = ""
        else:
            cur = line.rsplit(":", 1)[0]         # the last frame printed is the outermost
    if cur is not None:
        files.append(cur)
    dirs = []
    root = srcroot.rstrip("/") + "/"
    for f in files:
        if f.startswith(root):
            f = f[len(root):]
        elif "/" in f and not f.startswith(("/", "?")):
            pass                                  # already relative to the tree
        else:
            m = re.search(r"/linux-[^/]+/(.*)$", f)
            f = m.group(1) if m else ""
        dirs.append(os.path.dirname(os.path.normpath(f)) if f and f != "??" else "")
    if len(dirs) != len(addrs):
        raise SystemExit(f"addr2line: {len(dirs)} answers for {len(addrs)} addresses")
    return dirs


def leaders(vmlinux: Path, lo: int, hi: int, funcs: list[tuple[int, int, str]]) -> array:
    """static leaders of .text as offsets from lo"""
    lead = {a - lo for a, _, _ in funcs}
    starts = bytearray((hi - lo + 7) // 8)       # instruction starts (bitmap)
    targets: list[int] = []
    p = subprocess.Popen(["objdump", "-d", "-w", "--no-show-raw-insn", "-j", ".text", str(vmlinux)],
                         stdout=subprocess.PIPE, text=True, bufsize=1 << 20)
    after_branch = False
    for line in p.stdout:
        m = INSN.match(line)
        if not m:
            continue
        a = int(m.group(1), 16)
        if not lo <= a < hi:
            continue
        off = a - lo
        starts[off >> 3] |= 1 << (off & 7)
        if after_branch:
            lead.add(off)
            after_branch = False
        toks = m.group(2).split("\t")[0].split()
        while toks and toks[0] in PREFIX:
            toks.pop(0)
        if not toks or not BRANCH.match(toks[0]):
            continue
        after_branch = True
        t = TARGET.match(" ".join(toks[1:]))
        if t and not toks[0].startswith("ret"):
            targets.append(int(t.group(1), 16))
    p.wait()
    for t in targets:
        if lo <= t < hi:
            lead.add(t - lo)
    out = array("I", sorted(x for x in lead if starts[x >> 3] & (1 << (x & 7))))
    return out


def module_dirs(build: Path) -> dict[str, str]:
    out = {}
    order = build / "modules.order"
    if order.is_file():
        for line in order.read_text().splitlines():
            line = line.strip()
            if line.endswith((".o", ".ko")):
                out[Path(line).stem.replace("-", "_")] = os.path.dirname(line)
    return out


def main() -> int:
    build, srcroot, out = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
    vmlinux = build / "vmlinux"
    out.mkdir(parents=True, exist_ok=True)
    lo, size = text_section(vmlinux)
    hi = lo + size
    funcs, stext = functions(vmlinux, lo, hi)
    dirs = source_dirs(vmlinux, [a for a, _, _ in funcs], srcroot)
    dir_list = sorted(set(dirs))
    dir_idx = {d: i for i, d in enumerate(dir_list)}
    lead = leaders(vmlinux, lo, hi, funcs)
    (out / "kleaders.bin").write_bytes(lead.tobytes())
    st = vmlinux.stat()
    index = {
        "version": VERSION,
        "vmlinux": {"size": st.st_size, "mtime": int(st.st_mtime)},
        "text": {"lo": lo, "size": size, "sha1": text_sha1(vmlinux), "stext": stext},
        "dirs": dir_list,
        "funcs": [[a - lo, s, n, dir_idx[d]] for (a, s, n), d in zip(funcs, dirs)],
        "modules": module_dirs(build),
        "leaders": len(lead),
    }
    (out / "kindex.json").write_text(json.dumps(index))
    known = sum(1 for d in dirs if d)
    print(f"kindex: {len(funcs)} functions ({known} with a source directory) in {len(dir_list)} "
          f"directories, {len(lead)} block leaders -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
