#!/usr/bin/env python3
"""Static basic-block leaders of the kernel modules in an initrd.

The coverage plugin must not identify a block by the guest address where a
TCG translation block starts: TCG does not always start blocks at the same
place for the same code (with -icount a block is cut where the instruction
budget runs out, I/O recompiles, kicks), and a mid-block start would be a
one-off id (AFL sees "new coverage" that never reproduces); a leader reached
by fallthrough could also sit inside a larger translation block one run and
start one the next. The plugin therefore counts a block each time execution
passes one of the *leaders* computed here from the module binary (one
callback per leader instruction, wherever TCG cut its blocks).

Leaders of a code section: function symbols, targets of direct jumps, and the
instruction after every control transfer (jump, call, return, trap). Offsets
are relative to the section; the guest reports each module section's load
address at runtime (/sys/module/<m>/sections/<s>) and the manager adds them.

    leaders.py <initrd> <out.json>      (runs in the builder container)

Output: {"release": ..., "modules": {mod: {section: {"size": n,
         "leaders": [off...], "funcs": [[off, name]...]}}}}
Module names use underscores, like /sys/module.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

BRANCH = re.compile(r"^(j[a-z]+|loop[a-z]*|call[a-z]*|ret[a-z]*|iret[a-z]*|sysret[a-z]*|ud2|ud1|int3|int|hlt)$")
PREFIX = {"bnd", "notrack", "cs", "ds", "es", "ss", "lock", "rep", "repz", "repe", "repnz", "repne", "data16", "addr32"}
INSN = re.compile(r"^\s*([0-9a-f]+):\s+(.*)$")
TARGET = re.compile(r"^([0-9a-f]+)\s+<")


def gzip_members(data: bytes):
    off = 0
    while off < len(data):
        if data[off:off + 2] != b"\x1f\x8b":
            break
        o = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = o.decompress(data[off:])
        yield out
        off += len(data) - off - len(o.unused_data)


def newc_files(blob: bytes):
    i = 0
    while i + 110 <= len(blob):
        if blob[i:i + 6] not in (b"070701", b"070702"):
            i += 4
            continue
        h = blob[i:i + 110]
        mode, fsz, nsz = int(h[14:22], 16), int(h[54:62], 16), int(h[94:102], 16)
        name = blob[i + 110:i + 110 + nsz - 1].decode("utf-8", "replace")
        j = (i + 110 + nsz + 3) & ~3
        if (mode & 0o170000) == 0o100000:
            yield name, blob[j:j + fsz]
        i = (j + fsz + 3) & ~3


def extract_kos(initrd: Path, dest: Path) -> tuple[str, list[Path]]:
    """All .ko files of the initrd (later archives win, like the kernel)."""
    files: dict[str, bytes] = {}
    for member in gzip_members(initrd.read_bytes()):
        for name, data in newc_files(member):
            if name.endswith(".ko"):
                files[name] = data
    release = ""
    out = []
    for name, data in sorted(files.items()):
        m = re.search(r"lib/modules/([^/]+)/", name)
        release = release or (m.group(1) if m else "")
        p = dest / Path(name).name
        p.write_bytes(data)
        out.append(p)
    return release, out


def code_sections(ko: Path) -> dict[str, tuple[int, int]]:
    """name -> (index, size) of executable sections"""
    out = {}
    txt = subprocess.run(["readelf", "-SW", str(ko)], capture_output=True, text=True).stdout
    for line in txt.splitlines():
        m = re.match(r"\s*\[\s*(\d+)\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+\S+\s+(\S*)", line)
        if m and "X" in m.group(7) and m.group(3) == "PROGBITS":
            out[m.group(2)] = (int(m.group(1)), int(m.group(6), 16))
    return out


def functions(ko: Path, sections: dict[str, tuple[int, int]]) -> dict[str, list[tuple[int, str]]]:
    by_index = {idx: name for name, (idx, _) in sections.items()}
    out: dict[str, list[tuple[int, str]]] = {name: [] for name in sections}
    txt = subprocess.run(["readelf", "-sW", str(ko)], capture_output=True, text=True).stdout
    for line in txt.splitlines():
        f = line.split()
        if len(f) < 8 or not f[0].rstrip(":").isdigit():
            continue
        value, typ, ndx, name = f[1], f[3], f[6], f[7]
        if typ not in ("FUNC", "NOTYPE") or not ndx.isdigit() or int(ndx) not in by_index or name.startswith("$"):
            continue
        out[by_index[int(ndx)]].append((int(value, 16), name))
    for v in out.values():
        v.sort()
    return out


def section_leaders(ko: Path, section: str, size: int, funcs: list[tuple[int, str]]) -> list[int]:
    leaders = {off for off, _ in funcs if off < size}
    leaders.add(0)
    txt = subprocess.run(["objdump", "-d", "-w", "--no-show-raw-insn", "-j", section, str(ko)],
                         capture_output=True, text=True).stdout
    insns: list[tuple[int, str, str]] = []
    for line in txt.splitlines():
        m = INSN.match(line)
        if not m:
            continue
        body = m.group(2).split("\t")[0].strip() if "\t" in m.group(2) else m.group(2).strip()
        toks = body.split()
        while toks and toks[0] in PREFIX:
            toks.pop(0)
        if not toks:
            continue
        insns.append((int(m.group(1), 16), toks[0], " ".join(toks[1:])))
    for k, (off, mnem, ops) in enumerate(insns):
        if not BRANCH.match(mnem):
            continue
        if k + 1 < len(insns):
            leaders.add(insns[k + 1][0])            # fallthrough / return address
        t = TARGET.match(ops)
        if t and not mnem.startswith("ret"):
            target = int(t.group(1), 16)
            if target < size:
                leaders.add(target)
    starts = {off for off, _, _ in insns}
    # keep only real instruction boundaries (relocated targets can point anywhere)
    return sorted(x for x in leaders if x in starts or x == 0)


def main() -> int:
    initrd, out = Path(sys.argv[1]), Path(sys.argv[2])
    with tempfile.TemporaryDirectory() as tmp:
        release, kos = extract_kos(initrd, Path(tmp))
        mods = {}
        for ko in kos:
            secs = code_sections(ko)
            funcs = functions(ko, secs)
            entry = {}
            for sec, (_, size) in secs.items():
                if size == 0:
                    continue
                entry[sec] = {"size": size, "leaders": section_leaders(ko, sec, size, funcs[sec]),
                              "funcs": funcs[sec]}
            mods[ko.stem.replace("-", "_")] = entry
    out.write_text(json.dumps({"release": release, "modules": mods}))
    n = sum(len(s["leaders"]) for m in mods.values() for s in m.values())
    print(f"leaders: {len(mods)} modules, {n} block leaders -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
