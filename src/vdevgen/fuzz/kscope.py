"""Coverage scope: which code AFL gets feedback from.

A scope is a comma-separated list of items, any mix of

  driver          the run's driver module (the default scope)
  modules         every module loaded in the fuzz guest
  <module>        one module by name (btintel, bluetooth, ...)
  <directory>     a kernel source directory (net/core, net/mac80211,
                  net/bluetooth, fs/ext4, drivers/net, ...): its code built
                  into the kernel image and every module built from it;
                  a directory includes its subdirectories ("net" = all of net/)

Code built into the kernel image is indexed once per kernel build
(fuzz/kindex.py, cached next to vmlinux); modules are handled at their
runtime load addresses (fuzz/leaders.py, manager).
"""
from __future__ import annotations

import bisect
import json
from array import array
from dataclasses import dataclass, field
from pathlib import Path

from .. import dockerenv
from ..build.ktree import KernelTree, default
from ..config import paths

INDEX_VERSION = 2   # = fuzz/kindex.py VERSION


def index_dir(arch: str, tree: KernelTree | None = None) -> Path:
    return (tree or default(arch, "fuzz")).build / "vdevgen-kindex"


def load_index(arch: str, tree: KernelTree | None = None) -> dict | None:
    """the cached index, if it matches the current vmlinux (of `tree`, default
    the shared kernel; a run's tree: build.ktree.for_run)"""
    t = tree or default(arch, "fuzz")
    f = index_dir(arch, t) / "kindex.json"
    vm = t.build / "vmlinux"
    if not f.is_file() or not vm.is_file():
        return None
    idx = json.loads(f.read_text())
    st = vm.stat()
    if idx.get("version") != INDEX_VERSION or idx["vmlinux"] != {"size": st.st_size, "mtime": int(st.st_mtime)}:
        return None
    return idx


def ensure_index(arch: str, log=print, tree: KernelTree | None = None) -> dict:
    t = tree or default(arch, "fuzz")
    idx = load_index(arch, t)
    if idx is not None:
        return idx
    vm = t.build / "vmlinux"
    if not vm.is_file():
        raise RuntimeError(f"no {vm}: build the kernel first")
    log("indexing the kernel image by source directory (once per kernel build, ~2 min)")
    p = paths()
    r = dockerenv.run(["python3", f"{p.C_ROOT}/fuzz/kindex.py", p.to_container(t.build),
                       p.to_container(t.src), p.to_container(index_dir(arch, t))], timeout=3600)
    if not r.ok:
        raise RuntimeError("kernel index failed:\n" + r.output[-2000:])
    idx = load_index(arch, t)
    if idx is None:
        raise RuntimeError("kernel index: written but does not match vmlinux")
    return idx


def _under(d: str, item: str) -> bool:
    return bool(d) and (d == item or d.startswith(item + "/"))


def catalog(idx: dict, modules: list[str] | None = None) -> list[dict]:
    """Every source directory with code, and each of its parents:
    {"dir", "funcs" (built into the image), "modules" (built from it, among
    `modules` if given)}, sorted by directory."""
    dirs = idx["dirs"]
    nfun: dict[str, int] = {}
    for f in idx["funcs"]:
        d = dirs[f[3]]
        while d:
            nfun[d] = nfun.get(d, 0) + 1
            d = d.rpartition("/")[0]
    mods: dict[str, list[str]] = {}
    for m, d in idx["modules"].items():
        if modules is not None and m not in modules:
            continue
        while d:
            mods.setdefault(d, []).append(m)
            d = d.rpartition("/")[0]
    out = []
    for d in sorted(set(nfun) | set(mods)):
        out.append({"dir": d, "funcs": nfun.get(d, 0), "modules": sorted(mods.get(d, []))})
    return out


@dataclass
class Scope:
    text: str
    modules: list[str] = field(default_factory=list)       # named (or the driver): must be loaded
    dir_modules: list[str] = field(default_factory=list)   # built from a scope directory: if loaded
    all_modules: bool = False
    dirs: list[str] = field(default_factory=list)
    kernel_funcs: list[list] = field(default_factory=list)   # [addr, size, name, dir]

    @property
    def kernel(self) -> bool:
        return bool(self.kernel_funcs)


def resolve(text: str, driver: str, initrd_modules: list[str], idx: dict | None) -> Scope:
    """scope text -> what to cover; raises on an unknown item"""
    s = Scope(text=text)
    items = [i.strip().strip("/") for i in (text or "driver").split(",") if i.strip()]
    initrd = {m.replace("-", "_") for m in initrd_modules}
    known_dirs = set()
    if idx is not None:
        for e in catalog(idx):
            known_dirs.add(e["dir"])
    unknown = []
    for it in items:
        if it == "driver":
            s.modules.append(driver.replace("-", "_"))
        elif it == "modules":
            s.all_modules = True
        elif it in known_dirs:
            s.dirs.append(it)
            for m, d in (idx or {}).get("modules", {}).items():
                if _under(d, it) and m in initrd:
                    s.dir_modules.append(m)
        elif it.replace("-", "_") in initrd:
            s.modules.append(it.replace("-", "_"))
        else:
            unknown.append(it)
    if unknown:
        raise RuntimeError(f"coverage scope: {', '.join(unknown)} is neither a module in the initrd "
                           f"({', '.join(sorted(initrd))}) nor a kernel source directory with code")
    s.modules = sorted(set(s.modules))
    s.dir_modules = sorted(set(s.dir_modules) - set(s.modules))
    if s.dirs and idx is not None:
        dirs = idx["dirs"]
        lo = idx["text"]["lo"]
        s.kernel_funcs = [[lo + f[0], f[1], f[2], dirs[f[3]]] for f in idx["funcs"]
                          if any(_under(dirs[f[3]], it) for it in s.dirs)]
    return s


def write_kernel_tables(camp_dir: Path, arch: str, idx: dict, scope: Scope,
                        tree: KernelTree | None = None) -> int:
    """kranges.txt (instrumented ranges), kleaders.bin (u64 candidate block
    starts) and kernel-scope.json for the plugin and the manager; returns the
    number of block starts"""
    lo = idx["text"]["lo"]
    lead = array("I")
    lead.frombytes((index_dir(arch, tree) / "kleaders.bin").read_bytes())
    ranges: list[list[int]] = []
    starts: list[int] = []
    for a, size, _, _ in sorted(scope.kernel_funcs):
        if ranges and a <= ranges[-1][1]:
            ranges[-1][1] = max(ranges[-1][1], a + size)
        else:
            ranges.append([a, a + size])
        i = bisect.bisect_left(lead, a - lo)
        j = bisect.bisect_left(lead, a + size - lo)
        starts.extend(lo + x for x in lead[i:j])
    starts = sorted(set(starts))
    (camp_dir / "kranges.txt").write_text("".join(f"{a:#x} {b:#x}\n" for a, b in ranges))
    (camp_dir / "kleaders.bin").write_bytes(array("Q", starts).tobytes())
    (camp_dir / "kernel-scope.json").write_text(json.dumps({
        "dirs": scope.dirs, "text": idx["text"], "funcs": scope.kernel_funcs, "leaders": len(starts)}))
    return len(starts)


def kernel_text_sha1(kimage: Path, tree: KernelTree | None = None) -> str:
    """SHA-1 of .text of a kernel image (bzImage), to check it against the index"""
    p = paths()
    src = p.to_container((tree or default("x86_64", "fuzz")).src)
    cmd = (f"t=$(mktemp -d); bash {src}/scripts/extract-vmlinux {p.to_container(kimage)} > $t/v 2>/dev/null && "
           f"objcopy -O binary --only-section=.text $t/v $t/t && sha1sum $t/t | cut -c1-40; rm -rf $t")
    r = dockerenv.run(["bash", "-c", cmd], timeout=600)
    out = r.output.strip().splitlines()
    return out[-1].strip() if r.ok and out else ""


def map_size(blocks: int) -> int:
    """AFL map size for this many blocks: few hash collisions, power of two"""
    n = 1 << 16
    while n < 4 * blocks and n < (1 << 24):
        n <<= 1
    return n
