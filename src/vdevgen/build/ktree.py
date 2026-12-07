"""Which Linux tree a run uses.

By default every run shares one kernel: work/src/linux-<version> built in
work/build/linux-<version>-<arch>. A custom driver can bring its own kernel
source tree (a vendor or distro kernel, another version): that tree is copied
to work/src/linux-custom/<label> (the user's tree is never written to), cleaned,
and built out-of-tree in work/build/linux-custom/<label>-<arch>, starting from
the tree's own .config when it has one (the config its modules were built
against) plus the vdevgen fragments. The run records its tree in
<run>/kernel/tree.json so fuzzing, consoles and coverage use the same one.

Every tree is built in two flavors from the same source copy:
  gen    device generation: no bug detectors (config/kernel/gen.config); a
         driver's own bugs must not fail the device. Build dir: <build>-gen
  fuzz   the fuzz campaign: KASAN, KCOV... (config/kernel/fuzz.config).
         Build dir: <build> (runs made before the split used this one)"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from ..config import linux_build, linux_src, paths, settings

# build output a configured/built tree carries; `make mrproper` removes the rest
_RSYNC_EXCLUDES = ("*.o", "*.ko", "*.a", ".*.cmd", "*.mod", "*.mod.c", "modules.order", "Module.symvers",
                   "/vmlinux*", "/System.map", "/.config", "/.config.old", "/include/generated/",
                   "/include/config/", "/arch/*/include/generated/", ".git/")


@dataclass(frozen=True)
class KernelTree:
    src: Path                 # source tree used for the build (and driver headers)
    build: Path               # O= build directory
    label: str
    origin: str = ""          # custom: the user's tree it was copied from
    flavor: str = "fuzz"      # gen | fuzz (see above)

    @property
    def custom(self) -> bool:
        return bool(self.origin)

    @property
    def base_build(self) -> Path:
        """the fuzz flavor's build dir (the gen one is its "-gen" sibling)"""
        return self.build.with_name(self.build.name.removesuffix("-gen")) if self.flavor == "gen" else self.build

    def as_flavor(self, flavor: str) -> "KernelTree":
        if flavor not in FLAVORS:
            raise ValueError(f"kernel flavor: {flavor}")
        b = self.base_build
        return replace(self, build=b.with_name(b.name + "-gen") if flavor == "gen" else b, flavor=flavor)

    def to_json(self) -> str:
        return json.dumps({k: str(v) for k, v in asdict(self).items()}, indent=2)


FLAVORS = ("gen", "fuzz")


def default(arch: str, flavor: str = "gen") -> KernelTree:
    return KernelTree(linux_src(), linux_build(arch), f"linux-{settings().versions.linux}").as_flavor(flavor)


def source_version(src: Path) -> str:
    """VERSION.PATCHLEVEL.SUBLEVEL[EXTRAVERSION] of a kernel source tree"""
    if not (src / "Makefile").is_file():
        raise ValueError(f"{src}: not a Linux source tree (no Makefile)")
    mk = (src / "Makefile").read_text(errors="replace")
    v = {k: (re.search(rf"^{k}[ \t]*=[ \t]*(\S*)", mk, re.M) or [None, ""])[1]
         for k in ("VERSION", "PATCHLEVEL", "SUBLEVEL", "EXTRAVERSION")}
    if not v["VERSION"]:
        raise ValueError(f"{src}: not a Linux source tree (no VERSION in its Makefile)")
    return f"{v['VERSION']}.{v['PATCHLEVEL']}.{v['SUBLEVEL']}{v['EXTRAVERSION']}"


def custom(user_src: Path | str, arch: str, flavor: str = "gen") -> KernelTree:
    user = Path(user_src).expanduser().resolve()
    ver = source_version(user)
    h = hashlib.sha1(str(user).encode()).hexdigest()[:8]
    label = f"{re.sub(r'[^A-Za-z0-9._-]+', '-', user.name)}-{ver}-{h}"
    p = paths()
    return KernelTree(p.src / "linux-custom" / label, p.build / "linux-custom" / f"{label}-{arch}", label,
                      str(user)).as_flavor(flavor)


def for_spec(driver_spec, arch: str) -> KernelTree:
    ks = getattr(driver_spec, "kernel_src", None)
    return custom(ks, arch) if ks else default(arch)


def for_run(run_dir: Path, arch: str) -> KernelTree:
    f = run_dir / "kernel" / "tree.json"
    if f.is_file():
        d = json.loads(f.read_text())
        # no flavor recorded: a run made before the split, on the (KASAN) fuzz build
        return KernelTree(Path(d["src"]), Path(d["build"]), d["label"], d.get("origin", ""),
                          d.get("flavor", "fuzz"))
    return default(arch, "fuzz")


def sync(tree: KernelTree, log=print) -> None:
    """Copy the user's tree into tree.src (incremental), clean the copy for an
    O= build, and keep tree.build/base.config = the tree's own .config."""
    from .. import dockerenv
    user = Path(tree.origin)
    tree.src.mkdir(parents=True, exist_ok=True)
    log(f"[vdevgen] copying kernel tree {user} -> {tree.src}")
    cmd = ["rsync", "-a", "--delete", *[f"--exclude={e}" for e in _RSYNC_EXCLUDES], f"{user}/", f"{tree.src}/"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"copying the kernel tree failed: {r.stderr.strip()[-400:]}")
    # a configured or built tree leaves generated files and host tools that
    # the copy must not keep (an O= build needs a clean source)
    if any((user / n).exists() for n in (".config", "include/config", "include/generated", "scripts/basic/fixdep")):
        dockerenv.run(["make", "-C", paths().to_container(tree.src), "mrproper"], log=log)
    # both flavors start from the tree's own .config
    cfg = user / ".config"
    for build in (tree.as_flavor(f).build for f in FLAVORS):
        build.mkdir(parents=True, exist_ok=True)
        base = build / "base.config"
        if cfg.is_file():
            if not base.is_file() or base.read_bytes() != cfg.read_bytes():
                shutil.copy2(cfg, base)
                if (build / ".config").is_file():
                    log(f"[vdevgen] the tree's .config changed: regenerating {build.name}'s config from it")
                    (build / ".config").unlink()
        elif base.is_file():
            base.unlink()


# ------------------------------------------------- syscall numbering clashes
# The guest user space (Buildroot glibc, busybox, pciutils...) is built for
# current Linux and uses current syscalls (faccessat2, close_range...),
# falling back when the kernel answers ENOSYS. A custom kernel that gave
# such a number to its own syscall (vendor hooks) would run that hook
# instead, with unrelated arguments. These numbers are found here and the
# guest makes them return ENOSYS to its own programs (rootfs/agent/enosys.c),
# so user space falls back as on any older kernel; the kernel is unchanged.

def syscall_table(src: Path, arch: str) -> dict[int, str]:
    """number -> name of the native (64-bit) syscalls of a source tree"""
    srcarch = {"x86_64": "x86", "aarch64": "arm64", "arm64": "arm64"}.get(arch, arch)
    tbls = [src / "arch" / srcarch / "entry" / "syscalls" / "syscall_64.tbl",
            src / "arch" / srcarch / "kernel" / "syscalls" / "syscall_64.tbl",
            src / "scripts" / "syscall.tbl"]
    for tbl in tbls:
        if tbl.is_file():
            out: dict[int, str] = {}
            for line in tbl.read_text(errors="replace").splitlines():
                f = line.split("#", 1)[0].split()
                if len(f) >= 3 and f[0].isdigit() and f[1] in ("common", "64"):
                    out[int(f[0])] = f[2]
            return out
    hdr = src / "include" / "uapi" / "asm-generic" / "unistd.h"   # arm64 before 6.11
    if hdr.is_file():
        return {int(n): name for name, n in
                re.findall(r"^#define __NR(?:3264)?_(\w+)\s+(\d+)\s*$", hdr.read_text(errors="replace"), re.M)
                if name not in ("syscalls", "arch_specific_syscall")}
    return {}


def syscall_clashes(tree: KernelTree, arch: str) -> list[tuple[int, str, str]]:
    """(number, this tree's syscall, current Linux's syscall) for numbers the
    tree uses for a different syscall than current Linux"""
    if not tree.custom:
        return []
    mine, ref = syscall_table(tree.src, arch), syscall_table(default(arch).src, arch)
    return sorted((n, mine[n], ref[n]) for n in mine.keys() & ref.keys() if mine[n] != ref[n])
