"""Linux build trees (per arch): the shared one, or a custom driver's own
(build/ktree.py): driver config, modules, initrd."""
from __future__ import annotations

import shutil
from pathlib import Path

from filelock import FileLock

from .. import dockerenv
from ..config import paths, rootfs_build
from ..run.vm import ARCHES
from .ktree import KernelTree, default


def _t(arch: str, tree: KernelTree | None) -> KernelTree:
    return tree or default(arch)


def lock(arch: str, tree: KernelTree | None = None) -> FileLock:
    t = _t(arch, tree)
    d = paths().build if not t.custom else t.build.parent
    d.mkdir(parents=True, exist_ok=True)
    # one lock per tree, both flavors: they share the source copy
    return FileLock(str(d / (f"linux-{arch}.lock" if not t.custom else f"{t.base_build.name}.lock")))


def is_built(arch: str, tree: KernelTree | None = None) -> bool:
    return (_t(arch, tree).build / "kernelrelease").is_file()


def release(arch: str, tree: KernelTree | None = None) -> str:
    return (_t(arch, tree).build / "kernelrelease").read_text().strip()


def image(arch: str, tree: KernelTree | None = None) -> Path:
    return _t(arch, tree).build / ARCHES[arch].kernel_image


def vmlinux(arch: str, tree: KernelTree | None = None) -> Path:
    return _t(arch, tree).build / "vmlinux"


def kconfig_deps(arch: str, symbols: list[str], tree: KernelTree | None = None) -> tuple[list[tuple[str, str]], list[str]]:
    """Symbols that must be enabled first so `symbols` can be =m (e.g. BT for a
    Bluetooth driver), and dependency problems that cannot be fixed by enabling."""
    from ..analysis.kconfig import Kconfig, read_config
    t = _t(arch, tree)
    cfg_path = t.build / ".config"
    if not symbols or not cfg_path.is_file():
        return [], []
    srcarch = {"x86_64": "x86", "aarch64": "arm64", "arm64": "arm64"}.get(arch, arch)
    kc = Kconfig(t.src, srcarch)
    return kc.resolve([s.removeprefix("CONFIG_") for s in symbols], read_config(cfg_path))


def build(arch: str, symbols: list[str] | None = None, log=None,
          tree: KernelTree | None = None) -> dockerenv.ExecResult:
    """Incremental build; `symbols` are Kconfig symbols to enable as =m. Their
    Kconfig dependencies are enabled too (passed as DEP:SYM=y|m)."""
    p = paths()
    t = _t(arch, tree)
    if symbols and not (t.build / ".config").is_file():
        # a new build dir: create its config (and build it) first, so the
        # symbols' Kconfig dependencies can be resolved against it
        if log:
            log(f"[vdevgen] first build of the {t.flavor} kernel ({t.build.name}); this takes a while")
        r = dockerenv.script("kernel-build.sh", arch, p.to_container(t.src), p.to_container(t.build),
                             f"FLAVOR={t.flavor}", log=log)
        if not r.ok:
            return r
    deps, problems = kconfig_deps(arch, symbols or [], t)
    if log:
        for sym, v in deps:
            log(f"[vdevgen] Kconfig dependency: CONFIG_{sym}={v}")
        for pr in problems:
            log(f"[vdevgen] Kconfig: {pr}")
    return dockerenv.script(
        "kernel-build.sh", arch, p.to_container(t.src), p.to_container(t.build), f"FLAVOR={t.flavor}",
        *[f"DEP:{k}={v}" for k, v in deps], *(symbols or []), log=log,
    )


def build_external(arch: str, project: Path, dest: Path, log=None,
                   tree: KernelTree | None = None, module: str | None = None,
                   sources: list[Path] | None = None) -> tuple[dockerenv.ExecResult, list[Path]]:
    """Build an out-of-tree driver project against the tree. The project is
    copied to `dest` first (Kbuild writes into the module directory). Kbuild
    first (`make -C <build> M=<copy> modules`); if that fails, the project's
    own Makefile with the usual kernel-dir variables pointed at the tree."""
    t = _t(arch, tree)
    if dest.exists():
        shutil.rmtree(dest)
    if project.is_file():
        dest.mkdir(parents=True)
        shutil.copy2(project, dest / project.name)
        (dest / "Kbuild").write_text(f"obj-m := {project.stem}.o\n")
    else:
        shutil.copytree(project, dest, ignore=shutil.ignore_patterns(
            "*.o", "*.ko", "*.mod*", ".*.cmd", "Module.symvers", "modules.order", ".git"))
        if module and sources and not any((dest / n).is_file() for n in ("Kbuild", "Makefile", "GNUmakefile")):
            # a folder with just the sources: write the Kbuild (sources may be in subfolders)
            objs = [str(f.relative_to(project).with_suffix(".o")) for f in sources]
            kb = f"obj-m := {module}.o\n"
            if objs != [f"{module}.o"]:
                kb += f"{module}-y := {' '.join(objs)}\n"
            (dest / "Kbuild").write_text(kb)
    p = paths()
    r = dockerenv.script("module-build.sh", arch, p.to_container(t.build),
                         p.to_container(dest), p.to_container(t.src), log=log)
    kos = sorted(dest.rglob("*.ko")) if r.ok else []
    return r, kos


def modroot(arch: str, tree: KernelTree | None = None) -> Path:
    """the tree's installed modules (lib/modules/<release>/...)"""
    return _t(arch, tree).build / "modroot"


def make_initrd(arch: str, out: Path, extra_kos: list[Path] | None = None, log=None,
                tree: KernelTree | None = None, enosys: list[int] | None = None,
                firmware: Path | None = None) -> dockerenv.ExecResult:
    """`enosys`: syscall numbers the guest's user space must get ENOSYS for
    (build.ktree.syscall_clashes)"""
    p = paths()
    base = rootfs_build(arch) / "images" / "rootfs.cpio.gz"
    out.parent.mkdir(parents=True, exist_ok=True)
    return dockerenv.script(
        "mkinitrd.sh", p.to_container(base), p.to_container(_t(arch, tree).build),
        p.to_container(paths().agent), p.to_container(out),
        *([f"ENOSYS={','.join(map(str, enosys))}"] if enosys else []),
        *([f"FIRMWARE={p.to_container(firmware)}"] if firmware else []),
        *[p.to_container(k) for k in (extra_kos or [])], log=log,
    )
