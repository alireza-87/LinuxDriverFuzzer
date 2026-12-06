"""The shared Linux build tree (per arch): driver config, modules, initrd."""
from __future__ import annotations

import shutil
from pathlib import Path

from filelock import FileLock

from .. import dockerenv
from ..config import linux_build, linux_src, paths, rootfs_build
from ..run.vm import ARCHES


def lock(arch: str) -> FileLock:
    paths().build.mkdir(parents=True, exist_ok=True)
    return FileLock(str(paths().build / f"linux-{arch}.lock"))


def is_built(arch: str) -> bool:
    return (linux_build(arch) / "kernelrelease").is_file()


def release(arch: str) -> str:
    return (linux_build(arch) / "kernelrelease").read_text().strip()


def image(arch: str) -> Path:
    return linux_build(arch) / ARCHES[arch].kernel_image


def vmlinux(arch: str) -> Path:
    return linux_build(arch) / "vmlinux"


def kconfig_deps(arch: str, symbols: list[str]) -> tuple[list[tuple[str, str]], list[str]]:
    """Symbols that must be enabled first so `symbols` can be =m (e.g. BT for a
    Bluetooth driver), and dependency problems that cannot be fixed by enabling."""
    from ..analysis.kconfig import Kconfig, read_config
    cfg_path = linux_build(arch) / ".config"
    if not symbols or not cfg_path.is_file():
        return [], []
    srcarch = {"x86_64": "x86", "aarch64": "arm64", "arm64": "arm64"}.get(arch, arch)
    kc = Kconfig(linux_src(), srcarch)
    return kc.resolve([s.removeprefix("CONFIG_") for s in symbols], read_config(cfg_path))


def build(arch: str, symbols: list[str] | None = None, log=None) -> dockerenv.ExecResult:
    """Incremental build; `symbols` are Kconfig symbols to enable as =m. Their
    Kconfig dependencies are enabled too (passed as DEP:SYM=y|m)."""
    p = paths()
    deps, problems = kconfig_deps(arch, symbols or [])
    if log:
        for sym, v in deps:
            log(f"[vdevgen] Kconfig dependency: CONFIG_{sym}={v}")
        for pr in problems:
            log(f"[vdevgen] Kconfig: {pr}")
    return dockerenv.script(
        "kernel-build.sh", arch, p.to_container(linux_src()), p.to_container(linux_build(arch)),
        *[f"DEP:{k}={v}" for k, v in deps], *(symbols or []), log=log,
    )


def build_external(arch: str, project: Path, dest: Path, log=None) -> tuple[dockerenv.ExecResult, list[Path]]:
    """Build an out-of-tree driver project against the tree. The project is
    copied to `dest` first (Kbuild writes into the module directory)."""
    if dest.exists():
        shutil.rmtree(dest)
    if project.is_file():
        dest.mkdir(parents=True)
        shutil.copy2(project, dest / project.name)
        (dest / "Kbuild").write_text(f"obj-m := {project.stem}.o\n")
    else:
        shutil.copytree(project, dest, ignore=shutil.ignore_patterns(
            "*.o", "*.ko", "*.mod*", ".*.cmd", "Module.symvers", "modules.order", ".git"))
    p = paths()
    r = dockerenv.script("module-build.sh", arch, p.to_container(linux_build(arch)),
                         p.to_container(dest), log=log)
    kos = sorted(dest.rglob("*.ko")) if r.ok else []
    return r, kos


def make_initrd(arch: str, out: Path, extra_kos: list[Path] | None = None, log=None) -> dockerenv.ExecResult:
    p = paths()
    base = rootfs_build(arch) / "images" / "rootfs.cpio.gz"
    out.parent.mkdir(parents=True, exist_ok=True)
    return dockerenv.script(
        "mkinitrd.sh", p.to_container(base), p.to_container(linux_build(arch)),
        p.to_container(paths().agent), p.to_container(out),
        *[p.to_container(k) for k in (extra_kos or [])], log=log,
    )
