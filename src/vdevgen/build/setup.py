"""One-time (and idempotent) environment setup — everything runs in Docker."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .. import dockerenv
from ..config import buildroot_src, paths, qemu_build, qemu_src, rootfs_build, settings
from . import kernel, qemu
from .ktree import FLAVORS, default


@dataclass
class Step:
    name: str
    done: Callable[[], bool]
    run: Callable[[Callable[[str], None]], bool]


def _fetch(name: str, url: str):
    def run(log):
        return dockerenv.script("fetch.sh", name, url, log=log).ok
    return run


def steps(arch: str = "x86_64") -> list[Step]:
    v = settings().versions
    p = paths()

    def image(log):
        dockerenv.build_image(log)
        return dockerenv.image_exists()

    def qemu_step(log):
        with qemu.lock():
            qemu.clear_devices()
            return qemu.build(log=log).ok

    def kernel_step(log):
        # both flavors: gen boots the device runs, fuzz (KASAN, KCOV) is indexed below
        with kernel.lock(arch):
            return all(kernel.build(arch, log=log, tree=default(arch, f)).ok for f in FLAVORS)

    def kernel_done() -> bool:
        return all(kernel.is_built(arch, default(arch, f)) for f in FLAVORS)

    def rootfs_step(log):
        return dockerenv.script("rootfs-build.sh", arch, p.to_container(buildroot_src()),
                                p.to_container(rootfs_build(arch)), log=log).ok

    def index_step(log):
        from ..analysis import kernel_index
        kernel_index.load_index(rebuild=True)
        return True

    def kcode_step(log):
        from ..fuzz import kscope
        kscope.ensure_index(arch, log=log)
        return True

    def kcode_done() -> bool:
        from ..fuzz import kscope
        return kscope.load_index(arch) is not None

    from ..analysis import kernel_index as ki
    return [
        Step("docker image", dockerenv.image_exists, image),
        Step(f"fetch qemu {v.qemu}", lambda: (qemu_src() / ".vdevgen-extracted").exists(), _fetch(f"qemu-{v.qemu}", v.qemu_url)),
        Step(f"fetch linux {v.linux}", lambda: (paths().src / f"linux-{v.linux}" / ".vdevgen-extracted").exists(),
             _fetch(f"linux-{v.linux}", v.linux_url)),
        Step(f"fetch buildroot {v.buildroot}", lambda: (buildroot_src() / ".vdevgen-extracted").exists(),
             _fetch(f"buildroot-{v.buildroot}", v.buildroot_url)),
        Step(f"build qemu {v.qemu}", lambda: (qemu_build() / "qemu-system-x86_64").exists(), qemu_step),
        Step(f"build linux {v.linux} ({arch})", kernel_done, kernel_step),
        Step(f"build rootfs ({arch})", lambda: (rootfs_build(arch) / "images" / "rootfs.cpio.gz").exists(), rootfs_step),
        Step("index kernel drivers", lambda: ki._cache_file().exists(), index_step),
        Step(f"index kernel code by subsystem ({arch}, fuzz coverage)", kcode_done, kcode_step),
    ]


def run_setup(arch: str = "x86_64", log: Callable[[str], None] = print, force: bool = False) -> bool:
    for st in steps(arch):
        if st.done() and not force:
            log(f"[ok]   {st.name}")
            continue
        log(f"[run]  {st.name}")
        if not st.run(log):
            log(f"[FAIL] {st.name}")
            return False
        log(f"[done] {st.name}")
    return True


def status(arch: str = "x86_64") -> list[tuple[str, bool]]:
    return [(s.name, s.done()) for s in steps(arch)]
