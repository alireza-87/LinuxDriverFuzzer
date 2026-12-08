"""Interactive sessions for a finished run: guest console, GDB, QEMU monitor.

The VM runs in a named builder container started with `docker run -it`; GDB
and the monitor are `docker exec -it` into the same container, so they reach
QEMU's gdbstub (tcp :1234) and monitor socket on the container's localhost.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .. import dockerenv
from ..build import kernel, ktree
from ..config import paths
from ..pipeline.models import RunRecord
from ..run.vm import ARCHES, GDB_PORT, MONITOR_SOCK, VMSpec, best_device


@dataclass
class Session:
    run_dir: Path
    container: str
    spec: VMSpec

    def console_argv(self) -> list[str]:
        return dockerenv.interactive_run_argv(self.spec.argv(), name=self.container,
                                              kvm=self.spec.kvm_usable(), env=self.spec.env())

    def gdb_argv(self) -> list[str]:
        p = paths()
        kb = ktree.for_run(self.run_dir, self.spec.arch).build
        cmds = [
            "gdb-multiarch", "-q",
            "-iex", "set auto-load safe-path /",
            "-ex", f"file {p.to_container(kb / 'vmlinux')}",
            "-ex", f"source {p.to_container(kb / 'vmlinux-gdb.py')}",
            "-ex", f"target remote :{GDB_PORT}",
        ]
        return dockerenv.interactive_exec_argv(self.container, cmds)

    def monitor_argv(self) -> list[str]:
        return dockerenv.interactive_exec_argv(self.container, ["socat", "-,raw,echo=0", f"UNIX-CONNECT:{MONITOR_SOCK}"])

    def running(self) -> bool:
        return dockerenv.container_running(self.container)

    def stop(self) -> None:
        dockerenv.stop_container(self.container)


def session_for_run(run_dir: Path, gdb: bool = True) -> Session:
    rec = RunRecord.load(run_dir)
    arch = rec.config.arch
    best = run_dir / "best"
    if not (best / "device_args.json").is_file():
        raise RuntimeError("this run has no bootable device yet (no iteration reached S2)")
    prof = ARCHES[arch]
    kimage = next((run_dir / "kernel").glob("*Image*"), None) or kernel.image(arch, ktree.for_run(run_dir, arch))
    # + the placeholder firmware the run added between iterations (runner.py)
    initrd = run_dir / "initrd-fw.img" if (run_dir / "initrd-fw.img").is_file() else run_dir / "initrd.img"
    spec = VMSpec(arch=arch, kernel=kimage, initrd=initrd,
                  qemu_bin=best / prof.qemu_binary,
                  module=rec.config.driver.module or module_of(run_dir),
                  mode="shell", device_args=best_device(best)[0], device_append=best_device(best)[1],
                  fuzz_trace=run_dir / "session-fuzz-trace.txt", gdb=gdb, monitor=True)
    name = "vdevgen-vm-" + rec.id[-40:].replace(".", "-").replace(":", "-")
    return Session(run_dir=run_dir, container=name, spec=spec)


def module_of(run_dir: Path) -> str | None:
    f = run_dir / "facts.json"
    if f.is_file():
        return json.loads(f.read_text()).get("module")
    return None
