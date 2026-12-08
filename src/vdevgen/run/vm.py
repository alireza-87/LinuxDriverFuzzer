"""QEMU command lines for verify runs and interactive sessions."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .. import dockerenv
from ..config import paths, qemu_build, settings

GDB_PORT = 1234
MONITOR_SOCK = "/tmp/vdevgen-monitor.sock"


@dataclass(frozen=True)
class ArchProfile:
    name: str
    qemu_binary: str
    machine: str
    console: str
    kernel_image: str  # relative to the kernel build dir
    cpu_kvm: str = "host"
    cpu_tcg: str = "max"


ARCHES: dict[str, ArchProfile] = {
    "x86_64": ArchProfile("x86_64", "qemu-system-x86_64", "q35", "ttyS0",
                          "arch/x86/boot/bzImage"),
    "arm64": ArchProfile("arm64", "qemu-system-aarch64", "virt,gic-version=max", "ttyAMA0",
                         "arch/arm64/boot/Image"),
}


@dataclass
class VMSpec:
    arch: str
    kernel: Path            # host paths; translated for the container
    initrd: Path
    qemu_bin: Path | None = None   # None: use the shared build tree binary
    module: str | None = None
    mode: str = "verify"            # verify | shell | fuzz
    device_args: list[str] = field(default_factory=list)
    device_append: str = ""            # kernel parameters the device needs (bus.kernel_args)
    memory: str = "1G"
    smp: int = 2
    settle_s: int = 2
    exercise_s: int = 3
    fuzz_trace: Path | None = None
    fuzz_input: Path | None = None     # bytes the fuzz points consume (device-side fuzzing)
    fuzz_mode: str = "payload"         # payload | all (also protocol/STRUCT points)
    gdb: bool = False
    monitor: bool = False
    extra_append: str = ""

    @property
    def profile(self) -> ArchProfile:
        return ARCHES[self.arch]

    def kvm_usable(self) -> bool:
        import platform
        host = {"x86_64": "x86_64", "aarch64": "arm64"}.get(platform.machine())
        return dockerenv.kvm_available() and host == self.arch

    def append(self) -> str:
        parts = [f"console={self.profile.console}", "nokaslr", "panic=-1", "kasan_multi_shot",
                 f"vdevgen.mode={self.mode}", f"vdevgen.settle={self.settle_s}",
                 f"vdevgen.exercise={self.exercise_s}"]
        if self.mode == "verify":
            parts.append("quiet")
        if self.module:
            parts.append(f"vdevgen.module={self.module}")
        if self.device_append:
            parts.append(self.device_append)
        if self.extra_append:
            parts.append(self.extra_append)
        return " ".join(parts)

    def argv(self, accel: str | None = None) -> list[str]:
        """accel: None = KVM when usable, else "kvm" or "tcg" (fuzzing needs
        TCG: the coverage plugin instruments translated code)."""
        p = paths()
        prof = self.profile
        qemu = (p.to_container(self.qemu_bin) if self.qemu_bin
                else p.to_container(qemu_build() / prof.qemu_binary))
        kvm = self.kvm_usable() if accel is None else accel == "kvm"
        argv = [
            qemu,
            "-machine", prof.machine,
            "-accel", "kvm" if kvm else "tcg",
            "-cpu", prof.cpu_kvm if kvm else prof.cpu_tcg,
            "-m", self.memory, "-smp", str(self.smp),
            "-nodefaults", "-display", "none", "-no-reboot",
            # firmware: the build's data bundle (links into the source pc-bios);
            # needed when the binary is a per-run copy outside the build tree
            "-L", p.to_container(qemu_build() / "qemu-bundle" / "usr" / "local" / "share" / "qemu"),
            "-kernel", p.to_container(self.kernel),
            "-initrd", p.to_container(self.initrd),
            "-append", self.append(),
            "-chardev", "stdio,id=con,signal=off",
            "-serial", "chardev:con",
        ]
        if self.gdb:
            argv += ["-gdb", f"tcp::{GDB_PORT}"]
        if self.monitor:
            argv += ["-monitor", f"unix:{MONITOR_SOCK},server=on,wait=off"]
        argv += self.device_args
        return argv

    def env(self) -> dict[str, str]:
        e = {}
        if self.fuzz_trace:
            e["VDEVGEN_FUZZ_TRACE"] = paths().to_container(self.fuzz_trace)
        if self.fuzz_input:
            e["VDEVGEN_FUZZ_INPUT"] = paths().to_container(self.fuzz_input)
            e["VDEVGEN_FUZZ_MODE"] = self.fuzz_mode
        return e


def run_verify(spec: VMSpec, timeout: float | None = None, log=None) -> dockerenv.ExecResult:
    timeout = timeout or settings().run.vm_timeout_s
    return dockerenv.run(spec.argv(), env=spec.env(), kvm=spec.kvm_usable(), timeout=timeout, log=log)


def crash_signal(r: dockerenv.ExecResult) -> str:
    """the signal QEMU died of ("SIGSEGV"), or "" for a normal exit/timeout"""
    import signal
    if r.timed_out:
        return ""
    code = r.exit_code
    signo = code - 128 if 128 < code < 160 else -code if -40 < code < 0 and code != -9 else 0
    if not signo:
        return ""
    try:
        return signal.Signals(signo).name
    except ValueError:
        return f"signal {signo}"


def crash_backtrace(spec: VMSpec, timeout: float = 90) -> str:
    """Run the same VM under gdb once and return the backtrace of the crash
    ("" if it did not crash again). QEMU is built with -g, so the frames name
    the device's source lines."""
    argv = spec.argv()
    gdb = ["gdb", "-q", "-batch", "-nx",
           "-ex", "set pagination off", "-ex", "set print frame-arguments none",
           "-ex", "handle SIGUSR1 SIGUSR2 SIGPIPE SIGALRM nostop noprint pass",
           "-ex", "run", "-ex", "bt 30", "--args", *argv]
    r = dockerenv.run(gdb, env=spec.env(), kvm=spec.kvm_usable(), timeout=timeout)
    out = r.output
    m = re.search(r"(?:Program|Thread \d+ \"[^\"]*\") (?:received|terminated with) signal (\w+).*", out)
    if not m:
        return ""
    frames = [l for l in out[m.start():].splitlines() if re.match(r"#\d+\s", l)]
    return "\n".join([m.group(0), *frames])[:4000]


def device_properties(qemu_bin: Path | None, arch: str, type_name: str) -> str:
    """`-device <type>,help` output (lists properties such as netdev=)."""
    p = paths()
    prof = ARCHES[arch]
    qemu = (p.to_container(qemu_bin) if qemu_bin
            else p.to_container(qemu_build() / prof.qemu_binary))
    r = dockerenv.run([qemu, "-machine", prof.machine.split(",")[0], "-device", f"{type_name},help"], timeout=60)
    return r.output


def best_device(best: Path) -> tuple[list[str], str]:
    """(QEMU device arguments, kernel parameters) a run's best device boots with"""
    import json
    args = json.loads((best / "device_args.json").read_text())
    f = best / "device_append.txt"
    return args, (f.read_text().strip() if f.is_file() else "")
