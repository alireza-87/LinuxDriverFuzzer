"""Device-side fuzzing campaigns (AFL++ through the generated device).

A campaign belongs to a run whose best device reached S6 (or at least boots
and binds). Nothing here is driver specific: the generated device already
routes every hardware->driver value through named fuzz points, the coverage
plugin records edges between the static basic blocks of the in-scope modules
(by default the driver module only; `scope="modules"` takes every loaded
module), in every guest context, and the guest agent keeps whatever
interfaces the driver exposes busy (or keeps the guest quiet for drivers
whose devices push data on their own).

Layout: runs/<run>/fuzz/<name>/
    campaign.json   configuration (read by fuzz/manager.py in the container)
    initrd.img      run initrd + current rootfs + current agent
    seeds/          recorded realistic device data (normal-mode boot)
    leaders.json    static block leaders of the initrd's modules (fuzz/leaders.py)
    out/            afl-fuzz output (queue/, crashes/, fuzzer_stats)
    blocks.bin, edges.bin, calib-mask.json   coverage tables (manager)
    vm-crashes/     guest crash logs + the testcase in flight
    status.json     manager status, manager.log, vm.log
"""
from __future__ import annotations

import re
import json
import time
from dataclasses import dataclass
from pathlib import Path

from .. import dockerenv
from . import kscope
from ..build import kernel, ktree, qemu
from ..config import paths, qemu_src, rootfs_build
from ..pipeline.models import RunRecord
from ..pipeline.prompting import type_names
from ..run.vm import ARCHES, VMSpec, best_device, run_verify

FUZZ_BUILD = "build/fuzz"            # under work/: plugin + shim (shared)

# Guest-virtual ranges the coverage plugin instruments: the kernel module
# area, i.e. the driver under test and the modules it depends on.
MODULE_RANGES = {
    "x86_64": "0xffffffffa0000000-0xffffffffff000000",
}

# cmdline: any kernel bug panics; -no-reboot turns the panic into a QEMU exit
# Subsystems whose devices deliver data on their own (RX): the guest agent's
# background exercise loop only adds load and noise there. Elsewhere (e.g.
# bluetooth, hwmon, iio, tty) data typically answers host requests, so the
# loop must keep issuing them. Measured (same campaign build, 5 min AFL):
# r6040 (net) 63 execs/s / 51% stability without the loop, 2.4 / 30% with it.
PUSH_SUBSYSTEMS = {"net", "can"}


def exercise_default(subsystems: list[str]) -> bool:
    return not subsystems or not set(subsystems) <= PUSH_SUBSYSTEMS


ICOUNT = "shift=2,sleep=off"        # 4 ns of guest time per instruction

FUZZ_APPEND = "oops=panic panic_on_warn=1 kasan.fault=panic softlockup_panic=1 hung_task_panic=1 loglevel=4"


@dataclass
class Campaign:
    run_dir: Path
    name: str

    @property
    def dir(self) -> Path:
        return self.run_dir / "fuzz" / self.name

    @property
    def container(self) -> str:
        rid = self.run_dir.name[-30:]
        return f"vdevgen-fuzz-{rid}-{self.name}".replace(".", "-").replace(":", "-")[:120]

    def config(self) -> dict:
        return json.loads((self.dir / "campaign.json").read_text())

    def run_argv(self, headless: bool = False) -> list[str]:
        """`docker run -it` for fuzz-run.sh: afl-fuzz's UI in this terminal."""
        p = paths()
        cmd = ["bash", f"{p.C_ROOT}/docker/scripts/fuzz-run.sh", p.to_container(self.dir)]
        env = {"AFL_NO_UI": "1"} if headless else {}
        return dockerenv.interactive_run_argv(cmd, name=self.container, kvm=False, env=env)

    def running(self) -> bool:
        return dockerenv.container_running(self.container)

    def stop(self) -> None:
        dockerenv.stop_container(self.container)

    def set_time_limit(self, seconds: int) -> None:
        """AFL's fuzzing time limit for the next start (0 = until stopped)"""
        cfg = self.config()
        cfg["max_seconds"] = int(seconds)
        (self.dir / "campaign.json").write_text(json.dumps(cfg, indent=2))

    def status(self) -> dict:
        out: dict = {}
        f = self.dir / "status.json"
        if f.is_file():
            try:
                out["manager"] = json.loads(f.read_text())
            except json.JSONDecodeError:
                pass
        stats = self.dir / "out" / "default" / "fuzzer_stats"
        if stats.is_file():
            kv = {}
            for line in stats.read_text().splitlines():
                k, _, v = line.partition(":")
                kv[k.strip()] = v.strip()
            out["afl"] = kv
        crashes = self.dir / "out" / "default" / "crashes"
        out["afl_crash_files"] = len([c for c in crashes.glob("id:*")]) if crashes.is_dir() else 0
        out["running"] = self.running()
        return out


def campaigns(run_dir: Path) -> list[Campaign]:
    """Oldest first (by creation of campaign.json)."""
    d = run_dir / "fuzz"
    if not d.is_dir():
        return []
    cs = [c for c in d.iterdir() if (c / "campaign.json").is_file()]
    return [Campaign(run_dir, c.name) for c in sorted(cs, key=lambda c: (c / "campaign.json").stat().st_mtime)]


def current(camp: Campaign) -> bool:
    """Prepared by this vdevgen (coverage tables)? Older ones cannot be resumed."""
    return "snapshot" in camp.config() and (camp.dir / "leaders.json").is_file()


def build_components(log=None) -> dockerenv.ExecResult:
    """Coverage plugin + AFL shim (incremental, a few seconds)."""
    p = paths()
    return dockerenv.script("fuzz-build.sh", p.to_container(qemu_src()),
                            p.to_container(p.work / FUZZ_BUILD), log=log)


def _seeds(camp_dir: Path, spec: VMSpec, mode: str, log) -> list[Path]:
    """Boot once in normal (verify) mode recording what the fuzz points return;
    replaying those bytes as fuzz input reproduces normal device behaviour."""
    seeds = camp_dir / "seeds"
    seeds.mkdir(parents=True, exist_ok=True)
    rec = camp_dir / "recorded.bin"
    spec_r = VMSpec(**{**spec.__dict__, "mode": "verify", "extra_append": ""})
    env = {**spec_r.env(), "VDEVGEN_FUZZ_RECORD": paths().to_container(rec), "VDEVGEN_FUZZ_MODE": mode}
    r = dockerenv.run(spec_r.argv(), env=env, kvm=spec_r.kvm_usable(), timeout=300)
    (camp_dir / "seed-boot.log").write_text(r.output)
    data = rec.read_bytes() if rec.is_file() else b""
    out = []
    for size in (64, 256, 1024, 4096):
        if len(data) >= size or (data and size == 64):
            f = seeds / f"recorded-{size}"
            f.write_bytes(data[:size])
            out.append(f)
    if not out:
        if log:
            log("no device data was recorded (no fuzz point hit in normal mode); using generic seeds")
        (seeds / "zeros-64").write_bytes(bytes(64))
        (seeds / "pattern-256").write_bytes(bytes(range(256)))
        out = sorted(seeds.iterdir())
    if log:
        log(f"seeds: {len(data)} recorded bytes -> {', '.join(s.name for s in out)}")
    return out


SCOPES = ("driver", "modules")        # or a comma-separated module list


_STATIC_VAR = re.compile(r"^\s*static\s+(?!const\b)(?!inline\b)[^(;{]*?(=[^=]|;|\[)")
# QEMU descriptor tables, often declared without const: never written at run time
_DESCRIPTOR = re.compile(r"^\s*static\s+(TypeInfo|Property|VMStateDescription|VMStateField|MemoryRegionOps|"
                         r"InterfaceInfo|PCIDeviceInfo|USBDesc\w*|const)\b")
_HEAP = re.compile(r"\b(g_malloc0?|g_new0?|g_renew|g_realloc|g_try_malloc0?|g_try_new0?|g_memdup2?|g_strdup|"
                   r"malloc|calloc|realloc|fifo8_create|fifo32_create|g_byte_array_new|g_byte_array_sized_new|"
                   r"g_array_new|g_ptr_array_new|g_queue_new|g_hash_table_new\w*)\s*\(")


def snapshot_state_outside_instance(code: str) -> list[dict]:
    """Mutable state the snapshot restore does not cover: it restores the
    device instance's bytes, so static variables and heap memory reached
    through pointers keep whatever the previous testcase left there (and a
    restored pointer may point to memory freed meanwhile)."""
    out = []
    for i, line in enumerate(code.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith(("//", "*", "/*")):
            continue
        if _STATIC_VAR.match(line) and not _DESCRIPTOR.match(line):
            out.append({"line": i, "why": "static variable (not restored)", "code": stripped[:120]})
        elif _HEAP.search(line):
            out.append({"line": i, "why": "heap memory (contents not restored)", "code": stripped[:120]})
    return out


_DURATION = re.compile(r"(\d+)\s*([smhd]?)")


def parse_duration(text: str | int | None) -> int:
    """Fuzzing time limit -> seconds; 0 = until stopped.
    Accepts 3600, "90s", "30m", "8h", "2d", "1h30m"; "" / "0" / None = no limit."""
    if text is None:
        return 0
    if isinstance(text, int):
        return max(0, text)
    t = text.strip().lower().replace(" ", "")
    if t in ("", "0", "none", "unlimited"):
        return 0
    pos, total = 0, 0
    for m in _DURATION.finditer(t):
        if m.start() != pos:
            break
        total += int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
        pos = m.end()
    if pos != len(t):
        raise ValueError(f"time limit {text!r}: use e.g. 3600, 30m, 8h, 2d or 1h30m (empty = until stopped)")
    return total


def format_duration(sec: int) -> str:
    if not sec:
        return "until stopped"
    out = []
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        if sec >= n:
            out.append(f"{sec // n}{unit}")
            sec %= n
    return "".join(out)


def fuzz_kernel(run_dir: Path, rec: RunRecord, arch: str, log) -> tuple[ktree.KernelTree, Path, Path]:
    """(tree, kernel image, initrd) the campaign boots: the fuzz flavor of the
    run's kernel tree (KASAN, KCOV...), with the driver built against it.

    Device generation boots the gen kernel (no bug detectors); a module built
    for it must not be loaded into the fuzz kernel, so the driver, its
    modules and the initrd are built again here, in <run>/fuzz-kernel (an
    incremental build when the fuzz kernel is already built). Runs made
    before the split already booted a fuzz-flavor kernel: they are used as
    they are."""
    from ..pipeline.runner import needs_bridge, prepare_kernel, resolve_driver
    tree = ktree.for_run(run_dir, arch)
    if tree.flavor == "fuzz":
        kimage = next((run_dir / "kernel").glob("*Image*"), None) or kernel.image(arch, tree)
        return tree, kimage, run_dir / "initrd.img"
    ft = tree.as_flavor("fuzz")
    out = run_dir / "fuzz-kernel"
    out.mkdir(exist_ok=True)
    log(f"building the fuzz kernel ({ft.build.name}: KASAN, KCOV) and the driver against it; "
        f"the first build of this kernel takes a while (log: {out}/kernel-build.log)")
    src = resolve_driver(rec.config.driver)
    fw = run_dir / "firmware"
    kimage = prepare_kernel(arch, src, ft, work=out, kdir=out, initrd=out / "initrd.img",
                            fw_dir=fw if fw.is_dir() else None, log=log,
                            rebuild_tree=True,     # incremental: never a stale fuzz kernel (no re-copy)
                            bridge=needs_bridge(rec.bus))
    return ft, kimage, out / "initrd.img"


def prepare(run_dir: Path, name: str | None = None, mode: str = "payload", window_ms: int = 20,
            starve_ms: int = 200,
            timeout_ms: int = 2000, exercise: bool | None = None, memory: str = "1G", extra_ranges: str = "",
            scope: str = "driver", counts: bool = True, calib_runs: int = 6,
            exclude_funcs: list[str] | None = None, stuck_testcases: int = 28, restart_every: int = 0,
            snapshot: bool = True, max_seconds: int = 0, log=print) -> Campaign:
    """Create (or refresh) a campaign for a run's best device.
    max_seconds: AFL stops after this much fuzzing time (0 = until stopped)."""
    rec = RunRecord.load(run_dir)
    arch = rec.config.arch
    if arch not in MODULE_RANGES:
        raise RuntimeError(f"fuzzing is not supported on {arch} yet")
    best = run_dir / "best"
    if not (best / "device_args.json").is_file():
        raise RuntimeError("this run has no bootable device (no iteration reached S2)")
    if rec.best_stage is not None and rec.best_stage < 4:
        raise RuntimeError("the driver never bound to this run's device (best stage < S4)")
    facts_f = run_dir / "facts.json"
    facts = json.loads(facts_f.read_text()) if facts_f.is_file() else {}
    module = rec.config.driver.module or facts.get("module")
    if exercise is None:
        exercise = exercise_default(facts.get("subsystems") or [])
    name = name or time.strftime("%Y%m%d-%H%M%S")
    camp = Campaign(run_dir, name)
    d = camp.dir
    d.mkdir(parents=True, exist_ok=True)
    p = paths()

    log("building the coverage plugin and the AFL shim")
    r = build_components()
    if not r.ok:
        raise RuntimeError("fuzz component build failed:\n" + r.output[-3000:])

    # the run's saved QEMU binary predates changes to the fuzz runtime: rebuild
    # the device against the current runtime and keep a campaign copy
    log("building QEMU with the run's device and the current fuzz runtime")
    _, _, filename = type_names(module)
    with qemu.lock():
        qemu.install_device(filename, (best / "device.c").read_text())
        b = qemu.build(filename=filename)
        if not b.ok:
            raise RuntimeError("QEMU build failed:\n" + b.output[-3000:])
        qemu_bin = qemu.snapshot_binary(ARCHES[arch].qemu_binary, d)

    tree, kimage, run_initrd = fuzz_kernel(run_dir, rec, arch, log)

    log("composing the campaign initrd (fuzz kernel modules + current rootfs + agent)")
    initrd = d / "initrd.img"
    r = dockerenv.script("fuzz-initrd.sh", p.to_container(run_initrd),
                         p.to_container(rootfs_build(arch) / "images" / "rootfs.cpio.gz"),
                         p.to_container(p.agent), p.to_container(initrd))
    if not r.ok:
        raise RuntimeError("initrd failed:\n" + r.output[-2000:])

    base = VMSpec(arch=arch, kernel=kimage, initrd=initrd, qemu_bin=qemu_bin,
                  module=module, device_args=best_device(best)[0], device_append=best_device(best)[1],
                  memory=memory, smp=1)

    log("computing static basic-block leaders of the initrd's modules")
    r = dockerenv.run(["python3", f"{p.C_ROOT}/fuzz/leaders.py", p.to_container(initrd),
                       p.to_container(d / "leaders.json")], timeout=600)
    if not r.ok:
        raise RuntimeError("block leaders failed:\n" + r.output[-2000:])
    mods = json.loads((d / "leaders.json").read_text())["modules"]
    items = [i.strip().strip("/") for i in (scope or "driver").split(",") if i.strip()]
    plain = {"driver", "modules"} | {m.replace("-", "_") for m in mods}
    idx = kscope.ensure_index(arch, log, tree) if any(i.replace("-", "_") not in plain for i in items) else None
    sc = kscope.resolve(scope, module, list(mods), idx)
    for f in ("kranges.txt", "kleaders.bin", "kernel-scope.json"):
        (d / f).unlink(missing_ok=True)
    kblocks = 0
    if sc.kernel:
        log("checking that the campaign kernel is the indexed kernel build")
        sha = kscope.kernel_text_sha1(kimage, tree)
        if sha != idx["text"]["sha1"]:
            raise RuntimeError(
                f"coverage scope {', '.join(sc.dirs)}: the run's kernel ({kimage}) is not the current "
                f"kernel build (its code differs), so built-in kernel addresses are unknown; "
                f"replay the run with the current kernel, or limit the scope to modules")
        kblocks = kscope.write_kernel_tables(d, arch, idx, sc, tree)
    mod_blocks = sum(len(sec["leaders"]) for m, secs in mods.items()
                     if sc.all_modules or m in sc.modules or m in sc.dir_modules for sec in secs.values())
    afl_map = kscope.map_size(kblocks + mod_blocks)
    log(f"coverage scope: {scope or 'driver'} -> modules {', '.join(sc.modules + sc.dir_modules) or '-'}"
        f"{' + all loaded modules' if sc.all_modules else ''}"
        f"{'; kernel: ' + ', '.join(sc.dirs) + f' ({len(sc.kernel_funcs)} functions)' if sc.kernel else ''}; "
        f"{kblocks + mod_blocks} blocks, AFL map {afl_map // 1024} KiB")
    # coverage state of an older campaign with this name no longer applies
    for f in ("calib-mask.json", "blocks.bin", "edges.bin"):
        (d / f).unlink(missing_ok=True)

    log("recording seeds (one normal boot)")
    _seeds(d, base, mode, log)

    ctl = f"/dev/shm/{camp.container}"
    plugin = f"{p.C_WORK}/{FUZZ_BUILD}/vdevgen-cov.so"
    ranges = MODULE_RANGES[arch] + (":" + extra_ranges if extra_ranges else "")
    fuzz = VMSpec(**{**base.__dict__, "mode": "fuzz",
                     "extra_append": FUZZ_APPEND + f" vdevgen.fuzzloop={int(exercise)}"})
    log(f"background exercise loop while fuzzing: {'on' if exercise else 'off'} "
        f"(subsystems: {', '.join(facts.get('subsystems') or ['?'])})")
    argv = fuzz.argv(accel="tcg")
    # icount: guest virtual time = executed instructions, so device timers,
    # the testcase window and the driver interleave the same way whatever the
    # host load; sleep=off skips idle time instead of waiting it out
    cd = p.to_container(d)
    if snapshot:
        # a guest crash (panic -> reboot, -no-reboot -> shutdown) pauses the VM
        # and the runtime restores the start state instead of QEMU exiting;
        # the guest clock follows virtual time like everything else
        argv += ["-action", "shutdown=pause", "-rtc", "base=2026-01-01T00:00:00,clock=vm"]
    argv += ["-icount", ICOUNT, "-plugin",
             f"{plugin},ctl={ctl},ranges={ranges},blocks={cd}/blocks.bin,edges={cd}/edges.bin,"
             f"calib={cd}/calib.bin,counts={int(counts)}"
             + (f",kranges={cd}/kranges.txt,kleaders={cd}/kleaders.bin" if sc.kernel else "")]
    argv = [a for a in argv]
    append_i = argv.index("-append") + 1
    argv[append_i] = argv[append_i].replace(" kasan_multi_shot", "")

    snapshot_warnings = snapshot_state_outside_instance((best / "device.c").read_text()) if snapshot else []
    for w in snapshot_warnings:
        log(f"WARNING (snapshots): device.c:{w['line']}: {w['why']}: {w['code']}")

    cfg = {
        "run": run_dir.name, "name": name, "module": module, "arch": arch, "mode": mode,
        "exercise": exercise,
        "qemu_argv": argv,
        "env": {"VDEVGEN_FUZZ_SHM": ctl, "VDEVGEN_FUZZ_MODE": mode,
                "VDEVGEN_FUZZ_WINDOW_MS": str(window_ms), "VDEVGEN_FUZZ_STARVE_MS": str(starve_ms),
                **({"VDEVGEN_FUZZ_SNAPSHOT": "1", "VDEVGEN_FUZZ_CRASH_FILE": f"{cd}/last-crash.bin"}
                   if snapshot else {})},
        "ctl": ctl, "shim": f"{p.C_WORK}/{FUZZ_BUILD}/vdevgen-shim",
        "ranges": ranges, "window_ms": window_ms, "starve_ms": starve_ms, "timeout_ms": timeout_ms,
        "afl_timeout_ms": 600000,       # the shim bounds each testcase itself
        "max_seconds": int(max_seconds),  # afl-fuzz -V (fuzzing time; VM boot not counted); 0 = no limit
        "snapshot": snapshot, "snapshot_warnings": snapshot_warnings, "scope": scope or "driver",
        "scope_modules": sc.modules, "scope_dir_modules": sc.dir_modules,
        "scope_all_modules": sc.all_modules, "scope_dirs": sc.dirs,
        "kernel_blocks": kblocks, "afl_map_size": afl_map, "counts": counts, "exclude_funcs": exclude_funcs or [],
        "calib_runs": calib_runs, "calib_queue": 8,
        "stuck_testcases": stuck_testcases, "restart_every": restart_every,
        "boot_timeout_s": 600,
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    (d / "campaign.json").write_text(json.dumps(cfg, indent=2))
    log(f"campaign ready: {d}")
    return camp
