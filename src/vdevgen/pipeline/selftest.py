"""Self-test: vdevgen's own checks run against devices that are known to work.

QEMU already emulates many real devices (e1000, AHCI, PCI serial ports, USB
keyboards, ...), and the kernel index knows which drivers match them
(analysis/qemu_catalog.py). The self-test runs the normal verify steps for
such a driver (S2 boot .. S6 data, pipeline/stages.evaluate) with QEMU's own
device in place of a generated one: no LLM, no QEMU build. The device is
known to work, so a driver that stops short of its target stage points at
vdevgen first (an interface the agent does not find, a data check that
cannot pass); a stop at S3/S4 means the driver does not take QEMU's device.

Which QEMU device: for PCI, every device of the QEMU binary is created once
and its IDs read (docker/scripts/qemu-probe.py), then matched against the
driver's ID table; for USB/I2C, the device types defined in the QEMU file the
index matched. Each device gets the other end it needs, from its QEMU
properties and the buses it provides:

  netdev=    user-mode network whose host, 10.99.0.2, answers the agent's ping
  chardev=   a serial line that sends text (an input file)
  drive=     a 4 MiB disk; a disk also goes on the device's IDE/SCSI/SD bus
  audiodev=  a silent audio backend; a codec goes on its HDA bus
  usb-bus    a USB keyboard

and someone at the keyboard (docker/scripts/selftest-vm.py: key presses and
mouse moves through QMP) for input devices.

On disk: runs/selftest-<time>/results.json, report.md, and per driver a
folder with its build logs and, per QEMU device tried, serial.log,
qemu-cmdline.txt, report.json and eval.json.
"""
from __future__ import annotations

import json
import re
import shutil
import threading
import time
import traceback
from collections import defaultdict
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Callable

from pydantic import BaseModel

from .. import dockerenv
from ..analysis import firmware, modalias
from ..analysis.facts import SUBSYSTEM_PATTERNS, DriverFacts, analyze
from ..analysis.kernel_index import KernelDriver, load_index
from ..analysis.qemu_catalog import ANY, QEMU_PCI_VENDORS, UNRES, _val
from ..buses import registry as buses
from ..buses.base import DeviceId
from ..build import kernel, ktree, qemu
from ..config import paths, qemu_build, qemu_src, settings
from ..run import report as rreport
from ..run.vm import ARCHES, VMSpec
from .models import DriverSpec
from .runner import NotEligible, firmware_plan, needs_bridge, prepare_kernel, resolve_driver
from .stages import Stage, evaluate, s6_measurable

EventFn = Callable[[str, dict], None]
PROBE_VERSION = 2
MAX_TRIES = 3              # QEMU devices tried per driver (USB: which type fits is known only in the guest)
# the agent pings 10.99.0.2 from 10.99.0.1 (rootfs/agent/init); slirp's host answers ARP and ping
NETDEV = "user,id=stnet,net=10.99.0.0/24,host=10.99.0.2"
PCI_BUSES = ("PCI", "PCIE")
QEMU_BUS = {"usb": "usb-bus", "i2c": "i2c-bus"}


class Result(BaseModel):
    module: str
    bus: str = ""
    interface: str = ""
    device: str = ""           # the QEMU device tested ("" = none found)
    status: str = ""           # pass | fail | skipped | error
    reached: str = ""          # the last stage passed
    target: str = ""
    failed: str = ""           # the stage that failed
    reason: str = ""           # the failure's first line, or why it was skipped
    bound: bool = False        # the driver bound to the device (whatever the stage checks said)
    seconds: float = 0.0


# ------------------------------------------------------------ QEMU's devices
def probe(arch: str, log: Callable[[str], None] = print) -> dict[str, dict]:
    """the PCI/USB/I2C devices of the QEMU binary: properties, and for PCI the
    IDs and child buses (cached per binary)"""
    prof = ARCHES[arch]
    binary = qemu_build() / prof.qemu_binary
    st = binary.stat()
    cache = paths().cache / f"qemu-devices-{arch}-{st.st_size}-{int(st.st_mtime)}-v{PROBE_VERSION}.json"
    if cache.is_file():
        return json.loads(cache.read_text())
    log(f"asking {prof.qemu_binary} which devices it has (once per QEMU build, about a minute)")
    with qemu.lock():               # a run in another window may be relinking the shared binary
        r = dockerenv.run(["python3", f"{dockerenv.SCRIPTS}/qemu-probe.py", paths().to_container(binary),
                           prof.machine], timeout=1800)
    line = next((l for l in r.output.splitlines() if l.startswith("QEMU-PROBE-JSON ")), None)
    if line is None:
        raise RuntimeError("the QEMU device probe failed: " + r.output[-800:])
    devs = json.loads(line.split(" ", 1)[1])
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(devs))
    return devs


_TYPE_DEF = re.compile(r'^\s*#\s*define\s+(TYPE_\w+)\s+"([^"]+)"', re.M)


@lru_cache(maxsize=1)
def _type_names() -> dict[str, str]:
    """QEMU's TYPE_X macros -> type names"""
    root = qemu_src()
    out: dict[str, str] = {}
    for p in [*sorted((root / "include").rglob("*.h")), *sorted((root / "hw").rglob("*.[ch]"))]:
        for k, v in _TYPE_DEF.findall(p.read_text(errors="replace")):
            out.setdefault(k, v)
    return out


def names_in_file(rel: str) -> set[str]:
    """the type names a QEMU source file defines or uses"""
    p = qemu_src() / rel
    if not rel or not p.is_file():
        return set()
    t = p.read_text(errors="replace")
    tn = _type_names()
    return set(re.findall(r'"([\w.,+-]+)"', t)) | {tn[m] for m in re.findall(r"\bTYPE_\w+", t) if m in tn}


def _catalog_file(reason: str) -> str:
    m = re.match(r"(hw/\S+\.[ch])\b", reason)
    return m.group(1) if m else ""


def _catalog_fields(reason: str) -> dict[str, str]:
    """the ID entry the index matched, from its reason text"""
    f = dict(re.findall(r"(\w+)=([^,)\s]+)", reason))
    m = re.search(r"QEMU's own PCI vendor (0x[0-9a-fA-F]+)", reason)
    if m:
        f["vendor"] = m.group(1)
    m = re.search(r"\(([\w.,+-]+)\)$", reason)
    if m and "=" not in m.group(1):
        f["name"] = m.group(1)
    return f


def pci_score(fields: dict[str, str], pci: dict | None) -> int:
    """does a PCI ID entry match a QEMU device? 0 no, 1 by class, 2 by device ID.
    A vendor alone says little (an entry whose class the parse missed) unless
    the vendor is QEMU's own."""
    if not pci:
        return 0
    score, named = 1, False
    for key in ("vendor", "device", "subvendor", "subdevice"):
        want = _val(fields, key)
        if want in (None, ANY):
            continue
        if want == UNRES or want != pci.get(key):
            return 0
        if key == "device":
            score, named = 2, True
        elif key == "vendor" and want in QEMU_PCI_VENDORS:
            named = True
    cls = _val(fields, "class")
    if cls == UNRES:
        return 0
    if cls not in (None, ANY) and cls:
        mask = _val(fields, "class_mask")
        if fields.get("class_mask", "").replace(" ", "") in ("~0", "~0U", "~0u"):
            mask = 0xFFFFFF
        if mask in (None, ANY, UNRES):
            mask = 0xFFFFFF
        mask &= 0xFFFF00                     # QEMU reports no programming-interface byte
        if ((int(pci.get("class") or 0) << 8) & mask) != (cls & mask):
            return 0
        named = True
    return score if named else 0


def devices_for(entry: KernelDriver, facts: DriverFacts | None, devs: dict[str, dict]
                ) -> list[tuple[str, DeviceId | None]]:
    """the QEMU devices to test the driver with, best first, each with the ID
    entry it matches (None: not known before the guest enumerates it)"""
    hint = names_in_file(_catalog_file(entry.qemu))
    ids = facts.ids if facts is not None else [DeviceId(fields=_catalog_fields(entry.qemu), raw=entry.qemu)]
    bus = facts.bus if facts is not None else entry.bus
    if bus == "pci":
        found = []
        for name, d in devs.items():
            if d["bus"] not in PCI_BUSES or not d.get("pci"):
                continue
            score, mid = max(((pci_score(i.fields, d["pci"]), i) for i in ids), key=lambda x: x[0],
                             default=(0, None))
            if score:
                found.append((-score, name not in hint, name, mid))
        return [(n, i) for *_, n, i in sorted(found, key=lambda x: x[:3])]
    kind = QEMU_BUS.get(bus or "")
    if not kind:
        return []
    # matched by name (I2C): that type only, not the others its file uses
    named = _catalog_fields(entry.qemu).get("name", "").lower()
    out = []
    for name, d in devs.items():
        if d["bus"] == kind and (name.lower() == named if named else name in hint):
            mid = next((i for i in ids if i.fields.get("name", "").lower() == name.lower()), None)
            out.append((name, mid))
    return out


# ------------------------------------------------------------ the other end
def attach(name: str, info: dict, d: Path) -> tuple[list[str], list[str], list[str]]:
    """(backends, the device's own properties, devices behind it) for QEMU
    device `name`; files the backends use go to d"""
    c = paths().to_container
    props = set(info.get("props", []))
    pre, opts, behind = [], ["id=dut", *info.get("needs", [])], []
    disk = sound = False
    if "netdev" in props:
        pre += ["-netdev", NETDEV]
        opts.append("netdev=stnet")
    if "chardev" in props:
        (d / "serial-in.txt").write_text("".join(f"vdevgen self-test line {i:05d}\r\n" for i in range(2000)))
        pre += ["-chardev", f"file,id=stchr,path={c(d / 'serial-out.txt')},input-path={c(d / 'serial-in.txt')}"]
        opts.append("chardev=stchr")
    if "drive" in props:
        disk = True
        opts.append("drive=stdisk")
    if "audiodev" in props:
        sound = True
        opts.append("audiodev=stsnd")
    seen = set()
    for b in sorted(info.get("buses", []), key=lambda b: b["name"]):
        t, bn = b["type"], b["name"]
        if t in seen:
            continue
        seen.add(t)
        if t in ("IDE", "SCSI") and not disk:
            behind += ["-device", f"{'ide' if t == 'IDE' else 'scsi'}-hd,drive=stdisk,bus={bn}"]
            disk = True
        elif t.startswith("sd") and not disk:
            behind += ["-device", f"sd-card,drive=stdisk,bus={bn}"]
            disk = True
        elif t == "HDA":
            behind += ["-device", f"hda-duplex,bus={bn},audiodev=stsnd"]
            sound = True
        elif t == "usb-bus":
            behind += ["-device", f"usb-kbd,bus={bn}"]
    if disk:
        block = b"".join(b"vdevgen self-test disk, line %02d\n" % i for i in range(40))[:1024]
        (d / "disk.img").write_bytes(block * 4096)               # 4 MiB (SD cards: a power of 2)
        pre += ["-drive", f"if=none,id=stdisk,file={c(d / 'disk.img')},format=raw"]
    if sound:
        pre += ["-audiodev", "none,id=stsnd"]
    return pre, opts, behind


# ------------------------------------------------------------ which drivers
def interface_of(entry: KernelDriver) -> str:
    rec = sorted(c for c in entry.classes if c in SUBSYSTEM_PATTERNS)
    if rec:
        return ",".join(rec)
    return f"({entry.classes[0]}, not recognized)" if entry.classes else "(not recognized)"


def attachable(bus: str | None, arch: str) -> bool:
    """can QEMU's device be added to the test machine? (platform/SPI devices
    exist only on their own boards)"""
    try:
        b = buses.get(bus) if bus else None
    except KeyError:
        return False
    return bool(b and b.implemented and arch in b.arches and not needs_bridge(bus) and bus in ("pci", *QEMU_BUS))


def select(scope: str, arch: str, devs: dict[str, dict], modules: list[str] | None = None
           ) -> tuple[list[KernelDriver], list[KernelDriver]]:
    """(drivers to test, drivers QEMU emulates that cannot be tested here).
    scope "one": one driver per interface and bus (one QEMU has a device for,
    if any); "all": every driver."""
    idx = load_index()
    if modules:
        want = {m.replace("-", "_") for m in modules}
        picked = [d for d in idx if d.module.replace("-", "_") in want]
        return picked, []
    emulated = [d for d in idx if d.qemu]
    ok = [d for d in emulated if attachable(d.bus, arch)]
    out = [d for d in emulated if not attachable(d.bus, arch)]
    if scope == "all":
        return sorted(ok, key=lambda d: (d.bus or "", interface_of(d), d.module)), out
    groups: dict[tuple[str, str], list[KernelDriver]] = defaultdict(list)
    for d in ok:
        groups[(d.bus or "", interface_of(d))].append(d)
    pick = []
    for _, ds in sorted(groups.items()):
        ds.sort(key=lambda d: (not devices_for(d, None, devs), d.module))
        pick.append(ds[0])
    return pick, out


# ------------------------------------------------------------ one driver
def _first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip() and not line.startswith("```"):
            return line.strip()[:300]
    return ""


def test_driver(entry: KernelDriver, root: Path, devs: dict[str, dict], arch: str,
                log: Callable[[str], None], cancel: threading.Event | None = None) -> Result:
    t0 = time.monotonic()
    res = Result(module=entry.module, bus=entry.bus or "", interface=interface_of(entry))
    d = root / entry.module
    d.mkdir(parents=True, exist_ok=True)
    try:
        _test(entry, d, devs, arch, log, res, cancel)
    except NotEligible as e:
        res.status, res.reason = "skipped", str(e)
    except Exception as e:  # keep going with the next driver
        res.status, res.reason = "error", f"{type(e).__name__}: {e}"
        (d / "error.txt").write_text(traceback.format_exc())
    finally:
        # the kernel image, initrd and disk are big and rebuilt on demand
        shutil.rmtree(d / "kernel", ignore_errors=True)
        for p in (d / "initrd.img", *d.glob("*/disk.img")):
            p.unlink(missing_ok=True)
    res.seconds = round(time.monotonic() - t0, 1)
    (d / "result.json").write_text(res.model_dump_json(indent=2))
    return res


def _test(entry: KernelDriver, d: Path, devs: dict[str, dict], arch: str, log, res: Result,
          cancel: threading.Event | None) -> None:
    spec = DriverSpec(kind="intree", module=entry.module, rel_dir=entry.rel_dir, kconfig=entry.kconfig,
                      files=entry.files)
    src = resolve_driver(spec)
    tree = ktree.for_spec(spec, arch)
    facts = analyze(src, tree.src)
    (d / "facts.json").write_text(facts.model_dump_json(indent=2))
    res.bus = facts.bus or ""
    if not attachable(facts.bus, arch):
        raise NotEligible(f"QEMU has this {facts.bus or 'unknown-bus'} device only on its own board/machine, "
                          f"not as a device to add to the {ARCHES[arch].machine.split(',')[0]} test machine")
    if facts.bus in QEMU_BUS and not devices_for(entry, facts, devs):
        raise NotEligible(f"the QEMU device ({entry.qemu}) is not built into {ARCHES[arch].qemu_binary}")
    bus = buses.get(facts.bus)

    # the driver module and initrd, as for a normal run
    fw = firmware_plan(src, spec)
    fw_dir = None
    if fw.files or fw.placeholders:
        fw_dir = d / "firmware"
        firmware.stage(fw, fw_dir)
    kimage = prepare_kernel(arch, src, tree, work=d, kdir=d / "kernel", initrd=d / "initrd.img",
                            fw_dir=fw_dir, log=log)
    # the IDs the kernel matches: the compiled module's aliases (the runner's rule decides
    # which ones the checks use; the device is looked up with both)
    ko = modalias.find_ko(src.module, d / "driver-build", d / "prebuilt", kernel.modroot(arch, tree))
    aids = modalias.ids_from_aliases(facts.bus, modalias.module_aliases(ko)) if ko is not None else []
    look = facts.model_copy(update={"ids": [*aids, *facts.ids]})
    if len(aids) > len(facts.ids):
        facts.ids = aids
    tries = devices_for(entry, look, devs)
    if not tries:
        raise NotEligible(f"no device of {ARCHES[arch].qemu_binary} has IDs this driver matches "
                          f"(the index matched {entry.qemu})")
    target = Stage.S6_DATA if s6_measurable(facts) else Stage.S5_IFACE
    res.target = target.name
    s = settings().run
    for name, mid in tries[:MAX_TRIES]:
        if cancel is not None and cancel.is_set():
            break
        vd = d / name
        vd.mkdir(exist_ok=True)
        log(f"  {entry.module}: QEMU device {name}")
        one = facts.model_copy(update={"ids": [mid]}) if mid is not None else facts
        pre, opts, behind = attach(name, devs[name], vd)
        spec_vm = VMSpec(arch=arch, kernel=kimage, initrd=d / "initrd.img", module=src.module,
                         device_args=[*pre, *bus.device_args(",".join([name, *opts]), "", one, out_dir=vd),
                                      *behind],
                         device_append=bus.kernel_args(name, one), memory=s.vm_memory, smp=s.vm_smp,
                         settle_s=s.settle_s, exercise_s=s.exercise_s)
        (vd / "qemu-cmdline.txt").write_text(dockerenv.shell_join(spec_vm.argv()))
        with qemu.lock():           # as the runner boots: not while another run relinks the binary
            vm = dockerenv.run(["python3", f"{dockerenv.SCRIPTS}/selftest-vm.py", "--", *spec_vm.argv()],
                               env=spec_vm.env(), kvm=spec_vm.kvm_usable(), timeout=s.vm_timeout_s)
        (vd / "serial.log").write_text(vm.output)
        rep = rreport.parse(vm.output)
        if vm.timed_out:
            rep.kernel_issues.append(f"VM timed out after {s.vm_timeout_s}s (hang?)")
        ev = evaluate(rep, vm.output, facts, bus, {}, generated=False, require_hooks=False)
        (vd / "report.json").write_text(rep.model_dump_json(indent=2))
        (vd / "eval.json").write_text(ev.model_dump_json(indent=2))
        fatal = rreport.fatal_issues(ev.kernel_issues)
        res.device, res.reached, res.bound = name, ev.reached.name, bool(rep.bound)
        res.failed = ev.failed.name if ev.failed is not None else ""
        if ev.reached >= target and not fatal:
            res.status, res.failed = "pass", ""
            res.reason = _first_line(ev.details)
            return
        res.status = "fail"
        if fatal and (ev.reached >= target or not rep.finished):
            res.failed = res.failed or "crash"
            res.reason = "the guest kernel crashed: " + fatal[0].split("] ", 1)[-1][:240]
        else:
            res.reason = _first_line(ev.details)
        if ev.reached >= Stage.S3_ENUM or rep.bound:
            return                   # the guest took it for the driver's device: this is the one


# ------------------------------------------------------------ a whole self-test
def run(scope: str = "one", arch: str = "x86_64", modules: list[str] | None = None,
        on_event: EventFn | None = None, cancel: threading.Event | None = None) -> Path:
    emit = on_event or (lambda k, d: None)

    def log(line: str) -> None:
        emit("log", {"line": line})
    root = paths().runs / f"selftest-{datetime.now():%Y%m%d-%H%M%S}"
    root.mkdir(parents=True)
    devs = probe(arch, log)
    entries, left_out = select(scope, arch, devs, modules)
    log(f"self-test: {len(entries)} drivers with QEMU's own devices ({'one per interface' if scope == 'one' else 'all'}"
        f", {arch}); {len(left_out)} more that QEMU emulates only on their own boards are left out")
    emit("started", {"dir": str(root), "n": len(entries), "left_out": len(left_out)})
    results: list[Result] = []
    for i, e in enumerate(entries, 1):
        if cancel is not None and cancel.is_set():
            log("self-test cancelled")
            break
        emit("driver", {"i": i, "n": len(entries), "module": e.module})
        log(f"[{i}/{len(entries)}] {e.module} ({e.bus}, {interface_of(e)})")
        r = test_driver(e, root, devs, arch, log, cancel)
        results.append(r)
        log(f"  {r.status}: {r.device or '-'} reached {r.reached or '-'}"
            + (f" (target {r.target})" if r.target else "") + (f": {r.reason}" if r.reason else ""))
        (root / "results.json").write_text(json.dumps([x.model_dump() for x in results], indent=2))
        emit("result", r.model_dump())
    (root / "report.md").write_text(report(results, left_out, scope, arch))
    emit("done", {"dir": str(root), "counts": counts(results)})
    return root


def counts(results: list[Result]) -> dict[str, int]:
    c = {"pass": 0, "check": 0, "driver": 0, "skipped": 0, "error": 0}
    for r in results:
        c[category(r)] += 1
    return c


def category(r: Result) -> str:
    """pass; check: a working device stopped at S5/S6, or the driver bound although a check
    said it did not get that far (look at vdevgen first); driver: the driver did not take
    QEMU's device (S2-S4, a crash); skipped; error"""
    if r.status == "fail":
        if r.failed in ("S5_IFACE", "S6_DATA") or (r.bound and r.failed in ("S2_BOOT", "S3_ENUM", "S4_PROBE")):
            return "check"
        return "driver"
    return r.status if r.status in ("pass", "skipped", "error") else "error"


def load(root: Path) -> list[Result]:
    f = root / "results.json"
    return [Result(**x) for x in json.loads(f.read_text())] if f.is_file() else []


def list_selftests() -> list[Path]:
    return sorted(paths().runs.glob("selftest-*/results.json"), reverse=True)


def report(results: list[Result], left_out: list[KernelDriver], scope: str, arch: str) -> str:
    c = counts(results)
    lines = [f"# vdevgen self-test, {datetime.now():%Y-%m-%d %H:%M}", "",
             f"QEMU's own devices with vdevgen's checks, no LLM ({arch}, "
             f"{'one driver per interface' if scope == 'one' else 'every driver QEMU emulates'}). "
             "The devices are known to work: a driver that stops at S5/S6 points at vdevgen first.", "",
             f"- pass: {c['pass']}",
             f"- stopped at S5/S6, check vdevgen: {c['check']}",
             f"- driver did not take QEMU's device (S2-S4, crash): {c['driver']}",
             f"- skipped: {c['skipped']}, errors: {c['error']}",
             f"- left out (QEMU has them only on their own boards): {len(left_out)}", ""]
    sections = [("Check vdevgen first (stopped at S5/S6)", "check"),
                ("The driver did not take QEMU's device", "driver"),
                ("Passed", "pass"), ("Skipped", "skipped"), ("Errors", "error")]
    for title, cat in sections:
        rows = [r for r in results if category(r) == cat]
        if not rows:
            continue
        lines += [f"## {title}", "", "| driver | bus | interface | QEMU device | reached | why |",
                  "|---|---|---|---|---|---|"]
        for r in rows:
            why = r.reason.replace("|", "\\|")
            lines.append(f"| {r.module} | {r.bus} | {r.interface} | {r.device or '-'} | "
                         f"{r.reached or '-'}{' / ' + r.target if r.target else ''} | {why} |")
        lines.append("")
    if left_out:
        lines += ["## Left out", "", ", ".join(sorted(f"{d.module} ({d.bus})" for d in left_out)), ""]
    return "\n".join(lines)
