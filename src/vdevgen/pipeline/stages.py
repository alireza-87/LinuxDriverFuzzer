"""Benchmark stages and how a guest report is scored against them."""
from __future__ import annotations

import re
from enum import IntEnum

from pydantic import BaseModel, Field

from ..analysis.facts import DriverFacts
from ..buses.base import BusPlugin
from ..run.report import GuestReport


class Stage(IntEnum):
    NONE = 0
    S1_COMPILE = 1     # device compiles into QEMU
    S2_BOOT = 2        # QEMU starts with the device, guest boots
    S3_ENUM = 3        # kernel enumerates the device with IDs the driver matches
    S4_PROBE = 4       # driver probe succeeds (device bound)
    S5_IFACE = 5       # driver exposes its user-visible interface
    S6_DATA = 6        # data flows device -> driver through the fuzz hooks

    @property
    def title(self) -> str:
        return TITLES[self]


TITLES = {
    Stage.NONE: "nothing",
    Stage.S1_COMPILE: "device compiles into QEMU",
    Stage.S2_BOOT: "QEMU starts with the device and the guest boots",
    Stage.S3_ENUM: "kernel enumerates the device with matching IDs",
    Stage.S4_PROBE: "driver probe succeeds (device bound)",
    Stage.S5_IFACE: "driver exposes its interface",
    Stage.S6_DATA: "data flows from the device into the driver",
}

# driver facts subsystem -> sysfs class names that satisfy it
IFACE_CLASSES = {
    "net": {"net"}, "can": {"net"}, "wireless": {"net", "ieee80211"},
    "input": {"input"}, "hwmon": {"hwmon"}, "iio": {"iio"}, "block": {"block"},
    "misc": {"misc"}, "tty": {"tty"}, "sound": {"sound"}, "rtc": {"rtc"},
    "watchdog": {"watchdog"}, "gpio": {"gpio", "gpiochip"}, "fb": {"graphics"}, "drm": {"drm"},
    "mtd": {"mtd"}, "i2c-adapter": {"i2c-adapter", "i2c-dev"}, "spi-master": {"spi_master"},
    "bluetooth": {"bluetooth"}, "comedi": {"comedi"}, "comedi-output": {"comedi"},
    "regulator": {"regulator"}, "phy": {"phy"}, "pwm": {"pwm"}, "nvmem": {"nvmem"},
    "thermal": {"thermal"}, "led": {"leds"}, "power-supply": {"power_supply"},
    "remoteproc": {"remoteproc"}, "dma-engine": {"dma"},
    # clk, pinctrl, reset, mux, power-domain, mailbox: no class device; bound = interface
}


# subsystems for which the guest agent has an S6 data check (rootfs/agent/init: exercise())
DATA_CHECKS = {"net", "can", "wireless", "input", "hwmon", "iio", "block", "rtc", "misc", "char", "tty",
               "bluetooth", "comedi"}


def s6_measurable(facts: DriverFacts) -> bool:
    """False when every interface the driver exposes lacks a data check: S6 can
    then never pass, whatever the device does."""
    return not facts.subsystems or any(s in DATA_CHECKS for s in facts.subsystems)


class Evaluation(BaseModel):
    reached: Stage = Stage.NONE
    failed: Stage | None = None
    details: str = ""
    hints: list[str] = Field(default_factory=list)
    coverage: float = 0.0
    functions_hit: int = 0
    functions_total: int = 0
    data_path_hits: dict[str, int] = Field(default_factory=dict)
    fuzz_points: dict[str, dict] = Field(default_factory=dict)
    kernel_issues: list[str] = Field(default_factory=list)
    crash: str = ""          # the target was reached, then the guest kernel died (runner)


def _driver_dmesg(rep: GuestReport, facts: DriverFacts, limit: int = 60) -> str:
    """Kernel log from the moment the driver first speaks: its own lines, lines
    about the bound/target device, and errors/warnings."""
    keys = {facts.module, facts.module.replace("-", "_")}
    if facts.driver_struct_name:
        keys.add(facts.driver_struct_name)
    keys.update(b for b in rep.bound if b)
    lines = [l for l in rep.dmesg.splitlines() if "command line" not in l.lower()]
    start = next((i for i, l in enumerate(lines) if any(k and k in l for k in keys)), 0)
    lines = [l for l in lines[start:]
             if any(k and k in l for k in keys)
             or re.search(r"(probe|fail|error|timeout|BUG|WARNING|Call Trace|RIP:)", l, re.I)]
    return "\n".join(lines[-limit:])


def crash_context(rep: GuestReport, facts: DriverFacts, first_fatal: str, limit: int = 40,
                  serial: str = "") -> str:
    """the driver's kernel messages before the guest's first fatal problem,
    repeated lines collapsed ("... (x74)"): what the device made the driver
    do before the crash"""
    # the agent's kernel log, or (it died before sending it) the console's
    src = rep.dmesg or "\n".join(l for l in serial.splitlines() if l.startswith("[") and "VDEVGEN:" not in l)
    lines = [l for l in src.splitlines() if "command line" not in l.lower()]
    stamp = first_fatal.split("]", 1)[0]
    end = next((i for i, l in enumerate(lines) if l.split("]", 1)[0] == stamp), len(lines))
    keys = {facts.module, facts.module.replace("-", "_"), facts.driver_struct_name or "", *rep.bound} - {""}
    picked = [l for l in lines[:end] if any(k in l for k in keys)
              or re.search(r"(fail|error|timeout|unexpected|invalid|malicious|WARNING|Bluetooth|hci\d)", l, re.I)]
    out: list[tuple[str, int]] = []
    for l in picked:
        text = l.split("] ", 1)[-1]
        if out and out[-1][0] == text:
            out[-1] = (text, out[-1][1] + 1)
        else:
            out.append((text, 1))
    return "\n".join(t + (f"   (x{n})" if n > 1 else "") for t, n in out[-limit:])


def _hits_summary(rep: GuestReport, facts: DriverFacts) -> str:
    if not rep.module_functions:
        return "(no per-function profile available)"
    hit = sorted((f for f in rep.module_functions if rep.hits.get(f)), key=lambda f: -rep.hits[f])
    miss = [f for f in rep.module_functions if not rep.hits.get(f)]
    interesting = set(facts.data_path_functions()) | {facts.probe or ""} | set(facts.exercised_irq_handlers())
    miss_int = [f for f in miss if f in interesting]
    return ("Driver functions that ran (calls): "
            + (", ".join(f"{f}({rep.hits[f]})" for f in hit[:40]) or "none")
            + "\nImportant driver functions that never ran: " + (", ".join(miss_int[:40]) or "none"))


def evaluate(rep: GuestReport, serial: str, facts: DriverFacts, bus: BusPlugin,
             fuzz_points: dict[str, dict], generated: bool, require_hooks: bool,
             qemu_crash: str = "", qemu_backtrace: str = "") -> Evaluation:
    ev = Evaluation(reached=Stage.S1_COMPILE, fuzz_points=fuzz_points, kernel_issues=rep.kernel_issues)
    ev.functions_total = len(rep.module_functions)
    ev.functions_hit = sum(1 for f in rep.module_functions if rep.hits.get(f))
    ev.coverage = rep.coverage
    ev.data_path_hits = {f: rep.hits.get(f, 0) for f in facts.data_path_functions() if f in rep.module_functions}

    # S2 -----------------------------------------------------------------
    if not rep.booted and qemu_crash:
        # QEMU itself died (in the device's code, typically realize/reset):
        # the console is empty, so the signal and the backtrace are the feedback
        ev.failed = Stage.S2_BOOT
        ev.details = (f"QEMU crashed with {qemu_crash} (the guest never reported booting): a bug in the "
                      "device model, in realize/reset or in a handler the guest's driver triggered."
                      + (f"\nBacktrace (QEMU built with debug info):\n```\n{qemu_backtrace}\n```"
                         if qemu_backtrace else "\nThe crash did not reproduce under gdb, so there is no backtrace.")
                      + (f"\nLast console output:\n```\n{serial[-1500:]}\n```" if serial.strip() else ""))
        ev.hints.append("Find the first frame in your device file in the backtrace and fix that line: a NULL "
                        "or uninitialised pointer, a wrong cast, an out-of-bounds index, or a QEMU API "
                        "called before its object exists.")
        return ev
    if not rep.booted:
        qemu_err = "\n".join(l for l in serial.splitlines() if "qemu-system" in l or "Error" in l)[:3000]
        ev.failed = Stage.S2_BOOT
        ev.details = ("QEMU did not start or the guest did not boot.\n"
                      + (f"QEMU said:\n```\n{qemu_err}\n```" if qemu_err else
                         f"Last console output:\n```\n{serial[-2500:]}\n```"))
        if "not found" in qemu_err or "is not a valid device" in qemu_err:
            ev.hints.append("The QOM type name must be exactly the requested one and registered with type_init().")
        return ev
    ev.reached = Stage.S2_BOOT

    # the guest died (kernel oops in the driver's code, a hang) before the
    # agent reported: what is missing from the report says nothing about the
    # device, so say what happened instead of "not enumerated"
    if not rep.finished and rep.kernel_issues and not (rep.sdiodevs or rep.usbdevs or rep.i2cdevs or rep.lspci):
        ev.failed = Stage.S3_ENUM
        tail = [l for l in serial.splitlines() if l.strip()][-40:]
        ev.details = ("The guest kernel crashed (or hung) while the driver ran, before the test agent could "
                      "report the device: nothing below says the device was not found. The kernel's report is "
                      "listed under kernel problems. The last console lines:\n```\n" + "\n".join(tail)[-3000:]
                      + "\n```")
        ev.hints.append("Find the driver function in the crash's call trace and the device response that "
                        "led there (a status/length/ID the driver trusted); fix that in the device so the "
                        "driver takes its normal path.")
        return ev

    # S3 -----------------------------------------------------------------
    ok, info = bus.enumerated(rep, facts)
    if not ok:
        ev.failed = Stage.S3_ENUM
        title, view = bus.enumeration_view(rep)
        ev.details = (f"The device was not enumerated with IDs the driver matches. {info}\n"
                      f"{title}:\n```\n" + "\n".join(view[:40]) + "\n```")
        return ev
    ev.reached = Stage.S3_ENUM

    # S4 -----------------------------------------------------------------
    if rep.modprobe_rc not in (0, None):
        ev.failed = Stage.S4_PROBE
        ev.details = f"modprobe {facts.module} failed (rc={rep.modprobe_rc}): {rep.modprobe_msg}"
        return ev
    if not rep.bound and rep.prebound:
        # first probe bound; the harness then unbound (remove()) and bound again
        # to measure coverage, and that second probe failed
        ev.failed = Stage.S4_PROBE
        ev.details = ("The driver bound on the first probe, but after remove() a second probe of the same "
                      "device failed: the device does not return to its power-on state when the driver "
                      "resets/re-initialises it.\n"
                      f"Driver/kernel messages:\n```\n{_driver_dmesg(rep, facts)}\n```\n{_hits_summary(rep, facts)}")
        ev.hints.append("Make the reset path (reset register / reset bits the driver writes in probe or remove) "
                        "restore every register, ring pointer and the interrupt state to power-on defaults.")
        return ev
    if not rep.bound:
        ev.failed = Stage.S4_PROBE
        ev.details = ("The driver loaded but did not bind: its probe() failed or rejected the device.\n"
                      f"Driver/kernel messages:\n```\n{_driver_dmesg(rep, facts)}\n```\n{_hits_summary(rep, facts)}")
        if rep.deferred:
            ev.details += ("\nThe driver core deferred these probes (a resource the driver asks for is "
                           "missing):\n```\n" + "\n".join(rep.deferred[:10]) + "\n```")
            ev.hints.append("A deferred probe waits for a resource (clock, reset, GPIO, regulator, PHY, DMA "
                            "channel, ...). Provide it in the device's device-tree node with the vdevgen "
                            "providers, or don't reference it if the driver treats it as optional.")
        ev.hints.append("Find where probe() returns an error for this device: a register value, ID/revision "
                        "check, reset/ready bit, EEPROM/PHY read or BAR the driver expects.")
        return ev
    ev.reached = Stage.S4_PROBE

    # S5 -----------------------------------------------------------------
    expected = set().union(*(IFACE_CLASSES.get(s, set()) for s in facts.subsystems)) if facts.subsystems else set()
    got = {i.subsystem for i in rep.ifaces}
    if expected and not (got & expected):
        ev.failed = Stage.S5_IFACE
        ev.details = (f"The driver bound but its interface did not appear (expected one of {sorted(expected)}, "
                      f"found {sorted(got) or 'nothing'}).\n```\n{_driver_dmesg(rep, facts)}\n```\n{_hits_summary(rep, facts)}")
        return ev
    ev.reached = Stage.S5_IFACE

    # S6 -----------------------------------------------------------------
    payload_hit = {k: v for k, v in fuzz_points.items() if v.get("kind") == "payload" and int(v.get("hits", 0)) > 0}
    data = rep.data_observed()
    dp_ran = any(v > 0 for v in ev.data_path_hits.values())
    problems = []
    if not data:
        problems.append("No inbound data reached user space: " + _io_summary(rep))
    if generated and require_hooks and not payload_hit:
        problems.append("No PAYLOAD fuzz point was hit: inbound data does not flow through "
                        "vdev_fuzz_buf()/VDEV_FUZZ_DATA. Points hit: "
                        + (", ".join(f"{k}({v['kind']},{v['hits']})" for k, v in fuzz_points.items()) or "none"))
    if problems:
        ev.failed = Stage.S6_DATA
        ev.details = "\n".join(problems) + "\n" + _hits_summary(rep, facts)
        if not dp_ran and "comedi" in facts.subsystems:
            ev.hints.append("None of the driver's insn_bits / insn_read callbacks ran: the board must attach "
                            "(auto_attach succeeds) with its input subdevices, which the COMEDI_INSN reads "
                            "then reach; no interrupt is needed.")
        elif not dp_ran:
            ev.hints.append("The driver's RX/interrupt path never ran: the device must raise its interrupt "
                            "and deliver data (timer-driven) once the driver enables it.")
        return ev
    ev.reached = Stage.S6_DATA
    ev.details = _io_summary(rep) + "\n" + _hits_summary(rep, facts)
    return ev


def _io_summary(rep: GuestReport) -> str:
    parts = []
    for n in rep.net:
        parts.append("net " + " ".join(f"{k}={v}" for k, v in n.items()))
    for b in rep.bt:
        parts.append("bluetooth " + " ".join(f"{k}={v}" for k, v in b.items()))
    for r in rep.reads:
        parts.append("read " + " ".join(f"{k}={v}" for k, v in r.items()))
    for k, v in rep.sensors.items():
        parts.append(f"sensor {k}={v}")
    return "; ".join(parts) or "no interface could be exercised"
