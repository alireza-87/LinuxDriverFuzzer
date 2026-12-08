"""Parse the guest agent's VDEVGEN: report lines (see rootfs/agent/init)."""
from __future__ import annotations

import re
from pathlib import Path

from pydantic import BaseModel, Field

KERNEL_ISSUE_RE = re.compile(
    r"(BUG: KASAN|BUG: unable to handle|NULL pointer dereference|general protection fault|Oops|kernel BUG at|"
    r"WARNING: CPU:|Call Trace:|Kernel panic|UBSAN:|BUG: sleeping function|"
    r"INFO: task .* blocked|watchdog: BUG: soft lockup|rcu: INFO)"
)
# the guest could not go on: these fail a device. The rest (KASAN, UBSAN,
# WARN_ON, sleep-in-atomic...) are the driver's bugs: reported, but device
# generation is not where they are judged (the fuzz kernel finds them)
FATAL_ISSUE_RE = re.compile(
    r"(BUG: unable to handle|NULL pointer dereference|general protection fault|Oops|kernel BUG at|Kernel panic|"
    r"watchdog: BUG: soft lockup|VM timed out)"
)


def fatal_issues(issues: list[str]) -> list[str]:
    return [i for i in issues if FATAL_ISSUE_RE.search(i)]


PROBE_FAIL_RE = re.compile(r"probe .*failed with error (-?\d+)|probe of (\S+) failed with error (-?\d+)")


class Iface(BaseModel):
    subsystem: str
    name: str
    devname: str = ""
    path: str = ""


class GuestReport(BaseModel):
    booted: bool = False
    finished: bool = False
    kernel: str = ""
    modprobe_rc: int | None = None
    modprobe_msg: str = ""
    drivers: list[str] = Field(default_factory=list)      # "bus/name"
    bound: list[str] = Field(default_factory=list)        # device names (after the profiled re-probe)
    prebound: list[str] = Field(default_factory=list)     # bound by the first, unprofiled probe
    ifaces: list[Iface] = Field(default_factory=list)
    lspci: list[str] = Field(default_factory=list)
    lsusb: list[str] = Field(default_factory=list)
    usbdevs: list[dict] = Field(default_factory=list)
    i2cdevs: list[dict] = Field(default_factory=list)   # I2CDEV: adapter, addr, name, ack
    sdiodevs: list[dict] = Field(default_factory=list)  # SDIODEV: dev, vendor, device, class
    bridge: dict[str, str] = Field(default_factory=dict)  # BRIDGE: pci, modprobe_rc, args, msg
    bridgelog: list[str] = Field(default_factory=list)    # kernel log of the bridge helper / overlay
    spidevs: list[dict] = Field(default_factory=list)     # SPIDEV: dev, modalias, compatible, driver
    platdevs: list[dict] = Field(default_factory=list)    # PLATDEV: dev, modalias, compatible, driver
    deferred: list[str] = Field(default_factory=list)     # devices_deferred: device and reason
    mmclog: list[str] = Field(default_factory=list)     # kernel log lines of the SD/SDIO host   # USBDEV: dev, vendor, product, bcd, class, ..., ifaces
    net: list[dict[str, str]] = Field(default_factory=list)
    bt: list[dict[str, str]] = Field(default_factory=list)      # bluetooth HCI devices
    reads: list[dict[str, str]] = Field(default_factory=list)
    sensors: dict[str, str] = Field(default_factory=dict)
    module_functions: list[str] = Field(default_factory=list)
    hits: dict[str, int] = Field(default_factory=dict)
    dmesg: str = ""
    kernel_issues: list[str] = Field(default_factory=list)
    probe_errors: list[str] = Field(default_factory=list)
    log_lines: list[str] = Field(default_factory=list)

    # ---------------------------------------------------------------- derived
    @property
    def coverage(self) -> float:
        if not self.module_functions:
            return 0.0
        hit = sum(1 for f in self.module_functions if self.hits.get(f, 0) > 0)
        return hit / len(self.module_functions)

    def data_observed(self) -> bool:
        for n in self.net:
            if int(n.get("rx_packets", "0") or 0) > 0:
                return True
        for r in self.reads:
            if int(r.get("bytes", "0") or 0) > 0:
                return True
        for b in self.bt:   # HCI packets captured by a user-space raw HCI socket
            if int(b.get("user_rx_packets", "0") or 0) > 0:
                return True
        return any(not v.lower().startswith(("cat:", "error")) and v != "" for v in self.sensors.values())


def _kv(s: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in re.finditer(r"(\w+)=(\S*)", s):
        out[m.group(1)] = m.group(2)
    return out


def parse(serial: str) -> GuestReport:
    rep = GuestReport()
    in_dmesg = False
    dmesg: list[str] = []
    for raw in serial.splitlines():
        line = raw.rstrip("\r")
        idx = line.find("VDEVGEN:")
        if idx < 0:
            if in_dmesg:
                dmesg.append(line)
            elif KERNEL_ISSUE_RE.search(line):
                rep.kernel_issues.append(line.strip())
            continue
        body = line[idx + len("VDEVGEN:"):]
        tag, _, rest = body.partition(" ")
        if tag == "DMESG-BEGIN":
            in_dmesg = True
        elif tag == "DMESG-END":
            in_dmesg = False
        elif tag == "BOOT":
            rep.booted = True
            rep.kernel = _kv(rest).get("kernel", "")
        elif tag == "MODPROBE":
            m = re.match(r"rc=(-?\d+)\s*msg=(.*)", rest)
            if m:
                rep.modprobe_rc = int(m.group(1))
                rep.modprobe_msg = m.group(2).strip()
        elif tag == "DRIVER":
            kv = _kv(rest)
            rep.drivers.append(f"{kv.get('bus')}/{kv.get('name')}")
        elif tag == "PREBOUND":
            rep.prebound.append(_kv(rest).get("dev", ""))
        elif tag == "BOUND":
            rep.bound.append(_kv(rest).get("dev", ""))
        elif tag == "IFACE":
            kv = _kv(rest)
            rep.ifaces.append(Iface(subsystem=kv.get("subsystem", ""), name=kv.get("name", ""),
                                    devname=kv.get("devname", ""), path=kv.get("path", "")))
        elif tag == "LSPCI":
            rep.lspci.append(rest)
        elif tag == "LSUSB":
            rep.lsusb.append(rest)
        elif tag == "USBDEV":
            rep.usbdevs.append(_kv(rest))
        elif tag == "I2CDEV":
            rep.i2cdevs.append(_kv(rest))
        elif tag == "SDIODEV":
            rep.sdiodevs.append(_kv(rest))
        elif tag == "BRIDGE":
            rep.bridge = _kv(rest)
            rep.bridge["msg"] = rest.partition("msg=")[2].strip()
        elif tag == "BRIDGELOG":
            rep.bridgelog.append(rest.strip())
        elif tag == "SPIDEV":
            rep.spidevs.append(_kv(rest))
        elif tag == "PLATDEV":
            rep.platdevs.append(_kv(rest))
        elif tag == "DEFERRED":
            rep.deferred.append(rest.strip())
        elif tag == "MMC":
            rep.mmclog.append(rest.strip())
        elif tag == "NET":
            rep.net.append(_kv(rest))
        elif tag == "BT":
            rep.bt.append(_kv(rest))
        elif tag == "READ":
            rep.reads.append(_kv(rest))
        elif tag in ("HWMON", "IIO"):
            k, _, v = rest.partition("=")
            rep.sensors[k] = v
        elif tag == "RTC":      # the clock as the driver read it: rtc.since_epoch=<s>
            k, _, v = rest.strip().partition("=")
            rep.sensors[f"rtc.{k}"] = v
        elif tag == "SYM":
            rep.module_functions.append(rest.strip())
        elif tag == "HIT":
            name, _, n = rest.rpartition(" ")
            try:
                rep.hits[name] = rep.hits.get(name, 0) + int(n)
            except ValueError:
                pass
        elif tag == "DONE":
            rep.finished = True
        elif tag == "LOG":
            rep.log_lines.append(rest)
    rep.dmesg = "\n".join(dmesg)
    for l in dmesg:
        if KERNEL_ISSUE_RE.search(l):
            rep.kernel_issues.append(l.strip())
        m = PROBE_FAIL_RE.search(l)
        if m:
            rep.probe_errors.append(l.strip())
    # ftrace reports module functions without the [mod] suffix; kallsyms may
    # list duplicates (static functions with the same name) — dedupe.
    rep.module_functions = sorted(set(rep.module_functions))
    return rep


def parse_fuzz_trace(path: Path) -> dict[str, dict[str, int | str]]:
    """<point> <kind> <hits> <bytes> per line (see qemu-support fuzz.h)."""
    points: dict[str, dict[str, int | str]] = {}
    if not path.is_file():
        return points
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) == 4:
            points[parts[0]] = {"kind": parts[1], "hits": int(parts[2]), "bytes": int(parts[3])}
    return points
