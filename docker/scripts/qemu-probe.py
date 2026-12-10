#!/usr/bin/env python3
"""Ask a QEMU binary about its own devices (run in the builder container by
pipeline/selftest.py).

  qemu-probe.py QEMU MACHINE

For every device type `-device help` lists on a PCI, USB or I2C bus (QEMU's
own: not the vdevgen-* devices vdevgen generated): its
properties (`-device <type>,help`: netdev=, chardev=, drive=, audiodev= say
which backend it needs). PCI devices are also created on the machine (paused,
with null backends) and report their IDs (QMP query-pci) and the buses they
provide to other devices (`info qtree`: IDE, SCSI, HDA, USB, SD). Prints one
line: QEMU-PROBE-JSON {...}.
"""
import json
import re
import subprocess
import sys

BUSES = ("PCI", "PCIE", "usb-bus", "i2c-bus")
_HELP = re.compile(r'^name "([^"]+)"(?:, bus ([\w-]+))?(?:, alias "[^"]*")*(?:, desc "([^"]*)")?(.*)$')


def run(argv, stdin=None, timeout=30):
    try:
        r = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timed out"


def device_list(qemu, machine):
    _, out, _ = run([qemu, "-machine", machine, "-device", "help"])
    devs = {}
    for line in out.splitlines():
        m = _HELP.match(line.strip())
        # vdevgen-*: devices vdevgen generated (hw/vdevgen), built into the same binary
        if m and m.group(2) in BUSES and "no-user" not in m.group(4) and not m.group(1).startswith("vdevgen"):
            devs[m.group(1)] = {"bus": m.group(2), "desc": m.group(3) or ""}
    return devs


def properties(qemu, machine, name):
    _, out, _ = run([qemu, "-machine", machine, "-device", f"{name},help"])
    return sorted(set(re.findall(r"^\s+([\w.-]+)=<", out, re.M)))


def null_backends(props):
    """the backends a device's properties ask for, as null ones"""
    args, opts = [], []
    if "netdev" in props:
        args += ["-netdev", "user,id=pnet"]
        opts.append("netdev=pnet")
    if "chardev" in props:
        args += ["-chardev", "null,id=pchr"]
        opts.append("chardev=pchr")
    if "drive" in props:
        args += ["-blockdev", "driver=null-co,node-name=pdisk"]
        opts.append("drive=pdisk")
    if "audiodev" in props:
        args += ["-audiodev", "none,id=psnd"]
        opts.append("audiodev=psnd")
    return args, opts


def child_buses(qtree):
    """the buses listed under the device with id "dut" in `info qtree`"""
    lines = qtree.splitlines()
    out = []
    for i, line in enumerate(lines):
        if re.match(r'\s*dev: [^,]+, id "dut"', line):
            ind = len(line) - len(line.lstrip())
            for j in range(i + 1, len(lines)):
                l2 = lines[j]
                ind2 = len(l2) - len(l2.lstrip())
                if l2.strip() and ind2 <= ind:
                    break
                m = re.match(r"\s*bus: (\S+)", l2)
                if m and ind2 == ind + 2:
                    t = re.match(r"\s*type (\S+)", lines[j + 1]) if j + 1 < len(lines) else None
                    out.append({"name": m.group(1), "type": t.group(1) if t else ""})
            break
    return out


def create(qemu, machine, name, props, needs=()):
    """create the device (paused) and read its PCI IDs and child buses;
    needs: properties it refused to be created without (nvme: serial=)"""
    args, opts = null_backends(props)
    dev = ",".join([name, "id=dut", *opts, *needs])
    qmp = "".join(json.dumps(c) + "\n" for c in (
        {"execute": "qmp_capabilities"},
        {"execute": "query-pci"},
        {"execute": "human-monitor-command", "arguments": {"command-line": "info qtree"}},
        {"execute": "quit"}))
    rc, out, err = run([qemu, "-machine", machine, "-nodefaults", "-display", "none", "-S",
                        "-qmp", "stdio", *args, "-device", dev], stdin=qmp)
    returns = []
    for line in out.splitlines():
        try:
            o = json.loads(line)
        except ValueError:
            continue
        if "return" in o:
            returns.append(o["return"])
    if len(returns) < 3:
        msg = " ".join((err or out).split())
        m = re.search(r"\b([\w-]+) property not set", msg)
        if m and m.group(1) in props and not needs:
            return create(qemu, machine, name, props, [f"{m.group(1)}=vdevgen1"])
        return {"error": msg[:300] or f"QEMU exited with {rc}"}
    pci = None
    for bus in returns[1]:
        for d in bus.get("devices", []):
            if d.get("qdev_id") == "dut":
                i = d.get("id", {})
                pci = {"vendor": i.get("vendor"), "device": i.get("device"),
                       "subvendor": i.get("subsystem-vendor"), "subdevice": i.get("subsystem"),
                       "class": d.get("class_info", {}).get("class")}
    return {"pci": pci, "needs": list(needs),
            "buses": child_buses(returns[2] if isinstance(returns[2], str) else "")}


def main():
    qemu, machine = sys.argv[1], sys.argv[2]
    devs = device_list(qemu, machine)
    for name, d in devs.items():
        d["props"] = properties(qemu, machine, name)
        if d["bus"] in ("PCI", "PCIE"):
            d.update(create(qemu, machine, name, d["props"]))
    print("QEMU-PROBE-JSON " + json.dumps(devs))


if __name__ == "__main__":
    main()
