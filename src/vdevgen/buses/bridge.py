"""SPI and platform (MMIO / device-tree) bus plugins (x86_64).

The q35 machine has no SPI controller and no device tree, so both buses go
through the vdevgen bridge (qemu-support/hw/vdevgen/vdevgen-bridge.c), a PCI
device that hosts the generated device:

  * SPI: the generated device is an SSI peripheral on the bridge's SPI bus;
  * platform: the generated device is a SysBusDevice whose MMIO regions the
    bridge maps at a fixed guest-physical window, interrupt lines routed
    through the bridge.

In the guest, the bridge helper module (rootfs/agent/kmod/vdevgen_bridge.c)
applies the device-tree overlay built from the device's `vdevgen-dt` comment
(buses/devtree.py), serves interrupts, clocks, resets and GPIOs to it, and
creates the SPI device on its SPI controller, or the platform device. On a
kernel without device-tree support on x86 (before 6.6), or without a
`vdevgen-dt` node, the device is created by name instead (`spi_modalias=`,
`plat_name=`): the driver then gets no device-tree properties.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..config import paths
from . import devtree
from .base import BusPlugin, DeviceId, matchable_id_tables

BRIDGE = "vdevgen-bridge"
OVERLAY = "overlay.dtbo"

# a driver that is one function of a multi-function chip: it takes its
# parent device's data (regmap, driver data, platform data of the MFD core)
_MFD_CHILD = re.compile(
    r"\b(?:dev_get_drvdata|dev_get_regmap|dev_get_platdata)\s*\(\s*&?\s*\w+(?:->|\.)(?:dev\.)?parent\b"
    r"|\bto_platform_device\s*\(\s*&?\s*\w+(?:->|\.)(?:dev\.)?parent\b"
    r"|\b\w+(?:->|\.)dev\.parent->(?:platform_data|driver_data)\b"
    r"|\bdev_get_drvdata\s*\(\s*\w+->parent\s*\)")


def _of_ids(text: str) -> list[DeviceId]:
    ids = []
    for _, body in matchable_id_tables(text, "of_device_id", "of"):
        for m in re.finditer(r"\.compatible\s*=\s*\"([^\"]+)\"", body):
            ids.append(DeviceId(fields={"compatible": m.group(1)}, raw=m.group(0)))
    return ids


def _names(text: str, struct: str, bus: str) -> list[DeviceId]:
    ids = []
    for _, body in matchable_id_tables(text, struct, bus):
        for m in re.finditer(r"\{\s*(?:\.name\s*=\s*)?\"([^\"]+)\"", body):
            ids.append(DeviceId(fields={"name": m.group(1)}, raw=m.group(0)))
    return ids


def _qemu_opt(v: str) -> str:
    return v.replace(",", ",,")


class BridgeBus(BusPlugin):
    """common part: the bridge, the overlay, the guest's device report"""
    implemented = True
    arches = ("x86_64",)
    kind = ""                       # devtree.overlay_source kind
    child_prop = ""                 # vdevgen-bridge property naming the generated type

    def compatibles(self, facts) -> list[str]:
        return [i.fields["compatible"] for i in facts.ids if "compatible" in i.fields]

    def names(self, facts) -> list[str]:
        return [i.fields["name"] for i in facts.ids if "name" in i.fields]

    def device_args(self, type_name: str, props_help: str, facts=None, out_dir: Path | None = None) -> list[str]:
        arg = f"{BRIDGE},{self.child_prop}={type_name}"
        if out_dir is not None and (out_dir / OVERLAY).is_file():
            arg += ",dtb=" + _qemu_opt(paths().to_container(out_dir / OVERLAY))
        return ["-device", arg]

    def prepare_device(self, code: str, out_dir: Path, ksrc: Path) -> str:
        """compile the device's device-tree node into out_dir/overlay.dtbo;
        "" or the errors. No `vdevgen-dt` node with a compatible: no overlay
        (the device is created by name)."""
        (out_dir / OVERLAY).unlink(missing_ok=True)
        parts = devtree.extract(code)
        if "compatible" not in parts["dt"]:
            return ""
        err = devtree.compile_overlay(devtree.overlay_source(self.kind, parts), out_dir / OVERLAY, ksrc)
        if err:
            return ("The device-tree node (the `vdevgen-dt` comment) does not compile. The overlay built "
                    f"from it is {out_dir.name}/overlay.dts; the preprocessor/dtc said:\n```\n{err}\n```")
        return ""

    def reference_sources(self, qemu_src: Path) -> list[tuple[str, str]]:
        out = []
        for rel in self.references:
            p = qemu_src / rel
            if p.is_file():
                out.append((rel, p.read_text(errors="replace")))
        return out

    references: tuple[str, ...] = ()

    def extract_info(self, text, defines):
        return {"platdata": True} if re.search(r"\bdev_get_platdata\s*\(", text) else {}

    def warnings(self, facts) -> list[str]:
        w = []
        if (facts.bus_info or {}).get("platdata"):
            w.append("the driver reads board platform data (dev_get_platdata); the generated device is "
                     "described by a device-tree node instead, so code paths that need platform data fail")
        return w

    def _bridge_problem(self, report) -> str:
        """why the bridge did not create the device (from its log)"""
        if not report.bridge:
            return "the guest found no vdevgen bridge (PCI 1234:11db): QEMU did not attach it"
        if report.bridge.get("modprobe_rc") not in ("0", None):
            return f"the bridge helper module failed to load: {report.bridge.get('msg', '')}"
        return ""

    def enumeration_view(self, report) -> tuple[str, list[str]]:
        devs = [" ".join(f"{k}={v}" for k, v in d.items()) for d in self._devices(report)]
        return (f"{self.title} devices the bridge created, and the bridge helper's kernel log",
                (devs or ["(no device)"]) + ["--- log:"] + report.bridgelog[-25:])

    def _devices(self, report) -> list[dict]:
        return []

    def enumerated(self, report, facts) -> tuple[bool, str]:
        prob = self._bridge_problem(report)
        if prob:
            return False, prob
        devs = self._devices(report)
        if not devs:
            return False, ("the bridge helper created no device: see its log below (a device-tree overlay "
                           "error, or no name to create the device by)")
        compat, names = set(self.compatibles(facts)), set(self.names(facts))
        mod = (facts.driver_struct_name or facts.module).replace("-", "_")
        for d in devs:
            dc = {c for c in d.get("compatible", "").split(";") if c}
            alias = d.get("modalias", "")
            tail = alias.split(":", 1)[-1]
            if (dc & compat) or tail in names or tail.replace("-", "_") == mod or \
                    self._name_matches(d, names, mod):
                return True, f"{d.get('dev')} ({d.get('compatible') or alias})"
        return False, ("the device was created, but with no compatible string or name the driver matches "
                       f"(driver compatibles: {sorted(compat)[:6]}, names: {sorted(names)[:6]})")

    def _name_matches(self, d: dict, names: set[str], mod: str) -> bool:
        return False


class SpiBus(BridgeBus):
    name, title = "spi", "SPI"
    registration = (r"\bmodule_spi_driver\s*\(", r"\bspi_register_driver\s*\(", r"\bstruct\s+spi_driver\b")
    prompt_template = "buses/spi.md.j2"
    kind, child_prop = "spi", "spi"
    references = ("hw/display/ssd0323.c",)

    def extract_ids(self, text, defines):
        return _names(text, "spi_device_id", "spi") + _of_ids(text)

    def modalias(self, facts) -> str:
        """the name the device is created by without a device tree: a
        spi_device_id entry (the module's chip if listed), else the first
        compatible without its vendor (the SPI core matches that against
        the id table), else the driver's name"""
        names = self.names(facts)
        mod = facts.module.replace("-", "_")
        for n in names:
            if n.replace("-", "_") in (mod, mod.split("_", 1)[-1]):
                return n
        if names:
            return names[0]
        for c in self.compatibles(facts):
            return c.split(",")[-1]
        return facts.driver_struct_name or facts.module

    def kernel_args(self, type_name: str, facts) -> str:
        return f"vdevgen.bridge.spi_modalias={self.modalias(facts)}"

    def qemu_parent_type(self) -> str:
        return "TYPE_SSI_PERIPHERAL"

    def attach_problem(self, facts) -> str:
        return ""

    def _devices(self, report) -> list[dict]:
        return report.spidevs

    def _name_matches(self, d, names, mod) -> bool:
        return d.get("modalias", "").split(":", 1)[-1] in names


class PlatformBus(BridgeBus):
    name, title = "platform", "Platform/device-tree (MMIO)"
    registration = (r"\bmodule_platform_driver(?:_probe)?\s*\(", r"\bplatform_driver_register\s*\(",
                    r"\bplatform_driver_probe\s*\(", r"\bstruct\s+platform_driver\b",
                    r"\bbuiltin_platform_driver\s*\(")
    prompt_template = "buses/platform.md.j2"
    kind, child_prop = "platform", "mmio"
    references = ("hw/rtc/pl031.c",)

    def extract_ids(self, text, defines):
        return _of_ids(text) + _names(text, "platform_device_id", "platform")

    def extract_info(self, text, defines):
        info: dict = super().extract_info(text, defines)
        if _MFD_CHILD.search(text):
            info["mfd_child"] = _MFD_CHILD.search(text).group(0)
        if re.search(r"\.acpi_match_table\s*=", text) and not re.search(r"\.of_match_table\s*=", text):
            info["acpi_only"] = True
        return info

    def plat_name(self, facts) -> str:
        """the name a device is created by without a device tree: a
        platform_device_id entry, else the driver's name"""
        names = self.names(facts)
        return names[0] if names else (facts.driver_struct_name or facts.module)

    def kernel_args(self, type_name: str, facts) -> str:
        return f"vdevgen.bridge.plat_name={self.plat_name(facts)}"

    def qemu_parent_type(self) -> str:
        return "TYPE_SYS_BUS_DEVICE"

    def attach_problem(self, facts) -> str:
        info = facts.bus_info or {}
        if info.get("mfd_child"):
            return ("the driver is one function of a multi-function chip: it uses its parent device's data "
                    f"(`{info['mfd_child']}`), which only the parent chip's driver provides; generating the "
                    "parent chip with it is not supported")
        return ""

    def warnings(self, facts) -> list[str]:
        w = super().warnings(facts)
        if (facts.bus_info or {}).get("acpi_only"):
            w.append("the driver matches ACPI devices (no device-tree table); the device is created by the "
                     "driver's name, without ACPI properties")
        return w

    def _devices(self, report) -> list[dict]:
        return report.platdevs

    def _name_matches(self, d, names, mod) -> bool:
        dev = d.get("dev", "")
        return dev in names or dev.replace("-", "_") == mod
