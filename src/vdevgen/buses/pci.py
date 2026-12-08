"""PCI / PCIe bus plugin (x86_64 q35 and arm64 virt both have PCIe)."""
from __future__ import annotations

import re
from pathlib import Path

from .base import BusPlugin, DeviceId, id_tables, resolve, expand_macros, function_macros

_MACRO = re.compile(r"\b(PCI_DEVICE|PCI_VDEVICE|PCI_DEVICE_SUB|PCI_DEVICE_CLASS|PCI_DEVICE_DATA)\s*\(([^)]*)\)")
_HEX4 = re.compile(r"^0[xX][0-9a-fA-F]+$")


def _norm(v: str) -> str:
    if _HEX4.match(v):
        return f"0x{int(v, 16):04x}"
    if v.isdigit():
        return f"0x{int(v):04x}"
    return v


class PciBus(BusPlugin):
    name = "pci"
    title = "PCI/PCIe"
    implemented = True
    arches = ("x86_64", "arm64")
    registration = (r"\bmodule_pci_driver\s*\(", r"\bpci_register_driver\s*\(", r"\bstruct\s+pci_driver\b")
    prompt_template = "buses/pci.md.j2"

    def extract_ids(self, text: str, defines: dict[str, str]) -> list[DeviceId]:
        ids: list[DeviceId] = []
        macros = function_macros(text)
        std = {"PCI_DEVICE", "PCI_VDEVICE", "PCI_DEVICE_SUB", "PCI_DEVICE_CLASS", "PCI_DEVICE_DATA"}
        for body in id_tables(text, "pci_device_id"):
            # entries written as the driver's own macros, e.g. INTEL_E1000_ETHERNET_DEVICE(0x1000),
            # only get their braces when expanded
            body = expand_macros(body, macros, std)
            for entry in re.findall(r"\{([^{}]*(?:\([^()]*\)[^{}]*)*)\}", body):
                entry = expand_macros(entry.strip(), macros, std).strip()
                if not entry or entry in ("0,", "0", "", ","):
                    continue
                m = _MACRO.search(entry)
                f: dict[str, str] = {}
                if m:
                    kind, args = m.group(1), [a.strip() for a in m.group(2).split(",")]
                    if kind == "PCI_VDEVICE" and len(args) >= 2:
                        f["vendor"] = resolve(f"PCI_VENDOR_ID_{args[0]}", defines)
                        f["device"] = resolve(args[1], defines)
                    elif kind == "PCI_DEVICE_DATA" and len(args) >= 2:
                        f["vendor"] = resolve(f"PCI_VENDOR_ID_{args[0]}", defines)
                        f["device"] = resolve(f"PCI_DEVICE_ID_{args[0]}_{args[1]}", defines)
                    elif kind == "PCI_DEVICE_CLASS" and args:
                        f["class"] = resolve(args[0], defines)
                        if len(args) > 1:
                            f["class_mask"] = resolve(args[1], defines)
                    elif len(args) >= 2:
                        f["vendor"] = resolve(args[0], defines)
                        f["device"] = resolve(args[1], defines)
                        if kind == "PCI_DEVICE_SUB" and len(args) >= 4:
                            f["subvendor"] = resolve(args[2], defines)
                            f["subdevice"] = resolve(args[3], defines)
                else:
                    vals = [v.strip() for v in entry.split(",") if v.strip()]
                    if len(vals) >= 2 and not vals[0].startswith("."):
                        f["vendor"] = resolve(vals[0], defines)
                        f["device"] = resolve(vals[1], defines)
                    else:  # designated initialisers: .vendor = X, .device = Y
                        for k in ("vendor", "device", "subvendor", "subdevice", "class", "class_mask"):
                            mm = re.search(rf"\.{k}\s*=\s*([^,]+)", entry)
                            if mm:
                                f[k] = resolve(mm.group(1), defines)
                f = {k: _norm(v) for k, v in f.items()}
                if f:
                    ids.append(DeviceId(fields=f, raw=entry[:160]))
        return ids

    def reference_sources(self, qemu_src: Path) -> list[tuple[str, str]]:
        out = []
        for rel in ("hw/misc/edu.c",):
            p = qemu_src / rel
            if p.is_file():
                out.append((rel, p.read_text(errors="replace")))
        return out

    def qemu_parent_type(self) -> str:
        return "TYPE_PCI_DEVICE"

    def device_args(self, type_name: str, props_help: str, facts=None, out_dir=None) -> list[str]:
        opts = type_name
        if re.search(r"^\s*netdev=", props_help, re.M):
            return ["-netdev", "user,id=vdevnet0", "-device", f"{opts},netdev=vdevnet0"]
        return ["-device", opts]

    def enumerated(self, report, facts) -> tuple[bool, str]:
        seen = set()
        for line in report.lspci:
            for v, d in re.findall(r"\[([0-9a-f]{4}):([0-9a-f]{4})\]", line):
                seen.add((f"0x{v}", f"0x{d}"))
        want = [(i.fields.get("vendor"), i.fields.get("device")) for i in facts.ids]
        for v, d in want:
            for sv, sd in seen:
                if (v in (sv, "PCI_ANY_ID", None)) and (d in (sd, "PCI_ANY_ID", None)):
                    return True, f"{sv}:{sd}"
        if any("class" in i.fields for i in facts.ids) and seen:
            return True, "class match (not verified)"
        return False, f"lspci saw {sorted(seen)}; driver matches {want[:6]}"
