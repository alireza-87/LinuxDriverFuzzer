"""Which devices QEMU already emulates, from its source tree, so that drivers
for them can be marked (and left out of benchmarks: the model may recall
QEMU's real device instead of generating one).

Per QEMU source file it collects:
  * PCI: vendor_id / device_id / class_id values (class_init and info tables);
  * USB: idVendor / idProduct and device/interface class, subclass, protocol;
  * names: QOM type names (`#define TYPE_X "name"`), matched against I2C/SPI/
    platform id-table names;
  * device-tree compatibles ("vendor,model" strings).

A driver matches when one entry of its id table fits one file's values
(PCI_ANY_ID / missing fields are wildcards). It is a heuristic: the result
names the QEMU file, so a match can be checked.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_DEFINE = re.compile(r"^\s*#\s*define\s+(\w+)\s+(?:\(\s*)?(0[xX][0-9a-fA-F]+|\d+|\w+)\b", re.M)
_TYPE_NAME = re.compile(r'^\s*#\s*define\s+TYPE_\w+\s+"([^"]+)"', re.M)
_COMPAT = re.compile(r'"([a-z0-9][a-z0-9-]*,[a-z0-9][a-z0-9.,_+-]*(?:\\0[a-z0-9][a-z0-9-]*,[a-z0-9][a-z0-9.,_+-]*)*)"')
ANY = -1
UNRES = -2          # a field written as a macro that could not be resolved: never a wildcard
# PCI vendor IDs that belong to QEMU itself: any driver for them drives a QEMU device
QEMU_PCI_VENDORS = {0x1AF4: "virtio / Red Hat", 0x1B36: "Red Hat QEMU"}


@dataclass
class FileIds:
    path: str
    pci_vendors: set[int] = field(default_factory=set)
    pci_devices: set[int] = field(default_factory=set)
    pci_classes: set[int] = field(default_factory=set)     # 16-bit: class << 8 | subclass
    pci_progifs: set[int] = field(default_factory=set)     # programming interface bytes set in config
    usb_vendors: set[int] = field(default_factory=set)
    usb_products: set[int] = field(default_factory=set)
    usb_classes: dict[str, set[int]] = field(default_factory=dict)   # if_class, if_subclass, ...


@dataclass
class Catalog:
    files: list[FileIds] = field(default_factory=list)
    names: dict[str, str] = field(default_factory=dict)        # lowercase type name -> file
    compatibles: dict[str, str] = field(default_factory=dict)  # compatible -> file


def _num(v: str, defines: dict[str, str], depth: int = 0) -> int | None:
    v = v.strip().strip("()").strip()
    try:
        return int(v, 0)
    except ValueError:
        pass
    if depth < 6 and v in defines:
        return _num(defines[v], defines, depth + 1)
    return None


_USB_FIELDS = {"bInterfaceClass": "if_class", "bInterfaceSubClass": "if_subclass",
               "bInterfaceProtocol": "if_protocol", "bDeviceClass": "dev_class",
               "bDeviceSubClass": "dev_subclass", "bDeviceProtocol": "dev_protocol"}


_BOARD_DIRS = ("hw/arm/", "hw/ppc/", "hw/riscv/", "hw/mips/", "hw/sparc", "hw/m68k/", "hw/sh4/",
               "hw/xtensa/", "hw/loongarch/", "hw/s390x/", "hw/hppa/", "hw/microblaze/", "hw/openrisc/",
               "hw/alpha/", "hw/avr/", "hw/rx/", "hw/tricore/", "hw/i386/")


def _prefer(d: dict[str, str], key: str, rel: str) -> None:
    """keep the device's own file over a board file that mentions it"""
    old = d.get(key)
    if old is None or (old.startswith(_BOARD_DIRS) and not rel.startswith(_BOARD_DIRS)):
        d[key] = rel


def build(qemu_src: Path, linux_src: Path | None = None) -> Catalog:
    hw = qemu_src / "hw"
    defines: dict[str, str] = {}
    texts: dict[Path, str] = {}
    # hw/vdevgen holds the devices vdevgen generated itself, not QEMU's own
    for p in [*sorted((qemu_src / "include").rglob("*.h")),
              *sorted(f for f in hw.rglob("*.[ch]") if "vdevgen" not in f.relative_to(hw).parts)]:
        t = p.read_text(errors="replace")
        texts[p] = t
        for name, val in _DEFINE.findall(t):
            defines.setdefault(name, val)
    # USB class macros QEMU uses come from its own headers; Linux names as fallback
    if linux_src:
        for rel in ("include/uapi/linux/usb/ch9.h", "include/uapi/linux/usb/cdc.h"):
            f = linux_src / rel
            if f.is_file():
                for name, val in _DEFINE.findall(f.read_text(errors="replace")):
                    defines.setdefault(name, val)

    cat = Catalog()
    for p, t in texts.items():
        rel = str(p.relative_to(qemu_src))
        if p.suffix == ".h" and not rel.startswith("hw/"):
            for name in _TYPE_NAME.findall(t):
                _prefer(cat.names, name.lower(), rel)
            continue
        for name in _TYPE_NAME.findall(t):
            _prefer(cat.names, name.lower(), rel)
        if "compatible" in t:
            for s in _COMPAT.findall(t):
                for c in s.split("\\0"):
                    _prefer(cat.compatibles, c, rel)
        fi = FileIds(path=rel)
        for key, dest in (("vendor_id", fi.pci_vendors), ("device_id", fi.pci_devices),
                          ("class_id", fi.pci_classes)):
            for v in re.findall(rf"\b{key}\s*=\s*([A-Za-z0-9_]+)\s*[;,]", t):
                n = _num(v, defines)
                if n:
                    dest.add(n)
        for v in re.findall(r"PCI_CLASS_PROG\s*\]\s*[=,]\s*([A-Za-z0-9_]+)", t):
            n = _num(v, defines)
            if n is not None:
                fi.pci_progifs.add(n)
        for key, dest in (("idVendor", fi.usb_vendors), ("idProduct", fi.usb_products)):
            for v in re.findall(rf"\.{key}\s*=\s*([A-Za-z0-9_]+)", t):
                n = _num(v, defines)
                if n is not None:
                    dest.add(n)
        for src, dst in _USB_FIELDS.items():
            for v in re.findall(rf"\.{src}\s*=\s*([A-Za-z0-9_]+)", t):
                n = _num(v, defines)
                if n is not None:
                    fi.usb_classes.setdefault(dst, set()).add(n)
        if fi.pci_vendors or fi.usb_vendors or fi.usb_classes:
            cat.files.append(fi)
    return cat


def _val(fields: dict[str, str], key: str) -> int | None:
    """an id field as a number; ANY for wildcards; None when absent; UNRES when unresolved"""
    v = fields.get(key)
    if v is None:
        return None
    v = re.sub(r"/\*.*?\*/", "", v).strip().strip("()").strip()
    if "ANY" in v:
        return ANY
    try:
        n = int(v.rstrip("uUlL") or "x", 0)
    except ValueError:
        return UNRES
    return ANY if n in (0xFFFF, 0xFFFFFFFF) and key in ("vendor", "device") else n


def _pci_match(f: dict[str, str], cat: Catalog) -> str | None:
    ven, dev, cls = _val(f, "vendor"), _val(f, "device"), _val(f, "class")
    mask = _val(f, "class_mask")
    if f.get("class_mask", "").replace(" ", "") in ("~0", "~0U", "0xffffff", "0xFFFFFF"):
        mask = 0xFFFFFF
    if UNRES in (ven, dev, cls) or (cls not in (None, ANY) and mask == UNRES):
        return None                                   # can't compare what we couldn't resolve
    if dev in (None, ANY) and cls in (None, ANY):
        # vendor alone (or nothing) says little, unless the vendor is QEMU's own
        return f"QEMU's own PCI vendor {ven:#06x}: {QEMU_PCI_VENDORS[ven]}" if ven in QEMU_PCI_VENDORS else None
    for fi in cat.files:
        if not fi.pci_vendors:
            continue
        if ven not in (None, ANY) and ven not in fi.pci_vendors:
            continue
        if dev not in (None, ANY) and dev not in fi.pci_devices:
            continue
        if cls not in (None, ANY):
            m = mask if mask not in (None, ANY) else 0xFFFFFF
            # QEMU's class_id has no programming-interface byte; it is set in config
            # space (PCI_CLASS_PROG) when it matters (EHCI 0x20, xHCI 0x30, AHCI 0x01)
            cands = ({(c << 8) | p for c in fi.pci_classes for p in fi.pci_progifs} if fi.pci_progifs
                     else {(c << 8) | (cls & 0xFF) for c in fi.pci_classes})
            if not any((c & m) == (cls & m) for c in cands):
                continue
        return fi.path
    return None


def _usb_match(f: dict[str, str], cat: Catalog) -> str | None:
    ven, prod = _val(f, "vendor"), _val(f, "product")
    cls_keys = [k for k in ("if_class", "if_subclass", "if_protocol", "dev_class", "dev_subclass", "dev_protocol")
                if _val(f, k) not in (None, ANY)]
    if UNRES in (ven, prod) or any(_val(f, k) == UNRES for k in cls_keys):
        return None                                   # can't compare what we couldn't resolve
    if not cls_keys and (ven in (None, ANY) or prod in (None, ANY)):
        return None                                   # vendor alone says little
    for fi in cat.files:
        if ven not in (None, ANY):
            if ven not in fi.usb_vendors:
                continue
            if prod not in (None, ANY) and prod not in fi.usb_products:
                continue
        if cls_keys and not all(_val(f, k) in fi.usb_classes.get(k, set()) for k in cls_keys):
            continue
        if ven in (None, ANY) and _val(f, "if_class") in (None, 0xFF) and _val(f, "dev_class") in (None, 0xFF):
            continue                                  # vendor-specific class alone: not a match
        return fi.path
    return None


def match(bus: str, ids: list, cat: Catalog) -> str:
    """'' or a short reason: the QEMU file (or type/compatible) that emulates
    a device this driver's id table accepts"""
    for i in ids:
        f = i.fields
        if bus == "pci":
            r = _pci_match(f, cat)
        elif bus == "usb":
            r = _usb_match(f, cat)
        else:
            r = None
        if not r and f.get("compatible") in cat.compatibles:
            r = f"{cat.compatibles[f['compatible']]} ({f['compatible']})"
        if not r and len(f.get("name", "")) >= 4 and f["name"].lower() in cat.names:
            r = f"{cat.names[f['name'].lower()]} ({f['name']})"
        if r:
            return r if "(" in r else f"{r} ({i.short()[:60]})"
    return ""
