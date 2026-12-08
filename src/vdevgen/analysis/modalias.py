"""Device IDs from a compiled module's `alias=` entries (its .modinfo).

The match tables in the source are read with regexes (buses/*.py). A driver
that builds its table with its own macros (e.g. `DVB_USB_DEV(AFATECH,
AFATECH_AF9005)`) defeats them, and the device then gets no IDs. The
compiler has already expanded every macro in the module's aliases
(scripts/mod/file2alias.c), so after the build they give exactly what the
kernel matches, for any driver.
"""
from __future__ import annotations

import gzip
import lzma
import re
from pathlib import Path

from ..buses.base import DeviceId

_ALIAS = re.compile(rb"alias=([^\x00]+)\x00")


def module_aliases(ko: Path) -> list[str]:
    data = ko.read_bytes()
    if ko.suffix == ".xz":
        data = lzma.decompress(data)
    elif ko.suffix == ".gz":
        data = gzip.decompress(data)
    seen: dict[str, None] = {}
    for m in _ALIAS.finditer(data):
        seen.setdefault(m.group(1).decode(errors="replace"), None)
    return list(seen)


def _hex(v: str, width: int) -> str | None:
    return None if v in ("*", "") else f"0x{int(v, 16):0{width}x}"


def _put(f: dict, key: str, v: str | None) -> None:
    if v is not None:
        f[key] = v


_PCI = re.compile(r"pci:v([0-9A-F]{8}|\*)d([0-9A-F]{8}|\*)sv([0-9A-F]{8}|\*)sd([0-9A-F]{8}|\*)"
                  r"bc([0-9A-F]{2}|\*)sc([0-9A-F]{2}|\*)i([0-9A-F]{2}|\*)\*?")
_USB = re.compile(r"usb:v([0-9A-F]{4}|\*)p([0-9A-F]{4}|\*)d.*?dc([0-9A-F]{2}|\*)dsc([0-9A-F]{2}|\*)"
                  r"dp([0-9A-F]{2}|\*)ic([0-9A-F]{2}|\*)isc([0-9A-F]{2}|\*)ip([0-9A-F]{2}|\*)"
                  r"in([0-9A-F]{2}|\*)\*?")
_SDIO = re.compile(r"sdio:c([0-9A-F]{2}|\*)v([0-9A-F]{4}|\*)d([0-9A-F]{4}|\*)\*?")
_OF = re.compile(r"of:N[^T]*T[^C]*C(.+?)(?:C\*)?$")


def _pci(a: str) -> DeviceId | None:
    m = _PCI.fullmatch(a)
    if not m:
        return None
    f: dict[str, str] = {}
    for k, v in zip(("vendor", "device", "subvendor", "subdevice"), m.groups()[:4]):
        _put(f, k, None if v == "*" else f"0x{int(v, 16) & 0xffff:04x}")
    bc, sc, i = m.groups()[4:]
    if bc != "*":
        cls, mask = int(bc, 16) << 16, 0xff0000
        if sc != "*":
            cls, mask = cls | int(sc, 16) << 8, mask | 0xff00
        if i != "*":
            cls, mask = cls | int(i, 16), mask | 0xff
        f["class"], f["class_mask"] = f"0x{cls:06x}", f"0x{mask:06x}"
    return DeviceId(fields=f, raw=a) if f else None


def _usb(a: str) -> DeviceId | None:
    m = _USB.fullmatch(a)
    if not m:
        return None
    f: dict[str, str] = {}
    _put(f, "vendor", _hex(m.group(1), 4))
    _put(f, "product", _hex(m.group(2), 4))
    for k, v in zip(("dev_class", "dev_subclass", "dev_protocol", "if_class", "if_subclass",
                     "if_protocol", "if_number"), m.groups()[2:]):
        _put(f, k, _hex(v, 2))
    return DeviceId(fields=f, raw=a) if f else None


def _sdio(a: str) -> DeviceId | None:
    m = _SDIO.fullmatch(a)
    if not m:
        return None
    f: dict[str, str] = {}
    _put(f, "vendor", _hex(m.group(2), 4))
    _put(f, "device", _hex(m.group(3), 4))
    _put(f, "class", _hex(m.group(1), 2))
    return DeviceId(fields=f, raw=a) if f else None


def _named(prefix: str):
    def parse(a: str) -> DeviceId | None:
        name = a[len(prefix) + 1:]
        return DeviceId(fields={"name": name}, raw=a) if a.startswith(prefix + ":") and name else None
    return parse


def _of(a: str) -> DeviceId | None:
    m = _OF.fullmatch(a)
    return DeviceId(fields={"compatible": m.group(1)}, raw=a) if m else None


# bus -> alias parsers (file2alias.c formats)
PARSERS = {
    "pci": (_pci,),
    "usb": (_usb,),
    "sdio": (_sdio,),
    "i2c": (_named("i2c"), _of),
    "spi": (_named("spi"), _of),
    "platform": (_of, _named("platform")),
}


def ids_from_aliases(bus: str, aliases: list[str]) -> list[DeviceId]:
    out: list[DeviceId] = []
    seen: set[tuple] = set()
    for a in aliases:
        for parse in PARSERS.get(bus, ()):
            i = parse(a)
            if i is not None:
                key = tuple(sorted(i.fields.items()))
                if key not in seen:
                    seen.add(key)
                    out.append(i)
                break
    return out


def find_ko(module: str, *roots: Path) -> Path | None:
    """the module's .ko (possibly compressed) under the first root that has it"""
    names = {module, module.replace("-", "_"), module.replace("_", "-")}
    for root in roots:
        if not root or not root.is_dir():
            continue
        for p in root.rglob("*.ko*"):
            if p.name.split(".ko")[0] in names and p.suffix in (".ko", ".xz", ".gz", ".zst"):
                return p
    return None
