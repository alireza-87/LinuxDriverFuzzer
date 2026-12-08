"""SDIO bus plugin (x86_64): the generated device is an SDIO card (derived
from vdevgen's SDIO card core, qemu-support/hw/vdevgen/vdevgen-sdio.c) on a
PCI SD host controller (`sdhci-pci`, Linux sdhci-pci). The card enumerates on
its own: Linux reads its CCCR/FBR/CIS and probes one sdio_func per function."""
from __future__ import annotations

import re
from pathlib import Path

from .base import BusPlugin, DeviceId, expand_macros, function_macros, matchable_id_tables, resolve

HOST_ID = "vdevsd"
SDIO_BUS = "sd-bus"            # the bus sdhci creates (hw/sd/sdhci.c qbus_init name)

_MACROS = {
    "SDIO_DEVICE": ("vendor", "device"),
    "SDIO_DEVICE_CLASS": ("class",),
}
_MACRO = re.compile(r"\b(" + "|".join(sorted(_MACROS, key=len, reverse=True)) + r")\s*\(([^()]*)\)")
_DESIGNATED = {"vendor": "vendor", "device": "device", "class": "class"}
_WORD = {"vendor": 4, "device": 4, "class": 2}


def _norm(key: str, v: str) -> str:
    v = v.strip().strip("()").strip()
    try:
        n = int(v, 0)
    except ValueError:
        return v                                # an unresolved symbol: shown as is
    return f"0x{n:0{_WORD.get(key, 2)}x}"


def _hexint(v: str | None) -> int | None:
    try:
        return int(v, 16) if v is not None else None
    except ValueError:
        return None


class SdioBus(BusPlugin):
    name, title = "sdio", "SDIO"
    implemented = True
    arches = ("x86_64",)
    registration = (r"\bmodule_sdio_driver\s*\(", r"\bsdio_register_driver\s*\(", r"\bstruct\s+sdio_driver\b")
    prompt_template = "buses/sdio.md.j2"
    id_headers = ("include/linux/mmc/sdio_ids.h",)

    def extract_ids(self, text, defines):
        ids = []
        macros = function_macros(text)
        for _, body in matchable_id_tables(text, "sdio_device_id", "sdio"):
            for entry in re.findall(r"\{([^{}]*(?:\([^()]*\)[^{}]*)*)\}", body):
                entry = expand_macros(entry.strip(), macros, set(_MACROS)).strip()
                if not entry or entry in ("0,", "0", ",", ""):
                    continue
                f: dict[str, str] = {}
                m = _MACRO.search(entry)
                if m:
                    args = [a.strip() for a in m.group(2).split(",")]
                    for k, a in zip(_MACROS[m.group(1)], args):
                        f[k] = _norm(k, resolve(a, defines))
                else:
                    for src, k in _DESIGNATED.items():
                        mm = re.search(rf"\.{src}\s*=\s*([^,}}]+)", entry)
                        if mm:
                            f[k] = _norm(k, resolve(mm.group(1), defines))
                info = re.search(r"\.driver_data\s*=\s*([^}]+?)\s*,?\s*$", entry, re.S)
                if f and info:
                    f["driver_data"] = " ".join(info.group(1).split())[:80]
                if f:
                    ids.append(DeviceId(fields=f, raw=" ".join(entry.split())[:160]))
        return ids

    def reference_sources(self, qemu_src: Path) -> list[tuple[str, str]]:
        # QEMU has no SDIO device of its own: the reference is vdevgen's SDIO
        # card core API (installed into the tree by the QEMU build)
        out = []
        for rel in ("include/hw/vdevgen/sdio.h",):
            p = qemu_src / rel
            if not p.is_file():
                p = Path(__file__).resolve().parents[3] / "qemu-support" / rel
            if p.is_file():
                out.append((rel, p.read_text(errors="replace")))
        return out

    def qemu_parent_type(self) -> str:
        return "TYPE_VDEV_SDIO"

    def device_args(self, type_name: str, props_help: str, facts=None, out_dir=None) -> list[str]:
        return ["-device", f"sdhci-pci,id={HOST_ID}", "-device", f"{type_name},bus={SDIO_BUS}"]

    def enumerated(self, report, facts) -> tuple[bool, str]:
        for i in facts.ids:
            for d in report.sdiodevs:
                if sdio_id_matches(i.fields, d):
                    return True, f"{d.get('vendor')}:{d.get('device')} class {d.get('class')} ({d.get('dev')})"
        seen = [f"{d.get('vendor')}:{d.get('device')} class {d.get('class')}" for d in report.sdiodevs]
        return False, (f"SDIO functions seen: {seen or 'none (no card, or the card did not initialise)'}; "
                       f"the driver matches {[i.short() for i in facts.ids[:6]]}")

    def enumeration_view(self, report) -> tuple[str, list[str]]:
        lines = [" ".join(f"{k}={v}" for k, v in d.items()) for d in report.sdiodevs]
        return "SDIO functions (sysfs)", lines + report.mmclog


def sdio_id_matches(fields: dict[str, str], dev: dict[str, str]) -> bool:
    """The kernel's sdio_match_one: every field the entry sets must match
    (unresolved symbols count as matching)."""
    for k in ("class", "vendor", "device"):
        if k not in fields:
            continue
        want = _hexint(fields[k])
        if want is not None and want != _hexint(dev.get(k)):
            return False
    return True
