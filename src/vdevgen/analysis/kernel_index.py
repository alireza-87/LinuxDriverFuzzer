"""Index of the kernel tree's driver modules (for the TUI/CLI picker).

Parses Kbuild Makefiles: `obj-$(CONFIG_X) += foo.o` gives a module `foo`
built from foo.c, or from the objects of `foo-y/foo-objs` when composite.
Each module gets the bus its sources register for, its device classes (the
interfaces it registers: input, net, video, ...) and, when QEMU already
emulates a device it matches, the QEMU source that does (`qemu`).
Cached per kernel version (and QEMU version, index format).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from pydantic import BaseModel

from ..buses import registry
from ..config import linux_src, paths, settings

SCAN_ROOTS = ("drivers", "sound")
_OBJ = re.compile(r"^\s*obj-\$\(CONFIG_(\w+)\)\s*[:+]?=\s*(.+)$", re.M)
_COMP = re.compile(r"^\s*([\w-]+)-(?:objs|y)\s*[:+]?=\s*(.+)$", re.M)
_COMP_COND = re.compile(r"^\s*([\w-]+)-\$\(CONFIG_\w+\)\s*[:+]?=\s*(.+)$", re.M)
INDEX_VERSION = 3          # bump when the stored fields change

# classes for filtering only (the S5/S6 checks use analysis.facts.SUBSYSTEM_PATTERNS)
_EXTRA_CLASSES = {
    "video": r"\b(video_register_device|v4l2_device_register|vb2_queue_init|v4l2_i2c_subdev_init)\s*\(",
    "dvb": r"\b(dvb_register_adapter|dvb_usb_device_init|dvb_usbv2_probe|dvb_register_frontend)\s*\(",
    "storage": r"\b(scsi_add_host\w*|usb_stor_probe1|ata_host_activate|ata_pci_sff_activate_host|"
               r"ata_pci_bmdma_init_one|mmc_add_host|nvme_init_ctrl)\s*\(",
    "usb-serial": r"\b(usb_serial_register_drivers|module_usb_serial_driver)\b",
    "hid": r"\b(hid_add_device|hid_allocate_device|hid_hw_start)\s*\(",
    "crypto": r"\b(crypto_register_\w+|crypto_engine_alloc_init|hwrng_register|devm_hwrng_register)\s*\(",
    "usb-host": r"\b(usb_add_hcd|usb_hcd_pci_probe)\s*\(",
    "media": r"\b(media_device_register|cec_register_adapter|rc_register_device|devm_rc_register_device)\s*\(",
    "edac": r"\bedac_(mc|device|pci)_add_\w*\s*\(",
}


class KernelDriver(BaseModel):
    module: str
    kconfig: str
    rel_dir: str
    files: list[str]
    bus: str | None = None
    alt_kconfigs: list[str] = []      # other symbols that build the same module
    classes: list[str] = []           # interfaces it registers (input, net, video, ...); [] = other
    qemu: str = ""                    # QEMU source emulating a device it matches ("" = none)

    @property
    def key(self) -> str:
        return f"{self.rel_dir}/{self.module}"


def _cache_file(root: Path | None = None) -> Path:
    # keyed by the bus plugins and their detection rules too: a new bus (or
    # a changed rule) reclassifies drivers
    import hashlib
    sig = repr((sorted((n, p.registration) for n, p in registry.PLUGINS.items()), INDEX_VERSION,
                settings().versions.qemu))
    h = hashlib.sha1(sig.encode()).hexdigest()[:8]
    if root is None:
        return paths().cache / f"drivers-linux-{settings().versions.linux}-{h}.json"
    # another tree (a custom kernel): keyed by its path too
    t = hashlib.sha1(str(Path(root).resolve()).encode()).hexdigest()[:8]
    return paths().cache / f"drivers-{Path(root).name}-{t}-{h}.json"


def device_classes(text: str) -> list[str]:
    from .facts import SUBSYSTEM_PATTERNS
    pats = {**SUBSYSTEM_PATTERNS, **_EXTRA_CLASSES}
    return sorted(c for c, pat in pats.items() if re.search(pat, text))


class _Tagger:
    """classes + QEMU match for each indexed driver (never fails the index)"""

    def __init__(self, root: Path) -> None:
        from ..buses.base import collect_defines
        from ..config import qemu_src
        self.root, self.cat, self.defs, self.hdrs, self.incs = root, None, {}, {}, {}
        self.collect = collect_defines
        try:
            if qemu_src().is_dir():
                from . import qemu_catalog
                self.cat = qemu_catalog.build(qemu_src(), root)
        except Exception:
            self.cat = None

    def _global_defines(self, bus: str) -> dict[str, str]:
        if bus not in self.defs:
            texts = [(self.root / h).read_text(errors="replace") for h in registry.get(bus).id_headers
                     if (self.root / h).is_file()]
            self.defs[bus] = self.collect(*texts)
        return self.defs[bus]

    def _dir_headers(self, rel_dir: str) -> str:
        """the driver directory's own headers (id #defines, tables in .h files)"""
        if rel_dir not in self.hdrs:
            d = self.root / rel_dir
            self.hdrs[rel_dir] = "\n".join(p.read_text(errors="replace") for p in sorted(d.glob("*.h"))[:40])
        return self.hdrs[rel_dir]

    def _inline_includes(self, rel_dir: str, text: str) -> str:
        """local `#include "x.h"` replaced by the header (id tables that include their entries)"""
        def sub(m: re.Match) -> str:
            f = self.root / rel_dir / m.group(1)
            return f.read_text(errors="replace") if f.is_file() else m.group(0)
        return re.sub(r'^[ \t]*#[ \t]*include[ \t]+"([^"]+)"', sub, text, flags=re.M)

    def _include_defines(self, text: str) -> list[dict[str, str]]:
        """#defines of the kernel headers the driver includes (`#include <linux/usb/storage.h>`),
        and of their uapi counterparts: id-table macros like USB_SC_SCSI live there"""
        inc = re.compile(r'^[ \t]*#[ \t]*include[ \t]*<([\w/.-]+\.h)>', re.M)

        def read(h: str) -> str:
            return "\n".join((self.root / sub / h).read_text(errors="replace")
                             for sub in ("include", "include/uapi") if (self.root / sub / h).is_file())
        out = []
        for h in sorted(set(inc.findall(text))):
            if h not in self.incs:       # the header and the headers it includes (usb_usual.h -> usb/storage.h)
                t = read(h)
                self.incs[h] = self.collect(t, *(read(n) for n in sorted(set(inc.findall(t)))))
            out.append(self.incs[h])
        return out

    def tag(self, d: KernelDriver, text: str) -> None:
        try:
            d.classes = device_classes(text)
            if self.cat is not None and d.bus:
                from . import qemu_catalog
                from collections import ChainMap
                hdr = self._dir_headers(d.rel_dir)
                defines = ChainMap(self.collect(text), self.collect(hdr), *self._include_defines(text + hdr),
                                   self._global_defines(d.bus))
                ids = registry.get(d.bus).extract_ids(self._inline_includes(d.rel_dir, text), defines)
                d.qemu = qemu_catalog.match(d.bus, ids, self.cat)
        except Exception:
            pass


def build_index(progress=None, root: Path | None = None) -> list[KernelDriver]:
    root = Path(root) if root else linux_src()
    out: list[KernelDriver] = []
    tagger = _Tagger(root)
    for top in SCAN_ROOTS:
        for mk in sorted((root / top).rglob("Makefile")):
            d = mk.parent
            text = mk.read_text(errors="replace").replace("\\\n", " ")
            comps: dict[str, list[str]] = {}
            for rx in (_COMP, _COMP_COND):
                for m in rx.finditer(text):
                    comps.setdefault(m.group(1), []).extend(o[:-2] for o in m.group(2).split() if o.endswith(".o"))
            for m in _OBJ.finditer(text):
                sym = m.group(1)
                for obj in m.group(2).split():
                    if not obj.endswith(".o"):
                        continue
                    mod = obj[:-2]
                    if "/" in mod:
                        continue
                    objs = comps.get(mod, [mod])
                    files = [f"{o}.c" for o in objs if (d / f"{o}.c").is_file()]
                    if not files:
                        continue
                    text_c = "\n".join((d / f).read_text(errors="replace") for f in files)
                    bus, _ = registry.detect(text_c)
                    if bus is None:
                        continue  # not a device driver for a supported bus
                    kd = KernelDriver(module=mod, kconfig=sym, rel_dir=str(d.relative_to(root)),
                                      files=files, bus=bus)
                    tagger.tag(kd, text_c)
                    out.append(kd)
            if progress:
                progress(str(d.relative_to(root)))
    return out


def _dedupe(drivers: list[KernelDriver]) -> list[KernelDriver]:
    """A module can be listed under several `obj-$(CONFIG_X)` lines (e.g. one
    per SoC, or the driver's own symbol and an arch symbol): keep one entry,
    with the first symbol as its kconfig and the others as alternatives."""
    by_key: dict[str, KernelDriver] = {}
    for d in drivers:
        first = by_key.get(d.key)
        if first is None:
            by_key[d.key] = d
        elif d.kconfig != first.kconfig and d.kconfig not in first.alt_kconfigs:
            first.alt_kconfigs.append(d.kconfig)
    return list(by_key.values())


def load_index(rebuild: bool = False, progress=None, root: Path | None = None) -> list[KernelDriver]:
    """the driver index of the shared kernel tree, or of `root` (a custom tree)"""
    cf = _cache_file(root)
    if cf.is_file() and not rebuild:
        return _dedupe([KernelDriver(**d) for d in json.loads(cf.read_text())])
    idx = _dedupe(build_index(progress, root))
    cf.parent.mkdir(parents=True, exist_ok=True)
    cf.write_text(json.dumps([d.model_dump() for d in idx]))
    return idx


def class_counts(index: list[KernelDriver], bus: str | None = None, skip_qemu: bool = False) -> list[tuple[str, int]]:
    """(class, number of drivers) for the drivers of `bus`, most common first; "other" = no class"""
    from collections import Counter
    c: Counter = Counter()
    for d in index:
        if (bus and d.bus != bus) or (skip_qemu and d.qemu):
            continue
        for k in (d.classes or ["other"]):
            c[k] += 1
    return sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))


def search(index: list[KernelDriver], query: str, bus: str | None = None, limit: int = 300,
           cls: str | None = None, skip_qemu: bool = False) -> list[KernelDriver]:
    """drivers matching the text query, bus and class ("other" = drivers without
    a class); skip_qemu leaves out drivers QEMU already emulates"""
    q = query.strip().lower()
    res = [d for d in index if (not bus or d.bus == bus)
           and (not cls or (cls in d.classes if cls != "other" else not d.classes))
           and not (skip_qemu and d.qemu)
           and (not q or q in d.module.lower() or q in d.rel_dir.lower() or q in d.kconfig.lower())]
    res.sort(key=lambda d: (0 if d.module.lower() == q else 1 if d.module.lower().startswith(q) else 2, d.module))
    return res[:limit]
