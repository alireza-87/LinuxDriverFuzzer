"""Index of the kernel tree's driver modules (for the TUI/CLI picker).

Parses Kbuild Makefiles: `obj-$(CONFIG_X) += foo.o` gives a module `foo`
built from foo.c, or from the objects of `foo-y/foo-objs` when composite.
Each module gets the bus its sources register for. Cached per kernel version.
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


class KernelDriver(BaseModel):
    module: str
    kconfig: str
    rel_dir: str
    files: list[str]
    bus: str | None = None
    alt_kconfigs: list[str] = []      # other symbols that build the same module

    @property
    def key(self) -> str:
        return f"{self.rel_dir}/{self.module}"


def _cache_file(root: Path | None = None) -> Path:
    # keyed by the bus plugins and their detection rules too: a new bus (or
    # a changed rule) reclassifies drivers
    import hashlib
    sig = repr(sorted((n, p.registration) for n, p in registry.PLUGINS.items()))
    h = hashlib.sha1(sig.encode()).hexdigest()[:8]
    if root is None:
        return paths().cache / f"drivers-linux-{settings().versions.linux}-{h}.json"
    # another tree (a custom kernel): keyed by its path too
    t = hashlib.sha1(str(Path(root).resolve()).encode()).hexdigest()[:8]
    return paths().cache / f"drivers-{Path(root).name}-{t}-{h}.json"


def build_index(progress=None, root: Path | None = None) -> list[KernelDriver]:
    root = Path(root) if root else linux_src()
    out: list[KernelDriver] = []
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
                    out.append(KernelDriver(module=mod, kconfig=sym, rel_dir=str(d.relative_to(root)),
                                            files=files, bus=bus))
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


def search(index: list[KernelDriver], query: str, bus: str | None = None, limit: int = 300) -> list[KernelDriver]:
    q = query.strip().lower()
    res = [d for d in index if (not bus or d.bus == bus)
           and (not q or q in d.module.lower() or q in d.rel_dir.lower() or q in d.kconfig.lower())]
    res.sort(key=lambda d: (0 if d.module.lower() == q else 1 if d.module.lower().startswith(q) else 2, d.module))
    return res[:limit]
