"""Firmware files for the guest's /lib/firmware.

The guest image has no firmware. A driver that loads firmware (request_firmware
and friends) usually fails in probe without it, whatever the device does. This
module finds the files a driver needs and stages them for the run's initrd:

  - the names the driver requests: MODULE_FIRMWARE("...") and string literals
    that look like firmware files ("mt7668_patch_e1_hdr.bin", "EEPROM_MT%X.bin":
    printf patterns become globs);
  - explicit folders (--firmware DIR, repeatable): copied whole (size-capped),
    keeping their layout, since many drivers build names at run time;
  - automatic search (custom drivers): the project folder and its parent, a
    bounded walk; every folder holding a requested file is installed whole.

A file found by its base name is also placed at the requested relative path
(e.g. "mediatek/x.bin"). The staged tree goes to <run>/firmware and from there
into the initrd (docker/scripts/mkinitrd.sh FIRMWARE=...).
"""
from __future__ import annotations

import fnmatch
import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

FW_CALL = re.compile(r"\b(request_firmware\w*|firmware_request\w*|request_ihex_firmware)\s*\(")
_FW_NAME = re.compile(r'MODULE_FIRMWARE\s*\(\s*"([^"]+)"|"([\w./%+-]+\.(?:bin|fw|hex|ucode|img|dat|sbcf|cfg|ini))"')
_PRINTF = re.compile(r"%[-+ #0]*\d*(?:\.\d+)?(?:hh|h|ll|l|z)?[diouxXsc]")
# loaded by the kernel itself, not the driver: never a driver's problem
IGNORE = {"regulatory.db", "regulatory.db.p7s"}

MAX_DIR_BYTES = 32 << 20           # one installed folder (it goes into the initramfs)
MAX_TOTAL_BYTES = 96 << 20         # everything installed for a run
WALK_DEPTH = 4
WALK_ENTRIES = 20000
SKIP_DIRS = {".git", ".svn", "node_modules", "__pycache__", ".tmp_versions"}


def source_text(files) -> str:
    return "\n".join(Path(f).read_text(errors="replace") for f in files
                     if Path(f).is_file() and Path(f).suffix in (".c", ".h"))


def loads_firmware(text: str) -> str | None:
    """the firmware-loading call the driver makes, if any"""
    m = FW_CALL.search(text)
    return m.group(1) if m else None


def requested_names(text: str) -> list[str]:
    """firmware names (or printf patterns) the driver source mentions"""
    return sorted({a or b for a, b in _FW_NAME.findall(text)} - IGNORE)


def as_glob(name: str) -> str:
    return _PRINTF.sub("*", name)


@dataclass
class Plan:
    names: list[str]                                         # requested names/patterns
    files: dict[str, Path] = field(default_factory=dict)     # /lib/firmware relative path -> source file
    origins: dict[str, str] = field(default_factory=dict)    # relative path -> why (folder / match)
    found: list[str] = field(default_factory=list)           # requested names with a file
    missing: list[str] = field(default_factory=list)         # requested names without one
    notes: list[str] = field(default_factory=list)

    @property
    def total_bytes(self) -> int:
        return sum(p.stat().st_size for p in self.files.values())


def _walk(root: Path, depth: int = WALK_DEPTH, limit: int = WALK_ENTRIES):
    """files under root, nearest first, bounded"""
    n = 0
    level = [root]
    for _ in range(depth + 1):
        nxt = []
        for d in level:
            try:
                entries = sorted(os.scandir(d), key=lambda e: e.name)
            except OSError:
                continue
            for e in entries:
                n += 1
                if n > limit:
                    return
                if e.is_dir(follow_symlinks=False):
                    if e.name not in SKIP_DIRS and not e.name.startswith("."):
                        nxt.append(Path(e.path))
                elif e.is_file():
                    yield Path(e.path)
        level = nxt


def _add_folder(plan: Plan, folder: Path, why: str, budget: int) -> int:
    """install a folder whole (keeping its layout); returns the bytes added"""
    files = [p for p in _walk(folder, depth=6, limit=WALK_ENTRIES) if p.is_file()]
    size = sum(p.stat().st_size for p in files)
    if size > min(MAX_DIR_BYTES, budget):
        plan.notes.append(f"{folder}: {size >> 20} MiB, too large to install whole; only the named files")
        return 0
    added = 0
    for p in files:
        rel = str(p.relative_to(folder))
        if rel not in plan.files:
            plan.files[rel] = p
            plan.origins[rel] = why
            added += p.stat().st_size
    return added


def make_plan(src_files, project: Path | None, dirs: list[str] | None = None, auto: bool = True) -> Plan:
    """what to install for a driver: `src_files` its sources, `project` a
    custom driver's project (folder or .c), `dirs` explicit firmware folders"""
    text = source_text(src_files)
    plan = Plan(names=requested_names(text) if loads_firmware(text) else [])
    budget = MAX_TOTAL_BYTES
    for d in dirs or []:
        p = Path(d).expanduser().resolve()
        if not p.is_dir():
            plan.notes.append(f"firmware folder {p} does not exist")
            continue
        budget -= _add_folder(plan, p, f"from {p}", budget)
    # roots for named files: explicit folders, then the project and its parent
    roots = [Path(d).expanduser().resolve() for d in dirs or [] if Path(d).expanduser().is_dir()]
    if auto and project is not None:
        project = Path(project).expanduser().resolve()
        if project.is_dir():
            roots += [project, project.parent]
        else:
            roots.append(project.parent)
    if not plan.names:
        return plan
    candidates: list[Path] = []
    seen: set[Path] = set()
    for r in roots:
        for f in _walk(r):
            if f not in seen:
                seen.add(f)
                candidates.append(f)
    by_base: dict[str, list[Path]] = {}
    for f in candidates:
        by_base.setdefault(f.name, []).append(f)
    for name in plan.names:
        pat = as_glob(name)
        base = pat.rsplit("/", 1)[-1]
        hits = [f for b, fs in by_base.items() if fnmatch.fnmatchcase(b, base) for f in fs]
        if not hits:
            plan.missing.append(name)
            continue
        plan.found.append(name)
        for f in hits[:8]:
            # at the requested path (with its folder, e.g. mediatek/...), and
            # the whole folder it was found in (sibling revisions, configs)
            rel = (pat.rsplit("/", 1)[0] + "/" + f.name) if "/" in pat else f.name
            if rel not in plan.files:
                plan.files[rel] = f
                plan.origins[rel] = f"found as {name}"
        folder = hits[0].parent
        # the folder a file was found in, whole; never the project folder or
        # its parent themselves (that would be the sources, or every driver)
        if auto and folder not in roots:
            budget -= _add_folder(plan, folder, f"folder of {hits[0].name}", budget)
    return plan


def stage(plan: Plan, dest: Path) -> None:
    """copy the plan's files into dest (/lib/firmware layout)"""
    if dest.exists():
        shutil.rmtree(dest)
    for rel, src in plan.files.items():
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, out)


def stuck_signature(reached: int, hit_functions, missing: list[str]):
    """what an iteration that failed with firmware missing looked like"""
    return (int(reached), frozenset(hit_functions), tuple(sorted(missing)))


def blocked_by_firmware(prev, cur) -> bool:
    """stop the run: two iterations in a row failed at the same stage, ran the
    same driver functions and missed the same firmware. Different devices made
    no difference, so the missing file is the likely wall. Never on the first
    iteration: firmware is often optional (the driver goes on without it)."""
    return prev is not None and cur is not None and prev == cur and bool(cur[2])


_LOAD_FAIL = re.compile(r"Direct firmware load for (\S+) failed with error (-?\d+)")


def failed_loads(serial: str, names: list[str]) -> list[str]:
    """firmware the driver requested but the guest did not have (from the
    kernel's "Direct firmware load for X failed" lines; only names the
    driver's source mentions, never the kernel's own like regulatory.db)"""
    globs = [as_glob(n) for n in names]
    out = []
    for m in _LOAD_FAIL.finditer(serial):
        f = m.group(1)
        if f in IGNORE or f in out:
            continue
        if any(fnmatch.fnmatchcase(f, g) or fnmatch.fnmatchcase(f.rsplit("/", 1)[-1], g.rsplit("/", 1)[-1])
               for g in globs):
            out.append(f)
    return out
