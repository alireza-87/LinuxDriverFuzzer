"""Where a driver comes from: the kernel tree, or a custom project."""
from __future__ import annotations

import re
from enum import Enum
from pathlib import Path

from pydantic import BaseModel, Field


class SourceKind(str, Enum):
    INTREE = "intree"
    CUSTOM = "custom"


class DriverSource(BaseModel):
    kind: SourceKind
    module: str                       # kernel module name (without .ko)
    root: Path                        # directory holding the sources
    files: list[Path] = Field(default_factory=list)  # .c files of the module
    headers: list[Path] = Field(default_factory=list)  # driver-local headers
    kconfig: str | None = None        # in-tree only, e.g. "8139TOO"
    rel_dir: str | None = None        # in-tree only, e.g. drivers/net/ethernet/realtek
    project: Path | None = None       # custom only: the project dir or single file

    @property
    def label(self) -> str:
        return f"{self.module} ({self.rel_dir or self.project})"

    def all_files(self) -> list[Path]:
        return [*self.headers, *self.files]


_OBJ_M = re.compile(r"^\s*obj-(?:m|y|\$\(CONFIG_\w+\))\s*[:+]?=\s*(.+)$", re.M)
_COMPOSITE = re.compile(r"^\s*([\w-]+)-(?:objs|y|m)\s*[:+]?=\s*(.+)$", re.M)


_ASSIGN = re.compile(r"^[ \t]*([A-Za-z_]\w*)[ \t]*(:=|\?=|\+=|=)[ \t]*(.*?)[ \t]*$", re.M)
_REF = re.compile(r"\$[({]([A-Za-z_]\w*)(?::([^=)}]*)=([^)}]*))?[)}]")


def _expand_vars(text: str) -> str:
    """Expand the Makefile's own simple variables, e.g. `NAME = foo`,
    `obj-m := $(NAME).o`, `$(NAME)-objs := $(CFILES:.c=.o)`. Variables it
    does not define (CURDIR, KERNELRELEASE, ...) are left as they are."""
    vals: dict[str, str] = {}
    for m in _ASSIGN.finditer(text):
        k, op, v = m.groups()
        if op == "+=":
            vals[k] = (vals.get(k, "") + " " + v).strip()
        elif op != "?=" or k not in vals:
            vals[k] = v

    def sub(m: re.Match) -> str:
        if m.group(1) not in vals:
            return m.group(0)
        v = vals[m.group(1)]
        if m.group(2) is not None:   # substitution reference $(VAR:a=b)
            a, b = m.group(2), m.group(3)
            v = " ".join(w[: -len(a)] + b if a and w.endswith(a) else w for w in v.split())
        return v

    for _ in range(5):
        new = _REF.sub(sub, text)
        if new == text:
            break
        text = new
        vals = {k: _REF.sub(sub, v) for k, v in vals.items()}
    return text


def _parse_kbuild(text: str) -> tuple[list[str], dict[str, list[str]]]:
    text = _expand_vars(text.replace("\\\n", " "))
    mods: list[str] = []
    for m in _OBJ_M.finditer(text):
        mods += [o[:-2] for o in m.group(1).split() if o.endswith(".o")]
    comps: dict[str, list[str]] = {}
    for m in _COMPOSITE.finditer(text):
        comps.setdefault(m.group(1), []).extend(o[:-2] for o in m.group(2).split() if o.endswith(".o"))
    return mods, comps


def _local_headers(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*.h") if p.is_file())


def from_custom(project: Path, module: str | None = None) -> DriverSource:
    """A custom driver: a project folder with Kbuild/Makefile, or a single .c file."""
    project = project.expanduser().resolve()
    if project.is_file():
        return DriverSource(kind=SourceKind.CUSTOM, module=module or project.stem, root=project.parent,
                            files=[project], headers=[], project=project)
    kb = next((project / n for n in ("Kbuild", "Makefile") if (project / n).is_file()), None)
    cfiles = sorted(p for p in project.rglob("*.c") if not p.name.endswith(".mod.c"))  # not build output
    if kb:
        mods, comps = _parse_kbuild(kb.read_text(errors="replace"))
        if mods:
            module = module or mods[0]
            objs = comps.get(module, [module])
            sel = [project / f"{o}.c" for o in objs if (project / f"{o}.c").is_file()]
            if sel:
                cfiles = sel
    if not module:
        if len(cfiles) != 1:
            raise ValueError(f"{project}: no Kbuild/Makefile with obj-m; cannot tell the module name")
        module = cfiles[0].stem
    return DriverSource(kind=SourceKind.CUSTOM, module=module, root=project, files=cfiles,
                        headers=_local_headers(project), project=project)


def from_intree(linux_src: Path, rel_dir: str, module: str, kconfig: str | None,
                files: list[str]) -> DriverSource:
    root = linux_src / rel_dir
    return DriverSource(kind=SourceKind.INTREE, module=module, root=root,
                        files=[root / f for f in files], headers=[p for p in root.glob("*.h")],
                        kconfig=kconfig, rel_dir=rel_dir)
