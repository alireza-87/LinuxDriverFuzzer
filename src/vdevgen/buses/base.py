"""Bus plugin interface.

A plugin knows, for one bus type:
  * how to recognise a driver for it (registration macros),
  * how to pull the match table (IDs) out of the driver,
  * what QEMU reference device and prompt section to give the LLM,
  * how to attach the generated device to a VM (QEMU args, device tree, ...),
  * how to tell from the guest report that the device was enumerated (S3).

Adding a bus = adding a module in this package and registering it in
registry.py; nothing else in the pipeline is bus-specific.
"""
from __future__ import annotations

import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from ..analysis.facts import DriverFacts
    from ..run.report import GuestReport


class DeviceId(BaseModel):
    """One entry of the driver's match table, symbols resolved where possible."""
    fields: dict[str, str] = Field(default_factory=dict)
    raw: str = ""

    def short(self) -> str:
        return ", ".join(f"{k}={v}" for k, v in self.fields.items()) or self.raw


class BusPlugin(ABC):
    name: str = ""
    title: str = ""
    implemented: bool = False          # generation + VM attach supported
    arches: tuple[str, ...] = ("x86_64",)
    registration: tuple[str, ...] = ()  # regexes that identify a driver for this bus
    prompt_template: str = ""          # prompts/buses/<name>.md.j2

    def detect(self, text: str) -> int:
        return sum(len(re.findall(p, text)) for p in self.registration)

    @abstractmethod
    def extract_ids(self, text: str, defines: dict[str, str]) -> list[DeviceId]:
        ...

    def reference_sources(self, qemu_src: Path) -> list[tuple[str, str]]:
        """(path, contents) of upstream QEMU devices shown to the LLM as API reference."""
        return []

    def qemu_parent_type(self) -> str:
        return ""

    def device_args(self, type_name: str, props_help: str) -> list[str]:
        return ["-device", type_name]

    def enumerated(self, report: "GuestReport", facts: "DriverFacts") -> tuple[bool, str]:
        return (bool(report.bound), "")

    def not_implemented_reason(self) -> str:
        return (f"The {self.title} bus plugin can detect and analyse drivers but cannot "
                f"generate/attach devices yet.")


def resolve(sym: str, defines: dict[str, str], depth: int = 0) -> str:
    """Resolve a C symbol through #defines to a numeric literal if possible."""
    s = sym.strip().strip("()")
    if re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", s) or depth > 6:
        return s
    if s in defines:
        return resolve(defines[s], defines, depth + 1)
    return s


_DEFINE = re.compile(r"^\s*#\s*define\s+(\w+)\s+(\(?\s*(?:0[xX][0-9a-fA-F]+|\d+|\w+)\s*\)?)\s*(?:/[/*].*)?$", re.M)


def collect_defines(*texts: str) -> dict[str, str]:
    d: dict[str, str] = {}
    for t in texts:
        for m in _DEFINE.finditer(t):
            d.setdefault(m.group(1), m.group(2).strip("() "))
    return d


_FN_DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)\(([^)]*)\)[ \t]*((?:[^\n]*\\\n)*[^\n]*)", re.M)


def function_macros(text: str) -> dict[str, tuple[list[str], str]]:
    """Function-like macros a driver defines itself, e.g.
    `#define BTINTEL_PCI_DEVICE(dev, subdev) .vendor = ..., .device = (dev), ...`"""
    out = {}
    for m in _FN_DEFINE.finditer(text):
        params = [p.strip() for p in m.group(2).split(",") if p.strip()]
        body = re.sub(r"\\\n", " ", m.group(3))
        body = re.sub(r"/\*.*?\*/", " ", body)
        out[m.group(1)] = (params, " ".join(body.split()))
    return out


def expand_macros(entry: str, macros: dict[str, tuple[list[str], str]], skip: set[str] = frozenset(),
                  depth: int = 3) -> str:
    """Expand calls of the driver's own function-like macros in a table entry
    (the bus's standard macros, given in `skip`, are left for the bus parser)."""
    for _ in range(depth):
        changed = False
        for name, (params, body) in macros.items():
            if name in skip:
                continue
            for m in list(re.finditer(rf"\b{name}\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)", entry))[::-1]:
                args = [a.strip() for a in m.group(1).split(",")]
                rep = body
                for p_, a in zip(params, args):
                    rep = re.sub(rf"\b{re.escape(p_)}\b", a, rep)
                entry = entry[:m.start()] + rep + entry[m.end():]
                changed = True
        if not changed:
            break
    return entry


def id_tables(text: str, struct: str) -> list[str]:
    """Bodies of `struct <struct> name[] = { ... };` tables."""
    out = []
    for m in re.finditer(rf"struct\s+{struct}\s+\w+\s*\[\s*\w*\s*\]\s*(?:__\w+\s*)*=\s*\{{", text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        out.append(text[m.end():i - 1])
    return out
