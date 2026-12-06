"""Pull the device source out of an LLM answer, plus cheap static checks."""
from __future__ import annotations

import re

_FENCE = re.compile(r"```[ \t]*([A-Za-z0-9_+-]*)[^\n]*\n(.*?)```", re.S)


def extract_c(text: str) -> str | None:
    blocks = [(lang.lower(), body) for lang, body in _FENCE.findall(text)]
    cands = [b for lang, b in blocks if lang in ("c", "", "cpp", "h")]
    cands = [b for b in cands if "osdep.h" in b or "TypeInfo" in b or "type_init" in b] or cands
    if cands:
        return max(cands, key=len).strip() + "\n"
    # unterminated fence (output cut off) or bare code
    m = re.search(r"```[ \t]*c[^\n]*\n(.*)$", text, re.S)
    if m and "osdep.h" in m.group(1):
        return m.group(1).strip() + "\n"
    if '#include "qemu/osdep.h"' in text:
        return text[text.index('#include "qemu/osdep.h"'):].strip() + "\n"
    return None


def lint(code: str, type_name: str) -> list[str]:
    issues = []
    first_inc = re.search(r'#include\s+[<"]([^>"]+)[>"]', code)
    if not first_inc or first_inc.group(1) != "qemu/osdep.h":
        issues.append('The first #include must be "qemu/osdep.h".')
    if f'"{type_name}"' not in code:
        issues.append(f'The QOM type name string "{type_name}" does not appear in the file.')
    if "hw/vdevgen/fuzz.h" not in code:
        issues.append('Missing #include "hw/vdevgen/fuzz.h".')
    if not re.search(r"\b(vdev_fuzz_val|vdev_fuzz_buf|VDEV_FUZZ_REG|VDEV_FUZZ_DATA)\b", code):
        issues.append("The fuzz-source API is never used.")
    elif not re.search(r"\b(vdev_fuzz_buf\s*\([^;]*VDEV_FUZZ_PAYLOAD|VDEV_FUZZ_DATA)\b", code):
        issues.append("No PAYLOAD fuzz point: inbound data (frames, samples, events) must go through "
                      "vdev_fuzz_buf(..., VDEV_FUZZ_PAYLOAD, ...) or VDEV_FUZZ_DATA.")
    return issues


def count_fuzz_points(code: str) -> int:
    return len(re.findall(r"\b(vdev_fuzz_val|vdev_fuzz_buf|VDEV_FUZZ_REG|VDEV_FUZZ_DATA)\s*\(", code))
