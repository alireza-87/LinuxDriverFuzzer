"""Replay backend: returns a saved answer instead of calling a model.

`model` is a path to a saved LLM answer (response.md) or a device source (.c).
Uses: re-verifying a saved device (e.g. after the kernel or QEMU changed),
and testing the pipeline/TUI without spending tokens.
"""
from __future__ import annotations

import time
from pathlib import Path

from .base import LLMBackend, LLMError, LLMRequest, LLMResponse, ProgressFn


class ReplayBackend(LLMBackend):
    name = "replay"
    title = "Replay a saved answer / device.c"
    free_text_models = True

    def list_models(self) -> list[str]:
        return []

    def available(self) -> tuple[bool, str]:
        return True, ""

    def generate(self, req: LLMRequest, progress: ProgressFn | None = None) -> LLMResponse:
        p = Path(req.model).expanduser()
        if not p.is_file():
            raise LLMError(f"replay: no such file {p}")
        t0 = time.monotonic()
        text = p.read_text()
        if p.suffix == ".c":
            text = f"replayed {p}\n```c\n{text}\n```\n"
        return LLMResponse(text=text, model=f"replay:{p.name}", input_tokens=0, output_tokens=0,
                           cost_usd=0.0, seconds=time.monotonic() - t0)
