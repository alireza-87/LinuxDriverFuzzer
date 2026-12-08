"""Persistent run records (runs/<id>/run.json)."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, Field

from .stages import Stage


class DriverSpec(BaseModel):
    kind: str                         # intree | custom
    module: str | None = None
    rel_dir: str | None = None        # intree
    kconfig: str | None = None        # intree
    files: list[str] = Field(default_factory=list)  # intree, relative to rel_dir
    path: str | None = None           # custom: project dir or .c file
    kernel_src: str | None = None     # a Linux source tree instead of the shared one
                                      # (built and booted; custom drivers, or -m from that tree)
    firmware: list[str] = Field(default_factory=list)   # folders installed into /lib/firmware
    firmware_auto: bool = True        # custom drivers: look for the named firmware files
                                      # in the project and its parent folder
    firmware_placeholders: bool = True  # a requested firmware file found nowhere is installed
                                        # as a zero-filled placeholder (analysis/firmware.py)


class RunConfig(BaseModel):
    driver: DriverSpec
    backend: str
    model: str
    options: dict = Field(default_factory=dict)
    arch: str = "x86_64"
    max_iterations: int = 8
    target_stage: str = "S6_DATA"
    require_fuzz_hooks: bool = True
    source_budget_tokens: int = 24000
    vm_timeout_s: int = 120
    label: str = ""


class IterationRecord(BaseModel):
    n: int
    started: datetime
    seconds: float = 0.0
    llm_seconds: float = 0.0
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None
    llm_warnings: list[str] = Field(default_factory=list)
    llm_error: str | None = None
    code_extracted: bool = False
    lint: list[str] = Field(default_factory=list)
    fuzz_call_sites: int = 0
    build_ok: bool = False
    build_seconds: float = 0.0
    reached: int = 0
    failed: int | None = None
    coverage: float = 0.0
    functions_hit: int = 0
    functions_total: int = 0
    payload_points_hit: int = 0
    kernel_issues: list[str] = Field(default_factory=list)
    summary: str = ""


class RunRecord(BaseModel):
    id: str
    created: datetime
    config: RunConfig
    versions: dict = Field(default_factory=dict)
    status: str = "running"           # running | success | failed | error | cancelled
    error: str | None = None
    bus: str | None = None
    facts_summary: list[str] = Field(default_factory=list)
    source_stats: dict = Field(default_factory=dict)
    iterations: list[IterationRecord] = Field(default_factory=list)
    best_iteration: int | None = None
    best_stage: int = 0
    seconds: float = 0.0
    placeholder_firmware: list[str] = Field(default_factory=list)   # zero-filled stand-ins installed

    @property
    def best_stage_name(self) -> str:
        return Stage(self.best_stage).name

    def save(self, run_dir: Path) -> None:
        (run_dir / "run.json").write_text(self.model_dump_json(indent=2))

    @classmethod
    def load(cls, run_dir: Path) -> "RunRecord":
        return cls.model_validate_json((run_dir / "run.json").read_text())
