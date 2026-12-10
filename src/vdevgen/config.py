"""Project paths and configuration (config/versions.toml + config/defaults.toml)."""
from __future__ import annotations

import os
import tomllib
from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel, Field


def _find_root() -> Path:
    env = os.environ.get("VDEVGEN_ROOT")
    if env:
        return Path(env).resolve()
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "config" / "versions.toml").is_file():
            return parent
    raise RuntimeError("cannot locate the vdevgen project root (config/versions.toml)")


class Paths:
    """Host-side paths, and their mount points inside the builder container."""

    # container mount points
    C_ROOT = "/vdevgen"
    C_WORK = "/work"
    C_RUNS = "/runs"

    def __init__(self, root: Path | None = None) -> None:
        self.root = root or _find_root()
        self.config = self.root / "config"
        self.prompts = self.root / "prompts"
        self.agent = self.root / "rootfs" / "agent"
        self.work = Path(os.environ.get("VDEVGEN_WORK", self.root / "work"))
        self.runs = Path(os.environ.get("VDEVGEN_RUNS", self.root / "runs"))
        self.benchmarks = Path(os.environ.get("VDEVGEN_BENCHMARKS", self.root / "benchmarks"))
        self.default_runs, self.default_benchmarks = self.runs, self.benchmarks
        self.src = self.work / "src"
        self.build = self.work / "build"
        self.cache = self.work / "cache"

    def set_output(self, out: Path | str | None) -> Path:
        """New runs (and benchmarks, in <out>/benchmarks) go to `out`; None or
        "": back to the defaults (runs/, benchmarks/ or VDEVGEN_RUNS /
        VDEVGEN_BENCHMARKS). The folder is created; it is mounted at /runs in
        every builder container started afterwards. Returns the runs folder."""
        if out is None or not str(out).strip():
            self.runs, self.benchmarks = self.default_runs, self.default_benchmarks
            return self.runs
        o = Path(os.path.abspath(Path(str(out).strip()).expanduser()))
        if ":" in str(o):
            raise ValueError(f"output folder {o}: a ':' in the path cannot be mounted into docker")
        for base in (self.root, self.work):
            b = Path(os.path.abspath(base))
            if o == b or o in b.parents:
                raise ValueError(f"output folder {o} contains {b}; choose a folder of its own")
        if o.exists() and not o.is_dir():
            raise ValueError(f"output folder {o} is a file")
        o.mkdir(parents=True, exist_ok=True)
        self.runs, self.benchmarks = o, o / "benchmarks"
        return o

    def to_container(self, host_path: Path | str) -> str:
        """Translate a host path under root/work/runs into the container path."""
        # abspath, not resolve(): symlinks in the build trees point at
        # container paths and must not be followed on the host
        p = Path(os.path.abspath(host_path))
        # the most specific mount first (an output folder may lie in root or work)
        bases = sorted(((self.runs, self.C_RUNS), (self.work, self.C_WORK), (self.root, self.C_ROOT)),
                       key=lambda bm: len(os.path.abspath(bm[0])), reverse=True)
        for base, mount in bases:
            try:
                rel = p.relative_to(os.path.abspath(base))
            except ValueError:
                continue
            return f"{mount}/{rel}" if str(rel) != "." else mount
        raise ValueError(f"{p} is not under a path mounted into the container")


class Versions(BaseModel):
    qemu: str
    qemu_url: str
    linux: str
    linux_url: str
    buildroot: str
    buildroot_url: str
    base_image: str
    builder_tag: str


class RunDefaults(BaseModel):
    arch: str = "x86_64"
    max_iterations: int = 8
    target_stage: str = "S6_DATA"
    require_fuzz_hooks: bool = True
    vm_timeout_s: int = 120
    vm_memory: str = "1G"
    vm_smp: int = 2
    settle_s: int = 2
    exercise_s: int = 3


class PromptDefaults(BaseModel):
    source_budget_tokens: int = 24000
    template: str = "generate.md.j2"
    feedback_template: str = "feedback.md.j2"
    system_template: str = "system.md.j2"


class ClaudeDefaults(BaseModel):
    binary: str = "claude"
    models: list[str] = Field(default_factory=lambda: ["opus", "sonnet", "haiku"])
    default_model: str = "opus"
    effort: str = ""
    timeout_s: int = 1800


class OllamaDefaults(BaseModel):
    host: str = "http://localhost:11434"
    num_ctx: int = 65536
    temperature: float = 0.2
    num_predict: int = 40960
    think: bool | str = True        # True/False, or a thinking level the model defines (low, medium, high...)
    timeout_s: int = 3600
    resume: bool = True          # go on with an answer the model stopped in the middle of (llm/ollama_backend.py)
    max_resumes: int = 3


class TelemetryDefaults(BaseModel):
    enabled: bool = True
    otlp_endpoint: str = "http://127.0.0.1:4318"
    application_name: str = "vdevgen"
    environment: str = "default"
    capture_content: bool = True
    gpu_stats: bool = True


class Settings(BaseModel):
    versions: Versions
    run: RunDefaults = RunDefaults()
    prompt: PromptDefaults = PromptDefaults()
    claude: ClaudeDefaults = ClaudeDefaults()
    ollama: OllamaDefaults = OllamaDefaults()
    telemetry: TelemetryDefaults = TelemetryDefaults()


def _load_versions(path: Path) -> Versions:
    raw = tomllib.loads(path.read_text())
    lv = raw["linux"]["version"]
    return Versions(
        qemu=raw["qemu"]["version"],
        qemu_url=raw["qemu"]["url"].format(version=raw["qemu"]["version"]),
        linux=lv,
        linux_url=raw["linux"]["url"].format(version=lv, major=lv.split(".")[0]),
        buildroot=raw["buildroot"]["version"],
        buildroot_url=raw["buildroot"]["url"].format(version=raw["buildroot"]["version"]),
        base_image=raw["docker"]["base_image"],
        builder_tag=raw["docker"]["builder_tag"],
    )


@lru_cache(maxsize=1)
def paths() -> Paths:
    return Paths()


@lru_cache(maxsize=1)
def settings() -> Settings:
    p = paths()
    defaults = tomllib.loads((p.config / "defaults.toml").read_text())
    llm = defaults.get("llm", {})
    return Settings(
        versions=_load_versions(p.config / "versions.toml"),
        run=RunDefaults(**defaults.get("run", {})),
        prompt=PromptDefaults(**defaults.get("prompt", {})),
        claude=ClaudeDefaults(**llm.get("claude", {})),
        ollama=OllamaDefaults(**llm.get("ollama", {})),
        telemetry=TelemetryDefaults(**defaults.get("telemetry", {})),
    )


# ----------------------------------------------------------- derived locations
def qemu_src() -> Path:
    return paths().src / f"qemu-{settings().versions.qemu}"


def qemu_build() -> Path:
    return paths().build / f"qemu-{settings().versions.qemu}"


def linux_src() -> Path:
    return paths().src / f"linux-{settings().versions.linux}"


def linux_build(arch: str) -> Path:
    return paths().build / f"linux-{settings().versions.linux}-{arch}"


def buildroot_src() -> Path:
    return paths().src / f"buildroot-{settings().versions.buildroot}"


def rootfs_build(arch: str) -> Path:
    return paths().build / f"rootfs-{arch}"
