"""Benchmark: how many drivers of a set get a working generated device.

A benchmark is a list of drivers (kernel-tree modules, or the driver projects
in the subfolders of one folder) and one LLM configuration, the same options a
single run takes. Each driver gets one normal run (pipeline/runner.Pipeline:
generate, build into QEMU, boot, verify: the S1..S6 stages; no fuzzing).

The metric: a driver *works* when its run reaches the target stage (default
S6_DATA; the runner lowers it to S5_IFACE for drivers whose interface has no
data check). Every driver ends in one of:

  working        reached the target stage
  failed         the LLM had its iterations and did not get there
  not_eligible   cannot be tested here: no supported bus, a device that cannot
                 be attached, a module that does not build (before any LLM
                 call), or firmware the driver needs is missing in the guest
                 (found after an iteration: its tokens are counted)
  error          infrastructure failure (build tree, docker, LLM backend...)
  cancelled      the benchmark was stopped during this driver

Success rate = working / (working + failed): drivers that could not be
attempted are reported, with their reason, but not counted against the LLM.

On disk: benchmarks/<name>/bench.json (definition), results.json (one result
per driver, written as soon as it finishes: a stopped benchmark resumes with
the drivers that have none, or that ended in error/cancelled), report.md,
results.csv, and the runs themselves in runs/ as usual.
"""
from __future__ import annotations

import json
import re
import threading
import traceback
from datetime import datetime
from pathlib import Path
from typing import Callable

from pydantic import BaseModel, Field

from ..config import paths, settings
from ..pipeline.models import DriverSpec, RunConfig, RunRecord
from ..pipeline.stages import Stage

EventFn = Callable[[str, dict], None]
FINAL = ("working", "failed", "not_eligible")     # not re-run on resume


class BenchDriver(BaseModel):
    key: str                 # unique in the benchmark: kernel rel_dir/module, or the project path
    label: str               # shown in tables: module name, or the project folder name
    spec: DriverSpec


class BenchSpec(BaseModel):
    name: str
    created: datetime
    source: str                            # kernel | folder
    folder: str | None = None              # folder mode: the folder of driver projects
    kernel_src: str | None = None          # a custom kernel tree (all drivers use it)
    backend: str
    model: str                             # replay: may contain {module}
    options: dict = Field(default_factory=dict)
    arch: str = "x86_64"
    max_iterations: int = 8
    target_stage: str = "S6_DATA"
    source_budget_tokens: int = 24000
    require_fuzz_hooks: bool = True
    vm_timeout_s: int = 120
    drivers: list[BenchDriver] = Field(default_factory=list)


class BenchResult(BaseModel):
    key: str
    label: str
    module: str = ""
    outcome: str                           # working | failed | not_eligible | error | cancelled
    run_id: str | None = None
    status: str = ""                       # the run's status
    bus: str = ""
    target_stage: str = ""                 # what the run aimed for (may be lowered to S5_IFACE)
    target_lowered: bool = False
    best_stage: int = 0
    iterations: int = 0
    success_iteration: int | None = None   # first iteration that reached the target
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    seconds: float = 0.0
    llm_seconds: float = 0.0               # time spent waiting for the LLM (all iterations)
    llm_cut_offs: int = 0                  # times the model stopped by itself mid-output (llm/ollama_backend.py)
    llm_resumed: int = 0                   # ... and was resumed from there
    reason: str = ""                       # why it is not working (or not eligible)
    placeholder_firmware: list[str] = Field(default_factory=list)   # zero-filled firmware it ran with
    finished: datetime | None = None

    @property
    def best_stage_name(self) -> str:
        return Stage(self.best_stage).name


# ---------------------------------------------------------------- storage
def bench_dir(name: str) -> Path:
    return paths().benchmarks / name


def save_spec(spec: BenchSpec) -> Path:
    d = bench_dir(spec.name)
    d.mkdir(parents=True, exist_ok=True)
    (d / "bench.json").write_text(spec.model_dump_json(indent=2))
    return d


def load_spec(name: str) -> BenchSpec:
    f = bench_dir(name) / "bench.json"
    if not f.is_file():
        raise FileNotFoundError(f"no benchmark {name!r} ({f})")
    return BenchSpec.model_validate_json(f.read_text())


def load_results(name: str) -> dict[str, BenchResult]:
    f = bench_dir(name) / "results.json"
    if not f.is_file():
        return {}
    return {k: BenchResult.model_validate(v) for k, v in json.loads(f.read_text()).items()}


def save_results(name: str, results: dict[str, BenchResult]) -> None:
    f = bench_dir(name) / "results.json"
    tmp = f.with_suffix(".tmp")
    tmp.write_text(json.dumps({k: json.loads(r.model_dump_json()) for k, r in results.items()}, indent=2))
    tmp.replace(f)


def list_benches() -> list[str]:
    d = paths().benchmarks
    return sorted((p.parent.name for p in d.glob("*/bench.json")), reverse=True) if d.is_dir() else []


def new_name(label: str = "") -> str:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    slug = re.sub(r"[^A-Za-z0-9.]+", "-", label).strip("-")
    return f"{stamp}-{slug}" if slug else stamp


# ---------------------------------------------------------- driver lists
def drivers_from_index(entries, kernel_src: str | None = None) -> list[BenchDriver]:
    """kernel-index entries (analysis.kernel_index.KernelDriver) -> benchmark
    drivers; kernel_src: the custom tree the index was made from"""
    out, seen = [], set()
    for d in entries:
        if d.key in seen:
            continue
        seen.add(d.key)
        out.append(BenchDriver(key=d.key, label=d.module, spec=DriverSpec(
            kind="intree", module=d.module, rel_dir=d.rel_dir, kconfig=d.kconfig, files=d.files,
            kernel_src=kernel_src)))
    return out


def projects_in(folder: Path) -> list[Path]:
    """the driver projects of a folder: every subfolder (one that is not a
    driver project ends as not_eligible, with the reason: never dropped
    silently), and each .c file directly in it"""
    folder = folder.expanduser().resolve()
    return [p for p in sorted(folder.iterdir())
            if not p.name.startswith(".") and (p.is_dir() or (p.is_file() and p.suffix == ".c"))]


def drivers_from_folder(folder: Path, kernel_src: str | None = None) -> list[BenchDriver]:
    return [BenchDriver(key=str(p), label=p.name if p.is_dir() else p.stem,
                        spec=DriverSpec(kind="custom", path=str(p), kernel_src=kernel_src))
            for p in projects_in(folder)]


# ------------------------------------------------------------ outcomes
def result_from_record(d: BenchDriver, rec: RunRecord, spec: BenchSpec) -> BenchResult:
    its = rec.iterations
    target = Stage[rec.config.target_stage]
    outcome = {"success": "working", "failed": "failed", "not_eligible": "not_eligible",
               "blocked": "not_eligible", "cancelled": "cancelled"}.get(rec.status, "error")
    succ = next((i.n for i in its if i.reached >= target), None)
    reason = ""
    if outcome in ("not_eligible", "error"):
        reason = rec.error or ""
    elif outcome == "failed" and its and _eval_field(paths().runs / rec.id, rec.best_iteration or its[-1].n, "crash"):
        # the guest kernel crashed in the best iteration
        n = rec.best_iteration or its[-1].n
        crash = _eval_field(paths().runs / rec.id, n, "crash")
        reason = (f"reached {target.name}, but the guest kernel crashed" if rec.best_stage >= target else
                  f"reached {Stage(rec.best_stage).name}, then the guest kernel crashed")
        reason += f" (best iteration {n}: {crash})"
    elif outcome == "failed" and its:
        best = next((i for i in its if i.n == rec.best_iteration), its[-1])
        nxt = Stage(min(rec.best_stage + 1, Stage.S6_DATA))
        reason = f"never reached {nxt.name} ({nxt.title})"
        why = _failure_detail(paths().runs / rec.id, best.n)
        if why:
            reason += f"; best iteration ({best.n}): {why}"
        elif best.llm_error:
            reason += f"; LLM: {best.llm_error[:200]}"
        elif its[-1].summary.strip():
            reason += f"; last iteration: {its[-1].summary.strip().splitlines()[0][:240]}"
    return BenchResult(
        key=d.key, label=d.label, module=rec.config.driver.module or "", outcome=outcome, run_id=rec.id,
        status=rec.status, bus=rec.bus or "", target_stage=target.name,
        target_lowered=target.name != spec.target_stage, best_stage=rec.best_stage, iterations=len(its),
        success_iteration=succ if outcome == "working" else None,
        tokens_in=sum(i.input_tokens or 0 for i in its), tokens_out=sum(i.output_tokens or 0 for i in its),
        cost_usd=sum(i.cost_usd or 0 for i in its), seconds=rec.seconds, reason=reason,
        llm_seconds=sum(i.llm_seconds or 0 for i in its),
        llm_cut_offs=sum("stopped by itself in the middle" in w for i in its for w in i.llm_warnings),
        llm_resumed=sum("resumed from there" in w for i in its for w in i.llm_warnings),
        placeholder_firmware=list(rec.placeholder_firmware), finished=datetime.now())


def _eval_field(run_dir: Path, n: int, key: str) -> str:
    try:
        return str(json.loads((run_dir / f"iter-{n:02d}" / "eval.json").read_text()).get(key) or "")
    except (OSError, ValueError):
        return ""


def _failure_detail(run_dir: Path, n: int) -> str:
    """the first informative line of an iteration's failure details
    (iter-NN/eval.json): e.g. QEMU's error message, a missing probe..."""
    f = run_dir / f"iter-{n:02d}" / "eval.json"
    try:
        details = json.loads(f.read_text()).get("details", "")
    except (OSError, ValueError):
        return ""
    lines = [l.strip() for l in details.splitlines() if l.strip() and not l.strip().startswith("```")]
    # prefer what a tool said (QEMU, the build, the guest) over the generic sentence
    said = next((l for l in lines if ":" in l and not l.endswith(":")), "")
    head = lines[0] if lines else ""
    return (head if head == said or not said else f"{head} {said}")[:300]


def run_config(spec: BenchSpec, d: BenchDriver, module: str) -> RunConfig:
    model = spec.model.replace("{module}", module).replace("{name}", d.label)
    return RunConfig(driver=d.spec, backend=spec.backend, model=model, options=dict(spec.options),
                     arch=spec.arch, max_iterations=spec.max_iterations, target_stage=spec.target_stage,
                     require_fuzz_hooks=spec.require_fuzz_hooks, source_budget_tokens=spec.source_budget_tokens,
                     vm_timeout_s=spec.vm_timeout_s, label=f"bench:{spec.name}")


# ----------------------------------------------------------------- run
def pending(spec: BenchSpec, results: dict[str, BenchResult]) -> list[BenchDriver]:
    return [d for d in spec.drivers if d.key not in results or results[d.key].outcome not in FINAL]


def run(name: str, on_event: EventFn | None = None, cancel: threading.Event | None = None) -> dict[str, BenchResult]:
    """Run (or resume) a benchmark; returns all results. Events: log,
    bench_started {total, todo}, driver_started {i, n, key, label},
    driver_done {i, n, result}, every pipeline event of the current driver
    (with "bench_key" added), bench_done {counts, report}."""
    from ..build import kernel, ktree
    from .. import telemetry
    from ..llm import registry as llms
    from ..pipeline.runner import Pipeline, resolve_driver
    from . import report as breport

    user_ev = on_event or (lambda k, d: None)
    cancel = cancel or threading.Event()
    spec = load_spec(name)
    logf = (bench_dir(name) / "bench.log").open("a")

    def ev(kind: str, data: dict) -> None:
        # bench.log: every log line and stage change, prefixed with the driver
        tag = f"[{data['bench_key'].rsplit('/', 1)[-1]}] " if "bench_key" in data else ""
        if kind == "log":
            logf.write(f"{datetime.now():%H:%M:%S} {tag}{data['line']}\n")
        elif kind == "stage" and data.get("status") in ("ok", "fail"):
            logf.write(f"{datetime.now():%H:%M:%S} {tag}#{data['iteration']} {data['stage']} {data['status']} "
                       f"{data.get('info', '')}\n")
        elif kind == "driver_done":
            r = data["result"]
            logf.write(f"{datetime.now():%H:%M:%S} == {r.label}: {r.outcome} {r.reason}\n")
        logf.flush()
        user_ev(kind, data)

    results = load_results(name)
    todo = pending(spec, results)
    log = lambda m: ev("log", {"line": m})
    ev("bench_started", {"total": len(spec.drivers), "todo": len(todo)})
    if todo:
        ok, why = llms.get(spec.backend).available()
        if not ok:
            raise RuntimeError(f"LLM backend {spec.backend}: {why}")

    tree_ready = False
    if todo and spec.kernel_src:
        # one copy + build of the custom tree for all drivers
        tree = ktree.custom(spec.kernel_src, spec.arch)
        log(f"preparing the kernel tree {tree.origin} (Linux {ktree.source_version(Path(tree.origin))}) once "
            "for the whole benchmark")
        with kernel.lock(spec.arch, tree):
            ktree.sync(tree, log=log)
            r = kernel.build(spec.arch, log=lambda l: log(l) if l.startswith("[vdevgen]") else None, tree=tree)
        if not r.ok:
            from ..pipeline.runner import _first_error
            raise RuntimeError("the benchmark's kernel tree does not build" + _first_error(r.output, ": "))
        tree_ready = True

    for i, d in enumerate(todo, 1):
        if cancel.is_set():
            break
        ev("driver_started", {"i": i, "n": len(todo), "key": d.key, "label": d.label})
        try:
            module = resolve_driver(d.spec).module
        except Exception as e:          # e.g. a folder that is not a driver project
            res = BenchResult(key=d.key, label=d.label, outcome="not_eligible",
                              reason=f"not a driver project: {e}", finished=datetime.now())
        else:
            cfg = run_config(spec, d, module)
            try:
                pipe = Pipeline(cfg, on_event=lambda k, data: ev(k, {**data, "bench_key": d.key}),
                                cancel=cancel, tree_ready=tree_ready)
                user_ev("pipeline", {"pipeline": pipe})     # e.g. the TUI, to record it on quit
                # tracing: the driver's run trace sits under a span tagged with the benchmark
                with telemetry.span("vdevgen.bench.driver", **{
                        "vdevgen.benchmark": name, "vdevgen.driver": module, "vdevgen.bench_index": i,
                        "vdevgen.backend": spec.backend, "vdevgen.model": spec.model}) as bsp:
                    rec = pipe.run()
                    res = result_from_record(d, rec, spec)
                    telemetry.set_attrs(bsp, **{"vdevgen.outcome": res.outcome, "vdevgen.bus": res.bus,
                                                "vdevgen.best_stage": res.best_stage_name,
                                                "vdevgen.success_iteration": res.success_iteration,
                                                "vdevgen.reason": res.reason})
            except Exception as e:
                log(traceback.format_exc())
                res = BenchResult(key=d.key, label=d.label, module=module, outcome="error",
                                  reason=f"{type(e).__name__}: {e}", finished=datetime.now())
        results[d.key] = res
        save_results(name, results)
        breport.write(name)
        ev("driver_done", {"i": i, "n": len(todo), "result": res})
        if res.outcome == "error" and res.reason.startswith("RuntimeError: LLM backend failed"):
            # a usage limit, a stopped Ollama...: the next drivers would fail
            # the same way. Stop; resume runs this driver again.
            log(f"benchmark stopped: the LLM backend failed ({res.reason.split(': ', 2)[-1][:200]}). "
                f"Resume with: vdevgen bench resume {name}")
            break

    path = breport.write(name)
    ev("bench_done", {"counts": counts(spec, results), "report": str(path)})
    logf.close()
    return results


def counts(spec: BenchSpec, results: dict[str, BenchResult]) -> dict[str, int]:
    c = {k: 0 for k in ("working", "failed", "not_eligible", "error", "cancelled", "pending")}
    for d in spec.drivers:
        r = results.get(d.key)
        c[r.outcome if r else "pending"] += 1
    return c


def success_rate(c: dict[str, int]) -> float | None:
    attempted = c["working"] + c["failed"]
    return c["working"] / attempted if attempted else None
