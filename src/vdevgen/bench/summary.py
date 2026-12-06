"""Benchmark view over recorded runs."""
from __future__ import annotations

from rich.table import Table

from ..config import paths
from ..pipeline.models import RunRecord
from ..pipeline.stages import Stage


def load_runs(include_replay: bool = True) -> list[RunRecord]:
    """All recorded runs, newest first. Replay runs re-verify a saved answer
    (tests, re-checks): they are not LLM results, so benchmarks leave them out."""
    out = []
    for f in sorted(paths().runs.glob("*/run.json"), reverse=True):
        try:
            r = RunRecord.model_validate_json(f.read_text())
        except Exception:
            continue
        if include_replay or r.config.backend != "replay":
            out.append(r)
    return out


def row(r: RunRecord) -> dict:
    its = r.iterations
    toks_in = sum(i.input_tokens or 0 for i in its)
    toks_out = sum(i.output_tokens or 0 for i in its)
    cost = sum(i.cost_usd or 0 for i in its)
    best = next((i for i in its if i.n == r.best_iteration), None)
    first = {}
    for s in Stage:
        if s == Stage.NONE:
            continue
        hit = next((i.n for i in its if i.reached >= s), None)
        first[s.name] = hit
    return dict(id=r.id, module=r.config.driver.module or "", bus=r.bus or "", backend=r.config.backend,
                model=r.config.model, status=r.status, best=Stage(r.best_stage).name, iterations=len(its),
                first=first, coverage=(best.coverage if best else 0.0), tokens_in=toks_in, tokens_out=toks_out,
                cost=cost, seconds=r.seconds)


def table(runs: list[RunRecord]) -> Table:
    t = Table("run", "driver", "backend:model", "status", "best stage", "iters", "first S4/S6",
              "coverage", "tokens in/out", "cost $", "time")
    for r in runs:
        d = row(r)
        t.add_row(d["id"][:15], d["module"], f"{d['backend']}:{d['model']}", d["status"], d["best"],
                  str(d["iterations"]), f"{d['first']['S4_PROBE'] or '-'}/{d['first']['S6_DATA'] or '-'}",
                  f"{d['coverage']:.0%}", f"{d['tokens_in']}/{d['tokens_out']}", f"{d['cost']:.2f}",
                  f"{d['seconds'] / 60:.1f}m")
    return t
