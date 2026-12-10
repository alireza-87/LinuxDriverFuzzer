"""Markdown report (and CSV) of a benchmark, from its saved results only:
regenerate it any time with `vdevgen bench report <name>`."""
from __future__ import annotations

import csv
import statistics
from collections import Counter
from datetime import datetime
from pathlib import Path

from ..config import paths, settings
from ..pipeline.stages import Stage
from .suite import BenchResult, BenchSpec, bench_dir, counts, load_results, load_spec, success_rate

OUTCOME_TEXT = {
    "working": "✅ working",
    "failed": "❌ failed",
    "not_eligible": "➖ not eligible",
    "error": "⚠️ error",
    "cancelled": "⏹ cancelled",
    "pending": "… pending",
}


def _cell(v) -> str:
    return str(v).replace("|", "\\|").replace("\n", " ").strip()


def _pct(a: int, b: int) -> str:
    return f"{a / b:.0%}" if b else "–"


def _dur(s: float) -> str:
    s = int(s)
    return f"{s // 3600}h{s % 3600 // 60:02d}m" if s >= 3600 else f"{s // 60}m{s % 60:02d}s"


def _cuts(r: BenchResult) -> str:
    """times the model stopped by itself mid-output: "2", or "2 (1 lost)" if not all were resumed"""
    if not r.llm_cut_offs:
        return ""
    lost = r.llm_cut_offs - r.llm_resumed
    return f"{r.llm_cut_offs}" + (f" ({lost} lost)" if lost else "")


def _kernel(spec: BenchSpec, results: dict[str, BenchResult]) -> str:
    for r in results.values():
        f = paths().runs / (r.run_id or "-") / "kernel" / "kernelrelease"
        if r.run_id and f.is_file():
            rel = f.read_text().strip()
            return f"Linux {rel}" + (f" (custom tree `{spec.kernel_src}`)" if spec.kernel_src else " (shared tree)")
    if spec.kernel_src:
        return f"custom tree `{spec.kernel_src}`"
    return f"Linux {settings().versions.linux} (shared tree)"


def _repro(spec: BenchSpec) -> str:
    parts = ["vdevgen bench run"]
    if spec.source == "folder":
        parts.append(f"--dir {spec.folder}")
    else:
        mods = " ".join(f"-m {d.label}" for d in spec.drivers[:6])
        parts.append(mods + (" ..." if len(spec.drivers) > 6 else ""))
    if spec.kernel_src:
        parts.append(f"-k {spec.kernel_src}")
    parts += [f"-b {spec.backend}", f"--model {spec.model}", f"-n {spec.max_iterations}",
              f"--target {spec.target_stage}"]
    parts += [f"-o {k}={v}" for k, v in spec.options.items()]
    return " ".join(parts)


def render(spec: BenchSpec, results: dict[str, BenchResult]) -> str:
    c = counts(spec, results)
    total = len(spec.drivers)
    attempted = c["working"] + c["failed"]
    rate = success_rate(c)
    rows = [results.get(d.key) for d in spec.drivers]
    done = [r for r in rows if r]
    tried = [r for r in done if r.outcome in ("working", "failed")]
    working = [r for r in done if r.outcome == "working"]
    L: list[str] = []
    w = L.append

    w(f"# vdevgen benchmark: {spec.name}")
    w("")
    state = "complete" if c["pending"] == 0 and c["cancelled"] == 0 else \
        f"incomplete: {c['pending']} pending, {c['cancelled']} cancelled (resume: `vdevgen bench resume {spec.name}`)"
    w(f"Generated {datetime.now():%Y-%m-%d %H:%M}. Status: **{state}**.")
    w("")
    w("Each driver gets one vdevgen run: the LLM writes a QEMU device model for it, the "
      "model is compiled into QEMU, a VM boots with it, and the guest checks how far the unmodified "
      "driver gets (stages below). No fuzzing. A driver counts as **working** when its run reaches "
      "the target stage.")
    w("")

    w("## Setup")
    w("")
    w("| | |")
    w("|---|---|")
    src = f"folder `{spec.folder}` (each subfolder is a driver project)" if spec.source == "folder" \
        else "kernel-tree drivers"
    for k, v in [
        ("Drivers", f"{total}, {src}"),
        ("Kernel", _kernel(spec, results)),
        ("QEMU", settings().versions.qemu),
        ("Architecture", spec.arch),
        ("LLM", f"{spec.backend} : {spec.model}"),
        ("LLM options", ", ".join(f"{k}={v}" for k, v in spec.options.items()) or "defaults"),
        ("Max iterations per driver", spec.max_iterations),
        ("Target stage", f"{spec.target_stage} ({Stage[spec.target_stage].title}); lowered to S5_IFACE "
                         "for drivers whose interface has no data check"),
        ("Source budget", f"{spec.source_budget_tokens} tokens"),
        ("Fuzz hooks required", "yes" if spec.require_fuzz_hooks else "no"),
        ("Started", f"{spec.created:%Y-%m-%d %H:%M}"),
    ]:
        w(f"| {k} | {_cell(v)} |")
    w("")

    w("## Result")
    w("")
    if rate is not None:
        w(f"**Working devices: {c['working']} of {attempted} attempted drivers ({rate:.0%}).**")
    else:
        w("**No driver attempted yet.**")
    w("")
    w(f"Of all {total} selected drivers: {c['working']} working ({_pct(c['working'], total)}). "
      "Drivers that could not be attempted (not eligible) or hit an infrastructure error are not counted "
      "against the LLM; they are listed below with the reason.")
    w("")
    w("| Outcome | Drivers | |")
    w("|---|---:|---|")
    for k, desc in [("working", "reached the target stage"),
                    ("failed", "the LLM used its iterations without reaching it"),
                    ("not_eligible", "cannot be tested here (bus, attachment, module build, missing firmware)"),
                    ("error", "infrastructure failure"),
                    ("cancelled", "benchmark stopped during this driver"),
                    ("pending", "not run yet")]:
        if c[k] or k in ("working", "failed", "not_eligible"):
            w(f"| {OUTCOME_TEXT[k]} | {c[k]} | {desc} |")
    w("")

    if tried:
        w("## Stage funnel (attempted drivers)")
        w("")
        w("How many attempted drivers got at least this far in their best iteration.")
        w("")
        w("| Stage | Meaning | Drivers | Share |")
        w("|---|---|---:|---:|")
        for st in Stage:
            if st == Stage.NONE:
                continue
            n = sum(1 for r in tried if r.best_stage >= st)
            w(f"| {st.name} | {st.title} | {n} | {_pct(n, len(tried))} |")
        lowered = [r for r in tried if r.target_lowered]
        if lowered:
            w("")
            w(f"{len(lowered)} driver(s) had the target lowered to S5_IFACE (no data check for their "
              f"interface): {', '.join(r.label for r in lowered)}.")
        w("")

        w("## By bus")
        w("")
        w("| Bus | Attempted | Working | Rate | Not eligible |")
        w("|---|---:|---:|---:|---:|")
        buses = sorted({r.bus or "?" for r in done})
        for b in buses:
            bt = [r for r in tried if (r.bus or "?") == b]
            bw = [r for r in bt if r.outcome == "working"]
            bn = [r for r in done if (r.bus or "?") == b and r.outcome == "not_eligible"]
            w(f"| {b} | {len(bt)} | {len(bw)} | {_pct(len(bw), len(bt))} | {len(bn)} |")
        w("")

        w("## Effort")
        w("")
        tin = sum(r.tokens_in for r in done)
        tout = sum(r.tokens_out for r in done)
        cost = sum(r.cost_usd for r in done)
        secs = sum(r.seconds for r in done)
        w("| | |")
        w("|---|---|")
        w(f"| Tokens in / out | {tin:,} / {tout:,} |")
        w(f"| Cost | ${cost:.2f}" + (f" (${cost / len(working):.2f} per working device)" if working else "") + " |")
        w(f"| Time | {_dur(secs)} total, {_dur(secs / len(done))} per driver |")
        w(f"| LLM iterations | {sum(r.iterations for r in done)} |")
        cuts, resumed = sum(r.llm_cut_offs for r in done), sum(r.llm_resumed for r in done)
        if cuts:
            w(f"| LLM stopped by itself mid-output | {cuts} times: {resumed} resumed, {cuts - resumed} lost |")
        if working:
            its = [r.success_iteration for r in working if r.success_iteration]
            if its:
                hist = Counter(its)
                w(f"| Iterations to a working device | median {statistics.median(its):g}; "
                  + ", ".join(f"{k}: {hist[k]}" for k in sorted(hist)) + " |")
        w("")

    w("## Drivers")
    w("")
    w("| # | Driver | Bus | Outcome | Best stage | Target | Iterations | Working at | LLM cut-offs | Tokens in/out | Cost | Time | Run |")
    w("|---:|---|---|---|---|---|---:|---:|---|---|---:|---:|---|")
    for i, d in enumerate(spec.drivers, 1):
        r = results.get(d.key)
        if not r:
            w(f"| {i} | {_cell(d.label)} | | {OUTCOME_TEXT['pending']} | | | | | | | | | |")
            continue
        w(f"| {i} | {_cell(d.label)} | {r.bus} | {OUTCOME_TEXT.get(r.outcome, r.outcome)} | "
          f"{r.best_stage_name if r.outcome in ('working', 'failed') else ''} | "
          f"{r.target_stage if r.outcome in ('working', 'failed') else ''} | {r.iterations or ''} | "
          f"{r.success_iteration or ''} | {_cuts(r)} | {r.tokens_in:,}/{r.tokens_out:,} | {r.cost_usd:.2f} | "
          f"{_dur(r.seconds) if r.seconds else ''} | {('`' + r.run_id + '`') if r.run_id else ''} |")
    w("")

    ph = [r for r in rows if r and r.placeholder_firmware]
    if ph:
        w("## Placeholder firmware")
        w("")
        w("These drivers requested firmware files found nowhere; they ran with zero-filled placeholders "
          "under those names (the generated device accepts any upload). A driver that checks the content "
          "may behave differently with the real files.")
        w("")
        for r in ph:
            w(f"- **{_cell(r.label)}** ({OUTCOME_TEXT.get(r.outcome, r.outcome)}): "
              + _cell(", ".join(r.placeholder_firmware[:8])
                      + (f" (+{len(r.placeholder_firmware) - 8} more)" if len(r.placeholder_firmware) > 8 else "")))
        w("")

    for outcome, title in [("failed", "Why drivers failed"), ("not_eligible", "Not eligible"),
                           ("error", "Errors"), ("cancelled", "Cancelled")]:
        sel = [r for r in rows if r and r.outcome == outcome]
        if not sel:
            continue
        w(f"## {title}")
        w("")
        for r in sel:
            w(f"- **{_cell(r.label)}**" + (f" ({r.bus})" if r.bus else "") + f": {_cell(r.reason) or 'no reason recorded'}"
              + (f" — run `{r.run_id}`" if r.run_id else ""))
        w("")

    w("## Stages")
    w("")
    for st in Stage:
        if st != Stage.NONE:
            w(f"- **{st.name}**: {st.title}")
    w("")
    w("Every run's files (prompts, LLM answers, device sources, build logs, guest serial logs) are in "
      f"`{paths().runs}/<run>/`; open one with `vdevgen launch <run>` or the TUI's Runs… list.")
    w("")
    w("## Reproduce")
    w("")
    w("```bash")
    w(_repro(spec))
    w("```")
    w("")
    return "\n".join(L)


def write_csv(spec: BenchSpec, results: dict[str, BenchResult], path: Path) -> None:
    cols = ["key", "label", "module", "bus", "outcome", "best_stage", "target_stage", "target_lowered",
            "iterations", "success_iteration", "tokens_in", "tokens_out", "cost_usd", "seconds", "run_id", "reason",
            "llm_cut_offs", "llm_resumed"]
    with path.open("w", newline="") as fh:
        wr = csv.writer(fh)
        wr.writerow(cols)
        for d in spec.drivers:
            r = results.get(d.key)
            if not r:
                wr.writerow([d.key, d.label, "", "", "pending"] + [""] * (len(cols) - 5))
                continue
            row = r.model_dump()
            row["best_stage"] = r.best_stage_name
            row["seconds"] = round(r.seconds, 1)
            wr.writerow([row.get(k, "") if row.get(k) is not None else "" for k in cols])


def write(name: str) -> Path:
    spec, results = load_spec(name), load_results(name)
    d = bench_dir(name)
    (d / "report.md").write_text(render(spec, results))
    write_csv(spec, results, d / "results.csv")
    return d / "report.md"
