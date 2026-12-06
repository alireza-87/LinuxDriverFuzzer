"""vdevgen command line. `vdevgen tui` (or plain `vdevgen`) opens the TUI."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from .config import paths, settings

app = typer.Typer(add_completion=False, no_args_is_help=False,
                  help="Generate QEMU virtual devices for Linux drivers with an LLM, then test/fuzz the driver.")
con = Console()


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        tui()


@app.command()
def tui() -> None:
    """Open the terminal UI."""
    from .tui.app import VdevgenApp
    app_ = VdevgenApp()
    app_.run()
    if app_.running:
        # a run was aborted on quit: its worker thread may still be inside a
        # blocking call; exit without joining it (state was saved in abort_run)
        os._exit(0)


@app.command()
def setup(arch: str = typer.Option("x86_64", help="x86_64 or arm64"),
          force: bool = typer.Option(False, help="re-run every step")) -> None:
    """Build the Docker image, fetch sources, build QEMU, the kernel and the rootfs."""
    from .build.setup import run_setup
    ok = run_setup(arch, log=lambda l: con.print(l, markup=False, highlight=False), force=force)
    raise typer.Exit(0 if ok else 1)


@app.command()
def status(arch: str = "x86_64") -> None:
    """Show which setup steps are done."""
    from .build.setup import status as st
    for name, done in st(arch):
        con.print(f"{'[green]✓' if done else '[red]✗'}[/] {name}")


@app.command()
def models() -> None:
    """List the models each LLM backend offers."""
    from .llm import registry
    for name in registry.names():
        b = registry.get(name)
        ok, why = b.available()
        con.print(f"[bold]{b.title}[/] ({name}) {'' if ok else '[red]' + why}")
        for m in b.list_models():
            con.print(f"  {m}")
        if b.free_text_models:
            con.print("  (any other model name is accepted)")


@app.command()
def drivers(query: str = typer.Argument("", help="substring of module name/path/Kconfig symbol"),
            bus: Optional[str] = typer.Option(None, help="pci, usb, i2c, spi, platform"),
            limit: int = 40) -> None:
    """Search the drivers of the kernel tree."""
    from .analysis import kernel_index as ki
    t = Table("module", "bus", "CONFIG_", "dir", "files")
    for d in ki.search(ki.load_index(), query, bus, limit):
        t.add_row(d.module, d.bus or "", d.kconfig, d.rel_dir, str(len(d.files)))
    con.print(t)


@app.command()
def analyze(module: Optional[str] = typer.Option(None, "--module", "-m", help="in-tree module name"),
            path: Optional[Path] = typer.Option(None, "--path", "-p", help="custom driver project/file")) -> None:
    """Print the deterministic analysis of a driver."""
    from .analysis.facts import analyze as an
    from .config import linux_src
    from .pipeline.runner import resolve_driver
    spec = _driver_spec(module, path)
    facts = an(resolve_driver(spec), linux_src())
    for l in facts.summary_lines():
        con.print(l, markup=False)
    con.print(f"data path functions: {facts.data_path_functions()}", markup=False)


def _driver_spec(module: Optional[str], path: Optional[Path]):
    from .analysis import kernel_index as ki
    from .pipeline.models import DriverSpec
    if path:
        return DriverSpec(kind="custom", path=str(path.resolve()), module=module)
    if not module:
        raise typer.BadParameter("give --module (in-tree) or --path (custom)")
    hits = [d for d in ki.load_index() if d.module == module]
    if not hits:
        raise typer.BadParameter(f"no in-tree driver module named {module!r} (try `vdevgen drivers`)")
    d = hits[0]
    return DriverSpec(kind="intree", module=d.module, rel_dir=d.rel_dir, kconfig=d.kconfig, files=d.files)


@app.command()
def run(module: Optional[str] = typer.Option(None, "--module", "-m", help="in-tree module name"),
        path: Optional[Path] = typer.Option(None, "--path", "-p", help="custom driver project dir or .c file"),
        backend: str = typer.Option("claude", "--backend", "-b", help="claude | ollama"),
        model: str = typer.Option(..., "--model", help="model name (see `vdevgen models`)"),
        iterations: int = typer.Option(None, "--iterations", "-n"),
        target: str = typer.Option(None, help="target stage, e.g. S4_PROBE or S6_DATA"),
        option: list[str] = typer.Option([], "--opt", "-o", help="backend option key=value (num_ctx=65536, effort=high, think=false)"),
        arch: str = "x86_64", label: str = "") -> None:
    """Run the generate/build/boot/verify loop for one driver (headless)."""
    from .pipeline.models import RunConfig
    from .pipeline.runner import Pipeline
    s = settings()
    opts = {}
    for kv in option:
        k, _, v = kv.partition("=")
        try:
            opts[k] = json.loads(v)       # numbers, true/false, lists
        except json.JSONDecodeError:
            opts[k] = v                   # plain strings (effort=high)
    cfg = RunConfig(driver=_driver_spec(module, path), backend=backend, model=model, options=opts, arch=arch,
                    max_iterations=iterations or s.run.max_iterations, target_stage=target or s.run.target_stage,
                    require_fuzz_hooks=s.run.require_fuzz_hooks, source_budget_tokens=s.prompt.source_budget_tokens,
                    vm_timeout_s=s.run.vm_timeout_s, label=label)

    last_progress = [0.0]

    def ev(kind, data):
        import time
        if kind == "log":
            con.print(data["line"], markup=False, highlight=False)
        elif kind == "stage":
            if data["status"] == "running" and data["stage"] == "llm":
                # LLM progress arrives every few seconds: print at most every 30s
                if time.monotonic() - last_progress[0] < 30:
                    return
                last_progress[0] = time.monotonic()
            color = {"ok": "green", "fail": "red", "running": "yellow"}.get(data["status"], "white")
            con.print(f"[{color}]#{data['iteration']} {data['stage']:<11} {data['status']:<7}[/] {data['info']}",
                      highlight=False)
        elif kind == "run_started":
            con.print(f"[bold]run {data['id']}[/]  ({data['dir']})")
    rec = Pipeline(cfg, on_event=ev).run()
    con.print(f"[bold]{rec.status}[/]: best stage {rec.best_stage_name} (iteration {rec.best_iteration}), "
              f"{len(rec.iterations)} iterations, {rec.seconds:.0f}s")
    raise typer.Exit(0 if rec.status == "success" else 1)


@app.command()
def runs(limit: int = 30,
         all_: bool = typer.Option(False, "--all", help="also list replay runs (re-checks, tests)")) -> None:
    """List recorded LLM runs (benchmark summary)."""
    from .bench.summary import load_runs, table
    con.print(table(load_runs(include_replay=all_)[:limit]))


@app.command()
def launch(run_id: str = typer.Argument(..., help="run id (directory name under runs/)")) -> None:
    """Boot a run's best device with an interactive guest shell (in this terminal)."""
    from .session.launch import session_for_run
    sess = session_for_run(paths().runs / run_id)
    argv = sess.console_argv()
    con.print(f"[dim]{' '.join(argv)}[/]")
    os.execvp(argv[0], argv)



@app.command()
def fuzz(run_id: str = typer.Argument(..., help="run id (directory name under runs/)"),
         name: Optional[str] = typer.Option(None, help="campaign name (default: timestamp); an existing one resumes"),
         mode: str = typer.Option("payload", help="payload: fuzz data content; all: also protocol/status values"),
         window_ms: int = typer.Option(20, help="coverage window: guest time after the device read a testcase's last byte"),
         starve_ms: int = typer.Option(200, help="... or after its last read, if it stops asking with bytes left"),
         timeout_ms: int = typer.Option(2000, help="host-time fallback for a device that never reads the testcase"),
         exercise: Optional[bool] = typer.Option(None, "--exercise/--no-exercise",
                                                 help="keep the driver's interfaces busy while fuzzing "
                                                      "(default: off for net/can, on otherwise)"),
         extra_ranges: str = typer.Option("", help="more guest ranges to cover, LO-HI[:LO-HI]"),
         scope: str = typer.Option("driver", help="coverage, comma-separated, any mix of: driver (the "
                                                  "driver module), modules (every loaded module), a module "
                                                  "name, a kernel source directory (net/core, net/mac80211, "
                                                  "fs/ext4, ...: its built-in code and modules). "
                                                  "List them: vdevgen fuzz-scopes"),
         counts: bool = typer.Option(True, "--counts/--no-counts",
                                     help="AFL hit counts (on) or edge presence only (off)"),
         calib_runs: int = typer.Option(6, help="calibration at each VM start: runs per input; what varies "
                                                "between identical runs is masked (0: off)"),
         exclude: str = typer.Option("", help="functions to leave out of coverage, comma-separated"),
         stuck: int = typer.Option(28, help="restart the VM when this many of the last 32 testcases had no "
                                            "device read / ran no driver code (driver dead)"),
         restart_every: int = typer.Option(0, help="restart the VM every N testcases (0: never)"),
         snapshot: bool = typer.Option(True, "--snapshot/--no-snapshot",
                                       help="every testcase starts from the same VM state (restored "
                                            "in QEMU); a guest crash restores instead of rebooting"),
         time_limit: str = typer.Option("", "--time", help="fuzzing time limit: 3600, 30m, 8h, 2d, 1h30m "
                                                    "(default: until stopped; VM boot not counted). "
                                                    "On resume it replaces the campaign's limit"),
         headless: bool = typer.Option(False, help="no AFL UI (for long runs: use with nohup / docker logs)"),
         prepare_only: bool = typer.Option(False, help="prepare the campaign, don't start it")) -> None:
    """Fuzz a run's driver through its generated device (AFL++, TCG coverage)."""
    from .fuzz.campaign import Campaign, current, format_duration, parse_duration, prepare
    run_dir = paths().runs / run_id
    try:
        max_seconds = parse_duration(time_limit)
    except ValueError as e:
        con.print(f"[red]{e}[/]")
        raise typer.Exit(2)
    if name and (run_dir / "fuzz" / name / "campaign.json").is_file():
        camp = Campaign(run_dir, name)
        if not current(camp):
            con.print(f"[red]{camp.dir} was prepared by an older vdevgen and cannot be resumed; "
                      "use a new --name[/]")
            raise typer.Exit(1)
        con.print(f"resuming campaign {camp.dir}")
        if time_limit:
            camp.set_time_limit(max_seconds)
    else:
        camp = prepare(run_dir, name=name, mode=mode, window_ms=window_ms, starve_ms=starve_ms,
                       timeout_ms=timeout_ms, exercise=exercise,
                       extra_ranges=extra_ranges, scope=scope, counts=counts, calib_runs=calib_runs,
                       exclude_funcs=[f.strip() for f in exclude.split(",") if f.strip()],
                       stuck_testcases=stuck, restart_every=restart_every, snapshot=snapshot,
                       max_seconds=max_seconds, log=lambda m: con.print(f"[dim]{m}[/]"))
    con.print(f"time limit: {format_duration(camp.config().get('max_seconds', 0))}")
    if prepare_only:
        return
    camp.stop()   # a leftover container of this campaign
    argv = camp.run_argv(headless=headless)
    con.print(f"[dim]{' '.join(argv)}[/]")
    os.execvp(argv[0], argv)


@app.command("fuzz-scopes")
def fuzz_scopes(filter: str = typer.Argument("", help="substring of the directory"),
                arch: str = typer.Option("x86_64")) -> None:
    """Kernel source directories (subsystems) a fuzz campaign can cover."""
    from .fuzz import kscope
    idx = kscope.ensure_index(arch, log=con.print)
    rows = [e for e in kscope.catalog(idx) if filter in e["dir"]]
    for e in rows:
        mods = f"  modules: {', '.join(e['modules'])}" if e["modules"] else ""
        con.print(f"  {e['dir']:<40} {e['funcs']:>6} built-in functions{mods}")
    con.print(f"{len(rows)} directories; use them with: vdevgen fuzz <run> --scope driver,<dir>[,<dir>...]")


@app.command("fuzz-status")
def fuzz_status(run_id: str = typer.Argument(..., help="run id"),
                name: Optional[str] = typer.Argument(None, help="campaign (default: the latest)")) -> None:
    """Show a fuzzing campaign's progress and crashes."""
    from .fuzz.campaign import Campaign, campaigns
    run_dir = paths().runs / run_id
    cs = campaigns(run_dir)
    camp = Campaign(run_dir, name) if name else (cs[-1] if cs else None)
    if camp is None:
        con.print("no campaigns for this run")
        raise typer.Exit(1)
    st = camp.status()
    afl, mgr = st.get("afl", {}), st.get("manager", {})
    con.print(f"[bold]{camp.dir}[/]  running={st['running']}")
    for k in ("run_time", "execs_done", "execs_per_sec", "corpus_count", "edges_found",
              "bitmap_cvg", "stability", "saved_crashes", "saved_hangs"):
        if k in afl:
            con.print(f"  {k:<14} {afl[k]}")
    con.print(f"  crash inputs   {st['afl_crash_files']}  (out/default/crashes)")
    if mgr:
        con.print(f"  vm             {mgr.get('vm')} (epoch {mgr.get('epoch')}, restarts {mgr.get('restarts')})")
        con.print(f"  vm crashes     {mgr.get('vm_crashes')}  (vm-crashes/; '\\[boot]' = before fuzzing started)")
        tb, cal = mgr.get("coverage_tables") or {}, mgr.get("last_calibration") or {}
        if tb:
            con.print(f"  coverage       scope {mgr.get('scope')}, counts {'on' if mgr.get('counts') else 'off'}: "
                      f"{tb.get('allowed_blocks')} blocks, {tb.get('unstable_blocks')} unstable blocks and "
                      f"{tb.get('masked_edges')} edges masked")
        if cal:
            con.print(f"  calibration    {cal.get('inputs')} inputs x {cal.get('runs')} runs, "
                      f"{cal.get('inputs_varying')} varied ({cal.get('seconds')} s)")
        for r, n in (mgr.get("restart_reasons") or {}).items():
            con.print(f"  restarts       {n:>4}x  {escape(r)}")
        for t, n in (mgr.get("unique_crash_titles") or {}).items():
            con.print(f"    {n:>4}x  {t}")
        if mgr.get("error"):
            con.print(f"  [red]error: {mgr['error']}[/]")


if __name__ == "__main__":
    app()
