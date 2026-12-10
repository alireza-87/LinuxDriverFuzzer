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
    from . import telemetry
    telemetry.setup()          # OpenLIT tracing when its endpoint answers; silent otherwise
    if ctx.invoked_subcommand is None:
        tui()


@app.command()
def tui() -> None:
    """Open the terminal UI."""
    from .tui.app import VdevgenApp
    app_ = VdevgenApp()
    app_.run()
    from . import telemetry
    telemetry.flush()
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
            path: Optional[Path] = typer.Option(None, "--path", "-p", help="custom driver project/file"),
            kernel_src: Optional[Path] = typer.Option(None, "--kernel-src", "-k",
                help="a Linux source tree instead of the shared one (another version, a vendor kernel): "
                     "for -p, the tree the driver is built for; for -m, the tree the module is taken from. "
                     "vdevgen builds and boots a copy of it, starting from its .config"),
            firmware: list[Path] = typer.Option([], "--firmware", "-F",
                help="a folder of firmware files installed into the guest's /lib/firmware (repeatable)"),
            no_fw_search: bool = typer.Option(False, "--no-firmware-search",
                help="don't look for the firmware files the driver names next to a custom driver project"),
            no_fw_placeholder: bool = typer.Option(False, "--no-placeholder-firmware",
                help="don't install zero-filled placeholders for firmware files found nowhere")) -> None:
    """Print the deterministic analysis of a driver."""
    from .analysis.facts import analyze as an
    from .config import linux_src
    from .pipeline.runner import resolve_driver
    spec = _with_firmware(_driver_spec(module, path, kernel_src), firmware, no_fw_search, no_fw_placeholder)
    facts = an(resolve_driver(spec), Path(spec.kernel_src) if spec.kernel_src else linux_src())
    for l in facts.summary_lines():
        con.print(l, markup=False)
    con.print(f"data path functions: {facts.data_path_functions()}", markup=False)
    from .buses import registry as buses
    from .pipeline.runner import driver_warnings, firmware_lines, firmware_plan
    src = resolve_driver(spec)
    plan = firmware_plan(src, spec)
    for l in firmware_lines(plan):
        con.print(l, markup=False)
    ws = driver_warnings(src, plan)
    if facts.bus:
        try:
            ws = buses.get(facts.bus).warnings(facts) + ws
        except KeyError:
            pass
    for w in ws:
        con.print(f"WARNING: {w}", markup=False, style="yellow")


def _with_firmware(spec, firmware: list[Path], no_search: bool, no_placeholder: bool = False):
    for f in firmware:
        if not f.expanduser().is_dir():
            raise typer.BadParameter(f"--firmware: no folder {f}")
    spec.firmware = [str(f.expanduser().resolve()) for f in firmware]
    spec.firmware_auto = not no_search
    spec.firmware_placeholders = not no_placeholder
    return spec


def _driver_spec(module: Optional[str], path: Optional[Path], kernel_src: Optional[Path] = None):
    from .analysis import kernel_index as ki
    from .build import ktree
    from .pipeline.models import DriverSpec
    if path:
        ks = None
        if kernel_src:
            ks = kernel_src.expanduser().resolve()
            try:
                ver = ktree.source_version(ks)
            except (OSError, ValueError) as e:
                raise typer.BadParameter(f"--kernel-src: {e}")
            con.print(f"kernel source: {ks} (Linux {ver})", markup=False)
        return DriverSpec(kind="custom", path=str(path.resolve()), module=module,
                          kernel_src=str(ks) if ks else None)
    if not module:
        raise typer.BadParameter("give --module (in-tree) or --path (custom)")
    ks = None
    if kernel_src:
        ks = kernel_src.expanduser().resolve()
        try:
            con.print(f"kernel source: {ks} (Linux {ktree.source_version(ks)})", markup=False)
        except (OSError, ValueError) as e:
            raise typer.BadParameter(f"--kernel-src: {e}")
    idx = ki.load_index(root=ks) if ks else ki.load_index()
    hits = [d for d in idx if d.module == module]
    if not hits:
        raise typer.BadParameter(f"no in-tree driver module named {module!r}"
                                 + (f" in {ks}" if ks else "") + " (try `vdevgen drivers`)")
    d = hits[0]
    return DriverSpec(kind="intree", module=d.module, rel_dir=d.rel_dir, kconfig=d.kconfig, files=d.files,
                      kernel_src=str(ks) if ks else None)


@app.command()
def run(module: Optional[str] = typer.Option(None, "--module", "-m", help="in-tree module name"),
        path: Optional[Path] = typer.Option(None, "--path", "-p", help="custom driver project dir or .c file"),
        kernel_src: Optional[Path] = typer.Option(None, "--kernel-src", "-k",
                help="a Linux source tree instead of the shared one (another version, a vendor kernel): "
                     "for -p, the tree the driver is built for; for -m, the tree the module is taken from. "
                     "vdevgen builds and boots a copy of it, starting from its .config"),
        firmware: list[Path] = typer.Option([], "--firmware", "-F",
                help="a folder of firmware files installed into the guest's /lib/firmware (repeatable)"),
        no_fw_search: bool = typer.Option(False, "--no-firmware-search",
                help="don't look for the firmware files the driver names next to a custom driver project"),
        no_fw_placeholder: bool = typer.Option(False, "--no-placeholder-firmware",
                help="don't install zero-filled placeholders for firmware files found nowhere"),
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
    cfg = RunConfig(driver=_with_firmware(_driver_spec(module, path, kernel_src), firmware, no_fw_search, no_fw_placeholder), backend=backend, model=model, options=opts, arch=arch,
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
    if rec.placeholder_firmware:
        con.print(f"placeholder firmware (zero-filled, no real file found): {', '.join(rec.placeholder_firmware)}",
                  markup=False)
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
def selftest(all_drivers: bool = typer.Option(False, "--all",
                                               help="every driver QEMU emulates (default: one per interface and bus)"),
             module: Optional[list[str]] = typer.Option(None, "-m", "--module", help="test only these drivers"),
             arch: str = typer.Option("x86_64", help="x86_64 or arm64")) -> None:
    """Run vdevgen's checks with QEMU's own devices (no LLM). They are known to work: one that
    stops at S5/S6 points at vdevgen."""
    from .pipeline import selftest as st
    root = st.run("all" if all_drivers else "one", arch, module,
                  on_event=lambda k, d: con.print(d["line"], markup=False, highlight=False) if k == "log" else None)
    t = Table("driver", "bus", "interface", "QEMU device", "reached", "result", "why")
    color = {"pass": "green", "check": "red", "driver": "yellow", "skipped": "dim", "error": "magenta"}
    for r in st.load(root):
        cat = st.category(r)
        t.add_row(r.module, r.bus, r.interface, r.device or "-",
                  (r.reached or "-") + (f" / {r.target}" if r.target else ""),
                  f"[{color[cat]}]{cat}[/]", escape(r.reason[:120]))
    con.print(t)
    con.print(f"{st.counts(st.load(root))}\nreport: {root / 'report.md'}")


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
                arch: str = typer.Option("x86_64"),
                run: str = typer.Option("", "--run", help="a run id: its kernel (a custom driver's own "
                                                          "tree); default: the shared kernel")) -> None:
    """Kernel source directories (subsystems) a fuzz campaign can cover."""
    from .build import ktree
    from .fuzz import kscope
    tree = None
    if run:
        rd = paths().runs / run
        if not rd.is_dir():
            raise typer.BadParameter(f"no run {run}")
        tree = ktree.for_run(rd, arch).as_flavor("fuzz")     # scopes are of the fuzz kernel
    idx = kscope.ensure_index(arch, log=con.print, tree=tree)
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


# ------------------------------------------------------------- benchmark
bench_app = typer.Typer(add_completion=False, no_args_is_help=True,
                        help="Benchmark: how many drivers get a working LLM-generated device (no fuzzing).")
app.add_typer(bench_app, name="bench")


def _parse_opts(option: list[str]) -> dict:
    opts = {}
    for kv in option:
        k, _, v = kv.partition("=")
        try:
            opts[k] = json.loads(v)       # numbers, true/false, lists
        except json.JSONDecodeError:
            opts[k] = v                   # plain strings (effort=high)
    return opts


def _bench_events(total_label: str):
    """console printer for benchmark events"""
    def ev(kind, data):
        if kind == "log" and "bench_key" not in data:
            con.print(data["line"], markup=False, highlight=False)
        elif kind == "driver_started":
            con.print(f"\n[bold]── [{data['i']}/{data['n']}] {escape(data['label'])}[/]  [dim]{escape(data['key'])}[/]")
        elif kind == "stage" and data.get("status") in ("ok", "fail") and data.get("stage") != "llm":
            color = "green" if data["status"] == "ok" else "red"
            con.print(f"   [{color}]#{data['iteration']} {data['stage']:<11} {data['status']}[/] "
                      f"{escape(str(data.get('info', ''))[:100])}", highlight=False)
        elif kind == "log" and data["line"].startswith(("NOT ELIGIBLE", "ERROR", "WARNING")):
            con.print(f"   {escape(data['line'][:300])}", highlight=False)
        elif kind == "driver_done":
            r = data["result"]
            color = {"working": "green", "failed": "red", "not_eligible": "yellow"}.get(r.outcome, "magenta")
            con.print(f"   [bold {color}]{r.outcome}[/] best {r.best_stage_name}"
                      + (f", working at iteration {r.success_iteration}" if r.success_iteration else "")
                      + (f" — {escape(r.reason[:200])}" if r.reason and r.outcome != "working" else ""))
        elif kind == "bench_done":
            c = data["counts"]
            att = c["working"] + c["failed"]
            con.print(f"\n[bold]{total_label}: {c['working']}/{att} attempted drivers working"
                      + (f" ({c['working'] / att:.0%})" if att else "") + f"[/]; not eligible {c['not_eligible']}, "
                      f"error {c['error']}, cancelled {c['cancelled']}, pending {c['pending']}")
            con.print(f"report: {data['report']}")
    return ev


def _run_bench(name: str) -> None:
    import signal
    import threading
    from .bench import suite
    cancel = threading.Event()

    def stop(*_):
        if cancel.is_set():
            raise KeyboardInterrupt
        con.print("\n[yellow]stopping after the current step (Ctrl+C again to abort now); "
                  f"resume with: vdevgen bench resume {name}[/]")
        cancel.set()
        from .llm.base import kill_children
        kill_children()
    signal.signal(signal.SIGINT, stop)
    try:
        res = suite.run(name, on_event=_bench_events(name), cancel=cancel)
    except (RuntimeError, ValueError, OSError) as e:
        con.print(f"[red]benchmark stopped:[/] {escape(str(e))}")
        con.print(f"fix it, then: vdevgen bench resume {name}")
        raise typer.Exit(2)
    c = suite.counts(suite.load_spec(name), res)
    raise typer.Exit(0 if c["error"] == 0 and c["pending"] == 0 and c["cancelled"] == 0 else 1)


@bench_app.command("run")
def bench_run(
        module: list[str] = typer.Option([], "--module", "-m",
                                         help="kernel-tree module (repeatable; also rel_dir/module)"),
        modules_file: Optional[Path] = typer.Option(None, "--modules-file", help="file with one module per line"),
        search: str = typer.Option("", "--search", help="every kernel-tree driver whose module, path or "
                                                        "CONFIG_ symbol contains this (with --all)"),
        bus: str = typer.Option("", "--bus", help="kernel-tree drivers of this bus only: pci, usb, i2c, sdio..."),
        all_: bool = typer.Option(False, "--all", help="take every kernel-tree driver matching --search/--bus"),
        limit: int = typer.Option(0, "--limit", help="at most this many drivers (0: no limit)"),
        folder: Optional[Path] = typer.Option(None, "--dir", "-d",
                                              help="a folder whose subfolders (and .c files) are driver projects"),
        kernel_src: Optional[Path] = typer.Option(None, "--kernel-src", "-k",
                                                  help="a custom Linux source tree for every driver (built once)"),
        firmware: list[Path] = typer.Option([], "--firmware", "-F",
                help="a folder of firmware files installed into the guest's /lib/firmware (repeatable)"),
        no_fw_search: bool = typer.Option(False, "--no-firmware-search",
                help="don't look for the firmware files the driver names next to a custom driver project"),
        no_fw_placeholder: bool = typer.Option(False, "--no-placeholder-firmware",
                help="don't install zero-filled placeholders for firmware files found nowhere"),
        backend: str = typer.Option("claude", "--backend", "-b", help="claude | ollama | replay"),
        model: str = typer.Option(..., "--model", help="model name (see `vdevgen models`); replay: a file, "
                                                       "{module} is replaced by each driver's module"),
        iterations: int = typer.Option(None, "--iterations", "-n"),
        target: str = typer.Option(None, help="target stage = a working device (default S6_DATA)"),
        option: list[str] = typer.Option([], "--opt", "-o", help="backend option key=value (num_ctx=65536, effort=high, think=false)"),
        budget: int = typer.Option(None, "--budget", help="driver source budget in tokens"),
        arch: str = "x86_64",
        name: str = typer.Option("", "--name", help="benchmark name (default: timestamp + model)"),
        dry_run: bool = typer.Option(False, "--dry-run", help="list the drivers, don't run")) -> None:
    """Run the generate/build/boot/verify loop on many drivers; writes a Markdown report."""
    from .bench import suite
    from .build import ktree
    s = settings()
    ks = None
    if kernel_src:
        ks = kernel_src.expanduser().resolve()
        try:
            con.print(f"kernel source: {ks} (Linux {ktree.source_version(ks)})", markup=False)
        except (OSError, ValueError) as e:
            raise typer.BadParameter(f"--kernel-src: {e}")
    if folder:
        if module or modules_file or all_ or search or bus:
            raise typer.BadParameter("--dir takes driver projects from the folder; don't mix it with kernel drivers")
        if not folder.is_dir():
            raise typer.BadParameter(f"--dir: no folder {folder}")
        drivers = suite.drivers_from_folder(folder, str(ks) if ks else None)
        source = "folder"
    else:
        drivers = _bench_kernel_drivers(module, modules_file, search, bus, all_, ks)
        source = "kernel"
    for d in drivers:
        _with_firmware(d.spec, firmware, no_fw_search, no_fw_placeholder)
    if limit:
        drivers = drivers[:limit]
    if not drivers:
        raise typer.BadParameter("no drivers selected (use -m, --modules-file, --all with --search/--bus, or --dir)")
    if target and target not in Stage_names():
        raise typer.BadParameter(f"--target: one of {', '.join(Stage_names())}")
    spec = suite.BenchSpec(
        name=name or suite.new_name(f"{backend}-{model.rsplit('/', 1)[-1]}"), created=__import__("datetime").datetime.now(),
        source=source, folder=str(folder.expanduser().resolve()) if folder else None,
        kernel_src=str(ks) if ks else None, backend=backend, model=model, options=_parse_opts(option), arch=arch,
        max_iterations=iterations or s.run.max_iterations, target_stage=target or s.run.target_stage,
        source_budget_tokens=budget or s.prompt.source_budget_tokens,
        require_fuzz_hooks=s.run.require_fuzz_hooks, vm_timeout_s=s.run.vm_timeout_s, drivers=drivers)
    con.print(f"[bold]{len(drivers)} drivers × up to {spec.max_iterations} LLM iterations[/] "
              f"({backend}:{model}, target {spec.target_stage})")
    for d in drivers[:40]:
        con.print(f"  {d.label:<24} [dim]{escape(d.key)}[/]")
    if len(drivers) > 40:
        con.print(f"  ... and {len(drivers) - 40} more")
    if dry_run:
        return
    if suite.bench_dir(spec.name).exists():
        raise typer.BadParameter(f"benchmark {spec.name} exists: resume it with `vdevgen bench resume {spec.name}`")
    d = suite.save_spec(spec)
    con.print(f"benchmark [bold]{spec.name}[/] ({d})")
    _run_bench(spec.name)


def Stage_names() -> list[str]:
    from .pipeline.stages import Stage
    return [s.name for s in Stage if s.name != "NONE"]


def _bench_kernel_drivers(module, modules_file, search, bus, all_, ks):
    from .analysis import kernel_index as ki
    from .bench import suite
    idx = ki.load_index(root=ks, progress=None) if ks else ki.load_index()
    want = list(module)
    if modules_file:
        want += [l.split("#")[0].strip() for l in modules_file.read_text().splitlines() if l.split("#")[0].strip()]
    out = []
    for m in want:
        hits = [d for d in idx if m in (d.module, d.key, d.module.replace("_", "-"), d.module.replace("-", "_"))]
        if not hits:
            raise typer.BadParameter(f"no kernel-tree driver module named {m!r} (try `vdevgen drivers {m}`)")
        out.append(hits[0])
    if all_ or ((search or bus) and not want):
        out += ki.search(idx, search, bus or None, limit=100000)
    elif search or bus:
        out = [d for d in out if (not bus or d.bus == bus)]
    return suite.drivers_from_index(out, str(ks) if ks else None)


@bench_app.command("resume")
def bench_resume(name: str = typer.Argument(..., help="benchmark name (vdevgen bench list)")) -> None:
    """Continue a benchmark: drivers without a result, or that ended in error/cancelled."""
    from .bench import suite
    spec = suite.load_spec(name)
    todo = suite.pending(spec, suite.load_results(name))
    con.print(f"[bold]{name}[/]: {len(todo)} of {len(spec.drivers)} drivers to run")
    _run_bench(name)


@bench_app.command("report")
def bench_report(name: str = typer.Argument(...),
                 show: bool = typer.Option(False, "--show", help="print the report")) -> None:
    """(Re)write a benchmark's report.md and results.csv from its saved results."""
    from .bench import report
    p = report.write(name)
    if show:
        from rich.markdown import Markdown
        con.print(Markdown(p.read_text()))
    con.print(f"report: {p}")


@bench_app.command("list")
def bench_list() -> None:
    """Benchmarks with their results so far."""
    from .bench import suite
    t = Table("benchmark", "drivers", "LLM", "working", "failed", "n/elig", "error", "todo", "rate")
    t.columns[0].no_wrap = True
    for n in suite.list_benches():
        try:
            spec = suite.load_spec(n)
        except Exception:
            continue
        c = suite.counts(spec, suite.load_results(n))
        r = suite.success_rate(c)
        t.add_row(n, str(len(spec.drivers)), f"{spec.backend}:{spec.model}", str(c["working"]), str(c["failed"]),
                  str(c["not_eligible"]), str(c["error"]), str(c["pending"] + c["cancelled"]),
                  f"{r:.0%}" if r is not None else "–")
    con.print(t)
