"""vdevgen TUI.

Left: pick a driver (kernel tree or custom project), an LLM backend + model
and options; start/cancel a run and watch its stages.
Right: tabs — Log, and once a run has a bootable device, Console (guest serial
shell), GDB (kernel debugger attached to QEMU's gdbstub) and Monitor (QEMU
monitor), each an embedded terminal.
"""
from __future__ import annotations

import asyncio

import threading
from pathlib import Path

from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (Button, Collapsible, DataTable, Footer, Header, Input, Label, OptionList,
                             RadioButton, RadioSet, RichLog, Select, Static, Switch, TabbedContent, TabPane)
from textual.widgets.option_list import Option
from rich.text import Text

from ..config import paths, settings
from ..pipeline.stages import Stage
from .screens import FuzzOptions, PathPicker, RunsScreen
from .widgets.terminal import TerminalPane

STAGE_ROWS = ["analyze", "driver", "llm", *[s.name for s in Stage if s != Stage.NONE]]
BUSES = [("all buses", ""), ("PCI", "pci"), ("USB", "usb"), ("I2C", "i2c"), ("SPI", "spi"), ("platform", "platform")]
STATUS_MARK = {"ok": "[green]✓ ok[/]", "fail": "[red]✗ fail[/]", "running": "[yellow]… running[/]",
               "cancelled": "[dim]■ cancelled[/]", "": ""}


class VdevgenApp(App):
    TITLE = "vdevgen"
    SUB_TITLE = "LLM-generated QEMU devices for Linux drivers"
    CSS = """
    #left { width: 64; min-width: 48; border-right: solid $panel; }
    #config { height: 1fr; padding: 0 1; }
    #runbox { height: auto; padding: 0 1; border-top: solid $panel; }
    .section { margin-top: 1; text-style: bold; color: $accent; }
    #drv_list { height: 10; }
    #search_row, #path_row, #buttons, #session_buttons, #fuzz_buttons { height: auto; }
    #fuzz_info { height: auto; color: $text-muted; width: 1fr; padding-top: 1; }
    #drv_search { width: 1fr; }
    #drv_bus { width: 18; }
    #custom_path { width: 1fr; }
    #custom { display: none; height: auto; }
    #intree { height: auto; }
    #drv_info { color: $text-muted; height: auto; }
    #stages { height: 11; }
    #run_info { height: auto; color: $text-muted; }
    .opt { height: auto; }
    .opt Label { width: 18; padding-top: 1; }
    .opt Input, .opt Select { width: 1fr; }
    Button { min-width: 8; margin-right: 1; }
    #tabs { width: 1fr; }
    """
    BINDINGS = [
        Binding("f5", "start", "Start"),
        Binding("f6", "cancel", "Cancel"),
        Binding("f7", "launch", "Launch VM"),
        Binding("f8", "runs", "Runs"),
        Binding("f9", "fuzz", "Fuzz"),
        Binding("ctrl+q", "quit", "Quit", priority=True),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.index = []
        self.selected_driver = None
        self.custom_path: Path | None = None
        self.cancel_event: threading.Event | None = None
        self.running = False
        self.current_run: Path | None = None
        self.session = None
        self.pipeline = None
        self.campaign = None          # running fuzz campaign (vdevgen.fuzz.campaign.Campaign)
        self.fuzz_preparing = False

    # ------------------------------------------------------------- layout
    def compose(self) -> ComposeResult:
        s = settings()
        yield Header()
        with Horizontal():
            with Vertical(id="left"):
                with VerticalScroll(id="config"):
                    yield from self._compose_driver(s)
                    yield from self._compose_llm(s)
                with Vertical(id="runbox"):
                    with Horizontal(id="buttons"):
                        yield Button("Analyze", id="analyze")
                        yield Button("Start ▶", variant="success", id="start")
                        yield Button("Cancel", variant="error", id="cancel", disabled=True)
                    yield DataTable(id="stages", cursor_type="none", show_cursor=False)
                    yield Static("no run yet", id="run_info")
                    with Horizontal(id="session_buttons"):
                        yield Button("Runs…", id="runs")
                        yield Button("Launch VM", variant="primary", id="launch", disabled=True)
                        yield Button("GDB", id="gdb", disabled=True)
                        yield Button("Monitor", id="monitor", disabled=True)
                        yield Button("Stop VM", id="stop", disabled=True)
                    with Horizontal(id="fuzz_buttons"):
                        yield Button("Fuzz ⚡", variant="warning", id="fuzz", disabled=True)
                        yield Button("Stop fuzz", id="fuzz_stop", disabled=True)
                        yield Static("", id="fuzz_info")
            with TabbedContent(id="tabs"):
                with TabPane("Log", id="tab_log"):
                    yield RichLog(id="log", wrap=True, markup=False, highlight=False, max_lines=20000)
        yield Footer()

    def _compose_driver(self, s) -> ComposeResult:
        yield Static("Driver", classes="section")
        with RadioSet(id="src_kind"):
            yield RadioButton(f"Linux {s.versions.linux} kernel tree", value=True, id="k_intree")
            yield RadioButton("Custom driver project", id="k_custom")
        with Vertical(id="intree"):
            with Horizontal(id="search_row"):
                yield Input(placeholder="search module / path / CONFIG_", id="drv_search")
                yield Select(BUSES, value="", allow_blank=False, id="drv_bus")
            yield OptionList(id="drv_list")
        with Vertical(id="custom"):
            with Horizontal(id="path_row"):
                yield Input(placeholder="project folder or .c file", id="custom_path")
                yield Button("Browse…", id="browse")
            yield Input(placeholder="module name (optional, from Kbuild)", id="custom_module")
        yield Static("loading kernel driver index…", id="drv_info")

    def _compose_llm(self, s) -> ComposeResult:
        yield Static("LLM", classes="section")
        with Horizontal(classes="opt"):
            yield Label("Backend")
            yield Select([("Claude Code CLI", "claude"), ("Local (Ollama)", "ollama"),
                          ("Replay saved answer/.c (no LLM)", "replay")],
                         value="claude", allow_blank=False, id="backend")
        with Horizontal(classes="opt"):
            yield Label("Model")
            yield Select([], prompt="loading…", id="model")
        with Horizontal(classes="opt"):
            yield Label("…or type one")
            yield Input(placeholder="model name (overrides the list)", id="model_custom")
        with Collapsible(title="Options", collapsed=True):
            with Horizontal(classes="opt"):
                yield Label("Max iterations")
                yield Input(str(s.run.max_iterations), id="iterations", type="integer")
            with Horizontal(classes="opt"):
                yield Label("Target stage")
                yield Select([(f"{st.name} — {st.title}", st.name) for st in Stage if st != Stage.NONE],
                             value=s.run.target_stage, allow_blank=False, id="target")
            with Horizontal(classes="opt"):
                yield Label("Source budget")
                yield Input(str(s.prompt.source_budget_tokens), id="budget", type="integer")
            with Horizontal(classes="opt"):
                yield Label("Claude effort")
                yield Select([("default", ""), *[(e, e) for e in ("low", "medium", "high", "xhigh", "max")]],
                             value=s.claude.effort, allow_blank=False, id="effort")
            with Horizontal(classes="opt"):
                yield Label("Ollama num_ctx")
                yield Input(str(s.ollama.num_ctx), id="num_ctx", type="integer")
            with Horizontal(classes="opt"):
                yield Label("Ollama max out")
                yield Input(str(s.ollama.num_predict), id="num_predict", type="integer",
                            tooltip="num_predict: generated tokens incl. thinking")
            with Horizontal(classes="opt"):
                yield Label("Temperature")
                yield Input(str(s.ollama.temperature), id="temperature", type="number")
            with Horizontal(classes="opt"):
                yield Label("Ollama think")
                yield Switch(value=s.ollama.think, id="think")

    def on_mount(self) -> None:
        t = self.query_one("#stages", DataTable)
        t.add_column("stage", key="stage", width=12)
        t.add_column("status", key="status", width=12)
        t.add_column("info", key="info")
        for r in STAGE_ROWS:
            t.add_row(r, "", "", key=r)
        self.load_index()
        self.load_models("claude")
        self.query_one("#drv_search", Input).focus()

    def log_line(self, text: str) -> None:
        self.query_one("#log", RichLog).write(text)

    # ------------------------------------------------------ driver choice
    @work(thread=True, exclusive=True, group="index")
    def load_index(self) -> None:
        from ..analysis import kernel_index
        try:
            idx = kernel_index.load_index()
        except Exception as e:
            self.call_from_thread(self.query_one("#drv_info", Static).update, f"[red]index failed: {e}")
            return
        self.call_from_thread(self._index_ready, idx)

    def _index_ready(self, idx) -> None:
        self.index = idx
        self.query_one("#drv_info", Static).update(f"{len(idx)} kernel drivers indexed — search and pick one")
        self.refresh_driver_list()

    def refresh_driver_list(self) -> None:
        from ..analysis import kernel_index
        q = self.query_one("#drv_search", Input).value
        bus = self.query_one("#drv_bus", Select).value or None
        res = kernel_index.search(self.index, q, bus, limit=300)
        ol = self.query_one("#drv_list", OptionList)
        ol.clear_options()
        seen: set[str] = set()
        opts = []
        for d in res:
            if d.key in seen:      # the list widget needs unique ids
                continue
            seen.add(d.key)
            opts.append(Option(Text(f"{d.module:<20} {d.bus:<8} {d.rel_dir}", no_wrap=True, overflow="ellipsis"),
                               id=d.key))
        ol.add_options(opts)
        self._shown = {d.key: d for d in res}

    @on(Input.Changed, "#drv_search")
    @on(Select.Changed, "#drv_bus")
    def _search_changed(self) -> None:
        if self.index:
            self.refresh_driver_list()

    @on(OptionList.OptionHighlighted, "#drv_list")
    @on(OptionList.OptionSelected, "#drv_list")
    def _driver_picked(self, ev) -> None:
        d = self._shown.get(ev.option.id)
        if d:
            self.selected_driver = d
            self.query_one("#drv_info", Static).update(
                f"[b]{d.module}[/]  bus={d.bus}  CONFIG_{d.kconfig}\n{d.rel_dir}/{', '.join(d.files)}")

    @on(RadioSet.Changed, "#src_kind")
    def _kind_changed(self, ev: RadioSet.Changed) -> None:
        custom = ev.pressed.id == "k_custom"
        self.query_one("#intree").display = not custom
        self.query_one("#custom").display = custom

    @on(Button.Pressed, "#browse")
    def _browse(self) -> None:
        def done(p: Path | None) -> None:
            if p:
                self.query_one("#custom_path", Input).value = str(p)
        start = Path(self.query_one("#custom_path", Input).value or Path.home()).expanduser()
        self.push_screen(PathPicker(start if start.is_dir() else Path.home()), done)

    def driver_spec(self):
        from ..pipeline.models import DriverSpec
        if self.query_one("#k_custom", RadioButton).value:
            path = self.query_one("#custom_path", Input).value.strip()
            if not path or not Path(path).expanduser().exists():
                raise ValueError("choose an existing custom driver folder or .c file")
            mod = self.query_one("#custom_module", Input).value.strip() or None
            return DriverSpec(kind="custom", path=str(Path(path).expanduser().resolve()), module=mod)
        d = self.selected_driver
        if d is None:
            raise ValueError("pick a kernel driver from the list")
        return DriverSpec(kind="intree", module=d.module, rel_dir=d.rel_dir, kconfig=d.kconfig, files=d.files)

    # --------------------------------------------------------------- LLM
    @on(Select.Changed, "#backend")
    def _backend_changed(self, ev: Select.Changed) -> None:
        self.load_models(str(ev.value))

    @work(thread=True, exclusive=True, group="models")
    def load_models(self, backend: str) -> None:
        from ..llm import registry
        b = registry.get(backend)
        ok, why = b.available()
        models = b.list_models() if ok else []
        self.call_from_thread(self._models_ready, backend, models, ok, why)

    def _models_ready(self, backend: str, models: list[str], ok: bool, why: str) -> None:
        sel = self.query_one("#model", Select)
        sel.set_options([(m, m) for m in models])
        if models:
            default = settings().claude.default_model if backend == "claude" else models[0]
            sel.value = default if default in models else models[0]
        if not ok:
            self.notify(why, severity="error", title=backend)

    def chosen_model(self) -> str:
        typed = self.query_one("#model_custom", Input).value.strip()
        if typed:
            return typed
        v = self.query_one("#model", Select).value
        if v is Select.BLANK or not v:
            raise ValueError("choose a model")
        return str(v)

    def backend_options(self, backend: str) -> dict:
        if backend == "claude":
            e = self.query_one("#effort", Select).value
            return {"effort": e} if e else {}
        return {"num_ctx": int(self.query_one("#num_ctx", Input).value or 0) or settings().ollama.num_ctx,
                "num_predict": int(self.query_one("#num_predict", Input).value or 0) or settings().ollama.num_predict,
                "temperature": float(self.query_one("#temperature", Input).value or 0.2),
                "think": self.query_one("#think", Switch).value}

    # ------------------------------------------------------------ actions
    @on(Button.Pressed, "#analyze")
    def action_analyze(self) -> None:
        try:
            spec = self.driver_spec()
        except ValueError as e:
            self.notify(str(e), severity="warning")
            return
        self.analyze_worker(spec)

    @work(thread=True, group="analyze")
    def analyze_worker(self, spec) -> None:
        from ..analysis.facts import analyze
        from ..config import linux_src
        from ..pipeline.runner import resolve_driver
        try:
            facts = analyze(resolve_driver(spec), linux_src())
        except Exception as e:
            self.call_from_thread(self.notify, f"analysis failed: {e}", severity="error")
            return
        lines = ["── analysis ──", *facts.summary_lines(),
                 f"data-path functions: {', '.join(facts.data_path_functions()[:20])}"]
        for l in lines:
            self.call_from_thread(self.log_line, l)
        self.call_from_thread(self.query_one("#drv_info", Static).update, "\n".join(facts.summary_lines()[:4]))

    @on(Button.Pressed, "#start")
    def action_start(self) -> None:
        if self.running:
            return
        from ..pipeline.models import RunConfig
        s = settings()
        try:
            spec = self.driver_spec()
            backend = str(self.query_one("#backend", Select).value)
            cfg = RunConfig(
                driver=spec, backend=backend, model=self.chosen_model(), options=self.backend_options(backend),
                max_iterations=int(self.query_one("#iterations", Input).value or s.run.max_iterations),
                target_stage=str(self.query_one("#target", Select).value),
                source_budget_tokens=int(self.query_one("#budget", Input).value or s.prompt.source_budget_tokens),
                require_fuzz_hooks=s.run.require_fuzz_hooks, vm_timeout_s=s.run.vm_timeout_s)
        except ValueError as e:
            self.notify(str(e), severity="warning")
            return
        self.reset_stages()
        self.running = True
        self.cancel_event = threading.Event()
        self.query_one("#start", Button).disabled = True
        self.query_one("#cancel", Button).disabled = False
        self.query_one("#tabs", TabbedContent).active = "tab_log"
        self.log_line(f"── run: {cfg.driver.module or cfg.driver.path} with {cfg.backend}:{cfg.model} ──")
        self.pipeline_worker(cfg, self.cancel_event)

    @work(thread=True, group="pipeline")
    def pipeline_worker(self, cfg, cancel: threading.Event) -> None:
        from ..pipeline.runner import Pipeline
        pipe = Pipeline(cfg, on_event=lambda k, d: self.call_from_thread(self.pipeline_event, k, d), cancel=cancel)
        self.pipeline = pipe
        rec = pipe.run()
        self.call_from_thread(self.pipeline_finished, rec, pipe.run_dir)

    def pipeline_event(self, kind: str, data: dict) -> None:
        if kind == "log":
            self.log_line(data["line"])
        elif kind == "stage":
            self.set_stage(data["stage"], data["status"], data.get("info", ""), data.get("iteration", 0))
        elif kind == "iteration":
            for r in ["llm", *[s.name for s in Stage if s != Stage.NONE]]:
                self.set_stage(r, "", "")
            self.query_one("#run_info", Static).update(f"iteration {data['n']}/{data['max']}")
            self.log_line(f"── iteration {data['n']} ──")
        elif kind == "iteration_done":
            self.log_line(f"iteration {data['n']}: {data['summary']}")
        elif kind == "warning":
            self.notify(data["message"], severity="warning", timeout=10)
            self.log_line("WARNING: " + data["message"])
        elif kind == "run_started":
            self.current_run = Path(data["dir"])
            self.log_line(f"run dir: {data['dir']}")

    def pipeline_finished(self, rec, run_dir: Path | None) -> None:
        self.running = False
        self.query_one("#start", Button).disabled = False
        self.query_one("#cancel", Button).disabled = True
        self.current_run = run_dir
        if rec.status != "success":
            # whatever was still marked running did not finish
            t = self.query_one("#stages", DataTable)
            for r in STAGE_ROWS:
                if "running" in str(t.get_cell(r, "status")):
                    self.set_stage(r, rec.status if rec.status == "cancelled" else "fail", "")
        msg = f"{rec.status}: best {Stage(rec.best_stage).name} (iteration {rec.best_iteration})"
        self.query_one("#run_info", Static).update(f"{msg}\n{run_dir}")
        self.notify(msg, severity="information" if rec.status == "success" else "warning")
        self.update_session_buttons()

    def reset_stages(self) -> None:
        for r in STAGE_ROWS:
            self.set_stage(r, "", "")

    def set_stage(self, stage: str, status: str, info: str, iteration: int = 0) -> None:
        t = self.query_one("#stages", DataTable)
        if stage not in STAGE_ROWS:
            if stage == "VM":
                stage = "S2_BOOT"
            else:
                return
        t.update_cell(stage, "status", STATUS_MARK.get(status, status))
        t.update_cell(stage, "info", (f"#{iteration} " if iteration else "") + info[:120])

    @on(Button.Pressed, "#cancel")
    def action_cancel(self) -> None:
        if self.cancel_event:
            from ..llm.base import kill_children
            self.cancel_event.set()
            kill_children()   # a running claude call stops now; VM/builds stop after the current step
            self.notify("cancelling…")

    # ----------------------------------------------------------- sessions
    @on(Button.Pressed, "#runs")
    def action_runs(self) -> None:
        def done(rid: str | None) -> None:
            if rid:
                self.current_run = paths().runs / rid
                self.query_one("#run_info", Static).update(f"selected run\n{self.current_run}")
                self.update_session_buttons()
        self.push_screen(RunsScreen(), done)

    def update_session_buttons(self) -> None:
        bootable = bool(self.current_run and (self.current_run / "best" / "device_args.json").is_file())
        vm = self.session is not None
        self.query_one("#launch", Button).disabled = not bootable or vm
        for b in ("#gdb", "#monitor", "#stop"):
            self.query_one(b, Button).disabled = not vm
        fuzzing = self.campaign is not None or self.fuzz_preparing
        self.query_one("#fuzz", Button).disabled = not bootable or fuzzing or self.running
        self.query_one("#fuzz_stop", Button).disabled = self.campaign is None

    async def _open_terminal(self, tab_id: str, title: str, argv: list[str]) -> None:
        tabs = self.query_one("#tabs", TabbedContent)
        if tabs.query(f"#{tab_id}"):
            await tabs.remove_pane(tab_id)
        pane = TerminalPane(argv, id=f"term_{tab_id}")
        await tabs.add_pane(TabPane(title, pane, id=tab_id))
        tabs.active = tab_id
        pane.focus()

    @on(Button.Pressed, "#launch")
    async def action_launch(self) -> None:
        if not self.current_run or self.session is not None:
            return
        from ..session.launch import session_for_run
        try:
            self.session = session_for_run(self.current_run)
        except Exception as e:
            self.notify(str(e), severity="error")
            return
        # a leftover VM of this run (e.g. the TUI was killed): remove it off the UI thread
        await asyncio.to_thread(self.session.stop)
        self.log_line("launching VM: " + " ".join(self.session.console_argv()))
        await self._open_terminal("tab_console", "Console", self.session.console_argv())
        self.notify("Guest console: type in the Console tab. Ctrl+] returns focus to the TUI.")
        self.update_session_buttons()

    @on(Button.Pressed, "#gdb")
    async def open_gdb(self) -> None:
        if self.session:
            await self._open_terminal("tab_gdb", "GDB", self.session.gdb_argv())

    @on(Button.Pressed, "#monitor")
    async def open_monitor(self) -> None:
        if self.session:
            await self._open_terminal("tab_monitor", "Monitor", self.session.monitor_argv())

    @on(Button.Pressed, "#stop")
    async def stop_vm(self) -> None:
        if self.session:
            await asyncio.to_thread(self.session.stop)

    # ------------------------------------------------------------ fuzzing
    @on(Button.Pressed, "#fuzz")
    def action_fuzz(self) -> None:
        if not self.current_run or self.campaign is not None or self.fuzz_preparing or self.running:
            return
        from ..pipeline.models import RunRecord
        run_dir = self.current_run
        try:
            rec = RunRecord.load(run_dir)
        except Exception as e:
            self.notify(f"fuzz: {e}", severity="error")
            return
        module = rec.config.driver.module or "?"

        def chosen(opts: dict | None) -> None:
            if not opts:
                return
            self.fuzz_preparing = True
            self.update_session_buttons()
            self.query_one("#tabs", TabbedContent).active = "tab_log"
            self.log_line(f"── fuzz campaign for {run_dir.name}: scope {opts['scope']}, mode {opts['mode']}, "
                          f"snapshots {'on' if opts['snapshot'] else 'off'} ──")
            self.fuzz_prepare_worker(run_dir, opts)

        self.push_screen(FuzzOptions(run_dir, module, rec.config.arch), chosen)

    @work(thread=True, group="fuzz")
    def fuzz_prepare_worker(self, run_dir: Path, opts: dict) -> None:
        from ..fuzz.campaign import prepare
        try:
            camp = prepare(run_dir, scope=opts["scope"], mode=opts["mode"], snapshot=opts["snapshot"],
                           exercise=opts["exercise"],
                           log=lambda m: self.call_from_thread(self.log_line, "fuzz: " + m))
            camp.stop()
        except Exception as e:
            self.call_from_thread(self._fuzz_prepared, None, str(e))
            return
        self.call_from_thread(self._fuzz_prepared, camp, "")

    async def _fuzz_prepared(self, camp, error: str) -> None:
        self.fuzz_preparing = False
        if camp is None:
            self.notify(f"fuzz: {error}", severity="error", timeout=15)
            self.log_line("fuzz failed: " + error)
            self.update_session_buttons()
            return
        self.campaign = camp
        self.update_session_buttons()
        self.query_one("#fuzz_info", Static).update(f"campaign {camp.name}")
        self.notify("Fuzz VM booting under TCG (a few minutes), then AFL++ starts in the Fuzz tab.")
        await self._open_terminal("tab_fuzz", "Fuzz", camp.run_argv())
        self.set_interval(5, self._fuzz_tick, name="fuzz_tick")

    def _fuzz_tick(self) -> None:
        if self.campaign is None:
            return
        st = self.campaign.status()
        afl, mgr = st.get("afl", {}), st.get("manager", {})
        parts = []
        if mgr:
            parts.append(f"vm {mgr.get('vm')}")
        if afl:
            parts.append(f"{afl.get('execs_per_sec', '?')}/s edges {afl.get('edges_found', '?')} "
                         f"stability {afl.get('stability', '?')} crashes {st.get('afl_crash_files', 0)}")
        if mgr.get("restarts"):
            parts.append(f"restarts {mgr['restarts']}")
        if mgr.get("vm_crashes"):
            parts.append(f"vm crashes {mgr['vm_crashes']}")
        self.query_one("#fuzz_info", Static).update(" · ".join(parts) or f"campaign {self.campaign.name}")

    @on(Button.Pressed, "#fuzz_stop")
    async def stop_fuzz(self) -> None:
        if self.campaign:
            await asyncio.to_thread(self.campaign.stop)

    @on(TerminalPane.Exited)
    async def _terminal_exited(self, ev: TerminalPane.Exited) -> None:
        if ev.pane.id == "term_tab_fuzz":
            camp, self.campaign = self.campaign, None
            if camp:
                await asyncio.to_thread(camp.stop)
                self.log_line(f"fuzz campaign stopped; results: {camp.dir}")
                self.query_one("#fuzz_info", Static).update(f"stopped — {camp.dir.name}")
            self.update_session_buttons()
            return
        if ev.pane.id == "term_tab_console":
            if self.session:
                self.session.stop()
            self.session = None
            self.update_session_buttons()
            self.notify("VM stopped")

    @on(TerminalPane.Released)
    def _terminal_released(self) -> None:
        self.query_one("#launch" if not self.query_one("#launch", Button).disabled else "#runs", Button).focus()

    def on_unmount(self) -> None:
        if self.session:
            self.session.stop()
        if self.campaign:
            self.campaign.stop()
        self.abort_run()

    def abort_run(self) -> None:
        """Quit while a run is active: record it as cancelled and stop its
        LLM call and containers, so the app does not wait for them."""
        if not self.running:
            return
        from .. import dockerenv
        from ..llm.base import kill_children
        if self.cancel_event:
            self.cancel_event.set()
        pipe = self.pipeline
        if pipe is not None and pipe.record is not None and pipe.run_dir is not None:
            pipe.record.status = "cancelled"
            pipe.record.error = "TUI closed during the run"
            pipe.record.save(pipe.run_dir)
        kill_children()
        dockerenv.kill_active()
