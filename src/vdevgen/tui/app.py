"""vdevgen TUI.

Left: pick a driver (kernel tree or custom project), or many drivers for a
benchmark, an LLM backend + model and options; start/cancel a run (or a
benchmark) and watch its stages.
Right: tabs — Log, Benchmark (progress and report), and once a run has a bootable device, Console (guest serial
shell), GDB (kernel debugger attached to QEMU's gdbstub) and Monitor (QEMU
monitor), each an embedded terminal.
"""
from __future__ import annotations

import asyncio

import shutil
import subprocess
import threading
from pathlib import Path

from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (Button, Collapsible, DataTable, Footer, Header, Input, Label, Markdown, OptionList,
                             RadioButton, RadioSet, RichLog, Select, SelectionList, Static, Switch, TabbedContent,
                             TabPane)
from textual.widgets.option_list import Option
from textual.widgets.selection_list import Selection
from rich.text import Text

from ..config import paths, settings
from ..pipeline.stages import Stage
from .screens import FuzzOptions, PathPicker, RunsScreen
from .widgets.terminal import TerminalPane

STAGE_ROWS = ["analyze", "driver", "llm", *[s.name for s in Stage if s != Stage.NONE]]
BUSES = [("all buses", ""), ("PCI", "pci"), ("USB", "usb"), ("I2C", "i2c"), ("SDIO", "sdio"), ("SPI", "spi"), ("platform", "platform")]
CLASS_ALL = [("all classes", "")]


def class_options(index, bus: str | None, skip_qemu: bool = False) -> list[tuple[str, str]]:
    """the Class dropdown: classes of the drivers on `bus`, most common first"""
    from ..analysis import kernel_index
    return CLASS_ALL + [(f"{c} ({n})", c) for c, n in kernel_index.class_counts(index, bus, skip_qemu)]


def driver_row(d) -> Text:
    """one line of a driver list: module, bus, classes, path; drivers QEMU already emulates marked"""
    t = Text(f"{d.module:<20} {d.bus:<8} {(','.join(d.classes) or 'other')[:16]:<16} {d.rel_dir}",
             no_wrap=True, overflow="ellipsis")
    if d.qemu:
        t.append(f"  [in QEMU: {d.qemu}]", style="yellow")
    return t


STATUS_MARK = {"ok": "[green]✓ ok[/]", "fail": "[red]✗ fail[/]", "running": "[yellow]… running[/]",
               "cancelled": "[dim]■ cancelled[/]", "": ""}


def _picker_start(value: str) -> Path:
    """the browser's preselected path: the field's value if it exists, else /"""
    p = Path(value.strip()).expanduser() if value.strip() else None
    if p and p.is_dir():
        return p
    if p and p.exists():
        return p
    return Path("/")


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
    #drv_bus, #drv_class, #bench_bus, #bench_class { width: 1fr; }
    #bench_skip_qemu_box Label { padding: 1 0 0 1; width: 1fr; }
    #custom_path { width: 1fr; }
    #custom_ksrc, #custom_fw, #bench_fw { width: 1fr; }
    #ksrc_row { height: auto; }
    #custom { display: none; height: auto; }
    #bench { display: none; height: auto; }
    #selftest { display: none; height: auto; }
    .hint { color: $text-muted; height: auto; }
    #st_top { height: auto; }
    #st_pick { width: 1fr; }
    #st_summary { height: auto; padding: 0 1; }
    #st_table { height: 1fr; min-height: 8; }
    #st_detail { height: auto; max-height: 8; padding: 0 1; border-top: solid $panel; color: $text-muted; }
    #bench_folder_box { display: none; height: auto; }
    #bench_kernel_box { height: auto; }
    .brow { height: auto; }
    #bench_search, #bench_dir, #bench_ksrc, #out_dir { width: 1fr; }
    #bench_n { width: 12; }
    #out_info { color: $text-muted; height: auto; }
    #bench_list, #bench_dirlist { height: 12; }
    #bench_count { color: $text-muted; height: auto; }
    #bench_top { height: auto; }
    #bench_pick { width: 1fr; }
    #bench_table { height: 1fr; min-height: 8; }
    #bench_summary { height: auto; padding: 0 1; }
    #bench_live { height: auto; padding: 0 1; border-top: solid $panel; display: none; }
    #bench_report_box { height: 2fr; border-top: solid $panel; }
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
        self.campaign_limit = 0       # its time limit in seconds (0 = until stopped)
        self.fuzz_preparing = False
        # benchmark live view (local LLM): last metrics snapshot, current driver,
        # token/time totals, GPU reading
        self.live: dict = {}
        self.live_driver: dict = {}
        self.live_iter = (0, 0)
        self.live_base = {"in": 0, "out": 0, "llm_s": 0.0}     # finished drivers
        self.live_cur = {"in": 0, "out": 0, "llm_s": 0.0}      # the current driver's finished answers
        self.live_gpu = ""
        self.live_local = False
        self.gpu_timer = None
        self.bench_index = []             # kernel drivers offered for a benchmark (shared or custom tree)
        self.bench_index_root: str | None = None
        self.bench_selected: dict = {}    # key -> KernelDriver: survives search/bus changes
        self._bench_shown: dict = {}
        self.bench_name: str | None = None
        self.out_applied = ""             # the output folder in use ("" = the default runs/)
        self.st_results: list = []        # the self-test shown in the Self-test tab (pipeline/selftest.Result)
        self.st_dir = ""

    # ------------------------------------------------------------- layout
    def compose(self) -> ComposeResult:
        s = settings()
        yield Header()
        with Horizontal():
            with Vertical(id="left"):
                with VerticalScroll(id="config"):
                    yield from self._compose_driver(s)
                    yield from self._compose_output()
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
                with TabPane("Benchmark", id="tab_bench"):
                    with Horizontal(id="bench_top"):
                        yield Select([], prompt="benchmarks…", id="bench_pick")
                        yield Button("Resume", id="bench_resume", disabled=True)
                    yield Static("start a benchmark (Driver → Benchmark), or pick one above", id="bench_summary")
                    yield Static("", id="bench_live")
                    yield DataTable(id="bench_table", cursor_type="row")
                    with VerticalScroll(id="bench_report_box"):
                        yield Markdown("", id="bench_report")
                with TabPane("Self-test", id="tab_selftest"):
                    with Horizontal(id="st_top"):
                        yield Select([], prompt="self-tests…", id="st_pick")
                    yield Static("start one: Driver → Self-test, then Start", id="st_summary")
                    yield DataTable(id="st_table", cursor_type="row")
                    yield Static("", id="st_detail")
        yield Footer()

    def _compose_driver(self, s) -> ComposeResult:
        yield Static("Driver", classes="section")
        with RadioSet(id="src_kind"):
            yield RadioButton(f"Linux {s.versions.linux} kernel tree", value=True, id="k_intree")
            yield RadioButton("Custom driver project", id="k_custom")
            yield RadioButton("Benchmark: many drivers", id="k_bench")
            yield RadioButton("Self-test: QEMU's own devices (no LLM)", id="k_selftest")
        with Vertical(id="intree"):
            with Horizontal(id="search_row"):
                yield Input(placeholder="search module / path / CONFIG_", id="drv_search")
            with Horizontal(classes="brow"):
                yield Select(BUSES, value="", allow_blank=False, id="drv_bus")
                yield Select(CLASS_ALL, value="", allow_blank=False, id="drv_class")
            yield OptionList(id="drv_list")
        with Vertical(id="custom"):
            with Horizontal(id="path_row"):
                yield Input(placeholder="project folder or .c file", id="custom_path")
                yield Button("Browse…", id="browse")
            yield Input(placeholder="module name (optional, from Kbuild)", id="custom_module")
            with Horizontal(id="ksrc_row"):
                yield Input(placeholder=f"kernel source tree (optional; default: the shared Linux "
                                        f"{settings().versions.linux})", id="custom_ksrc")
                yield Button("Browse…", id="browse_ksrc")
            with Horizontal(id="fw_row", classes="brow"):
                yield Input(placeholder="firmware folder(s), comma-separated (optional; files the driver "
                                        "names are also looked for next to the project)", id="custom_fw")
                yield Button("Browse…", id="browse_custom_fw")
        yield from self._compose_bench(s)
        yield from self._compose_selftest()
        yield Static("loading kernel driver index…", id="drv_info")

    def _compose_bench(self, s) -> ComposeResult:
        """benchmark mode: many drivers, one LLM configuration (the LLM panel below)"""
        with Vertical(id="bench"):
            yield Select([("Kernel-tree drivers", "kernel"),
                          ("Folder of driver projects (one per subfolder)", "folder")],
                         value="kernel", allow_blank=False, id="bench_src")
            with Horizontal(classes="brow"):
                yield Input(placeholder=f"kernel source tree (optional; default: the shared Linux "
                                        f"{s.versions.linux})", id="bench_ksrc")
                yield Button("Browse…", id="browse_bench_ksrc")
            with Horizontal(classes="brow"):
                yield Input(placeholder="firmware folder(s) for every driver, comma-separated (optional)",
                            id="bench_fw")
                yield Button("Browse…", id="browse_bench_fw")
            with Vertical(id="bench_kernel_box"):
                with Horizontal(classes="brow"):
                    yield Input(placeholder="search module / path / CONFIG_", id="bench_search")
                with Horizontal(classes="brow"):
                    yield Select(BUSES, value="", allow_blank=False, id="bench_bus")
                    yield Select(CLASS_ALL, value="", allow_blank=False, id="bench_class")
                with Horizontal(classes="brow", id="bench_skip_qemu_box"):
                    yield Switch(value=True, id="bench_skip_qemu",
                                 tooltip="leave out drivers whose device QEMU already emulates (e1000, "
                                         "usb-storage, ...): the model may recall QEMU's real device")
                    yield Label("skip drivers QEMU already emulates")
                yield SelectionList(id="bench_list")
                with Horizontal(classes="brow"):
                    yield Button("Select shown", id="bench_all")
                    yield Button("Clear all", id="bench_none")
                with Horizontal(classes="brow"):
                    yield Input(placeholder="N", id="bench_n", type="integer")
                    yield Button("Random", id="bench_random",
                                 tooltip="select N random drivers among those the search/bus/class filter "
                                         "shows (replaces earlier picks within that filter only)")
                    yield Button("Load tree", id="bench_load",
                                 tooltip="list the drivers of the kernel source tree above")
            with Vertical(id="bench_folder_box"):
                with Horizontal(classes="brow"):
                    yield Input(placeholder="folder with one driver project per subfolder", id="bench_dir")
                    yield Button("Browse…", id="browse_bench_dir")
                yield SelectionList(id="bench_dirlist")
            yield Input(placeholder="benchmark name (optional)", id="bench_name")
            yield Static("", id="bench_count")

    def _compose_selftest(self) -> ComposeResult:
        """self-test mode: vdevgen's checks with QEMU's own devices (pipeline/selftest.py)"""
        with Vertical(id="selftest"):
            yield Static("Runs vdevgen's checks with devices QEMU already emulates (e1000, AHCI, PCI serial, "
                         "USB keyboard, …), no LLM and no tokens. These devices work, so a driver that stops "
                         "at S5/S6 points at vdevgen's checks, not at the device. Results: the Self-test tab.",
                         classes="hint")
            yield Select([("One driver per interface and bus (quick)", "one"),
                          ("Every driver QEMU emulates (hours)", "all")],
                         value="one", allow_blank=False, id="st_scope")
            yield Input(placeholder="…or only these modules, comma-separated (optional)", id="st_modules")

    def _compose_output(self) -> ComposeResult:
        yield Static("Output", classes="section")
        with Horizontal(classes="brow"):
            yield Input(placeholder=f"output folder (optional; default: {paths().default_runs})", id="out_dir")
            yield Button("Browse…", id="browse_out")
        yield Static("", id="out_info")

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
                yield Label("Ollama thinking")
                # the choices are the chosen model's own (Ollama /api/show), loaded with the model
                from ..llm.ollama_backend import think_value, thinking_choices
                choices, _ = thinking_choices(None)
                cfg_think = think_value(s.ollama.think)
                start = "on" if cfg_think is True else "off" if cfg_think is False else str(cfg_think)
                if start not in [v for _, v in choices]:
                    choices.append((start, start))
                yield Select(choices, value=start, allow_blank=False, id="think",
                             tooltip="how much the model thinks before it answers: on/off, or the levels the "
                                     "chosen model defines (Qwen4: low, medium, high, xhigh, max); thinking "
                                     "counts against Ollama max out")
            with Horizontal(classes="opt"):
                yield Label("Resume cut-off")
                yield Switch(value=s.ollama.resume, id="resume",
                             tooltip="the model sometimes ends its output by itself in the middle (an empty "
                                     "answer, or half-written code): go on from where it stopped instead of "
                                     f"losing the answer (at most {s.ollama.max_resumes} times per answer)")
            with Horizontal(classes="opt"):
                yield Label("Placeholder firmware")
                yield Switch(value=True, id="fw_placeholder",
                             tooltip="firmware files the driver requests but found nowhere are installed as "
                                     "zero-filled placeholders (the generated device takes any upload)")

    def on_mount(self) -> None:
        t = self.query_one("#stages", DataTable)
        t.add_column("stage", key="stage", width=12)
        t.add_column("status", key="status", width=12)
        t.add_column("info", key="info")
        for r in STAGE_ROWS:
            t.add_row(r, "", "", key=r)
        self.load_index()
        self.load_models("claude")
        self.refresh_bench_pick()
        st = self.query_one("#st_table", DataTable)
        for col in ("driver", "bus", "interface", "QEMU device", "reached / target", "result", "why"):
            st.add_column(col, key=col)
        self.refresh_selftest_pick()
        self.query_one("#drv_search", Input).focus()
        from .. import telemetry
        telemetry.setup()                     # no-op if the CLI already did it
        on, why = telemetry.status()
        self.log_line(f"OpenLIT: {why}" + (" (dashboard: http://127.0.0.1:3000)" if on else ""))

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
        n_qemu = sum(1 for d in idx if d.qemu)
        self.query_one("#drv_info", Static).update(f"{len(idx)} kernel drivers indexed ({n_qemu} for devices QEMU "
                                                   "already emulates) — search and pick one")
        self._set_class_options("#drv_class", idx, self.query_one("#drv_bus", Select).value or None)
        self.refresh_driver_list()

    def refresh_driver_list(self) -> None:
        from ..analysis import kernel_index
        q = self.query_one("#drv_search", Input).value
        bus = self.query_one("#drv_bus", Select).value or None
        cls = self.query_one("#drv_class", Select).value or None
        res = kernel_index.search(self.index, q, bus, limit=300, cls=cls)
        ol = self.query_one("#drv_list", OptionList)
        ol.clear_options()
        seen: set[str] = set()
        opts = []
        for d in res:
            if d.key in seen:      # the list widget needs unique ids
                continue
            seen.add(d.key)
            opts.append(Option(driver_row(d), id=d.key))
        ol.add_options(opts)
        self._shown = {d.key: d for d in res}

    @on(Input.Changed, "#drv_search")
    @on(Select.Changed, "#drv_class")
    def _search_changed(self) -> None:
        if self.index:
            self.refresh_driver_list()

    @on(Select.Changed, "#drv_bus")
    def _drv_bus_changed(self) -> None:
        if self.index:
            self._set_class_options("#drv_class", self.index, self.query_one("#drv_bus", Select).value or None)
            self.refresh_driver_list()

    def _set_class_options(self, sel_id: str, index, bus: str | None, skip_qemu: bool = False) -> None:
        """refill a Class dropdown for the bus; the chosen class stays if the bus has it"""
        sel = self.query_one(sel_id, Select)
        cur = sel.value
        opts = class_options(index, bus, skip_qemu)
        with sel.prevent(Select.Changed):
            sel.set_options(opts)
            sel.value = cur if cur in {v for _, v in opts} else ""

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
        kind = ev.pressed.id
        self.query_one("#intree").display = kind == "k_intree"
        self.query_one("#custom").display = kind == "k_custom"
        self.query_one("#bench").display = kind == "k_bench"
        self.query_one("#selftest").display = kind == "k_selftest"
        if kind == "k_bench":
            if not self.bench_index and self.index:
                self.bench_index = self.index
                self._bench_bus_changed()
            self.update_bench_count()

    @on(Button.Pressed, "#browse")
    def _browse(self) -> None:
        def done(p: Path | None) -> None:
            if p:
                self.query_one("#custom_path", Input).value = str(p)
        self.push_screen(PathPicker(_picker_start(self.query_one("#custom_path", Input).value)), done)

    @on(Button.Pressed, "#browse_ksrc")
    def _browse_ksrc(self) -> None:
        def done(p: Path | None) -> None:
            if p:
                self.query_one("#custom_ksrc", Input).value = str(p if p.is_dir() else p.parent)
        self.push_screen(PathPicker(_picker_start(self.query_one("#custom_ksrc", Input).value),
                                    title="Select the kernel source tree folder (with its top-level Makefile)"), done)

    @on(Button.Pressed, "#browse_custom_fw")
    @on(Button.Pressed, "#browse_bench_fw")
    def _browse_fw(self, event: Button.Pressed) -> None:
        inp = self.query_one("#" + event.button.id.removeprefix("browse_"), Input)

        def done(p: Path | None) -> None:
            if p:
                d = str(p if p.is_dir() else p.parent)
                have = [x.strip() for x in inp.value.split(",") if x.strip()]
                inp.value = ", ".join(have if d in have else have + [d])
        self.push_screen(PathPicker(_picker_start(inp.value.split(",")[-1].strip()),
                                    title="Select a folder of firmware files (installed into /lib/firmware)"), done)

    def firmware_dirs(self, input_id: str) -> list[str]:
        out = []
        for x in self.query_one(f"#{input_id}", Input).value.split(","):
            if x.strip():
                d = Path(x.strip()).expanduser().resolve()
                if not d.is_dir():
                    raise ValueError(f"firmware: no folder {d}")
                out.append(str(d))
        return out

    def driver_spec(self):
        from ..pipeline.models import DriverSpec
        if self.query_one("#k_custom", RadioButton).value:
            path = self.query_one("#custom_path", Input).value.strip()
            if not path or not Path(path).expanduser().exists():
                raise ValueError("choose an existing custom driver folder or .c file")
            mod = self.query_one("#custom_module", Input).value.strip() or None
            ks = self.query_one("#custom_ksrc", Input).value.strip() or None
            if ks:
                from ..build import ktree
                ks = str(Path(ks).expanduser().resolve())
                ktree.source_version(Path(ks))      # ValueError: not a kernel tree
            return DriverSpec(kind="custom", path=str(Path(path).expanduser().resolve()), module=mod,
                              kernel_src=ks, firmware=self.firmware_dirs("custom_fw"),
                              firmware_placeholders=self.fw_placeholders())
        d = self.selected_driver
        if d is None:
            raise ValueError("pick a kernel driver from the list")
        return DriverSpec(kind="intree", module=d.module, rel_dir=d.rel_dir, kconfig=d.kconfig, files=d.files,
                          firmware_placeholders=self.fw_placeholders())

    def fw_placeholders(self) -> bool:
        return bool(self.query_one("#fw_placeholder", Switch).value)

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

    @on(Select.Changed, "#model")
    def _model_changed(self, ev: Select.Changed) -> None:
        if self.query_one("#backend", Select).value == "ollama" and ev.value not in (Select.BLANK, None) \
                and not self.query_one("#model_custom", Input).value.strip():
            self.load_thinking(str(ev.value))

    @on(Input.Changed, "#model_custom")
    def _model_typed(self, ev: Input.Changed) -> None:
        if self.query_one("#backend", Select).value != "ollama":
            return
        m = ev.value.strip()
        if not m:
            v = self.query_one("#model", Select).value
            m = "" if v in (Select.BLANK, None) else str(v)
        self.load_thinking(m)

    @work(thread=True, exclusive=True, group="thinking")
    def load_thinking(self, model: str) -> None:
        """the thinking levels the chosen Ollama model supports (or on/off)"""
        from ..llm import registry
        levels = registry.get("ollama").thinking_levels(model) if model else None
        self.call_from_thread(self._thinking_ready, levels)

    def _thinking_ready(self, levels) -> None:
        from ..llm.ollama_backend import thinking_choices
        sel = self.query_one("#think", Select)
        cur = sel.value
        choices, default = thinking_choices(levels)
        with sel.prevent(Select.Changed):
            sel.set_options(choices)
            # keep the choice if this model has it (off stays off); else the model's default
            sel.value = cur if cur in [v for _, v in choices] else default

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
        from ..llm.ollama_backend import think_value
        if backend == "claude":
            e = self.query_one("#effort", Select).value
            return {"effort": e} if e else {}
        return {"num_ctx": int(self.query_one("#num_ctx", Input).value or 0) or settings().ollama.num_ctx,
                "num_predict": int(self.query_one("#num_predict", Input).value or 0) or settings().ollama.num_predict,
                "temperature": float(self.query_one("#temperature", Input).value or 0.2),
                "think": think_value(self.query_one("#think", Select).value),
                "resume": self.query_one("#resume", Switch).value}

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
            facts = analyze(resolve_driver(spec), Path(spec.kernel_src) if spec.kernel_src else linux_src())
        except Exception as e:
            self.call_from_thread(self.notify, f"analysis failed: {e}", severity="error")
            return
        lines = ["── analysis ──", *facts.summary_lines(),
                 f"data-path functions: {', '.join(facts.data_path_functions()[:20])}"]
        try:
            from ..buses import registry as buses
            from ..pipeline.runner import driver_warnings, firmware_lines, firmware_plan
            src = resolve_driver(spec)
            plan = firmware_plan(src, spec)
            lines += firmware_lines(plan)
            ws = driver_warnings(src, plan)
            if facts.bus in buses.PLUGINS:
                ws = buses.get(facts.bus).warnings(facts) + ws
            lines += [f"WARNING: {w}" for w in ws]
        except Exception:
            pass
        for l in lines:
            self.call_from_thread(self.log_line, l)
        self.call_from_thread(self.query_one("#drv_info", Static).update, "\n".join(facts.summary_lines()[:4]))

    @on(Button.Pressed, "#start")
    def action_start(self) -> None:
        if self.running or not self.apply_output():
            return
        if self.query_one("#k_selftest", RadioButton).value:
            self.start_selftest()
            return
        from ..pipeline.models import DriverSpec, RunConfig
        s = settings()
        try:
            # a benchmark takes the same LLM options; its drivers come from the benchmark panel
            spec = self.driver_spec() if not self.bench_mode() else DriverSpec(kind="intree", module="-")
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
        if self.bench_mode():
            self.reset_stages()
            self.start_bench(cfg)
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
        if rec.placeholder_firmware:
            msg += f"; placeholder firmware: {', '.join(rec.placeholder_firmware[:4])}" \
                   + (" …" if len(rec.placeholder_firmware) > 4 else "")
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

    # ---------------------------------------------------------- self-test
    ST_COLOR = {"pass": "green", "check": "red", "driver": "yellow", "skipped": "dim", "error": "magenta"}
    ST_LABEL = {"pass": "pass", "check": "CHECK vdevgen", "driver": "driver/device", "skipped": "skipped",
                "error": "error"}

    def start_selftest(self) -> None:
        scope = str(self.query_one("#st_scope", Select).value)
        mods = [m.strip() for m in self.query_one("#st_modules", Input).value.split(",") if m.strip()] or None
        self.running = True
        self.cancel_event = threading.Event()
        self.query_one("#start", Button).disabled = True
        self.query_one("#cancel", Button).disabled = False
        self.query_one("#st_table", DataTable).clear()
        self.query_one("#st_detail", Static).update("")
        self.st_results = []
        self.query_one("#st_summary", Static).update("starting the self-test…")
        self.query_one("#tabs", TabbedContent).active = "tab_selftest"
        self.log_line("── self-test: " + (", ".join(mods) if mods else
                                           "one driver per interface" if scope == "one" else "every driver") + " ──")
        self.selftest_worker(scope, mods, self.cancel_event)

    @work(thread=True, group="selftest")
    def selftest_worker(self, scope: str, mods, cancel: threading.Event) -> None:
        from ..pipeline import selftest as st
        root = None
        try:
            root = st.run(scope, "x86_64", mods, cancel=cancel,
                          on_event=lambda k, d: self.call_from_thread(self.selftest_event, k, d))
        except Exception as e:
            self.call_from_thread(self.log_line, f"ERROR: self-test: {type(e).__name__}: {e}")
            self.call_from_thread(self.notify, f"self-test failed: {e}", severity="error")
        self.call_from_thread(self.selftest_finished, root)

    def selftest_event(self, kind: str, data: dict) -> None:
        from ..pipeline import selftest as st
        if kind == "log":
            self.log_line(data["line"])
        elif kind == "started":
            self.st_dir = data["dir"]
            self.query_one("#st_summary", Static).update(
                f"{data['n']} drivers to test ({data['left_out']} more exist only on their own boards)\n{data['dir']}")
        elif kind == "driver":
            self.query_one("#st_summary", Static).update(
                f"testing {data['i']}/{data['n']}: {data['module']}\n{self.st_dir}")
        elif kind == "result":
            r = st.Result(**data)
            self.st_results.append(r)
            self._st_add_row(r)

    def _st_add_row(self, r) -> None:
        from ..pipeline import selftest as st
        from rich.markup import escape
        cat = st.category(r)
        self.query_one("#st_table", DataTable).add_row(
            escape(r.module), r.bus, escape(r.interface), escape(r.device or "-"),
            (r.reached or "-") + (f" / {r.target}" if r.target else ""),
            f"[{self.ST_COLOR[cat]}]{self.ST_LABEL[cat]}[/]", escape(r.reason[:100]))

    def selftest_finished(self, root) -> None:
        from ..pipeline import selftest as st
        self.running = False
        self.query_one("#start", Button).disabled = False
        self.query_one("#cancel", Button).disabled = True
        if root is None:
            return
        c = st.counts(st.load(root))
        msg = (f"self-test: {c['pass']} pass, {c['check']} stopped at S5/S6 (check vdevgen), "
               f"{c['driver']} not taken by the driver, {c['skipped']} skipped, {c['error']} errors")
        self.query_one("#st_summary", Static).update(f"{msg}\n{root / 'report.md'}")
        self.notify(msg, severity="warning" if c["check"] or c["error"] else "information", timeout=15)
        self.refresh_selftest_pick(select=str(root))

    def refresh_selftest_pick(self, select: str | None = None) -> None:
        from ..pipeline import selftest as st
        roots = [str(f.parent) for f in st.list_selftests()]
        pick = self.query_one("#st_pick", Select)
        with pick.prevent(Select.Changed):
            pick.set_options([(Path(r).name, r) for r in roots])
            if select in roots:
                pick.value = select

    @on(Select.Changed, "#st_pick")
    def _selftest_picked(self, ev: Select.Changed) -> None:
        from ..pipeline import selftest as st
        if ev.value is Select.BLANK or not ev.value or self.running:
            return
        root = Path(str(ev.value))
        self.st_dir = str(root)
        self.st_results = st.load(root)
        self.query_one("#st_table", DataTable).clear()
        for r in self.st_results:
            self._st_add_row(r)
        c = st.counts(self.st_results)
        self.query_one("#st_summary", Static).update(
            f"{c['pass']} pass, {c['check']} stopped at S5/S6 (check vdevgen), {c['driver']} not taken by the "
            f"driver, {c['skipped']} skipped, {c['error']} errors\n{root / 'report.md'}")

    @on(DataTable.RowHighlighted, "#st_table")
    def _selftest_row(self, ev: DataTable.RowHighlighted) -> None:
        rows = self.st_results
        if ev.cursor_row is None or not 0 <= ev.cursor_row < len(rows):
            return
        r = rows[ev.cursor_row]
        folder = Path(self.st_dir) / r.module / (r.device or "")
        from rich.text import Text
        self.query_one("#st_detail", Static).update(
            Text(f"{r.module} → {r.device or 'no QEMU device'}: {r.reason or r.status}\n{folder}"))

    # ---------------------------------------------------------- benchmark
    def bench_mode(self) -> bool:
        return self.query_one("#k_bench", RadioButton).value

    @on(Select.Changed, "#bench_src")
    def _bench_src_changed(self, ev: Select.Changed) -> None:
        folder = ev.value == "folder"
        self.query_one("#bench_kernel_box").display = not folder
        self.query_one("#bench_folder_box").display = folder
        self.update_bench_count()

    def bench_matches(self) -> list:
        """every driver the search/bus filter shows (one per key, list order)"""
        from ..analysis import kernel_index
        q = self.query_one("#bench_search", Input).value
        bus = self.query_one("#bench_bus", Select).value or None
        cls = self.query_one("#bench_class", Select).value or None
        skip = self.query_one("#bench_skip_qemu", Switch).value
        shown: dict = {}
        for d in kernel_index.search(self.bench_index, q, bus, limit=len(self.bench_index), cls=cls, skip_qemu=skip):
            shown.setdefault(d.key, d)
        return list(shown.values())

    def refresh_bench_list(self) -> None:
        sl = self.query_one("#bench_list", SelectionList)
        sl.clear_options()
        shown = {d.key: d for d in self.bench_matches()}
        opts = [Selection(driver_row(d), d.key, d.key in self.bench_selected) for d in shown.values()]
        self._bench_shown = shown
        sl.add_options(opts)
        self.update_bench_count()

    @on(Input.Changed, "#bench_search")
    @on(Select.Changed, "#bench_class")
    def _bench_search_changed(self) -> None:
        self.refresh_bench_list()

    @on(Switch.Changed, "#bench_skip_qemu")
    def _bench_skip_qemu_changed(self) -> None:
        """on: drivers QEMU already emulates leave the selection too (hiding them
        is not enough: picks survive filter changes), and their names are logged"""
        if self.query_one("#bench_skip_qemu", Switch).value:
            self._drop_qemu_selected()
        self._bench_bus_changed()

    def _drop_qemu_selected(self) -> list:
        dropped = [d for d in self.bench_selected.values() if d.qemu]
        for d in dropped:
            self.bench_selected.pop(d.key, None)
        if dropped:
            names = ", ".join(d.module for d in dropped)
            self.notify(f"left out {len(dropped)} selected drivers QEMU already emulates: {names}", timeout=12)
            self.log_line(f"skip in QEMU: left out {len(dropped)} selected drivers:")
            for d in dropped:
                self.log_line(f"  {d.module} ({d.bus}): {d.qemu}")
        return dropped

    @on(Select.Changed, "#bench_bus")
    def _bench_bus_changed(self) -> None:
        self._set_class_options("#bench_class", self.bench_index, self.query_one("#bench_bus", Select).value or None,
                                self.query_one("#bench_skip_qemu", Switch).value)
        self.refresh_bench_list()

    @on(SelectionList.SelectedChanged, "#bench_list")
    def _bench_list_changed(self) -> None:
        # only the shown drivers change: a selection survives search/bus changes
        sel = set(self.query_one("#bench_list", SelectionList).selected)
        for k, d in self._bench_shown.items():
            if k in sel:
                self.bench_selected[k] = d
            else:
                self.bench_selected.pop(k, None)
        self.update_bench_count()

    @on(SelectionList.SelectedChanged, "#bench_dirlist")
    def _bench_dirlist_changed(self) -> None:
        self.update_bench_count()

    @on(Button.Pressed, "#bench_all")
    def _bench_all(self) -> None:
        self.query_one("#bench_list", SelectionList).select_all()

    @on(Button.Pressed, "#bench_none")
    def _bench_none(self) -> None:
        self.bench_selected.clear()
        self.query_one("#bench_list", SelectionList).deselect_all()
        self.update_bench_count()

    @on(Button.Pressed, "#bench_random")
    @on(Input.Submitted, "#bench_n")
    def _bench_random(self) -> None:
        """N random drivers among the shown ones; picks outside the current
        filter stay (e.g. 70 per bus: pick the bus, Random, next bus, ...)"""
        import random
        from collections import Counter
        try:
            n = int(self.query_one("#bench_n", Input).value or 0)
        except ValueError:
            n = 0
        if n <= 0:
            self.notify("type how many drivers to pick in the N box", severity="warning")
            return
        shown = self.bench_matches()
        if not shown:
            self.notify("no drivers shown: change the search, bus or class", severity="warning")
            return
        for d in shown:
            self.bench_selected.pop(d.key, None)
        pick = random.sample(shown, min(n, len(shown)))
        for d in pick:
            self.bench_selected[d.key] = d
        self.refresh_bench_list()
        buses = ", ".join(f"{b} {c}" for b, c in Counter(d.bus for d in pick).most_common())
        msg = f"random: {len(pick)} of {len(shown)} shown drivers ({buses})"
        if n > len(shown):
            msg += f"; only {len(shown)} shown, so all of them"
        self.notify(msg)
        self.log_line(msg)

    # ------------------------------------------------------- output folder
    @on(Button.Pressed, "#browse_out")
    def _browse_out(self) -> None:
        inp = self.query_one("#out_dir", Input)

        def done(p: Path | None) -> None:
            if p:
                inp.value = str(p if p.is_dir() else p.parent)
                self.apply_output()
        self.push_screen(PathPicker(_picker_start(inp.value),
                                    title="Select the output folder: each run gets its own folder in it, "
                                          "benchmarks go to <folder>/benchmarks"), done)

    @on(Input.Submitted, "#out_dir")
    def _out_submitted(self) -> None:
        self.apply_output()

    def apply_output(self) -> bool:
        """use the Output field's folder for new runs and benchmarks (empty: the
        default runs/); False if it cannot be used now"""
        want = self.query_one("#out_dir", Input).value.strip()
        if want == self.out_applied:
            return True
        if self.running or self.session is not None or self.campaign is not None or self.fuzz_preparing:
            self.notify("the output folder can change only while no run, benchmark, VM or fuzz campaign "
                        "is active", severity="warning")
            return False
        try:
            out = paths().set_output(want or None)
        except (ValueError, OSError) as e:
            self.notify(f"output folder: {e}", severity="error")
            return False
        self.out_applied = want
        # the selected run and benchmark belong to the previous folder
        self.current_run = None
        self.query_one("#run_info", Static).update("no run selected")
        self.update_session_buttons()
        self.bench_name = None
        self.query_one("#bench_table", DataTable).clear()
        self.query_one("#bench_report", Markdown).update("")
        self.query_one("#bench_summary", Static).update("start a benchmark (Driver → Benchmark), or pick one above")
        self.query_one("#bench_resume", Button).disabled = True
        self.refresh_bench_pick()
        self.query_one("#out_info", Static).update(
            f"runs → {out}\nbenchmarks → {paths().benchmarks}" if want else "")
        self.log_line(f"output folder: {out} (benchmarks: {paths().benchmarks})")
        return True

    @on(Button.Pressed, "#browse_bench_ksrc")
    def _browse_bench_ksrc(self) -> None:
        def done(p: Path | None) -> None:
            if p:
                self.query_one("#bench_ksrc", Input).value = str(p if p.is_dir() else p.parent)
                if self.query_one("#bench_src", Select).value == "kernel":
                    self._bench_load()
        self.push_screen(PathPicker(_picker_start(self.query_one("#bench_ksrc", Input).value),
                                    title="Select the kernel source tree folder (with its top-level Makefile)"), done)

    @on(Button.Pressed, "#bench_load")
    @on(Input.Submitted, "#bench_ksrc")
    def _bench_load(self) -> None:
        ks = self.query_one("#bench_ksrc", Input).value.strip()
        if not ks:
            self.bench_index, self.bench_index_root = self.index, None
            self.bench_selected.clear()
            self._bench_bus_changed()
            return
        from ..build import ktree
        try:
            root = Path(ks).expanduser().resolve()
            ver = ktree.source_version(root)
        except (OSError, ValueError) as e:
            self.notify(str(e), severity="warning")
            return
        self.query_one("#bench_count", Static).update(f"indexing the drivers of {root} (Linux {ver})…")
        self.bench_index_worker(str(root))

    @work(thread=True, exclusive=True, group="bench_index")
    def bench_index_worker(self, root: str) -> None:
        from ..analysis import kernel_index
        try:
            idx = kernel_index.load_index(root=Path(root))
        except Exception as e:
            self.call_from_thread(self.notify, f"indexing {root} failed: {e}", severity="error")
            return
        self.call_from_thread(self._bench_index_ready, root, idx)

    def _bench_index_ready(self, root: str, idx) -> None:
        self.bench_index, self.bench_index_root = idx, root
        self.bench_selected.clear()          # keys of another tree
        self._bench_bus_changed()
        self.notify(f"{len(idx)} drivers in {root}")

    @on(Button.Pressed, "#browse_bench_dir")
    def _browse_bench_dir(self) -> None:
        def done(p: Path | None) -> None:
            if p:
                self.query_one("#bench_dir", Input).value = str(p if p.is_dir() else p.parent)
                self._bench_dir_scan()
        self.push_screen(PathPicker(_picker_start(self.query_one("#bench_dir", Input).value),
                                    title="Select the folder whose subfolders are driver projects"), done)

    @on(Input.Submitted, "#bench_dir")
    def _bench_dir_scan(self) -> None:
        from ..bench import suite
        folder = Path(self.query_one("#bench_dir", Input).value.strip()).expanduser()
        sl = self.query_one("#bench_dirlist", SelectionList)
        sl.clear_options()
        if not folder.is_dir():
            self.notify(f"no folder {folder}", severity="warning")
            self.update_bench_count()
            return
        projects = suite.projects_in(folder)
        sl.add_options([Selection(p.name + ("" if p.is_dir() else "  (.c)"), str(p), True) for p in projects])
        if not projects:
            self.notify(f"{folder}: no driver projects (subfolders with Kbuild/Makefile/.c, or .c files)",
                        severity="warning")
        self.update_bench_count()

    def bench_drivers(self) -> tuple[str, list, str | None, str | None]:
        """(source, BenchDriver list, folder, kernel_src) from the benchmark panel"""
        from ..bench import suite
        from ..pipeline.models import DriverSpec
        ks = self.query_one("#bench_ksrc", Input).value.strip() or None
        if ks:
            from ..build import ktree
            ks = str(Path(ks).expanduser().resolve())
            ktree.source_version(Path(ks))          # ValueError: not a kernel tree
        fw = self.firmware_dirs("bench_fw")
        if self.query_one("#bench_src", Select).value == "folder":
            folder = self.query_one("#bench_dir", Input).value.strip()
            sel = self.query_one("#bench_dirlist", SelectionList).selected
            drivers = [suite.BenchDriver(key=p, label=Path(p).name if Path(p).is_dir() else Path(p).stem,
                                         spec=DriverSpec(kind="custom", path=p, kernel_src=ks, firmware=fw,
                                                         firmware_placeholders=self.fw_placeholders()))
                       for p in sel]
            return "folder", drivers, str(Path(folder).expanduser().resolve()) if folder else None, ks
        if ks and self.bench_index_root != ks:
            raise ValueError("press Load tree to list the drivers of that kernel tree first")
        if self.query_one("#bench_skip_qemu", Switch).value:
            self._drop_qemu_selected()       # whatever was picked before the switch went on
        drivers = suite.drivers_from_index(list(self.bench_selected.values()), ks)
        for d in drivers:
            d.spec.firmware = list(fw)
            d.spec.firmware_placeholders = self.fw_placeholders()
        return "kernel", drivers, None, ks

    def update_bench_count(self) -> None:
        try:
            if self.query_one("#bench_src", Select).value == "folder":
                n = len(self.query_one("#bench_dirlist", SelectionList).selected)
            else:
                n = len(self.bench_selected)
            iters = self.query_one("#iterations", Input).value or str(settings().run.max_iterations)
            target = self.query_one("#target", Select).value
        except Exception:
            return
        shown = "" if self.query_one("#bench_src", Select).value == "folder" else f"{len(self._bench_shown)} shown · "
        self.query_one("#bench_count", Static).update(
            f"{shown}{n} drivers selected × up to {iters} LLM iterations each (target {target}; LLM below)")

    @on(Input.Changed, "#iterations")
    @on(Select.Changed, "#target")
    def _bench_llm_changed(self) -> None:
        self.update_bench_count()

    def start_bench(self, cfg) -> None:
        """cfg: the RunConfig the LLM panel gives (its driver is ignored)"""
        from datetime import datetime
        from ..bench import suite
        try:
            source, drivers, folder, ks = self.bench_drivers()
        except ValueError as e:
            self.notify(str(e), severity="warning")
            return
        if not drivers:
            self.notify("select at least one driver for the benchmark", severity="warning")
            return
        label = self.query_one("#bench_name", Input).value.strip()
        name = suite.new_name(label or f"{cfg.backend}-{cfg.model.rsplit('/', 1)[-1]}")
        spec = suite.BenchSpec(name=name, created=datetime.now(), source=source, folder=folder, kernel_src=ks,
                               backend=cfg.backend, model=cfg.model, options=cfg.options, arch=cfg.arch,
                               max_iterations=cfg.max_iterations, target_stage=cfg.target_stage,
                               source_budget_tokens=cfg.source_budget_tokens,
                               require_fuzz_hooks=cfg.require_fuzz_hooks, vm_timeout_s=cfg.vm_timeout_s,
                               drivers=drivers)
        suite.save_spec(spec)
        self._bench_begin(name)

    def _bench_begin(self, name: str) -> None:
        from ..bench import suite
        spec, results = suite.load_spec(name), suite.load_results(name)
        self.bench_name = name
        self.running = True
        self.cancel_event = threading.Event()
        self.query_one("#start", Button).disabled = True
        self.query_one("#cancel", Button).disabled = False
        self.query_one("#bench_resume", Button).disabled = True
        self.query_one("#tabs", TabbedContent).active = "tab_bench"
        self._bench_fill_table(spec, results)
        self.query_one("#bench_report", Markdown).update("")
        self.log_line(f"── benchmark {name}: {len(spec.drivers)} drivers with {spec.backend}:{spec.model} ──")
        self.refresh_bench_pick(select=name)
        self._live_start(spec, results)
        self.bench_worker(name, self.cancel_event)

    def _bench_fill_table(self, spec, results) -> None:
        t = self.query_one("#bench_table", DataTable)
        t.clear(columns=True)
        for col in ("driver", "bus", "outcome", "best stage", "iters", "working at", "time", "run"):
            t.add_column(col, key=col)
        for d in spec.drivers:
            r = results.get(d.key)
            t.add_row(*self._bench_cells(d.label, r), key=d.key)
        self._bench_summary(spec, results)

    @staticmethod
    def _bench_cells(label: str, r) -> list:
        if r is None:
            return [label, "", "[dim]pending[/]", "", "", "", "", ""]
        color = {"working": "green", "failed": "red", "not_eligible": "yellow"}.get(r.outcome, "magenta")
        secs = int(r.seconds)
        return [label, r.bus, f"[{color}]{r.outcome}[/]", r.best_stage_name if r.run_id else "",
                str(r.iterations or ""), str(r.success_iteration or ""),
                f"{secs // 60}m{secs % 60:02d}s" if secs else "", r.run_id or ""]

    def _bench_summary(self, spec, results) -> None:
        from ..bench import suite
        c = suite.counts(spec, results)
        rate = suite.success_rate(c)
        self.query_one("#bench_summary", Static).update(
            f"[b]{spec.name}[/]  {spec.backend}:{spec.model}  —  "
            f"[green]working {c['working']}[/] / attempted {c['working'] + c['failed']}"
            + (f" ([b]{rate:.0%}[/])" if rate is not None else "")
            + f"  · failed {c['failed']} · not eligible {c['not_eligible']} · error {c['error']}"
            f" · cancelled {c['cancelled']} · pending {c['pending']}")

    @work(thread=True, group="bench")
    def bench_worker(self, name: str, cancel: threading.Event) -> None:
        from ..bench import suite

        def ev(kind: str, data: dict) -> None:
            if kind == "pipeline":
                self.pipeline = data["pipeline"]      # recorded as cancelled if the TUI quits
                return
            self.call_from_thread(self.bench_event, kind, data)
        try:
            suite.run(name, on_event=ev, cancel=cancel)
        except Exception as e:
            self.call_from_thread(self.notify, f"benchmark stopped: {e}", severity="error", timeout=15)
            self.call_from_thread(self.log_line, f"benchmark stopped: {e}")
        self.call_from_thread(self.bench_finished, name)

    def bench_event(self, kind: str, data: dict) -> None:
        from ..bench import suite
        if kind == "llm_live":
            self._live_update(data)
            return
        if kind == "iteration":
            self.live_iter = (data.get("n", 0), data.get("max", 0))
        if kind == "stage" and data.get("status") == "running" and self.live_driver:
            self._live_phase(data)
        if kind == "driver_started":
            self.live_driver = {"key": data["key"], "label": data["label"], "i": data["i"], "n": data["n"]}
            self.live_cur = {"in": 0, "out": 0, "llm_s": 0.0}
            self.live, self.live_iter = {}, (0, 0)
            self._live_render()
            self.reset_stages()
            self.log_line(f"── [{data['i']}/{data['n']}] {data['label']} ──")
            t = self.query_one("#bench_table", DataTable)
            try:
                t.update_cell(data["key"], "outcome", "[yellow]running…[/]")
                t.move_cursor(row=t.get_row_index(data["key"]))
            except Exception:
                pass
        elif kind == "driver_done":
            r = data["result"]
            t = self.query_one("#bench_table", DataTable)
            for col, v in zip(("driver", "bus", "outcome", "best stage", "iters", "working at", "time", "run"),
                              self._bench_cells(r.label, r)):
                try:
                    t.update_cell(r.key, col, v)
                except Exception:
                    pass
            self.log_line(f"{r.label}: {r.outcome}" + (f" — {r.reason}" if r.reason else ""))
            results = suite.load_results(self.bench_name)
            self._bench_summary(suite.load_spec(self.bench_name), results)
            self._live_totals_from(results)
            self.live_cur = {"in": 0, "out": 0, "llm_s": 0.0}
            self.live, self.live_driver = {}, {}
            self._live_render()
        elif kind == "bench_done":
            pass
        else:
            self.pipeline_event(kind, data)

    # ------------------------------------------------ benchmark live view
    def _live_start(self, spec, results) -> None:
        from urllib.parse import urlparse
        panel = self.query_one("#bench_live", Static)
        self.live, self.live_driver, self.live_iter, self.live_gpu = {}, {}, (0, 0), ""
        self.live_cur = {"in": 0, "out": 0, "llm_s": 0.0}
        self._live_totals_from(results)
        if spec.backend != "ollama":
            panel.display = False
            return
        host = urlparse(settings().ollama.host).hostname or ""
        self.live_local = host in ("localhost", "127.0.0.1", "::1", "0.0.0.0")
        panel.display = True
        if self.live_local and shutil.which("nvidia-smi"):
            self.gpu_timer = self.set_interval(3, self._poll_gpu)
        self._live_render()

    def _live_totals_from(self, results) -> None:
        rs = list(results.values())
        self.live_base = {"in": sum(r.tokens_in for r in rs), "out": sum(r.tokens_out for r in rs),
                          "llm_s": sum(r.llm_seconds for r in rs)}

    def _live_update(self, d: dict) -> None:
        self.live = d
        if d.get("phase") == "done":
            self.live_cur["in"] += int(d.get("prompt_tokens") or 0)
            self.live_cur["out"] += int(d.get("tokens") or 0)
            self.live_cur["llm_s"] += float(d.get("elapsed") or 0)
        self._live_render()

    def _live_phase(self, data: dict) -> None:
        """the current driver's row: what it is doing now"""
        n, mx = self.live_iter
        it = f" {n}/{mx}" if n else ""
        label = {"analyze": "analysing", "driver": "building driver", "llm": f"LLM{it}",
                 "S1_COMPILE": f"compiling{it}", "VM": f"booting{it}"}.get(data["stage"])
        if label is None and data["stage"].startswith("S"):
            label = f"verifying{it}"
        if label:
            try:
                self.query_one("#bench_table", DataTable).update_cell(
                    self.live_driver["key"], "outcome", f"[yellow]{label}…[/]")
            except Exception:
                pass

    @work(thread=True, exclusive=True, group="gpu")
    def _poll_gpu(self) -> None:
        try:
            out = subprocess.run(["nvidia-smi", "--query-gpu=utilization.gpu,memory.used,memory.total,power.draw",
                                  "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=2)
            parts = [p.strip() for p in out.stdout.splitlines()[0].split(",")]
            util, used, total, power = parts[:4]
            line = f"GPU {util}% · VRAM {float(used) / 1024:.1f}/{float(total) / 1024:.1f} GB"
            try:
                line += f" · {float(power):.0f} W"
            except ValueError:
                pass
        except Exception:
            line = ""
        self.call_from_thread(self._set_gpu, line)

    def _set_gpu(self, line: str) -> None:
        self.live_gpu = line
        self._live_render()

    def _live_render(self, finished: bool = False) -> None:
        panel = self.query_one("#bench_live", Static)
        if not panel.display:
            return
        d, lines = self.live, []
        fmt_t = lambda s: f"{int(s) // 60}m{int(s) % 60:02d}s"
        if self.live_driver and not finished:
            n, mx = self.live_iter
            head = (f"[b]LLM[/] {d.get('model', '')}  driver {self.live_driver['i']}/{self.live_driver['n']} "
                    f"[b]{self.live_driver['label']}[/]" + (f" · iteration {n}/{mx}" if n else ""))
            phase = d.get("phase")
            if not d:
                lines.append(head + " · [dim]not generating (analysing / building / verifying)[/]")
            else:
                names = {"prompt": "[yellow]reading the prompt[/]", "thinking": "[cyan]thinking[/]",
                         "answer": "[green]answering[/]", "done": "[dim]answer done[/]"}
                lines.append(f"{head} · {names.get(phase, phase)}")
                ft = d.get("first_token_s")
                pt = d.get("prompt_tokens") or d.get("prompt_tokens_est")
                lines.append(f"  elapsed {fmt_t(d.get('elapsed', 0))}  ·  first token "
                             + (f"after {ft:.1f}s" if ft is not None else "[dim]waiting[/]")
                             + f" (prompt {'' if d.get('prompt_tokens') else '~'}{pt or 0:,} tokens"
                             + (f" of {d['num_ctx']:,} context" if d.get("num_ctx") else "") + ")")
                now, avg = d.get("tok_s_now"), d.get("tok_s_avg")
                lines.append(f"  generated {d.get('tokens', 0):,} tokens (thinking {d.get('think_tokens', 0):,} · "
                             f"answer {d.get('answer_tokens', 0):,})  ·  "
                             + (f"{now:.0f} tok/s now · " if now else "") + (f"{avg:.0f} avg" if avg else ""))
                npred = d.get("out_limit") or d.get("num_predict") or 0
                if npred:
                    frac = min(1.0, d.get("tokens", 0) / npred)
                    bar = "█" * int(frac * 20) + "░" * (20 - int(frac * 20))
                    color = "red" if frac > 0.9 else "yellow" if frac > 0.7 else "green"
                    by = ("context left after the prompt" if d.get("out_limit_by") == "context"
                          else "num_predict")
                    lines.append(f"  output limit [{color}]{bar}[/] {frac:.0%} of {npred:,} ({by})"
                                 + ("  [red]cut off at the limit[/]" if d.get("done_reason") == "length" else ""))
                rep_ = d.get("repetition")
                lines.append("  repetition: " + (f"[red]looping on {rep_[:60]!r}[/]" if rep_ else "[green]none[/]"))
            g = d.get("gpu") or {}
            gpu = self.live_gpu
            if g.get("gpu_fraction") is not None:
                frac = g["gpu_fraction"]
                gpu = (gpu + " · " if gpu else "") + (f"model {frac:.0%} on GPU" if frac >= 1 else
                                                      f"[red]model only {frac:.0%} on GPU (CPU offload)[/]")
            if gpu:
                lines.append("  " + gpu)
        elif not finished:
            lines.append("[b]LLM[/] [dim]waiting for the next driver[/]")
        tin, tout = self.live_base["in"] + self.live_cur["in"], self.live_base["out"] + self.live_cur["out"]
        ls = self.live_base["llm_s"] + self.live_cur["llm_s"]
        lines.append(f"[b]Benchmark {'total' if finished else 'so far'}:[/] {tin:,} tokens in / {tout:,} out · "
                     f"LLM time {fmt_t(ls)}" + (f" · avg {tout / ls:.0f} tok/s" if ls > 1 else ""))
        panel.update("\n".join(lines))

    def bench_finished(self, name: str) -> None:
        from ..bench import suite
        if self.gpu_timer is not None:
            self.gpu_timer.stop()
            self.gpu_timer = None
        self.live, self.live_driver, self.live_gpu = {}, {}, ""
        self._live_render(finished=True)
        self.running = False
        self.pipeline = None
        self.query_one("#start", Button).disabled = False
        self.query_one("#cancel", Button).disabled = True
        spec, results = suite.load_spec(name), suite.load_results(name)
        self._bench_summary(spec, results)
        self.show_bench_report(name)
        c = suite.counts(spec, results)
        self.query_one("#bench_resume", Button).disabled = not (c["pending"] or c["cancelled"] or c["error"])
        rate = suite.success_rate(c)
        self.notify(f"benchmark {name}: {c['working']} working of {c['working'] + c['failed']} attempted"
                    + (f" ({rate:.0%})" if rate is not None else "") + f"; report in benchmarks/{name}/report.md",
                    timeout=15)
        self.update_session_buttons()

    def show_bench_report(self, name: str) -> None:
        from ..bench import report
        try:
            p = report.write(name)
            self.query_one("#bench_report", Markdown).update(p.read_text())
        except Exception as e:
            self.query_one("#bench_report", Markdown).update(f"report failed: {e}")

    def refresh_bench_pick(self, select: str | None = None) -> None:
        from ..bench import suite
        names = suite.list_benches()
        pick = self.query_one("#bench_pick", Select)
        with pick.prevent(Select.Changed):
            pick.set_options([(n, n) for n in names])
            if select in names:
                pick.value = select

    @on(Select.Changed, "#bench_pick")
    def _bench_picked(self, ev: Select.Changed) -> None:
        from ..bench import suite
        if ev.value is Select.BLANK or not ev.value or self.running:
            return
        name = str(ev.value)
        try:
            spec, results = suite.load_spec(name), suite.load_results(name)
        except Exception as e:
            self.notify(str(e), severity="error")
            return
        self.bench_name = name
        self._bench_fill_table(spec, results)
        self.show_bench_report(name)
        c = suite.counts(spec, results)
        self.query_one("#bench_resume", Button).disabled = not (c["pending"] or c["cancelled"] or c["error"])

    @on(Button.Pressed, "#bench_resume")
    def _bench_resume(self) -> None:
        if self.running or not self.bench_name:
            return
        self._bench_begin(self.bench_name)

    @on(DataTable.RowSelected, "#bench_table")
    def _bench_row(self, ev: DataTable.RowSelected) -> None:
        # a driver's run becomes the current run: Launch VM / Fuzz work on it
        if self.running:
            return
        run_id = str(self.query_one("#bench_table", DataTable).get_cell(ev.row_key, "run") or "")
        if run_id and (paths().runs / run_id).is_dir():
            self.current_run = paths().runs / run_id
            self.query_one("#run_info", Static).update(f"selected run {run_id}")
            self.update_session_buttons()

    # ----------------------------------------------------------- sessions
    @on(Button.Pressed, "#runs")
    def action_runs(self) -> None:
        if not self.apply_output():
            return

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
            from ..fuzz.campaign import format_duration
            self.log_line(f"── fuzz campaign for {run_dir.name}: scope {opts['scope']}, mode {opts['mode']}, "
                          f"snapshots {'on' if opts['snapshot'] else 'off'}, "
                          f"time {format_duration(opts.get('max_seconds', 0))} ──")
            self.fuzz_prepare_worker(run_dir, opts)

        self.push_screen(FuzzOptions(run_dir, module, rec.config.arch), chosen)

    @work(thread=True, group="fuzz")
    def fuzz_prepare_worker(self, run_dir: Path, opts: dict) -> None:
        from ..fuzz.campaign import prepare
        try:
            camp = prepare(run_dir, scope=opts["scope"], mode=opts["mode"], snapshot=opts["snapshot"],
                           exercise=opts["exercise"], max_seconds=opts.get("max_seconds", 0),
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
        self.campaign_limit = camp.config().get("max_seconds", 0)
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
        limit = self.campaign_limit
        if limit:
            from ..fuzz.campaign import format_duration
            try:        # this session (run_time adds up earlier sessions of a resumed campaign)
                done = int(afl.get("last_update", 0)) - int(afl.get("start_time", 0))
            except ValueError:
                done = 0
            parts.append(f"time {format_duration(done) if done else '0s'} / {format_duration(limit)}")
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
