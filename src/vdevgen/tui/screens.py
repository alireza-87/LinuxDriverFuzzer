"""Modal screens: folder/file picker, recorded-runs browser, fuzz options."""
from __future__ import annotations

from pathlib import Path

from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import (Button, DataTable, DirectoryTree, Input, Label, RadioButton, RadioSet, Select,
                             SelectionList, Switch)

from ..bench.summary import load_runs, row


class PathPicker(ModalScreen[Path | None]):
    """Pick a custom driver project folder (or a single .c file)."""

    BINDINGS = [Binding("escape", "dismiss(None)", "Cancel")]
    DEFAULT_CSS = """
    PathPicker { align: center middle; }
    PathPicker > Vertical { width: 90%; height: 85%; border: thick $accent; background: $surface; padding: 0 1; }
    PathPicker DirectoryTree { height: 1fr; }
    PathPicker #sel { height: 1; color: $text-muted; }
    PathPicker Horizontal { height: 3; align-horizontal: right; }
    """

    def __init__(self, start: Path | None = None,
                 title: str = "Select the driver project folder (with Kbuild/Makefile) or a single .c file") -> None:
        super().__init__()
        # the tree always starts at / (any folder reachable); `start` is the
        # preselected path (the field's current value)
        self.selected: Path = start or Path("/")
        self.title_text = title

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Label(self.title_text)
            yield DirectoryTree("/", id="tree")
            yield Label(str(self.selected), id="sel")
            with Horizontal():
                yield Button("Use this", variant="primary", id="use")
                yield Button("Cancel", id="cancel")

    def _set(self, p: Path) -> None:
        self.selected = p
        self.query_one("#sel", Label).update(str(p))

    def on_directory_tree_directory_selected(self, ev: DirectoryTree.DirectorySelected) -> None:
        self._set(Path(ev.path))

    def on_directory_tree_file_selected(self, ev: DirectoryTree.FileSelected) -> None:
        self._set(Path(ev.path))

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        ev.stop()                   # never reaches the app's #cancel (cancel a run)
        self.dismiss(self.selected if ev.button.id == "use" else None)


class RunsScreen(ModalScreen[str | None]):
    """Recorded runs (benchmark view); Enter selects a run for launching."""

    BINDINGS = [Binding("escape", "dismiss(None)", "Close")]
    DEFAULT_CSS = """
    RunsScreen { align: center middle; }
    RunsScreen > Vertical { width: 95%; height: 85%; border: thick $accent; background: $surface; }
    RunsScreen DataTable { height: 1fr; }
    RunsScreen Horizontal { height: 3; align-horizontal: right; }
    """

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Label("Recorded runs — Enter: select for Launch")
            yield DataTable(id="runs", cursor_type="row", zebra_stripes=True)
            with Horizontal():
                yield Button("Select", variant="primary", id="select")
                yield Button("Close", id="close")

    def on_mount(self) -> None:
        t = self.query_one(DataTable)
        t.add_columns("run", "driver", "bus", "backend:model", "status", "best", "iters",
                      "first S4/S6", "cov", "tokens in/out", "cost $", "min")
        for r in load_runs():
            d = row(r)
            t.add_row(d["id"], d["module"], d["bus"], f"{d['backend']}:{d['model']}", d["status"], d["best"],
                      str(d["iterations"]), f"{d['first']['S4_PROBE'] or '-'}/{d['first']['S6_DATA'] or '-'}",
                      f"{d['coverage']:.0%}", f"{d['tokens_in']}/{d['tokens_out']}", f"{d['cost']:.2f}",
                      f"{d['seconds'] / 60:.1f}", key=d["id"])
        t.focus()

    def _selected(self) -> str | None:
        t = self.query_one(DataTable)
        if t.row_count == 0:
            return None
        return t.coordinate_to_cell_key(t.cursor_coordinate).row_key.value

    def on_data_table_row_selected(self, ev: DataTable.RowSelected) -> None:
        self.dismiss(ev.row_key.value)

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        ev.stop()
        self.dismiss(self._selected() if ev.button.id == "select" else None)


class FuzzOptions(ModalScreen[dict | None]):
    """Options of a new fuzz campaign: coverage scope (the driver, all loaded
    modules, any kernel source directories = subsystems, built in or
    modules), fuzz mode, snapshots, exercise loop, time limit."""

    BINDINGS = [Binding("escape", "dismiss(None)", "Cancel")]
    DEFAULT_CSS = """
    FuzzOptions { align: center middle; }
    FuzzOptions > Vertical { width: 95%; height: 90%; border: thick $accent; background: $surface; padding: 0 1; }
    FuzzOptions .row { height: auto; }
    FuzzOptions .row Label { padding: 1 1 0 0; }
    FuzzOptions RadioSet { layout: horizontal; height: auto; }
    FuzzOptions #base { height: 4; }
    FuzzOptions #dirs { height: 1fr; }
    FuzzOptions #scope { height: auto; color: $text-muted; }
    FuzzOptions #time { width: 48; }
    FuzzOptions #time_hint { color: $text-muted; }
    FuzzOptions #buttons { height: 3; align-horizontal: right; }
    """

    def __init__(self, run_dir: Path, module: str, arch: str) -> None:
        super().__init__()
        self.run_dir, self.module, self.arch = run_dir, module, arch
        self.entries: list[dict] = []
        self.chosen: set[str] = set()       # directories, kept across filter changes
        self.shown: list[str] = []

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Label(f"Fuzz campaign — {self.run_dir.name}")
            with Horizontal(classes="row"):
                yield Label("mode")
                with RadioSet(id="mode"):
                    yield RadioButton("payload (data contents)", value=True, id="m_payload")
                    yield RadioButton("all (also lengths, descriptors, registers)", id="m_all")
            with Horizontal(classes="row"):
                yield Label("snapshot per testcase")
                yield Switch(value=True, id="snapshot")
                yield Label("exercise loop")
                yield Select([("auto", "auto"), ("on", "on"), ("off", "off")], value="auto",
                             allow_blank=False, id="exercise")
            with Horizontal(classes="row"):
                yield Label("time limit")
                yield Input(placeholder="empty = until stopped · e.g. 30m, 8h, 2d, 1h30m", id="time")
                yield Label("", id="time_hint")
            yield Label("Coverage (what AFL gets feedback from):")
            yield SelectionList[str](
                (f"driver module ({self.module})", "driver", True),
                ("all loaded modules", "modules", False), id="base")
            yield Input(placeholder="filter kernel source directories (net/core, mac80211, bluetooth, fs/ext4 …)",
                        id="filter")
            yield SelectionList[str](id="dirs")
            yield Label("loading the kernel index …", id="scope")
            with Horizontal(id="buttons"):
                # ids of their own: the app's handlers for #start/#cancel
                # (start an LLM run / cancel it) must never see these
                yield Button("Start fuzzing", variant="primary", id="fz_start")
                yield Button("Cancel", id="fz_cancel")

    def on_mount(self) -> None:
        self._load()

    @work(thread=True)
    def _load(self) -> None:
        from ..fuzz import kscope
        try:
            from ..build import ktree
            idx = kscope.ensure_index(self.arch, log=lambda m: self.app.call_from_thread(self._status, m),
                                      tree=ktree.for_run(self.run_dir, self.arch).as_flavor("fuzz"))
            entries = kscope.catalog(idx)
        except Exception as e:      # no kernel build: modules only
            self.app.call_from_thread(self._status, f"kernel directories unavailable: {e}")
            return
        self.app.call_from_thread(self._loaded, entries)

    def _status(self, text: str) -> None:
        self.query_one("#scope", Label).update(text)

    def _loaded(self, entries: list[dict]) -> None:
        self.entries = entries
        self._fill("")
        self._show_scope()

    def _fill(self, flt: str) -> None:
        sl = self.query_one("#dirs", SelectionList)
        sl.clear_options()
        self.shown = []
        items = []
        for e in self.entries:
            if flt and flt not in e["dir"] and not any(flt in m for m in e["modules"]):
                continue
            mods = f"  modules: {', '.join(e['modules'])}" if e["modules"] else ""
            items.append((f"{e['dir']:<44} {e['funcs']:>6} built-in fn{mods}", e["dir"], e["dir"] in self.chosen))
            self.shown.append(e["dir"])
        sl.add_options(items)

    @on(Input.Changed, "#filter")
    def _filter(self, ev: Input.Changed) -> None:
        self._fill(ev.value.strip())

    @on(SelectionList.SelectedChanged, "#dirs")
    def _dirs_changed(self) -> None:
        sel = set(self.query_one("#dirs", SelectionList).selected)
        self.chosen = (self.chosen - set(self.shown)) | sel
        self._show_scope()

    @on(Input.Changed, "#time")
    def _time_changed(self, ev: Input.Changed) -> None:
        from ..fuzz.campaign import format_duration, parse_duration
        try:
            hint = f"AFL stops after {format_duration(parse_duration(ev.value))} of fuzzing" \
                if ev.value.strip() else "runs until you press Stop"
        except ValueError:
            hint = "[red]not a duration[/]"
        self.query_one("#time_hint", Label).update(hint)

    @on(SelectionList.SelectedChanged, "#base")
    def _base_changed(self) -> None:
        self._show_scope()

    def scope(self) -> str:
        base = list(self.query_one("#base", SelectionList).selected)
        return ",".join(base + sorted(self.chosen))

    def _show_scope(self) -> None:
        self._status(f"--scope {self.scope() or '(nothing selected)'}")

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        ev.stop()                   # handled here; must not bubble to the app
        if ev.button.id != "fz_start":
            self.dismiss(None)
            return
        scope = self.scope()
        if not scope:
            self.notify("select at least one thing to cover", severity="warning")
            return
        from ..fuzz.campaign import parse_duration
        try:
            max_seconds = parse_duration(self.query_one("#time", Input).value)
        except ValueError as e:
            self.notify(str(e), severity="warning")
            return
        ex = self.query_one("#exercise", Select).value
        self.dismiss({
            "max_seconds": max_seconds,
            "scope": scope,
            "mode": "all" if self.query_one("#m_all", RadioButton).value else "payload",
            "snapshot": self.query_one("#snapshot", Switch).value,
            "exercise": None if ex == "auto" else ex == "on",
        })
