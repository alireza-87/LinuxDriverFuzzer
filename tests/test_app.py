"""Headless smoke tests of the main TUI (needs the kernel driver index)."""
import asyncio

import pytest
from textual.widgets import Button, Input, OptionList, RadioButton, Select

from vdevgen.analysis import kernel_index
from vdevgen.tui.app import VdevgenApp
from vdevgen.tui.screens import RunsScreen

pytestmark = pytest.mark.skipif(not kernel_index._cache_file().exists(), reason="run `vdevgen setup` first")


async def _until(pred, timeout=10.0):
    for _ in range(int(timeout / 0.05)):
        if pred():
            return True
        await asyncio.sleep(0.05)
    return False


async def test_pick_driver_and_models():
    app = VdevgenApp()
    async with app.run_test(size=(180, 50)) as pilot:
        assert await _until(lambda: bool(app.index))
        app.query_one("#drv_search", Input).value = "r6040"
        await pilot.pause()
        ol = app.query_one("#drv_list", OptionList)
        assert ol.option_count >= 1
        ol.highlighted = 0
        await pilot.pause()
        spec = app.driver_spec()
        assert spec.kind == "intree" and spec.module == "r6040" and spec.kconfig == "R6040"
        # claude models listed
        assert await _until(lambda: app.query_one("#model", Select).value not in (Select.BLANK, None))
        # switch to ollama -> local models listed
        app.query_one("#backend", Select).value = "ollama"
        assert await _until(lambda: str(app.query_one("#model", Select).value).startswith("qwen"))
        assert app.chosen_model().startswith("qwen")
        opts = app.backend_options("ollama")
        assert opts["num_ctx"] > 0 and "think" in opts
        # thinking: what the chosen model supports (Ollama /api/show), loaded with the model
        think = app.query_one("#think", Select)
        assert await _until(lambda: not any(w.group == "thinking" and w.is_running for w in app.workers))
        from vdevgen.llm import registry
        from vdevgen.llm.ollama_backend import thinking_choices
        expected, default = thinking_choices(registry.get("ollama").thinking_levels(app.chosen_model()))
        assert think.value == default       # the live model's default (on, for a model with on/off only)
        app._thinking_ready(([False, "low", "medium", "high", "xhigh", "max"], "high"))      # Qwen4
        await pilot.pause()
        assert think.value == "high" and app.backend_options("ollama")["think"] == "high"
        think.value = "low"
        await pilot.pause()
        assert app.backend_options("ollama")["think"] == "low"
        app._thinking_ready(None)                       # a model with on/off only: low -> its default
        await pilot.pause()
        assert think.value == "on" and app.backend_options("ollama")["think"] is True
        think.value = "off"
        await pilot.pause()
        app._thinking_ready(([False, "low", "high"], "high"))
        await pilot.pause()
        assert think.value == "off" and app.backend_options("ollama")["think"] is False      # off stays off


async def test_custom_project_toggle_and_runs_screen(tmp_path):
    (tmp_path / "Kbuild").write_text("obj-m := foo.o\n")
    (tmp_path / "foo.c").write_text("int x;\n")
    app = VdevgenApp()
    async with app.run_test(size=(180, 50)) as pilot:
        await pilot.click("#k_custom")
        await pilot.pause()
        assert app.query_one("#custom").display is True
        app.query_one("#custom_path", Input).value = str(tmp_path)
        spec = app.driver_spec()
        assert spec.kind == "custom" and spec.path == str(tmp_path)
        await pilot.press("f8")
        await pilot.pause()
        assert isinstance(app.screen, RunsScreen)
        await pilot.press("escape")
        await pilot.pause()
        assert app.query_one("#launch", Button).disabled


async def test_driver_search_any_query_and_bus():
    """Every one-letter query (and a few longer ones) under every bus filter
    must render without errors (regression: duplicate option ids crashed)."""
    import string
    from textual.widgets import Input, OptionList, Select
    app = VdevgenApp()
    async with app.run_test(size=(180, 50)) as pilot:
        for _ in range(300):
            if app.index:
                break
            await pilot.pause(0.1)
        assert app.index
        bus_sel = app.query_one("#drv_bus", Select)
        search = app.query_one("#drv_search", Input)
        buses = [v for _, v in bus_sel._options if v is not Select.BLANK]
        for bus in buses:
            bus_sel.value = bus
            for q in list(string.ascii_lowercase) + ["", "pci", "drivers/net", "bt", "xgene", "8139"]:
                search.value = q
                await pilot.pause()
        assert app.query_one("#drv_list", OptionList).option_count >= 0


async def test_fuzz_button_follows_run():
    from pathlib import Path
    from textual.widgets import Button
    from vdevgen.config import paths
    runs = [r for r in sorted(paths().runs.glob("*")) if (r / "best" / "device_args.json").is_file()]
    app = VdevgenApp()
    async with app.run_test(size=(180, 50)) as pilot:
        assert app.query_one("#fuzz", Button).disabled            # no run selected
        if runs:
            app.current_run = runs[-1]
            app.update_session_buttons()
            await pilot.pause()
            assert not app.query_one("#fuzz", Button).disabled
            assert app.query_one("#fuzz_stop", Button).disabled
