"""End-to-end: start a run from the TUI (replay backend, no tokens) and watch
it reach S6. Needs Docker/KVM and a saved device:
  VDEVGEN_E2E_DEVICE=runs/<id>/best/device.c pytest tests/test_e2e_run.py
"""
import asyncio
import os

import pytest
from textual.widgets import Button, DataTable, Input, OptionList, Select

from vdevgen.tui.app import VdevgenApp

DEVICE = os.environ.get("VDEVGEN_E2E_DEVICE")
pytestmark = pytest.mark.skipif(not DEVICE, reason="set VDEVGEN_E2E_DEVICE=<device.c of an r6040 run>")


async def _until(pred, timeout):
    for _ in range(int(timeout / 0.1)):
        if pred():
            return True
        await asyncio.sleep(0.1)
    return False


async def test_start_run_from_tui():
    app = VdevgenApp()
    async with app.run_test(size=(200, 55)) as pilot:
        assert await _until(lambda: bool(app.index), 30)
        app.query_one("#drv_search", Input).value = "r6040"
        await pilot.pause()
        app.query_one("#drv_list", OptionList).highlighted = 0
        app.query_one("#backend", Select).value = "replay"
        app.query_one("#model_custom", Input).value = os.path.abspath(DEVICE)
        app.query_one("#iterations", Input).value = "1"
        await pilot.pause()
        app.query_one("#start", Button).press()
        assert await _until(lambda: app.running, 5)
        assert await _until(lambda: not app.running, 900)
        t = app.query_one("#stages", DataTable)
        assert "ok" in str(t.get_cell("S6_DATA", "status"))
        assert not app.query_one("#launch", Button).disabled
        assert app.current_run is not None and (app.current_run / "run.json").is_file()
