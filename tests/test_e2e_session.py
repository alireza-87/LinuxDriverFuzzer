"""End-to-end: launch a recorded run's VM from the TUI and use the console tab.
Needs Docker, KVM and a successful run: VDEVGEN_E2E_RUN=<run id> pytest tests/test_e2e_session.py
"""
import asyncio
import os

import pytest

from vdevgen.config import paths
from vdevgen.tui.app import VdevgenApp
from vdevgen.tui.widgets.terminal import TerminalPane

RUN = os.environ.get("VDEVGEN_E2E_RUN")
pytestmark = pytest.mark.skipif(not RUN, reason="set VDEVGEN_E2E_RUN=<run id>")


async def _until(pred, timeout):
    for _ in range(int(timeout / 0.1)):
        if pred():
            return True
        await asyncio.sleep(0.1)
    return False


async def test_launch_console_from_tui():
    app = VdevgenApp()
    async with app.run_test(size=(200, 50)) as pilot:
        app.current_run = paths().runs / RUN
        app.update_session_buttons()
        await pilot.pause()
        await pilot.click("#launch")
        assert await _until(lambda: bool(app.query("#term_tab_console")), 10)
        pane = app.query_one("#term_tab_console", TerminalPane)
        assert await _until(lambda: "vdevgen guest shell" in pane.text(), 120)
        pane.write("cat /sys/class/net/eth0/operstate; ls /sys/bus/pci/drivers/ | grep -c .\r")
        assert await _until(lambda: "up" in pane.text() or "down" in pane.text(), 20)
        await pilot.click("#monitor")
        assert await _until(lambda: bool(app.query("#term_tab_monitor")), 10)
        mon = app.query_one("#term_tab_monitor", TerminalPane)
        await asyncio.sleep(1)
        mon.write("info pci\r")
        assert await _until(lambda: "6040" in mon.text(), 15)
        pane.write("poweroff -f\r")
        assert await _until(lambda: app.session is None, 60)
