"""Headless tests of the embedded terminal widget (Textual pilot)."""
import asyncio

from textual.app import App, ComposeResult

from vdevgen.tui.widgets.terminal import TerminalPane


class TermApp(App):
    def __init__(self, argv):
        super().__init__()
        self.argv = argv

    def compose(self) -> ComposeResult:
        yield TerminalPane(self.argv, id="t")


async def _wait_for(pane, needle, timeout=5.0):
    for _ in range(int(timeout / 0.05)):
        if needle in pane.text():
            return True
        await asyncio.sleep(0.05)
    return False


async def test_output_and_colors():
    app = TermApp(["sh", "-c", "printf '\\033[31mRED\\033[0m hello\\n'; sleep 0.3"])
    async with app.run_test(size=(60, 10)) as pilot:
        pane = app.query_one(TerminalPane)
        assert await _wait_for(pane, "RED hello")
        assert pane.screen_.buffer[0][0].fg == "red"


async def test_interactive_shell_keys():
    app = TermApp(["sh"])
    async with app.run_test(size=(80, 12)) as pilot:
        pane = app.query_one(TerminalPane)
        pane.focus()
        await pilot.pause()
        for ch in "echo $((6*7))":
            await pilot.press(ch if ch != " " else "space")
        await pilot.press("enter")
        assert await _wait_for(pane, "42")
        # ctrl+c must reach the process, not the app
        await pilot.press("ctrl+c")
        await pilot.press("e", "x", "i", "t", "enter")
        for _ in range(100):
            if pane.exited:
                break
            await asyncio.sleep(0.05)
        assert pane.exited


async def test_resize_propagates():
    app = TermApp(["sh", "-c", "sleep 0.5; stty size; sleep 0.5"])
    async with app.run_test(size=(70, 15)) as pilot:
        pane = app.query_one(TerminalPane)
        assert await _wait_for(pane, "15 70")


class TwoWidgetApp(App):
    """A terminal next to a button, to check focus handling."""
    released = False

    def compose(self) -> ComposeResult:
        from textual.widgets import Button
        yield TerminalPane(["python3", "-c",
                            "import sys,tty; tty.setraw(0); b=sys.stdin.buffer.read(1); "
                            "print('GOT', repr(b), flush=True); import time; time.sleep(2)"], id="t")
        yield Button("other", id="other")

    def on_terminal_pane_released(self, ev):
        self.released = True
        self.query_one("#other").focus()


async def test_tab_goes_to_process_and_ctrl_bracket_releases():
    app = TwoWidgetApp()
    async with app.run_test(size=(80, 12)) as pilot:
        pane = app.query_one(TerminalPane)
        pane.focus()
        await asyncio.sleep(0.5)
        await pilot.press("tab")
        assert await _wait_for(pane, "GOT b'\\t'")
        assert app.focused is pane              # Tab did not move focus
        await pilot.press("ctrl+right_square_bracket")
        await pilot.pause()
        assert app.released and app.focused is not pane
