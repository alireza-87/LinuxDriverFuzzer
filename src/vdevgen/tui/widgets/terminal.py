"""A terminal emulator widget for Textual: a process under a pseudo-terminal
whose output is interpreted by pyte (VT100/xterm) and drawn with Textual's
line API.

The process is started with subprocess.Popen on a stdlib pty (fork+exec are
done in C, safe in the multi-threaded TUI); util-linux `setsid -c` makes the
pty its controlling terminal so Ctrl+C and window-size changes work.

Used for the guest serial console (docker run -it ... qemu), GDB and the QEMU
monitor (docker exec -it ...). Keys typed while the widget has focus go to the
process; Ctrl+] releases focus back to the rest of the TUI.
"""
from __future__ import annotations

import asyncio
import fcntl
import os
import shutil
import signal
import struct
import subprocess
import termios

import pyte
from rich.color import Color, ColorParseError
from rich.segment import Segment
from rich.style import Style
from textual import events
from textual.message import Message
from textual.strip import Strip
from textual.widget import Widget

# pyte names -> rich color names
_NAMED = {
    "black": "black", "red": "red", "green": "green", "brown": "yellow", "yellow": "yellow",
    "blue": "blue", "magenta": "magenta", "cyan": "cyan", "white": "white",
    "brightblack": "bright_black", "brightred": "bright_red", "brightgreen": "bright_green",
    "brightbrown": "bright_yellow", "brightyellow": "bright_yellow", "brightblue": "bright_blue",
    "brightmagenta": "bright_magenta", "brightcyan": "bright_cyan", "brightwhite": "bright_white",
    "bfightmagenta": "bright_magenta",  # typo present in some pyte versions
}

_KEYS = {
    "enter": "\r", "tab": "\t", "backspace": "\x7f", "escape": "\x1b", "delete": "\x1b[3~",
    "insert": "\x1b[2~", "up": "\x1b[A", "down": "\x1b[B", "right": "\x1b[C", "left": "\x1b[D",
    "home": "\x1b[H", "end": "\x1b[F", "pageup": "\x1b[5~", "pagedown": "\x1b[6~",
    "shift+tab": "\x1b[Z",
    "f1": "\x1bOP", "f2": "\x1bOQ", "f3": "\x1bOR", "f4": "\x1bOS", "f5": "\x1b[15~",
    "f6": "\x1b[17~", "f7": "\x1b[18~", "f8": "\x1b[19~", "f9": "\x1b[20~", "f10": "\x1b[21~",
    "f11": "\x1b[23~", "f12": "\x1b[24~",
}
RELEASE_KEYS = {"ctrl+right_square_bracket", "ctrl+]"}


def _color(name: str) -> Color | None:
    if not name or name == "default":
        return None
    if name in _NAMED:
        return Color.parse(_NAMED[name])
    try:
        return Color.parse("#" + name if len(name) == 6 else name)
    except ColorParseError:
        return None


class TerminalPane(Widget, can_focus=True):
    """Runs `argv` under a pty and shows it."""

    DEFAULT_CSS = """
    TerminalPane { height: 1fr; width: 1fr; background: black; color: white; }
    TerminalPane:focus { border: none; }
    """

    class Exited(Message):
        def __init__(self, pane: "TerminalPane", status: int | None) -> None:
            self.pane, self.status = pane, status
            super().__init__()

    class Released(Message):
        """Ctrl+] pressed: give focus back to the TUI."""
        def __init__(self, pane: "TerminalPane") -> None:
            self.pane = pane
            super().__init__()

    def __init__(self, argv: list[str], *, env: dict[str, str] | None = None,
                 name: str | None = None, id: str | None = None) -> None:
        super().__init__(name=name, id=id)
        self.argv = argv
        self.extra_env = env or {}
        self.proc: subprocess.Popen | None = None
        self.fd: int | None = None
        self.screen_: pyte.Screen = pyte.Screen(80, 24)
        self.stream = pyte.ByteStream(self.screen_)
        self.exited = False
        self._reader_installed = False

    # ---------------------------------------------------------- lifecycle
    def on_mount(self) -> None:
        cols, rows = max(self.size.width, 20), max(self.size.height, 5)
        self.screen_.resize(rows, cols)
        env = {**os.environ, "TERM": "xterm-256color", "COLUMNS": str(cols), "LINES": str(rows),
               **self.extra_env}
        master, slave = os.openpty()
        self._set_winsize(master, rows, cols)
        argv = self.argv
        setsid = shutil.which("setsid")
        if setsid:
            argv = [setsid, "-c", *argv]
        self.proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, env=env,
                                     close_fds=True, start_new_session=not setsid)
        os.close(slave)
        self.fd = master
        os.set_blocking(master, False)
        asyncio.get_running_loop().add_reader(master, self._on_readable)
        self._reader_installed = True

    @staticmethod
    def _set_winsize(fd: int, rows: int, cols: int) -> None:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def on_unmount(self) -> None:
        self.terminate()

    def terminate(self) -> None:
        if self._reader_installed and self.fd is not None:
            try:
                asyncio.get_running_loop().remove_reader(self.fd)
            except Exception:
                pass
            self._reader_installed = False
        if self.proc is not None and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3)
            except Exception:
                self.proc.kill()
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None

    def _on_readable(self) -> None:
        if self.fd is None:
            return
        try:
            data = os.read(self.fd, 65536)
        except BlockingIOError:
            return
        except OSError:  # EIO: the slave side was closed (process exited)
            data = b""
        if not data:
            self._finish()
            return
        self.stream.feed(data)
        self.refresh()

    def _finish(self) -> None:
        if self.exited:
            return
        self.exited = True
        if self._reader_installed and self.fd is not None:
            asyncio.get_running_loop().remove_reader(self.fd)
            self._reader_installed = False
        status = None
        if self.proc is not None:
            try:
                status = self.proc.wait(timeout=5)
            except Exception:
                pass
        self.stream.feed(f"\r\n\x1b[7m[process exited: {status}]\x1b[0m\r\n".encode())
        self.refresh()
        self.post_message(self.Exited(self, status))

    # ------------------------------------------------------------- input
    def write(self, text: str) -> None:
        if self.fd is not None and not self.exited:
            data = text.encode()
            while data:
                try:
                    n = os.write(self.fd, data)
                except BlockingIOError:
                    continue
                data = data[n:]

    async def on_key(self, event: events.Key) -> None:
        if event.key in RELEASE_KEYS:
            event.stop()
            self.post_message(self.Released(self))
            return
        if self.exited:
            return
        seq = _KEYS.get(event.key)
        if seq is None and event.key.startswith("ctrl+") and len(event.key) == 6:
            ch = event.key[-1]
            if "a" <= ch <= "z":
                seq = chr(ord(ch) - 96)
        if seq is None and event.character:
            seq = event.character
        if seq is not None:
            event.stop()
            event.prevent_default()
            self.write(seq)

    def on_paste(self, event: events.Paste) -> None:
        event.stop()
        self.write(event.text)

    def on_resize(self, event: events.Resize) -> None:
        cols, rows = max(event.size.width, 20), max(event.size.height, 5)
        self.screen_.resize(rows, cols)
        if self.fd is not None and not self.exited:
            try:
                self._set_winsize(self.fd, rows, cols)
                # the pty is the child's controlling tty, so the kernel already
                # signals its foreground group; signal the child too in case
                # setsid was unavailable
                if self.proc is not None:
                    os.kill(self.proc.pid, signal.SIGWINCH)
            except Exception:
                pass
        self.refresh()

    # ------------------------------------------------------------ render
    def render_line(self, y: int) -> Strip:
        scr = self.screen_
        width = self.size.width
        if y >= scr.lines:
            return Strip.blank(width)
        line = scr.buffer[y]
        cursor_here = self.has_focus and not self.exited and y == scr.cursor.y and not scr.cursor.hidden
        segments: list[Segment] = []
        run_text, run_style = "", None
        for x in range(min(scr.columns, width)):
            ch = line[x]
            fg, bg = _color(ch.fg), _color(ch.bg)
            reverse = ch.reverse ^ (cursor_here and x == scr.cursor.x)
            style = Style(color=fg, bgcolor=bg, bold=ch.bold, italic=ch.italics,
                          underline=ch.underscore, strike=ch.strikethrough, reverse=reverse)
            if style != run_style and run_text:
                segments.append(Segment(run_text, run_style))
                run_text = ""
            run_style = style
            run_text += ch.data or " "
        if run_text:
            segments.append(Segment(run_text, run_style))
        return Strip(segments).adjust_cell_length(width)

    def text(self) -> str:
        """Current screen contents (for tests)."""
        return "\n".join(self.screen_.display)
