#!/usr/bin/env python3
"""Run a self-test VM (pipeline/selftest.py) with someone at the keyboard.

  selftest-vm.py -- QEMU ARGS...

Starts QEMU with a QMP socket and, while it runs, presses a key and moves the
mouse every half second (QMP input-send-event): an input device needs a user
to have something to report. QEMU's output passes through; the exit code is
QEMU's.
"""
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time


def events(down):
    """one press (or release) of a key and one move of a mouse and of a tablet:
    one command per event type, as QEMU refuses a command when one of its
    types has no device to go to"""
    d = 1 if down else -1
    return [[{"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": "a"}}}],
            [{"type": "rel", "data": {"axis": "x", "value": 7 * d}},
             {"type": "rel", "data": {"axis": "y", "value": 5 * d}}],
            [{"type": "abs", "data": {"axis": "x", "value": 9000 if down else 21000}},
             {"type": "abs", "data": {"axis": "y", "value": 7000 if down else 17000}}]]


def command(f, cmd):
    """send one QMP command; read up to its answer (events are skipped)"""
    f.write(json.dumps(cmd) + "\n")
    f.flush()
    while True:
        line = f.readline()
        if not line:
            raise OSError("QMP closed")
        o = json.loads(line)
        if "return" in o or "error" in o:
            return o


def main():
    argv = sys.argv[sys.argv.index("--") + 1:]
    path = os.path.join(tempfile.mkdtemp(), "qmp.sock")
    qemu = subprocess.Popen([*argv, "-qmp", f"unix:{path},server=on,wait=off"])
    signal.signal(signal.SIGTERM, lambda *_: qemu.terminate())
    f, n = None, 0
    while qemu.poll() is None:
        time.sleep(0.5)
        try:
            if f is None:
                s = socket.socket(socket.AF_UNIX)
                s.settimeout(5)
                s.connect(path)
                f = s.makefile("rw")
                f.readline()                                  # greeting
                command(f, {"execute": "qmp_capabilities"})
            for evs in events(n % 2 == 0):
                command(f, {"execute": "input-send-event", "arguments": {"events": evs}})
            n += 1
        except (OSError, ValueError):
            f = None                                          # not listening yet, or gone
    sys.exit(qemu.returncode)


if __name__ == "__main__":
    main()
