#!/usr/bin/env python3
"""vdevgen fuzz VM manager — runs inside the builder container (stdlib only).

Keeps one fuzz VM alive for afl-fuzz:
  * creates the shared control block (qemu-support/include/hw/vdevgen/fuzz-ctl.h)
  * boots QEMU (TCG + vdevgen-cov plugin), marks the VM ready when the guest
    agent prints FUZZ-READY
  * when QEMU exits (guest panic: KASAN/oops/WARN/lockup -> panic -> reboot ->
    -no-reboot), saves the serial log and the testcase in flight under
    vm-crashes/, then boots a fresh VM (vm_epoch++; the shim aborts the
    testcase so AFL records it)
  * restarts the VM (not a crash) when the driver went dead: the device read
    no input, or no in-scope driver code ran, in `stuck_testcases` of the
    last 32 testcases; when booting takes too long; optionally every
    `restart_every` testcases
  * coverage tables: once the guest is up, maps the in-scope modules' static
    block leaders (leaders.json, fuzz/leaders.py) to the load addresses the
    guest reported (VDEVGEN:MODSEC) and writes the plugin's allowed-blocks
    file; then calibrates: runs the seeds and the newest queue entries
    `calib_runs` times each and masks what is not a function of the input
    (blocks and edges that come and go, hit counts that vary). Masks are
    kept per module offset in calib-mask.json and grow over restarts.
  * writes status.json for `vdevgen fuzz-status` and the TUI

    manager.py <campaign-dir>     (configuration: <campaign-dir>/campaign.json)
"""
from __future__ import annotations

import bisect
import collections
import ctypes
import hashlib
import json
import mmap
import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

BOOTING, READY, DEAD = 0, 1, 2
STATE_NAME = {BOOTING: "booting", READY: "ready", DEAD: "dead"}
MAGIC, VERSION, MAX_INPUT = 0x43474456, 5, 1 << 20

KEEP_PER_TITLE = 20         # full vm-crashes/ records per crash title (the rest: counted)
CRASH_RE = re.compile(r"(BUG: KASAN|BUG: |KASAN:|UBSAN:|general protection fault|Oops:|"
                      r"kernel BUG at|WARNING: |Kernel panic|watchdog: BUG: soft lockup|"
                      r"INFO: task .* blocked|unable to handle|stack-protector|"
                      r"list_add corruption|list_del corruption|refcount_t:)")


# lines that follow a report (not its cause) or never panic by themselves
# (might_sleep only taints, even with panic_on_warn)
_NOT_CAUSE = re.compile(r"Kernel panic|Oops:|BUG: sleeping function|in_atomic\(\)")


def crash_cause(lines: list[str], hits: list[str]) -> str:
    """the report that made the guest panic: the last crash report before
    the "Kernel panic" line (earlier non-fatal reports, e.g. a might_sleep
    splat printed first, do not name the crash)"""
    end = next((i for i, l in enumerate(lines) if "Kernel panic" in l), len(lines))
    cands = [l for l in lines[:end] if CRASH_RE.search(l) and not _NOT_CAUSE.search(l)]
    return cands[-1] if cands else hits[0]


class Ctl(ctypes.Structure):
    """Mirror of VdevgenFuzzCtl (without the data array)."""
    _fields_ = [("magic", ctypes.c_uint32), ("version", ctypes.c_uint32),
                ("afl_shm_id", ctypes.c_int32), ("afl_map_size", ctypes.c_uint32),
                ("vm_state", ctypes.c_uint32), ("vm_epoch", ctypes.c_uint32),
                ("seq", ctypes.c_uint32), ("len", ctypes.c_uint32),
                ("recording", ctypes.c_uint32), ("seen_seq", ctypes.c_uint32),
                ("pos", ctypes.c_uint32), ("done_seq", ctypes.c_uint32),
                ("last_take_us", ctypes.c_uint64), ("takes", ctypes.c_uint64),
                ("cov_blocks", ctypes.c_uint64), ("execs", ctypes.c_uint64),
                ("phase", ctypes.c_uint32), ("tables_gen", ctypes.c_uint32),
                ("blocks_loaded", ctypes.c_uint32), ("afl_map_used", ctypes.c_uint32),
                ("idle_bits", ctypes.c_uint32), ("nocov_bits", ctypes.c_uint32),
                ("snapshot", ctypes.c_uint32), ("crash_count", ctypes.c_uint32),
                ("crash_seq", ctypes.c_uint32), ("restore_us", ctypes.c_uint32),
                ("closed_seq", ctypes.c_uint32), ("_reserved", ctypes.c_uint32)]


assert ctypes.sizeof(Ctl) == 128, "layout must match fuzz-ctl.h"
DATA_OFFSET = 128
PHASE_FUZZ, PHASE_CALIB = 0, 1
EDGE_DROP, EDGE_FLAT = 1, 2
M64 = (1 << 64) - 1


def block_hash(pc: int) -> int:
    """The plugin's block id (vdevgen-cov.c block_hash)."""
    pc ^= pc >> 33
    pc = (pc * 0xff51afd7ed558ccd) & M64
    pc ^= pc >> 33
    return pc & 0xFFFFFFFF


def bucket(n: int) -> int:
    """AFL's hit-count classes."""
    for limit, b in ((0, 0), (1, 1), (2, 2), (3, 4), (7, 8), (15, 16), (31, 32), (127, 64)):
        if n <= limit:
            return b
    return 128


def edges_of(pcs: list[int]) -> collections.Counter:
    """edge key (cur ^ prev, before masking) -> executions, like the plugin"""
    out: collections.Counter = collections.Counter()
    prev = 0
    for pc in pcs:
        cur = block_hash(pc)
        out[cur ^ prev] += 1
        prev = cur >> 1
    return out


def read_trace(path: Path) -> dict[int, list[int]]:
    """plugin trace/calib file: {0, seq} marker, then the testcase's block pcs"""
    out: dict[int, list[int]] = {}
    if not path.is_file():
        return out
    data = path.read_bytes()
    words = memoryview(data[: len(data) // 8 * 8]).cast("Q")
    cur = None
    i = 0
    while i < len(words):
        if words[i] == 0 and i + 1 < len(words):
            cur = out.setdefault(int(words[i + 1]), [])
            i += 2
            continue
        if cur is not None:
            cur.append(int(words[i]))
        i += 1
    return out


class Manager:
    def __init__(self, camp: Path):
        self.camp = camp
        self.cfg = json.loads((camp / "campaign.json").read_text())
        if "snapshot" not in self.cfg or not (camp / "leaders.json").is_file():
            sys.exit("[manager] this campaign was prepared by an older vdevgen (no coverage "
                     "tables): its plugin and QEMU do not match. Prepare a new campaign.")
        self.stop = False
        self.proc: subprocess.Popen | None = None
        self.reader: threading.Thread | None = None
        self.tail: collections.deque[str] = collections.deque(maxlen=4000)
        self.restarts = 0
        self.crashes: list[dict] = []
        self.titles: dict[str, int] = {}
        self.ready_at = 0.0
        self.error = ""
        self.restart_reason = ""
        self.restart_reasons: dict[str, int] = {}
        self.guest_ready = False
        self.modsec: dict[tuple[str, str], int] = {}
        self.leaders = json.loads((camp / "leaders.json").read_text())["modules"]
        # built-in kernel code in scope (kscope.py): static addresses (nokaslr);
        # mask refs use the pseudo module "vmlinux", section ".text"
        self.kscope = None
        self.kleaders: list[int] = []
        self.ktext = 0                   # _stext the guest reported
        if (camp / "kernel-scope.json").is_file():
            self.kscope = json.loads((camp / "kernel-scope.json").read_text())
            raw = (camp / "kleaders.bin").read_bytes()
            self.kleaders = list(memoryview(raw).cast("Q"))
            self.leaders["vmlinux"] = {".text": {"size": self.kscope["text"]["size"], "leaders": [], "funcs": []}}
        self.mask_file = camp / "calib-mask.json"
        self.mask = json.loads(self.mask_file.read_text()) if self.mask_file.is_file() else \
            {"blocks": [], "edges": {}, "inputs": 0}
        self.mask.setdefault("calibrated", [])     # queue entries already calibrated
        self.mask.setdefault("bad", [])            # sha1 of inputs that crashed calibration
        self.calib_inflight = ""
        self.calib_crashed = False
        self.nlines = 0              # serial lines read (all boots)
        # snapshot mode: QEMU prints VDEVGEN:SNAP-CRASH after each guest crash
        # it restored; the lines since the previous marker are that crash's
        self.seg: collections.deque = collections.deque(maxlen=4000)
        self.snap_crashes: collections.deque = collections.deque()   # (n, seq, lines)
        self.own_seqs: collections.deque = collections.deque(maxlen=4096)  # testcases the manager ran
        self.dead_restarts = 0
        self.tables: dict = {}
        self.calib: dict = {}
        (camp / "vm-crashes").mkdir(exist_ok=True)
        self.crash_index = camp / "vm-crashes" / "index.json"
        if self.crash_index.is_file():
            self.crashes = json.loads(self.crash_index.read_text())
            for c in self.crashes:
                self.titles[c["title"]] = self.titles.get(c["title"], 0) + 1
        self._map_ctl()

    # ------------------------------------------------------------ control block
    def _map_ctl(self) -> None:
        path = self.cfg["ctl"]
        size = DATA_OFFSET + MAX_INPUT
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
        os.ftruncate(fd, size)
        self.mm = mmap.mmap(fd, size)
        os.close(fd)
        self.ctl = Ctl.from_buffer(self.mm)
        self.ctl.afl_shm_id = -1
        self.ctl.afl_map_size = 65536
        self.ctl.vm_state = BOOTING
        self.ctl.version = VERSION
        self.ctl.magic = MAGIC          # last: readers check it

    def testcase(self) -> bytes:
        n = min(self.ctl.len, MAX_INPUT)
        return bytes(self.mm[DATA_OFFSET:DATA_OFFSET + n])

    # ------------------------------------------------------------ VM
    def _reader(self, proc: subprocess.Popen, log) -> None:
        for raw in proc.stdout:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            try:
                self._line(line, log)
            except Exception as e:      # one odd line must never stop the reader
                print(f"[manager] serial line not understood ({e}): {line[:200]!r}", flush=True)
        log.flush()

    def _line(self, line: str, log) -> None:
        log.write(line + "\n")
        self.tail.append(line)
        self.nlines += 1
        if "VDEVGEN:SNAP-CRASH " in line:
            m = re.search(r"n=(\d+) seq=(\d+)", line)
            self.snap_crashes.append((int(m.group(1)) if m else 0, int(m.group(2)) if m else -1,
                                      list(self.seg)))
            self.seg.clear()
            return
        self.seg.append(line)
        if "VDEVGEN:MODSEC " in line:
            # kernel console output can land in the middle of the line
            m = re.search(r"VDEVGEN:MODSEC (\S+) (\S+) (0x[0-9a-fA-F]+)", line)
            if m:
                self.modsec[(m.group(1), m.group(2))] = int(m.group(3), 16)
        elif "VDEVGEN:KTEXT " in line:
            m = re.search(r"VDEVGEN:KTEXT (0x[0-9a-fA-F]+|[0-9a-fA-F]+)", line)
            if m:
                self.ktext = int(m.group(1), 16)
        elif "VDEVGEN:FUZZ-READY" in line:
            # the main loop builds the coverage tables and calibrates,
            # then marks the VM ready for the shim
            self.guest_ready = True
        elif "VDEVGEN:FUZZ-FAILED" in line:
            self.error = line.split("VDEVGEN:", 1)[1]

    def _boot(self) -> None:
        self.ctl.vm_state = BOOTING
        self.ctl.recording = 0
        self.ctl.vm_epoch += 1
        self.ctl.phase = PHASE_FUZZ
        self.ctl.idle_bits = self.ctl.nocov_bits = 0
        self.tail.clear()
        self.seg.clear()
        self.modsec.clear()
        self.ktext = 0
        if self.kscope:
            self.modsec[("vmlinux", ".text")] = self.kscope["text"]["lo"]
        self.guest_ready = False
        self.restart_reason = ""
        (self.camp / "calib.bin").unlink(missing_ok=True)
        env = {**os.environ, **self.cfg["env"]}
        self.log_file = open(self.camp / "vm.log", "w", buffering=1)   # line-buffered: readable live
        self.proc = subprocess.Popen(self.cfg["qemu_argv"], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        self.boot_t = time.monotonic()
        self.reader = threading.Thread(target=self._reader, args=(self.proc, self.log_file), daemon=True)
        self.reader.start()

    def _kill(self, reason: str) -> None:
        """Planned restart (not a crash): stop handing out testcases, let the
        one in flight finish, then kill QEMU."""
        self.restart_reason = reason
        if self.ctl.vm_state == READY:
            self.ctl.vm_state = BOOTING
            time.sleep(0.1)       # a shim that just set recording=1 sees BOOTING and backs off
            t_end = time.monotonic() + self.cfg["timeout_ms"] / 1000 + 5
            while self.ctl.recording and time.monotonic() < t_end:
                time.sleep(0.01)
        if self.proc and self.proc.poll() is None:
            self.proc.kill()

    def _drain_snap_crashes(self) -> None:
        """snapshot mode: guest crashes QEMU restored in place, in order"""
        while self.snap_crashes:
            k, seq, lines = self.snap_crashes.popleft()
            # by the crashed testcase, not by the state now: the manager may
            # have paused AFL for a calibration since
            ours = seq in self.own_seqs
            self._record_crash(True, not ours, calibrating=ours, restored=True, lines=lines,
                               testcase_file=self.camp / f"last-crash.bin.{k}")

    def _record_crash(self, during_testcase: bool, ready: bool, calibrating: bool = False,
                      restored: bool = False, lines: list[str] | None = None,
                      testcase_file: Path | None = None) -> None:
        """restored: snapshot mode, the guest crashed and QEMU restored the
        start state (no reboot); lines: the serial lines of that crash,
        testcase_file: the input QEMU saved for it."""
        if lines is None:
            lines = list(self.tail)
        hits = [l for l in lines if CRASH_RE.search(l)]
        rc = self.proc.returncode if self.proc else None
        if hits:
            title = re.sub(r"^\[\s*[\d.]+\]\s*", "", crash_cause(lines, hits)).strip()[:160]
        elif restored:
            title = "guest reset/shutdown during a testcase (no crash message)"
        elif rc is not None and rc < 0:
            # QEMU itself died (e.g. SIGSEGV in the generated device model):
            # a host-side bug, not a guest kernel crash
            title = f"QEMU killed by signal {-rc} (device model / host bug, not the guest)"
        else:
            title = f"VM exited (rc={rc}, no crash message)"
        if not ready and calibrating:
            # a calibration input (seed / queue entry) crashed it: a finding
            title = "[calibration] " + title
        elif not ready:
            # before FUZZ-READY no testcase ran: a boot problem, not a finding
            title = "[boot] " + title
        n = len(self.crashes) + 1
        # a shallow bug fires again and again: keep the first records of each
        # title in full, count the rest
        keep = self.titles.get(title, 0) < KEEP_PER_TITLE
        d = self.camp / "vm-crashes" / f"{n:04d}"
        if keep:
            d.mkdir(parents=True, exist_ok=True)
            (d / "serial.log").write_text("\n".join(lines) + "\n")
            if testcase_file is not None and testcase_file.is_file():
                testcase_file.replace(d / "testcase.bin")
            else:
                (d / "testcase.bin").write_bytes(self.testcase())
        elif testcase_file is not None:
            testcase_file.unlink(missing_ok=True)
        info = {"n": n, "time": time.strftime("%Y-%m-%d %H:%M:%S"), "title": title,
                "epoch": self.ctl.vm_epoch, "during_testcase": during_testcase, "qemu_rc": rc,
                "phase": "fuzzing" if ready else ("calibration" if calibrating else "boot"),
                "restored": restored,
                "testcase_len": self.ctl.len, "uptime_s": round(time.monotonic() - self.boot_t, 1)}
        info["saved"] = keep
        if keep:
            (d / "info.json").write_text(json.dumps(info, indent=2))
        self.crashes.append(info)
        self.titles[title] = self.titles.get(title, 0) + 1
        if keep or n % 50 == 0:
            self.crash_index.write_text(json.dumps(self.crashes, indent=2))
        if keep:
            print(f"[manager] VM crash #{n}: {title}", flush=True)

    # ------------------------------------------------------------ coverage tables
    def _scope_modules(self) -> list[str]:
        scope = self.cfg.get("scope", "driver")
        loaded = sorted({m for m, _ in self.modsec} - {"vmlinux"})
        if "scope_modules" in self.cfg:          # resolved by prepare (kscope.py)
            want = list(self.cfg["scope_modules"])
            missing = [m for m in want if m not in loaded]
            if missing:
                raise RuntimeError(f"coverage scope: module(s) {', '.join(missing)} not loaded in the guest "
                                   f"(loaded: {', '.join(loaded) or 'none'})")
            extra = loaded if self.cfg.get("scope_all_modules") else \
                [m for m in self.cfg.get("scope_dir_modules", []) if m in loaded]
            return sorted(set(want) | set(extra))
        if scope == "modules":
            return loaded
        if scope == "driver":
            want = [(self.cfg.get("module") or "").replace("-", "_")]
        else:
            want = [m.strip().replace("-", "_") for m in scope.split(",") if m.strip()]
        missing = [m for m in want if m not in loaded]
        if missing:
            raise RuntimeError(f"coverage scope: module(s) {', '.join(missing)} not loaded in the guest "
                               f"(loaded: {', '.join(loaded) or 'none'})")
        return want

    def _ref(self, pc: int):
        """guest address -> [module, section, offset] (stable across boots)"""
        for (mod, sec), base in self.modsec.items():
            size = self.leaders.get(mod, {}).get(sec, {}).get("size", 0)
            if base <= pc < base + size:
                return [mod, sec, pc - base]
        return None

    def _addr(self, ref) -> int | None:
        if ref is None:
            return None
        base = self.modsec.get((ref[0], ref[1]))
        return None if base is None else base + ref[2]

    def _write_tables(self) -> None:
        """allowed blocks = static leaders of the in-scope modules at their
        load addresses, minus excluded functions and unstable blocks; plus the
        edge masks. The plugin reloads both at the next testcase."""
        excl = set(self.cfg.get("exclude_funcs") or [])
        unstable = {a for a in (self._addr(r) for r in self.mask["blocks"]) if a is not None}
        allowed: list[int] = []
        per_mod = {}
        for mod in self._scope_modules():
            secs = self.leaders.get(mod)
            if not secs:
                raise RuntimeError(f"no block leaders for module {mod} (leaders.json)")
            n = 0
            for sec, e in secs.items():
                base = self.modsec.get((mod, sec))
                if base is None or sec.startswith(".init"):
                    continue            # init code is freed after load (stale address)
                skip: set[int] = set()
                if excl:
                    funcs = e["funcs"] + [[e["size"], ""]]
                    for (off, name), (nxt, _) in zip(funcs, funcs[1:]):
                        if name in excl:
                            skip.update(range(off, nxt))
                for off in e["leaders"]:
                    a = base + off
                    if off not in skip and a not in unstable:
                        allowed.append(a)
                        n += 1
            per_mod[mod] = n
        if self.kscope:
            stext = self.kscope["text"].get("stext", 0)
            if self.ktext != stext:
                raise RuntimeError(f"kernel coverage: the guest's _stext is {self.ktext:#x}, the index says "
                                   f"{stext:#x} (KASLR on, or another kernel): built-in addresses are wrong")
            skip: list[tuple[int, int]] = sorted((a, a + size) for a, size, name, _ in self.kscope["funcs"]
                                                 if name in excl)
            n = 0
            for a in self.kleaders:
                if a in unstable:
                    continue
                i = bisect.bisect_right(skip, (a, float("inf"))) - 1
                if i >= 0 and skip[i][0] <= a < skip[i][1]:
                    continue
                allowed.append(a)
                n += 1
            per_mod["kernel:" + ",".join(self.kscope["dirs"])] = n
        blocks = self.camp / "blocks.bin"
        tmp = blocks.with_suffix(".tmp")
        tmp.write_bytes(b"".join(a.to_bytes(8, "little") for a in sorted(set(allowed))))
        tmp.replace(blocks)
        recs = []
        for key, flag in self.mask["edges"].items():
            a_ref, b_ref = json.loads(key)
            b = self._addr(b_ref)
            a = self._addr(a_ref) if a_ref is not None else None
            if b is None or (a_ref is not None and a is None):
                continue
            k = block_hash(b) ^ (block_hash(a) >> 1 if a is not None else 0)
            recs.append(k.to_bytes(4, "little") + int(flag).to_bytes(4, "little"))
        edges = self.camp / "edges.bin"
        tmp = edges.with_suffix(".tmp")
        tmp.write_bytes(b"".join(recs))
        tmp.replace(edges)
        self.ctl.tables_gen += 1
        self.tables = {"modules": per_mod, "allowed_blocks": len(set(allowed)),
                       "unstable_blocks": len(self.mask["blocks"]), "masked_edges": len(recs),
                       "gen": self.ctl.tables_gen}

    # ------------------------------------------------------------ calibration
    def _run_case(self, data: bytes) -> int | None:
        """One testcase driven by the manager (as the shim would); None if the
        VM died."""
        c = self.ctl
        data = data[:MAX_INPUT]
        self.mm[DATA_OFFSET:DATA_OFFSET + len(data)] = data
        c.len = len(data)
        c.pos = 0
        self.own_seqs.append((c.seq + 1) & 0xFFFFFFFF)
        seq = (c.seq + 1) & 0xFFFFFFFF
        c.seq = seq
        c.recording = 1
        timeout = self.cfg["timeout_ms"] / 1000
        t0 = time.monotonic()
        while True:
            time.sleep(0.0005)
            if self.proc.poll() is not None or self.stop:
                c.recording = 0
                return None
            if c.done_seq == seq:
                break
            if c.crash_seq == seq:          # snapshot mode: crashed, restored
                self.calib_crashed = True
                break
            el = time.monotonic() - t0
            if (c.seen_seq != seq and el > timeout) or el > timeout * 30:
                break
        c.recording = 0
        return seq

    def _new_queue(self) -> list[Path]:
        """AFL queue entries not calibrated yet, oldest first"""
        queue = self.camp / "out" / "default" / "queue"
        if not queue.is_dir():
            return []
        done = set(self.mask["calibrated"])
        return sorted((f for f in queue.glob("id:*") if f.name not in done), key=lambda f: f.name)

    def _calib_inputs(self, with_seeds: bool) -> list[bytes]:
        seen, out = set(self.mask["bad"]), []
        seeds = sorted((self.camp / "seeds").glob("*"))[:4] \
            if with_seeds and (self.camp / "seeds").is_dir() else []
        new = self._new_queue()
        picked = new[-self.cfg.get("calib_queue", 8):]
        self.mask["calibrated"] += [f.name for f in new]   # the rest are skipped, not retried
        for f in seeds + picked:
            d = f.read_bytes()[:MAX_INPUT]
            h = hashlib.sha1(d).hexdigest()
            if h not in seen:
                seen.add(h)
                out.append(d)
        return out

    def _calibrate(self, with_seeds: bool = True) -> bool:
        """Run each calibration input `calib_runs` times in a row; mask the
        blocks whose presence varies, then the edges whose presence (drop) or
        hit-count class (flat) varies. Returns False if the VM died."""
        runs = int(self.cfg.get("calib_runs", 0))
        inputs = self._calib_inputs(with_seeds) if runs >= 2 else []
        if runs < 2 or not inputs:
            return True
        counts = self.cfg.get("counts", True)
        t0 = time.monotonic()
        self.ctl.phase = PHASE_CALIB
        groups: list[list[int]] = []
        for data in inputs:
            g = []
            self.calib_inflight = hashlib.sha1(data).hexdigest()
            self.calib_crashed = False
            for _ in range(runs):
                seq = self._run_case(data)
                if seq is None:
                    self.ctl.phase = PHASE_FUZZ
                    return False
                if self.calib_crashed:      # recorded as a crash; never again
                    self.mask["bad"].append(self.calib_inflight)
                    break
                g.append(seq)
            else:
                groups.append(g)
        self.calib_inflight = ""
        self.ctl.phase = PHASE_FUZZ
        traces = read_trace(self.camp / "calib.bin")
        new_blocks, new_edges = 0, 0
        known_blocks = {tuple(r) for r in self.mask["blocks"]}
        var_inputs = 0
        for g in groups:
            ts = [traces.get(q, []) for q in g]
            sets = [set(t) for t in ts]
            unstable = set().union(*sets) - set.intersection(*sets)
            for pc in unstable:
                r = self._ref(pc)
                if r and tuple(r) not in known_blocks:
                    known_blocks.add(tuple(r))
                    self.mask["blocks"].append(r)
                    new_blocks += 1
            ts = [[pc for pc in t if pc not in unstable] for t in ts]
            # edges of the stable blocks, keyed by (prev block, block)
            maps = []
            for t in ts:
                m: collections.Counter = collections.Counter()
                prev = None
                for pc in t:
                    m[(prev, pc)] += 1
                    prev = pc
                maps.append(m)
            keys = set().union(*maps)
            varied = False
            for k in keys:
                pres = {k in m for m in maps}
                if len(pres) > 1:
                    flag = EDGE_DROP
                elif counts and len({bucket(m[k]) for m in maps}) > 1:
                    flag = EDGE_FLAT
                else:
                    continue
                varied = True
                ref = json.dumps([self._ref(k[0]) if k[0] is not None else None, self._ref(k[1])])
                old = self.mask["edges"].get(ref)
                if old != EDGE_DROP and old != flag:      # drop beats flat
                    self.mask["edges"][ref] = flag
                    new_edges += 1
            var_inputs += bool(unstable) or varied
        self.mask["inputs"] += len(groups)
        tmp = self.mask_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.mask))
        tmp.replace(self.mask_file)
        self.calib = {"inputs": len(groups), "runs": runs, "inputs_varying": var_inputs,
                      "new_unstable_blocks": new_blocks, "new_masked_edges": new_edges,
                      "seconds": round(time.monotonic() - t0, 1)}
        print(f"[manager] calibration: {len(groups)} inputs x {runs} runs, {var_inputs} varied; "
              f"+{new_blocks} unstable blocks, +{new_edges} masked edges "
              f"({self.calib['seconds']} s)", flush=True)
        return True

    def _setup(self) -> bool:
        """guest is up: coverage tables, calibration (then tables again with
        the new masks). False if the VM died meanwhile."""
        try:
            self._write_tables()
        except RuntimeError as e:
            self.error = str(e)
            return False
        if not self._calibrate():
            return False
        if self.calib.get("new_unstable_blocks") or self.calib.get("new_masked_edges"):
            self._write_tables()
        print(f"[manager] coverage tables: {self.tables}", flush=True)
        return True

    def _recalibrate(self) -> None:
        """In place, VM kept: hold the shim (BOOTING, same epoch: it waits),
        calibrate the queue entries AFL found since the last calibration,
        reload the tables, resume."""
        c = self.ctl
        c.vm_state = BOOTING
        time.sleep(0.1)       # a shim that just set recording=1 sees BOOTING and backs off
        t_end = time.monotonic() + self.cfg["timeout_ms"] / 1000 * 31
        while c.recording and time.monotonic() < t_end:
            time.sleep(0.005)
        if c.recording:       # a testcase still running: try again later
            c.vm_state = READY
            return
        if not self._calibrate(with_seeds=False):
            return            # the VM died: the main loop sees it
        if self.calib.get("new_unstable_blocks") or self.calib.get("new_masked_edges"):
            self._write_tables()
        c.vm_state = READY

    # ------------------------------------------------------------ status
    def write_status(self) -> None:
        c = self.ctl
        st = {"vm": STATE_NAME.get(c.vm_state, "?"), "epoch": c.vm_epoch, "restarts": self.restarts,
              "execs": c.execs, "takes": c.takes, "cov_blocks": c.cov_blocks,
              "afl_attached": c.afl_shm_id >= 0, "vm_crashes": len(self.crashes),
              "unique_crash_titles": self.titles, "error": self.error,
              "restart_reasons": self.restart_reasons,
              "snapshot": bool(c.snapshot), "restore_us": c.restore_us, "guest_crashes_restored": c.crash_count, "coverage_tables": self.tables,
              "last_calibration": self.calib, "scope": self.cfg.get("scope", "driver"),
              "counts": self.cfg.get("counts", True),
              "updated": time.strftime("%Y-%m-%d %H:%M:%S")}
        tmp = self.camp / "status.json.tmp"
        tmp.write_text(json.dumps(st, indent=2))
        tmp.replace(self.camp / "status.json")

    # ------------------------------------------------------------ main loop
    def run(self) -> int:
        cfg = self.cfg
        boot_fail = 0
        while not self.stop:
            self._boot()
            stuck = cfg.get("stuck_testcases", 28)
            every = cfg.get("restart_every", 0)
            execs_at_ready = None
            recal = cfg.get("recalib_new", 8) if cfg.get("calib_runs", 0) >= 2 else 0
            next_recal = 0.0
            while not self.stop and self.proc.poll() is None:
                time.sleep(0.25)
                c = self.ctl
                if c.vm_state == BOOTING and not self.restart_reason:
                    if self.guest_ready:
                        if self._setup():
                            c.vm_state = READY
                            self.ready_at = time.monotonic()
                            execs_at_ready = c.execs
                        elif self.error:
                            self._kill("coverage setup: " + self.error)
                    elif time.monotonic() - self.boot_t > cfg["boot_timeout_s"]:
                        self._kill("boot timeout")
                if self.error and not self.restart_reason:
                    self._kill("guest agent: " + self.error)
                self._drain_snap_crashes()
                if c.vm_state == READY:
                    # (with snapshots every testcase starts from the same
                    # state: a driver cannot stay dead)
                    idle, nocov = bin(c.idle_bits).count("1"), bin(c.nocov_bits).count("1")
                    if not c.snapshot and idle >= stuck:
                        self._kill(f"the device read no input in {idle} of the last 32 testcases")
                    elif not c.snapshot and nocov >= stuck:
                        self._kill(f"no in-scope driver code ran in {nocov} of the last 32 testcases")
                    elif every and c.execs - execs_at_ready >= every:
                        self._kill(f"periodic restart (every {every} testcases)")
                    elif recal and time.monotonic() > next_recal:
                        next_recal = time.monotonic() + 5
                        if len(self._new_queue()) >= recal:
                            self._recalibrate()
                self.write_status()
            if self.stop:
                break
            reached_ready = self.ctl.vm_state == READY
            was_ready = reached_ready or bool(self.restart_reason) or self.guest_ready
            if self.calib_inflight and not self.restart_reason:
                # this calibration input kills the VM: never calibrate it again
                self.mask["bad"].append(self.calib_inflight)
                self.mask_file.write_text(json.dumps(self.mask))
                self.calib_inflight = ""
            ran = self.ctl.execs - (execs_at_ready if execs_at_ready is not None else self.ctl.execs)
            during = bool(self.ctl.recording)
            self.ctl.vm_state = DEAD
            self.reader.join(timeout=5)
            self.log_file.close()
            if self.restart_reason:
                print(f"[manager] restarting VM: {self.restart_reason}", flush=True)
                # keep the guest's log of a planned restart (why did the driver die?)
                rd = self.camp / "vm-restarts"
                rd.mkdir(exist_ok=True)
                n = len(list(rd.glob("*.log"))) + 1
                (rd / f"{n:04d}.log").write_text(f"# restart: {self.restart_reason}\n" + "\n".join(self.tail) + "\n")
                key = re.sub(r"\d+", "N", self.restart_reason)
                self.restart_reasons[key] = self.restart_reasons.get(key, 0) + 1
                if "of the last 32" in self.restart_reason:
                    # dead again soon after boot, again and again: stop paying for boots
                    self.dead_restarts = self.dead_restarts + 1 if ran < 320 else 1
                    if self.dead_restarts >= 5:
                        self.error = (f"the driver went dead within {ran} testcases of 5 boots in a row "
                                      f"({self.restart_reason})")
                else:
                    self.dead_restarts = 0
            else:
                self._record_crash(during, reached_ready, calibrating=self.guest_ready)
            if self.error:
                self.write_status()
                print(f"[manager] fatal: {self.error}", flush=True)
                return 1
            boot_fail = 0 if was_ready else boot_fail + 1
            if boot_fail >= 3:
                self.error = "VM died 3 times before becoming ready"
                self.write_status()
                print(f"[manager] fatal: {self.error}", flush=True)
                return 1
            self.restarts += 1
            self.write_status()
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
        self.ctl.vm_state = DEAD
        if self.reader:
            self.reader.join(timeout=5)
        self._drain_snap_crashes()        # markers read after the last loop pass
        self.crash_index.write_text(json.dumps(self.crashes, indent=2))
        self.write_status()
        return 0


def main() -> int:
    camp = Path(sys.argv[1])
    m = Manager(camp)

    def stop(*_):
        m.stop = True
        if m.proc and m.proc.poll() is None:
            m.proc.kill()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    return m.run()


if __name__ == "__main__":
    sys.exit(main())
