#!/usr/bin/env python3
"""vdevgen fuzz stability probe — runs inside the builder container (stdlib only).

Answers "is the coverage signal deterministic?" with evidence: boots the
campaign's fuzz VM (via manager.py, with the plugin's block trace and the
guest's module symbols), then plays the AFL side itself — same control-block
protocol as the shim — running each input N times into a real SysV shm map.

Reported per input:
  * AFL view: map entries seen, entries whose AFL bucket differs between runs
    (what afl-fuzz calls variable bytes), stability = 1 - variable/seen
  * the same metric recomputed offline from the block traces for other
    coverage definitions: edges w/o hit counts, blocks w/ and w/o counts
  * whether the shm map equals the map recomputed from the trace (checks the
    plugin's map update itself)
  * the guest functions behind the unstable blocks
A trailing all-zero run flushes the last trace (not reported).

    stability.py <campaign-dir> [--runs N] [--fuzzloop 0|1] [--window-ms MS]
                 [--interleave] [inputs...]

--interleave runs the inputs round-robin (A B C A B C ...) instead of A A A B B B:
if the variable blocks follow the position rather than the input, device or
driver state carries over from one testcase to the next.
"""
from __future__ import annotations

import argparse
import bisect
import collections
import ctypes
import json
import os
import shutil
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import manager as mgr  # noqa: E402

libc = ctypes.CDLL(None, use_errno=True)
libc.shmget.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_int]
libc.shmat.restype = ctypes.c_void_p
libc.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
libc.shmctl.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
IPC_PRIVATE, IPC_CREAT, IPC_RMID = 0, 0o1000, 0
MAP = 65536

# AFL's count classes (count_class_lookup8)
BUCKET = [0, 1, 2, 4] + [8] * 4 + [16] * 8 + [32] * 16 + [64] * 96 + [128] * 128


def bucket(n: int) -> int:
    return BUCKET[min(n, 255)]


def block_id(pc: int) -> int:
    pc ^= pc >> 33
    pc = (pc * 0xFF51AFD7ED558CCD) & 0xFFFFFFFFFFFFFFFF
    pc ^= pc >> 33
    return pc & 0xFFFFFFFF


class Probe:
    def __init__(self, camp: Path, out: Path, fuzzloop: int, window_ms: int | None = None):
        cfg = json.loads((camp / "campaign.json").read_text())
        out.mkdir(parents=True, exist_ok=True)
        self.out = out
        self.trace = out / "trace.bin"
        ctl = cfg["ctl"] + "-stab"
        argv = list(cfg["qemu_argv"])
        i = argv.index("-plugin") + 1
        plugin = argv[i].replace(f"ctl={cfg['ctl']}", f"ctl={ctl}")
        # the probe's manager writes the coverage tables into the probe dir
        for f in ("blocks.bin", "edges.bin", "calib.bin"):
            plugin = plugin.replace(f"{camp}/{f}", f"{out}/{f}")
        shutil.copy2(camp / "leaders.json", out / "leaders.json")
        for f in ("kernel-scope.json", "kleaders.bin"):     # built-in kernel code in scope
            if (camp / f).is_file():
                shutil.copy2(camp / f, out / f)
        argv[i] = plugin + f",trace={self.trace}"
        j = argv.index("-append") + 1
        argv[j] += f" vdevgen.ksyms=1 vdevgen.fuzzloop={fuzzloop}"
        env = {**cfg["env"], "VDEVGEN_FUZZ_SHM": ctl}
        if window_ms is not None:
            env["VDEVGEN_FUZZ_WINDOW_MS"] = str(window_ms)
        self.window_ms = env.get("VDEVGEN_FUZZ_WINDOW_MS", "20")
        pcfg = {**cfg, "ctl": ctl, "qemu_argv": argv, "env": env, "stuck_testcases": 33, "recalib_new": 0, "calib_runs": 0}
        (out / "campaign.json").write_text(json.dumps(pcfg, indent=2))
        self.cfg = pcfg
        self.timeout_us = cfg["timeout_ms"] * 1000

    # -------------------------------------------------------------- VM
    def start(self) -> None:
        for f in ("status.json", "vm.log"):
            (self.out / f).unlink(missing_ok=True)
        self.mproc = subprocess.Popen([sys.executable, str(Path(mgr.__file__)), str(self.out)],
                                      stdout=open(self.out / "manager.log", "w"), stderr=subprocess.STDOUT)
        t0 = time.monotonic()
        while time.monotonic() - t0 < self.cfg["boot_timeout_s"]:
            time.sleep(1)
            try:
                st = json.loads((self.out / "status.json").read_text())
            except (FileNotFoundError, json.JSONDecodeError):
                continue
            if st["vm"] == "ready":
                break
            if st.get("error"):
                raise SystemExit("VM failed: " + st["error"])
        else:
            raise SystemExit("VM not ready")
        self.mm = __import__("mmap").mmap(os.open(self.cfg["ctl"], os.O_RDWR), mgr.DATA_OFFSET + mgr.MAX_INPUT)
        self.ctl = mgr.Ctl.from_buffer(self.mm)
        self.shm = libc.shmget(IPC_PRIVATE, MAP, IPC_CREAT | 0o600)
        self.map = (ctypes.c_uint8 * MAP).from_address(libc.shmat(self.shm, None, 0))
        self.ctl.afl_map_size = MAP
        self.ctl.afl_shm_id = self.shm
        self.epoch = self.ctl.vm_epoch
        print(f"[probe] VM ready after {time.monotonic() - t0:.0f}s", flush=True)

    def stop(self) -> None:
        if getattr(self, "shm", None) is not None:
            libc.shmctl(self.shm, IPC_RMID, None)
        self.mproc.send_signal(signal.SIGTERM)
        try:
            self.mproc.wait(30)
        except subprocess.TimeoutExpired:
            self.mproc.kill()

    # -------------------------------------------------------------- one testcase (= the shim)
    def run_one(self, data: bytes) -> tuple[bytes, dict]:
        c = self.ctl
        ctypes.memset(self.map, 0, MAP)
        self.mm[mgr.DATA_OFFSET:mgr.DATA_OFFSET + len(data)] = data
        c.len, c.pos = len(data), 0
        c.seq = seq = c.seq + 1        # before recording: no block is credited to a stale seq
        c.recording = 1
        t0 = time.monotonic_ns() // 1000
        end = "timeout"
        while True:
            time.sleep(0.0002)
            t = time.monotonic_ns() // 1000
            if c.vm_epoch != self.epoch or c.vm_state != mgr.READY:
                c.recording = 0
                raise RuntimeError("VM died during the probe (see vm-crashes/)")
            if c.done_seq == seq:               # same rule as the shim
                end = "window"
                break
            if c.seen_seq != seq and t - t0 >= self.timeout_us:
                break
            if t - t0 >= self.timeout_us * 30:
                end = "hostcap"
                break
        c.recording = 0
        time.sleep(0.005)
        return bytes(self.map), {"end": end, "consumed": c.pos if c.seen_seq == seq else 0,
                                 "us": time.monotonic_ns() // 1000 - t0}


# ------------------------------------------------------------------ analysis
def read_traces(path: Path) -> dict[int, list[int]]:
    data = path.read_bytes()
    words = struct.unpack(f"<{len(data) // 8}Q", data[: len(data) // 8 * 8])
    out: dict[int, list[int]] = {}
    cur = None
    i = 0
    while i < len(words):
        if words[i] == 0 and i + 1 < len(words):
            cur = out.setdefault(words[i + 1], [])
            i += 2
            continue
        if cur is not None:
            cur.append(words[i])
        i += 1
    return out


def edge_map(pcs: list[int]) -> collections.Counter:
    m: collections.Counter = collections.Counter()
    prev = 0
    for pc in pcs:
        cur = block_id(pc)
        m[(cur ^ prev) & (MAP - 1)] += 1
        prev = cur >> 1
    return m


def stability(maps: list[dict], counts: bool) -> tuple[int, int]:
    """(entries seen, variable entries) the way afl-fuzz counts them."""
    keys = set().union(*maps)
    var = 0
    for k in keys:
        vals = {(bucket(m.get(k, 0) & 0xFF) if counts else int(m.get(k, 0) > 0)) for m in maps}
        var += len(vals) > 1
    return len(keys), var


def pct(seen: int, var: int) -> str:
    return f"{100 * (1 - var / seen):5.1f}%  ({var}/{seen} variable)" if seen else "  n/a"


class Syms:
    def __init__(self, vmlog: Path):
        rows = []
        for line in vmlog.read_text(errors="replace").splitlines():
            if "VDEVGEN:KSYM " in line:
                f = line.split("VDEVGEN:KSYM ", 1)[1].split()
                if len(f) < 3:
                    continue
                a, name, mod = f[:3]
                rows.append((int(a, 16), name, mod.strip("[]")))
        # built-in kernel functions of the coverage scope (kscope.py)
        ks = vmlog.parent / "kernel-scope.json"
        if ks.is_file():
            for a, size, name, d in json.loads(ks.read_text())["funcs"]:
                rows.append((a, name, d or "vmlinux"))
        rows.sort()
        self.addrs = [r[0] for r in rows]
        self.rows = rows

    def __call__(self, pc: int) -> str:
        i = bisect.bisect_right(self.addrs, pc) - 1
        if i < 0 or not self.rows:
            return hex(pc)
        a, name, mod = self.rows[i]
        return f"{mod}:{name}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("campaign", type=Path)
    ap.add_argument("inputs", nargs="*", type=Path)
    ap.add_argument("--runs", type=int, default=8)
    ap.add_argument("--fuzzloop", type=int, default=1)
    ap.add_argument("--window-ms", type=int, default=None)
    ap.add_argument("--interleave", action="store_true")
    ap.add_argument("--out", default="stability")
    a = ap.parse_args()
    camp = a.campaign
    inputs = a.inputs or sorted((camp / "seeds").iterdir())
    tag = f"{a.out}-loop{a.fuzzloop}" + (f"-win{a.window_ms}" if a.window_ms is not None else "") \
        + ("-il" if a.interleave else "")
    out = camp / tag
    if out.exists():
        shutil.rmtree(out)
    p = Probe(camp, out, a.fuzzloop, a.window_ms)
    p.start()
    cases = [(f.name, f.read_bytes()[: mgr.MAX_INPUT]) for f in inputs
                                  if f.stat().st_size >= 128]   # tiny seeds: one frame, timing-bound
    acc = {name: ([], [], []) for name, _ in cases}               # name -> (seqs, maps, infos)
    order = ([c for _ in range(a.runs) for c in cases] if a.interleave
             else [c for c in cases for _ in range(a.runs)])
    try:
        for name, data in order:
            m, info = p.run_one(data)
            seqs, maps, infos = acc[name]
            seqs.append(p.ctl.seq)
            maps.append({i: v for i, v in enumerate(m) if v})
            infos.append(info)
        p.run_one(b"\0" * 64)       # trailing run: flushes the last real run's trace
    finally:
        p.stop()
    results = [(name, *acc[name]) for name, _ in cases]
    for name, _, _, infos in results:
        print(f"[probe] {name}: {[i['end'] + '/' + str(i['consumed']) for i in infos]}", flush=True)

    traces = read_traces(p.trace)
    syms = Syms(out / "vm.log")
    rep = []
    w = rep.append
    w(f"stability probe: {camp.name}, {a.runs} runs per input "
      f"({'interleaved' if a.interleave else 'back to back'}), background exercise loop "
      f"{'ON' if a.fuzzloop else 'OFF'}, window {p.window_ms} ms guest time, {len(syms.rows)} module symbols")
    # what afl-fuzz reports: variable entries (any input) over all entries seen
    seen_all, var_all = set(), set()
    for name, _, maps, _ in results:
        if name == "<empty>":
            continue
        keys = set().union(*maps)
        seen_all |= keys
        var_all |= {k for k in keys if len({bucket(m.get(k, 0) & 0xFF) for m in maps}) > 1}
    w(f"CUMULATIVE (afl-fuzz 'stability', all inputs): {pct(len(seen_all), len(var_all))}")
    bg_blocks: set[int] = set()
    for name, seqs, maps, infos in results:
        tr = [traces.get(s, []) for s in seqs]
        w("")
        w(f"== {name}  (consumed {sorted({i['consumed'] for i in infos})} bytes, "
          f"{sorted({i['end'] for i in infos})}, blocks/run {min(map(len, tr))}..{max(map(len, tr))})")
        # 1. is the shm map exactly what the trace implies? (plugin correctness)
        mism = sum(1 for m, t in zip(maps, tr)
                   if {k: v & 0xFF for k, v in edge_map(t).items()} != m)
        w(f"   shm map == map recomputed from trace: {a.runs - mism}/{a.runs} runs")
        w(f"   AFL (edges + hit-count buckets): {pct(*stability(maps, True))}")
        em = [edge_map(t) for t in tr]
        bm = [collections.Counter(block_id(pc) & (MAP - 1) for pc in t) for t in tr]
        w(f"   edges, no counts               : {pct(*stability(em, False))}")
        w(f"   blocks + counts                : {pct(*stability(bm, True))}")
        w(f"   blocks, no counts              : {pct(*stability(bm, False))}")
        sets = [set(t) for t in tr]
        always = set.intersection(*sets) if sets else set()
        some = set.union(*sets) - always if sets else set()
        if name == "<empty>":
            bg_blocks = set.union(*sets) if sets else set()
        fn_var = collections.Counter(syms(pc) for pc in some)
        fn_all = collections.Counter(syms(pc) for pc in always)
        w(f"   blocks in every run {len(always)}, only in some runs {len(some)}"
          + (f" (of which {len(some & bg_blocks)} also run with no input = background)" if name != "<empty>" else ""))
        if fn_var:
            w("   functions with blocks that come and go:")
            for fn, n in fn_var.most_common(15):
                w(f"      {n:4d}  {fn}  (stable blocks: {fn_all.get(fn, 0)})")
    text = "\n".join(rep)
    (out / "report.txt").write_text(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
