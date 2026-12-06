#!/usr/bin/env python3
"""Explain AFL's stability figure from a diagnostic campaign.

Maps are rebuilt with the campaign's final edge masks (edges.bin) and its
counts setting, i.e. as the plugin writes them at the end of the campaign.

A diagnostic campaign runs with the plugin's block trace (trace=) and the
shim's per-testcase log (campaign.json "shim_log"). AFL runs every new queue
entry several times in a row (calibration); this groups the shim's testcases
by input hash, rebuilds each run's AFL map from the trace and shows, for
inputs that ran more than once, what differed between the runs: bytes
consumed, fuzz-point reads (takes), blocks, duration, and the functions
behind the map entries that changed.

    afl_diag.py <campaign-dir> [--symbols <vm.log with VDEVGEN:KSYM lines>]
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stability import Syms, block_id, bucket, read_traces, MAP  # noqa: E402


EDGE_FLAGS: dict[int, int] = {}     # map index -> 1 drop / 2 flat (the campaign's edges.bin)


def load_masks(camp: Path) -> None:
    f = camp / "edges.bin"
    if f.is_file():
        data = f.read_bytes()
        for off in range(0, len(data) - 7, 8):
            key, flag = int.from_bytes(data[off:off + 4], "little"), int.from_bytes(data[off + 4:off + 8], "little")
            idx = key & (MAP - 1)
            if flag == 1 or EDGE_FLAGS.get(idx) != 1:
                EDGE_FLAGS[idx] = flag


def afl_map(pcs: list[int], counts: bool = True) -> dict[int, int]:
    """the AFL map the plugin writes for a trace (masks of the final tables)"""
    m: collections.Counter = collections.Counter()
    prev = 0
    for pc in pcs:
        cur = block_id(pc)
        idx = (cur ^ prev) & (MAP - 1)
        prev = cur >> 1
        flag = EDGE_FLAGS.get(idx, 0)
        if flag == 1:
            continue
        m[idx] = m[idx] + 1 if counts and flag != 2 else 1
    return {k: bucket(v & 0xFF) for k, v in m.items()}


def edge_owner(pcs: list[int]) -> dict[int, int]:
    """map index -> pc of the block that wrote it (first occurrence)"""
    own: dict[int, int] = {}
    prev = 0
    for pc in pcs:
        cur = block_id(pc)
        own.setdefault((cur ^ prev) & (MAP - 1), pc)
        prev = cur >> 1
    return own


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("campaign", type=Path)
    ap.add_argument("--symbols", type=Path)
    ap.add_argument("--show", type=int, default=6, help="calibration groups to detail")
    a = ap.parse_args()
    camp = a.campaign
    load_masks(camp)
    counts = json.loads((camp / "campaign.json").read_text()).get("counts", True)
    traces = read_traces(camp / "trace.bin")
    syms = Syms(a.symbols or camp / "vm.log")
    runs = []
    for line in (camp / "shim.log").read_text().splitlines():
        f = line.split()
        if len(f) != 8:
            continue
        runs.append(dict(seq=int(f[0]), len=int(f[1]), hash=f[2], consumed=int(f[3]), takes=int(f[4]),
                         blocks=int(f[5]), us=int(f[6]), end=f[7]))
    groups: dict[str, list[dict]] = collections.defaultdict(list)
    for r in runs:
        groups[r["hash"]].append(r)
    multi = [g for g in groups.values() if len(g) >= 3]
    print(f"{len(runs)} testcases, {len(groups)} distinct inputs, {len(multi)} ran >= 3 times (calibrations)")
    seen, var = set(), set()
    why = collections.Counter()
    fn_var = collections.Counter()
    for g in multi:
        maps = [afl_map(traces.get(r["seq"], []), counts) for r in g]
        keys = set().union(*maps)
        v = {k for k in keys if len({m.get(k, 0) for m in maps}) > 1}
        seen |= keys
        var |= v
        presence = {k for k in v if len({k in m for m in maps}) > 1}
        why["entry present in some runs only"] += len(presence)
        why["entry in all runs, hit-count bucket differs"] += len(v - presence)
        own = {}
        for r in g:
            own.update(edge_owner(traces.get(r["seq"], [])))
        for k in v:
            fn_var[syms(own[k]) if k in own else "?"] += 1
    print(f"cumulative over calibrations: {len(var)}/{len(seen)} entries variable "
          f"-> stability {100 * (1 - len(var) / max(len(seen), 1)):.1f}%")
    for k, n in why.items():
        print(f"   {n:5d}  {k}")
    print("functions owning variable entries:")
    for fn, n in fn_var.most_common(12):
        print(f"   {n:5d}  {fn}")
    print()
    for g in sorted(multi, key=lambda g: g[0]["len"])[: a.show]:
        print(f"input {g[0]['hash']} len {g[0]['len']}:")
        for r in g:
            pcs = traces.get(r["seq"], [])
            print(f"   seq {r['seq']:6d} consumed {r['consumed']:5d} takes {r['takes']:4d} blocks {r['blocks']:6d} "
                  f"(trace {len(pcs):6d}) {r['us'] / 1000:7.1f} ms {r['end']:8s} map entries {len(afl_map(pcs))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
