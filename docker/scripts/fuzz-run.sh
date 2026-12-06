#!/usr/bin/env bash
# fuzz-run.sh <campaign-dir>
#
# Runs one device-side fuzzing campaign inside the builder container:
#   fuzz/manager.py  boots the fuzz VM (TCG + vdevgen-cov plugin), restarts
#                    it after crashes, records the guest's crash logs
#   afl-fuzz         drives vdevgen-shim; its UI is this terminal
#                    (AFL_NO_UI=1 for headless campaigns)
source "$(dirname "$0")/common.sh"

camp=${1:?campaign dir}
cfg="$camp/campaign.json"
[[ -f "$cfg" ]] || die "no $cfg"
jq() { python3 -c "import json,sys; print(json.load(open('$cfg'))$1)"; }

python3 "$VDEVGEN_ROOT/fuzz/manager.py" "$camp" >> "$camp/manager.log" 2>&1 &
mpid=$!
trap 'kill $mpid 2>/dev/null; wait $mpid 2>/dev/null' EXIT

log "booting the fuzz VM (TCG; this takes a while) — log: $camp/manager.log"
for _ in $(seq 1 "$(jq "['boot_timeout_s']")"); do
    kill -0 $mpid 2>/dev/null || { tail -20 "$camp/manager.log"; die "manager exited"; }
    grep -q '"vm": "ready"' "$camp/status.json" 2>/dev/null && break
    sleep 1
done
grep -q '"vm": "ready"' "$camp/status.json" 2>/dev/null || { tail -20 "$camp/manager.log"; die "VM did not become ready"; }
log "VM ready, starting afl-fuzz"

# map size: sized by prepare for the blocks in the coverage scope
export AFL_MAP_SIZE=$(jq ".get('afl_map_size', 65536)") VDEVGEN_MAP_SIZE=$(jq ".get('afl_map_size', 65536)") AFL_SKIP_CPUFREQ=1 AFL_NO_AFFINITY=1 \
       AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_FAST_CAL=1 \
       AFL_FORKSRV_INIT_TMOUT=60000 \
       AFL_DISABLE_TRIM=1      # trimming drops crashes it triggers; each exec is a slow VM round trip
export VDEVGEN_TIMEOUT_MS=$(jq "['timeout_ms']") \
       VDEVGEN_READY_TIMEOUT_S=$(jq "['boot_timeout_s']")
VDEVGEN_SHIM_LOG=$(jq ".get('shim_log', '')")      # diagnostics: one line per testcase
[[ -n "$VDEVGEN_SHIM_LOG" ]] && export VDEVGEN_SHIM_LOG
in="$camp/seeds"
[[ -d "$camp/out/default/queue" ]] && in=-          # resume
limit=()                                            # time limit: fuzzing seconds, 0 = until stopped
max_s=$(jq ".get('max_seconds', 0)")
if [[ "$max_s" -gt 0 ]]; then
    limit=(-V "$max_s")
    log "time limit: AFL stops after ${max_s}s of fuzzing"
fi
afl-fuzz -i "$in" -o "$camp/out" -t "$(jq "['afl_timeout_ms']")" -m none "${limit[@]}" \
    -- "$(jq "['shim']")" "$(jq "['ctl']")" && rc=0 || rc=$?
[[ "$max_s" -gt 0 ]] && log "afl-fuzz finished (time limit ${max_s}s; rc=$rc); results: $camp/out"
exit $rc
