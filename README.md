# vdevgen

Generate a **QEMU virtual device** for a given **Linux driver** with an LLM, so the driver can be
tested and fuzzed **without the real hardware**. The LLM reads the driver source (the driver is
the specification), writes a QEMU device model, and the harness builds QEMU, boots Linux with the
device, loads the driver and checks how far it gets. Failures are fed back to the LLM until the
driver probes, exposes its interface and receives data from the device.

Every generated device routes the data it gives the driver through a **fuzz-source API**, so the
same model later becomes a device-side fuzzing target.

## Pinned versions

[`config/versions.toml`](config/versions.toml) is the only place versions are set.

| Component | Version |
|---|---|
| QEMU | 11.1.4 |
| Linux | 6.18.66 (LTS) |
| Buildroot (initramfs) | 2025.02.20 (LTS) |
| Docker base image | `debian:trixie-slim` |

## Architecture

```
HOST (thin)                                   DOCKER  vdevgen/builder:2 (toolchains + AFL++)
──────────────────────────────────            ───────────────────────────────────────────
vdevgen TUI / CLI (Textual, Typer)            /vdevgen  repo, read-only (scripts, configs)
Pipeline: analyze → prompt → LLM ─┐           /work     sources + incremental build trees
          ↑                       │  docker   /runs     per-run artifacts
          └── feedback ← verify ←─┴── build QEMU (only the new device recompiles)
LLM backends:                                 build Linux + driver module (=m) / out-of-tree .ko
  • claude CLI  (host, logged in)             initrd = Buildroot rootfs + agent + modules
  • Ollama      (host GPU, :11434)            boot QEMU (KVM) → guest agent report
```

Claude Code runs only on the host, and Ollama is already a host service, so the LLM side stays
on the host. Every compile, boot and debug step runs in the builder container, as your own
uid, with `/dev/kvm` passed through.

## Setup

**Host requirements**

| What | Why |
|---|---|
| Linux x86_64, ~40 GB free disk, 16+ GB RAM | sources and build trees (`work/`, about 15 GB) plus runs (`runs/`) |
| Docker, your user in the `docker` group | every build, boot and fuzz step runs in the `vdevgen/builder:2` image |
| `/dev/kvm` readable and writable by you | fast VM boots in the generate loop (fuzzing uses TCG and works without it) |
| Python ≥ 3.12 | the host side: TUI, CLI, pipeline |
| An LLM: `claude` CLI logged in (`claude` once, interactively), and/or Ollama on `:11434` | the generating model |

**Install and build**

```bash
python3 -m venv venv               # once
source venv/bin/activate
pip install -r requirements.txt && pip install -e .
vdevgen setup                      # idempotent: skips what is done, resumes what is not
vdevgen status                     # ✓ per step
```

`vdevgen setup` runs these steps, all in Docker:

1. build the `vdevgen/builder:2` image (toolchains, AFL++);
2. download and unpack QEMU, Linux and Buildroot (`work/dl`, `work/src`);
3. build QEMU, the Linux kernel (x86_64) and the Buildroot initramfs (`work/build`);
4. index the kernel tree's drivers (the driver picker);
5. index the kernel image's code by source directory (fuzz coverage of
   subsystems; also redone automatically when the kernel is rebuilt).

The first setup takes about 15–25 minutes on a large machine. After that, builds are
incremental:

| What changes | Rebuild time |
|---|---|
| A generated device | 3–8 s |
| A driver's Kconfig | about 40 s |

`work/` and `runs/` are git-ignored; deleting `work/` and running `vdevgen setup`
recreates it.

**Tests**

```bash
pip install -r requirements-dev.txt
pytest -q tests                    # units + TUI smoke; the e2e tests need Docker and are env-gated
```

## Use

**TUI:** run `vdevgen` (or `vdevgen tui`).

1. **Driver.** Choose one of two sources:
   - *Linux kernel tree*: search the index of about 8,000 drivers by name, path or `CONFIG_`,
     and filter by bus.
   - *Custom driver project*: a folder with `Kbuild`/`Makefile` (`obj-m`), or a single `.c`
     file. It is built out-of-tree against the same kernel.
2. **LLM.**
   - *Claude Code CLI*: pick from the model list, or type any model name.
   - *Ollama*: the list is whatever `ollama list` returns.
   - Options:
     - all backends: iterations, target stage, source budget
     - Claude: effort
     - Ollama: `num_ctx`, temperature, think
3. **Analyze** shows what the harness extracted. **Start ▶** (F5) runs the loop, **Cancel**
   (F6) stops it. The stage table and the Log tab update live.
4. **Launch VM** (F7) boots the run's best device with a guest shell. **Runs…** (F8) picks
   any earlier run. The right side gets embedded terminal tabs:
   - **Console**: the guest serial shell. Try `lspci -k`, `ip link`, `dmesg`, `ls /dev`.
   - **GDB**: `gdb vmlinux` attached to QEMU's gdbstub, with the kernel's `lx-*` helpers.
   - **Monitor**: the QEMU monitor (`info qtree`, `info pci`, `info mtree`).

5. **Fuzz ⚡** (F9) fuzzes the selected run's driver through its device: a dialog picks the
   coverage scope (driver, modules, kernel subsystems), mode and snapshots, then AFL++'s
   screen opens in the **Fuzz** tab (see [Device-side fuzzing](#device-side-fuzzing)).
   Quitting the TUI stops the campaign; `vdevgen fuzz <run-id> --name N` resumes it.

   **Ctrl+]** moves focus from a terminal back to the TUI. **Ctrl+Q** quits.

**CLI** (headless, for benchmarks):

```bash
vdevgen drivers r6040                       # search the kernel tree
vdevgen analyze -m r6040                    # deterministic analysis
vdevgen models                              # models per backend
vdevgen run -m r6040 -b claude --model opus -n 6
vdevgen run -m r6040 -b ollama --model qwen3.8:27b-gpu -o num_ctx=65536 -o think=true
vdevgen run -p ~/src/mydriver -b claude --model sonnet   # custom driver
vdevgen runs                                # benchmark table
vdevgen launch <run-id>                     # guest shell in this terminal
vdevgen fuzz <run-id> --scope driver,net/core   # AFL++ campaign (options: see Device-side fuzzing)
vdevgen fuzz-status <run-id>                # campaigns, execs, crashes
```

## Stages (benchmark metric)

| Stage | Passes when |
|---|---|
| S1_COMPILE | the device compiles into QEMU 11.1.4 |
| S2_BOOT | QEMU starts with the device and the guest boots |
| S3_ENUM | the kernel enumerates the device with IDs from the driver's match table |
| S4_PROBE | the driver's `probe()` succeeds (device bound in sysfs), both at load and again after an unbind/bind (see coverage below); the feedback says which of the two failed |
| S5_IFACE | the driver's interface appears (net device, `/dev` node, hwmon, input, ...) |
| S6_DATA | data reaches user space *and* at least one PAYLOAD fuzz point was hit. Data checks exist for net, input, hwmon, iio, block, rtc, char/misc/tty and bluetooth (HCI packets captured by `hcidump` on a raw HCI socket). For other interfaces the run's target is lowered to S5 automatically |

Each run also records:

- **coverage**: driver functions that ran, out of the driver's traceable functions. It is
  measured with ftrace's function profiler in every context, including IRQ. A module's
  functions can only be filtered after it is loaded, so the agent loads the driver, unbinds the
  device (not measured), starts the profiler and binds again: probe, open and the data path are
  counted; `remove()` is not. `PREBOUND` lines record that the first, unmeasured probe bound.
- **kernel issues**: KASAN, oops, WARN, hangs.
- tokens, cost and time per iteration.

## Fair comparison between backends

Every backend gets the same system prompt, user prompt, source budget and feedback, and is
called **once per iteration with no tools**. The retry loop belongs to the pipeline. Claude
runs isolated:

- `--tools ""`
- `--safe-mode`
- `--strict-mcp-config`
- `--setting-sources ""`
- `--system-prompt` (ours replaces the default)

This keeps your own plugins, skills and CLAUDE.md out of the prompt. For Ollama, `num_ctx` is
always set explicitly. Prompt truncation and CPU offload are detected and recorded as warnings.

**Contamination:** if a driver's device already exists in QEMU (e1000, rtl8139, ...), the
model may recall it from training. Use such drivers only as positive controls.

## Prompt templates

All templates are Jinja2 files in [`prompts/`](prompts):

| File | Purpose |
|---|---|
| `system.md.j2` | role and rules |
| `generate.md.j2` | task, requirements, fuzz API, driver facts, driver source |
| `buses/<bus>.md.j2` | bus-specific part, with an upstream QEMU reference device |
| `feedback.md.j2` | the previous code plus the failed stage with its evidence: compiler errors, dmesg, which driver functions ran or didn't, interface counters, fuzz points hit |

## Fuzz-source API

[`qemu-support/include/hw/vdevgen/fuzz.h`](qemu-support/include/hw/vdevgen/fuzz.h) defines the
API. Generated devices call these for every value the driver can observe:

- `VDEV_FUZZ_REG(point, dflt, size)` and `vdev_fuzz_buf(point, VDEV_FUZZ_STRUCT, ...)` for
  protocol state (registers, flags, lengths)
- `VDEV_FUZZ_DATA` and `vdev_fuzz_buf(point, VDEV_FUZZ_PAYLOAD, ...)` for data content

Environment variables control it:

| Variable | Effect |
|---|---|
| (none set) | the device behaves normally |
| `VDEVGEN_FUZZ_INPUT=<file>` | bytes come from the fuzzer |
| `VDEVGEN_FUZZ_MODE=all` | structural points are fuzzed too (fully hostile device) |
| `VDEVGEN_FUZZ_TRACE=<file>` | records which points were hit (used for S6) and how many input bytes were consumed (`__input__ meta <consumed> <length>`) |
| `VDEVGEN_FUZZ_SHM=<file>` | AFL campaign: bytes come from the shared control block, one testcase at a time |
| `VDEVGEN_FUZZ_RECORD=<file>` | normal mode: write the bytes the points return (campaign seeds) |

Checked on the Opus `r6040` device: with a 256 KiB random input in `payload` mode the driver
receives the same 101 frames with fuzzed content (8,970 input bytes consumed, no crash). In
`all` mode the hostile status/ownership registers stop RX completely (0 packets): structural
fuzzing needs a smarter input or a mutator that respects the protocol. See
[Device-side fuzzing](#device-side-fuzzing) for the AFL++ loop.

## Device-side fuzzing

A run whose device reaches S6 (or at least binds) can be fuzzed: AFL++ mutates the
bytes the generated device hands to the driver, through the same fuzz points used
for S6. Nothing is driver specific.

```
 container (vdevgen/builder:2)
 ┌─────────┐ forkserver ┌──────────────┐  control block   ┌───────────────────────────┐
 │afl-fuzz │◄──────────►│ vdevgen-shim │◄────(/dev/shm)──►│ QEMU (TCG)                │
 └────▲────┘ persistent └──────────────┘   testcase,      │  generated device         │
      │                                    consumption     │   fuzz points ◄─ testcase │
      │ AFL bitmap (SysV shm)                              │  vdevgen-cov plugin       │
      └────────────────────────────────────────────────────┤   driver block edges      │
                  fuzz/manager.py: boots/restarts the VM,   └───────────────────────────┘
                  coverage tables + calibration, crashes
```

| Piece | Path | Role |
|---|---|---|
| control block | `qemu-support/include/hw/vdevgen/fuzz-ctl.h` | testcase, consumption counters, coverage window, VM state, AFL map id and size, coverage-table generation, dead-driver bits, snapshot/crash counters |
| fuzz runtime | `qemu-support/hw/vdevgen/vdevgen-fuzz.c` | `VDEVGEN_FUZZ_SHM`: points read the current testcase, the runtime opens/closes its coverage window (virtual time); `VDEVGEN_FUZZ_RECORD`: record seeds |
| snapshots | `qemu-support/hw/vdevgen/vdevgen-snap.c` | `VDEVGEN_FUZZ_SNAPSHOT`: every testcase starts from the same VM state (RAM, devices, the generated device, its timers); a guest crash is restored in place |
| coverage | `fuzz/plugin/vdevgen-cov.c` | TCG plugin; AFL edges between the static basic blocks of the in-scope modules (default: the driver module), in **every context**: hard IRQ, softirq, workqueues, threads |
| block leaders | `fuzz/leaders.py` | static basic-block leaders of every module in the campaign initrd (`objdump`), per section |
| target | `fuzz/shim/vdevgen-shim.c` | AFL++ persistent, shared-memory testcases, no instrumentation of its own |
| manager | `fuzz/manager.py` | boots the VM (`vdevgen.mode=fuzz`), writes the coverage tables, calibrates, detects crashes and dead drivers, restarts, `status.json` |
| host side | `src/vdevgen/fuzz/campaign.py` | builds the pieces, the campaign's QEMU binary and initrd, records seeds |

**Why not KCOV:** device data reaches a driver in hard-IRQ, softirq, IRQ-thread and
workqueue context. KCOV only records the task that enabled it (and `kcov_remote`
sites), so it sees almost none of that path. The TCG plugin sees all of it, at the
cost of TCG speed.

**Per testcase (the coverage window):** the shim writes the bytes and sets
`recording`. The window opens at the device's first fuzz-point read of the testcase
and closes `window_ms` (default 20) of **guest virtual time** after its last read
that consumed bytes; the fuzz runtime closes it with a `QEMU_CLOCK_VIRTUAL` timer
and the plugin records edges only inside it. The fuzz VM runs with
`-icount shift=2,sleep=off`, so virtual time is executed instructions: what lands in
the window does not depend on host load, and idle time is skipped instead of waited
out. `timeout_ms` (host) is only a fallback for a device that never reads the
testcase.

Why: an earlier host-time rule ("30 ms after the last byte") gave AFL stability of
0.3% on r6040. The diagnostics below showed the same input yielding 0–208 driver
blocks: on a loaded host the vCPU stalls mid-NAPI, and the generated device delivers
frames from its own timer while the driver masks interrupts, so one testcase's
processing spilled into the next window. A guest-idle rule failed for the same
reason. A fixed 20 ms virtual window fixed that but closed before the device's next
RX tick (50 ms), cutting 99% of inputs to one frame; the window therefore stays open
while input remains, until the device goes `starve_ms` (200) without reading.
Measured with the defaults (5 min of AFL each, loaded host): r6040 63 execs/s,
stability 51% (was 0.3%), no input cut short; btintel_pcie 5.5 execs/s, 9%.

**Coverage tables (what counts as a block).** A translation block's start address
is not a stable block id: under `-icount` TCG cuts a block where the instruction
budget runs out, and the remainder then runs as a one-off block at a mid-block
address (AFL saw "new coverage" that never reproduced: ~half of btintel_pcie's finds
were such cuts). The plugin therefore counts blocks only at **static leaders** —
function entries, direct branch targets and the instruction after every branch,
call, return or trap, computed by `fuzz/leaders.py` from the module binaries at
prepare time — with one callback per leader *instruction*, so a block is counted
each time execution passes its leader wherever TCG happened to cut its translation
blocks (a leader reached by fallthrough sits inside a translation block in one run
and starts one in the next, depending on host-side events such as vCPU kicks);
other instructions return at once. The guest agent prints every module section's load address
(`VDEVGEN:MODSEC`) before FUZZ-READY; the manager turns leader offsets into
addresses (`blocks.bin`) and bumps `tables_gen`, and the plugin reloads.

**Snapshots: every testcase starts from the same state** (default; `--no-snapshot`
for the persistent VM). Without them, state the driver and device carry from one
testcase to the next (ring positions, driver sub-states, a driver left dead)
changes what the same input does; masking cannot remove that, and the measured
stability then depends on the driver (r6040 100%, btintel_pcie 12%). QEMU instead
saves the VM when the first testcase is posted and the guest idles (all vCPUs
halted; a guest that does not idle within ~2 s is saved anyway, with a warning in
`vm.log`) and restores it before every testcase, so stability is a property of the
fuzzer, not of the target. Nothing here is driver or bus specific:

- guest RAM: pages dirtied since the snapshot (migration dirty log) are copied
  back and their translated code invalidated; small RAM blocks (firmware blobs the
  machine reset regenerates, e.g. the ACPI tables) are copied whole;
- devices: a machine reset, then the saved device state of every device
  (`qemu_save_device_state`, the same as for migration);
- the generated device, which has no `VMState`: its instance bytes beyond the QOM
  parent (`[parent size, instance size)`, skipping embedded QOM children and
  timers), its bus parent's state (PCI config space + MSI-X, USB, I2C, SSI, through
  the vmstates QEMU exports for them; SysBus/ISA parents hold only wiring set at
  realize) and the deadlines of its timers. `fuzz.h` wraps `type_register_static`
  and `timer_new_*`/`timer_init_*`, so generated code needs no changes;
- vCPU and clocks: part of the device state; the TLB is flushed.

When the coverage window closes the guest runs on for a settle time
(`VDEVGEN_FUZZ_SETTLE_MS`, default 200 ms of virtual time; cheap when the guest
idles), then the testcase is done and the VM is paused, so nothing runs between
testcases. Without it, a KASAN report and panic (~65 ms of guest time on r6040)
were cut off by the next restore and the crash went unseen: the plugin stops
recording at the window's end (`closed_seq`), the shim moves on only at
`done_seq`. `VDEVGEN_SNAP_VERIFY=1` compares all RAM with the snapshot after every
restore and prints differing pages (development check: 0 after the fixes above).
A guest crash (`-action shutdown=pause`) is detected by QEMU: it saves the
testcase (`last-crash.bin.N`), prints `VDEVGEN:SNAP-CRASH n=N` after the guest's
crash output (the manager splits the console log there, so every crash gets
exactly its own lines), the shim aborts the testcase (AFL saves it) and the next
testcase starts from the restored state: no reboot. `vm-crashes/` keeps the first
20 records of each crash title in full and counts the rest (`index.json`). Dead-driver detection is off
(a restore revives the driver).

Limits. Validated on PCI only (r6040, btintel_pcie, the planted myr6040: every
generated device so far is PCI); the USB/I2C/SSI parent restore is built in but
untested. The restore covers the device *instance*: static variables and heap
memory behind pointers (`g_malloc`, `Fifo8` buffers) keep what the previous
testcase left. No generated device so far has either; `prepare` checks the source
and warns (`snapshot_warnings` in campaign.json) when one does.

**Scope: which code AFL gets feedback from** (`--scope`, or the dialog the TUI
shows before a campaign). The driver hands the device's data on to kernel
subsystems (network stack, Bluetooth core, mac80211, a file system …); bugs there
count as much as in the driver, so any subsystem can be covered, whether it is
built into the kernel image or a module. A scope is a comma-separated mix of:

| item | covers |
|---|---|
| `driver` (default) | the run's driver module |
| `modules` | every module loaded in the fuzz guest |
| a module name | that module (`btintel`, `bluetooth`, …) |
| a kernel source directory | its code built into the kernel image **and** every loaded module built from it; subdirectories included (`net` = all of `net/`) |

e.g. `--scope driver,net/core,net/ipv4` (an Ethernet driver and the stack above
it) or `--scope driver,net/mac80211,net/wireless` (Wi-Fi). `vdevgen fuzz-scopes
[filter]` lists every directory with its built-in function count and modules.
How: `fuzz/kindex.py` indexes the kernel image once per kernel build (~2 min,
cached in the kernel build directory): every function with its source directory
from the DWARF line table, and the static block starts of all of `.text`. The
fuzz VM boots with `nokaslr`, so built-in code runs at its link addresses; the
plugin puts a callback on the block starts of the selected functions only
(modules: as before, at their load addresses). Checks: prepare compares the
SHA-1 of the campaign kernel's `.text` with the index (a run made with an older
kernel build is refused: replay it with the current kernel, or limit the scope
to modules), and the guest reports `_stext`. The AFL map grows with the scope
(4× the block count, power of two, 64 KiB – 16 MiB). Functions the compiler
placed out of line from a header are under `include/…`. Wider scope used to cost
stability (core code does input-independent work); with snapshots that work is
the same in every run, and calibration masks what still varies.
`--no-counts` records edge presence only.

Measured (snapshots, 5–10 min of AFL each, busy shared host so execs/s vary ±2×):

| campaign | scope | blocks | edges found | stability | execs/s |
|---|---|---|---|---|---|
| planted myr6040 | driver | 1,709 | 152–163 | 100% | 26.5 |
| planted myr6040 | driver + `net/core` (built in, 1,785 functions) | 139,773 | 975–1,110 | 100%, nothing masked | 24.5–37 |
| btintel_pcie | driver | 3,802 | 536 | 100% | 14 |
| btintel_pcie | driver + `net/bluetooth` (the `bluetooth` module) | 108,028 | 1,832 | 100% (476 blocks masked by calibration) | 6.1 (host load 70 on 48 cores) |

The planted bug was found with the wider scope too. The AFL map size matters:
the shim reports the campaign's size in the forkserver handshake (an
uninstrumented AFL target would otherwise report 64 KiB and 140k blocks would
collide); run side by side, the 1 MiB map was not slower than 64 KiB.

**Calibration.** After the tables are loaded, and before AFL runs, the manager
runs the seeds and the newest AFL queue entries 6× each (`--calib-runs`) and masks
what is not a function of the input: blocks that come and go are removed from
`blocks.bin`; edges that come and go are dropped, edges whose hit-count class
varies are recorded as present only (`edges.bin`). Masks are stored per module
offset (`calib-mask.json`), survive restarts and only grow; every 8 new queue
entries the manager pauses the shim and calibrates them in place. A calibration
input that kills the VM is recorded as a `[calibration]` crash and never retried.
`fuzz-status` shows how much is masked: report stability **together with** that.

**Quiet guest.** With the exercise loop off (net/can), the agent disables IPv6,
flushes the addresses and turns ARP/multicast off on the driver's interfaces, so
nothing in the guest transmits by itself during a testcase.

**Dead drivers.** The shim keeps the last 32 testcases as bits: the device did not
read it / no in-scope block ran. When 28 of 32 are set (`--stuck`), the manager
restarts the VM (the guest log is kept under `vm-restarts/`); 5 such restarts in a
row, each within 320 testcases of boot, end the campaign with an error.
`--restart-every N` adds a periodic restart. Not used in snapshot mode.

**Measured** (4–10 min of AFL after a 2.5–4 min boot, loaded host; before → now):

| | stability | execs/s | notes |
|---|---|---|---|
| r6040, module-area coverage, no calibration (before) | 50.7% | 63 | guest TX + PHY poll + TB cuts |
| r6040, leaders + driver scope + quiet guest | 85.0% | 59 | no masking: remaining = PHY poll |
| r6040, defaults (+ calibration) | **100%** | 75 | 17 of 1655 blocks masked: all `r6040_phy_read`/`r6040_mdiobus_read` (1 s phylib poll), 3 edges flat |
| btintel_pcie, before | 9.1% | 5.5 | |
| btintel_pcie, persistent VM | 11.9% | 1.9 | 26 blocks and 190 edges masked (of 362 edges found); 2 dead-driver restarts |
| **snapshots (default)**: r6040 | **100%** | 27.7 | nothing masked (calibration: 0 of 12 inputs varied) |
| `--no-snapshot`: r6040 (current plugin) | 100% | 82 | 20 blocks, 3 edges masked by calibration |
| **snapshots**: btintel_pcie | **100%** | 14.0 | nothing masked, 536 edges (was 362), no restarts |
| **snapshots**: planted myr6040 | **100%** | 26.5 | ~8 guest crashes/s for 9 min, all restored in place, 0 reboots |

The persistent-VM numbers depended on the driver: state carried from one testcase
to the next (btintel_pcie: one input gave 926, 851, 769, 851, 769, 851, 763, 926
blocks over its calibration runs as the RX ring position cycled; drivers left
dead) changes what the same input does, and masking cannot remove that. With
snapshots every testcase starts from the same state and stability is 100% with
nothing masked on all three. `VDEVGEN_SNAP_VERIFY=1` runs (r6040: 4000 restores,
btintel_pcie: 2000) found no RAM page and no device state differing from the
snapshot after any restore.

Cost: a restore takes 3.5–6 ms (reset ~1 ms, dirty RAM ~1.5–2 ms, devices ~1 ms);
r6040 runs at 27.7 execs/s against 82 in the persistent VM (the rest of the
difference is not broken down). btintel_pcie runs 7× faster than before (no dead
drivers, no reboots), but its guest never idles (bluetooth exercise loop), so the
200 ms settle time is executed in full: 28 execs/s without it (sharing the host
with another campaign), 14 with it (alone). The
settle time is a trade between speed and not missing slow crash reports; lower it
with `VDEVGEN_FUZZ_SETTLE_MS` only if crash reports are short.

**Background exercise loop:** the agent keeps the driver's interfaces busy while
fuzzing (`--exercise/--no-exercise`). Default: off for `net`/`can` (the device
pushes RX itself; with the loop r6040 drops from 63 to 2.4 execs/s and from 51% to
30% stability), on otherwise (the device typically answers host requests).

**Diagnostics:** `fuzz/stability.py <campaign>` runs inputs N times against the
fuzz VM (playing the AFL side) and reports per-input and cumulative stability under
several coverage definitions, checks the shm map against the plugin's block trace,
and names the functions behind unstable blocks. `fuzz/afl_diag.py <campaign>` does
the same for a real AFL campaign run with the plugin's `trace=` option and the
shim's log (`"shim_log"` in campaign.json): it groups AFL's calibration runs by
input and shows what differed.

**Crashes:** the fuzz VM runs with `oops=panic panic_on_warn=1 kasan.fault=panic
softlockup_panic=1 hung_task_panic=1 -no-reboot`. With snapshots (default) a kernel
bug is restored in place (see above); with `--no-snapshot` it ends QEMU and the
manager boots a new VM. Either way the manager saves
`vm-crashes/NNNN/{serial.log,testcase.bin,info.json}` and the shim aborts the
testcase so AFL stores it under `out/default/crashes/`.
A QEMU crash (signal) is labelled as a device-model/host bug, not a kernel bug. A crash before
the agent reported FUZZ-READY is titled `[boot] …`: no testcase was running, so it is
not a finding. `[calibration] …` = a seed or queue entry crashed it while the manager
calibrated: a finding (the input is in `testcase.bin`); with snapshots this is decided
by the crashed testcase's sequence number (the manager's own runs), not by timing. `vm-crashes/` is the authoritative list (AFL's `fuzzer_stats` lags;
trimming is disabled because AFL drops crashes found while trimming).

Validated on a planted bug (`drivers/custom/myr6040`: a 1-byte heap overflow when an
RX frame's first payload byte is `0xff`): found ~2 minutes into fuzzing, reported by
KASAN as `slab-out-of-bounds in r6040_poll … by task swapper/0/0` (softirq: invisible
to stock KCOV), saved by the manager and by AFL (`out/default/crashes/id:000000,sig:06`).
Re-validated with the coverage tables and calibration (defaults): 3 KASAN hits in
5 min of fuzzing (one while calibrating a queue entry), AFL stability 100%.
A shallow bug like this one fires again every minute or so; in the persistent VM
each hit cost a TCG reboot (~2.5 min) and throughput fell to 0.4 execs/s. With
snapshots (default): first AFL crash 1.8 s into fuzzing, ~8 hits per second for 9
minutes at 26.5 execs/s, each restored in place (no reboot), every record titled with its
own KASAN report, AFL stability 100%.

**Seeds:** one normal boot with `VDEVGEN_FUZZ_RECORD` writes the bytes the fuzz
points returned, in order; replayed as fuzz input they reproduce normal operation.

**Run it:** TUI: select a run, press **Fuzz ⚡ (F9)**: a dialog asks for the
coverage scope (driver module, all modules, any kernel source directories, with a
filter), the fuzz mode, snapshots and the exercise loop; AFL++'s UI then opens in
the Fuzz tab. CLI:

```bash
vdevgen fuzz <run-id> [--name N] [--mode payload|all] [--window-ms 20] [--exercise/--no-exercise]
             [--scope driver,modules,<module>,<kernel dir>...] [--counts/--no-counts] [--calib-runs 6]
             [--exclude func1,func2] [--stuck 28] [--restart-every 0]
             [--snapshot/--no-snapshot] [--headless]
vdevgen fuzz <run-id> --name N        # resume an existing campaign
vdevgen fuzz-status <run-id> [N]
vdevgen fuzz-scopes [filter]          # kernel source directories a scope can name
```

Results: `runs/<run>/fuzz/<name>/` (`out/` is AFL's output directory).

## Source tree

```
config/            versions.toml, defaults.toml, kernel/*.config, buildroot/*.config
docker/            builder/Dockerfile, scripts/*.sh (fetch, qemu-build, kernel-build,
                   module-build, rootfs-build, mkinitrd)
qemu-support/      overlay copied into the QEMU tree: hw/vdevgen (fuzz API, gen/ slot)
rootfs/agent/init  guest agent (PID 1): load driver, find bound device + interfaces,
                   exercise them, ftrace profile, report "VDEVGEN:" lines
prompts/           Jinja2 prompt templates
src/vdevgen/
  config.py        paths + settings          dockerenv.py   docker-py wrapper
  analysis/        driver source, tree-sitter parsing, facts, kernel driver index
  buses/           bus plugins (pci implemented; usb/i2c/spi/platform detect+analyse)
  llm/             backend interface, claude_cli, ollama, replay (re-verify a saved answer / .c)
  build/           QEMU tree, kernel tree / modules / initrd, setup
  run/             QEMU command lines, guest report parser
  pipeline/        runner (the loop), stages, prompting, code extraction, records
  session/         interactive VM sessions (console, gdb, monitor)
  bench/           run summaries
  tui/             Textual app, screens, embedded terminal widget (pyte + a stdlib pty)
  fuzz/            device-side fuzzing campaigns (host side)
fuzz/              plugin/ (TCG coverage), shim/ (AFL target), manager.py (in-container VM manager)
tests/             pytest: units, terminal widget, TUI smoke, e2e (env-gated), fixtures/
work/              (gitignored) sources and build trees
runs/              (gitignored) run artifacts: runs/<id>/{run.json, iter-NN/, best/}
```

## Extending

- **A new bus:** add a `BusPlugin` in `src/vdevgen/buses/` that implements:
  - detection and match-table extraction
  - reference device(s)
  - `device_args` (how it attaches)
  - `enumerated` (the S3 check)

  Then add `prompts/buses/<bus>.md.j2` and register the plugin in `buses/registry.py`.
- **A new LLM backend:** subclass `LLMBackend` in `src/vdevgen/llm/` and register it in
  `llm/registry.py`.
- **Different versions:** edit `config/versions.toml`, then run `vdevgen setup`.
- **Re-verify a saved device** (e.g. after changing the kernel or the agent), without tokens:
  `vdevgen run -m r6040 -b replay --model runs/<id>/best/device.c -n 1`.

## Status

- **Verified by running it**
  - PCI end to end on x86_64 (q35, KVM), in-tree and custom (out-of-tree) drivers
  - harness without any LLM: positive control `8139cp` on QEMU's `rtl8139` (all stages),
    a self-test device through the generated-device slot
  - scorer on failures (replay backend): wrong device ID -> S3, no RX -> S6, 8139too on a C+
    chip -> S4 with the driver's own message, empty answer, re-bind failure (unit test)
  - TUI: Start -> stage table -> S6 (e2e test); embedded console, monitor and GDB (e2e test);
    Tab goes to the shell, Ctrl+] releases focus; Cancel/quit during a run stops the claude
    process group and the run's containers; Launch replaces a leftover VM container
  - fuzz input mode on a generated device (see Fuzz-source API)
- **LLM results so far (r6040, one run each, not a benchmark yet)**
  - `claude:opus`: S6 on iteration 1 (101 RX frames, 75% function coverage, $0.48, 3.5 min)
  - `ollama:qwen3.8:27b-gpu`: best S5 (compiles, binds, `eth0` appears, no RX data) in 4
    iterations; two answers were empty (thinking stuck in a repetition loop). Prompts differ
    slightly from the Opus run: the `hw/pci/pci_device.h` note and the loop/cut-off hints were
    added after it.
- **Next**
  - USB (qemu-xhci), I2C (i801 SMBus), and platform/SPI on arm64 `virt` with generated
    device-tree nodes
  - the arm64 kernel and rootfs
  - a Debian image for syzkaller
- **Known issues**
  - GDB loads the shared tree's `vmlinux`; for a run made before a kernel rebuild it may not
    match that run's `bzImage`
  - the coverage re-probe adds about 15 s to each verify boot
