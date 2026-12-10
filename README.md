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
     file. A copy is built out-of-tree against the run's kernel:
     - first with Kbuild (`make -C <kernel build> M=<copy> modules`: the Makefile's
       `obj-m` part);
     - if that fails, with the project's own Makefile (default target). `KERNEL_SRC`, `KSRC`,
       `KDIR`, `KERNELDIR` and similar variables point at the kernel source; `O=` points at
       the build. This makes flags the Makefile adds there (such as `-I$(KERNEL_SRC)/...`)
       take effect.

     Every `.ko` it builds goes into the run's initrd (`/lib/modules/<rel>/extra`, then
     `depmod`), and a module with the same name as an in-tree one replaces it. The agent loads
     it with `modprobe` for every check, console and fuzz campaign of the run. A source
     change needs a new run.
   - *Kernel source* (optional, custom drivers only; CLI `--kernel-src`/`-k`): the driver's
     own Linux tree, such as another version or a vendor kernel. vdevgen never writes to
     that tree:
     - it copies the tree to `work/src/linux-custom/<name>-<version>-<hash>` and cleans the
       copy;
     - it builds the copy out-of-tree in `work/build/linux-custom/…`, starting from the
       tree's own `.config` plus the vdevgen fragments (ftrace, debug info, the host
       controllers), in two flavors (see *Two kernels* below);
     - the run boots the generation kernel, and its consoles and GDB use it too; fuzz
       campaigns (including built-in kernel scope) use the fuzz kernel of the same tree.

     The guest's user space (busybox, glibc, pciutils) is built for current Linux. If the
     tree gives syscall numbers of current Linux to syscalls of its own (vendor hooks; the
     PS4 tree uses 436-439, which are `close_range` … `faccessat2` today), glibc would call
     those hooks by accident. vdevgen compares the tree's syscall table with current Linux
     and runs the guest's user space under a seccomp filter (`rootfs/agent/enosys.c`) that
     returns ENOSYS for those numbers. glibc then falls back to the older calls, as on any
     older kernel, and the kernel and its syscalls stay unchanged. The run log lists the
     numbers, and the guest reports `VDEVGEN:ENOSYS`.

     The first build takes a while; later runs are incremental. If the tree changes, the
     next run picks it up, and if its `.config` changes, the build config is regenerated.
     Validated: Linux 5.4.213 builds with the builder's GCC 14, and `btsdio` reaches S6
     and fuzzes on it.
   - *Prebuilt `.ko`*: used only when the driver does not build and the project already has
     a `.ko` whose vermagic matches the run kernel's release, with a warning. A matching
     vermagic does not make a module safe to load: vdevgen's kernel config changes structure
     layouts, and a prebuilt module's code has no KASAN checks. Fixing the build is the
     better path. A `.ko` for another kernel is never loaded; the error names its vermagic
     and suggests `--kernel-src`.
   - *Firmware*: a driver that loads firmware (`request_firmware`, `MODULE_FIRMWARE`) gets
     the files in the guest's `/lib/firmware`:
     - the file names the driver's source mentions are looked for next to a custom driver
       project (the project and its parent folder, a bounded search). The folder where a
       file is found is installed whole, because drivers often pick the name at run time
       (chip revision). Turn the search off with `--no-firmware-search`;
     - `--firmware DIR` (repeatable; TUI: the firmware field, also in benchmark mode) installs
       a folder as it is.

     `vdevgen analyze` lists what will be installed and from where, and warns about names
     that were not found.

     *Placeholder firmware* (on by default; TUI: Options → Placeholder firmware;
     `--no-placeholder-firmware`): a file the driver names that is found nowhere is
     installed as a 64 KiB zero-filled placeholder under that name, so
     `request_firmware()` succeeds and the driver goes on to upload it to the generated
     device, which accepts any content. Names the driver builds at run time are added
     between iterations from the guest's `Direct firmware load for X failed` lines (an
     extra cpio archive appended to the initrd; the fuzz campaign's initrd gets them from
     `<run>/firmware`). Real files always win. The run summary, the TUI result line and
     the benchmark report (section *Placeholder firmware*) say which drivers ran with
     placeholders. A driver that checks the content (header, checksum, size) can still
     reject one: when two different devices fail the same way and the driver logs a
     firmware problem, the run stops with status `blocked` (in a benchmark: not
     eligible), and the real files are needed (`--firmware DIR`). With placeholders off,
     a missing file the device can't work around stops the run the same way. In a
     benchmark this means drivers that used to stop early as not eligible now run their
     iterations (and spend tokens) with placeholders; turn the switch off to keep the old
     behaviour.
   - *Benchmark: many drivers*: tick any number of kernel-tree drivers (search, bus and class
     filter; the selection survives them; **Select shown**, **Clear all**).
     - **Class** lists the bus's device classes with their driver counts: input, net, video,
       dvb, storage, hid, sound, hwmon, ..., or *other* for drivers that register none of them.
       A driver's classes come from the interfaces its source registers
       (`input_register_device`, `register_netdev`, `video_register_device`, ...).
     - **skip in QEMU** (on by default) leaves out drivers whose device QEMU already emulates,
       e.g. e1000, rtl8139, usb-storage, usbhid, the xHCI/EHCI controllers, tmp105-type sensors.
       The model may recall QEMU's real device. Lists mark these drivers `[in QEMU: <file>]`.
       The match compares the driver's ID table with the IDs, classes, type names and
       device-tree compatibles in QEMU's source, so it's a heuristic: the mark names the QEMU
       file, so you can check it.

     **Random** with a number N
     selects N random drivers among those the list shows (the current search, bus and class); picks
     made under another filter stay, so a sample per bus is: bus *i2c*, N, **Random**, then
     *pci*, **Random**, and so on. Pressing it again draws that filter's sample anew. Optionally from another
     kernel source tree (**Load tree** lists its drivers), or pick a folder whose subfolders
     are driver projects. **Start ▶** then runs the benchmark with the LLM settings below; the
     **Benchmark** tab shows progress per driver and the final report, and lists earlier
     benchmarks (**Resume** continues an interrupted one). See [Benchmark](#benchmark).
   - *Output* (optional): a folder (typed, or **Browse…**) for everything new: each run gets
     its own folder in it (with its fuzz campaigns and fuzz kernel), benchmarks go to
     `<folder>/benchmarks`. Empty: `runs/` and `benchmarks/` of the project. **Runs…** and the
     Benchmark tab list the current folder only; the field is not remembered, so enter it again
     after a restart to resume a benchmark there. The CLI takes the same folder from the
     environment: `VDEVGEN_RUNS=<folder> VDEVGEN_BENCHMARKS=<folder>/benchmarks vdevgen …`.
     It can't contain the project or `work/` (kernel builds stay in `work/`).
2. **LLM.**
   - *Claude Code CLI*: pick from the model list, or type any model name.
   - *Ollama*: the list is whatever `ollama list` returns.
   - Options:
     - all backends: iterations, target stage, source budget
     - Claude: effort
     - Ollama: `num_ctx`, temperature, **thinking**, and **Resume cut-off** (on by default).
       Thinking lists what the chosen model supports, as Ollama reports it (`/api/show`): on/off,
       or the model's own levels. Qwen4 has off, low, medium, high (its default), xhigh and max.
       Thinking counts against `num_predict`. On the command line: `-o think=medium`.
       Resume cut-off: some
       models stop their output at a random point with an ordinary "stop", mid-sentence or
       mid-code. qwen3.8 27B does this in a third to a half of its answers, with its MTP
       draft on or off. The answer is then empty, or its code ends half-written.
       - With the switch on, the output so far goes back to the model and generation goes on
         from where it stopped. A cut in the code continues the code. A cut in the thinking
         gets the answer written from the reasoning already done, with thinking off.
       - It resumes at most `max_resumes` (3) times per answer, within `num_predict` and the
         context.
       - At a cut the model often stops again right away; at the cut spot it gives its end
         token 25–70% probability. Such a try is retried at once, alternately from the spot
         and from the start of its line, up to 12 times. Each try takes under a second (the
         prompt is cached) and doesn't count as a resume.
       - Code that is complete but only lacks its closing ``` isn't treated as a cut.
       - The benchmark report counts the cuts: the Effort table has the totals, and the Drivers
         table and CSV show them per driver ("LLM cut-offs": `2`, or `2 (1 lost)`). Each cut is
         listed in the driver's run log.
       - The run log shows `LLM warning: the model stopped by itself … resumed`, and `llm.json`
         lists the resumes. CLI: `-o resume=false` switches it off.
3. **Analyze** shows what the harness extracted. **Start ▶** (F5) runs the loop, **Cancel**
   (F6) stops it. The stage table and the Log tab update live.
4. **Launch VM** (F7) boots the run's best device with a guest shell. **Runs…** (F8) picks
   any earlier run. The right side gets embedded terminal tabs:
   - **Console**: the guest serial shell. Try `lspci -k`, `ip link`, `dmesg`, `ls /dev`.
   - **GDB**: `gdb vmlinux` attached to QEMU's gdbstub, with the kernel's `lx-*` helpers.
   - **Monitor**: the QEMU monitor (`info qtree`, `info pci`, `info mtree`).

5. **Fuzz ⚡** (F9) fuzzes the selected run's driver through its device: a dialog picks the
   coverage scope (driver, modules, kernel subsystems), mode, snapshots and a time limit
   (empty = until stopped), then AFL++'s screen opens in the **Fuzz** tab (see [Device-side fuzzing](#device-side-fuzzing)).
   Quitting the TUI stops the campaign; `vdevgen fuzz <run-id> --name N` resumes it.

   **Ctrl+]** moves focus from a terminal back to the TUI. **Ctrl+Q** quits.

**CLI** (headless, for benchmarks):

```bash
vdevgen drivers r6040                       # search the kernel tree
vdevgen analyze -m r6040                    # deterministic analysis
vdevgen models                              # models per backend
vdevgen run -m r6040 -b claude --model opus -n 6
vdevgen run -m r6040 -b ollama --model qwen3.8:27b-gpu -o num_ctx=65536 -o think=true
vdevgen run -m r6040 -b ollama --model qwen4:35b-a3b-gpu -o num_ctx=98304 -o think=medium
vdevgen run -p ~/src/mydriver -b claude --model sonnet   # custom driver
vdevgen run -p ~/src/mydriver -k ~/src/vendor-linux -b claude --model sonnet   # ... with its own kernel tree
vdevgen run -p ~/src/mydriver -F ~/src/mydriver-fw -b claude --model sonnet  # ... with a firmware folder
vdevgen runs                                # table of single runs
vdevgen bench run -m lm75 -m btusb -m r6040 -b claude --model opus    # benchmark (see Benchmark)
vdevgen bench run --dir ~/drivers -k ~/src/vendor-linux -b claude --model opus
vdevgen bench list / resume <name> / report <name>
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
| S6_DATA | data reaches user space *and* at least one PAYLOAD fuzz point was hit. Data checks exist for net, input, hwmon, iio, block, rtc, char/misc, tty (raw mode, see USB), comedi (`vdevgen-comedi` reads every digital input, analog input, counter and memory subdevice with the `COMEDI_INSN` ioctl, as comedi programs do; a plain `read()` returns data only during an asynchronous command) and bluetooth (HCI packets captured by `hcidump` on a raw HCI socket). The agent finds interfaces up to 8 levels below the bound device: a UART's `ttyS*` sits under its serial-port devices, a disk under the storage controller's port, host and target. For other interfaces the run's target is lowered to S5 automatically |

If QEMU itself dies at S2 (a crash in the generated device, often in a handler the guest's
driver triggers during boot), vdevgen re-runs that boot once under gdb. The model then gets
the signal, the backtrace and its own source lines at the crashing frame, instead of an empty
console (`iter-NN/qemu-crash.txt`).

The prompt's driver-source budget is an estimate (~3.5 characters per token). Dense source
such as register tables can need twice as many tokens. When a backend reports the real prompt
size and it leaves less than a third of `num_ctx` for the answer, the next iterations re-trim
the source with the measured ratio (logged as "driver source trimmed").

Each run also records:

- **coverage**: driver functions that ran, out of the driver's traceable functions. It is
  measured with ftrace's function profiler in every context, including IRQ. Before loading the
  driver, the agent writes a `:mod:<module>` filter. The kernel keeps it (4.13 and later) and
  applies it when the module loads, so probe, open and the data path are counted from the
  first load. The driver is never unbound, so its `remove()` never runs: a buggy `remove()`
  is not the device's problem. On kernels without pending module filters, profiling starts
  after the load, and probe is not counted.
- **kernel issues**: oops, WARN, hangs.
- tokens, cost and time per iteration.

**Two kernels.** Each kernel tree is built twice, from the same source:

| Kernel | Used by | Config | Build dir |
|---|---|---|---|
| generation | the device generation loop, Launch VM, GDB | `common` + arch + `gen.config`: no bug detectors (KASAN, KCOV, KCSAN, KFENCE, UBSAN, atomic-sleep checks off, even if the tree's own `.config` enables them) | `<build>-gen` |
| fuzz | fuzz campaigns | `common` + arch + `fuzz.config`: KASAN, KCOV, atomic-sleep checks | `<build>` |

Device generation only checks that the device works. A driver's own bugs are the fuzz
campaign's findings and must not fail the device. In generation, only a guest that cannot
go on fails an iteration: an oops, a NULL dereference, a panic, a lockup or a VM timeout.
Other kernel messages (WARN, UBSAN) are still logged, and given to the LLM as hints.

When a campaign is prepared, vdevgen builds the fuzz kernel with the driver: the same
`CONFIG_…=m`, or the custom project rebuilt against it. It writes it to `<run>/fuzz-kernel/`
with its own initrd (modules, firmware, syscall filter). A module built for the generation
kernel is never loaded into the KASAN kernel. Runs made before the split were generated on
the fuzz kernel; their campaigns use the run's kernel as before.

The first run on a tree builds its generation kernel, and the first campaign builds its fuzz
kernel. Each takes several minutes; later builds are incremental.

## Benchmark

How many drivers of a set get a working generated device, with one LLM configuration. Each
driver gets one normal run (generate, compile into QEMU, boot, verify: the stages above; no
fuzzing). A driver counts as **working** when its run reaches the target stage: S6_DATA by
default, or S5_IFACE for drivers whose interface has no data check (as in single runs).

**Live view (local LLM).** With the Ollama backend, the Benchmark tab shows a live panel
under the summary while the benchmark runs:
- the driver (i/N) and iteration, and the phase: reading the prompt, thinking, answering;
- elapsed time, time to the first token, prompt size against the context;
- tokens generated (thinking / answer), tok/s now (last 5 s) and average;
- a bar for the output limit (`num_predict`), red near the limit;
- a repetition-loop warning while it happens;
- the model's share on the GPU (`ollama ps`), and, for a local Ollama, GPU load, VRAM and
  power (`nvidia-smi`, every 3 s);
- running totals for the benchmark: tokens in/out, LLM time, average tok/s.

Each driver's row shows what it is doing (LLM 2/8, compiling, booting, verifying).
Claude benchmarks don't show the panel.

```bash
# kernel-tree drivers: by name, from a file, or every driver matching a search / bus
vdevgen bench run -m lm75 -m btusb -m 8139too -b claude --model opus -n 6
vdevgen bench run --modules-file mydrivers.txt -b ollama --model qwen3.8:27b-gpu -o num_ctx=65536
vdevgen bench run --all --bus usb --search bluetooth --limit 20 -b claude --model sonnet
vdevgen bench run -m btsdio -k ~/src/vendor-linux ...      # the module from another kernel tree
# a folder whose subfolders (and .c files) are driver projects, optionally with their kernel tree
vdevgen bench run --dir ~/drivers -k ~/src/vendor-linux -b claude --model opus
vdevgen bench run ... --dry-run          # list the drivers only
vdevgen bench resume <name>              # after Ctrl+C / a crash: the drivers not finished
vdevgen bench report <name> [--show]     # rewrite report.md / results.csv
vdevgen bench list
```

The LLM options are exactly those of `vdevgen run` (`-b`, `--model`, `-o key=value`, `-n`,
`--target`, `--budget`), and the TUI's benchmark mode uses the same LLM panel as a single run.
Every driver ends as one of:

| Outcome | Meaning |
|---|---|
| working | reached the target stage |
| failed | the LLM used its iterations without reaching it |
| not eligible | stopped before any LLM call: no supported bus, a device the bus cannot attach (e.g. an MFD child), a module that does not build on the architecture, a subfolder that is not a driver project |
| error | infrastructure failure (a build tree, docker, the LLM backend) |
| cancelled | the benchmark was stopped during this driver |

The headline is **working / (working + failed)**. Not-eligible drivers and errors are listed
with their reason but not counted against the LLM.

`benchmarks/<name>/` holds `bench.json` (definition), `results.json` (written after every
driver), `bench.log`, `results.csv` and `report.md`. The report has:
- the setup: kernel, QEMU, LLM, options, iterations and target;
- the headline and outcome counts;
- the stage funnel (how many attempted drivers reached at least S1…S6) and a per-bus table;
- effort: tokens, cost, time, and iterations to a working device;
- a per-driver table with run IDs;
- the reason for every failure (the failing stage and its first concrete error, e.g. QEMU's
  message) and for every not-eligible driver.

Each driver's run is a normal run in `runs/`, so `vdevgen launch`, the TUI's Runs… list and
fuzzing work on it.

- Drivers run one after another. With `-k`, the kernel tree is copied and built once, at the
  start.
- Nothing is fuzzed, but the device must still contain the fuzz hooks: S6_DATA measures the
  data the driver receives through them, the same as in single runs.
- A driver whose `CONFIG_…=m` fails to build is not eligible, and the kernel config goes back
  to its state before that driver. Later drivers are not affected.
- If the LLM backend fails (a usage limit, a stopped Ollama), the benchmark stops. That driver
  counts as an error, and `bench resume` runs it again.
- For `--model` with the replay backend, `{module}` is replaced by each driver's module name.
  That makes token-free test benchmarks possible, e.g. `--model fixtures/{module}.c`.
- An in-tree benchmark enables each driver's `CONFIG_…=m` in the shared kernel build, the same
  as single runs do. The kernel image changes, so older runs' fuzz campaigns lose built-in
  kernel scope (their modules still work).

## Self-test (QEMU's own devices, no LLM)

The self-test checks vdevgen itself. It runs the normal stage checks (S2 to S6) for drivers
whose device QEMU already emulates (e1000, AHCI, PCI serial, USB keyboard, …), using QEMU's
own device instead of a generated one. No LLM is used, so it costs no tokens, and QEMU is not
rebuilt.

These devices are known to work. So a driver that stops at S5/S6, or that binds although a
check says it did not, points at vdevgen's checks first.

To run it:
- **TUI:** Driver → *Self-test: QEMU's own devices*, then Start. Results appear in the
  **Self-test** tab.
- **CLI:**

  ```
  vdevgen selftest              # one driver per interface and bus (~30 drivers, ~15 min)
  vdevgen selftest --all        # every driver QEMU emulates that can be attached (~90)
  vdevgen selftest -m e1000 -m ahci
  ```

How it finds and connects QEMU's device:
- **PCI:** `docker/scripts/qemu-probe.py` creates every device of the QEMU binary once and reads
  its IDs; the result is cached per binary. The IDs are matched against the driver's ID table
  and the compiled module's aliases.
- **USB / I2C:** the device types of the QEMU file the driver index matched.
- **The other end each device needs:**

  | The device has | It gets |
  |---|---|
  | `netdev=` | a user-mode network whose host, 10.99.0.2, answers the agent's ping |
  | `chardev=` | a serial line that sends text |
  | `drive=`, or an IDE/SCSI/SD bus | a 4 MiB disk |
  | `audiodev=`, or an HDA bus | a silent audio backend and a codec |
  | a USB bus | a USB keyboard |

- **Input devices:** `docker/scripts/selftest-vm.py` presses a key and moves the mouse through
  QMP while the guest runs.

Results go to `runs/selftest-<time>/`. That folder holds `report.md`, `results.json` and one
folder per driver with the logs of each QEMU device tried. Each driver gets one result:

| Result | Meaning |
|---|---|
| **pass** | it reached its target stage |
| **CHECK vdevgen** | it stopped at S5/S6, or it bound although a check said it did not |
| **driver/device** | the driver did not take QEMU's device (S2 to S4, a crash) |
| **skipped** | QEMU's device is not in this binary, or the module does not build |

Platform and SPI devices are left out: QEMU has them only on their own boards.

## Observability (OpenLIT)

vdevgen sends OpenTelemetry traces and GPU metrics to [OpenLIT](https://github.com/openlit/openlit)
when its stack runs (`git clone https://github.com/openlit/openlit && cd openlit && docker compose up -d`;
dashboard on http://127.0.0.1:3000). Tracing starts by itself whenever something answers at
`otlp_endpoint`; otherwise it stays off. The TUI log says which, e.g. "OpenLIT: tracing to ...".

| Span | Contents |
|---|---|
| `vdevgen.bench.driver` | one per benchmark driver: benchmark name, outcome, best stage, working iteration |
| `vdevgen.run` | driver, backend, model, target, status, best stage, iterations, time |
| `vdevgen.iteration` | stage reached and failed, summary, tokens, LLM time, coverage |
| `vdevgen.llm` | prompt size, tokens, LLM time, warnings, done reason; Claude runs also carry GenAI attributes (model, tokens, cost) |
| `chat <model>` | Ollama call, from OpenLIT's instrumentation: model, tokens, time to first token, time per token, prompt and answer |
| `vdevgen.compile`, `vdevgen.vm` | build result and time; QEMU exit code |

GPU metrics (load, memory, power, temperature) come from `nvidia-ml-py`.

Notes:
- OpenLIT's HTTP-client instrumentation stays off, so Docker API calls don't become spans.
- OpenLIT opens the span for a streamed Ollama call only when the stream ends, so its
  duration is about 0. Use `gen_ai.server.time_to_first_token` and `time_per_output_token`,
  or the parent `vdevgen.llm` span.
- OpenTelemetry/OpenLIT warnings go to `<work>/telemetry.log`, never to the terminal.

Settings: `[telemetry]` in [`config/defaults.toml`](config/defaults.toml):
- `enabled` and `otlp_endpoint`;
- `capture_content`: prompts and answers on the spans; large, as they contain the driver source;
- `gpu_stats`.

`VDEVGEN_TELEMETRY=0` turns tracing off for one process (the test suite sets it).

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
always set explicitly, and requests go out with `truncate` and `shift` off. By default Ollama
silently cuts a prompt longer than `num_ctx` (keeping its start and end), and the model answers a
prompt with its middle missing. With the two off, Ollama refuses such a prompt and says its real
size. vdevgen then shortens the driver source to leave the answer room, and asks again in the same
iteration (up to 4 times). In that shortened source, the prototypes of the functions left out count
against the budget too; normally they are added on top of it, and for a very large driver (ath12k:
2.7 MB of source) they alone are more than the context. If even a 2000-character source does not fit, the driver ends as not
eligible in iteration 1 ("raise num_ctx"), or the run ends as failed in a later iteration. A
benchmark goes on with the next driver. CPU offload is detected and recorded as a warning.

**Contamination:** if a driver's device already exists in QEMU (e1000, rtl8139, ...), the
model may recall it from training. Use such drivers only as positive controls. The driver
lists mark them `[in QEMU: ...]`, and the benchmark picker leaves them out unless you turn
**skip in QEMU** off.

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

Limits. Validated on PCI (r6040, btintel_pcie, the planted myr6040), USB (the
btusb self-test device: USB parent state + xHCI), I2C (the lm75 self-test
device: I2C slave state + ICH9 SMBus) and SDIO (the btsdio self-test device: SDIO
core state + sdhci-pci), 0 differences in verify mode; the SSI
parent restore is built in but untested. The restore covers the device *instance*: static variables and heap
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
| btusb on the USB self-test device (xHCI) | driver + `net/bluetooth` | 110,135 | 4,494 in 4 min | 100%, nothing masked; snapshot verify: 0 differences in 1,301 restores | 40 |
| btsdio on the SDIO self-test device (sdhci-pci) | driver + `net/bluetooth` | 104,688 | 4,066 in 4 min | 100%, nothing masked; snapshot verify: 0 differences in 1,201 restores | 5.3 |
| lm75 on the I2C self-test device (ICH9 SMBus) | driver + `drivers/hwmon` + `drivers/i2c` (built in) | 11,446 | 151 (lm75's data path has no data-dependent branches: nothing more to find) | 100%; snapshot verify: 0 differences in 801 restores | 8 (3.3 before the fork-free sensor reads) |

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
filter), the fuzz mode, snapshots, the exercise loop and a time limit; AFL++'s UI
then opens in the Fuzz tab. CLI:

```bash
vdevgen fuzz <run-id> [--name N] [--mode payload|all] [--window-ms 20] [--exercise/--no-exercise]
             [--scope driver,modules,<module>,<kernel dir>...] [--counts/--no-counts] [--calib-runs 6]
             [--exclude func1,func2] [--stuck 28] [--restart-every 0]
             [--snapshot/--no-snapshot] [--time 8h] [--headless]
vdevgen fuzz <run-id> --name N        # resume an existing campaign (--time sets a new limit)
vdevgen fuzz-status <run-id> [N]
vdevgen fuzz-scopes [filter] [--run <id>]   # kernel source directories a scope can name (of the run's kernel)
```

**Time limit:** none by default (a campaign runs until stopped). `--time` (or the
dialog's box) takes `3600`, `30m`, `8h`, `2d`, `1h30m`: afl-fuzz's `-V`, counted from
the start of fuzzing (the VM boot is not counted); then AFL, the VM and the container
stop, and the results stay. A resumed campaign gets the limit again from its restart.

Results: `runs/<run>/fuzz/<name>/` (`out/` is AFL's output directory).

## Source tree

```
config/            versions.toml, defaults.toml, kernel/*.config, buildroot/*.config
docker/            builder/Dockerfile, scripts/*.sh (fetch, qemu-build, kernel-build,
                   module-build, rootfs-build, mkinitrd)
qemu-support/      overlay copied into the QEMU tree: hw/vdevgen (fuzz API, snapshots,
                   SDIO card core, gen/ slot); patches/ (small QEMU patches, applied once)
rootfs/agent/init  guest agent (PID 1): load driver, find bound device + interfaces,
                   exercise them, ftrace profile, report "VDEVGEN:" lines
prompts/           Jinja2 prompt templates
src/vdevgen/
  config.py        paths + settings          dockerenv.py   docker-py wrapper
  analysis/        driver source, tree-sitter parsing, facts, kernel driver index
  buses/           bus plugins: pci, usb, i2c, sdio, spi and platform (bridge.py, devtree.py)
  llm/             backend interface, claude_cli, ollama, replay (re-verify a saved answer / .c)
  bench/           benchmark: suite (many drivers, one LLM config), report (Markdown/CSV), summary
  build/           QEMU tree, kernel trees (shared, or a custom driver's own: ktree.py) / modules / initrd, setup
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

## USB

A USB driver's device is a QEMU `USBDevice` on its own xHCI controller
(`-device qemu-xhci,id=vdevxhci -device vdevgen-<module>,bus=vdevxhci.0`; the
machine runs with `-nodefaults`). The match table is the one the driver's
`usb_driver` / `MODULE_DEVICE_TABLE(usb, ...)` names (a driver's other
`usb_device_id` tables are quirk lists), parsed from every `include/linux/usb.h`
macro; `driver_info` is shown to the LLM so it avoids ignore entries. The guest
agent prints each device's IDs and device/interface classes from sysfs
(`VDEVGEN:USBDEV`), so S3 also checks class-based matches. The prompt section
(`prompts/buses/usb.md.j2`, reference `hw/usb/dev-wacom.c`) maps the fuzz-source
API onto IN transfers (no MMIO/DMA on USB) and asks for snapshot-safe devices:
answer every packet at once (NAK, data or STALL; no `USB_RET_ASYNC`), keep queues
in the state struct, and produce unsolicited IN data only while the driver polls
that endpoint (cleared in `ep_stopped`): data left queued when a driver reopens
completes its first transfer before e.g. btusb is ready, and btusb then never
reads the endpoint again (found with the self-test device, traced with QEMU's
`usb_xhci_*` events).

**USB-serial drivers** (ftdi_sio, pl2303, ch341, cp210x, ... in `drivers/usb/serial`)
register through the usbserial core (`module_usb_serial_driver`), which makes their
`usb_driver`. vdevgen counts that as USB registration and gives these drivers the `tty`
interface, which the core creates for them (`/dev/ttyUSB0`). Kconfig turns on
`CONFIG_USB_SERIAL` as a dependency.

The guest agent exercises every tty in raw mode, all on one open of the port: `stty raw
-echo clocal min 0 time 10`, then one line written (the transmit path), then the read.
- A tty in its default line mode returns only whole lines, so raw mode is needed.
- `min 0 time 10` makes a read return after 1 s without data, so it never blocks.

S6 then counts the bytes that reached user space. While fuzzing, each tty is held open
from before the snapshot, so the driver's receive path runs for every testcase.

Checked by replaying a hand-written CH341 device:
- **Device that streams text on bulk IN:** reaches S6 on the first iteration, and the
  134 bytes read equal the 134 bytes of the payload fuzz point.
- **Silent device:** fails S6 with "no inbound data", without hanging.

ch341 hands its received bytes to the usbserial core, so its coverage while fuzzing
comes from the control responses. Drivers with their own receive function (ftdi_sio,
pl2303, ...) parse the fuzzed bytes themselves.

## I2C / SMBus

An I2C driver's device is a QEMU `I2CSlave` on the q35 machine's ICH9 SMBus
controller (`-device vdevgen-<module>,bus=i2c,address=0xNN`; Linux `i2c-i801`,
built in). I2C does not enumerate devices, so the guest declares the client: the
harness passes `vdevgen.i2c=<name>@<address>` on the kernel command line (stored in
`best/device_append.txt` next to `device_args.json`, used by verify, launch and
fuzz), and the agent writes it to the adapter's `new_device` before loading the
driver, after an SMBus quick command (no data) shows whether anything answers at
the address (S3). The name is the chip the module is named after if its
`i2c_device_id` table lists it, else the table's first entry (or an OF compatible
without the vendor prefix); the address is the first one the driver lists
(`normal_i2c`, `I2C_ADDRS`) outside 0x50-0x57 (q35's SPD EEPROMs), else 0x48.

Limits:

- The controller does SMBus transactions only. Drivers that need raw I2C
  (`i2c_transfer`, `i2c_master_send/recv`, `I2C_FUNC_I2C`) and make no SMBus calls
  get a warning before the run; they will likely fail with `-EOPNOTSUPP`.
- Drivers with only ACPI matching (no `i2c_device_id` or OF table) are refused: there
  is no name to declare them with.
- No interrupt line: the driver reads the device when user space reads, or from
  its own polling.

While fuzzing, the agent reads hwmon/iio attributes with the shell's `read` (no
fork per value): 3.3 → 8 execs/s on lm75.

## SDIO

QEMU emulates SD memory cards and eMMC, not SDIO cards. vdevgen adds an SDIO card
core (`qemu-support/hw/vdevgen/vdevgen-sdio.c`, API in
`qemu-support/include/hw/vdevgen/sdio.h`). It implements the protocol (CMD0/5/3/7,
CMD52, CMD53 byte and block mode, R4/R5/R6), function 0 (CCCR, FBR, CIS tuples from
the device's vendor/device/class) and the card interrupt. A generated device derives
from `TYPE_VDEV_SDIO` and implements only its function registers (`read`/`write`, and
optionally `read_block`/`write_block` for CMD53 data). Two small QEMU patches
(`qemu-support/patches/`, applied by the QEMU build) let the SD bus carry a card that
is not an SD memory card, and make `sdhci` raise Card Interrupt from the card's
DAT[1] level (Linux's sdhci always relies on it for SDIO).

The card sits on `sdhci-pci` (`-device sdhci-pci,id=vdevsd -device
vdevgen-<module>,bus=sd-bus`); the guest kernel has `MMC`, `MMC_SDHCI` and
`MMC_SDHCI_PCI` built in (`config/kernel/x86_64.config`). SDIO enumerates: Linux
reads the CIS and probes each function, so S3 is a real ID match (`SDIODEV` lines).
The core's state is plain data in the device instance, so the snapshot saves it with
the device's own fields. QEMU's `sdhci-pci` registers the plain SDHCI VMState, without
its PCI part: the snapshot saves and restores the controller's PCI state itself
(without it the controller's BAR stays unmapped after a restore and its interrupt
storms).

Limits: one card per controller; no SPI-mode SDIO; no SD memory part (combo cards);
x86_64 only so far.

## SPI and platform devices (the vdevgen bridge)

x86_64 PCs have no SPI controller or device-tree platform bus that QEMU could put a
device on, so vdevgen adds both, on x86_64 with KVM (no arm64 machine needed):

- **QEMU side:** `vdevgen-bridge` (`qemu-support/hw/vdevgen/vdevgen-bridge.c`, PCI
  1234:11db) hosts the generated device:
  - SPI: `-device vdevgen-bridge,spi=vdevgen-<module>`. The device is a QEMU
    `SSIPeripheral` on the bridge's SSI bus; chip select follows its `cs_polarity`.
  - Platform: `-device vdevgen-bridge,mmio=vdevgen-<module>`. The device is a
    `SysBusDevice`; its MMIO region *i* is mapped at guest physical `0xF000000000 + i *
    0x100000`.
  - Interrupt lines (SPI: GPIO out 0; platform: `sysbus_init_irq` order) become the
    bridge's PCI interrupt with a status/mask register. Named GPIO lines
    `vdevgen-gpio-out` / `vdevgen-gpio-in` are wired to a guest GPIO chip.
  - The device-tree overlay comes in through BAR2 (`dtb=` property).
- **The device-tree node:** the LLM writes the device's node as a comment in the C file:
  `/* vdevgen-dt: compatible = "ti,lm70"; ... */`. Optional extras are
  `/* vdevgen-dt-nodes: ... */` (more nodes) and `/* vdevgen-clock-rates: ... */`. The
  host wraps it into an overlay with providers the node can reference: `&vdevgen_intc`
  (interrupts), `&vdevgen_clk`, `&vdevgen_rst`, `&vdevgen_gpio`. It runs `cpp` with the
  kernel's dt-bindings and then `dtc` (`buses/devtree.py`). A node error fails S1 with
  dtc's message.
- **Guest side:** the helper module `vdevgen_bridge.ko` (`rootfs/agent/kmod/`), built for
  each kernel and loaded by the agent before the driver, does the following:
  - applies the overlay (x86 has a device-tree root from Linux 6.6 on);
  - registers the interrupt domain, clocks, resets, GPIO chip and an SPI controller;
  - creates the SPI device or platform devices from the node;
  - on older kernels (e.g. the PS4 5.4 tree), creates the device by name instead
    (`spi_modalias=`, `plat_name=`), without a node.

  The kernels have `OF`, `OF_OVERLAY`, `SPI`, `COMMON_CLK`, `RESET_CONTROLLER`,
  `GPIOLIB` and `REGULATOR` on (`config/kernel/common.config`). Missing supplies get
  dummy regulators.
- **Checks:**
  - S3: the device the bridge created matches the driver (compatible or name; `SPIDEV`
    / `PLATDEV` lines).
  - S4: a probe that is not bound reports the kernel's deferred probes (a clock, reset,
    PHY, DMA channel the node did not provide).
  - Provider drivers (clk, pinctrl, regulator, PHY, PWM, ...) have no data check; their
    target is S5.
- **Not eligible:**
  - an MFD child: its parent creates it and shares its registers;
  - a driver that does not build for x86_64 even with `COMPILE_TEST`. The Kconfig
    resolver now takes `COMPILE_TEST` for `ARCH_FOO || COMPILE_TEST` dependencies.

Device IDs (all buses): after the driver builds, the IDs come from the compiled module's
`alias=` entries (`analysis/modalias.py`) when they give more than the source's match
table. That covers tables built with the driver's own macros (e.g. `DVB_USB_DEV(...)`,
which gave no IDs before).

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
  - USB without any LLM: `btusb` on a hand-written Bluetooth HCI device
    (`tests/fixtures/selftest_usb_bt.c`, `-b replay`): xHCI attach, enumeration by
    device class, probe, `hci0` up, 117 HCI events through the fuzz point (S6), then
    fuzzing with snapshots (table in Device-side fuzzing). No LLM-generated USB device
    yet
  - I2C without any LLM: `lm75` on a hand-written LM75 (`tests/fixtures/selftest_i2c_lm75.c`):
    client declared on the SMBus adapter, quick-command answer (S3), probe, `hwmon0`,
    `temp1_input` through the fuzz points (S6), then fuzzing with snapshots. No
    LLM-generated I2C device yet
  - SDIO without any LLM: `btsdio` on a hand-written Bluetooth Type-A SDIO controller
    (`tests/fixtures/selftest_sdio_bt.c`): card initialised by Linux on `sdhci-pci`
    ("new high speed SDIO card"), function matched by class (S3), probe, `hci0` up, 117
    HCI events through card interrupts and CMD53 reads (S6), then fuzzing with snapshots.
    No LLM-generated SDIO device yet
  - SPI without any LLM: `lm70` on a hand-written LM70 (`tests/fixtures/selftest_spi_lm70.c`):
    overlay applied, `spi0.0` from the node (`ti,lm70`), probe, `hwmon0`, `temp1_input`
    through the fuzz points (S6), then fuzzing with snapshots: 8.4 execs/s, 100%
    stable, 18 edges in one 2-min campaign (the bridge's PCI state and registers are part of the
    snapshot). Also on the PS4 5.4 kernel (device created by name)
  - platform without any LLM: `rtc-goldfish` on a hand-written Goldfish RTC
    (`tests/fixtures/selftest_platform_goldfish_rtc.c`): MMIO window through the bridge,
    `rtc1`, the clock read through the driver, an alarm armed from user space fires the
    interrupt and runs `goldfish_rtc_interrupt` (S6); fuzzing 8.7 execs/s, 100% stable
    (one 2-min campaign).
    Also on the PS4 5.4 kernel. `rtc-mt7622` (MediaTek-only, built through
    `COMPILE_TEST`) on a hand-written MT7622 RTC
    (`tests/fixtures/selftest_platform_mt7622_rtc.c`): its required clock comes from the
    vdevgen clock provider, the alarm runs `mtk_rtc_alarmirq` (S6). Not exercised by any
    test yet: the reset and GPIO providers
  - placeholder firmware: the MT7668 Bluetooth SDIO driver (PS4 kernel) reaches S6 with
    no real firmware; a name first missing in the guest is added between iterations
  - guest agent: `timeout` is a shell function (busybox has no such applet, so before
    every `timeout`-bounded exercise — input/block/char reads, Bluetooth scans, RTC —
    failed at once). Verify mode runs them now; fuzz mode skips them, as before, so a
    campaign runs what it always ran. RTCs: `vdevgen-rtcalarm`
    arms an alarm and waits for it (the driver's interrupt path); the RTC reading counts
    as data (S6)
- **LLM results so far (r6040, one run each, not a benchmark yet)**
  - `claude:opus`: S6 on iteration 1 (101 RX frames, 75% function coverage, $0.48, 3.5 min)
  - `ollama:qwen3.8:27b-gpu`: best S5 (compiles, binds, `eth0` appears, no RX data) in 4
    iterations; two answers were empty (thinking stuck in a repetition loop). Prompts differ
    slightly from the Opus run: the `hw/pci/pci_device.h` note and the loop/cut-off hints were
    added after it.
- **Next**
  - LLM-generated SPI / platform devices (benchmark)
  - the arm64 kernel and rootfs
  - a Debian image for syzkaller
- **Known issues**
  - fuzzing speed is bimodal from one campaign to the next with the same run and code:
    btusb 2-minute campaigns gave 40-49 execs/s (~477 edges) or 4.5-5.3 execs/s
    (155-475 edges). Which one a campaign gets is decided when it starts; not
    investigated yet. Start a new campaign (new name) when one is slow
  - GDB loads the shared tree's `vmlinux`; for a run made before a kernel rebuild it may not
    match that run's `bzImage`
  - the coverage re-probe adds about 15 s to each verify boot
