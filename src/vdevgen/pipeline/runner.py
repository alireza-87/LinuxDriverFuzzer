"""The generate -> build -> boot -> verify -> feedback loop.

Directory of a run (runs/<id>/):
  run.json              config + per-iteration metrics (benchmark record)
  facts.json            deterministic driver analysis
  kernel/<image>        kernel image used (copied: the shared tree moves on)
  initrd.img            base rootfs + agent + this kernel's modules (+ custom .ko)
  driver-build/         custom drivers: the out-of-tree build
  iter-NN/              system.md prompt.md response.md thinking.md device.c
                        build.log serial.log report.json eval.json fuzz-trace.txt
  best/                 device.c + qemu-system-* of the best iteration (relaunchable)
"""
from __future__ import annotations

import json
import re
import shutil
import threading
import time
import traceback
from datetime import datetime
from pathlib import Path
from typing import Callable

from contextlib import ExitStack

from .. import dockerenv, telemetry
from ..analysis import firmware, modalias
from ..analysis.facts import DriverFacts, analyze, source_bundle
from ..analysis.source import DriverSource, from_custom, from_intree
from ..buses import registry as buses
from ..build import kernel, ktree, qemu
from ..config import linux_src, paths, settings
from ..llm import registry as llms
from ..llm.base import LLMError, LLMRequest, PromptTooLong
from ..run import report as rreport
from ..run.vm import ARCHES, VMSpec, device_properties, run_verify
from . import codeparse, prompting
from .models import DriverSpec, IterationRecord, RunConfig, RunRecord
from .stages import Stage, crash_context, evaluate, s6_measurable

EventFn = Callable[[str, dict], None]


class Cancelled(Exception):
    pass


class Blocked(RuntimeError):
    """LLM iterations cannot help: the guest lacks something the driver needs
    (firmware), and the device model cannot change that."""


class NotEligible(RuntimeError):
    """The driver cannot be attempted (before any LLM call): no supported bus,
    a device that cannot be attached, a module that does not build... A
    benchmark counts these apart from LLM failures."""


PROMPT_FIT_TRIES = 4       # shortenings of a prompt the model's context refuses, per iteration
MIN_SOURCE_CHARS = 2000    # below this the driver source is not worth sending


def fitted_source_chars(source_chars: int, prompt_chars: int, prompt_tokens: int, num_ctx: int,
                        num_predict: int) -> int:
    """The driver source size (chars) that leaves the answer its room in the context: the
    prompt's tokens over (num_ctx - room), at the prompt's measured chars per token, with a 15%
    margin, come off the source. The room: num_predict, at most a third of the context."""
    room = min(num_predict or num_ctx // 3, num_ctx // 3)
    excess = prompt_tokens - (num_ctx - room)
    return int(source_chars - excess * (prompt_chars / prompt_tokens) * 1.15)


def resolve_driver(spec: DriverSpec) -> DriverSource:
    if spec.kind == "intree":
        # a module of the shared tree, or of a custom tree (kernel_src)
        root = Path(spec.kernel_src) if spec.kernel_src else linux_src()
        return from_intree(root, spec.rel_dir, spec.module, spec.kconfig, spec.files)
    return from_custom(Path(spec.path), spec.module)


def new_run_id(cfg: RunConfig, module: str) -> str:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    model = re.sub(r"[^A-Za-z0-9.]+", "-", cfg.model)
    return f"{stamp}-{module}-{cfg.backend}-{model}"


class Pipeline:
    def __init__(self, cfg: RunConfig, on_event: EventFn | None = None,
                 cancel: threading.Event | None = None, tree_ready: bool = False) -> None:
        """tree_ready: a custom kernel tree was already copied and built for
        this run (a benchmark prepares it once for all its drivers)"""
        self.cfg = cfg
        self.tree_ready = tree_ready
        self.on_event = on_event or (lambda kind, data: None)
        self.cancel = cancel or threading.Event()
        self.run_dir: Path | None = None
        self.record: RunRecord | None = None

    # ------------------------------------------------------------- helpers
    def log(self, msg: str) -> None:
        self.on_event("log", {"line": msg})

    def stage(self, iteration: int, stage: str, status: str, info: str = "") -> None:
        self.on_event("stage", {"iteration": iteration, "stage": stage, "status": status, "info": info})

    def build_log(self, path: Path):
        """Log callback for long builds: everything to `path`, only status
        lines ([vdevgen] ...) and errors to the UI."""
        fh = path.open("a")

        def log(line: str) -> None:
            fh.write(line + "\n")
            fh.flush()
            if line.startswith("[vdevgen]") or re.search(r"\berror\b|\*\*\*", line, re.I):
                self.log(line)
        return log

    def check_cancel(self) -> None:
        if self.cancel.is_set():
            raise Cancelled()

    def _save(self) -> None:
        if self.record and self.run_dir:
            self.record.save(self.run_dir)

    # ---------------------------------------------------------------- main
    def run(self) -> RunRecord:
        cfg = self.cfg
        t_run = time.monotonic()
        src = resolve_driver(cfg.driver)
        base_id = rid = new_run_id(cfg, src.module)
        n = 1
        while True:     # two runs started in the same second
            try:
                (paths().runs / rid).mkdir(parents=True)
                break
            except FileExistsError:
                n += 1
                rid = f"{base_id}-{n}"
        self.run_dir = run_dir = paths().runs / rid
        v = settings().versions
        self.record = rec = RunRecord(id=rid, created=datetime.now(), config=cfg,
                                      versions={"qemu": v.qemu, "linux": v.linux, "buildroot": v.buildroot})
        self._save()
        self.on_event("run_started", {"id": rid, "dir": str(run_dir)})
        # tracing (OpenLIT): one trace per run, a child span per iteration
        run_span_stack = ExitStack()
        run_span = run_span_stack.enter_context(telemetry.span(
            "vdevgen.run", **{"vdevgen.run_id": rid, "vdevgen.driver": src.module, "vdevgen.arch": cfg.arch,
                              "vdevgen.backend": cfg.backend, "vdevgen.model": cfg.model,
                              "vdevgen.target_stage": cfg.target_stage,
                              "vdevgen.max_iterations": cfg.max_iterations}))
        self._iter_span_stack: ExitStack | None = None
        try:
            self._run(src, rec, run_dir)
        except Cancelled:
            rec.status = "cancelled"
            self.log("run cancelled")
        except NotEligible as e:
            rec.status = "not_eligible"
            rec.error = str(e)
            self.log(f"NOT ELIGIBLE: {e}")
        except Blocked as e:
            rec.status = "blocked"
            rec.error = str(e)
            self.log(f"STOPPED: {e}")
        except Exception as e:  # keep the record, report the error
            rec.status = "error"
            rec.error = f"{type(e).__name__}: {e}"
            self.log(f"ERROR: {rec.error}")
            (run_dir / "error.txt").write_text(traceback.format_exc())
        rec.seconds = time.monotonic() - t_run
        self._end_iter_span()
        telemetry.set_attrs(run_span, **{"vdevgen.status": rec.status, "vdevgen.bus": rec.bus,
                                         "vdevgen.best_stage": Stage(rec.best_stage).name,
                                         "vdevgen.best_iteration": rec.best_iteration,
                                         "vdevgen.iterations": len(rec.iterations), "vdevgen.error": rec.error,
                                         "vdevgen.seconds": round(rec.seconds, 1)})
        run_span_stack.close()
        self._save()
        self.on_event("run_done", {"id": rid, "status": rec.status, "best_stage": rec.best_stage})
        return rec

    def _run(self, src: DriverSource, rec: RunRecord, run_dir: Path) -> None:
        cfg = self.cfg
        arch = cfg.arch
        backend = llms.get(cfg.backend)
        ok, why = backend.available()
        if not ok:
            raise RuntimeError(why)

        # 0. kernel tree: the shared one, or the custom driver's own --------
        tree = ktree.for_spec(cfg.driver, arch)
        if tree.custom:
            self.log(f"kernel: the driver's own tree {tree.origin} (Linux {ktree.source_version(Path(tree.origin))})")
            if not self.tree_ready:
                with kernel.lock(arch, tree):
                    ktree.sync(tree, log=self.build_log(run_dir / "kernel-build.log"))

        # 1. analysis ------------------------------------------------------
        self.stage(0, "analyze", "running")
        facts = analyze(src, tree.src)
        (run_dir / "facts.json").write_text(facts.model_dump_json(indent=2))
        rec.bus = facts.bus
        rec.facts_summary = facts.summary_lines()
        for line in rec.facts_summary:
            self.log(f"  {line}")
        if not facts.bus:
            raise NotEligible(buses.no_bus_reason("\n".join(
                f.read_text(errors="replace") for f in src.all_files() if f.is_file())))
        bus = buses.get(facts.bus)
        if not bus.implemented:
            raise NotEligible(bus.not_implemented_reason())
        problem = bus.attach_problem(facts)
        if problem and facts.ids:
            raise NotEligible(f"{bus.title}: {problem}")
        # no IDs from the source: maybe its table uses the driver's own macros;
        # decided again with the compiled module's aliases (after the build)
        fw_plan = firmware_plan(src, cfg.driver)
        for line in firmware_lines(fw_plan):
            self.log(line)
        for w in bus.warnings(facts) + driver_warnings(src, fw_plan):
            self.log(f"WARNING: {w}")
            self.on_event("warning", {"message": w})
        if arch not in bus.arches:
            raise NotEligible(f"{bus.title} devices are supported on {bus.arches}, not {arch}")
        self.stage(0, "analyze", "ok", f"{facts.bus}, {len(facts.ids)} ids")
        self._save()

        # 2. kernel + driver module + initrd --------------------------------
        # the generation kernel: no bug detectors (KASAN etc. are the fuzz
        # kernel's, fuzz/campaign.py); the device only has to work
        self.check_cancel()
        self.stage(0, "driver", "running")
        fw_dir = None
        if fw_plan.files or fw_plan.placeholders:
            fw_dir = run_dir / "firmware"       # under runs/: visible to the builder container
            firmware.stage(fw_plan, fw_dir)
        rec.placeholder_firmware = list(fw_plan.placeholders)
        if fw_plan.placeholders:
            self.log(f"firmware placeholders ({firmware.PLACEHOLDER_BYTES >> 10} KiB of zeros, found nowhere): "
                     + ", ".join(fw_plan.placeholders))

        def warn(w: str) -> None:
            self.log(f"WARNING: {w}")
            self.on_event("warning", {"message": w})
        initrd = run_dir / "initrd.img"
        kimage = prepare_kernel(arch, src, tree, work=run_dir, kdir=run_dir / "kernel", initrd=initrd,
                                fw_dir=fw_dir, log=self.log, build_log=self.build_log, warn=warn,
                                rebuild_tree=tree.custom and not self.tree_ready,
                                bridge=needs_bridge(facts.bus))
        # the IDs the kernel really matches: the compiled module's aliases (the
        # source's table may use macros the regexes cannot read)
        ko = modalias.find_ko(src.module, run_dir / "driver-build", run_dir / "prebuilt",
                              kernel.modroot(arch, tree))
        if ko is not None:
            aids = modalias.ids_from_aliases(facts.bus, modalias.module_aliases(ko))
            if len(aids) > len(facts.ids):
                self.log(f"device IDs from the compiled module {ko.name}: {len(aids)} "
                         f"(the source's match table gave {len(facts.ids)})")
                facts.ids = aids
                (run_dir / "facts.json").write_text(facts.model_dump_json(indent=2))
        if problem:
            problem = bus.attach_problem(facts)
            if problem:
                raise NotEligible(f"{bus.title}: {problem}")
        self.stage(0, "driver", "ok", src.module)

        # 3. prompt ----------------------------------------------------------
        driver_text, stats = source_bundle(src, facts, cfg.source_budget_tokens)
        rec.source_stats = stats
        prof = ARCHES[arch]
        system, initial = prompting.render_initial(facts, bus, driver_text, stats, arch, prof.machine,
                                                   linux_version=kernel.release(arch, tree))
        type_name, _, filename = prompting.type_names(facts.module)
        self.log(f"prompt: {len(system) + len(initial)} chars (~{int((len(system) + len(initial)) / 3.5)} tokens), "
                 f"driver source {stats['mode']}")

        target = Stage[cfg.target_stage]
        if target == Stage.S6_DATA and not s6_measurable(facts):
            # no data check for this driver's interface: S6 cannot pass, so
            # don't let the loop (and the LLM) chase it
            target = Stage.S5_IFACE
            cfg.target_stage = target.name
            self.log(f"WARNING: no S6 data check exists for {', '.join(facts.subsystems)} yet; "
                     f"target stage lowered to S5_IFACE")
            self.on_event("warning", {"message": "target lowered to S5_IFACE (no data check for "
                                                 f"{', '.join(facts.subsystems)})"})
        prev_code: str | None = None
        prev_eval = None
        prev_failure: tuple[str, str, str, list[str]] | None = None
        prev_cut_off = False
        best_stage = -1
        prev_fw_sig = None      # (reached, functions hit, missing firmware) of the last iteration
        prev_ph_sig = None      # the same, with placeholder firmware installed
        fw_call = firmware.loads_firmware(firmware.source_text(src.all_files()))
        vm_initrd = initrd      # + an appended cpio of placeholders added between iterations

        for n in range(1, cfg.max_iterations + 1):
            self.check_cancel()
            it_dir = run_dir / f"iter-{n:02d}"
            it_dir.mkdir()
            it = IterationRecord(n=n, started=datetime.now())
            rec.iterations.append(it)
            t_it = time.monotonic()
            self._end_iter_span()
            self._iter_span_stack = ExitStack()
            self._iter_span = self._iter_span_stack.enter_context(
                telemetry.span("vdevgen.iteration", **{"vdevgen.iteration": n, "vdevgen.driver": src.module}))
            self.on_event("iteration", {"n": n, "max": cfg.max_iterations})

            # prompt for this iteration; a prompt the model's context cannot hold is refused
            # (PromptTooLong): the driver source is shortened and the same iteration asked again
            fit_notes: list[str] = []
            gave_up = False
            while True:
                if prev_failure is None:
                    prompt = initial
                else:
                    stage_name, title, details, hints = prev_failure
                    if prev_cut_off:
                        hints = [*hints, "Your previous answer was cut off at the output-token limit, so the file "
                                 "was incomplete. Reason more briefly and keep the code compact (short comments)."]
                    prompt = prompting.render_feedback(
                        initial, n, filename, prev_code or "(no code was extracted)",
                        Stage(prev_eval).name if prev_eval else "none", stage_name, title, details, hints)
                (it_dir / "system.md").write_text(system)
                (it_dir / "prompt.md").write_text(prompt)

                # LLM -------------------------------------------------------
                self.stage(n, "llm", "running", f"{cfg.backend}:{cfg.model}")
                try:
                    with telemetry.span("vdevgen.llm", **{"vdevgen.backend": cfg.backend,
                                                          "vdevgen.model": cfg.model,
                                                          "vdevgen.prompt_chars": len(system) + len(prompt)}) as lsp:
                        resp = backend.generate(
                            LLMRequest(system=system, prompt=prompt, model=cfg.model,
                                       options={**cfg.options, "_cancel": self.cancel,
                                                "_live": lambda d: self.on_event(
                                                    "llm_live", {**d, "iteration": n, "max": cfg.max_iterations})}),
                            progress=lambda m: self.stage(n, "llm", "running", m))
                        telemetry.llm_attrs(lsp, cfg.backend, cfg.model, resp)
                    break
                except PromptTooLong as e:
                    self.check_cancel()
                    opts = {**backend.default_options(), **cfg.options}
                    num_ctx = e.limit or int(opts.get("num_ctx") or 0)
                    new_chars = None
                    if num_ctx and stats.get("chars") and len(fit_notes) < PROMPT_FIT_TRIES:
                        # the real size when the backend says it; else just over the context
                        tokens = e.tokens if e.tokens and e.tokens > num_ctx else num_ctx + 1
                        new_chars = fitted_source_chars(stats["chars"], len(system) + len(prompt), tokens,
                                                        num_ctx, int(opts.get("num_predict") or 0))
                        if not e.tokens or fit_notes:       # a guess, or the last cut was not enough
                            new_chars = min(new_chars, int(stats["chars"] * 0.75))
                        if not stats.get("strict") and stats.get("budget_chars"):
                            # the strict bundle fills its budget with whole functions, which take more tokens
                            # per char than the prototypes they replace: never above the budget so far
                            new_chars = min(new_chars, int(stats["budget_chars"]))
                    if new_chars is None or new_chars < MIN_SOURCE_CHARS:
                        it.llm_error = str(e)
                        it.summary = "the prompt does not fit the model's context"
                        self.stage(n, "llm", "fail", str(e)[:200])
                        why = (f"{e}; after {len(fit_notes)} shortenings (driver source now {stats.get('chars')} chars) "
                               f"it still does not fit" if fit_notes and new_chars is None else
                               f"{e}; even the driver source cut to {MIN_SOURCE_CHARS} chars would not leave the "
                               f"answer room") + ": raise num_ctx"
                        if n == 1:
                            it.seconds = time.monotonic() - t_it
                            self._save()
                            raise NotEligible(why) from e
                        self.log(f"iteration {n}: {why}; stopping")
                        self._finish_iter(it, t_it)
                        gave_up = True
                        break
                    # strict: the prototypes of left-out functions count too (they alone can be over the budget)
                    driver_text, stats = source_bundle(src, facts, int(new_chars / 3.5), strict=True)
                    rec.source_stats = stats
                    system, initial = prompting.render_initial(facts, bus, driver_text, stats, arch, prof.machine,
                                                               linux_version=kernel.release(arch, tree))
                    note = f"{e}: driver source shortened to {stats['chars']} chars, asked again"
                    fit_notes.append(note)
                    self.log(note)
                    self.on_event("warning", {"message": note[:200]})
                except LLMError as e:
                    self.check_cancel()
                    it.llm_error = str(e)
                    it.seconds = time.monotonic() - t_it
                    self.stage(n, "llm", "fail", str(e)[:200])
                    self._save()
                    raise RuntimeError(f"LLM backend failed: {e}") from e
            if gave_up:
                break
            it.llm_seconds, it.input_tokens, it.output_tokens = resp.seconds, resp.input_tokens, resp.output_tokens
            it.cost_usd, it.llm_warnings = resp.cost_usd, [*fit_notes, *resp.warnings]
            (it_dir / "response.md").write_text(resp.text)
            if resp.thinking:
                (it_dir / "thinking.md").write_text(resp.thinking)
            (it_dir / "llm.json").write_text(json.dumps(resp.model_dump(exclude={"text", "thinking"}), indent=2, default=str))
            for w in resp.warnings:
                self.log(f"LLM warning: {w}")
            prev_cut_off = resp.meta.get("done_reason") == "length"
            # the real prompt size: if it leaves too little of the context for the
            # answer (dense source such as register tables tokenizes far worse than
            # the ~3.5 chars/token estimate), trim the driver source for the next
            # iterations with the measured ratio
            opts = resp.meta.get("options") or {}
            num_ctx, num_pred = int(opts.get("num_ctx") or 0), int(opts.get("num_predict") or 0)
            if num_ctx and resp.input_tokens and stats.get("chars"):
                ratio = (len(system) + len(prompt)) / resp.input_tokens
                new_chars = fitted_source_chars(stats["chars"], len(system) + len(prompt), resp.input_tokens,
                                                num_ctx, num_pred)
                if new_chars < stats["chars"]:
                    if new_chars > MIN_SOURCE_CHARS:
                        driver_text, stats = source_bundle(src, facts, int(new_chars / 3.5),
                                                           strict=bool(stats.get("strict")))
                        rec.source_stats = stats
                        system, initial = prompting.render_initial(facts, bus, driver_text, stats, arch,
                                                                   prof.machine,
                                                                   linux_version=kernel.release(arch, tree))
                        self.log(f"prompt used {resp.input_tokens} of {num_ctx} context tokens "
                                 f"({ratio:.1f} chars/token), leaving {num_ctx - resp.input_tokens} for the "
                                 f"answer: driver source trimmed to {stats['chars']} chars for the next iterations")
            self.stage(n, "llm", "ok", f"{resp.seconds:.0f}s, in={resp.input_tokens} out={resp.output_tokens}")

            code = codeparse.extract_c(resp.text)
            if code is None:
                empty = not resp.text.strip()
                looped = any("repetition loop" in w for w in resp.warnings)
                it.summary = ("empty answer" + (" (repetition loop)" if looped else "")) if empty \
                    else "no C code block in the answer"
                prev_eval, prev_code = None, None
                hints = []
                if looped:
                    hints.append("Your previous reasoning got stuck repeating the same line and never "
                                 "produced an answer. Do not enumerate register bits one by one; decide "
                                 "quickly and write the code.")
                prev_failure = ("S1_COMPILE", "no code",
                                "Your answer was empty." if empty else
                                "Your answer contained no ```c code block with the complete device source.",
                                hints)
                self.stage(n, "S1_COMPILE", "fail", it.summary)
                self._finish_iter(it, t_it)
                continue
            it.code_extracted = True
            (it_dir / "device.c").write_text(code)
            it.lint = codeparse.lint(code, type_name)
            it.fuzz_call_sites = codeparse.count_fuzz_points(code)
            prev_code = code

            # build + boot under the QEMU lock (one generated device at a time)
            self.check_cancel()
            self.stage(n, "S1_COMPILE", "running")
            with qemu.lock():
                qemu.install_device(filename, code)
                with telemetry.span("vdevgen.compile", **{"vdevgen.file": filename}) as csp:
                    b = qemu.build(filename=filename)
                    telemetry.set_attrs(csp, **{"vdevgen.ok": b.ok, "vdevgen.seconds": round(b.seconds, 1)})
                (it_dir / "build.log").write_text(b.output)
                it.build_ok, it.build_seconds = b.ok, b.seconds
                if not b.ok:
                    it.reached, it.failed = Stage.NONE, Stage.S1_COMPILE
                    it.summary = "compile error"
                    prev_eval = Stage.NONE
                    details = f"QEMU build failed:\n```\n{b.errors}\n```"
                    if it.lint:
                        details += "\nAlso: " + " ".join(it.lint)
                    prev_failure = ("S1_COMPILE", Stage.S1_COMPILE.title, details, [])
                    self.stage(n, "S1_COMPILE", "fail", b.errors.splitlines()[0][:160] if b.errors else "")
                    self._finish_iter(it, t_it)
                    continue
                # what else attaching the device needs (SPI/platform: its device-tree overlay)
                perr = bus.prepare_device(code, it_dir, tree.src)
                if perr:
                    it.reached, it.failed = Stage.NONE, Stage.S1_COMPILE
                    it.summary = "device-tree node error"
                    prev_eval = Stage.NONE
                    prev_failure = ("S1_COMPILE", Stage.S1_COMPILE.title, perr, [])
                    self.stage(n, "S1_COMPILE", "fail", "device-tree node does not compile")
                    self._finish_iter(it, t_it)
                    continue
                self.stage(n, "S1_COMPILE", "ok", f"{b.seconds:.0f}s")

                self.check_cancel()
                self.stage(n, "VM", "running", "booting")
                props = device_properties(None, arch, type_name)
                spec = VMSpec(arch=arch, kernel=kimage, initrd=vm_initrd, module=src.module,
                              device_args=bus.device_args(type_name, props, facts, out_dir=it_dir),
                              device_append=bus.kernel_args(type_name, facts),
                              fuzz_trace=it_dir / "fuzz-trace.txt",
                              memory=settings().run.vm_memory, smp=settings().run.vm_smp,
                              settle_s=settings().run.settle_s, exercise_s=settings().run.exercise_s)
                (it_dir / "qemu-cmdline.txt").write_text(dockerenv.shell_join(spec.argv()))
                with telemetry.span("vdevgen.vm", **{"vdevgen.mode": "verify"}) as vsp:
                    vm = run_verify(spec, timeout=cfg.vm_timeout_s)
                    telemetry.set_attrs(vsp, **{"vdevgen.exit_code": vm.exit_code,
                                                "vdevgen.timed_out": vm.timed_out})
                (it_dir / "serial.log").write_text(vm.output)
                rep = rreport.parse(vm.output)
                crash, bt = ("", "")
                if not rep.booted:
                    from ..run.vm import crash_backtrace, crash_signal
                    crash = crash_signal(vm)
                    if crash:
                        self.stage(n, "VM", "running", f"QEMU crashed ({crash}): backtrace under gdb")
                        self.log(f"QEMU crashed with {crash} (exit {vm.exit_code}); re-running under gdb")
                        bt = crash_backtrace(spec)
                        # the generated file's own lines at its first frame
                        m = re.search(r"/hw/vdevgen/gen/[^:\s]+:(\d+)", bt)
                        if m:
                            src_lines = code.splitlines()
                            ln = int(m.group(1))
                            lo, hi = max(1, ln - 6), min(len(src_lines), ln + 3)
                            bt += (f"\n\nYour device file around line {ln}:\n" + "\n".join(
                                f"{'>' if i == ln else ' '}{i:5d}  {src_lines[i - 1]}" for i in range(lo, hi + 1)))
                        (it_dir / "qemu-crash.txt").write_text(f"exit {vm.exit_code} ({crash})\n{bt}\n")
                if vm.timed_out:
                    rep.kernel_issues.append(f"VM timed out after {cfg.vm_timeout_s}s (hang?)")
                points = rreport.parse_fuzz_trace(it_dir / "fuzz-trace.txt")
                ev = evaluate(rep, vm.output, facts, bus, points, generated=True,
                              require_hooks=cfg.require_fuzz_hooks, qemu_crash=crash, qemu_backtrace=bt)
                fatal = sorted(rreport.fatal_issues(ev.kernel_issues),
                               key=lambda l: l.split("]", 1)[0] if l.startswith("[") else "~")
                if fatal and (ev.reached >= target or not rep.finished):
                    # the guest died: after every stage passed, or before the
                    # test agent could report (later stages are unknown, not failed)
                    ev.crash = fatal[0].split("] ", 1)[-1][:160]
                    ev.details = ((f"Every stage up to {target.name} passed, but the guest kernel crashed while "
                                   f"the driver ran with your device ({ev.crash}), so the device does not count "
                                   "as working." if ev.reached >= target else
                                   f"The guest kernel crashed while the driver ran with your device "
                                   f"({ev.crash}), after {ev.reached.name}; the test could not finish, so the "
                                   "later stages are unknown.")
                                  + " The driver's kernel messages before the crash (what your device made it "
                                  "do):\n```\n" + crash_context(rep, facts, fatal[0], serial=vm.output) + "\n```")
                    ev.hints.append("A real device only sends data (events, interrupts, packets) when the driver "
                                    "has asked for it or enabled it; data sent at other times (e.g. before the "
                                    "interface is up) takes driver paths that are not meant to run.")
                (it_dir / "report.json").write_text(rep.model_dump_json(indent=2))
                (it_dir / "eval.json").write_text(ev.model_dump_json(indent=2))
                if int(ev.reached) > best_stage:
                    best_stage = int(ev.reached)
                    best = run_dir / "best"
                    best.mkdir(exist_ok=True)
                    shutil.copy2(it_dir / "device.c", best / "device.c")
                    qemu.snapshot_binary(prof.qemu_binary, best)
                    (best / "device_args.json").write_text(json.dumps(spec.device_args))
                    (best / "device_append.txt").write_text(spec.device_append)
                    (best / "iteration").write_text(str(n))
                    rec.best_iteration, rec.best_stage = n, best_stage

            it.reached = int(ev.reached)
            it.failed = int(ev.failed) if ev.failed is not None else None
            it.coverage, it.functions_hit, it.functions_total = ev.coverage, ev.functions_hit, ev.functions_total
            it.payload_points_hit = sum(1 for p in points.values() if p.get("kind") == "payload" and p.get("hits"))
            it.kernel_issues = ev.kernel_issues[:20]
            for s in Stage:
                if Stage.S2_BOOT <= s <= ev.reached:
                    self.stage(n, s.name, "ok")
            if ev.failed is not None:
                self.stage(n, ev.failed.name, "fail", ev.details.splitlines()[0][:200] if ev.details else "")
            it.summary = f"reached {ev.reached.name}" + (f", failed {ev.failed.name}" if ev.failed else "") \
                + (f", then the guest kernel crashed ({ev.crash[:80]})" if ev.crash else "")
            self.log(f"iteration {n}: {it.summary}; coverage {ev.coverage:.0%} "
                     f"({ev.functions_hit}/{ev.functions_total} functions)")
            if ev.kernel_issues:
                self.log(f"kernel issues: {ev.kernel_issues[0][:200]}")
            self._finish_iter(it, t_it)

            if ev.reached >= target and not rreport.fatal_issues(ev.kernel_issues):
                if ev.kernel_issues:
                    self.log(f"the driver reported kernel problems that did not stop it "
                             f"({len(ev.kernel_issues)} lines, see iter-{n:02d}/serial.log); the device works")
                rec.status = "success"
                return
            fw_missing = firmware.failed_loads(vm.output, fw_plan.names, any_name=True) \
                if fw_call and ev.reached >= Stage.S2_BOOT else []
            # firmware requested under a name found nowhere (often built at run
            # time): a placeholder from the next iteration on
            new_ph = [f for f in fw_missing if firmware.concrete(f) and f not in rec.placeholder_firmware] \
                if cfg.driver.firmware_placeholders else []
            if new_ph:
                rec.placeholder_firmware += new_ph
                fw_dir = run_dir / "firmware"   # the campaign's initrd takes it from here too
                for f in new_ph:
                    firmware.write_placeholder(fw_dir, f)
                vm_initrd = run_dir / "initrd-fw.img"
                base = initrd.read_bytes()
                vm_initrd.write_bytes(base + b"\0" * (-len(base) % 4)
                                      + firmware.placeholder_cpio(rec.placeholder_firmware))
                self.log(f"the driver requested firmware found nowhere: {', '.join(new_ph)}; installed as "
                         "placeholders (zeros) from the next iteration on")
                ev.hints.append(f"The driver could not load firmware file(s) {', '.join(new_ph)}. From the next "
                                "test on the guest has zero-filled placeholder files under those names: the "
                                "driver will upload them to your device, which must accept any content.")
                fw_missing = [f for f in fw_missing if f not in new_ph]
                prev_fw_sig = prev_ph_sig = None
            elif rec.placeholder_firmware and ev.failed is not None and ev.failed <= Stage.S5_IFACE:
                # a driver that checks the content rejects the placeholder: the
                # same failure twice, with the driver talking about its firmware
                talk = firmware.mentions_firmware(l for l in rep.dmesg.splitlines()
                                                  if src.module.replace("-", "_") in l.replace("-", "_")
                                                  or l in rep.probe_errors)
                sig = firmware.stuck_signature(ev.reached, [f for f, h in rep.hits.items() if h],
                                               rec.placeholder_firmware) if talk else None
                ev.hints.append(f"Firmware file(s) {', '.join(rec.placeholder_firmware)} are placeholders "
                                "(zero bytes; no real file exists here). The device cannot change what the "
                                "driver reads from them; make it accept any upload.")
                if firmware.blocked_by_firmware(prev_ph_sig, sig):
                    raise Blocked(
                        f"two different devices failed the same way at {ev.failed.name}, with the driver "
                        f"reporting firmware problems ({talk[-1].strip()[:160]}): it most likely rejects the "
                        f"placeholder firmware ({', '.join(rec.placeholder_firmware)}). Give the folder with "
                        "the real files (--firmware DIR, or the firmware field in the TUI) and run again")
                prev_ph_sig = sig
            if fw_missing and ev.failed is not None and ev.failed <= Stage.S5_IFACE:
                ev.hints.append(f"The driver could not load firmware file(s) {', '.join(fw_missing)}: the guest "
                                "has no such file. Your device cannot change that; if the driver can continue "
                                "without it (optional firmware), make the device handle that path.")
                sig = firmware.stuck_signature(ev.reached, [f for f, h in rep.hits.items() if h], fw_missing)
                if firmware.blocked_by_firmware(prev_fw_sig, sig):
                    raise Blocked(
                        f"two different devices failed the same way at {ev.failed.name} (same driver functions "
                        f"run), each time with firmware the driver loads missing in the guest "
                        f"({', '.join(fw_missing)}): most likely the driver cannot go on without it. Give the "
                        "folder with the firmware files (--firmware DIR, or the firmware field in the TUI) "
                        "and run again")
                prev_fw_sig = sig
            else:
                prev_fw_sig = None
            prev_eval = ev.reached
            details = ev.details
            if ev.kernel_issues:
                details += "\n\nThe kernel reported problems while the driver ran with your device:\n```\n" \
                           + "\n".join(ev.kernel_issues[:15]) + "\n```"
            if it.lint:
                details += "\nStatic checks: " + " ".join(it.lint)
            failed = ev.failed or Stage.S6_DATA
            prev_failure = (failed.name, failed.title, details, ev.hints)

        rec.status = "failed"

    def _end_iter_span(self) -> None:
        st = getattr(self, "_iter_span_stack", None)
        if st is not None:
            self._iter_span_stack = None
            st.close()

    def _finish_iter(self, it: IterationRecord, t0: float) -> None:
        it.seconds = time.monotonic() - t0
        if getattr(self, "_iter_span_stack", None) is not None:
            telemetry.set_attrs(self._iter_span, **{
                "vdevgen.reached": Stage(it.reached).name, "vdevgen.failed": Stage(it.failed).name if it.failed else None,
                "vdevgen.summary": it.summary, "vdevgen.code_extracted": it.code_extracted,
                "vdevgen.build_ok": it.build_ok, "vdevgen.coverage": it.coverage,
                "vdevgen.input_tokens": it.input_tokens, "vdevgen.output_tokens": it.output_tokens,
                "vdevgen.llm_seconds": it.llm_seconds, "vdevgen.seconds": round(it.seconds, 1)})
        self._save()
        self.on_event("iteration_done", {"n": it.n, "reached": it.reached, "summary": it.summary})


def file_log(path: Path, log) -> Callable[[str], None]:
    """Log callback for long builds: everything to `path`, only status lines
    ([vdevgen] ...) and errors to `log`."""
    fh = path.open("a")

    def out(line: str) -> None:
        fh.write(line + "\n")
        fh.flush()
        if line.startswith("[vdevgen]") or re.search(r"\berror\b|\*\*\*", line, re.I):
            log(line)
    return out


def prepare_kernel(arch: str, src: DriverSource, tree: "ktree.KernelTree", work: Path, kdir: Path,
                   initrd: Path, fw_dir: Path | None, log, build_log=None, warn=None,
                   rebuild_tree: bool = False, bridge: bool = False) -> Path:
    """Build `tree` (its flavor: gen for device generation, fuzz for a
    campaign) with the driver: an in-tree driver's CONFIG_=m, or a custom
    project built against it. Copies the kernel image to `kdir` (with
    kernelrelease and tree.json) and assembles `initrd` (modules, driver,
    firmware, syscall filter; with `bridge`, the vdevgen bridge helper module
    for SPI/platform devices). Logs go to `work`/*.log. Returns the image.
    Raises NotEligible when the driver does not build."""
    build_log = build_log or (lambda path: file_log(path, log))
    warn = warn or (lambda w: log(f"WARNING: {w}"))
    extra_kos: list[Path] = []
    with kernel.lock(arch, tree):
        if src.kind.value == "intree":
            log(f"enabling CONFIG_{src.kconfig}=m and building the {tree.flavor} kernel ({arch})")
            r = kernel.build(arch, [src.kconfig] if src.kconfig else [],
                             log=build_log(work / "kernel-build.log"), tree=tree)
            if not r.ok:
                raise NotEligible(f"CONFIG_{src.kconfig}=m does not build on {arch}"
                                  + _first_error(r.output, ": ") + f" (see {work.name}/kernel-build.log)")
        else:
            # a custom tree is rebuilt every run (incremental): its copy
            # follows the user's tree
            if rebuild_tree or not kernel.is_built(arch, tree):
                log(f"building the {tree.flavor} kernel ({tree.build.name}); the first build takes a while")
                r = kernel.build(arch, log=build_log(work / "kernel-build.log"), tree=tree)
                if not r.ok:
                    raise RuntimeError("kernel build failed" + _first_error(r.output, " at: ")
                                       + " (see kernel-build.log)")
            log(f"building out-of-tree driver {src.project} against the {tree.flavor} kernel")
            r, extra_kos = kernel.build_external(arch, Path(src.project), work / "driver-build",
                                                 log=build_log(work / "driver-build.log"), tree=tree,
                                                 module=src.module, sources=list(src.files))
            if not r.ok or not extra_kos:
                extra_kos = prebuilt_module(src, arch, tree, r.output, work / "prebuilt", warn)
        if bridge:
            log("building the vdevgen bridge helper module (SPI/platform devices)")
            r, kos = kernel.build_external(arch, paths().agent / "kmod", work / "bridge-build",
                                           log=build_log(work / "bridge-build.log"), tree=tree)
            if not r.ok or not kos:
                raise RuntimeError("the vdevgen bridge helper module does not build against this kernel"
                                   + _first_error(r.output, ": ") + f" (see {work.name}/bridge-build.log)")
            extra_kos += kos
        kdir.mkdir(parents=True, exist_ok=True)
        kimage = kdir / kernel.image(arch, tree).name
        shutil.copy2(kernel.image(arch, tree), kimage)
        (kdir / "kernelrelease").write_text(kernel.release(arch, tree))
        (kdir / "tree.json").write_text(tree.to_json())
        clashes = ktree.syscall_clashes(tree, arch)
        if clashes:
            log("the kernel uses syscall numbers of current Linux for its own syscalls: "
                + ", ".join(f"{n} = {mine} (current Linux: {ref})" for n, mine, ref in clashes)
                + ". The guest's user space is built for current Linux and would call them by "
                "accident; in the guest they return ENOSYS to user space (the kernel is unchanged)")
        r = kernel.make_initrd(arch, initrd, extra_kos, log=build_log(work / "initrd.log"), tree=tree,
                               enosys=[n for n, _, _ in clashes], firmware=fw_dir)
        if not r.ok:
            raise RuntimeError("initrd assembly failed")
    return kimage


def needs_bridge(bus: str | None) -> bool:
    """the bus attaches its devices through the vdevgen bridge (buses/bridge.py)"""
    from ..buses.bridge import BridgeBus
    try:
        return isinstance(buses.get(bus), BridgeBus) if bus else False
    except KeyError:
        return False


def prebuilt_module(src: DriverSource, arch: str, tree, build_output: str, pre: Path, warn) -> list[Path]:
    """The custom driver does not build: use a .ko already in the project
    if it was built for this kernel release (with a warning), else explain."""
    rel = kernel.release(arch, tree)
    why = _first_error(build_output, ": ")
    kos = [k for k in sorted(Path(src.project).rglob("*.ko")) if Path(src.project).is_dir()]
    mine = [k for k in kos if k.stem.replace("-", "_") == src.module.replace("-", "_")] or kos
    found = [(k, ko_vermagic(k)) for k in mine]
    usable = [k for k, vm in found if vm.split(" ")[0] == rel]
    if usable:
        # the initrd is assembled in the container: copy it under the run
        pre.mkdir(parents=True, exist_ok=True)
        shutil.copy2(usable[0], pre / usable[0].name)
        warn(f"the driver does not build here{why}; using the prebuilt {usable[0].name} from the project "
             f"(vermagic {ko_vermagic(usable[0])!r}). It must have been built against this tree with the "
             "same config: vdevgen's kernels add ftrace/debug options (and KASAN/KCOV in the fuzz kernel), "
             "which change kernel structure layouts, and the module's own code is not KASAN-instrumented. "
             "Prefer fixing the build (see driver-build.log)")
        return [pre / usable[0].name]
    msg = f"the custom driver does not build against Linux {rel}{why} (see driver-build.log)"
    if found:
        vms = ", ".join(f"{k.name}: {vm.split(' ')[0] or '?'}" for k, vm in found[:3])
        msg += (f". The project's prebuilt module ({vms}) is for another kernel and cannot be loaded into "
                f"{rel}; give the driver's kernel source tree (--kernel-src, or 'kernel source' in the TUI)")
    raise NotEligible(msg)


def _first_error(output: str, prefix: str) -> str:
    """the first compiler/make error line of a build's output (of its last
    attempt, when module-build.sh fell back to the project's Makefile)"""
    marker = "trying the project's own"
    if marker in output:
        output = output[output.rindex(marker):]
    for line in output.splitlines():
        if re.search(r"(fatal )?error:|\*\*\* \[|undefined!|ERROR:", line) and "warning:" not in line:
            return prefix + line.strip()[:240]
    return ""


def ko_vermagic(ko: Path) -> str:
    """vermagic string of a kernel module file ('' if none)"""
    m = re.search(rb"vermagic=([^\x00]*)", ko.read_bytes())
    return m.group(1).decode(errors="replace").strip() if m else ""


def firmware_plan(src: DriverSource, spec: DriverSpec | None = None) -> "firmware.Plan":
    """the firmware files a run installs for this driver (analysis/firmware.py)"""
    project = Path(src.project) if src.kind.value == "custom" and src.project else None
    return firmware.make_plan(src.all_files(), project, list(spec.firmware) if spec else [],
                              auto=spec.firmware_auto if spec else True,
                              placeholders=spec.firmware_placeholders if spec else True)


def firmware_lines(plan: "firmware.Plan") -> list[str]:
    """log lines: what is installed, from where"""
    out = []
    if plan.files:
        folders = sorted({str(p.parent) for p in plan.files.values()})
        out.append(f"firmware: {len(plan.files)} files ({plan.total_bytes >> 10} KiB) for /lib/firmware, from "
                   + ", ".join(folders[:4]) + (" ..." if len(folders) > 4 else ""))
    if plan.found:
        out.append(f"firmware the driver names, found: {', '.join(plan.found)}")
    out += [f"firmware: {n}" for n in plan.notes]
    return out


def driver_warnings(src: DriverSource, plan: "firmware.Plan | None" = None) -> list[str]:
    """bus-independent limits seen in the driver source: firmware it loads
    that the guest will not have"""
    text = firmware.source_text(src.all_files())
    call = firmware.loads_firmware(text)
    if not call:
        return []
    plan = plan or firmware_plan(src)
    if plan.names and not plan.missing:
        return []
    if plan.found:
        return [f"the driver loads firmware ({call}); not found: {', '.join(plan.missing)}. If probe needs "
                "one of them, give the folder that has it with --firmware DIR (TUI: firmware field)"]
    shown = ", ".join(plan.names[:6]) + (f" (+{len(plan.names) - 6} more)" if len(plan.names) > 6 else "")
    if plan.files:
        return [f"the driver loads firmware ({call}{': ' + shown if shown else ''}); none of the named files "
                f"was found, {len(plan.files)} files from the given folder(s) are installed"]
    return [f"the driver loads firmware ({call}{': ' + shown if shown else ''}), but no firmware file was "
            "found: give the folder with --firmware DIR (TUI: firmware field). Without it every request "
            "fails, and drivers that need firmware stop in probe or at interface up"]
