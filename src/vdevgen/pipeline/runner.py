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

from .. import dockerenv
from ..analysis import firmware
from ..analysis.facts import DriverFacts, analyze, source_bundle
from ..analysis.source import DriverSource, from_custom, from_intree
from ..buses import registry as buses
from ..build import kernel, ktree, qemu
from ..config import linux_src, paths, settings
from ..llm import registry as llms
from ..llm.base import LLMError, LLMRequest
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
        if problem:
            raise NotEligible(f"{bus.title}: {problem}")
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
        if fw_plan.files:
            fw_dir = run_dir / "firmware"       # under runs/: visible to the builder container
            firmware.stage(fw_plan, fw_dir)

        def warn(w: str) -> None:
            self.log(f"WARNING: {w}")
            self.on_event("warning", {"message": w})
        initrd = run_dir / "initrd.img"
        kimage = prepare_kernel(arch, src, tree, work=run_dir, kdir=run_dir / "kernel", initrd=initrd,
                                fw_dir=fw_dir, log=self.log, build_log=self.build_log, warn=warn,
                                rebuild_tree=tree.custom and not self.tree_ready)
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

        for n in range(1, cfg.max_iterations + 1):
            self.check_cancel()
            it_dir = run_dir / f"iter-{n:02d}"
            it_dir.mkdir()
            it = IterationRecord(n=n, started=datetime.now())
            rec.iterations.append(it)
            t_it = time.monotonic()
            self.on_event("iteration", {"n": n, "max": cfg.max_iterations})

            # prompt for this iteration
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
                resp = backend.generate(LLMRequest(system=system, prompt=prompt, model=cfg.model,
                                                   options={**cfg.options, "_cancel": self.cancel}),
                                        progress=lambda m: self.stage(n, "llm", "running", m))
            except LLMError as e:
                self.check_cancel()
                it.llm_error = str(e)
                it.seconds = time.monotonic() - t_it
                self.stage(n, "llm", "fail", str(e)[:200])
                self._save()
                raise RuntimeError(f"LLM backend failed: {e}") from e
            it.llm_seconds, it.input_tokens, it.output_tokens = resp.seconds, resp.input_tokens, resp.output_tokens
            it.cost_usd, it.llm_warnings = resp.cost_usd, resp.warnings
            (it_dir / "response.md").write_text(resp.text)
            if resp.thinking:
                (it_dir / "thinking.md").write_text(resp.thinking)
            (it_dir / "llm.json").write_text(json.dumps(resp.model_dump(exclude={"text", "thinking"}), indent=2, default=str))
            for w in resp.warnings:
                self.log(f"LLM warning: {w}")
            prev_cut_off = resp.meta.get("done_reason") == "length"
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
                b = qemu.build(filename=filename)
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
                self.stage(n, "S1_COMPILE", "ok", f"{b.seconds:.0f}s")

                self.check_cancel()
                self.stage(n, "VM", "running", "booting")
                props = device_properties(None, arch, type_name)
                spec = VMSpec(arch=arch, kernel=kimage, initrd=initrd, module=src.module,
                              device_args=bus.device_args(type_name, props, facts),
                              device_append=bus.kernel_args(type_name, facts),
                              fuzz_trace=it_dir / "fuzz-trace.txt",
                              memory=settings().run.vm_memory, smp=settings().run.vm_smp,
                              settle_s=settings().run.settle_s, exercise_s=settings().run.exercise_s)
                (it_dir / "qemu-cmdline.txt").write_text(dockerenv.shell_join(spec.argv()))
                vm = run_verify(spec, timeout=cfg.vm_timeout_s)
                (it_dir / "serial.log").write_text(vm.output)
                rep = rreport.parse(vm.output)
                if vm.timed_out:
                    rep.kernel_issues.append(f"VM timed out after {cfg.vm_timeout_s}s (hang?)")
                points = rreport.parse_fuzz_trace(it_dir / "fuzz-trace.txt")
                ev = evaluate(rep, vm.output, facts, bus, points, generated=True,
                              require_hooks=cfg.require_fuzz_hooks)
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
            fw_missing = firmware.failed_loads(vm.output, fw_plan.names) \
                if fw_plan.names and ev.reached >= Stage.S2_BOOT else []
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

    def _finish_iter(self, it: IterationRecord, t0: float) -> None:
        it.seconds = time.monotonic() - t0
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
                   rebuild_tree: bool = False) -> Path:
    """Build `tree` (its flavor: gen for device generation, fuzz for a
    campaign) with the driver: an in-tree driver's CONFIG_=m, or a custom
    project built against it. Copies the kernel image to `kdir` (with
    kernelrelease and tree.json) and assembles `initrd` (modules, driver,
    firmware, syscall filter). Logs go to `work`/*.log. Returns the image.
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
                              auto=spec.firmware_auto if spec else True)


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
