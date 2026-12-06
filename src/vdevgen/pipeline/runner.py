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
from ..analysis.facts import DriverFacts, analyze, source_bundle
from ..analysis.source import DriverSource, from_custom, from_intree
from ..buses import registry as buses
from ..build import kernel, qemu
from ..config import linux_src, paths, settings
from ..llm import registry as llms
from ..llm.base import LLMError, LLMRequest
from ..run import report as rreport
from ..run.vm import ARCHES, VMSpec, device_properties, run_verify
from . import codeparse, prompting
from .models import DriverSpec, IterationRecord, RunConfig, RunRecord
from .stages import Stage, evaluate, s6_measurable

EventFn = Callable[[str, dict], None]


class Cancelled(Exception):
    pass


def resolve_driver(spec: DriverSpec) -> DriverSource:
    if spec.kind == "intree":
        return from_intree(linux_src(), spec.rel_dir, spec.module, spec.kconfig, spec.files)
    return from_custom(Path(spec.path), spec.module)


def new_run_id(cfg: RunConfig, module: str) -> str:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    model = re.sub(r"[^A-Za-z0-9.]+", "-", cfg.model)
    return f"{stamp}-{module}-{cfg.backend}-{model}"


class Pipeline:
    def __init__(self, cfg: RunConfig, on_event: EventFn | None = None,
                 cancel: threading.Event | None = None) -> None:
        self.cfg = cfg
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
        rid = new_run_id(cfg, src.module)
        self.run_dir = run_dir = paths().runs / rid
        run_dir.mkdir(parents=True)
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

        # 1. analysis ------------------------------------------------------
        self.stage(0, "analyze", "running")
        facts = analyze(src, linux_src())
        (run_dir / "facts.json").write_text(facts.model_dump_json(indent=2))
        rec.bus = facts.bus
        rec.facts_summary = facts.summary_lines()
        for line in rec.facts_summary:
            self.log(f"  {line}")
        if not facts.bus:
            raise RuntimeError("could not detect the driver's bus (no registration macro found)")
        bus = buses.get(facts.bus)
        if not bus.implemented:
            raise RuntimeError(bus.not_implemented_reason())
        if arch not in bus.arches:
            raise RuntimeError(f"{bus.title} devices are supported on {bus.arches}, not {arch}")
        self.stage(0, "analyze", "ok", f"{facts.bus}, {len(facts.ids)} ids")
        self._save()

        # 2. kernel + driver module + initrd --------------------------------
        self.check_cancel()
        self.stage(0, "driver", "running")
        extra_kos: list[Path] = []
        with kernel.lock(arch):
            if src.kind.value == "intree":
                self.log(f"enabling CONFIG_{src.kconfig}=m and building the kernel ({arch})")
                r = kernel.build(arch, [src.kconfig] if src.kconfig else [],
                                 log=self.build_log(run_dir / "kernel-build.log"))
                if not r.ok:
                    raise RuntimeError("kernel/driver build failed (see log)")
            else:
                if not kernel.is_built(arch):
                    r = kernel.build(arch, log=self.build_log(run_dir / "kernel-build.log"))
                    if not r.ok:
                        raise RuntimeError("kernel build failed")
                self.log(f"building out-of-tree driver {src.project}")
                r, extra_kos = kernel.build_external(arch, Path(src.project), run_dir / "driver-build",
                                                     log=self.build_log(run_dir / "driver-build.log"))
                if not r.ok or not extra_kos:
                    raise RuntimeError("the custom driver does not build against Linux "
                                       f"{settings().versions.linux} (see driver-build.log)")
            kdir = run_dir / "kernel"
            kdir.mkdir(exist_ok=True)
            kimage = kdir / kernel.image(arch).name
            shutil.copy2(kernel.image(arch), kimage)
            (kdir / "kernelrelease").write_text(kernel.release(arch))
            initrd = run_dir / "initrd.img"
            r = kernel.make_initrd(arch, initrd, extra_kos, log=self.build_log(run_dir / "initrd.log"))
            if not r.ok:
                raise RuntimeError("initrd assembly failed")
        self.stage(0, "driver", "ok", src.module)

        # 3. prompt ----------------------------------------------------------
        driver_text, stats = source_bundle(src, facts, cfg.source_budget_tokens)
        rec.source_stats = stats
        prof = ARCHES[arch]
        system, initial = prompting.render_initial(facts, bus, driver_text, stats, arch, prof.machine)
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
                              device_args=bus.device_args(type_name, props),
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
                (it_dir / "report.json").write_text(rep.model_dump_json(indent=2))
                (it_dir / "eval.json").write_text(ev.model_dump_json(indent=2))
                if int(ev.reached) > best_stage:
                    best_stage = int(ev.reached)
                    best = run_dir / "best"
                    best.mkdir(exist_ok=True)
                    shutil.copy2(it_dir / "device.c", best / "device.c")
                    qemu.snapshot_binary(prof.qemu_binary, best)
                    (best / "device_args.json").write_text(json.dumps(spec.device_args))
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
            it.summary = f"reached {ev.reached.name}" + (f", failed {ev.failed.name}" if ev.failed else "")
            self.log(f"iteration {n}: {it.summary}; coverage {ev.coverage:.0%} "
                     f"({ev.functions_hit}/{ev.functions_total} functions)")
            if ev.kernel_issues:
                self.log(f"kernel issues: {ev.kernel_issues[0][:200]}")
            self._finish_iter(it, t_it)

            if ev.reached >= target and not ev.kernel_issues:
                rec.status = "success"
                return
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
