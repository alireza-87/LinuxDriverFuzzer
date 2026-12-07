"""Render the Jinja2 prompt templates in prompts/."""
from __future__ import annotations

import re

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from ..analysis.facts import DriverFacts
from ..buses.base import BusPlugin
from ..config import paths, qemu_src, settings


def env() -> Environment:
    return Environment(loader=FileSystemLoader(str(paths().prompts)), undefined=StrictUndefined,
                       keep_trailing_newline=True, trim_blocks=False, lstrip_blocks=False)


def type_names(module: str) -> tuple[str, str, str]:
    """(QOM type name, C macro suffix, file name) for a driver module."""
    slug = re.sub(r"[^a-z0-9]+", "-", module.lower()).strip("-")
    return f"vdevgen-{slug}", "VDEVGEN_" + slug.upper().replace("-", "_"), f"vdevgen_{slug.replace('-', '_')}.c"


def fuzz_header() -> str:
    text = (paths().root / "qemu-support" / "include" / "hw" / "vdevgen" / "fuzz.h").read_text()
    # keep the API, drop the license/guard noise
    body = text[text.index("typedef enum"):text.rindex("#endif")]
    return body.strip()


def render_initial(facts: DriverFacts, bus: BusPlugin, driver_source: str, source_stats: dict,
                   arch: str, machine: str, template: str | None = None,
                   linux_version: str | None = None) -> tuple[str, str]:
    s = settings()
    type_name, macro, filename = type_names(facts.module)
    ctx = dict(
        facts=facts, bus=bus, arch=arch, machine=machine,
        qemu_version=s.versions.qemu, linux_version=linux_version or s.versions.linux,
        type_name=type_name, type_macro=macro, filename=filename,
        device_cmdline=" ".join(bus.device_args(type_name, "", facts)),
        kernel_args=bus.kernel_args(type_name, facts),
        fuzz_header=fuzz_header(),
        references=bus.reference_sources(qemu_src()),
        driver_source=driver_source, source_stats=source_stats,
        data_path=facts.data_path_functions()[:30],
    )
    e = env()
    system = e.get_template(s.prompt.system_template).render(**ctx)
    prompt = e.get_template(template or s.prompt.template).render(**ctx)
    return system, prompt


def render_feedback(initial_prompt: str, iteration: int, filename: str, previous_code: str,
                    reached: str, failed_stage: str, failed_title: str, failure_details: str,
                    hints: list[str]) -> str:
    return env().get_template(settings().prompt.feedback_template).render(
        initial_prompt=initial_prompt, iteration=iteration, filename=filename,
        previous_code=previous_code, reached=reached, failed_stage=failed_stage,
        failed_title=failed_title, failure_details=failure_details, hints=hints)
