"""Telemetry (OpenLIT/OpenTelemetry) without an OpenLIT stack: spans go to an
in-memory exporter."""
import socket
from types import SimpleNamespace

import pytest

from vdevgen import telemetry


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_unreachable_endpoint_and_noop_span(monkeypatch):
    assert not telemetry._reachable(f"http://127.0.0.1:{_free_port()}")
    monkeypatch.setitem(telemetry._state, "on", False)
    with telemetry.span("x", a=1) as sp:          # no tracer touched, nothing raised
        sp.set_attribute("b", 2)
        telemetry.set_attrs(sp, c=None)


def test_spans_nest_and_llm_attrs(monkeypatch):
    pytest.importorskip("opentelemetry.sdk")
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    exp = InMemorySpanExporter()
    tp = TracerProvider()
    tp.add_span_processor(SimpleSpanProcessor(exp))
    monkeypatch.setattr(trace, "get_tracer", lambda name, *a, **k: tp.get_tracer(name))
    monkeypatch.setitem(telemetry._state, "on", True)

    resp = SimpleNamespace(input_tokens=100, output_tokens=20, seconds=3.25, warnings=["w1"],
                           meta={"done_reason": "stop"}, model="claude-opus-5-5", cost_usd=0.5)
    with telemetry.span("vdevgen.run", **{"vdevgen.driver": "lm75", "vdevgen.none": None,
                                          "vdevgen.list": [1, 2]}):
        with telemetry.span("vdevgen.llm") as a:
            telemetry.llm_attrs(a, "claude", "opus", resp)
        with telemetry.span("vdevgen.llm") as b:
            telemetry.llm_attrs(b, "ollama", "qwen", resp)
        with pytest.raises(ValueError):
            with telemetry.span("vdevgen.vm"):
                raise ValueError("boom")

    spans = {(s.name, s.attributes.get("gen_ai.provider.name")): s for s in exp.get_finished_spans()}
    run = spans[("vdevgen.run", None)]
    assert run.attributes["vdevgen.driver"] == "lm75" and "vdevgen.none" not in run.attributes
    assert run.attributes["vdevgen.list"] == "[1, 2]"
    claude = spans[("vdevgen.llm", "anthropic")]
    assert claude.parent.span_id == run.context.span_id
    assert claude.attributes["gen_ai.usage.input_tokens"] == 100 and claude.attributes["gen_ai.usage.cost"] == 0.5
    # Ollama: OpenLIT's own span carries the GenAI attributes; ours must not (no double counting)
    ollama = spans[("vdevgen.llm", None)]
    assert "gen_ai.usage.input_tokens" not in ollama.attributes
    assert ollama.attributes["vdevgen.input_tokens"] == 100 and ollama.attributes["vdevgen.done_reason"] == "stop"
    vm = spans[("vdevgen.vm", None)]
    assert vm.status.status_code.name == "ERROR" and vm.events[0].name == "exception"
