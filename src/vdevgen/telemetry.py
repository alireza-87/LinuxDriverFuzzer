"""OpenTelemetry tracing through OpenLIT (https://github.com/openlit/openlit).

`setup()` runs once per process (CLI and TUI). When enabled and the OTLP
endpoint answers, it calls `openlit.init()`:

  * the Ollama SDK is auto-instrumented (each chat call becomes a GenAI span
    with the model, tokens, timings and, if capture_content, prompt/answer);
  * vdevgen's own spans (`span()`) give every run a trace: run → iteration →
    llm / compile / vm, with the driver, bus, stage reached and failure;
  * the Claude backend (a CLI subprocess, not instrumentable) gets a GenAI
    span with the model, tokens and cost by hand;
  * GPU metrics (load, memory, power) when pynvml is available.

VDEVGEN_TELEMETRY=0 turns it off for one process (the test suite does).

Nothing is ever printed to the terminal (the TUI owns it): OpenLIT's console
exporter is never used (an endpoint is always given), and OpenTelemetry/OpenLIT
log messages go to <work>/telemetry.log. When disabled or unreachable, `span()`
is a no-op.
"""
from __future__ import annotations

import logging
import os
import socket
import threading
from contextlib import contextmanager
from urllib.parse import urlparse

_lock = threading.Lock()
_state = {"done": False, "on": False, "why": "not set up"}

# HTTP-client/server instrumentations OpenLIT enables when the library is
# installed: docker-py (requests) would turn every Docker API call into a span,
# and Ollama's own HTTP calls (httpx) are already covered by its instrumentor
_HTTP_INSTRUMENTORS = ["requests", "urllib", "urllib3", "httpx", "aiohttp-client", "asgi",
                       "django", "fastapi", "flask", "pyramid", "starlette", "falcon", "tornado"]


def _reachable(endpoint: str, timeout: float = 0.5) -> bool:
    u = urlparse(endpoint)
    port = u.port or (443 if u.scheme == "https" else 4318)
    try:
        with socket.create_connection((u.hostname or "127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def _quiet_logging() -> None:
    """OpenTelemetry/OpenLIT warnings (e.g. failed exports) into a file, never the terminal."""
    from .config import paths
    try:
        h: logging.Handler = logging.FileHandler(paths().work / "telemetry.log")
        h.setFormatter(logging.Formatter("%(asctime)s %(name)s %(levelname)s %(message)s"))
    except OSError:
        h = logging.NullHandler()
    for name in ("opentelemetry", "openlit"):
        lg = logging.getLogger(name)
        lg.handlers[:] = [h]
        lg.propagate = False
        lg.setLevel(logging.WARNING)


def setup() -> bool:
    """Initialise OpenLIT once; returns whether tracing is on (see status())."""
    from .config import settings
    with _lock:
        if _state["done"]:
            return _state["on"]
        _state["done"] = True
        cfg = settings().telemetry
        if os.environ.get("VDEVGEN_TELEMETRY", "").lower() in ("0", "false", "off", "no"):
            _state["why"] = "disabled by VDEVGEN_TELEMETRY"
            return False
        if not cfg.enabled:
            _state["why"] = "disabled in config/defaults.toml [telemetry]"
            return False
        if not cfg.otlp_endpoint:
            _state["why"] = "no otlp_endpoint configured"
            return False
        if not _reachable(cfg.otlp_endpoint):
            _state["why"] = f"OpenLIT is not reachable at {cfg.otlp_endpoint}"
            return False
        try:
            import openlit
        except ImportError:
            _state["why"] = "the openlit package is not installed (pip install -r requirements.txt)"
            return False
        _quiet_logging()
        gpu = cfg.gpu_stats
        if gpu:
            try:
                import pynvml  # noqa: F401
            except ImportError:
                gpu = False
        try:
            openlit.init(otlp_endpoint=cfg.otlp_endpoint, application_name=cfg.application_name,
                         service_name=cfg.application_name, environment=cfg.environment,
                         capture_message_content=cfg.capture_content,
                         disabled_instrumentors=_HTTP_INSTRUMENTORS, collect_gpu_stats=gpu)
        except Exception as e:  # tracing must never stop vdevgen
            _state["why"] = f"openlit.init failed: {e}"
            return False
        _state["on"] = True
        _state["why"] = f"tracing to {cfg.otlp_endpoint}" + (" (with GPU metrics)" if gpu else "")
        return True


def status() -> tuple[bool, str]:
    return _state["on"], _state["why"]


def flush(timeout_ms: int = 5000) -> None:
    """Send buffered spans now (before os._exit, which skips the SDK's atexit hook)."""
    if not _state["on"]:
        return
    try:
        from opentelemetry import trace
        tp = trace.get_tracer_provider()
        if hasattr(tp, "force_flush"):
            tp.force_flush(timeout_ms)
    except Exception:
        pass


class _NoSpan:
    def set_attribute(self, *a, **k) -> None:
        pass

    def set_attributes(self, *a, **k) -> None:
        pass

    def set_status(self, *a, **k) -> None:
        pass

    def record_exception(self, *a, **k) -> None:
        pass


def _clean(attrs: dict) -> dict:
    out = {}
    for k, v in attrs.items():
        if v is None:
            continue
        out[k] = v if isinstance(v, (bool, int, float, str)) else str(v)
    return out


@contextmanager
def span(name: str, **attrs):
    """A vdevgen span (child of the current one); a no-op when tracing is off.
    Attributes: plain values; None is skipped, anything else is str()'d."""
    if not _state["on"]:
        yield _NoSpan()
        return
    from opentelemetry import trace
    # exceptions are recorded on the span and set its status to ERROR
    with trace.get_tracer("vdevgen").start_as_current_span(name, attributes=_clean(attrs)) as sp:
        yield sp


def set_attrs(sp, **attrs) -> None:
    sp.set_attributes(_clean(attrs))


def llm_attrs(sp, backend: str, model: str, resp) -> None:
    """vdevgen's LLM span. The Ollama SDK call gets its own GenAI span from
    OpenLIT (a child of this one), so GenAI attributes (which OpenLIT's LLM
    dashboards count) are set here only for backends OpenLIT cannot see:
    the Claude CLI."""
    attrs = {"vdevgen.input_tokens": resp.input_tokens, "vdevgen.output_tokens": resp.output_tokens,
             "vdevgen.llm_seconds": round(resp.seconds or 0, 1), "vdevgen.warnings": "; ".join(resp.warnings),
             "vdevgen.done_reason": (resp.meta or {}).get("done_reason")}
    if backend == "claude":
        attrs.update({"gen_ai.operation.name": "chat", "gen_ai.provider.name": "anthropic",
                      "gen_ai.system": "anthropic", "gen_ai.request.model": model,
                      "gen_ai.response.model": resp.model, "gen_ai.usage.input_tokens": resp.input_tokens,
                      "gen_ai.usage.output_tokens": resp.output_tokens,
                      "gen_ai.usage.total_tokens": (resp.input_tokens or 0) + (resp.output_tokens or 0),
                      "gen_ai.usage.cost": resp.cost_usd})
    set_attrs(sp, **attrs)
