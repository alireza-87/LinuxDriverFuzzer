"""Available LLM backends. Register new ones (e.g. an OpenAI-compatible
server, vLLM, llama.cpp) here."""
from __future__ import annotations

from .base import LLMBackend
from .claude_cli import ClaudeCliBackend
from .ollama_backend import OllamaBackend
from .replay import ReplayBackend

_FACTORIES = {"claude": ClaudeCliBackend, "ollama": OllamaBackend, "replay": ReplayBackend}
_cache: dict[str, LLMBackend] = {}


def names() -> list[str]:
    return list(_FACTORIES)


def get(name: str) -> LLMBackend:
    if name not in _cache:
        _cache[name] = _FACTORIES[name]()
    return _cache[name]
