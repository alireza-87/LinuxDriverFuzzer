"""LLM backend interface. Every backend gets the same system prompt and user
prompt and is called once per iteration (no tools, no agent loop): the retry
loop belongs to the pipeline, so backends are compared on equal terms."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Callable

from pydantic import BaseModel, Field

ProgressFn = Callable[[str], None]

_children: set = set()     # LLM subprocesses (killed when the app quits)


def track_child(proc) -> None:
    _children.add(proc)


def untrack_child(proc) -> None:
    _children.discard(proc)


def kill_tree(proc) -> None:
    """Kill a child started with start_new_session=True and everything it spawned."""
    import os
    import signal
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            proc.kill()
        except Exception:
            pass


def kill_children() -> None:
    for p in list(_children):
        kill_tree(p)


class LLMRequest(BaseModel):
    system: str
    prompt: str
    model: str
    options: dict = Field(default_factory=dict)


class LLMResponse(BaseModel):
    text: str
    thinking: str = ""
    model: str = ""
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None
    seconds: float = 0.0
    warnings: list[str] = Field(default_factory=list)
    meta: dict = Field(default_factory=dict)


class LLMError(RuntimeError):
    pass


class PromptTooLong(LLMError):
    """The prompt does not fit the model's context, and the backend refused it rather than cut
    it: nothing was generated. The runner shortens the prompt and asks again. tokens: the
    prompt's real size, when the backend says it; limit: the context size."""

    def __init__(self, msg: str, tokens: int | None = None, limit: int | None = None) -> None:
        super().__init__(msg)
        self.tokens, self.limit = tokens, limit


class LLMBackend(ABC):
    name: str = ""
    title: str = ""
    free_text_models: bool = False   # can the user type a model not in the list?

    @abstractmethod
    def list_models(self) -> list[str]:
        ...

    @abstractmethod
    def available(self) -> tuple[bool, str]:
        """(usable, reason)"""

    @abstractmethod
    def generate(self, req: LLMRequest, progress: ProgressFn | None = None) -> LLMResponse:
        ...

    def default_options(self) -> dict:
        return {}
