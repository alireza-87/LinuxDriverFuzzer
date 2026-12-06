"""Claude Code CLI backend (runs on the host: the CLI is already logged in).

Invoked non-interactively and isolated, so every call is one plain model
call comparable with the local backend:
  --tools ""                 no built-in tools (no agentic file editing)
  --safe-mode                no user customisations (plugins, skills, hooks...)
  --strict-mcp-config        no MCP servers
  --setting-sources ""       no user/project/local settings, no CLAUDE.md
  --system-prompt            our system prompt replaces the default one
  --no-session-persistence   nothing written to the session history
The prompt goes in on stdin; usage and cost come back in the JSON result.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import time

from ..config import settings
from .base import LLMBackend, LLMError, LLMRequest, LLMResponse, ProgressFn, track_child, untrack_child, kill_tree


class ClaudeCliBackend(LLMBackend):
    name = "claude"
    title = "Claude Code CLI"
    free_text_models = True

    def list_models(self) -> list[str]:
        # The CLI has no model-listing command; aliases resolve to the latest
        # model of each family and full model ids pin a version.
        return list(settings().claude.models)

    def available(self) -> tuple[bool, str]:
        b = settings().claude.binary
        if shutil.which(b) is None:
            return False, f"'{b}' not found on PATH"
        return True, ""

    def default_options(self) -> dict:
        return {"effort": settings().claude.effort}

    def command(self, req: LLMRequest) -> list[str]:
        cfg = settings().claude
        argv = [cfg.binary, "-p", "--model", req.model,
                "--tools", "", "--safe-mode", "--strict-mcp-config", "--disable-slash-commands",
                "--setting-sources", "", "--no-session-persistence",
                "--output-format", "json", "--system-prompt", req.system]
        effort = req.options.get("effort") or cfg.effort
        if effort:
            argv += ["--effort", effort]
        return argv

    def generate(self, req: LLMRequest, progress: ProgressFn | None = None) -> LLMResponse:
        cfg = settings().claude
        t0 = time.monotonic()
        if progress:
            progress(f"claude -p --model {req.model} (prompt {len(req.prompt)} chars)")
        with tempfile.TemporaryDirectory(prefix="vdevgen-claude-") as cwd:
            proc = subprocess.Popen(self.command(req), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, cwd=cwd,
                                    start_new_session=True)   # own process group: cancel kills all of it
            track_child(proc)
            try:
                stdout, stderr = proc.communicate(req.prompt, timeout=req.options.get("timeout_s", cfg.timeout_s))
            except subprocess.TimeoutExpired as e:
                kill_tree(proc)
                raise LLMError(f"claude timed out after {e.timeout}s") from e
            finally:
                untrack_child(proc)
        dt = time.monotonic() - t0
        if proc.returncode is not None and proc.returncode < 0:
            raise LLMError(f"claude was killed (signal {-proc.returncode})")
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError as e:
            raise LLMError(f"claude exited {proc.returncode}: {stderr.strip()[:800] or stdout[:800]}") from e
        if data.get("is_error"):
            raise LLMError(f"claude error: {str(data.get('result'))[:800]}")
        usage = data.get("usage") or {}
        model_usage = data.get("modelUsage") or {}
        resolved = next(iter(model_usage), req.model)
        inp = sum(int(usage.get(k) or 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
        return LLMResponse(
            text=data.get("result") or "",
            model=resolved,
            input_tokens=inp,
            output_tokens=usage.get("output_tokens"),
            cost_usd=data.get("total_cost_usd"),
            seconds=dt,
            meta={"num_turns": data.get("num_turns"), "usage": usage, "modelUsage": model_usage},
        )
