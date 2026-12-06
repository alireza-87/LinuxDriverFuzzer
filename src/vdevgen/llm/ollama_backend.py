"""Local models through Ollama (official `ollama` Python client).

Ollama runs on the host (GPU). Things that silently hurt a local model and are
therefore checked and recorded on every call:
  * num_ctx is always set explicitly (the server default is small and the
    prompt would be truncated without any error);
  * prompt_eval_count is compared with an estimate of the prompt size;
  * the GPU/CPU split of the loaded model (`ollama ps`) is recorded;
  * the model's thinking is kept apart from the answer.
"""
from __future__ import annotations

import time

import ollama

from ..config import settings
from .base import LLMBackend, LLMError, LLMRequest, LLMResponse, ProgressFn


def repetition_loop(text: str, tail_lines: int = 40) -> str | None:
    """The repeated line if the output ends in a loop (few distinct lines at the end)."""
    lines = [l.strip() for l in text.strip().splitlines() if l.strip()][-tail_lines:]
    if len(lines) < tail_lines:
        return None
    distinct = set(lines)
    if len(distinct) <= 3:
        return max(distinct, key=lines.count)
    return None


class OllamaBackend(LLMBackend):
    name = "ollama"
    title = "Local (Ollama)"

    def __init__(self, host: str | None = None) -> None:
        cfg = settings().ollama
        self.host = host or cfg.host
        self.client = ollama.Client(host=self.host, timeout=cfg.timeout_s)

    def list_models(self) -> list[str]:
        try:
            return sorted(m.model for m in self.client.list().models)
        except Exception:
            return []

    def available(self) -> tuple[bool, str]:
        try:
            self.client.list()
            return True, ""
        except Exception as e:
            return False, f"Ollama not reachable at {self.host}: {e}"

    def default_options(self) -> dict:
        c = settings().ollama
        return {"num_ctx": c.num_ctx, "temperature": c.temperature, "num_predict": c.num_predict,
                "think": c.think}

    def context_length(self, model: str) -> int | None:
        try:
            info = self.client.show(model).modelinfo or {}
        except Exception:
            return None
        for k, v in info.items():
            if k.endswith(".context_length"):
                return int(v)
        return None

    def _gpu_split(self, model: str) -> dict:
        try:
            for m in self.client.ps().models:
                if m.model == model or m.name == model:
                    size, vram = m.size or 0, m.size_vram or 0
                    return {"size": size, "size_vram": vram,
                            "gpu_fraction": round(vram / size, 3) if size else None}
        except Exception:
            pass
        return {}

    def generate(self, req: LLMRequest, progress: ProgressFn | None = None) -> LLMResponse:
        opts = {**self.default_options(), **req.options}
        think = bool(opts.pop("think", True))
        opts.pop("timeout_s", None)
        opts.pop("effort", None)
        opts.pop("_cancel", None)
        num_ctx = int(opts.get("num_ctx") or 0)
        warnings: list[str] = []
        ctx_max = self.context_length(req.model)
        if ctx_max and num_ctx > ctx_max:
            warnings.append(f"num_ctx {num_ctx} > model context {ctx_max}; clamped")
            opts["num_ctx"] = num_ctx = ctx_max

        t0 = time.monotonic()
        content: list[str] = []
        thinking: list[str] = []
        final = None
        last_report = 0.0
        try:
            stream = self.client.chat(
                model=req.model,
                messages=[{"role": "system", "content": req.system},
                          {"role": "user", "content": req.prompt}],
                options=opts, think=think, stream=True,
            )
            for chunk in stream:
                if req.options.get("_cancel") is not None and req.options["_cancel"].is_set():
                    raise LLMError("cancelled")
                msg = chunk.message
                if msg.thinking:
                    thinking.append(msg.thinking)
                if msg.content:
                    content.append(msg.content)
                if progress and time.monotonic() - last_report > 2:
                    last_report = time.monotonic()
                    progress(f"ollama {req.model}: thinking {sum(map(len, thinking))} chars, "
                             f"answer {sum(map(len, content))} chars")
                if chunk.done:
                    final = chunk
        except ollama.ResponseError as e:
            raise LLMError(f"ollama: {e.error}") from e
        except Exception as e:
            raise LLMError(f"ollama: {e}") from e
        dt = time.monotonic() - t0

        p_tokens = final.prompt_eval_count if final else None
        est = int(len(req.system + req.prompt) / 3.5)
        if p_tokens is not None:
            if num_ctx and p_tokens >= num_ctx * 0.98:
                warnings.append(f"prompt filled the context ({p_tokens}/{num_ctx} tokens): truncated")
            elif p_tokens < est * 0.6:
                warnings.append(f"prompt_eval_count {p_tokens} << estimated {est}: possible truncation")
        if final and final.done_reason == "length":
            warnings.append("generation stopped at num_predict (output cut off)")
        if not "".join(content).strip():
            warnings.append("empty answer (the model only produced thinking)")
        loop = repetition_loop("".join(thinking) + "".join(content))
        if loop:
            warnings.append(f"output degenerated into a repetition loop: {loop[:80]!r}")
        gpu = self._gpu_split(req.model)
        if gpu.get("gpu_fraction") is not None and gpu["gpu_fraction"] < 1.0:
            warnings.append(f"model only {gpu['gpu_fraction']*100:.0f}% on GPU (CPU offload, slow)")
        return LLMResponse(
            text="".join(content), thinking="".join(thinking), model=req.model,
            input_tokens=p_tokens, output_tokens=final.eval_count if final else None,
            cost_usd=0.0, seconds=dt, warnings=warnings,
            meta={"options": opts, "think": think, "estimated_prompt_tokens": est,
                  "done_reason": final.done_reason if final else None, "gpu": gpu,
                  "model_context_length": ctx_max},
        )
