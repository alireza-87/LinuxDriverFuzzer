"""Local models through Ollama (official `ollama` Python client).

Ollama runs on the host (GPU). Things that silently hurt a local model and are
therefore checked and recorded on every call:
  * num_ctx is always set explicitly (the server default is small), and every
    request is sent with truncate and shift off: by default Ollama cuts a prompt
    longer than num_ctx without any error (keeping its start and its end), and
    the model answers a prompt with the middle missing. Now it refuses it
    (PromptTooLong, with the real token count) and the runner shortens it;
  * prompt_eval_count is compared with an estimate of the prompt size (a server
    that ignores truncate=false);
  * the GPU/CPU split of the loaded model (`ollama ps`) is recorded;
  * the model's thinking is kept apart from the answer;
  * an answer the model stops in the middle of is resumed (option `resume`).

Resume: some models end their output at a random point, mid-sentence or
mid-word, with an ordinary "stop" (qwen3.8 27B: in a third to a half of its
answers, with and without its MTP draft). The answer is then empty (the stop
came while it was thinking) or its code ends half-written. The output so far
goes back as the assistant's message and generation goes on from there: a cut
in the code continues the code; a cut in the thinking gets the answer written
with thinking off, from the reasoning already done. At most `max_resumes`
times, within num_predict and the context.

The stop is tied to the spot: there the model gives its end token 25-70%
(measured), so a resume often stops again at once. Such a round is retried
right away (the prompt is cached: under a second each), alternately from the
spot and from the start of its line (rewriting the line sometimes gets past
it), up to QUICK_TRIES times; these retries are not resumes.
"""
from __future__ import annotations

import re
import time
from collections import deque

import ollama

from ..config import settings
from .base import LLMBackend, LLMError, LLMRequest, LLMResponse, ProgressFn, PromptTooLong


QUICK_TRIES = 12      # rounds per cut that may stop again at once (see the module docstring)
MIN_PROGRESS = 16     # tokens a resume round must add to count as having got past the cut


def code_complete(code: str) -> bool:
    """Code that is whole although its block was never closed: braces and parentheses
    balanced, no comment left open, the last thing a finished statement or block."""
    s = re.sub(r"/\*.*?\*/", " ", code, flags=re.S)
    if "/*" in s:
        return False
    s = re.sub(r"//[^\n]*", " ", s)
    s = re.sub(r'"(?:\\.|[^"\\\n])*"', '""', s)
    s = re.sub(r"'(?:\\.|[^'\\\n])*'", "''", s)
    if s.count("{") != s.count("}") or s.count("(") != s.count(")"):
        return False
    s = s.rstrip()
    return bool(s) and s[-1] in ";})"


def cut_off(content: str, thinking: str, done_reason: str | None) -> str:
    """Where the model stopped by itself in the middle of its output:
    "thinking" (the answer never began), "answer" (inside a code block), or
    "" (a normal end, or a limit: done_reason "length")."""
    if done_reason != "stop":
        return ""
    if not content.strip():
        return "thinking" if thinking.strip() else ""
    if content.count("```") % 2 == 0:
        return ""
    block = content[content.rfind("```"):]
    return "" if code_complete(block.partition("\n")[2]) else "answer"


def prompt_too_long(e: Exception, num_ctx: int) -> PromptTooLong | None:
    """Ollama's refusal of a prompt longer than the context (sent with truncate off), with the
    sizes it gives: llama-server says 'request (N tokens) exceeds the available context size
    (M tokens)' with n_prompt_tokens/n_ctx; other versions 'prompt is longer than the context length'."""
    text = str(getattr(e, "error", "") or e)
    if getattr(e, "status_code", None) != 400 or not re.search(
            r"exceed_context_size|exceeds the available context size|longer than the context length", text):
        return None
    n = re.search(r'"n_prompt_tokens"\s*:\s*(\d+)|request \((\d+) tokens\)', text)
    c = re.search(r'"n_ctx"\s*:\s*(\d+)|context size \((\d+) tokens\)', text)
    tokens = int(n.group(1) or n.group(2)) if n else None
    limit = int(c.group(1) or c.group(2)) if c else (num_ctx or None)
    size = f"{tokens} tokens" if tokens else "too long"
    return PromptTooLong(f"ollama: the prompt ({size}) does not fit the context (num_ctx {limit})",
                         tokens=tokens, limit=limit)


def think_value(v) -> bool | str:
    """The think option as Ollama takes it: True/False, or a thinking level the model defines
    (Qwen4: low, medium, high, xhigh, max). "on"/"off" (TUI), "true"/"false" (CLI, config) are
    True/False; a level is passed on as it is (Ollama uses the model's default for one it does not know)."""
    if isinstance(v, str):
        w = v.strip().lower()
        if w in ("off", "false", "no", "0"):
            return False
        if w in ("", "on", "true", "yes", "1"):
            return True
        return w
    return bool(v)


def thinking_choices(levels) -> tuple[list[tuple[str, str]], str]:
    """(label, value) choices for the TUI and the default value, from thinking_levels(): the
    model's own levels, or on/off when Ollama does not say"""
    if not levels:
        return [("on", "on"), ("off", "off")], "on"
    values, default = levels
    out = []
    for v in values:
        val = "off" if v is False else "on" if v is True else str(v)
        if val not in [x for _, x in out]:
            out.append((f"{val} (model default)" if v == default and v not in (True, False) else val, val))
    if not out:
        return [("on", "on"), ("off", "off")], "on"
    d = "off" if default is False else "on" if default is True else str(default) if default else ""
    if d not in [x for _, x in out]:
        d = next((x for _, x in out if x != "off"), out[0][1])
    return out, d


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
                "think": c.think, "resume": c.resume}

    def thinking_levels(self, model: str) -> tuple[list, object] | None:
        """The thinking values the model supports and its default, as Ollama reports them (/api/show
        "thinking"; Qwen4: [False, "low", "medium", "high", "xhigh", "max"], "high"). None when it does
        not say (an older Ollama, or a model with on/off only); the client drops this field, so raw."""
        try:
            info = self.client._request_raw("POST", "/api/show", json={"model": model}).json().get("thinking")
        except Exception:
            return None
        if not isinstance(info, dict) or not isinstance(info.get("values"), list):
            return None
        return info["values"], info.get("default")

    def context_length(self, model: str) -> int | None:
        try:
            info = self.client.show(model).modelinfo or {}
        except Exception:
            return None
        for k, v in info.items():
            if k.endswith(".context_length"):
                return int(v)
        return None

    def _chat_stream(self, model: str, messages: list[dict], think, options: dict):
        """/api/chat, streamed, with truncate and shift off: a prompt longer than num_ctx is
        refused (HTTP 400) instead of cut, and the output stops when the context is full instead
        of pushing out the start of the prompt (the client's chat() cannot send these two)"""
        return self.client._request(ollama.ChatResponse, "POST", "/api/chat", stream=True,
                                    json={"model": model, "messages": messages, "options": options,
                                          "think": think, "stream": True, "truncate": False, "shift": False})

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
        think = think_value(opts.pop("think", True))       # True/False or a level ("medium")
        resume = bool(opts.pop("resume", True))
        max_resumes = settings().ollama.max_resumes
        opts.pop("timeout_s", None)
        opts.pop("effort", None)
        opts.pop("_cancel", None)
        live = opts.pop("_live", None)      # callable(dict): live metrics while generating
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
        # live metrics: Ollama streams one token per chunk (eval_count at the end is exact)
        n_think = n_ans = 0
        t_first: float | None = None
        recent: deque = deque()             # (time, tokens so far) over the last 5 s
        last_live = last_loop_check = 0.0
        loop_now: str | None = None
        gpu_live: dict = {}
        num_predict = int(opts.get("num_predict") or 0)

        def out_limit(prompt_tokens: int) -> tuple[int, str]:
            # num_ctx holds prompt + output: the real output limit is the smaller of
            # num_predict and what the prompt leaves of the context
            left = num_ctx - prompt_tokens if num_ctx else 0
            if left > 0 and (not num_predict or left < num_predict):
                return left, "context"
            return num_predict, "num_predict"

        def snapshot(phase: str) -> dict:
            now = time.monotonic()
            est = int(len(req.system + req.prompt) / 3.5)
            lim, by = out_limit(est)
            total = n_think + n_ans
            gen_s = now - t_first if t_first else 0.0
            rate_now = None
            if len(recent) >= 2 and recent[-1][0] > recent[0][0]:
                rate_now = (recent[-1][1] - recent[0][1]) / (recent[-1][0] - recent[0][0])
            return {"model": req.model, "phase": phase, "elapsed": now - t0,
                    "first_token_s": (t_first - t0) if t_first else None,
                    "think_tokens": n_think, "answer_tokens": n_ans, "tokens": total,
                    "tok_s_now": rate_now, "tok_s_avg": (total / gen_s) if gen_s > 0.5 else None,
                    "num_predict": num_predict, "num_ctx": num_ctx,
                    "prompt_tokens_est": est, "out_limit": lim, "out_limit_by": by,
                    "repetition": loop_now, "gpu": gpu_live}

        def emit(phase: str) -> None:
            if live:
                try:
                    live(snapshot(phase))
                except Exception:
                    pass                    # a display problem never stops generation
        emit("prompt")

        def stream_round(messages: list[dict], round_think: bool | str, round_opts: dict):
            """one chat request: appends to thinking/content; returns its final chunk"""
            nonlocal n_think, n_ans, t_first, gpu_live, last_loop_check, loop_now, last_live, last_report
            last = None
            try:
                for chunk in self._chat_stream(req.model, messages, round_think, round_opts):
                    if req.options.get("_cancel") is not None and req.options["_cancel"].is_set():
                        raise LLMError("cancelled")
                    msg = chunk.message
                    if msg.thinking:
                        thinking.append(msg.thinking)
                        n_think += 1
                    if msg.content:
                        content.append(msg.content)
                        n_ans += 1
                    now = time.monotonic()
                    if t_first is None and (msg.thinking or msg.content):
                        t_first = now
                        if live:
                            gpu_live = self._gpu_split(req.model)
                    if live and t_first is not None:
                        recent.append((now, n_think + n_ans))
                        while recent and now - recent[0][0] > 5:
                            recent.popleft()
                        if now - last_loop_check > 5:
                            last_loop_check = now
                            tail = "".join(content[-3000:]) if content else "".join(thinking[-3000:])
                            loop_now = repetition_loop(tail)
                        if now - last_live > 1:
                            last_live = now
                            emit("answer" if msg.content else "thinking")
                    if progress and time.monotonic() - last_report > 2:
                        last_report = time.monotonic()
                        progress(f"ollama {req.model}: thinking {sum(map(len, thinking))} chars, "
                                 f"answer {sum(map(len, content))} chars")
                    if chunk.done:
                        last = chunk
            except LLMError:
                raise
            except ollama.ResponseError as e:
                too_long = prompt_too_long(e, num_ctx)
                if too_long is not None:
                    raise too_long from e
                raise LLMError(f"ollama: {e.error}") from e
            except Exception as e:
                raise LLMError(f"ollama: {e}") from e
            return last

        messages = [{"role": "system", "content": req.system}, {"role": "user", "content": req.prompt}]
        final = first = stream_round(messages, think, opts)
        out_tokens = (final.eval_count or 0) if final else 0
        resumes: list[dict] = []
        p0 = first.prompt_eval_count if first else None
        if p0 and p0 < len(req.system + req.prompt) / 3.5 * 0.6:
            resume = False      # a server that ignores truncate=false cut the prompt: resending it cannot work
        while resume and final is not None and len(resumes) < max_resumes:
            th, co = "".join(thinking), "".join(content)
            where = cut_off(co, th, final.done_reason)
            if not where:
                break
            # the output so far is now part of the prompt: what is left of num_predict and the context
            prompt0 = first.prompt_eval_count or int(len(req.system + req.prompt) / 3.5)
            room = [x for x in (num_predict - out_tokens if num_predict else None,
                                num_ctx - prompt0 - out_tokens - 256 if num_ctx else None) if x is not None]
            budget = min(room) if room else None
            if budget is not None and budget < 1000:
                warnings.append(f"the model stopped by itself in the middle of its {where}; no room left "
                                f"to resume ({budget} tokens)")
                break
            resumes.append({"where": where, "after_tokens": out_tokens, "retries": 0})
            if progress:
                progress(f"ollama {req.model}: output stopped in the middle of the {where}; resuming")
            got_past = False
            for k in range(QUICK_TRIES):
                # a cut in the code continues the code: from the spot, every other try from the start of its
                # line; a cut in the thinking: the answer, with thinking off, from that reasoning
                start = co if where == "thinking" or k % 2 == 0 else co[:co.rfind("\n") + 1]
                # Ollama drops the trailing whitespace of the text it continues, and the model writes it
                # again: keep what it saw (a kept newline would come back doubled, ending a "\" macro)
                start = start.rstrip()
                thinking[:], content[:] = [th], [start]
                before = final
                try:
                    final = stream_round([*messages, {"role": "assistant", "thinking": th, "content": start}],
                                         think if where == "answer" else False,
                                         {**opts, **({"num_predict": budget} if budget is not None else {})})
                except LLMError as e:
                    if str(e) == "cancelled":
                        raise
                    # a resume is an extra: when it fails, the answer is what the model gave before it
                    thinking[:], content[:], final = [th], [co], before
                    resumes[-1]["error"] = str(e)[:200]
                    break
                n = (final.eval_count or 0) if final else 0
                out_tokens += n
                now = "".join(content)          # from the line start: shorter until it rewrites that line
                if final is None or n >= MIN_PROGRESS or (len(now) > len(co) and not cut_off(now, th, final.done_reason)):
                    got_past = True
                    break
                resumes[-1]["retries"] = k + 1
            retried = f", after {resumes[-1]['retries']} tries that stopped again at once" if resumes[-1]["retries"] else ""
            if resumes[-1].get("error"):
                warnings.append(f"the model stopped by itself in the middle of its {where} after "
                                f"{resumes[-1]['after_tokens']} tokens; resuming failed ({resumes[-1]['error']}): "
                                f"output cut off")
                break
            if not got_past:
                if len("".join(content)) < len(co):
                    content[:] = [co]
                warnings.append(f"the model stopped by itself in the middle of its {where} after {out_tokens} "
                                f"tokens and again at the same spot in {QUICK_TRIES} tries; output cut off")
                break
            warnings.append(f"the model stopped by itself in the middle of its {where} after "
                            f"{resumes[-1]['after_tokens']} tokens; resumed from there ({len(resumes)}/{max_resumes}"
                            f"{retried})")
        dt = time.monotonic() - t0
        if live:
            snap = snapshot("done")
            if final is not None:
                ev_s = (final.eval_duration or 0) / 1e9
                snap.update(prompt_tokens=first.prompt_eval_count, tokens=out_tokens or snap["tokens"],
                            prompt_s=(first.prompt_eval_duration or 0) / 1e9, eval_s=ev_s,
                            tok_s_avg=(final.eval_count / ev_s) if final.eval_count and ev_s else snap["tok_s_avg"],
                            done_reason=final.done_reason, resumes=len(resumes))
                if first.prompt_eval_count:
                    snap["out_limit"], snap["out_limit_by"] = out_limit(first.prompt_eval_count)
            try:
                live(snap)
            except Exception:
                pass

        p_tokens = first.prompt_eval_count if first else None
        est = int(len(req.system + req.prompt) / 3.5)
        if p_tokens is not None and p_tokens < est * 0.6:
            # Ollama refuses a prompt that does not fit (truncate=false): only a server that ignores that gets here
            warnings.append(f"prompt_eval_count {p_tokens} << estimated {est}: possible truncation")
        if final and final.done_reason == "length":
            if num_ctx and p_tokens and p_tokens + out_tokens >= num_ctx - 64:
                warnings.append(f"context window full (prompt {p_tokens} + output {out_tokens} of "
                                f"num_ctx {num_ctx}): output cut off")
            else:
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
            input_tokens=p_tokens, output_tokens=out_tokens if final else None,
            cost_usd=0.0, seconds=dt, warnings=warnings,
            meta={"options": opts, "think": think, "estimated_prompt_tokens": est,
                  "done_reason": final.done_reason if final else None, "gpu": gpu,
                  "resume": resume, "resumes": resumes,
                  "model_context_length": ctx_max},
        )
