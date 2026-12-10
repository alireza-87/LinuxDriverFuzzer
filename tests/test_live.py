"""Live LLM metrics (local Ollama) without a model: a fake Ollama stream for
the backend, synthetic events for the TUI's benchmark live panel."""
import time
from types import SimpleNamespace

from vdevgen.llm.base import LLMRequest
from vdevgen.llm.ollama_backend import OllamaBackend


class FakeClient:
    """streams `n_think` thinking tokens, then `n_ans` answer tokens"""

    def __init__(self, n_think=30, n_ans=30, delay=0.03):
        self.n_think, self.n_ans, self.delay = n_think, n_ans, delay

    def show(self, model):
        return SimpleNamespace(modelinfo={"qwen.context_length": 262144})

    def ps(self):
        return SimpleNamespace(models=[SimpleNamespace(model="m", name="m", size=100, size_vram=100)])

    def _request(self, cls, method, url, json=None, stream=False):
        # the backend sends /api/chat itself (truncate/shift off): the same body as chat(**kw)
        return self.chat(**json)

    def chat(self, **kw):
        for i in range(self.n_think + self.n_ans):
            time.sleep(self.delay)
            think = i < self.n_think
            yield SimpleNamespace(message=SimpleNamespace(thinking="t\n" if think else "",
                                                          content="" if think else f"line {i}\n"), done=False)
        yield SimpleNamespace(message=SimpleNamespace(thinking="", content=""), done=True,
                              prompt_eval_count=1234, eval_count=self.n_think + self.n_ans,
                              eval_duration=int(1.8e9), prompt_eval_duration=int(0.2e9), done_reason="stop")


def test_ollama_live_metrics():
    b = OllamaBackend.__new__(OllamaBackend)
    b.client = FakeClient()
    snaps = []
    resp = b.generate(LLMRequest(system="s", prompt="p" * 350, model="m",
                                 options={"num_ctx": 65536, "num_predict": 1000, "think": True,
                                          "_live": snaps.append}))
    phases = [s["phase"] for s in snaps]
    assert phases[0] == "prompt" and phases[-1] == "done"
    assert {"thinking", "answer"} & set(phases)                 # at least one mid-stream report
    mid = next(s for s in snaps if s["phase"] in ("thinking", "answer"))
    assert mid["tokens"] > 0 and mid["first_token_s"] is not None and mid["gpu"]["gpu_fraction"] == 1.0
    done = snaps[-1]
    assert done["prompt_tokens"] == 1234 and done["tokens"] == 60 and done["done_reason"] == "stop"
    assert done["think_tokens"] == 30 and done["answer_tokens"] == 30
    assert abs(done["tok_s_avg"] - 60 / 1.8) < 0.01 and done["num_predict"] == 1000
    assert resp.output_tokens == 60 and "_live" not in resp.meta["options"]
    assert done["out_limit"] == 1000 and done["out_limit_by"] == "num_predict"


def test_ollama_output_limit_by_context():
    """a big prompt leaves less than num_predict: the context is the limit"""
    b = OllamaBackend.__new__(OllamaBackend)

    class Full(FakeClient):
        def chat(self, **kw):
            for _ in range(5):
                yield SimpleNamespace(message=SimpleNamespace(thinking="t", content=""), done=False)
            yield SimpleNamespace(message=SimpleNamespace(thinking="", content=""), done=True,
                                  prompt_eval_count=46350, eval_count=19184, eval_duration=int(1e9),
                                  prompt_eval_duration=0, done_reason="length")
    b.client = Full(delay=0)
    snaps = []
    resp = b.generate(LLMRequest(system="s", prompt="p", model="m",
                                 options={"num_ctx": 65536, "num_predict": 40960, "_live": snaps.append}))
    assert snaps[-1]["out_limit"] == 65536 - 46350 and snaps[-1]["out_limit_by"] == "context"
    assert any("context window full" in w for w in resp.warnings)
    assert not any("num_predict" in w for w in resp.warnings)


def test_ollama_live_repetition_and_errors_in_callback():
    b = OllamaBackend.__new__(OllamaBackend)

    class Looping(FakeClient):
        def chat(self, **kw):
            for i in range(200):
                time.sleep(0.03)
                yield SimpleNamespace(message=SimpleNamespace(thinking="", content="same line\n"), done=False)
            yield SimpleNamespace(message=SimpleNamespace(thinking="", content=""), done=True,
                                  prompt_eval_count=10, eval_count=200, eval_duration=int(6e9),
                                  prompt_eval_duration=0, done_reason="length")
    b.client = Looping()
    snaps = []

    def live(d):
        snaps.append(d)
        raise RuntimeError("display problem")                  # never stops generation
    resp = b.generate(LLMRequest(system="s", prompt="p", model="m", options={"_live": live}))
    assert resp.output_tokens == 200
    assert any(s["repetition"] == "same line" for s in snaps)
    assert snaps[-1]["done_reason"] == "length"


async def test_bench_live_panel():
    from textual.widgets import Static
    from vdevgen.tui.app import VdevgenApp

    app = VdevgenApp()
    async with app.run_test(size=(180, 50)) as pilot:
        panel = app.query_one("#bench_live", Static)
        text = lambda: str(panel.render())
        app._live_start(SimpleNamespace(backend="ollama"),
                        {"a": SimpleNamespace(tokens_in=1000, tokens_out=500, llm_seconds=10.0)})
        assert panel.display
        app.bench_event("driver_started", {"i": 2, "n": 5, "key": "k", "label": "lm70"})
        app.bench_event("iteration", {"n": 1, "max": 8})
        app.bench_event("llm_live", {"model": "qwen", "phase": "thinking", "elapsed": 12.0, "first_token_s": 3.5,
                                     "think_tokens": 400, "answer_tokens": 0, "tokens": 400, "tok_s_now": 55.0,
                                     "tok_s_avg": 50.0, "num_predict": 1000, "num_ctx": 65536,
                                     "prompt_tokens_est": 30000, "repetition": None,
                                     "gpu": {"gpu_fraction": 0.8}})
        await pilot.pause()
        t = text()
        assert "lm70" in t and "iteration 1/8" in t and "thinking" in t and "55 tok/s now" in t
        assert "40% of 1,000 (num_predict)" in t and "only 80% on GPU" in t and "1,000 tokens in / 500 out" in t
        app.bench_event("llm_live", {"model": "qwen", "phase": "done", "elapsed": 20.0, "prompt_tokens": 30500,
                                     "tokens": 900, "think_tokens": 800, "answer_tokens": 100, "tok_s_avg": 50.0,
                                     "num_predict": 1000, "done_reason": "length", "gpu": {}})
        await pilot.pause()
        t = text()
        assert "cut off at the limit" in t and "31,500 tokens in / 1,400 out" in t and "LLM time 0m30s" in t
        app._set_gpu("GPU 97% · VRAM 17.5/24.0 GB · 310 W")
        await pilot.pause()
        assert "GPU 97%" in text()
        if app.gpu_timer is not None:
            app.gpu_timer.stop()
