"""Benchmark engine and report (no VM, no LLM)."""
from datetime import datetime
from pathlib import Path

import pytest

from vdevgen.bench import report, suite
from vdevgen.pipeline.models import DriverSpec, IterationRecord, RunConfig, RunRecord


@pytest.fixture()
def bench_root(tmp_path, monkeypatch):
    from vdevgen import config
    monkeypatch.setenv("VDEVGEN_BENCHMARKS", str(tmp_path / "benchmarks"))
    monkeypatch.setenv("VDEVGEN_RUNS", str(tmp_path / "runs"))
    config.paths.cache_clear()
    yield tmp_path
    config.paths.cache_clear()


def _driver(key, label):
    return suite.BenchDriver(key=key, label=label, spec=DriverSpec(kind="intree", module=label, rel_dir="d"))


def _record(status, best, its, target="S6_DATA", error=None):
    cfg = RunConfig(driver=DriverSpec(kind="intree", module="m"), backend="claude", model="opus",
                    target_stage=target)
    rec = RunRecord(id=f"run-{status}", created=datetime.now(), config=cfg, status=status, bus="pci",
                    best_stage=best, error=error, seconds=90)
    for n, reached in enumerate(its, 1):
        rec.iterations.append(IterationRecord(n=n, started=datetime.now(), reached=reached, input_tokens=100,
                                              output_tokens=50, cost_usd=0.5,
                                              summary=f"iteration {n} reached {reached}"))
    rec.best_iteration = len(its) if its else None
    return rec


def _spec(drivers):
    return suite.BenchSpec(name="t", created=datetime.now(), source="kernel", backend="claude", model="opus",
                           drivers=drivers)


def test_outcomes_and_rate():
    d = _driver("a/x", "x")
    spec = _spec([d])
    w = suite.result_from_record(d, _record("success", 6, [3, 6]), spec)
    assert (w.outcome, w.success_iteration, w.tokens_in, w.cost_usd) == ("working", 2, 200, 1.0)
    f = suite.result_from_record(d, _record("failed", 4, [2, 4, 4]), spec)
    assert f.outcome == "failed" and f.success_iteration is None
    assert "S5_IFACE" in f.reason and "iteration 3" in f.reason
    n = suite.result_from_record(d, _record("not_eligible", 0, [], error="SPI: no controller"), spec)
    assert n.outcome == "not_eligible" and n.reason == "SPI: no controller"
    e = suite.result_from_record(d, _record("error", 0, [], error="docker"), spec)
    assert e.outcome == "error"
    low = suite.result_from_record(d, _record("success", 5, [5], target="S5_IFACE"), spec)
    assert low.target_lowered and low.outcome == "working"
    drivers = [_driver(f"k/{i}", f"m{i}") for i in range(6)]
    spec = _spec(drivers)
    res = {drivers[0].key: w, drivers[1].key: f, drivers[2].key: n, drivers[3].key: e,
           drivers[4].key: w.model_copy(update={"key": drivers[4].key})}
    c = suite.counts(spec, res)
    assert c == {"working": 2, "failed": 1, "not_eligible": 1, "error": 1, "cancelled": 0, "pending": 1}
    assert suite.success_rate(c) == pytest.approx(2 / 3)
    # resume: error and pending are run again, final outcomes are not
    assert [d.key for d in suite.pending(spec, res)] == [drivers[3].key, drivers[5].key]


def test_report_and_storage(bench_root):
    drivers = [_driver("k/a", "a"), _driver("k/b", "b"), _driver("k/c", "c")]
    spec = _spec(drivers)
    spec.name = "t1"
    suite.save_spec(spec)
    res = {"k/a": suite.result_from_record(drivers[0], _record("success", 6, [6]), spec),
           "k/b": suite.result_from_record(drivers[1], _record("not_eligible", 0, [], error="no bus | x"), spec)}
    suite.save_results("t1", res)
    assert suite.load_results("t1")["k/a"].outcome == "working"
    assert suite.list_benches() == ["t1"]
    p = report.write("t1")
    md = p.read_text()
    assert "**Working devices: 1 of 1 attempted drivers (100%).**" in md
    assert "incomplete: 1 pending" in md
    assert "no bus \\| x" in md                     # table/markdown escaping
    assert "## Stage funnel" in md and "| S6_DATA |" in md
    csv = (p.parent / "results.csv").read_text().splitlines()
    assert csv[0].startswith("key,label") and len(csv) == 4 and csv[3].startswith("k/c,c,,,pending")


def test_projects_in(tmp_path):
    (tmp_path / "drv1").mkdir()
    (tmp_path / "drv1" / "Makefile").write_text("obj-m := a.o\n")
    (tmp_path / "drv2" / "src").mkdir(parents=True)
    (tmp_path / "drv2" / "src" / "b.c").write_text("")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "README").write_text("")
    (tmp_path / "single.c").write_text("")
    (tmp_path / ".git").mkdir()
    got = [p.name for p in suite.projects_in(tmp_path)]
    assert got == ["docs", "drv1", "drv2", "single.c"]       # docs: listed, then not eligible
    ds = suite.drivers_from_folder(tmp_path, "/k")
    assert [d.label for d in ds] == ["docs", "drv1", "drv2", "single"] and all(d.spec.kernel_src == "/k" for d in ds)


def test_run_config_placeholder():
    d = _driver("k/lm75", "lm75")
    spec = _spec([d])
    spec.model = "fx/{module}.c"
    assert suite.run_config(spec, d, "lm75").model == "fx/lm75.c"
