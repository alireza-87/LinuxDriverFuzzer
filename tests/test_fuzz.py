"""Fuzzing plumbing that runs without a VM."""
import ctypes
import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _manager():
    spec = importlib.util.spec_from_file_location("vdevgen_fuzz_manager", ROOT / "fuzz" / "manager.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_ctl_layout_matches_header():
    """fuzz/manager.py mirrors VdevgenFuzzCtl; both sides must agree."""
    m = _manager()
    hdr = (ROOT / "qemu-support/include/hw/vdevgen/fuzz-ctl.h").read_text()
    fields = re.findall(r"^\s+(u?int\d+_t)\s+(\w+)(\[[^\]]*\])?;", hdr.split("typedef struct VdevgenFuzzCtl")[1], re.M)
    fields = [f for f in fields if f[1] != "data"]
    assert [n for _, n, _ in fields] == [f for f, _ in m.Ctl._fields_]
    sizes = {"uint32_t": 4, "int32_t": 4, "uint64_t": 8, "uint8_t": 1}
    for (ctype, n, arr), (pn, pt) in zip(fields, m.Ctl._fields_):
        count = int(arr.strip("[]")) if arr else 1
        assert sizes[ctype] * count == ctypes.sizeof(pt), n
    assert m.DATA_OFFSET == int(re.search(r"VDEVGEN_CTL_DATA_OFFSET (\d+)", hdr).group(1)) == ctypes.sizeof(m.Ctl)
    assert m.MAX_INPUT == 1 << 20 and "(1u << 20)" in hdr


def test_crash_titles():
    m = _manager()
    for line, hit in [("[  12.3] BUG: KASAN: slab-out-of-bounds in r6040_rx+0x1a/0x80", True),
                      ("[  1.0] general protection fault, probably for non-canonical address", True),
                      ("[  9.9] Kernel panic - not syncing: KASAN: panic_on_warn set ...", True),
                      ("[  2.0] Bluetooth: hci0: ACL packet for unknown connection handle 1", False)]:
        assert bool(m.CRASH_RE.search(line)) == hit, line


def test_exercise_default_by_subsystem():
    from vdevgen.fuzz.campaign import exercise_default
    assert exercise_default(["net"]) is False          # device pushes RX itself
    assert exercise_default(["net", "can"]) is False
    assert exercise_default(["bluetooth"]) is True     # data answers host commands
    assert exercise_default(["net", "hwmon"]) is True
    assert exercise_default([]) is True                # unknown: be safe, keep it busy


def test_edge_keys_match_plugin_hash():
    """manager's block_hash/edges_of mirror vdevgen-cov.c (murmur fmix64, u32)."""
    m = _manager()
    pc = 0xffffffffa0001234
    x = pc ^ (pc >> 33)
    x = (x * 0xff51afd7ed558ccd) & ((1 << 64) - 1)
    x ^= x >> 33
    assert m.block_hash(pc) == x & 0xFFFFFFFF
    e = m.edges_of([pc, pc + 16, pc])
    a, b = m.block_hash(pc), m.block_hash(pc + 16)
    assert e == {a: 1, b ^ (a >> 1): 1, a ^ (b >> 1): 1}
    assert [m.bucket(n) for n in (0, 1, 2, 3, 4, 8, 16, 32, 127, 128)] == [0, 1, 2, 4, 8, 16, 32, 64, 64, 128]


def test_leaders_parse_objdump(tmp_path):
    """leaders.py: function starts, branch targets and fallthroughs."""
    spec = importlib.util.spec_from_file_location("leaders", ROOT / "fuzz" / "leaders.py")
    L = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(L)
    assert L.BRANCH.match("jne") and L.BRANCH.match("call") and L.BRANCH.match("ret") and not L.BRANCH.match("mov")


def test_snapshot_state_outside_instance():
    from vdevgen.fuzz.campaign import snapshot_state_outside_instance as check
    code = """static const uint8_t mac[6] = {1};
static int counter;
static void foo(void);
static void bar(int x)
{
    static bool once = false;
    s->buf = g_malloc0(64);
    fifo8_create(&s->fifo, 16);
}
static inline int baz(void) { return 1; }
static TypeInfo info = { .name = "x" };
static Property props[] = { };
"""
    assert [w["line"] for w in check(code)] == [2, 6, 7, 8]


def _fake_index():
    return {"version": 2, "text": {"lo": 0x1000, "size": 0x400, "sha1": "x", "stext": 0x1000},
            "dirs": ["", "net/core", "net/ipv4", "fs/ext4"],
            "funcs": [[0x000, 0x100, "dev_a", 1], [0x100, 0x80, "dev_b", 1], [0x200, 0x100, "ip_a", 2],
                      [0x300, 0x100, "ext4_a", 3]],
            "modules": {"bluetooth": "net/bluetooth", "btintel": "drivers/bluetooth"}}


def test_scope_catalog_and_resolve():
    import pytest
    from vdevgen.fuzz import kscope
    idx = _fake_index()
    cat = {e["dir"]: e for e in kscope.catalog(idx)}
    assert cat["net"]["funcs"] == 3 and cat["net"]["modules"] == ["bluetooth"]
    assert cat["net/core"]["funcs"] == 2 and cat["drivers/bluetooth"]["modules"] == ["btintel"]
    s = kscope.resolve("driver,net", "btintel-pcie", ["btintel_pcie", "bluetooth"], idx)
    assert s.modules == ["btintel_pcie"] and s.dir_modules == ["bluetooth"]
    assert sorted(f[2] for f in s.kernel_funcs) == ["dev_a", "dev_b", "ip_a"]
    s = kscope.resolve("net/core,modules", "x", [], idx)
    assert s.all_modules and [f[0] for f in s.kernel_funcs] == [0x1000, 0x1100]
    with pytest.raises(RuntimeError):
        kscope.resolve("driver,net/nope", "x", ["x"], idx)


def test_kernel_tables(tmp_path, monkeypatch):
    from array import array
    from vdevgen.fuzz import kscope
    idx = _fake_index()
    kd = tmp_path / "kidx"
    kd.mkdir()
    (kd / "kleaders.bin").write_bytes(array("I", [0x0, 0x10, 0x100, 0x150, 0x200, 0x300]).tobytes())
    monkeypatch.setattr(kscope, "index_dir", lambda arch, tree=None: kd)
    s = kscope.resolve("net/core", "x", [], idx)
    n = kscope.write_kernel_tables(tmp_path, "x86_64", idx, s)
    assert n == 4
    assert (tmp_path / "kranges.txt").read_text() == "0x1000 0x1180\n"     # the two functions merged
    starts = array("Q")
    starts.frombytes((tmp_path / "kleaders.bin").read_bytes())
    assert list(starts) == [0x1000, 0x1010, 0x1100, 0x1150]
    assert kscope.map_size(10) == 1 << 16 and kscope.map_size(100000) == 1 << 19


def test_parse_duration():
    import pytest
    from vdevgen.fuzz.campaign import format_duration, parse_duration
    assert parse_duration("") == 0 and parse_duration(None) == 0 and parse_duration("0") == 0
    assert parse_duration("3600") == 3600 and parse_duration("90s") == 90
    assert parse_duration("30m") == 1800 and parse_duration("8h") == 28800
    assert parse_duration("2d") == 172800 and parse_duration("1h30m") == 5400
    assert parse_duration(" 1H 30M ") == 5400
    for bad in ("abc", "1x", "h1", "1h-", "-5"):
        with pytest.raises(ValueError):
            parse_duration(bad)
    assert format_duration(0) == "until stopped" and format_duration(5400) == "1h30m"
    assert format_duration(90061) == "1d1h1m1s"
