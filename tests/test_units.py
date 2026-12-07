"""Unit tests: match-table extraction, guest report parsing, code extraction."""
from vdevgen.buses import registry
from vdevgen.buses.base import collect_defines
from vdevgen.pipeline import codeparse
from vdevgen.run import report

PCI_SRC = """
#define MY_VENDOR 0x1234
#define PCI_VENDOR_ID_ACME 0xacde
static const struct pci_device_id ids[] = {
	{ PCI_DEVICE(MY_VENDOR, 0x0001) },
	{ PCI_VDEVICE(ACME, 0x00ff), .driver_data = 3 },
	{ 0x10ec, 0x8139, PCI_ANY_ID, PCI_ANY_ID, 0, 0, 1 },
	{ }
};
module_pci_driver(my_driver);
"""


def test_pci_detect_and_ids():
    bus, scores = registry.detect(PCI_SRC)
    assert bus == "pci"
    ids = registry.get("pci").extract_ids(PCI_SRC, collect_defines(PCI_SRC))
    got = [(i.fields["vendor"], i.fields["device"]) for i in ids]
    assert got == [("0x1234", "0x0001"), ("0xacde", "0x00ff"), ("0x10ec", "0x8139")]


def test_other_bus_detection():
    assert registry.detect("module_i2c_driver(x);")[0] == "i2c"
    assert registry.detect("module_usb_driver(x);")[0] == "usb"
    assert registry.detect("module_platform_driver(x);")[0] == "platform"
    # a specific bus wins over an incidental platform registration
    assert registry.detect("module_platform_driver(a); module_spi_driver(b);")[0] == "spi"


SERIAL = """\
VDEVGEN:BOOT kernel=6.18.66 mode=verify module=foo
VDEVGEN:MODPROBE rc=0 msg=
VDEVGEN:DRIVER bus=pci name=foo
VDEVGEN:BOUND bus=pci dev=0000:00:01.0 path=/sys/devices/pci0000:00/0000:00:01.0
VDEVGEN:IFACE subsystem=net name=eth0 devname= path=/sys/x/net/eth0
VDEVGEN:LSPCI 00:01.0 Ethernet controller [0200]: Foo [1234:0001]
VDEVGEN:NET name=eth0 operstate=up carrier=1 rx_packets=5 rx_bytes=300 tx_packets=1 rx_errors=0
VDEVGEN:SYM foo_probe
VDEVGEN:SYM foo_irq
VDEVGEN:SYM foo_remove
VDEVGEN:HIT foo_probe 1
VDEVGEN:HIT foo_irq 7
VDEVGEN:DMESG-BEGIN
[    1.0] foo 0000:00:01.0: hello
[    2.0] BUG: KASAN: slab-out-of-bounds in foo_irq
VDEVGEN:DMESG-END
VDEVGEN:DONE
"""


def test_report_parse():
    rep = report.parse(SERIAL)
    assert rep.booted and rep.finished and rep.modprobe_rc == 0
    assert rep.bound == ["0000:00:01.0"] and rep.ifaces[0].name == "eth0"
    assert rep.data_observed()
    assert abs(rep.coverage - 2 / 3) < 1e-9
    assert any("KASAN" in i for i in rep.kernel_issues)


def test_extract_and_lint():
    good = 'notes\n```c\n#include "qemu/osdep.h"\n#include "hw/vdevgen/fuzz.h"\n' \
           'static const char *t = "vdevgen-foo";\nx = VDEV_FUZZ_DATA("rx", 0, 4);\n```\n'
    code = codeparse.extract_c(good)
    assert code.startswith('#include "qemu/osdep.h"')
    assert codeparse.lint(code, "vdevgen-foo") == []
    assert codeparse.extract_c("no code here") is None
    # output cut off before the closing fence is still recovered
    assert codeparse.extract_c('```c\n#include "qemu/osdep.h"\nint x;') is not None
    bad = codeparse.lint('#include <stdio.h>\n', "vdevgen-foo")
    assert len(bad) >= 3


def test_s4_rebind_failure_is_reported_as_such():
    import pytest
    from vdevgen.analysis.facts import analyze
    from vdevgen.analysis.source import from_custom
    from vdevgen.buses import registry
    from vdevgen.config import linux_src, paths
    from vdevgen.pipeline.stages import Stage, evaluate
    drv = paths().root / "drivers/custom/myr6040"
    if not drv.is_dir() or not linux_src().is_dir():
        pytest.skip("needs the kernel tree and drivers/custom/myr6040")
    facts = analyze(from_custom(drv), linux_src())
    serial = (SERIAL.replace("module=foo", "module=myr6040")
              .replace("Foo [1234:0001]", "R6040 [17f3:6040]")
              .replace("VDEVGEN:BOUND bus=pci dev=0000:00:01.0 path=/sys/devices/pci0000:00/0000:00:01.0",
                       "VDEVGEN:PREBOUND dev=0000:00:01.0"))
    rep = report.parse(serial)
    ev = evaluate(rep, serial, facts, registry.get("pci"), {}, generated=False, require_hooks=False)
    assert ev.failed == Stage.S4_PROBE and "second probe" in ev.details


def test_driver_local_id_macro():
    src = """
#define BTINTEL_PCI_DEVICE(dev, subdev)	\\
	.vendor = PCI_VENDOR_ID_INTEL,	\\
	.device = (dev),		\\
	.subvendor = PCI_ANY_ID,	\\
	.subdevice = (subdev),		\\
	.driver_data = 0
#define PCI_VENDOR_ID_INTEL 0x8086
static const struct pci_device_id t[] = {
	{ BTINTEL_PCI_DEVICE(0x4D76, PCI_ANY_ID) },
	{ PCI_DEVICE(0x10ec, 0x8139) },
	{ }
};
"""
    ids = registry.get("pci").extract_ids(src, collect_defines(src))
    assert [(i.fields["vendor"], i.fields["device"]) for i in ids] == [("0x8086", "0x4d76"), ("0x10ec", "0x8139")]


def test_kconfig_resolves_menu_dependency(tmp_path):
    from vdevgen.analysis.kconfig import Kconfig
    (tmp_path / "Kconfig").write_text('''
config NET
	bool "net"
menuconfig BT
	tristate "bt"
	depends on NET
source "drivers/bt/Kconfig"
''')
    (tmp_path / "drivers/bt").mkdir(parents=True)
    (tmp_path / "drivers/bt/Kconfig").write_text('''
menu "BT drivers"
	depends on BT
config BT_X
	tristate "x"
	depends on PCI || COMPILE_TEST
	help
	  text with if and depends on words
endmenu
config PCI
	bool "pci"
''')
    kc = Kconfig(tmp_path, "x86")
    plan, problems = kc.resolve(["BT_X"], {"NET": "y", "PCI": "y"})
    assert plan == [("BT", "m")] and problems == []


def test_bluetooth_data_and_s6_guard():
    from vdevgen.analysis.facts import DriverFacts
    from vdevgen.pipeline.stages import s6_measurable
    rep = report.parse("VDEVGEN:BT name=hci0 up=1 user_rx_packets=12 rx_bytes=900 rx_acl=3 rx_sco=0 rx_events=9 rx_errors=0\n")
    assert rep.data_observed() and rep.bt[0]["rx_events"] == "9"
    assert not report.parse("VDEVGEN:BT name=hci0 up=1 user_rx_packets=0\n").data_observed()
    mk = lambda subs: DriverFacts.model_construct(subsystems=subs)
    assert s6_measurable(mk(["bluetooth"])) and s6_measurable(mk(["net"])) and s6_measurable(mk([]))
    assert not s6_measurable(mk(["sound"])) and not s6_measurable(mk(["watchdog"]))


USB_SRC = """
#define MY_VID 0x1209
#define BTUSB_IGNORE BIT(0)
static const struct usb_device_id my_table[] = {
	{ USB_DEVICE_AND_INTERFACE_INFO(0x0471, 0x0215, 0xff, 0xff, 0xff),
	  .driver_info = BTUSB_IGNORE },
	{ USB_DEVICE_INFO(0xe0, 0x01, 0x01) },
	{ USB_INTERFACE_INFO(0xe0, 0x01, 0x01) },
	{ USB_VENDOR_AND_INTERFACE_INFO(0x05ac, 0xff, 0x01, 0x01) },
	{ USB_DEVICE(MY_VID, 0x0001) },
	{ .match_flags = USB_DEVICE_ID_MATCH_DEVICE, .idVendor = 0x0bda, .idProduct = 0x8150 },
	{ }
};
MODULE_DEVICE_TABLE(usb, my_table);
/* a quirk list probe() consults: not what the kernel matches against */
static const struct usb_device_id quirks_table[] = {
	{ USB_DEVICE(0x0a5c, 0x2033), .driver_info = BTUSB_IGNORE },
	{ }
};
static struct usb_driver my_driver = { .name = "my", .id_table = my_table };
module_usb_driver(my_driver);
"""


def test_usb_ids_only_the_matched_table():
    ids = registry.get("usb").extract_ids(USB_SRC, collect_defines(USB_SRC))
    f = [i.fields for i in ids]
    assert len(f) == 6                              # quirks_table left out
    assert f[0] == {"vendor": "0x0471", "product": "0x0215", "if_class": "0xff", "if_subclass": "0xff",
                    "if_protocol": "0xff", "driver_info": "BTUSB_IGNORE"}
    assert f[1] == {"dev_class": "0xe0", "dev_subclass": "0x01", "dev_protocol": "0x01"}
    assert f[2] == {"if_class": "0xe0", "if_subclass": "0x01", "if_protocol": "0x01"}
    # USB_INTERFACE_INFO must not match inside USB_VENDOR_AND_INTERFACE_INFO
    assert f[3] == {"vendor": "0x05ac", "if_class": "0xff", "if_subclass": "0x01", "if_protocol": "0x01"}
    assert f[4] == {"vendor": "0x1209", "product": "0x0001"}
    assert f[5] == {"vendor": "0x0bda", "product": "0x8150"}


def test_usb_enumeration_match():
    from vdevgen.buses.usb import usb_id_matches
    dev = {"dev": "1-1", "vendor": "1209", "product": "0001", "bcd": "0100", "class": "e0",
           "subclass": "01", "protocol": "01", "ifaces": "e0/01/01/00"}
    assert usb_id_matches({"dev_class": "0xe0", "dev_subclass": "0x01", "dev_protocol": "0x01"}, dev)
    assert usb_id_matches({"if_class": "0xe0", "if_subclass": "0x01", "if_protocol": "0x01"}, dev)
    assert usb_id_matches({"vendor": "0x1209", "product": "0x0001"}, dev)
    assert not usb_id_matches({"vendor": "0x1209", "product": "0x0002"}, dev)
    assert not usb_id_matches({"if_class": "0xff"}, dev)
    assert usb_id_matches({"vendor": "USB_VENDOR_UNKNOWN", "product": "0x0001"}, dev)  # unresolved: unchecked
    rep = report.parse("VDEVGEN:USBDEV dev=1-1 vendor=1209 product=0001 bcd=0100 class=e0 subclass=01 "
                       "protocol=01 ifaces=e0/01/01/00\n")
    assert rep.usbdevs == [dev]


def test_usb_attach_args():
    usb = registry.get("usb")
    assert usb.implemented
    assert usb.device_args("vdevgen-x", "") == ["-device", "qemu-xhci,id=vdevxhci",
                                                "-device", "vdevgen-x,bus=vdevxhci.0"]
    # PCI's prompt attach line is unchanged
    assert " ".join(registry.get("pci").device_args("vdevgen-y", "")) == "-device vdevgen-y"


I2C_SRC = """
static const unsigned short normal_i2c[] = { 0x50, 0x48, 0x49, I2C_CLIENT_END };
static const struct i2c_device_id foo_ids[] = {
	{ "foo100", 0 },
	{ "foo", (kernel_ulong_t)&foo_chip },
	{ }
};
MODULE_DEVICE_TABLE(i2c, foo_ids);
static const struct of_device_id foo_of[] = {
	{ .compatible = "acme,foo100" },
	{ }
};
static struct i2c_driver foo_driver = {
	.driver = { .name = "foo", .of_match_table = of_match_ptr(foo_of) },
	.id_table = foo_ids,
};
module_i2c_driver(foo_driver);
static int foo_read(struct i2c_client *c) { return i2c_smbus_read_word_swapped(c, 0); }
"""


def test_i2c_ids_address_and_attach():
    from vdevgen.analysis.facts import DriverFacts
    i2c = registry.get("i2c")
    defs = collect_defines(I2C_SRC)
    ids = i2c.extract_ids(I2C_SRC, defs)
    assert [i.fields for i in ids] == [{"name": "foo100"},
                                       {"name": "foo", "driver_data": "(kernel_ulong_t)&foo_chip"},
                                       {"compatible": "acme,foo100"}]
    info = i2c.extract_info(I2C_SRC, defs)
    assert info["address"] == "0x48"                 # 0x50-0x57: q35's SPD EEPROMs, skipped
    assert "raw_i2c_only" not in info
    f = DriverFacts(module="foo", source_kind="intree", bus="i2c", ids=ids, bus_info=info)
    assert i2c.client_name(f) == "foo"               # the chip the module is named after
    assert i2c.kernel_args("vdevgen-foo", f) == "vdevgen.i2c=foo@0x48"
    assert i2c.device_args("vdevgen-foo", "", f) == ["-device", "vdevgen-foo,bus=i2c,address=0x48"]
    assert i2c.attach_problem(f) == ""
    # ACPI-only driver: nothing to declare the client with
    assert i2c.attach_problem(DriverFacts(module="x", source_kind="intree", bus="i2c"))
    raw = i2c.extract_info("ret = i2c_transfer(c->adapter, msgs, 2);", {})
    assert raw["raw_i2c_only"] and raw["address"] == "0x48"
    rep = report.parse("VDEVGEN:I2CDEV adapter=i2c-0 addr=0x48 name=foo ack=1 new_device_rc=0\n")
    assert i2c.enumerated(rep, f)[0]
    rep = report.parse("VDEVGEN:I2CDEV adapter=i2c-0 addr=0x48 name=foo ack=0 new_device_rc=0\n")
    assert not i2c.enumerated(rep, f)[0]


def test_kbuild_variables_and_unsupported_bus():
    from vdevgen.analysis.source import _parse_kbuild
    mk = ("EMPTY =\nN = foo\nSRCS := a.c b.c\nSRCS += c.c\n"
          "$(N)-objs := $(SRCS:.c=.o)\nobj-m := $(N).o\nall:\n\t$(MAKE) -C $(KDIR) M=$(CURDIR) modules\n")
    mods, comps = _parse_kbuild(mk)
    assert mods == ["foo"] and comps["foo"] == ["a", "b", "c"]
    msg = registry.no_bus_reason("static struct hid_driver d; module_hid_driver(d);")
    assert "HID bus" in msg and "sdio" in msg
    assert "could not detect" in registry.no_bus_reason("int x;")


SDIO_SRC = """
static const struct sdio_device_id foo_ids[] = {
	{ SDIO_DEVICE(SDIO_VENDOR_ID_MEDIATEK, 0x7668), .driver_data = (kernel_ulong_t)&mt7668_data },
	{ SDIO_DEVICE_CLASS(SDIO_CLASS_BT_A) },
	{ }
};
MODULE_DEVICE_TABLE(sdio, foo_ids);
static struct sdio_driver foo_driver = { .name = "foo", .id_table = foo_ids };
module_sdio_driver(foo_driver);
"""


def test_sdio_ids_match_and_attach():
    from pathlib import Path
    from vdevgen.analysis.facts import DriverFacts
    from vdevgen.buses.sdio import sdio_id_matches
    from vdevgen.config import linux_src
    sdio = registry.get("sdio")
    assert registry.detect(SDIO_SRC)[0] == "sdio"
    defs = collect_defines(SDIO_SRC)
    hdr = Path(linux_src()) / "include/linux/mmc/sdio_ids.h"
    if hdr.is_file():
        defs.update(collect_defines(hdr.read_text()))
    ids = sdio.extract_ids(SDIO_SRC, defs)
    assert ids[0].fields["device"] == "0x7668" and "driver_data" in ids[0].fields
    if hdr.is_file():
        assert ids[0].fields["vendor"] == "0x037a" and ids[1].fields == {"class": "0x02"}
    dev = {"dev": "mmc0:0001:1", "vendor": "0x037a", "device": "0x7668", "class": "0x00"}
    assert sdio_id_matches(ids[0].fields, dev)
    assert not sdio_id_matches({"class": "0x02"}, dev)
    f = DriverFacts(module="foo", source_kind="intree", bus="sdio", ids=ids)
    rep = report.parse("VDEVGEN:SDIODEV dev=mmc0:0001:1 vendor=0x1209 device=0x0002 class=0x02\n")
    assert sdio.enumerated(rep, f)[0]
    assert sdio.device_args("vdevgen-foo", "", f) == ["-device", "sdhci-pci,id=vdevsd",
                                                     "-device", "vdevgen-foo,bus=sd-bus"]


def test_kernel_tree_custom(tmp_path, monkeypatch):
    """a custom driver's kernel tree: version from its Makefile, a per-tree
    build dir, recorded per run (tree.json) and read back"""
    import pytest
    from vdevgen.build import ktree
    from vdevgen.pipeline.models import DriverSpec
    from vdevgen.pipeline.runner import _first_error, ko_vermagic
    src = tmp_path / "my-kernel"
    src.mkdir()
    (src / "Makefile").write_text("VERSION = 5\nPATCHLEVEL = 4\nSUBLEVEL = 213\nEXTRAVERSION = -vendor\nNAME = x\n")
    assert ktree.source_version(src) == "5.4.213-vendor"
    (src / "Makefile").write_text("VERSION = 5\nPATCHLEVEL = 4\nSUBLEVEL = 213\nEXTRAVERSION =\nNAME = Kleptomaniac Octopus\n")
    assert ktree.source_version(src) == "5.4.213"
    (src / "Makefile").write_text("VERSION = 5\nPATCHLEVEL = 4\nSUBLEVEL = 213\nEXTRAVERSION = -vendor\nNAME = x\n")
    t = ktree.for_spec(DriverSpec(kind="custom", path="/x", kernel_src=str(src)), "x86_64")
    assert t.custom and t.origin == str(src.resolve()) and "5.4.213-vendor" in t.label
    assert t.flavor == "gen" and t.build.name.endswith("-x86_64-gen") and t.build != ktree.default("x86_64").build
    f = t.as_flavor("fuzz")
    assert f.build.name.endswith("-x86_64") and f.build.parent == t.build.parent and f.src == t.src
    assert f.as_flavor("gen") == t and f.base_build == t.base_build == f.build
    assert ktree.default("x86_64").build.name.endswith("-gen") and not ktree.default("x86_64", "fuzz").build.name.endswith("-gen")
    assert not ktree.for_spec(DriverSpec(kind="custom", path="/x"), "x86_64").custom
    run = tmp_path / "run"
    (run / "kernel").mkdir(parents=True)
    assert ktree.for_run(run, "x86_64") == ktree.default("x86_64", "fuzz")     # runs before the split
    (run / "kernel" / "tree.json").write_text(t.to_json())
    assert ktree.for_run(run, "x86_64") == t
    with pytest.raises(ValueError):
        ktree.source_version(tmp_path)
    ko = tmp_path / "m.ko"
    ko.write_bytes(b"\x7fELF...\x00license=GPL\x00vermagic=5.4.213 SMP mod_unload \x00name=m\x00")
    assert ko_vermagic(ko) == "5.4.213 SMP mod_unload"
    assert _first_error("CC a.o\nx.c:1:2: fatal error: y.h: No such file\nmake: *** [a] Error 1", ": ") \
        == ": x.c:1:2: fatal error: y.h: No such file"
    assert _first_error("a.c:1:2: fatal error: y.h: No such file\n[vdevgen] Kbuild build failed; trying the "
                        "project's own Makefile\nb.c:9:2: error: #error broken\n", ": ") == ": b.c:9:2: error: #error broken"


def test_syscall_clashes(tmp_path, monkeypatch):
    """syscall numbers a custom kernel gives to its own syscalls are found by
    comparing its table with the shared tree's; a plain older kernel has none"""
    from vdevgen.build import ktree
    def tree(name, rows):
        d = tmp_path / name / "arch" / "x86" / "entry" / "syscalls"
        d.mkdir(parents=True)
        (d / "syscall_64.tbl").write_text("# comment\n" + "".join(f"{n}\t{abi}\t{s}\t__x64_sys_{s}\n"
                                                                 for n, abi, s in rows))
        return tmp_path / name
    ref = tree("ref", [(435, "common", "clone3"), (436, "common", "close_range"), (439, "common", "faccessat2"),
                       (512, "x32", "rt_sigaction")])
    vendor = tree("vendor", [(435, "common", "clone3"), (436, "common", "my_hook"), (439, "64", "bt_frame")])
    old = tree("old", [(435, "common", "clone3")])
    monkeypatch.setattr(ktree, "default", lambda arch: ktree.KernelTree(ref, tmp_path / "b", "ref"))
    mk = lambda src: ktree.KernelTree(src, tmp_path / "b2", "x", origin=str(src))
    assert ktree.syscall_clashes(mk(vendor), "x86_64") == [(436, "my_hook", "close_range"),
                                                           (439, "bt_frame", "faccessat2")]
    assert ktree.syscall_clashes(mk(old), "x86_64") == []
    assert 512 not in ktree.syscall_table(ref, "x86_64")


def test_firmware_plan(tmp_path):
    from vdevgen.analysis import firmware as fw
    proj = tmp_path / "drivers" / "mydrv"
    proj.mkdir(parents=True)
    (proj / "d.c").write_text('MODULE_FIRMWARE("vendor/chip_a.bin");\n'
                              'static int p(void){ request_firmware(&f, "EEPROM_MT%X.bin", d);'
                              ' request_firmware(&f, "opt.cfg", d); }\n')
    fwd = tmp_path / "drivers" / "other" / "fw"
    fwd.mkdir(parents=True)
    (fwd / "chip_a.bin").write_bytes(b"a")
    (fwd / "EEPROM_MT7668.bin").write_bytes(b"e")
    (fwd / "extra_rev2.bin").write_bytes(b"x")
    p = fw.make_plan([proj / "d.c"], proj)
    assert set(p.found) == {"vendor/chip_a.bin", "EEPROM_MT%X.bin"} and p.missing == ["opt.cfg"]
    assert p.files["vendor/chip_a.bin"] == fwd / "chip_a.bin"      # at the requested path
    assert "extra_rev2.bin" in p.files                              # its folder, whole
    assert not fw.make_plan([proj / "d.c"], proj, auto=False).files
    explicit = fw.make_plan([proj / "d.c"], None, [str(fwd)], auto=False)
    assert set(explicit.files) >= {"chip_a.bin", "EEPROM_MT7668.bin", "extra_rev2.bin"}
    fw.stage(p, tmp_path / "out")
    assert (tmp_path / "out" / "vendor" / "chip_a.bin").read_bytes() == b"a"
    serial = ("x: Direct firmware load for regulatory.db failed with error -2\n"
              "y: Direct firmware load for EEPROM_MT7663.bin failed with error -2\n"
              "z: Direct firmware load for unrelated.bin failed with error -2\n")
    assert fw.failed_loads(serial, p.names) == ["EEPROM_MT7663.bin"]
    assert fw.make_plan([tmp_path / "none.c"], None).names == []


def test_blocked_by_firmware():
    from vdevgen.analysis import firmware as fw
    a = fw.stuck_signature(3, ["probe", "readl"], ["x.bin"])
    assert not fw.blocked_by_firmware(None, a)                                   # never on the first
    assert fw.blocked_by_firmware(a, fw.stuck_signature(3, ["readl", "probe"], ["x.bin"]))  # same twice
    assert not fw.blocked_by_firmware(a, fw.stuck_signature(3, ["probe", "readl", "irq"], ["x.bin"]))  # progress
    assert not fw.blocked_by_firmware(a, fw.stuck_signature(4, ["probe", "readl"], ["x.bin"]))
    assert not fw.blocked_by_firmware(fw.stuck_signature(3, [], []), fw.stuck_signature(3, [], []))


def test_blocked_outcome():
    from datetime import datetime
    from vdevgen.bench import suite
    from vdevgen.pipeline.models import DriverSpec, RunConfig, RunRecord
    cfg = RunConfig(driver=DriverSpec(kind="custom", path="/x"), backend="replay", model="m")
    rec = RunRecord(id="r", created=datetime.now(), config=cfg, status="blocked", error="firmware missing")
    spec = suite.BenchSpec(name="b", created=datetime.now(), source="folder", backend="replay", model="m",
                           drivers=[])
    d = suite.BenchDriver(key="/x", label="x", spec=cfg.driver)
    r = suite.result_from_record(d, rec, spec)
    assert r.outcome == "not_eligible" and r.reason == "firmware missing"


def test_fatal_issues():
    from vdevgen.run.report import fatal_issues
    issues = ["[ 2.5] BUG: sleeping function called from invalid context at mm/slab.h:565",
              "[ 4.7] BUG: KASAN: use-after-free in kfree_skb+0x37/0x2d0",
              "[ 5.0] WARNING: CPU: 0 PID: 1 at drivers/x.c:10 f+0x1/0x2",
              "[ 6.0] BUG: kernel NULL pointer dereference, address: 000000000000002c",
              "[ 6.1] BUG: unable to handle page fault for address: ffff",
              "[ 6.2] Oops: 0002 [#1] SMP NOPTI",
              "VM timed out after 120s (hang?)"]
    assert fatal_issues(issues) == issues[3:]
    assert not fatal_issues(issues[:3])
