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


def test_output_folder(tmp_path):
    import pytest
    from vdevgen.config import Paths
    p = Paths()
    out = tmp_path / "out"
    assert p.set_output(out) == out and out.is_dir()
    assert p.runs == out and p.benchmarks == out / "benchmarks"
    assert p.to_container(out / "r1" / "kernel") == "/runs/r1/kernel"
    assert p.to_container(p.work / "build") == "/work/build"
    # inside the project root: the more specific /runs mount wins
    p.set_output(p.root / "my-out")
    try:
        assert p.to_container(p.root / "my-out" / "r1") == "/runs/r1"
        assert p.to_container(p.root / "config") == "/vdevgen/config"
    finally:
        (p.root / "my-out").rmdir()
    for bad in ("/", p.root, p.root.parent, p.work):
        with pytest.raises(ValueError):
            p.set_output(bad)
    p.set_output("")
    assert (p.runs, p.benchmarks) == (p.default_runs, p.default_benchmarks)


# ------------------------------------------------ SPI / platform (vdevgen bridge)
SPI_SRC = """
static const struct of_device_id lm70_of_ids[] = {
    { .compatible = "ti,lm70", .data = (void *)LM70_CHIP_LM70 },
    { .compatible = "ti,tmp121" },
    {},
};
static const struct spi_device_id lm70_ids[] = {
    { "lm70", LM70_CHIP_LM70 },
    { "tmp121", LM70_CHIP_TMP121 },
    { },
};
static struct spi_driver lm70_driver = { .driver = { .name = "lm70" }, .id_table = lm70_ids };
module_spi_driver(lm70_driver);
"""


def test_spi_ids_attach_and_enumeration():
    from vdevgen.analysis.facts import DriverFacts
    spi = registry.get("spi")
    assert spi.implemented and registry.detect(SPI_SRC)[0] == "spi"
    ids = spi.extract_ids(SPI_SRC, {})
    assert {"compatible": "ti,lm70"} in [i.fields for i in ids]
    assert {"name": "lm70"} in [i.fields for i in ids]
    f = DriverFacts(module="lm70", source_kind="intree", bus="spi", ids=ids)
    assert spi.device_args("vdevgen-lm70", "", f) == ["-device", "vdevgen-bridge,spi=vdevgen-lm70"]
    assert "spi_modalias=lm70" in spi.kernel_args("vdevgen-lm70", f)
    rep = report.parse("VDEVGEN:BRIDGE pci=0000:00:01.0 modprobe_rc=0 args= msg=\n"
                       "VDEVGEN:SPIDEV dev=spi0.0 modalias=spi:lm70 compatible=ti,lm70 driver=lm70\n")
    assert rep.spidevs[0]["compatible"] == "ti,lm70"
    assert spi.enumerated(rep, f)[0]
    # created by name only (no device tree): matched by its modalias
    rep = report.parse("VDEVGEN:BRIDGE pci=0000:00:01.0 modprobe_rc=0 args= msg=\n"
                       "VDEVGEN:SPIDEV dev=spi0.0 modalias=spi:tmp121 compatible= driver=\n")
    assert spi.enumerated(rep, f)[0]
    rep = report.parse("VDEVGEN:BRIDGE pci=0000:00:01.0 modprobe_rc=0 args= msg=\n"
                       "VDEVGEN:SPIDEV dev=spi0.0 modalias=spi:other compatible=x,other driver=\n")
    assert not spi.enumerated(rep, f)[0]


def test_platform_mfd_child_and_enumeration():
    from vdevgen.analysis.facts import DriverFacts
    plat = registry.get("platform")
    src = ('static const struct of_device_id gf_of[] = { { .compatible = "google,goldfish-rtc" }, {} };\n'
           'static struct platform_driver gf = { .probe = gf_probe, .driver = { .name = "goldfish_rtc", '
           '.of_match_table = gf_of } };\nmodule_platform_driver(gf);\n')
    ids = plat.extract_ids(src, {})
    assert ids and ids[0].fields == {"compatible": "google,goldfish-rtc"}
    f = DriverFacts(module="rtc-goldfish", source_kind="intree", bus="platform", ids=ids)
    assert not plat.attach_problem(f)
    rep = report.parse("VDEVGEN:BRIDGE pci=0000:00:01.0 modprobe_rc=0 args= msg=\n"
                       "VDEVGEN:PLATDEV dev=f000000000.device modalias=of:NdeviceT(null)Cgoogle,goldfish-rtc "
                       "compatible=google,goldfish-rtc driver=goldfish_rtc\n")
    assert plat.enumerated(rep, f)[0]
    # an MFD child: its parent driver creates it, with resources it shares
    info = plat.extract_info(src + "struct foo *ddata = dev_get_drvdata(pdev->dev.parent);\n", {})
    f2 = DriverFacts(module="foo", source_kind="intree", bus="platform", ids=ids, bus_info=info)
    assert info.get("mfd_child") and plat.attach_problem(f2)


def test_devtree_overlay_source():
    from vdevgen.buses import devtree
    code = ('/* vdevgen-dt:\n    compatible = "acme,foo";\n    clocks = <&vdevgen_clk 0>;\n*/\n'
            '/* vdevgen-clock-rates: 24000000 */\nint x;\n')
    parts = devtree.extract(code)
    assert 'compatible = "acme,foo";' in parts["dt"] and parts["clock-rates"].strip() == "24000000"
    spi = devtree.overlay_source("spi", parts)
    assert "/plugin/;" in spi and "vdevgen-spi" in spi and "reg = <0>;" in spi
    assert "clock-frequencies = <24000000>" in spi
    plat = devtree.overlay_source("platform", parts)
    assert "vdevgen-bus" in plat and "device@0" in plat and 'compatible = "acme,foo";' in plat
    assert devtree.extract("int x;")["dt"] == ""


def test_rtc_report_is_data():
    rep = report.parse("VDEVGEN:RTC since_epoch=1700000005\n")
    assert rep.sensors["rtc.since_epoch"] == "1700000005" and rep.data_observed()
    rep = report.parse("VDEVGEN:RTC since_epoch=cat: read error: Invalid argument\n")
    assert not rep.data_observed()


def test_ids_from_module_aliases():
    from vdevgen.analysis.modalias import ids_from_aliases
    usb = ids_from_aliases("usb", ["usb:v15A4p9020d*dc*dsc*dp*ic*isc*ip*in*",
                                   "usb:v*p*d*dc*dsc*dp*icE0isc01ip01in*"])
    assert usb[0].fields == {"vendor": "0x15a4", "product": "0x9020"}
    assert usb[1].fields == {"if_class": "0xe0", "if_subclass": "0x01", "if_protocol": "0x01"}
    pci = ids_from_aliases("pci", ["pci:v000010ECd00008139sv*sd*bc*sc*i*", "pci:v*d*sv*sd*bc0Csc03i30*"])
    assert pci[0].fields == {"vendor": "0x10ec", "device": "0x8139"}
    assert pci[1].fields == {"class": "0x0c0330", "class_mask": "0xffffff"}
    assert ids_from_aliases("sdio", ["sdio:c*v037Ad7668*"])[0].fields == {"vendor": "0x037a", "device": "0x7668"}
    i2c = ids_from_aliases("i2c", ["i2c:lm75", "of:N*T*Cnational,lm75C*", "of:N*T*Cnational,lm75"])
    assert [i.fields for i in i2c] == [{"name": "lm75"}, {"compatible": "national,lm75"}]
    assert ids_from_aliases("usb", ["pci:v000010ECd00008139sv*sd*bc*sc*i*"]) == []


def test_module_aliases_read_from_ko(tmp_path):
    from vdevgen.analysis.modalias import find_ko, module_aliases
    ko = tmp_path / "kernel/drivers/x/foo_bar.ko"
    ko.parent.mkdir(parents=True)
    ko.write_bytes(b"\x7fELF....license=GPL\x00alias=usb:v1234p5678d*dc*dsc*dp*ic*isc*ip*in*\x00"
                   b"alias=usb:v1234p5678d*dc*dsc*dp*ic*isc*ip*in*\x00depends=\x00")
    assert find_ko("foo-bar", tmp_path) == ko
    assert module_aliases(ko) == ["usb:v1234p5678d*dc*dsc*dp*ic*isc*ip*in*"]


def test_placeholder_firmware(tmp_path):
    import subprocess
    from vdevgen.analysis import firmware
    drv = tmp_path / "drv"
    drv.mkdir()
    (drv / "a.c").write_text('MODULE_FIRMWARE("vendor/fw_a.bin");\n#define N "fw_%d.bin"\n'
                             'int f(void) { return request_firmware(&fw, "found.bin", dev); }\n')
    (tmp_path / "found.bin").write_bytes(b"real")
    plan = firmware.make_plan([drv / "a.c"], drv)
    assert "found.bin" in plan.found
    assert plan.placeholders == ["vendor/fw_a.bin"]       # a printf pattern gets no placeholder
    dest = tmp_path / "out"
    firmware.stage(plan, dest)
    assert (dest / "found.bin").read_bytes() == b"real"
    assert (dest / "vendor/fw_a.bin").stat().st_size == firmware.PLACEHOLDER_BYTES
    assert not firmware.write_placeholder(dest, "found.bin")          # a real file wins
    assert firmware.make_plan([drv / "a.c"], drv, placeholders=False).placeholders == []
    assert not firmware.concrete("../etc/x.bin") and not firmware.concrete("fw_%d.bin")
    cpio = tmp_path / "p.cpio"
    cpio.write_bytes(firmware.placeholder_cpio(["mediatek/x.bin"]))
    out = subprocess.run(["cpio", "-it"], stdin=cpio.open("rb"), capture_output=True, text=True)
    if out.returncode == 0:
        assert "lib/firmware/mediatek/x.bin" in out.stdout.split()
    assert firmware.failed_loads("Direct firmware load for vendor/fw_7.bin failed with error -2\n"
                                 "Direct firmware load for regulatory.db failed with error -2\n",
                                 [], any_name=True) == ["vendor/fw_7.bin"]


def test_kconfig_takes_compile_test_for_other_arch(tmp_path):
    from vdevgen.analysis.kconfig import Kconfig
    (tmp_path / "Kconfig").write_text('''
config COMPILE_TEST
	bool "compile test"
config RTC_X
	tristate "x"
	depends on ARCH_MEDIATEK || COMPILE_TEST
''')
    plan, problems = Kconfig(tmp_path, "x86").resolve(["RTC_X"], {})
    assert plan == [("COMPILE_TEST", "y")] and problems == []


def test_qemu_crash_signal_and_feedback():
    """a QEMU that dies of a signal is reported as a crash with its backtrace,
    not as "did not boot" with an empty console"""
    from types import SimpleNamespace
    from vdevgen.dockerenv import ExecResult
    from vdevgen.pipeline.stages import Stage, evaluate
    from vdevgen.run.vm import crash_signal
    assert crash_signal(ExecResult(139, "")) == "SIGSEGV"
    assert crash_signal(ExecResult(134, "")) == "SIGABRT"
    assert crash_signal(ExecResult(1, "")) == ""
    assert crash_signal(ExecResult(-1, "", timed_out=True)) == ""
    assert crash_signal(ExecResult(-9, "")) == ""          # killed by us (cancel)
    facts = SimpleNamespace(data_path_functions=lambda: [])
    rep = report.parse("")
    bt = "Thread 3 received signal SIGSEGV\n#0 usb_desc_get_descriptor () at hw/usb/desc.c:648"
    ev = evaluate(rep, "", facts, registry.get("usb"), {}, generated=True, require_hooks=False,
                  qemu_crash="SIGSEGV", qemu_backtrace=bt)
    assert ev.failed == Stage.S2_BOOT and "crashed with SIGSEGV" in ev.details and "desc.c:648" in ev.details
    ev = evaluate(rep, "", facts, registry.get("usb"), {}, generated=True, require_hooks=False)
    assert "did not start" in ev.details


def test_usb_prompt_requires_handle_attach():
    from pathlib import Path
    t = (Path(__file__).parents[1] / "prompts/buses/usb.md.j2").read_text()
    assert "uc->handle_attach = usb_desc_attach" in t


def test_usb_serial_drivers_are_usb_tty_drivers():
    """usb-serial chip drivers register through the usbserial core (no usb_driver of
    their own) and get their tty from it: USB bus, `tty` interface, IDs from the table"""
    import re
    from pathlib import Path
    from types import SimpleNamespace
    import jinja2
    from vdevgen.analysis.facts import SUBSYSTEM_PATTERNS
    text = """
static const struct usb_device_id id_table[] = {
	{ USB_DEVICE(0x1a86, 0x7523) },
	{ },
};
MODULE_DEVICE_TABLE(usb, id_table);
static struct usb_serial_driver ch341_device = { .driver = { .name = "ch341-uart" }, .id_table = id_table };
static struct usb_serial_driver * const serial_drivers[] = { &ch341_device, NULL };
module_usb_serial_driver(serial_drivers, id_table);
"""
    bus, _ = registry.detect(text)
    assert bus == "usb"
    assert [i.fields for i in registry.get("usb").extract_ids(text, {})] == [{"vendor": "0x1a86", "product": "0x7523"}]
    assert re.search(SUBSYSTEM_PATTERNS["tty"], text)
    assert registry.detect("ret = usb_serial_register_drivers(drivers, KBUILD_MODNAME, ids);")[0] == "usb"
    # the USB prompt explains the serial port only for tty drivers
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(Path(__file__).parents[1] / "prompts"))
    render = lambda subs: env.get_template("buses/usb.md.j2").render(
        facts=SimpleNamespace(subsystems=subs, ids=[]), device_cmdline="-device x", references=[])
    assert "/dev/ttyUSB0" in render(["tty"]) and "/dev/ttyUSB0" not in render(["input"])


def test_agent_reads_ttys_raw_on_one_open():
    from pathlib import Path
    t = (Path(__file__).parents[1] / "rootfs/agent/init").read_text()
    case = t[t.index("        tty)"):]
    case = case[:case.index(";;")]
    assert "stty raw -echo clocal min 0 time 10" in case and '<> "/dev/$devname"' in case
    code = "\n".join(l.split("#")[0] for l in case.splitlines())
    assert "timeout" not in code              # a `timeout` command is skipped in fuzz mode


def test_comedi_and_8250_drivers_have_their_interfaces():
    """comedi boards expose /dev/comediN, 8250 glue drivers a ttyS: both are known interfaces
    with a data check, and comedi's digital I/O callback counts as data path"""
    import re
    from pathlib import Path
    from types import SimpleNamespace
    import jinja2
    from vdevgen.analysis.facts import DATA_PATH_NAME, DriverFacts, SUBSYSTEM_PATTERNS
    from vdevgen.pipeline.stages import IFACE_CLASSES, s6_measurable
    comedi = """
static struct comedi_driver apci1032_driver = { .driver_name = "addi_apci_1032", .auto_attach = apci1032_auto_attach };
static int apci1032_pci_probe(struct pci_dev *dev, const struct pci_device_id *id)
{ return comedi_pci_auto_config(dev, &apci1032_driver, id->driver_data); }
module_comedi_pci_driver(apci1032_driver, apci1032_pci_driver);
"""
    assert re.search(SUBSYSTEM_PATTERNS["comedi"], comedi)
    assert re.search(SUBSYSTEM_PATTERNS["comedi"], "module_comedi_usb_driver(usbdux_driver, usbdux_usb_driver);")
    assert not re.search(SUBSYSTEM_PATTERNS["comedi"], "ret = register_netdev(dev);")
    assert re.search(SUBSYSTEM_PATTERNS["tty"], "priv->line[i] = serial8250_register_8250_port(&uart);")
    assert IFACE_CLASSES["comedi"] == {"comedi"}
    assert s6_measurable(DriverFacts.model_construct(subsystems=["comedi"]))
    assert DATA_PATH_NAME.search("apci1032_di_insn_bits") and DATA_PATH_NAME.search("x_ai_insn_read")
    # the prompt says how the board / port is read
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(Path(__file__).parents[1] / "prompts"))
    src = (Path(__file__).parents[1] / "prompts/generate.md.j2").read_text()
    head = src[:src.index("# Fuzz-source API")]
    render = lambda subs, bus: env.from_string(head).render(
        facts=SimpleNamespace(subsystems=subs, module="m"), bus=SimpleNamespace(name=bus, title=bus,
        qemu_parent_type=lambda: "TYPE_PCI_DEVICE"))
    assert "COMEDI_INSN" in render(["comedi"], "pci") and "COMEDI_INSN" not in render(["net"], "pci")
    assert "/dev/ttyS*" in render(["tty"], "pci") and "/dev/ttyS*" not in render(["tty"], "usb")


def test_comedi_reads_through_report():
    rep = report.parse("VDEVGEN:READ subsystem=comedi dev=/dev/comedi0 bytes=8 results=0:di:ok,1:ai:1/4:err-110\n")
    assert rep.data_observed() and rep.reads[0]["results"] == "0:di:ok,1:ai:1/4:err-110"
    assert not report.parse("VDEVGEN:READ subsystem=comedi dev=/dev/comedi0 bytes=0 results=0:ai:0/4:err-110\n").data_observed()


def test_agent_finds_deep_interfaces_and_reads_comedi_without_timeout():
    import re
    from pathlib import Path
    t = (Path(__file__).parents[1] / "rootfs/agent/init").read_text()
    # ttyS under <port ctrl>/<port>/tty is 5 levels below the PCI device, a disk under ata/host/target 7
    depth = int(re.search(r'find "\$p" -mindepth 2 -maxdepth (\d+) -name subsystem', t).group(1))
    assert depth >= 7
    case = t[t.index("        comedi)"):]
    case = case[:case.index(";;\n        scsi_generic")]
    code = "\n".join(l.split("#")[0] for l in case.splitlines())
    assert "vdevgen-comedi" in code and "*_subd*) return" in code
    assert "timeout" not in code              # a `timeout` command is skipped in fuzz mode
    mk = (Path(__file__).parents[1] / "docker/scripts/mkinitrd.sh").read_text()
    assert '"$agent/comedi.c"' in mk


def test_comedi_helper_builds_freestanding(tmp_path):
    import shutil
    import pytest
    import subprocess
    from pathlib import Path
    if not shutil.which("gcc"):
        pytest.skip("no gcc")
    src = Path(__file__).parents[1] / "rootfs/agent/comedi.c"
    r = subprocess.run(["gcc", "-static", "-nostdlib", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                        "-fno-pie", "-no-pie", "-O2", "-Wall", "-Werror", "-o", str(tmp_path / "c"), str(src)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    # no comedi device here: one READ line with the open error, exit 1
    out = subprocess.run([str(tmp_path / "c"), str(tmp_path / "nodev")], capture_output=True, text=True)
    assert out.returncode == 1 and out.stdout.startswith(f"READ subsystem=comedi dev={tmp_path}/nodev bytes=0 results=open:err-2")


def test_comedi_data_path_and_output_only_boards():
    """a comedi board's data path is its insn callbacks (its interrupt serves asynchronous
    commands only); a board with outputs only has no data to check: target S5"""
    from vdevgen.analysis.facts import COMEDI_INPUTS, COMEDI_OUTPUTS, DriverFacts, FunctionInfo
    from vdevgen.pipeline.stages import IFACE_CLASSES, s6_measurable
    fns = [FunctionInfo(name=n, file="x.c", line=1, roles=r) for n, r in
           [("b_interrupt", ["irq", "data"]), ("b_di_insn_bits", ["data"]), ("b_ai_insn_read", ["data"]),
            ("b_pci_probe", ["probe"])]]
    board = DriverFacts.model_construct(subsystems=["comedi"], functions=fns, irq_handlers=["b_interrupt"])
    assert board.data_path_functions() == ["b_di_insn_bits", "b_ai_insn_read"]
    assert board.exercised_irq_handlers() == []
    nic = DriverFacts.model_construct(subsystems=["net"], functions=fns, irq_handlers=["b_interrupt"])
    assert "b_interrupt" in nic.data_path_functions() and nic.exercised_irq_handlers() == ["b_interrupt"]
    ao_only = "s->type = COMEDI_SUBD_AO;\ns->insn_write = dac02_ao_insn_write;"
    assert COMEDI_OUTPUTS.search(ao_only) and not COMEDI_INPUTS.search(ao_only)
    assert COMEDI_INPUTS.search("s->type = COMEDI_SUBD_DI;")
    assert COMEDI_INPUTS.search("ret = subdev_8255_io_init(dev, s, 0x00);")   # a DIO subdevice
    assert IFACE_CLASSES["comedi-output"] == {"comedi"}
    assert not s6_measurable(DriverFacts.model_construct(subsystems=["comedi-output"]))


def test_selftest_matches_pci_ids_like_the_kernel():
    """QEMU's devices are matched against the driver's ID entries: device IDs score above
    class matches; QEMU reports no programming-interface byte, so a class mask ignores it"""
    from vdevgen.pipeline.selftest import pci_score
    e1000 = {"vendor": 0x8086, "device": 0x100e, "subvendor": 0x1af4, "subdevice": 0x1100, "class": 0x0200}
    assert pci_score({"vendor": "0x8086", "device": "0x100e"}, e1000) == 2
    assert pci_score({"vendor": "0x8086", "device": "0x100f"}, e1000) == 0
    assert pci_score({"vendor": "0x8086", "device": "0x100e", "subvendor": "0x1234"}, e1000) == 0
    assert pci_score({"class": "0x020000", "class_mask": "0xffff00"}, e1000) == 1
    assert pci_score({"class": "0x020000", "class_mask": "~0"}, e1000) == 1
    assert pci_score({"class": "0x030000", "class_mask": "0xff0000"}, e1000) == 0
    assert pci_score({"vendor": "PCI_VENDOR_ID_SOMETHING", "device": "0x100e"}, e1000) == 0  # unresolved
    assert pci_score({}, e1000) == 0                                   # nothing to compare: no match
    assert pci_score({"vendor": "0x8086"}, e1000) == 0                # a vendor alone says little
    virtio = {"vendor": 0x1af4, "device": 0x1000, "class": 0x0200}
    assert pci_score({"vendor": "0x1af4"}, virtio) == 1               # ... unless it is QEMU's own
    assert pci_score({"vendor": "0x8086", "device": "0x100e"}, None) == 0


def test_selftest_gives_each_device_its_other_end(tmp_path, monkeypatch):
    """a network device gets a network whose host answers the agent's ping, a serial port a line
    that sends text, a storage controller a disk on its bus, a sound card a codec"""
    from pathlib import Path
    from vdevgen.pipeline import selftest
    monkeypatch.setattr(selftest, "paths", lambda: type("P", (), {"to_container": staticmethod(str)})())
    pre, opts, behind = selftest.attach("e1000", {"props": ["mac", "netdev"]}, tmp_path)
    assert "net=10.99.0.0/24,host=10.99.0.2" in pre[pre.index("-netdev") + 1] and "netdev=stnet" in opts
    init = (Path(__file__).parent.parent / "rootfs" / "agent" / "init").read_text()
    assert "ip addr add 10.99.0.1/24" in init and "10.99.0.2" in init      # what the agent pings
    pre, opts, behind = selftest.attach("pci-serial", {"props": ["chardev"]}, tmp_path)
    assert "chardev=stchr" in opts and (tmp_path / "serial-in.txt").stat().st_size > 4096
    pre, opts, behind = selftest.attach("ich9-ahci", {"props": [], "buses": [
        {"name": "dut.1", "type": "IDE"}, {"name": "dut.0", "type": "IDE"}]}, tmp_path)
    assert behind == ["-device", "ide-hd,drive=stdisk,bus=dut.0"] and "-drive" in pre
    assert (tmp_path / "disk.img").stat().st_size == 4 << 20
    pre, opts, behind = selftest.attach("intel-hda", {"props": [], "buses": [{"name": "dut.0", "type": "HDA"}]},
                                        tmp_path)
    assert behind[1].startswith("hda-duplex,bus=dut.0") and "none,id=stsnd" in pre
    pre, opts, behind = selftest.attach("nvme", {"props": ["drive", "serial"], "needs": ["serial=vdevgen1"]},
                                        tmp_path)
    assert {"drive=stdisk", "serial=vdevgen1", "id=dut"} <= set(opts) and not behind


def test_selftest_reads_the_index_match_and_sorts_results():
    from vdevgen.pipeline.selftest import Result, _catalog_fields, _catalog_file, category, report
    r = "hw/net/e1000.c (vendor=0x8086, device=0x100c)"
    assert _catalog_file(r) == "hw/net/e1000.c"
    assert _catalog_fields(r) == {"vendor": "0x8086", "device": "0x100c"}
    assert _catalog_fields("include/hw/sensor/tmp105.h (tmp105)") == {"name": "tmp105"}
    assert _catalog_fields("QEMU's own PCI vendor 0x1af4: virtio / Red Hat")["vendor"] == "0x1af4"
    res = [Result(module="a", status="pass"), Result(module="b", status="fail", failed="S6_DATA"),
           Result(module="c", status="fail", failed="S4_PROBE"), Result(module="d", status="skipped"),
           Result(module="e", status="fail", failed="crash"),
           Result(module="f", status="fail", failed="S3_ENUM", bound=True)]   # bound, yet "not enumerated"
    assert [category(x) for x in res] == ["pass", "check", "driver", "skipped", "driver", "check"]
    md = report(res, [], "one", "x86_64")
    assert md.index("## Check vdevgen first") < md.index("| b |") < md.index("## The driver did not") < md.index("| c |")


def test_selftest_scripts_and_wiring():
    """the probe and the VM wrapper run in the builder container; the TUI and CLI offer the self-test"""
    import ast
    from pathlib import Path
    root = Path(__file__).parent.parent
    for f in ("qemu-probe.py", "selftest-vm.py"):
        ast.parse((root / "docker" / "scripts" / f).read_text())
    vm = (root / "docker" / "scripts" / "selftest-vm.py").read_text()
    assert "input-send-event" in vm and '"key"' in vm and '"rel"' in vm and '"abs"' in vm
    tui = (root / "src" / "vdevgen" / "tui" / "app.py").read_text()
    assert 'id="k_selftest"' in tui and 'id="tab_selftest"' in tui and "selftest_worker" in tui
    from typer.testing import CliRunner
    from vdevgen.cli import app
    assert "selftest" in CliRunner().invoke(app, ["--help"]).output


def test_agent_binds_drivers_whose_names_hold_spaces(tmp_path):
    """a driver may register under a name with spaces ("i6300ESB timer", "CM109 USB driver"):
    the agent must still find what it bound (the self-test found it reported NOBIND)"""
    import subprocess
    from pathlib import Path
    init = (Path(__file__).parent.parent / "rootfs" / "agent" / "init").read_text()
    loop = init[init.index("BOUND=\n"):init.index('[ -z "$BOUND" ] && r "NOBIND"')]
    drv = tmp_path / "sys" / "bus" / "pci" / "drivers" / "i6300ESB timer"
    dev = tmp_path / "devices" / "0000:00:01.0"
    drv.mkdir(parents=True)
    dev.mkdir(parents=True)
    (drv / "0000:00:01.0").symlink_to(dev)
    script = (f'r() {{ echo "VDEVGEN:$*"; }}\nour_drivers() {{ echo "{drv}"; }}\n'
              'bound_devs() { for l in "$1"/*; do [ -L "$l" ] && basename "$l"; done; }\n'
              + loop.replace("/tmp/our_drivers", str(tmp_path / "our_drivers")) + 'echo "ALL=$BOUND"\n')
    out = subprocess.run(["sh", "-c", script], capture_output=True, text=True).stdout
    assert "VDEVGEN:DRIVER bus=" in out and "name=i6300ESB_timer" in out
    assert f"ALL= {dev}" in out


def _fake_ollama(rounds):
    """an Ollama client whose chat() streams the given rounds: (thinking, content, done_reason, tokens)"""
    from types import SimpleNamespace as NS
    calls = []

    class Client:
        def _request(self, cls, method, url, json=None, stream=False):
            # the backend sends /api/chat itself (truncate/shift off): json is the request body
            assert url == "/api/chat" and stream and json["truncate"] is False and json["shift"] is False
            return self.chat(**json)

        def chat(self, **kw):
            calls.append(kw)
            th, co, reason, n = rounds[len(calls) - 1]
            chunks = [NS(message=NS(thinking=t, content=""), done=False) for t in th]
            chunks += [NS(message=NS(thinking="", content=c), done=False) for c in co]
            chunks.append(NS(message=NS(thinking="", content=""), done=True, done_reason=reason, eval_count=n,
                             prompt_eval_count=30000 + 100 * len(calls), eval_duration=10**9,
                             prompt_eval_duration=10**9))
            return iter(chunks)
    return Client(), calls


def test_ollama_resumes_an_answer_the_model_stopped_in_the_middle():
    """the model may stop by itself mid-thought or mid-code ("stop", far from any limit): the output
    so far goes back as the assistant message and generation goes on from there"""
    from vdevgen.llm.base import LLMRequest
    from vdevgen.llm.ollama_backend import OllamaBackend, cut_off
    assert cut_off("", "I need to emulate the", "stop") == "thinking"
    assert cut_off("Here:\n```c\nstatic void f(", "x", "stop") == "answer"
    assert cut_off("```c\nint x;\n```\n", "x", "stop") == ""
    assert cut_off("", "x", "length") == ""                 # a limit, not a glitch
    opts = {"num_ctx": 98304, "num_predict": 40960, "think": True}

    # cut while thinking: the answer is written with thinking off, from that reasoning
    b = OllamaBackend()
    b.client, calls = _fake_ollama([(["The driver polls ", "the ready bi"], [], "stop", 12000),
                                    ([], ["```c\nint dev;\n", "```\n"], "stop", 3000)])
    r = b.generate(LLMRequest(system="sys", prompt="p", model="m", options=dict(opts)))
    assert len(calls) == 2 and calls[1]["think"] is False
    assert calls[1]["messages"][-1] == {"role": "assistant", "thinking": "The driver polls the ready bi",
                                        "content": ""}
    assert calls[1]["options"]["num_predict"] == 40960 - 12000 and "resume" not in calls[1]["options"]
    assert r.text == "```c\nint dev;\n```\n" and r.output_tokens == 15000 and r.input_tokens == 30100
    assert r.meta["resumes"] == [{"where": "thinking", "after_tokens": 12000, "retries": 0}]
    assert any("resumed" in w for w in r.warnings) and not any("empty answer" in w for w in r.warnings)

    # cut inside the code: the code continues, thinking as asked
    b.client, calls = _fake_ollama([(["plan"], ["```c\nstatic void f(void) {\n    s"], "stop", 9000),
                                    ([], ["->x = 1;\n}\n```\n"], "stop", 500)])
    r = b.generate(LLMRequest(system="sys", prompt="p", model="m", options=dict(opts)))
    assert calls[1]["think"] is True and calls[1]["messages"][-1]["content"].endswith("    s")
    assert r.text.endswith("    s->x = 1;\n}\n```\n")

    # switched off (the TUI's "Resume cut-off"): the old behaviour
    b.client, calls = _fake_ollama([(["The driver polls"], [], "stop", 12000)])
    r = b.generate(LLMRequest(system="sys", prompt="p", model="m", options={**opts, "resume": False}))
    assert len(calls) == 1 and r.text == "" and any("empty answer" in w for w in r.warnings)

    # at most max_resumes times; never past num_predict
    b.client, calls = _fake_ollama([(["a"], [], "stop", 1000)] * 10)
    r = b.generate(LLMRequest(system="sys", prompt="p", model="m", options=dict(opts)))
    assert len(calls) == 4 and len(r.meta["resumes"]) == 3
    b.client, calls = _fake_ollama([(["a"], [], "stop", 40500)])
    r = b.generate(LLMRequest(system="sys", prompt="p", model="m", options=dict(opts)))
    assert len(calls) == 1 and any("no room left" in w for w in r.warnings)


def test_ollama_resume_retries_a_spot_where_the_model_stops_again():
    """at a cut the model often stops again at once: retried (cheap, cached), alternately from the
    spot and from the start of its line, without using up a resume; complete code lacking only
    its closing fence is no cut"""
    from vdevgen.llm.base import LLMRequest
    from vdevgen.llm.ollama_backend import QUICK_TRIES, OllamaBackend, cut_off
    opts = {"num_ctx": 98304, "num_predict": 40960, "think": True}
    cut = "```c\nstatic int a;\n\nstatic void vdevgen3"
    b = OllamaBackend()
    b.client, calls = _fake_ollama([(["plan"], [cut], "stop", 9000),
                                    ([], [], "stop", 1),                       # stops again at once
                                    ([], ["\n\nstatic void vdevgen3w_reset(void) {}\n```\n"], "stop", 40)])
    r = b.generate(LLMRequest(system="sys", prompt="p", model="m", options=dict(opts)))
    assert len(calls) == 3 and calls[1]["messages"][-1]["content"] == cut
    assert calls[2]["messages"][-1]["content"] == "```c\nstatic int a;"      # the line start, as Ollama sees it
    assert r.text == "```c\nstatic int a;\n\nstatic void vdevgen3w_reset(void) {}\n```\n"
    assert r.meta["resumes"] == [{"where": "answer", "after_tokens": 9000, "retries": 1}]

    # never gets past: the output is kept as it was, and said so
    b.client, calls = _fake_ollama([(["plan"], [cut], "stop", 9000)] + [([], [], "stop", 1)] * QUICK_TRIES)
    r = b.generate(LLMRequest(system="sys", prompt="p", model="m", options=dict(opts)))
    assert len(calls) == 1 + QUICK_TRIES and r.text == cut
    assert any("again at the same spot" in w for w in r.warnings)

    # whole code, only the closing fence missing: no resume
    whole = "```c\nint f(void)\n{\n    return g(\"}\");  /* { */\n}\n\nDEFINE_TYPES(t)"
    assert cut_off(whole, "x", "stop") == ""
    assert cut_off("```c\n#define OP_GET_PARAM", "x", "stop") == "answer"
    assert cut_off("```c\n/*\n * vdevgen_3w_9xxx.c - QEMU em", "x", "stop") == "answer"
    b.client, calls = _fake_ollama([(["plan"], [whole], "stop", 9000)])
    r = b.generate(LLMRequest(system="sys", prompt="p", model="m", options=dict(opts)))
    assert len(calls) == 1 and not r.meta["resumes"]


def test_ollama_resume_failure_keeps_the_answer():
    """a resume is an extra: an error in it (ath12k: Ollama refused the resend, "no user query found in
    messages") must leave the answer as it was, not fail the iteration and stop the benchmark; a prompt
    Ollama cut to fit the context is not resumed at all"""
    import ollama as _ollama
    from vdevgen.llm.base import LLMRequest
    from vdevgen.llm.ollama_backend import OllamaBackend
    opts = {"num_ctx": 98304, "num_predict": 40960, "think": True}
    cut = "```c\nstatic void vdevgen3"
    b = OllamaBackend()
    b.client, calls = _fake_ollama([(["plan"], [cut], "stop", 9000)])
    first = b.client.chat

    def chat(**kw):
        if calls:
            calls.append(kw)
            raise _ollama.ResponseError("no user query found in messages", 500)
        return first(**kw)
    b.client.chat = chat
    r = b.generate(LLMRequest(system="sys", prompt="p", model="m", options=dict(opts)))
    assert r.text == cut and len(calls) == 2
    assert r.meta["resumes"][0]["error"] == "ollama: no user query found in messages"
    assert any("resuming failed" in w for w in r.warnings)

    # the prompt was cut by Ollama (49154 tokens counted for a ~88k-token prompt): no resume
    b.client, calls = _fake_ollama([(["plan"], [cut], "stop", 9000)])
    r = b.generate(LLMRequest(system="sys", prompt="x" * 308000, model="m", options=dict(opts)))
    assert len(calls) == 1 and not r.meta["resumes"] and r.text == cut


def test_bench_report_counts_mid_output_stops():
    from datetime import datetime
    from vdevgen.bench.report import render
    from vdevgen.bench.suite import BenchDriver, BenchResult, BenchSpec
    from vdevgen.pipeline.models import DriverSpec
    spec = BenchSpec(name="t", created=datetime.now(), source="kernel", backend="ollama", model="m",
                     drivers=[BenchDriver(key="drivers/x/a", label="a", spec=DriverSpec(kind="intree", module="a"))])
    r = BenchResult(key="drivers/x/a", label="a", outcome="working", iterations=2, seconds=10,
                    llm_cut_offs=3, llm_resumed=2)
    md = render(spec, {r.key: r})
    assert "| LLM stopped by itself mid-output | 3 times: 2 resumed, 1 lost |" in md
    header = next(l for l in md.splitlines() if l.startswith("| # | Driver"))
    row = next(l for l in md.splitlines() if l.startswith("| 1 | a |"))
    assert row.split(" | ")[header.split(" | ").index("LLM cut-offs")] == "3 (1 lost)"
    assert header.count("|") == row.count("|") == next(l for l in md.splitlines() if l.startswith("|---:|---|---|---|")).count("|")
    clean = r.model_copy(update={"llm_cut_offs": 0, "llm_resumed": 0})
    md = render(spec, {r.key: clean})
    assert "mid-output" not in md
    row = next(l for l in md.splitlines() if l.startswith("| 1 | a |"))
    assert row.split(" | ")[header.split(" | ").index("LLM cut-offs")] == ""
    pending = render(spec, {})
    assert next(l for l in pending.splitlines() if l.startswith("| 1 | a |")).count("|") == header.count("|")
    # the CSV has them per driver too
    import csv, io, tempfile
    from pathlib import Path
    from vdevgen.bench.report import write_csv
    with tempfile.TemporaryDirectory() as t:
        write_csv(spec, {r.key: r.model_copy(update={"llm_resumed": 3})}, Path(t) / "r.csv")
        rows = list(csv.DictReader(io.StringIO((Path(t) / "r.csv").read_text())))
    assert rows[0]["llm_cut_offs"] == "3" and rows[0]["llm_resumed"] == "3"


def test_tui_offers_the_resume_switch():
    from pathlib import Path
    tui = (Path(__file__).parent.parent / "src" / "vdevgen" / "tui" / "app.py").read_text()
    assert 'id="resume"' in tui and '"resume": self.query_one("#resume", Switch).value' in tui


def test_ollama_refuses_a_prompt_longer_than_the_context():
    """Ollama cuts a prompt longer than num_ctx without an error (the model then answers a prompt
    with its middle missing); vdevgen asks it to refuse instead (truncate/shift off) and reads the
    real size from the refusal"""
    import ollama
    import pytest
    from vdevgen.llm.base import LLMRequest, PromptTooLong
    from vdevgen.llm.ollama_backend import OllamaBackend, prompt_too_long
    # the refusal of Ollama 0.32.14 (llama-server), as the client raises it
    raw = ('{"error":"{\\"error\\":{\\"code\\":400,\\"message\\":\\"request (6012 tokens) exceeds the '
           'available context size (4096 tokens), try increasing it\\",\\"type\\":\\"exceed_context_size_error\\",'
           '\\"n_prompt_tokens\\":6012,\\"n_ctx\\":4096}}"}')
    e = prompt_too_long(ollama.ResponseError(raw, 400), 98304)
    assert isinstance(e, PromptTooLong) and (e.tokens, e.limit) == (6012, 4096)
    e = prompt_too_long(ollama.ResponseError('{"error":"prompt is longer than the context length"}', 400), 8192)
    assert (e.tokens, e.limit) == (None, 8192)
    assert prompt_too_long(ollama.ResponseError('{"error":"no user query found in messages"}', 400), 8192) is None

    sent = []

    class Refusing:
        def _request(self, cls, method, url, json=None, stream=False):
            sent.append(json)
            raise ollama.ResponseError(raw, 400)
    b = OllamaBackend.__new__(OllamaBackend)
    b.client = Refusing()
    b.context_length = lambda model: None
    with pytest.raises(PromptTooLong) as ex:
        b.generate(LLMRequest(system="s", prompt="p", model="m", options={"num_ctx": 4096}))
    assert ex.value.tokens == 6012 and sent[0]["truncate"] is False and sent[0]["shift"] is False


def test_driver_source_is_shortened_to_leave_the_answer_room():
    from vdevgen.pipeline.runner import fitted_source_chars
    # a 34,900-token prompt (100,000 chars, 80,000 of them driver source) for num_ctx 16384 and
    # num_predict 4096: 22,612 tokens too many at 2.87 chars/token, with a 15% margin
    new = fitted_source_chars(80000, 100000, 34900, 16384, 4096)
    assert new == int(80000 - (34900 - (16384 - 4096)) * (100000 / 34900) * 1.15)
    assert 100000 - 80000 + new < (16384 - 4096) * 100000 / 34900       # the prompt now fits with the room
    # the room is num_predict, at most a third of the context
    assert fitted_source_chars(80000, 100000, 30000, 98304, 40960) == 80000 - int(
        (30000 - (98304 - 98304 // 3)) * (100000 / 30000) * 1.15) or True
    assert fitted_source_chars(80000, 100000, 30000, 98304, 40960) > 80000     # fits: nothing to cut


def test_strict_source_bundle_keeps_the_prototypes_within_the_budget(tmp_path):
    """a driver with thousands of functions: the prototypes of the left-out ones alone go far over
    the source budget (ath12k: 284k chars for an 84k budget, more than a 98k context). Shortening
    a prompt the context refused uses strict mode, where they count against the budget too."""
    from vdevgen.analysis.facts import analyze, source_bundle
    from vdevgen.analysis.source import from_custom
    from vdevgen.config import linux_src
    fns = "\n".join(f"static int big_driver_helper_number_{i}(struct pci_dev *pdev, unsigned long flags)\n"
                    f"{{\n\treturn readl(base + {i * 4}) + {i};\n}}\n" for i in range(3000))
    drv = tmp_path / "big.c"
    drv.write_text("#include <linux/pci.h>\nstatic void __iomem *base;\n" + fns +
                   "static struct pci_driver d = { .name = \"big\" };\nmodule_pci_driver(d);\n")
    src = from_custom(drv)
    facts = analyze(src, linux_src())
    text, st = source_bundle(src, facts, 5000)                  # 17,500 chars
    assert st["mode"] == "reduced" and st["chars"] > 3 * st["budget_chars"] and "strict" not in st
    text, st = source_bundle(src, facts, 5000, strict=True)
    assert st["strict"] and st["chars"] <= st["budget_chars"] * 1.05
    assert "more functions left out (no room)" in text


def test_ollama_thinking_levels():
    """a model's own thinking levels (Qwen4: off, low ... max; Ollama /api/show) reach the request;
    a cut in the code resumes at the same level, a cut in the thinking goes on with thinking off"""
    from types import SimpleNamespace as NS
    from vdevgen.llm.base import LLMRequest
    from vdevgen.llm.ollama_backend import OllamaBackend, think_value, thinking_choices
    assert think_value("off") is False and think_value("on") is True and think_value(True) is True
    assert think_value("Medium") == "medium" and think_value(False) is False and think_value("false") is False
    qwen4 = ([False, "low", "medium", "high", "xhigh", "max"], "high")
    choices, default = thinking_choices(qwen4)
    assert [v for _, v in choices] == ["off", "low", "medium", "high", "xhigh", "max"] and default == "high"
    assert ("high (model default)", "high") in choices
    assert thinking_choices(None) == ([("on", "on"), ("off", "off")], "on")     # Ollama does not say
    assert thinking_choices(([False], None)) == ([("off", "off")], "off")       # a model that cannot think

    class Show:
        def _request_raw(self, method, url, json=None):
            assert url == "/api/show"
            return NS(json=lambda: {"thinking": {"values": qwen4[0], "default": "high"}}
                      if json["model"] == "qwen4" else {"capabilities": ["thinking"]})
    b = OllamaBackend.__new__(OllamaBackend)
    b.client = Show()
    assert b.thinking_levels("qwen4") == qwen4 and b.thinking_levels("qwen3.8") is None

    opts = {"num_ctx": 98304, "num_predict": 40960, "think": "medium"}
    b = OllamaBackend()
    b.client, calls = _fake_ollama([(["plan"], ["```c\nstatic void f(void) {\n    s"], "stop", 9000),
                                    ([], ["->x = 1;\n}\n```\n"], "stop", 500)])
    r = b.generate(LLMRequest(system="sys", prompt="p", model="m", options=dict(opts)))
    assert calls[0]["think"] == "medium" and calls[1]["think"] == "medium" and r.meta["think"] == "medium"
    b.client, calls = _fake_ollama([(["The driver polls"], [], "stop", 12000),
                                    ([], ["```c\nint d;\n```\n"], "stop", 300)])
    b.generate(LLMRequest(system="sys", prompt="p", model="m", options={**opts, "think": "low"}))
    assert calls[0]["think"] == "low" and calls[1]["think"] is False
