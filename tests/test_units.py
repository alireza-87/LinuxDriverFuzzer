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
