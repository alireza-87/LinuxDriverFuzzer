"""Driver classes (for the TUI filter) and the "QEMU already emulates it" check,
on a tiny fake QEMU tree."""
from vdevgen.analysis import kernel_index, qemu_catalog
from vdevgen.analysis.kernel_index import KernelDriver
from vdevgen.buses.base import DeviceId


def _qemu_tree(tmp_path):
    (tmp_path / "include/hw/sensor").mkdir(parents=True)
    (tmp_path / "include/hw/sensor/tmp105.h").write_text('#define TYPE_TMP105 "tmp105"\n')
    (tmp_path / "include/hw/pci").mkdir(parents=True)
    (tmp_path / "include/hw/pci/pci_ids.h").write_text(
        "#define PCI_VENDOR_ID_REALTEK 0x10ec\n#define PCI_DEVICE_ID_REALTEK_8139 0x8139\n"
        "#define PCI_CLASS_SERIAL_USB 0x0c03\n")
    (tmp_path / "hw/net").mkdir(parents=True)
    (tmp_path / "hw/net/rtl8139.c").write_text(
        "k->vendor_id = PCI_VENDOR_ID_REALTEK;\nk->device_id = PCI_DEVICE_ID_REALTEK_8139;\n")
    (tmp_path / "hw/usb").mkdir(parents=True)
    (tmp_path / "hw/usb/hcd-xhci-pci.c").write_text(
        "k->vendor_id = 0x1b36;\nk->device_id = 0x000d;\nk->class_id = PCI_CLASS_SERIAL_USB;\n"
        "dev->config[PCI_CLASS_PROG] = 0x30;\n")
    (tmp_path / "hw/usb/dev-hid.c").write_text(
        ".idVendor = 0x0627,\n.idProduct = 0x0001,\n.bInterfaceClass = 0x03,\n.bInterfaceSubClass = 0x01,\n")
    (tmp_path / "hw/misc").mkdir(parents=True)
    (tmp_path / "hw/misc/pl061.c").write_text('qemu_fdt_setprop_string(fdt, n, "compatible", "arm,pl061");\n')
    return qemu_catalog.build(tmp_path)


def test_qemu_catalog_match(tmp_path):
    cat = _qemu_tree(tmp_path)
    m = lambda bus, *fields: qemu_catalog.match(bus, [DeviceId(fields=f) for f in fields], cat)
    assert "rtl8139.c" in m("pci", {"vendor": "0x10ec", "device": "0x8139"})
    assert m("pci", {"vendor": "0x10ec", "device": "0x8168"}) == ""                 # another chip
    assert "hcd-xhci-pci.c" in m("pci", {"class": "0x0c0330", "class_mask": "~0"})    # xHCI by class
    assert m("pci", {"class": "0x0c0320", "class_mask": "~0"}) == ""                 # EHCI: not emulated here
    assert m("pci", {"vendor": "PCI_ANY_ID", "device": "PCI_ANY_ID"}) == ""          # matches anything
    assert "dev-hid.c" in m("usb", {"vendor": "0x0627", "product": "0x0001"})
    assert "dev-hid.c" in m("usb", {"if_class": "0x03", "if_subclass": "0x01"})       # class driver (usbhid)
    assert m("usb", {"vendor": "0x0627", "product": "0x0002"}) == ""
    assert m("usb", {"if_class": "0xff"}) == ""                                      # vendor-specific alone
    assert "tmp105" in m("i2c", {"name": "lm75"}, {"name": "tmp105"})
    assert "arm,pl061" in m("platform", {"compatible": "arm,pl061"})
    assert m("i2c", {"name": "abc"}) == ""                                           # too short to trust


def test_classes_and_search_filters():
    assert kernel_index.device_classes("x = input_register_device(dev); video_register_device(v, 0, -1);") == \
        ["input", "video"]
    assert kernel_index.device_classes("static int foo(void) { return 0; }") == []
    idx = [KernelDriver(module="a", kconfig="A", rel_dir="d", files=[], bus="usb", classes=["input"]),
           KernelDriver(module="b", kconfig="B", rel_dir="d", files=[], bus="usb", classes=["net"],
                        qemu="hw/usb/dev-network.c"),
           KernelDriver(module="c", kconfig="C", rel_dir="d", files=[], bus="usb", classes=[]),
           KernelDriver(module="e", kconfig="E", rel_dir="d", files=[], bus="pci", classes=["input"])]
    names = lambda **kw: [d.module for d in kernel_index.search(idx, "", **kw)]
    assert names(bus="usb", cls="input") == ["a"]
    assert names(bus="usb", cls="other") == ["c"]
    assert names(bus="usb", skip_qemu=True) == ["a", "c"]
    assert names(cls="input") == ["a", "e"]
    assert kernel_index.class_counts(idx, "usb") == [("input", 1), ("net", 1), ("other", 1)]
    assert kernel_index.class_counts(idx, "usb", skip_qemu=True) == [("input", 1), ("other", 1)]


def test_unresolved_ids_and_generated_devices_do_not_match(tmp_path):
    cat = _qemu_tree(tmp_path)
    (tmp_path / "hw/vdevgen/gen").mkdir(parents=True)          # vdevgen's own generated devices
    (tmp_path / "hw/vdevgen/gen/vdevgen_x.c").write_text(".idVendor = 0x05ac,\n.idProduct = 0x0274,\n")
    cat = qemu_catalog.build(tmp_path)
    m = lambda bus, *fields: qemu_catalog.match(bus, [DeviceId(fields=f) for f in fields], cat)
    assert m("usb", {"vendor": "0x05ac", "product": "0x0274"}) == ""
    assert m("pci", {"vendor": "0x10ec", "device": "PCI_DEVICE_ID_UNKNOWN"}) == ""     # not a wildcard
    assert m("usb", {"vendor": "VENDOR_ID", "product": "PRODUCT_ID", "if_class": "0x03"}) == ""
    assert m("usb", {"if_class": "0x03", "if_subclass": "USB_SUBCLASS_UNKNOWN"}) == ""
    assert m("pci", {"vendor": "0x10ec", "device": "PCI_ANY_ID"}) == ""                 # vendor alone
    assert "QEMU's own" in m("pci", {"vendor": "0x1af4", "device": "PCI_ANY_ID"})      # virtio vendor
    assert "dev-hid.c" in m("usb", {"if_class": "0x03", "if_subclass": "1 /* boot */"})


async def test_tui_class_filter_and_skip_qemu(monkeypatch):
    from textual.widgets import Button, Input, OptionList, Select, SelectionList, Switch
    from vdevgen.tui.app import VdevgenApp
    idx = [KernelDriver(module="kbd", kconfig="A", rel_dir="d1", files=[], bus="usb", classes=["input"]),
           KernelDriver(module="tab", kconfig="B", rel_dir="d2", files=[], bus="usb", classes=["input"]),
           KernelDriver(module="stor", kconfig="C", rel_dir="d3", files=[], bus="usb", classes=["storage"],
                        qemu="hw/usb/dev-storage.c"),
           KernelDriver(module="nic", kconfig="D", rel_dir="d4", files=[], bus="pci", classes=["net"])]
    monkeypatch.setattr(kernel_index, "load_index", lambda *a, **k: idx)
    app = VdevgenApp()
    async with app.run_test(size=(200, 60)) as pilot:
        await pilot.pause()
        app._index_ready(idx)
        app.query_one("#drv_bus", Select).value = "usb"
        await pilot.pause()
        labels = [str(p[0]) for p in app.query_one("#drv_class", Select)._options]
        assert labels == ["all classes", "input (2)", "storage (1)"]
        app.query_one("#drv_class", Select).value = "input"
        await pilot.pause()
        ol = app.query_one("#drv_list", OptionList)
        assert [ol.get_option_at_index(i).id for i in range(ol.option_count)] == ["d1/kbd", "d2/tab"]
        # benchmark tab: QEMU-emulated drivers hidden by default, so Random never picks them
        app.bench_index = idx
        app.query_one("#bench_bus", Select).value = "usb"
        await pilot.pause()
        assert app.query_one("#bench_skip_qemu", Switch).value is True
        assert {d.module for d in app.bench_matches()} == {"kbd", "tab"}
        assert [str(p[0]) for p in app.query_one("#bench_class", Select)._options] == ["all classes", "input (2)"]
        app.query_one("#bench_n", Input).value = "10"
        app._bench_random()
        assert set(app.bench_selected) == {"d1/kbd", "d2/tab"}
        app.query_one("#bench_skip_qemu", Switch).value = False
        await pilot.pause()
        assert {d.module for d in app.bench_matches()} == {"kbd", "tab", "stor"}
        sl = app.query_one("#bench_list", SelectionList)
        assert any("in QEMU" in str(sl.get_option_at_index(i).prompt) for i in range(sl.option_count))
        # pick everything with the switch off, then turn it on: the QEMU driver leaves the selection
        app.query_one("#bench_all", Button).press()
        await pilot.pause()
        assert set(app.bench_selected) == {"d1/kbd", "d2/tab", "d3/stor"}
        app.query_one("#bench_skip_qemu", Switch).value = True
        await pilot.pause()
        assert set(app.bench_selected) == {"d1/kbd", "d2/tab"}
        assert "stor" in "\n".join(str(l) for l in app.query_one("#log").lines)
