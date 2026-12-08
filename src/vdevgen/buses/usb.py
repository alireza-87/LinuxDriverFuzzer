"""USB bus plugin (x86_64): the generated device is a QEMU USBDevice plugged
into its own xHCI controller (`qemu-xhci`, USB 1.1/2.0/3.0 ports)."""
from __future__ import annotations

import re
from pathlib import Path

from .base import BusPlugin, DeviceId, expand_macros, function_macros, matchable_id_tables, resolve

CONTROLLER_ID = "vdevxhci"

# include/linux/usb.h match macros -> the fields they set, in argument order
_MACROS = {
    "USB_DEVICE": ("vendor", "product"),
    "USB_DEVICE_VER": ("vendor", "product", "bcd_lo", "bcd_hi"),
    "USB_DEVICE_INTERFACE_CLASS": ("vendor", "product", "if_class"),
    "USB_DEVICE_INTERFACE_PROTOCOL": ("vendor", "product", "if_protocol"),
    "USB_DEVICE_INTERFACE_NUMBER": ("vendor", "product", "if_number"),
    "USB_DEVICE_INFO": ("dev_class", "dev_subclass", "dev_protocol"),
    "USB_INTERFACE_INFO": ("if_class", "if_subclass", "if_protocol"),
    "USB_DEVICE_AND_INTERFACE_INFO": ("vendor", "product", "if_class", "if_subclass", "if_protocol"),
    "USB_VENDOR_AND_INTERFACE_INFO": ("vendor", "if_class", "if_subclass", "if_protocol"),
}
_MACRO = re.compile(r"\b(" + "|".join(sorted(_MACROS, key=len, reverse=True)) + r")\s*\(([^()]*)\)")
# designated initialisers: .idVendor = X, ...
_DESIGNATED = {"idVendor": "vendor", "idProduct": "product", "bcdDevice_lo": "bcd_lo", "bcdDevice_hi": "bcd_hi",
               "bDeviceClass": "dev_class", "bDeviceSubClass": "dev_subclass",
               "bDeviceProtocol": "dev_protocol", "bInterfaceClass": "if_class",
               "bInterfaceSubClass": "if_subclass", "bInterfaceProtocol": "if_protocol",
               "bInterfaceNumber": "if_number"}
_WORD = {"vendor": 4, "product": 4, "bcd_lo": 4, "bcd_hi": 4}     # hex digits when shown


def _norm(key: str, v: str) -> str:
    v = v.strip().strip("()").strip()
    try:
        n = int(v, 0)
    except ValueError:
        return v                                # an unresolved symbol: shown as is
    return f"0x{n:0{_WORD.get(key, 2)}x}"


def _hexint(v: str | None) -> int | None:
    try:
        return int(v, 16) if v is not None else None
    except ValueError:
        return None


class UsbBus(BusPlugin):
    name, title = "usb", "USB"
    implemented = True
    arches = ("x86_64",)
    # USB-serial chip drivers (ftdi_sio, pl2303, ch341, ...) register through the usbserial
    # core, which makes the usb_driver for them
    registration = (r"\bmodule_usb_driver\s*\(", r"\busb_register\s*\(", r"\bstruct\s+usb_driver\b",
                    r"\bmodule_usb_serial_driver\s*\(", r"\busb_serial_register_drivers\s*\(")
    prompt_template = "buses/usb.md.j2"
    id_headers = ("include/uapi/linux/usb/ch9.h", "include/uapi/linux/hid.h", "include/linux/usb/cdc.h")

    def extract_ids(self, text, defines):
        """Entries of the driver's match table (the one its usb_driver /
        MODULE_DEVICE_TABLE names: other usb_device_id tables in a driver are
        quirk lists, not what the kernel matches)."""
        ids = []
        macros = function_macros(text)
        for _, body in matchable_id_tables(text, "usb_device_id", "usb"):
            body = expand_macros(body, macros, set(_MACROS))   # entries written as the driver's macros
            for entry in re.findall(r"\{([^{}]*(?:\([^()]*\)[^{}]*)*)\}", body):
                entry = expand_macros(entry.strip(), macros, set(_MACROS)).strip()
                if not entry or entry in ("0,", "0", ",", ""):
                    continue
                f: dict[str, str] = {}
                m = _MACRO.search(entry)
                if m:
                    args = [a.strip() for a in m.group(2).split(",")]
                    for k, a in zip(_MACROS[m.group(1)], args):
                        f[k] = _norm(k, resolve(a, defines))
                else:
                    for src, k in _DESIGNATED.items():
                        mm = re.search(rf"\.{src}\s*=\s*([^,}}]+)", entry)
                        if mm:
                            f[k] = _norm(k, resolve(mm.group(1), defines))
                info = re.search(r"\.driver_info\s*=\s*([^}]+?)\s*,?\s*$", entry, re.S)
                if f and info:
                    f["driver_info"] = " ".join(info.group(1).split())[:80]
                if f:
                    ids.append(DeviceId(fields=f, raw=" ".join(entry.split())[:160]))
        return ids

    def reference_sources(self, qemu_src: Path) -> list[tuple[str, str]]:
        out = []
        for rel in ("hw/usb/dev-wacom.c",):
            p = qemu_src / rel
            if p.is_file():
                out.append((rel, p.read_text(errors="replace")))
        return out

    def qemu_parent_type(self) -> str:
        return "TYPE_USB_DEVICE"

    def device_args(self, type_name: str, props_help: str, facts=None, out_dir=None) -> list[str]:
        # -nodefaults: the machine has no USB controller of its own
        ctrl = ["-device", f"qemu-xhci,id={CONTROLLER_ID}"]
        dev = f"{type_name},bus={CONTROLLER_ID}.0"
        if re.search(r"^\s*netdev=", props_help, re.M):
            return ["-netdev", "user,id=vdevnet0", *ctrl, "-device", f"{dev},netdev=vdevnet0"]
        return [*ctrl, "-device", dev]

    def enumerated(self, report, facts) -> tuple[bool, str]:
        devs = [d for d in report.usbdevs if not d.get("dev", "").startswith("usb")]   # not root hubs
        for i in facts.ids:
            for d in devs:
                if usb_id_matches(i.fields, d):
                    return True, f"{d.get('vendor')}:{d.get('product')} ({d.get('dev')})"
        seen = [f"{d.get('vendor')}:{d.get('product')} class {d.get('class')}/{d.get('subclass')}/"
                f"{d.get('protocol')} ifaces {d.get('ifaces') or '-'}" for d in devs]
        return False, (f"USB devices seen: {seen or 'none'}; the driver matches "
                       f"{[i.short() for i in facts.ids[:6]]}")

    def enumeration_view(self, report) -> tuple[str, list[str]]:
        lines = [" ".join(f"{k}={v}" for k, v in d.items()) for d in report.usbdevs]
        return "USB devices (sysfs)", lines + report.lsusb


def usb_id_matches(fields: dict[str, str], dev: dict[str, str]) -> bool:
    """Does a match-table entry match a USB device seen in the guest? (the
    kernel's usb_match_one_id: every field the entry sets must match; the
    interface fields must match one interface of the device)"""
    def eq(k_id: str, v_dev: str | None) -> bool:
        if k_id not in fields:
            return True
        want = _hexint(fields[k_id])
        return want is None or want == _hexint(v_dev)      # an unresolved symbol can't be checked

    if not all(eq(k, dev.get(d)) for k, d in (("vendor", "vendor"), ("product", "product"),
                                               ("dev_class", "class"), ("dev_subclass", "subclass"),
                                               ("dev_protocol", "protocol"))):
        return False
    bcd = _hexint(dev.get("bcd"))
    lo, hi = _hexint(fields.get("bcd_lo")), _hexint(fields.get("bcd_hi"))
    if bcd is not None and ((lo is not None and bcd < lo) or (hi is not None and bcd > hi)):
        return False
    if not any(k in fields for k in ("if_class", "if_subclass", "if_protocol", "if_number")):
        return True
    for itf in (dev.get("ifaces") or "").split(","):
        p = itf.split("/")
        if len(p) != 4:
            continue
        got = dict(zip(("if_class", "if_subclass", "if_protocol", "if_number"), p))
        if all(eq(k, got.get(k)) for k in ("if_class", "if_subclass", "if_protocol", "if_number")):
            return True
    return False
