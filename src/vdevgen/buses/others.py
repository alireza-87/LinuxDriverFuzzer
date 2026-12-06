"""Bus plugins that detect and analyse drivers; generation/attach comes later.

Planned attach strategy (see README):
  usb      -> x86_64: generated USBDevice plugged into qemu-xhci
  i2c      -> x86_64: generated I2CSlave on the i801 SMBus
  spi      -> arm64 virt: SSI peripheral (needs an SPI controller model)
  platform -> arm64 virt: sysbus MMIO device + generated device-tree node
"""
from __future__ import annotations

import re

from .base import BusPlugin, DeviceId, id_tables, resolve


class UsbBus(BusPlugin):
    name, title = "usb", "USB"
    registration = (r"\bmodule_usb_driver\s*\(", r"\busb_register\s*\(", r"\bstruct\s+usb_driver\b")
    arches = ("x86_64",)

    def extract_ids(self, text, defines):
        ids = []
        for body in id_tables(text, "usb_device_id"):
            for m in re.finditer(r"USB_DEVICE(?:_VER|_INTERFACE_\w+)?\s*\(([^)]*)\)", body):
                a = [x.strip() for x in m.group(1).split(",")]
                if len(a) >= 2:
                    ids.append(DeviceId(fields={"vendor": resolve(a[0], defines),
                                                "product": resolve(a[1], defines)}, raw=m.group(0)))
            for m in re.finditer(r"USB_INTERFACE_INFO\s*\(([^)]*)\)", body):
                a = [x.strip() for x in m.group(1).split(",")]
                ids.append(DeviceId(fields={"class": a[0], "subclass": a[1] if len(a) > 1 else "",
                                            "protocol": a[2] if len(a) > 2 else ""}, raw=m.group(0)))
        return ids


class I2cBus(BusPlugin):
    name, title = "i2c", "I2C/SMBus"
    registration = (r"\bmodule_i2c_driver\s*\(", r"\bi2c_add_driver\s*\(", r"\bstruct\s+i2c_driver\b")
    arches = ("x86_64", "arm64")

    def extract_ids(self, text, defines):
        ids = []
        for body in id_tables(text, "i2c_device_id"):
            for m in re.finditer(r"\{\s*\"([^\"]+)\"", body):
                ids.append(DeviceId(fields={"name": m.group(1)}, raw=m.group(0)))
        ids += _of_ids(text)
        return ids


class SpiBus(BusPlugin):
    name, title = "spi", "SPI"
    registration = (r"\bmodule_spi_driver\s*\(", r"\bspi_register_driver\s*\(", r"\bstruct\s+spi_driver\b")
    arches = ("arm64",)

    def extract_ids(self, text, defines):
        ids = []
        for body in id_tables(text, "spi_device_id"):
            for m in re.finditer(r"\{\s*\"([^\"]+)\"", body):
                ids.append(DeviceId(fields={"name": m.group(1)}, raw=m.group(0)))
        return ids + _of_ids(text)


class PlatformBus(BusPlugin):
    name, title = "platform", "Platform/Device-tree (MMIO)"
    registration = (r"\bmodule_platform_driver(?:_probe)?\s*\(", r"\bplatform_driver_register\s*\(",
                    r"\bstruct\s+platform_driver\b")
    arches = ("arm64",)

    def extract_ids(self, text, defines):
        return _of_ids(text)


def _of_ids(text: str) -> list[DeviceId]:
    ids = []
    for body in id_tables(text, "of_device_id"):
        for m in re.finditer(r"\.compatible\s*=\s*\"([^\"]+)\"", body):
            ids.append(DeviceId(fields={"compatible": m.group(1)}, raw=m.group(0)))
    return ids
