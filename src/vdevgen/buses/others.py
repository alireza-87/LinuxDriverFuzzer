"""Bus plugins that detect and analyse drivers; generation/attach comes later.
(USB and I2C are implemented: usb.py, i2c.py.)

Planned attach strategy (see README):
  spi      -> arm64 virt: SSI peripheral (needs an SPI controller model)
  platform -> arm64 virt: sysbus MMIO device + generated device-tree node
"""
from __future__ import annotations

import re

from .base import BusPlugin, DeviceId, id_tables, resolve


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
