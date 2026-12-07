"""All known bus plugins. Register new ones here."""
from __future__ import annotations

import re

from .base import BusPlugin
from .i2c import I2cBus
from .others import PlatformBus, SpiBus
from .pci import PciBus
from .sdio import SdioBus
from .usb import UsbBus

PLUGINS: dict[str, BusPlugin] = {p.name: p for p in (PciBus(), UsbBus(), I2cBus(), SdioBus(), SpiBus(), PlatformBus())}


def get(name: str) -> BusPlugin:
    return PLUGINS[name]


def detect(text: str) -> tuple[str | None, dict[str, int]]:
    """Best-matching bus for driver source text, plus all scores.

    Platform drivers frequently also mention other buses, and many drivers
    register for several; the bus with the most registration hits wins, with
    platform only chosen when nothing more specific matched.
    """
    scores = {name: p.detect(text) for name, p in PLUGINS.items()}
    specific = {k: v for k, v in scores.items() if k != "platform" and v > 0}
    if specific:
        return max(specific, key=specific.get), scores
    if scores.get("platform"):
        return "platform", scores
    return None, scores


# Buses vdevgen recognises but has no plugin for: name -> (registration
# regexes, why it is missing). Only used to explain a failed detection.
UNSUPPORTED: dict[str, tuple[tuple[str, ...], str]] = {
    "HID": ((r"\bmodule_hid_driver\s*\(", r"\bhid_register_driver\s*\(", r"\bstruct\s+hid_driver\b"),
            "HID drivers sit on top of USB/I2C/Bluetooth HID transports; no HID transport is modelled yet"),
    "serdev (UART)": ((r"\bmodule_serdev_device_driver\s*\(", r"\bserdev_device_driver_register\s*\(",
                       r"\bstruct\s+serdev_device_driver\b"), "no serial-device bus plugin yet"),
    "virtio": ((r"\bmodule_virtio_driver\s*\(", r"\bregister_virtio_driver\s*\(", r"\bstruct\s+virtio_driver\b"),
               "no virtio bus plugin yet"),
    "MDIO": ((r"\bmdio_module_driver\s*\(", r"\bmdio_driver_register\s*\(", r"\bstruct\s+mdio_driver\b",
              r"\bmodule_phy_driver\s*\("), "no MDIO/PHY bus plugin yet"),
    "ACPI": ((r"\bmodule_acpi_driver\s*\(", r"\bacpi_bus_register_driver\s*\(", r"\bstruct\s+acpi_driver\b"),
             "no ACPI device plugin yet"),
    "serio": ((r"\bmodule_serio_driver\s*\(", r"\bserio_register_driver\s*\(", r"\bstruct\s+serio_driver\b"),
              "no serio (PS/2) bus plugin yet"),
}


def no_bus_reason(text: str) -> str:
    """Why detection found no supported bus, naming the bus if it is a known
    unsupported one."""
    hits = {n: sum(len(re.findall(p, text)) for p in pats) for n, (pats, _) in UNSUPPORTED.items()}
    hits = {n: c for n, c in hits.items() if c}
    supported = ", ".join(n for n, p in PLUGINS.items() if p.implemented)
    if hits:
        n = max(hits, key=hits.get)
        return (f"the driver registers on the {n} bus, which vdevgen does not support "
                f"({UNSUPPORTED[n][1]}). Supported buses: {supported}")
    return ("could not detect the driver's bus: no registration call/macro of a known bus "
            f"(module_*_driver, *_register_driver) in its source. Supported buses: {supported}")
