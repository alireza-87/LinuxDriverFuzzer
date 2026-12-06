"""All known bus plugins. Register new ones here."""
from __future__ import annotations

from .base import BusPlugin
from .others import I2cBus, PlatformBus, SpiBus, UsbBus
from .pci import PciBus

PLUGINS: dict[str, BusPlugin] = {p.name: p for p in (PciBus(), UsbBus(), I2cBus(), SpiBus(), PlatformBus())}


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
