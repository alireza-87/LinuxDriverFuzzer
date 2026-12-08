"""I2C / SMBus bus plugin (x86_64): the generated device is a QEMU I2CSlave
on the q35 machine's ICH9 SMBus controller (Linux: i2c-i801, built in).

I2C has no enumeration: the kernel probes an I2C driver only for a client
someone declared. The guest agent declares it on the SMBus adapter
(`new_device`) from the kernel parameter `vdevgen.i2c=<name>@<address>`,
before loading the driver. The name is one the driver matches (its
i2c_device_id table, or an OF compatible without the vendor prefix); the
address is the first one the driver itself lists (normal_i2c / I2C_ADDRS),
else 0x48.

The ICH9 controller does SMBus transactions only (quick, byte, byte/word
data, block data, I2C block read): drivers that need raw I2C transfers
(i2c_transfer, i2c_master_send/recv) cannot talk to a device on it.
"""
from __future__ import annotations

import re
from pathlib import Path

from .base import BusPlugin, DeviceId, matchable_id_tables, resolve

SMBUS_ID = "i2c"                    # the ICH9 SMBus controller's bus (pm_smbus.c)
SPD = range(0x50, 0x58)             # q35 puts 8 SPD EEPROMs there
DEFAULT_ADDR = 0x48

_RAW_I2C = re.compile(r"\b(i2c_transfer|i2c_transfer_buffer_flags|i2c_master_send|i2c_master_recv|"
                      r"i2c_master_send_dmasafe|i2c_master_recv_dmasafe|__i2c_transfer)\s*\(|\bI2C_FUNC_I2C\b")
_SMBUS = re.compile(r"\b(i2c_smbus_\w+|(?:devm_)?regmap_init_i2c\w*|devm_regmap_init_i2c\w*)\s*\(")


def _addr_ok(a: int) -> bool:
    return 0x08 <= a <= 0x77 and a not in SPD


class I2cBus(BusPlugin):
    name, title = "i2c", "I2C/SMBus"
    implemented = True
    arches = ("x86_64",)
    registration = (r"\bmodule_i2c_driver\s*\(", r"\bi2c_add_driver\s*\(", r"\bstruct\s+i2c_driver\b")
    prompt_template = "buses/i2c.md.j2"

    def extract_ids(self, text, defines):
        ids = []
        for _, body in matchable_id_tables(text, "i2c_device_id", "i2c"):
            for m in re.finditer(r"\{\s*\"([^\"]+)\"\s*(?:,\s*([^}]+?))?\s*\}", body):
                f = {"name": m.group(1)}
                if m.group(2) and m.group(2).strip() not in ("0", "0UL"):
                    f["driver_data"] = " ".join(m.group(2).split()).rstrip(", ")[:60]
                ids.append(DeviceId(fields=f, raw=m.group(0)))
        for _, body in matchable_id_tables(text, "of_device_id", "of"):
            for m in re.finditer(r"\.compatible\s*=\s*\"([^\"]+)\"", body):
                ids.append(DeviceId(fields={"compatible": m.group(1)}, raw=m.group(0)))
        return ids

    def extract_info(self, text, defines):
        info: dict = {}
        addrs: list[int] = []
        lists = [m.group(1) for m in re.finditer(r"unsigned\s+short\s+\w+\s*\[\s*\]\s*=\s*\{([^}]*I2C_CLIENT_END[^}]*)\}",
                                                  text)]
        lists += [m.group(1) for m in re.finditer(r"\bI2C_ADDRS\s*\(([^)]*)\)", text)]
        for body in lists:
            for tok in re.split(r"[,\s]+", body):
                v = resolve(tok, defines)
                try:
                    addrs.append(int(v, 0))
                except ValueError:
                    continue
        ok = [a for a in addrs if _addr_ok(a)]
        info["address"] = f"0x{(ok[0] if ok else DEFAULT_ADDR):02x}"
        if ok:
            info["address_from"] = "driver's address list"
        if _RAW_I2C.search(text) and not _SMBUS.search(text):
            info["raw_i2c_only"] = True
        return info

    def client_name(self, facts) -> str:
        """the name the guest declares the client with (one the driver matches):
        the chip the module is named after if listed, else the first entry"""
        names = [i.fields["name"] for i in facts.ids if "name" in i.fields]
        mod = facts.module.replace("-", "_")
        for n in names:
            if n.replace("-", "_") in (mod, mod.split("_", 1)[-1]):
                return n
        for i in facts.ids:
            if "name" in i.fields:
                return i.fields["name"]
        for i in facts.ids:
            if "compatible" in i.fields:          # i2c core: matched without the vendor prefix
                return i.fields["compatible"].split(",")[-1]
        return ""

    def address(self, facts) -> str:
        return (facts.bus_info or {}).get("address") or f"0x{DEFAULT_ADDR:02x}"

    def reference_sources(self, qemu_src: Path) -> list[tuple[str, str]]:
        out = []
        for rel in ("hw/sensor/emc141x.c",):
            p = qemu_src / rel
            if p.is_file():
                out.append((rel, p.read_text(errors="replace")))
        return out

    def qemu_parent_type(self) -> str:
        return "TYPE_I2C_SLAVE"

    def device_args(self, type_name: str, props_help: str, facts=None, out_dir=None) -> list[str]:
        addr = self.address(facts) if facts is not None else f"0x{DEFAULT_ADDR:02x}"
        return ["-device", f"{type_name},bus={SMBUS_ID},address={addr}"]

    def kernel_args(self, type_name: str, facts) -> str:
        name = self.client_name(facts)
        return f"vdevgen.i2c={name}@{self.address(facts)}" if name else ""

    def attach_problem(self, facts) -> str:
        if not self.client_name(facts):
            return ("this I2C driver has no i2c_device_id or OF match table (it matches ACPI/firmware "
                    "nodes only), so there is no name to declare its device with")
        return ""

    def warnings(self, facts) -> list[str]:
        if (facts.bus_info or {}).get("raw_i2c_only"):
            return ["the driver uses raw I2C transfers (i2c_transfer / i2c_master_send/recv) and no "
                    "SMBus calls; the x86_64 SMBus controller (i801) cannot do raw I2C, so probe or "
                    "data transfers will likely fail with -EOPNOTSUPP"]
        return []

    def enumerated(self, report, facts) -> tuple[bool, str]:
        if not report.i2cdevs or all(d.get("adapter") == "none" for d in report.i2cdevs):
            return False, "the guest found no SMBus adapter to declare the device on"
        for d in report.i2cdevs:
            if d.get("ack") == "1":
                return True, f"{d.get('name')}@{d.get('addr')} on {d.get('adapter')}"
        d = report.i2cdevs[0]
        return False, (f"nothing answered at address {d.get('addr')} on {d.get('adapter')} (SMBus quick "
                       f"command NAKed): the device must be attached at that address and ACK it")

    def enumeration_view(self, report) -> tuple[str, list[str]]:
        return "I2C (SMBus adapter)", [" ".join(f"{k}={v}" for k, v in d.items()) for d in report.i2cdevs]
