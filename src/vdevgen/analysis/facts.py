"""Deterministic driver analysis: the 'driver facts' given to the LLM, plus the
expectations the verifier checks (bus, IDs, subsystem, data-path functions)."""
from __future__ import annotations

import re
from pathlib import Path

from pydantic import BaseModel, Field

from ..buses import registry
from ..buses.base import DeviceId, collect_defines
from .cparse import CFunction, functions
from .source import DriverSource

# kernel API -> the user-visible interface it creates
SUBSYSTEM_PATTERNS: dict[str, str] = {
    "net": r"\b(register_netdev|alloc_etherdev\w*|devm_register_netdev|alloc_netdev\w*)\s*\(",
    "input": r"\b(input_register_device|devm_input_allocate_device|input_allocate_device)\s*\(",
    "hwmon": r"\b(devm_)?hwmon_device_register\w*\s*\(",
    "iio": r"\b(devm_)?iio_device_register\s*\(",
    "block": r"\b(add_disk|device_add_disk|blk_mq_alloc_disk|register_blkdev)\s*\(",
    "misc": r"\b(misc_register)\s*\(",
    "char": r"\b(cdev_add|register_chrdev|__register_chrdev|alloc_chrdev_region)\s*\(",
    # usb-serial chip drivers get their tty (/dev/ttyUSBn) from the usbserial core, 8250
    # glue drivers (PCI/platform UARTs) theirs (/dev/ttySn) from the 8250 core
    "tty": r"\b(uart_add_one_port|tty_port_register_device|tty_register_driver|module_usb_serial_driver|"
           r"usb_serial_register_drivers|serial8250_register_8250_port)\s*\(",
    # data acquisition boards (PCI, USB, PCMCIA, ISA): /dev/comediN
    "comedi": r"\b(module_comedi_\w*driver|comedi_\w*auto_config|comedi_driver_register)\s*\(",
    "sound": r"\b(snd_card_new|snd_card_register)\s*\(",
    "rtc": r"\b(devm_rtc_register_device|devm_rtc_device_register)\s*\(",
    "watchdog": r"\b(devm_)?watchdog_register_device\s*\(",
    "gpio": r"\b(devm_)?gpiochip_add\w*\s*\(",
    "fb": r"\b(register_framebuffer)\s*\(",
    "drm": r"\b(drm_dev_register)\s*\(",
    "can": r"\b(register_candev)\s*\(",
    "wireless": r"\b(ieee80211_register_hw|wiphy_register)\s*\(",
    "mtd": r"\b(mtd_device_register)\s*\(",
    "i2c-adapter": r"\b(i2c_add_adapter|i2c_add_numbered_adapter)\s*\(",
    "spi-master": r"\b(spi_register_controller|devm_spi_register_controller)\s*\(",
    "bluetooth": r"\b(hci_register_dev|hci_alloc_dev\w*)\s*\(",
    # providers to other drivers (SoC platform drivers): no user-space data path
    "clk": r"\b(devm_)?(clk_hw_register\w*|clk_register\w*|of_clk_add_hw_provider|of_clk_add_provider|"
           r"devm_of_clk_add_hw_provider)\s*\(",
    "pinctrl": r"\b(devm_)?pinctrl_register\w*\s*\(",
    "reset": r"\b(devm_)?reset_controller_register\s*\(",
    "regulator": r"\b(devm_)?regulator_register\s*\(",
    "phy": r"\b(devm_)?phy_create\s*\(",
    "pwm": r"\b(devm_)?pwmchip_add\s*\(",
    "mux": r"\b(devm_)?mux_chip_register\s*\(",
    "nvmem": r"\b(devm_)?nvmem_register\s*\(",
    "power-domain": r"\bpm_genpd_init\s*\(",
    "mailbox": r"\b(devm_)?mbox_controller_register\s*\(",
    "dma-engine": r"\b(dma_async_device_register|dmaenginem_async_device_register)\s*\(",
    "remoteproc": r"\b(devm_)?rproc_add\s*\(",
    "thermal": r"\b(devm_)?thermal_\w*zone\w*register\w*\s*\(",
    "led": r"\b(devm_)?led_classdev_register\w*\s*\(",
    "power-supply": r"\b(devm_)?power_supply_register\w*\s*\(",
}

# comedi subdevices the S6 test reads (vdevgen-comedi), directly or through the shared
# 8255 / 8254 / common-attach helpers that create them
COMEDI_INPUTS = re.compile(r"COMEDI_SUBD_(AI|DI|DIO|COUNTER|MEMORY)\b|\bsubdev_8255_\w*init\b|"
                           r"\bcomedi_8254_\w+|\b\w+_common_attach\b|\bni_tio_init\b")
COMEDI_OUTPUTS = re.compile(r"COMEDI_SUBD_(AO|DO|PROC|CALIB|PWM|TIMER)\b")

HW_ACCESS = {
    "mmio_read": r"\b(readb|readw|readl|readq|ioread8|ioread16|ioread32|ioread32be|ioread16be|__raw_read\w|readl_relaxed|readw_relaxed|readb_relaxed)\s*\(",
    "mmio_write": r"\b(writeb|writew|writel|writeq|iowrite8|iowrite16|iowrite32|iowrite32be|__raw_write\w|writel_relaxed|writew_relaxed|writeb_relaxed)\s*\(",
    "pio": r"\b(inb|inw|inl|outb|outw|outl|inb_p|outb_p)\s*\(",
    "config_space": r"\bpci_(read|write)_config_(byte|word|dword)\s*\(",
    "regmap": r"\bregmap_(read|write|update_bits|bulk_read|bulk_write)\s*\(",
    "i2c_xfer": r"\b(i2c_smbus_\w+|i2c_transfer|i2c_master_send|i2c_master_recv)\s*\(",
    "spi_xfer": r"\b(spi_sync|spi_write|spi_read|spi_write_then_read|spi_w8r8|spi_w8r16)\s*\(",
    "usb_xfer": r"\b(usb_submit_urb|usb_control_msg|usb_bulk_msg|usb_interrupt_msg)\s*\(",
    "dma": r"\b(dma_alloc_coherent|dmam_alloc_coherent|dma_map_single|dma_map_page|dma_pool_alloc|dma_map_sg)\s*\(",
    "irq": r"\b(request_irq|request_threaded_irq|devm_request_irq|devm_request_threaded_irq|pci_alloc_irq_vectors|pci_enable_msi\w*)\s*\(",
}

# insn_bits: comedi's digital I/O callback (its analog/counter reads are *_insn_read)
DATA_PATH_NAME = re.compile(r"(rx|recv|receive|read|poll|interrupt|irq|isr|intr|event|report|sample|xmit|tx|napi|"
                            r"insn_bits)", re.I)


class FunctionInfo(BaseModel):
    name: str
    file: str
    line: int
    hw_calls: int = 0
    roles: list[str] = Field(default_factory=list)  # probe, irq, napi, data, init


class DriverFacts(BaseModel):
    module: str
    source_kind: str
    kconfig: str | None = None
    files: list[str] = Field(default_factory=list)
    bus: str | None = None
    bus_scores: dict[str, int] = Field(default_factory=dict)
    driver_struct_name: str | None = None
    ids: list[DeviceId] = Field(default_factory=list)
    bus_info: dict = Field(default_factory=dict)    # bus-specific (e.g. I2C name/address)
    subsystems: list[str] = Field(default_factory=list)
    hw_access: dict[str, int] = Field(default_factory=dict)
    bars: list[str] = Field(default_factory=list)
    registers: list[tuple[str, str]] = Field(default_factory=list)
    functions: list[FunctionInfo] = Field(default_factory=list)
    probe: str | None = None
    irq_handlers: list[str] = Field(default_factory=list)
    total_chars: int = 0

    def data_path_functions(self) -> list[str]:
        if "comedi" in self.subsystems:
            # comedi boards are read with the COMEDI_INSN ioctl: their insn_bits / insn_read
            # callbacks are the data path (the interrupt serves asynchronous commands only)
            insn = [f.name for f in self.functions if re.search(r"insn_(bits|read)", f.name)]
            if insn:
                return insn
        return [f.name for f in self.functions if {"irq", "napi", "data"} & set(f.roles)]

    def exercised_irq_handlers(self) -> list[str]:
        """IRQ handlers the S6 test can make run (a comedi board's serves asynchronous
        commands only, which the test does not start)"""
        return [] if "comedi" in self.subsystems else self.irq_handlers

    def summary_lines(self) -> list[str]:
        out = [f"module: {self.module}", f"bus: {self.bus}", f"exposes: {', '.join(self.subsystems) or 'unknown'}"]
        if self.ids:
            out.append("match table: " + "; ".join(i.short() for i in self.ids[:8]))
        out.append("hw access: " + ", ".join(f"{k}={v}" for k, v in self.hw_access.items() if v))
        if self.probe:
            out.append(f"probe: {self.probe}")
        if self.irq_handlers:
            out.append(f"irq handlers: {', '.join(self.irq_handlers)}")
        if self.bus_info:
            out.append(f"{self.bus} attach: " + ", ".join(f"{k}={v}" for k, v in self.bus_info.items()))
        return out


def _rel(p: Path, src: DriverSource) -> str:
    try:
        return str(p.relative_to(src.root))
    except ValueError:
        return p.name


def analyze(src: DriverSource, linux_src: Path) -> DriverFacts:
    texts = {p: p.read_text(errors="replace") for p in src.all_files() if p.is_file()}
    code = "\n".join(texts[p] for p in src.files if p in texts)
    allt = "\n".join(texts.values())

    bus, scores = registry.detect(code)
    facts = DriverFacts(module=src.module, source_kind=src.kind.value, kconfig=src.kconfig,
                        files=[_rel(p, src) for p in src.all_files()], bus=bus, bus_scores=scores,
                        total_chars=len(allt))

    # symbol resolution: driver-local #defines first, then the kernel's id headers
    extra = []
    for hdr in (registry.get(bus).id_headers if bus else registry.get("pci").id_headers):
        hp = linux_src / hdr
        if hp.is_file():
            extra.append(hp.read_text(errors="replace"))
    defines = collect_defines(allt, *extra)

    if bus:
        facts.ids = registry.get(bus).extract_ids(allt, defines)
        facts.bus_info = registry.get(bus).extract_info(allt, defines)

    facts.subsystems = [s for s, pat in SUBSYSTEM_PATTERNS.items() if re.search(pat, allt)]
    if "comedi" in facts.subsystems and COMEDI_OUTPUTS.search(code) and not COMEDI_INPUTS.search(code):
        # an output-only board (analog/digital out, motion): no data comes from the device,
        # the interface (/dev/comediN) is the target (S5). The driver's own files only: the
        # directory's headers declare the other boards' shared attach helpers
        facts.subsystems[facts.subsystems.index("comedi")] = "comedi-output"
    facts.hw_access = {k: len(re.findall(p, allt)) for k, p in HW_ACCESS.items()}
    facts.bars = sorted(set(re.findall(r"pci(?:m)?_(?:iomap|resource_start|resource_len|ioremap_bar|iomap_regions\w*)\s*\(\s*\w+\s*,\s*([^,)]+)", allt)))[:12]

    m = re.search(r"\.probe\s*=\s*(\w+)", code)
    facts.probe = m.group(1) if m else None
    m = re.search(r"\.name\s*=\s*(\"[^\"]+\"|\w+)", code)
    facts.driver_struct_name = m.group(1).strip('"') if m else None
    irq = set()
    for mm in re.finditer(r"\b(?:devm_)?request_(?:threaded_)?irq\s*\(([^;]*?)\)\s*;", allt, re.S):
        args = [a.strip() for a in mm.group(1).split(",")]
        # request_irq(irq, handler, ...) / devm_request_irq(dev, irq, handler, ...)
        cand = args[2] if mm.group(0).lstrip().startswith("devm") and len(args) > 2 else (args[1] if len(args) > 1 else "")
        if re.fullmatch(r"\w+", cand) and cand not in ("NULL", "0"):
            irq.add(cand)
        if "threaded" in mm.group(0) and len(args) > 3:
            t = args[3] if mm.group(0).lstrip().startswith("devm") else args[2]
            if re.fullmatch(r"\w+", t) and t != "NULL":
                irq.add(t)
    napi = set(re.findall(r"netif_napi_add\w*\s*\([^,]+,[^,]+,\s*(\w+)", allt))
    facts.irq_handlers = sorted(irq)

    # registers: #define NAME 0x.. and enum NAME = 0x.. in driver files
    regs: list[tuple[str, str]] = []
    for name, val in re.findall(r"^\s*#\s*define\s+(\w+)\s+\(?(0[xX][0-9a-fA-F]+)\)?", allt, re.M):
        regs.append((name, val))
    for name, val in re.findall(r"^\s*(\w+)\s*=\s*(0[xX][0-9a-fA-F]+)\s*,", allt, re.M):
        regs.append((name, val))
    facts.registers = regs[:400]

    hw_re = re.compile("|".join(HW_ACCESS[k] for k in ("mmio_read", "mmio_write", "pio", "config_space", "regmap", "i2c_xfer", "spi_xfer", "usb_xfer")))
    for p in src.files:
        if p not in texts:
            continue
        for fn in functions(texts[p].encode()):
            roles = []
            if fn.name == facts.probe:
                roles.append("probe")
            if fn.name in irq:
                roles.append("irq")
            if fn.name in napi:
                roles.append("napi")
            if DATA_PATH_NAME.search(fn.name) and "probe" not in roles:
                roles.append("data")
            if re.search(r"(init|open|start|up|reset)", fn.name, re.I):
                roles.append("init")
            facts.functions.append(FunctionInfo(name=fn.name, file=_rel(p, src), line=fn.line,
                                                hw_calls=len(hw_re.findall(fn.body)), roles=roles))
    return facts


# ------------------------------------------------------------- source bundle
def source_bundle(src: DriverSource, facts: DriverFacts, budget_tokens: int,
                  strict: bool = False) -> tuple[str, dict]:
    """Driver source for the prompt, within budget_tokens (~3.5 chars/token).

    Small drivers are included verbatim. Larger ones: headers first, then
    whole functions by priority (probe, irq/napi, data path, hw-touching,
    init), and the rest as prototypes only. The prototypes are not counted
    against the budget (a driver with thousands of functions goes far over
    it), unless strict: then they fill what is left and the rest are only
    counted - for a prompt that must fit the model's context. Returns (text, stats).
    """
    budget = int(budget_tokens * 3.5)
    files = [p for p in src.all_files() if p.is_file()]
    full = {p: p.read_text(errors="replace") for p in files}
    total = sum(len(t) for t in full.values())
    if total <= budget:
        parts = [f"/* ===== {_rel(p, src)} ===== */\n{full[p]}" for p in files]
        return "\n\n".join(parts), {"mode": "full", "chars": total, "budget_chars": budget}

    out: list[str] = []
    used = 0
    for p in src.headers:
        if p in full and used + len(full[p]) <= budget * 0.4:
            out.append(f"/* ===== {_rel(p, src)} ===== */\n{full[p]}")
            used += len(full[p])

    info = {f.name: f for f in facts.functions}

    def prio(fn: CFunction) -> tuple:
        fi = info.get(fn.name)
        roles = set(fi.roles) if fi else set()
        return (0 if "probe" in roles else 1 if roles & {"irq", "napi"} else
                2 if "data" in roles and fi.hw_calls else 3 if fi and fi.hw_calls else
                4 if "init" in roles else 5, -(fi.hw_calls if fi else 0))

    for p in src.files:
        text = full.get(p, "")
        fns = functions(text.encode())
        # top-level non-function text (structs, tables, defines) first
        enc = text.encode()
        cursor, glue = 0, []
        for fn in fns:
            glue.append(enc[cursor:fn.start].decode(errors="replace"))
            cursor = fn.end
        glue.append(enc[cursor:].decode(errors="replace"))
        glue_text = "\n".join(g.strip("\n") for g in glue if g.strip())
        chosen, omitted = [], []
        if used + len(glue_text) <= budget * 0.7:
            used += len(glue_text)
        else:
            glue_text = glue_text[: max(0, int(budget * 0.7) - used)] + "\n/* ... declarations truncated ... */"
            used += len(glue_text)
        for fn in sorted(fns, key=prio):
            if used + len(fn.body) <= budget:
                chosen.append(fn)
                used += len(fn.body)
            else:
                omitted.append(fn)
        chosen.sort(key=lambda f: f.start)
        body = "\n\n".join(f.body for f in chosen)
        lines = [f"{f.signature};  /* body omitted */" for f in sorted(omitted, key=lambda f: f.start)]
        if strict:
            kept = []
            for line in lines:
                if used + len(line) + 1 > budget:
                    break
                kept.append(line)
                used += len(line) + 1
            if len(kept) < len(lines):
                kept.append(f"/* ... {len(lines) - len(kept)} more functions left out (no room) */")
            lines = kept
        protos = "\n".join(lines)
        out.append(f"/* ===== {_rel(p, src)} (reduced: {len(chosen)} functions in full, "
                   f"{len(omitted)} as prototypes) ===== */\n{glue_text}\n\n{body}\n\n{protos}")
    text = "\n\n".join(out)
    return text, {"mode": "reduced", "chars": len(text), "original_chars": total, "budget_chars": budget,
                  **({"strict": True} if strict else {})}
