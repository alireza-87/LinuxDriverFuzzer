"""Device-tree overlay for generated SPI / platform devices on x86_64.

The generated device's C file carries its device-tree node (what the driver
reads: compatible, reg, interrupts, clocks, vendor properties) in comments:

    /* vdevgen-dt:
        compatible = "ti,lm70";
        interrupts = <0>;
    */
    /* vdevgen-dt-nodes:          (optional: more nodes, platform bus only)
        syscon@100000 { compatible = "syscon"; reg = <0x100000 0x1000>; };
    */
    /* vdevgen-clock-rates: 32768 24000000 */   (optional: clock <i>'s rate)

`overlay_source` wraps them in an overlay for the root node with the
providers the guest helper (rootfs/agent/kmod/vdevgen_bridge.c) serves:
vdevgen_intc (interrupts, one cell: the device's line), vdevgen_clk (one
cell), vdevgen_rst (one cell), vdevgen_gpio (two cells: line, flags).
`compile_overlay` runs the C preprocessor (dt-bindings macros from the
kernel tree) and dtc in the builder container.
"""
from __future__ import annotations

import re
from pathlib import Path

from .. import dockerenv
from ..config import paths

WINDOW = 0xF0_0000_0000          # qemu-support/include/hw/vdevgen/bridge.h
STRIDE = 0x100000
REGIONS = 16

_BLOCK = re.compile(r"/\*\s*vdevgen-(dt|dt-nodes|clock-rates)\s*:(.*?)\*/", re.S)


def extract(code: str) -> dict[str, str]:
    """{"dt": node body, "dt-nodes": extra nodes, "clock-rates": "..."} ("" if absent)"""
    out = {"dt": "", "dt-nodes": "", "clock-rates": ""}
    for m in _BLOCK.finditer(code):
        body = "\n".join(re.sub(r"^\s*\*(?!/)\s?", "", l) for l in m.group(2).splitlines())
        out[m.group(1)] = (out[m.group(1)] + "\n" + body).strip()
    return out


def _indent(text: str, n: int) -> str:
    return "\n".join((" " * n + l) if l.strip() else "" for l in text.splitlines())


def overlay_source(kind: str, parts: dict[str, str]) -> str:
    """kind: "spi" (the node under the SPI controller) or "platform" (under
    the MMIO bus whose address 0 is the bridge's window)"""
    rates = [int(x, 0) for x in re.findall(r"0[xX][0-9a-fA-F]+|\d+", parts.get("clock-rates", ""))]
    rates_prop = f"\n        clock-frequencies = <{' '.join(str(r) for r in rates[:16])}>;" if rates else ""
    body = parts.get("dt", "")
    if kind == "spi":
        dev = ("    vdevgen-spi {\n"
               "        #address-cells = <1>;\n        #size-cells = <0>;\n"
               "        interrupt-parent = <&vdevgen_intc>;\n"
               "        vdevgen_dev: device@0 {\n            reg = <0>;\n"
               + _indent(body, 12) + "\n        };\n    };\n")
        extra = ""
    else:
        dev = ("        vdevgen_dev: device@0 {\n" + _indent(body, 12) + "\n        };\n")
        extra = _indent(parts.get("dt-nodes", ""), 8)
    bus = ("    vdevgen-bus {\n"
           "        #address-cells = <1>;\n        #size-cells = <1>;\n"
           f"        ranges = <0x0 0x{WINDOW >> 32:x} 0x{WINDOW & 0xffffffff:x} 0x{STRIDE * REGIONS:x}>;\n"
           "        interrupt-parent = <&vdevgen_intc>;\n"
           + (dev if kind != "spi" else "") + (extra + "\n" if extra else "") + "    };\n")
    return ("/dts-v1/;\n/plugin/;\n\n"
            "#include <dt-bindings/gpio/gpio.h>\n"
            "#include <dt-bindings/interrupt-controller/irq.h>\n\n"
            "&{/} {\n"
            "    vdevgen_intc: vdevgen-intc {\n        compatible = \"vdevgen,intc\";\n"
            "        interrupt-controller;\n        #interrupt-cells = <1>;\n    };\n"
            "    vdevgen_clk: vdevgen-clk {\n        compatible = \"vdevgen,clk\";\n"
            "        #clock-cells = <1>;" + rates_prop + "\n    };\n"
            "    vdevgen_rst: vdevgen-reset {\n        compatible = \"vdevgen,reset\";\n"
            "        #reset-cells = <1>;\n    };\n"
            "    vdevgen_gpio: vdevgen-gpio {\n        compatible = \"vdevgen,gpio\";\n"
            "        gpio-controller;\n        #gpio-cells = <2>;\n    };\n"
            + (dev if kind == "spi" else "") + bus + "};\n")


def compile_overlay(dts: str, out: Path, ksrc: Path) -> str:
    """Compile `dts` to `out` (.dtbo); "" or the preprocessor/dtc errors.
    `out` and `ksrc` must be under paths mounted into the container."""
    out.parent.mkdir(parents=True, exist_ok=True)
    src = out.with_suffix(".dts")
    src.write_text(dts)
    p = paths()
    k = p.to_container(ksrc)
    script = (f"cpp -nostdinc -undef -D__DTS__ -x assembler-with-cpp -P "
              f"-I {k}/include -I {k}/scripts/dtc/include-prefixes "
              f"{p.to_container(src)} -o {p.to_container(out.with_suffix('.pp.dts'))} && "
              f"dtc -q -I dts -O dtb -o {p.to_container(out)} {p.to_container(out.with_suffix('.pp.dts'))}")
    r = dockerenv.run(["bash", "-c", script])
    if r.ok and out.is_file():
        return ""
    return r.output.strip()[-3000:] or "dtc failed"

