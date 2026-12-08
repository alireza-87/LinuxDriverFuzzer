/*
 * vdevgen bridge: attaches generated SPI and platform (MMIO / device-tree)
 * devices to the x86_64 q35 machine, which has neither an SPI controller
 * nor a device tree of its own.
 *
 *   -device vdevgen-bridge,spi=<type>[,dtb=<file>]   SPI peripheral <type>
 *   -device vdevgen-bridge,mmio=<type>[,dtb=<file>]  SysBusDevice <type>
 *
 * The bridge is a PCI device. The guest helper module (rootfs/agent/kmod)
 * binds to it, applies the device-tree overlay <file> (if any), provides
 * an interrupt controller, clocks, resets and GPIOs to the device's node,
 * and creates the SPI device on its SPI controller, or the platform device
 * whose MMIO regions the bridge maps at VDEVGEN_BRIDGE_WINDOW.
 *
 * Generated device conventions:
 *   SPI peripheral : interrupt line = unnamed GPIO output 0
 *                    (qdev_init_gpio_out(DEVICE(s), &s->irq, 1))
 *   SysBusDevice   : MMIO region i (sysbus_init_mmio) is mapped at
 *                    WINDOW + i * REGION_STRIDE; interrupt i (sysbus_init_irq)
 *                    is the device-tree interrupt <i> of the vdevgen
 *                    interrupt controller
 *   both           : optional GPIOs to the driver: named GPIO outputs
 *                    "vdevgen-gpio-out" (levels the driver reads) and named
 *                    GPIO inputs "vdevgen-gpio-in" (levels the driver sets)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_VDEVGEN_BRIDGE_H
#define HW_VDEVGEN_BRIDGE_H

#define TYPE_VDEVGEN_BRIDGE         "vdevgen-bridge"
#define VDEVGEN_BRIDGE_VENDOR       0x1234
#define VDEVGEN_BRIDGE_DEVICE       0x11db
#define VDEVGEN_BRIDGE_SPI_BUS      "vdevgen-spi"

/* guest-physical window of the platform device's MMIO regions: above the
 * q35 64-bit PCI hole, below 40 physical address bits */
#define VDEVGEN_BRIDGE_WINDOW       0xf000000000ULL
#define VDEVGEN_BRIDGE_STRIDE       0x100000ULL     /* 1 MiB per region */
#define VDEVGEN_BRIDGE_REGIONS      16
#define VDEVGEN_BRIDGE_IRQS         32
#define VDEVGEN_BRIDGE_GPIOS        32

/* BAR0 registers */
#define VB_MAGIC        0x00    /* 'VDGB' */
#define VB_VERSION      0x04
#define VB_FEATURES     0x08    /* bit0 SPI device, bit1 MMIO device, bit2 DTB */
#define VB_IRQ_STATUS   0x0c    /* levels of the device's interrupt lines */
#define VB_IRQ_MASK     0x10    /* 1 = enabled */
#define VB_DTB_SIZE     0x14
#define VB_WIN_LO       0x18
#define VB_WIN_HI       0x1c
#define VB_NREGIONS     0x20
#define VB_STRIDE       0x24
#define VB_GPIO_IN      0x28    /* levels the device drives */
#define VB_GPIO_OUT     0x2c    /* levels the driver drives */
#define VB_SPI_CS       0x30    /* bit0: chip select asserted */
#define VB_SPI_DATA     0x34    /* write: shift one word out; read: the word shifted in */
#define VB_NIRQS        0x38    /* interrupt lines the device has */
#define VB_REGION_SIZE  0x100   /* + 4 * i: size of MMIO region i */

#define VB_MAGIC_VALUE  0x56444742
#define VB_FEAT_SPI     (1u << 0)
#define VB_FEAT_MMIO    (1u << 1)
#define VB_FEAT_DTB     (1u << 2)

#endif
