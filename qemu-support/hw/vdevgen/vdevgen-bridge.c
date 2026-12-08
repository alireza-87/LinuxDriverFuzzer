/*
 * vdevgen bridge (see include/hw/vdevgen/bridge.h): a PCI device that hosts
 * one generated SPI peripheral (on its own SSI bus) or one generated
 * SysBusDevice (MMIO regions mapped at a fixed guest-physical window), plus
 * the device-tree overlay that describes it to the guest.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#define VDEVGEN_NO_WRAP     /* infrastructure, not a generated device */
#include "qemu/osdep.h"
#include "qemu/module.h"
#include "qemu/log.h"
#include "qemu/notify.h"
#include "qapi/error.h"
#include "hw/core/qdev.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/sysbus.h"
#include "hw/core/irq.h"
#include "hw/pci/pci.h"
#include "hw/pci/pci_device.h"
#include "hw/ssi/ssi.h"
#include "system/address-spaces.h"
#include "system/system.h"
#include "migration/vmstate.h"
#include "hw/vdevgen/bridge.h"

OBJECT_DECLARE_SIMPLE_TYPE(VdevgenBridge, VDEVGEN_BRIDGE)

struct VdevgenBridge {
    PCIDevice parent_obj;
    MemoryRegion regs;
    MemoryRegion dtbmr;
    char *spi_type;
    char *mmio_type;
    char *dtb_path;
    uint8_t *dtb;
    size_t dtb_size;
    SSIBus *spi;
    DeviceState *child;
    uint32_t irq_level;
    uint32_t irq_mask;
    uint32_t nirqs;
    uint32_t gpio_in;
    uint32_t gpio_out;
    uint32_t spi_rx;
    bool cs;
    uint32_t nregions;
    uint64_t region_size[VDEVGEN_BRIDGE_REGIONS];
    qemu_irq child_gpio[VDEVGEN_BRIDGE_GPIOS];     /* -> child "vdevgen-gpio-in" */
    Notifier init_done;
};

static void vb_update_irq(VdevgenBridge *s)
{
    pci_set_irq(PCI_DEVICE(s), (s->irq_level & s->irq_mask) != 0);
}

/* the child's interrupt line n */
static void vb_irq_in(void *opaque, int n, int level)
{
    VdevgenBridge *s = opaque;
    if (level) {
        s->irq_level |= 1u << n;
    } else {
        s->irq_level &= ~(1u << n);
    }
    vb_update_irq(s);
}

/* the child's GPIO output n (a level the driver reads) */
static void vb_gpio_in(void *opaque, int n, int level)
{
    VdevgenBridge *s = opaque;
    if (level) {
        s->gpio_in |= 1u << n;
    } else {
        s->gpio_in &= ~(1u << n);
    }
}

static bool vb_has_prop(DeviceState *d, const char *fmt, int n)
{
    g_autofree char *name = g_strdup_printf(fmt, n);
    return object_property_find(OBJECT(d), name) != NULL;
}

static void vb_set_cs(VdevgenBridge *s, bool asserted)
{
    SSIPeripheral *p;
    SSIPeripheralClass *pc;

    s->cs = asserted;
    if (!s->child || !s->spi) {
        return;
    }
    p = SSI_PERIPHERAL(s->child);
    pc = SSI_PERIPHERAL_GET_CLASS(p);
    if (pc->cs_polarity == SSI_CS_NONE || !vb_has_prop(s->child, SSI_GPIO_CS "[%d]", 0)) {
        return;
    }
    /* the line level: an active-low peripheral is selected at 0 */
    qemu_set_irq(qdev_get_gpio_in_named(s->child, SSI_GPIO_CS, 0),
                 pc->cs_polarity == SSI_CS_LOW ? !asserted : asserted);
}

static uint64_t vb_read(void *opaque, hwaddr addr, unsigned size)
{
    VdevgenBridge *s = opaque;

    if (addr >= VB_REGION_SIZE && addr < VB_REGION_SIZE + 4 * VDEVGEN_BRIDGE_REGIONS) {
        return s->region_size[(addr - VB_REGION_SIZE) / 4];
    }
    switch (addr) {
    case VB_MAGIC:      return VB_MAGIC_VALUE;
    case VB_VERSION:    return 1;
    case VB_FEATURES:
        return (s->spi_type ? VB_FEAT_SPI : 0) | (s->mmio_type ? VB_FEAT_MMIO : 0) |
               (s->dtb_size ? VB_FEAT_DTB : 0);
    case VB_IRQ_STATUS: return s->irq_level;
    case VB_IRQ_MASK:   return s->irq_mask;
    case VB_DTB_SIZE:   return s->dtb_size;
    case VB_WIN_LO:     return (uint32_t)VDEVGEN_BRIDGE_WINDOW;
    case VB_WIN_HI:     return VDEVGEN_BRIDGE_WINDOW >> 32;
    case VB_NREGIONS:   return s->nregions;
    case VB_STRIDE:     return VDEVGEN_BRIDGE_STRIDE;
    case VB_GPIO_IN:    return s->gpio_in;
    case VB_GPIO_OUT:   return s->gpio_out;
    case VB_SPI_CS:     return s->cs;
    case VB_SPI_DATA:   return s->spi_rx;
    case VB_NIRQS:      return s->nirqs;
    }
    return 0;
}

static void vb_write(void *opaque, hwaddr addr, uint64_t val, unsigned size)
{
    VdevgenBridge *s = opaque;
    uint32_t changed;
    int i;

    switch (addr) {
    case VB_IRQ_MASK:
        s->irq_mask = val;
        vb_update_irq(s);
        break;
    case VB_GPIO_OUT:
        changed = s->gpio_out ^ (uint32_t)val;
        s->gpio_out = val;
        for (i = 0; i < VDEVGEN_BRIDGE_GPIOS; i++) {
            if ((changed & (1u << i)) && s->child_gpio[i]) {
                qemu_set_irq(s->child_gpio[i], (val >> i) & 1);
            }
        }
        break;
    case VB_SPI_CS:
        vb_set_cs(s, val & 1);
        break;
    case VB_SPI_DATA:
        s->spi_rx = s->spi ? ssi_transfer(s->spi, val) : 0;
        break;
    }
}

static const MemoryRegionOps vb_ops = {
    .read = vb_read,
    .write = vb_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
};

static uint64_t vb_dtb_read(void *opaque, hwaddr addr, unsigned size)
{
    VdevgenBridge *s = opaque;
    uint64_t v = 0;
    unsigned i;

    for (i = 0; i < size; i++) {
        if (addr + i < s->dtb_size) {
            v |= (uint64_t)s->dtb[addr + i] << (8 * i);
        }
    }
    return v;
}

static void vb_dtb_write(void *opaque, hwaddr addr, uint64_t val, unsigned size)
{
}

static const MemoryRegionOps vb_dtb_ops = {
    .read = vb_dtb_read,
    .write = vb_dtb_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
};

/* the child's GPIOs, both directions, if it declares them */
static void vb_wire_gpios(VdevgenBridge *s)
{
    int i;

    for (i = 0; i < VDEVGEN_BRIDGE_GPIOS; i++) {
        if (vb_has_prop(s->child, "vdevgen-gpio-out[%d]", i)) {
            qdev_connect_gpio_out_named(s->child, "vdevgen-gpio-out", i,
                                        qdev_get_gpio_in_named(DEVICE(s), "vdevgen-gpio", i));
        }
        if (vb_has_prop(s->child, "vdevgen-gpio-in[%d]", i)) {
            s->child_gpio[i] = qdev_get_gpio_in_named(s->child, "vdevgen-gpio-in", i);
        }
    }
}

static void vb_realize_spi(VdevgenBridge *s, Error **errp)
{
    s->spi = ssi_create_bus(DEVICE(s), VDEVGEN_BRIDGE_SPI_BUS);
    s->child = qdev_new(s->spi_type);
    if (!object_dynamic_cast(OBJECT(s->child), TYPE_SSI_PERIPHERAL)) {
        error_setg(errp, "vdevgen-bridge: spi=%s is not an SSI peripheral (TYPE_SSI_PERIPHERAL)",
                   s->spi_type);
        object_unref(OBJECT(s->child));
        s->child = NULL;
        return;
    }
    if (!ssi_realize_and_unref(s->child, s->spi, errp)) {
        s->child = NULL;
        return;
    }
    /* the peripheral's interrupt: its unnamed GPIO output 0 */
    if (vb_has_prop(s->child, "unnamed-gpio-out[%d]", 0)) {
        qdev_connect_gpio_out(s->child, 0, qdev_get_gpio_in(DEVICE(s), 0));
        s->nirqs = 1;
    }
    vb_wire_gpios(s);
    vb_set_cs(s, false);
}

static void vb_realize_mmio(VdevgenBridge *s, Error **errp)
{
    SysBusDevice *sbd;
    int i;

    s->child = qdev_new(s->mmio_type);
    if (!object_dynamic_cast(OBJECT(s->child), TYPE_SYS_BUS_DEVICE)) {
        error_setg(errp, "vdevgen-bridge: mmio=%s is not a SysBusDevice (TYPE_SYS_BUS_DEVICE)",
                   s->mmio_type);
        object_unref(OBJECT(s->child));
        s->child = NULL;
        return;
    }
    sbd = SYS_BUS_DEVICE(s->child);
    if (!sysbus_realize_and_unref(sbd, errp)) {
        s->child = NULL;
        return;
    }
    s->nregions = MIN(sbd->num_mmio, VDEVGEN_BRIDGE_REGIONS);
    for (i = 0; i < s->nregions; i++) {
        MemoryRegion *mr = sysbus_mmio_get_region(sbd, i);
        uint64_t sz = memory_region_size(mr);
        if (sz > VDEVGEN_BRIDGE_STRIDE) {
            error_setg(errp, "vdevgen-bridge: MMIO region %d of %s is 0x%" PRIx64
                       " bytes; at most 0x%llx is supported", i, s->mmio_type, sz,
                       (unsigned long long)VDEVGEN_BRIDGE_STRIDE);
            return;
        }
        s->region_size[i] = sz;
        memory_region_add_subregion_overlap(get_system_memory(),
                                            VDEVGEN_BRIDGE_WINDOW + i * VDEVGEN_BRIDGE_STRIDE,
                                            mr, 1);
    }
    for (i = 0; i < VDEVGEN_BRIDGE_IRQS && sysbus_has_irq(sbd, i); i++) {
        sysbus_connect_irq(sbd, i, qdev_get_gpio_in(DEVICE(s), i));
    }
    s->nirqs = i;
    vb_wire_gpios(s);
}

static void vb_realize(PCIDevice *pdev, Error **errp)
{
    VdevgenBridge *s = VDEVGEN_BRIDGE(pdev);
    GError *gerr = NULL;
    gsize len = 0;
    uint64_t barsz = 4096;

    if (!!s->spi_type == !!s->mmio_type) {
        error_setg(errp, "vdevgen-bridge: give exactly one of spi=<type> and mmio=<type>");
        return;
    }
    pci_config_set_interrupt_pin(pdev->config, 1);
    qdev_init_gpio_in(DEVICE(s), vb_irq_in, VDEVGEN_BRIDGE_IRQS);
    qdev_init_gpio_in_named(DEVICE(s), vb_gpio_in, "vdevgen-gpio", VDEVGEN_BRIDGE_GPIOS);

    memory_region_init_io(&s->regs, OBJECT(s), &vb_ops, s, "vdevgen-bridge-regs", 4096);
    pci_register_bar(pdev, 0, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->regs);

    if (s->dtb_path && *s->dtb_path) {
        if (!g_file_get_contents(s->dtb_path, (gchar **)&s->dtb, &len, &gerr)) {
            error_setg(errp, "vdevgen-bridge: cannot read dtb=%s: %s", s->dtb_path, gerr->message);
            g_error_free(gerr);
            return;
        }
        s->dtb_size = len;
    }
    while (barsz < s->dtb_size) {
        barsz <<= 1;
    }
    memory_region_init_io(&s->dtbmr, OBJECT(s), &vb_dtb_ops, s, "vdevgen-bridge-dtb", barsz);
    pci_register_bar(pdev, 2, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->dtbmr);

    if (s->spi_type) {
        vb_realize_spi(s, errp);
    } else {
        vb_realize_mmio(s, errp);
    }
}

static void vb_exit(PCIDevice *pdev)
{
    VdevgenBridge *s = VDEVGEN_BRIDGE(pdev);
    g_free(s->dtb);
    s->dtb = NULL;
}

static void vb_reset(DeviceState *dev)
{
    VdevgenBridge *s = VDEVGEN_BRIDGE(dev);
    s->irq_mask = 0;
    s->gpio_out = 0;
    s->spi_rx = 0;
    vb_set_cs(s, false);
}

/* in the fuzzing snapshot's machine-wide device state (vdevgen-snap.c): a restore
 * resets the machine, which would leave the bridge's BARs unmapped and its
 * registers cleared under a guest that expects them configured. The child's
 * own state is restored separately: nothing here drives it. */
static int vb_post_load(void *opaque, int version_id)
{
    vb_update_irq(opaque);
    return 0;
}

static const VMStateDescription vmstate_vdevgen_bridge = {
    .name = TYPE_VDEVGEN_BRIDGE,
    .version_id = 1,
    .minimum_version_id = 1,
    .post_load = vb_post_load,
    .fields = (const VMStateField[]) {
        VMSTATE_PCI_DEVICE(parent_obj, VdevgenBridge),
        VMSTATE_UINT32(irq_level, VdevgenBridge),
        VMSTATE_UINT32(irq_mask, VdevgenBridge),
        VMSTATE_UINT32(gpio_in, VdevgenBridge),
        VMSTATE_UINT32(gpio_out, VdevgenBridge),
        VMSTATE_UINT32(spi_rx, VdevgenBridge),
        VMSTATE_BOOL(cs, VdevgenBridge),
        VMSTATE_END_OF_LIST()
    },
};

static const Property vb_props[] = {
    DEFINE_PROP_STRING("spi", VdevgenBridge, spi_type),
    DEFINE_PROP_STRING("mmio", VdevgenBridge, mmio_type),
    DEFINE_PROP_STRING("dtb", VdevgenBridge, dtb_path),
};

static void vb_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    PCIDeviceClass *k = PCI_DEVICE_CLASS(klass);

    k->realize = vb_realize;
    k->exit = vb_exit;
    k->vendor_id = VDEVGEN_BRIDGE_VENDOR;
    k->device_id = VDEVGEN_BRIDGE_DEVICE;
    k->revision = 1;
    k->class_id = PCI_CLASS_OTHERS;
    device_class_set_legacy_reset(dc, vb_reset);
    device_class_set_props(dc, vb_props);
    dc->vmsd = &vmstate_vdevgen_bridge;
    dc->desc = "vdevgen bridge for generated SPI / platform devices";
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
}

static const TypeInfo vb_types[] = {
    {
        .name          = TYPE_VDEVGEN_BRIDGE,
        .parent        = TYPE_PCI_DEVICE,
        .instance_size = sizeof(VdevgenBridge),
        .class_init    = vb_class_init,
        .interfaces    = (const InterfaceInfo[]) {
            { INTERFACE_CONVENTIONAL_PCI_DEVICE },
            { },
        },
    },
};

DEFINE_TYPES(vb_types)
