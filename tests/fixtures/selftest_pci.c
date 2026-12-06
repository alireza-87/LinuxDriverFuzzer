/*
 * vdevgen self-test device: the smallest PCI device that exercises the
 * generated-device slot (hw/vdevgen/gen) and the fuzz-source API.
 * Used by `vdevgen selftest` to validate the harness without any LLM.
 */
#include "qemu/osdep.h"
#include "hw/pci/pci_device.h"
#include "hw/vdevgen/fuzz.h"
#include "qom/object.h"
#include "qemu/module.h"

#define TYPE_VDEVGEN_SELFTEST "vdevgen-selftest"
OBJECT_DECLARE_SIMPLE_TYPE(SelftestState, VDEVGEN_SELFTEST)

struct SelftestState {
    PCIDevice parent_obj;
    MemoryRegion mmio;
    uint32_t scratch;
};

static uint64_t selftest_read(void *opaque, hwaddr addr, unsigned size)
{
    SelftestState *s = opaque;

    switch (addr) {
    case 0x0:
        return VDEV_FUZZ_REG("selftest.id", 0x5e1f7e57, size);
    case 0x4:
        return VDEV_FUZZ_DATA("selftest.scratch", s->scratch, size);
    default:
        return 0;
    }
}

static void selftest_write(void *opaque, hwaddr addr, uint64_t val, unsigned size)
{
    SelftestState *s = opaque;

    if (addr == 0x4) {
        s->scratch = val;
    }
}

static const MemoryRegionOps selftest_ops = {
    .read = selftest_read,
    .write = selftest_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .impl = { .min_access_size = 4, .max_access_size = 4 },
};

static void selftest_realize(PCIDevice *pdev, Error **errp)
{
    SelftestState *s = VDEVGEN_SELFTEST(pdev);

    memory_region_init_io(&s->mmio, OBJECT(s), &selftest_ops, s, "vdevgen-selftest-mmio", 0x1000);
    pci_register_bar(pdev, 0, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->mmio);
}

static void selftest_class_init(ObjectClass *oc, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);
    PCIDeviceClass *k = PCI_DEVICE_CLASS(oc);

    k->realize = selftest_realize;
    k->vendor_id = 0x1b36;      /* Red Hat (QEMU) */
    k->device_id = 0x7e57;
    k->class_id = PCI_CLASS_OTHERS;
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
}

static const TypeInfo selftest_info = {
    .name = TYPE_VDEVGEN_SELFTEST,
    .parent = TYPE_PCI_DEVICE,
    .instance_size = sizeof(SelftestState),
    .class_init = selftest_class_init,
    .interfaces = (const InterfaceInfo[]) {
        { INTERFACE_CONVENTIONAL_PCI_DEVICE },
        { }
    },
};

static void selftest_register_types(void)
{
    type_register_static(&selftest_info);
}

type_init(selftest_register_types)
