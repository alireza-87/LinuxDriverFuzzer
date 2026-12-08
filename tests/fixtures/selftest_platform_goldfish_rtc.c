/*
 * vdevgen self-test device for the platform (MMIO / device-tree) bus: the
 * Goldfish RTC as the rtc-goldfish driver sees it (64-bit nanosecond time in
 * TIME_LOW/TIME_HIGH, the low read latching the high half; a one-shot alarm
 * with an interrupt). Hand-written, not LLM-generated: validates the
 * platform bus plugin (the vdevgen bridge's MMIO window and interrupt line,
 * the device-tree overlay, the platform device in the guest) without tokens:
 *
 *   vdevgen run -m rtc-goldfish -b replay --model tests/fixtures/selftest_platform_goldfish_rtc.c -n 1
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "hw/core/sysbus.h"
#include "hw/core/irq.h"
#include "hw/vdevgen/fuzz.h"
#include "qom/object.h"

/* vdevgen-dt:
    compatible = "google,goldfish-rtc";
    reg = <0x0 0x1000>;
    interrupts = <0>;
*/

#define TYPE_VDEVGEN_RTC_GOLDFISH "vdevgen-rtc-goldfish"
OBJECT_DECLARE_SIMPLE_TYPE(GfRtcState, VDEVGEN_RTC_GOLDFISH)

#define TIME_LOW        0x00
#define TIME_HIGH       0x04
#define ALARM_LOW       0x08
#define ALARM_HIGH      0x0c
#define IRQ_ENABLED     0x10
#define CLEAR_ALARM     0x14
#define ALARM_STATUS    0x18
#define CLEAR_INTERRUPT 0x1c

struct GfRtcState {
    SysBusDevice parent_obj;
    MemoryRegion mmio;
    qemu_irq irq;
    QEMUTimer *timer;
    int64_t offset;         /* guest time = virtual clock + offset (ns) */
    uint64_t alarm;
    uint32_t time_high;     /* latched by a TIME_LOW read */
    uint32_t alarm_high;
    uint32_t irq_enabled;
    uint32_t alarm_running;
    uint32_t irq_pending;
};

static uint64_t gf_now(GfRtcState *s)
{
    return qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + s->offset;
}

static void gf_update_irq(GfRtcState *s)
{
    qemu_set_irq(s->irq, s->irq_pending && s->irq_enabled);
}

static void gf_alarm_check(GfRtcState *s)
{
    if (s->alarm_running && gf_now(s) >= s->alarm) {
        s->alarm_running = 0;
        s->irq_pending = 1;
        gf_update_irq(s);
    } else if (s->alarm_running) {
        timer_mod(s->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + (s->alarm - gf_now(s)));
    }
}

static void gf_timer(void *opaque)
{
    gf_alarm_check(opaque);
}

static uint64_t gf_read(void *opaque, hwaddr addr, unsigned size)
{
    GfRtcState *s = opaque;
    uint64_t now;

    switch (addr) {
    case TIME_LOW:
        now = gf_now(s);
        s->time_high = now >> 32;
        return VDEV_FUZZ_DATA("reg.TIME_LOW", (uint32_t)now, 4);
    case TIME_HIGH:
        return VDEV_FUZZ_DATA("reg.TIME_HIGH", s->time_high, 4);
    case ALARM_LOW:
        return VDEV_FUZZ_REG("reg.ALARM_LOW", (uint32_t)s->alarm, 4);
    case ALARM_HIGH:
        return VDEV_FUZZ_REG("reg.ALARM_HIGH", s->alarm >> 32, 4);
    case IRQ_ENABLED:
        return VDEV_FUZZ_REG("reg.IRQ_ENABLED", s->irq_enabled, 4);
    case ALARM_STATUS:
        return VDEV_FUZZ_REG("reg.ALARM_STATUS", s->alarm_running, 4);
    }
    return 0;
}

static void gf_write(void *opaque, hwaddr addr, uint64_t val, unsigned size)
{
    GfRtcState *s = opaque;

    switch (addr) {
    case TIME_LOW:
        s->offset = (int64_t)(((uint64_t)s->time_high << 32) | (uint32_t)val) -
                    qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        break;
    case TIME_HIGH:
        s->time_high = val;
        break;
    case ALARM_LOW:         /* the driver writes HIGH first; LOW arms the alarm */
        s->alarm = ((uint64_t)s->alarm_high << 32) | (uint32_t)val;
        s->alarm_running = 1;
        gf_alarm_check(s);
        break;
    case ALARM_HIGH:
        s->alarm_high = val;
        break;
    case IRQ_ENABLED:
        s->irq_enabled = val & 1;
        gf_update_irq(s);
        break;
    case CLEAR_ALARM:
        s->alarm_running = 0;
        timer_del(s->timer);
        break;
    case CLEAR_INTERRUPT:
        s->irq_pending = 0;
        gf_update_irq(s);
        break;
    }
}

static const MemoryRegionOps gf_ops = {
    .read = gf_read,
    .write = gf_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
};

static void gf_reset(DeviceState *dev)
{
    GfRtcState *s = VDEVGEN_RTC_GOLDFISH(dev);

    timer_del(s->timer);
    s->offset = 1700000000LL * 1000000000LL;    /* Nov 2023 */
    s->alarm = s->alarm_high = s->time_high = 0;
    s->irq_enabled = s->alarm_running = s->irq_pending = 0;
    gf_update_irq(s);
}

static void gf_realize(DeviceState *dev, Error **errp)
{
    GfRtcState *s = VDEVGEN_RTC_GOLDFISH(dev);

    memory_region_init_io(&s->mmio, OBJECT(s), &gf_ops, s, TYPE_VDEVGEN_RTC_GOLDFISH, 0x1000);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->mmio);
    sysbus_init_irq(SYS_BUS_DEVICE(s), &s->irq);
    s->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, gf_timer, s);
}

static void gf_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = gf_realize;
    dc->desc = "vdevgen Goldfish RTC platform self-test device";
    device_class_set_legacy_reset(dc, gf_reset);
}

static const TypeInfo gf_info = {
    .name          = TYPE_VDEVGEN_RTC_GOLDFISH,
    .parent        = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(GfRtcState),
    .class_init    = gf_class_init,
};

static void gf_register_types(void)
{
    type_register_static(&gf_info);
}

type_init(gf_register_types)
