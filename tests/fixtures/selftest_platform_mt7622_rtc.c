/*
 * vdevgen self-test device for the platform bus with device-tree providers:
 * the MediaTek MT7622 RTC as the rtc-mt7622 driver sees it (broken-down time
 * and alarm registers, write-1-to-clear alarm status, one interrupt line).
 * The driver needs a clock ("rtc", from the vdevgen clock provider) and is
 * MediaTek-only (built on x86 through COMPILE_TEST). Hand-written, not
 * LLM-generated: validates the clock provider, the bridge's interrupt path
 * (the agent arms an alarm: set_alarm -> interrupt -> handler) and an
 * ARCH-only driver without tokens:
 *
 *   vdevgen run -m rtc-mt7622 -b replay --model tests/fixtures/selftest_platform_mt7622_rtc.c -n 1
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
    compatible = "mediatek,mt7622-rtc";
    reg = <0x0 0x100>;
    interrupts = <0>;
    clocks = <&vdevgen_clk 0>;
    clock-names = "rtc";
*/
/* vdevgen-clock-rates: 32768 */

#define TYPE_VDEVGEN_RTC_MT7622 "vdevgen-rtc-mt7622"
OBJECT_DECLARE_SIMPLE_TYPE(MtRtcState, VDEVGEN_RTC_MT7622)

#define REG_CTL     0x20
#define  CTL_STOP   (1u << 0)
#define REG_INT     0x30
#define  INT_AL_STA (1u << 4)
#define REG_AL_CTL  0x7c
#define  AL_EN      (1u << 0)
#define TREG_BASE   0x40        /* time: 0x40..0x58, alarm: 0x60..0x78 */
enum { F_YEA, F_MON, F_DOM, F_DOW, F_HOU, F_MIN, F_SEC, NF };

struct MtRtcState {
    SysBusDevice parent_obj;
    MemoryRegion mmio;
    qemu_irq irq;
    QEMUTimer *timer;
    uint32_t tm[NF];        /* time counter */
    uint32_t al[NF];        /* alarm */
    uint32_t ctl, intsta, al_ctl, other[8];
};

static void mt_update_irq(MtRtcState *s)
{
    qemu_set_irq(s->irq, !!(s->intsta & INT_AL_STA));
}

static void mt_tick(void *opaque)
{
    MtRtcState *s = opaque;
    static const uint32_t lim[NF] = { 100, 13, 29, 7, 24, 60, 60 };

    if (!(s->ctl & CTL_STOP)) {
        /* seconds with carry; days kept to 1..28, months 1..12 */
        if (++s->tm[F_SEC] >= lim[F_SEC]) {
            s->tm[F_SEC] = 0;
            if (++s->tm[F_MIN] >= lim[F_MIN]) {
                s->tm[F_MIN] = 0;
                if (++s->tm[F_HOU] >= lim[F_HOU]) {
                    s->tm[F_HOU] = 0;
                    s->tm[F_DOW] = (s->tm[F_DOW] + 1) % 7;
                    if (++s->tm[F_DOM] >= lim[F_DOM]) {
                        s->tm[F_DOM] = 1;
                        if (++s->tm[F_MON] >= lim[F_MON]) {
                            s->tm[F_MON] = 1;
                            s->tm[F_YEA] = (s->tm[F_YEA] + 1) % 100;
                        }
                    }
                }
            }
        }
    }
    if ((s->al_ctl & AL_EN) && s->tm[F_SEC] == s->al[F_SEC] && s->tm[F_MIN] == s->al[F_MIN] &&
        s->tm[F_HOU] == s->al[F_HOU] && s->tm[F_DOM] == s->al[F_DOM] && s->tm[F_MON] == s->al[F_MON] &&
        s->tm[F_YEA] == s->al[F_YEA]) {
        s->intsta |= INT_AL_STA;
        mt_update_irq(s);
    }
    timer_mod(s->timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 1000);
}

static uint64_t mt_read(void *opaque, hwaddr addr, unsigned size)
{
    MtRtcState *s = opaque;

    if (addr >= TREG_BASE && addr < TREG_BASE + 0x40 && ((addr - TREG_BASE) & 0x1f) < NF * 4) {
        unsigned f = ((addr - TREG_BASE) & 0x1f) / 4;
        if (addr < TREG_BASE + 0x20) {
            return VDEV_FUZZ_DATA("reg.TIME", s->tm[f], 4);
        }
        return VDEV_FUZZ_REG("reg.ALARM", s->al[f], 4);
    }
    switch (addr) {
    case REG_CTL:
        return VDEV_FUZZ_REG("reg.CTL", s->ctl, 4);
    case REG_INT:
        return VDEV_FUZZ_REG("reg.INT", s->intsta, 4);
    case REG_AL_CTL:
        return VDEV_FUZZ_REG("reg.AL_CTL", s->al_ctl, 4);
    }
    if (addr < 0x20) {
        return VDEV_FUZZ_REG("reg.KEY", s->other[addr / 4], 4);
    }
    return 0;
}

static void mt_write(void *opaque, hwaddr addr, uint64_t val, unsigned size)
{
    MtRtcState *s = opaque;

    if (addr >= TREG_BASE && addr < TREG_BASE + 0x40 && ((addr - TREG_BASE) & 0x1f) < NF * 4) {
        unsigned f = ((addr - TREG_BASE) & 0x1f) / 4;
        (addr < TREG_BASE + 0x20 ? s->tm : s->al)[f] = (uint32_t)val;
        return;
    }
    switch (addr) {
    case REG_CTL:
        s->ctl = val;
        break;
    case REG_INT:                           /* write 1 to clear */
        s->intsta &= ~(uint32_t)val;
        mt_update_irq(s);
        break;
    case REG_AL_CTL:
        s->al_ctl = val;
        break;
    default:
        if (addr < 0x20) {
            s->other[addr / 4] = val;       /* power-check / key / protection magics */
        }
    }
}

static const MemoryRegionOps mt_ops = {
    .read = mt_read,
    .write = mt_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
};

static void mt_reset(DeviceState *dev)
{
    MtRtcState *s = VDEVGEN_RTC_MT7622(dev);
    static const uint32_t t0[NF] = { 23, 11, 14, 2, 22, 13, 20 };   /* 2023-11-14 22:13:20 */

    memcpy(s->tm, t0, sizeof(t0));
    memset(s->al, 0, sizeof(s->al));
    memset(s->other, 0, sizeof(s->other));
    s->ctl = s->intsta = s->al_ctl = 0;
    mt_update_irq(s);
    timer_mod(s->timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 1000);
}

static void mt_realize(DeviceState *dev, Error **errp)
{
    MtRtcState *s = VDEVGEN_RTC_MT7622(dev);

    memory_region_init_io(&s->mmio, OBJECT(s), &mt_ops, s, TYPE_VDEVGEN_RTC_MT7622, 0x100);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->mmio);
    sysbus_init_irq(SYS_BUS_DEVICE(s), &s->irq);
    s->timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, mt_tick, s);
}

static void mt_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = mt_realize;
    dc->desc = "vdevgen MT7622 RTC platform self-test device";
    device_class_set_legacy_reset(dc, mt_reset);
}

static const TypeInfo mt_info = {
    .name          = TYPE_VDEVGEN_RTC_MT7622,
    .parent        = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(MtRtcState),
    .class_init    = mt_class_init,
};

static void mt_register_types(void)
{
    type_register_static(&mt_info);
}

type_init(mt_register_types)
