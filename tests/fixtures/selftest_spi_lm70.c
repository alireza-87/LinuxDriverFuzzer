/*
 * vdevgen self-test device for the SPI bus: an LM70 temperature sensor as the
 * lm70 driver sees it (chip select, then 16 bits shifted out MSB first:
 * temperature in bits 15..5, 0.25 C per LSB). Hand-written, not
 * LLM-generated: validates the SPI bus plugin (the vdevgen bridge, its SPI
 * controller in the guest, the device-tree node, SPI transfers through the
 * fuzz-source API) without any tokens:
 *
 *   vdevgen run -m lm70 -b replay --model tests/fixtures/selftest_spi_lm70.c -n 1
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "hw/ssi/ssi.h"
#include "hw/vdevgen/fuzz.h"
#include "qom/object.h"

/* vdevgen-dt:
    compatible = "ti,lm70";
    spi-max-frequency = <1000000>;
*/

#define TYPE_VDEVGEN_LM70 "vdevgen-lm70"
OBJECT_DECLARE_SIMPLE_TYPE(Lm70State, VDEVGEN_LM70)

#define TICK_MS 50

struct Lm70State {
    SSIPeripheral parent_obj;
    QEMUTimer *timer;
    uint8_t idx;            /* byte index since chip select was asserted */
    int16_t temp;           /* register format: bits 15..5, 0.25 C per LSB */
    uint32_t ticks;
};

static uint32_t lm70_transfer(SSIPeripheral *dev, uint32_t val)
{
    Lm70State *s = VDEVGEN_LM70(dev);
    uint16_t v = (uint16_t)s->temp;
    uint8_t b;

    if (s->idx >= 2) {
        return 0;
    }
    b = s->idx++ ? (v & 0xff) : (v >> 8);
    return VDEV_FUZZ_DATA(s->idx == 1 ? "reg.TEMP.msb" : "reg.TEMP.lsb", b, 1);
}

static int lm70_set_cs(SSIPeripheral *dev, bool select)
{
    Lm70State *s = VDEVGEN_LM70(dev);

    if (select) {
        s->idx = 0;
    }
    return 0;
}

/* the measurement changes on its own: a slow triangle between 20 and 40 C */
static void lm70_tick(void *opaque)
{
    Lm70State *s = opaque;
    uint32_t step = s->ticks++ % 80;
    int32_t quarter_c = 80 + 2 * (step < 40 ? step : 80 - step);   /* 0.25 C units */

    s->temp = (int16_t)(quarter_c << 5);
    timer_mod(s->timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + TICK_MS);
}

static void lm70_reset(DeviceState *dev)
{
    Lm70State *s = VDEVGEN_LM70(dev);

    s->idx = 0;
    s->temp = (25 * 4) << 5;
}

static void lm70_realize(SSIPeripheral *dev, Error **errp)
{
    Lm70State *s = VDEVGEN_LM70(dev);

    s->timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, lm70_tick, s);
    timer_mod(s->timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + TICK_MS);
}

static void lm70_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    SSIPeripheralClass *k = SSI_PERIPHERAL_CLASS(klass);

    dc->desc = "vdevgen LM70 SPI self-test device";
    device_class_set_legacy_reset(dc, lm70_reset);
    k->realize = lm70_realize;
    k->transfer = lm70_transfer;
    k->set_cs = lm70_set_cs;
    k->cs_polarity = SSI_CS_LOW;
}

static const TypeInfo lm70_info = {
    .name          = TYPE_VDEVGEN_LM70,
    .parent        = TYPE_SSI_PERIPHERAL,
    .instance_size = sizeof(Lm70State),
    .class_init    = lm70_class_init,
};

static void lm70_register_types(void)
{
    type_register_static(&lm70_info);
}

type_init(lm70_register_types)
