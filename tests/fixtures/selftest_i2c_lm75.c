/*
 * vdevgen self-test device for the I2C/SMBus bus: an LM75 temperature sensor
 * as the lm75 driver sees it (pointer register, 16-bit temperature/Thyst/Tos
 * MSB first, 8-bit configuration). Hand-written, not LLM-generated: validates
 * the I2C bus plugin (SMBus attach, client declaration in the guest, SMBus
 * transactions through the fuzz-source API, snapshots) without any tokens:
 *
 *   vdevgen run -m lm75 -b replay --model tests/fixtures/selftest_i2c_lm75.c -n 1
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "hw/i2c/i2c.h"
#include "hw/vdevgen/fuzz.h"
#include "qom/object.h"

#define TYPE_VDEVGEN_LM75 "vdevgen-lm75"
OBJECT_DECLARE_SIMPLE_TYPE(Lm75State, VDEVGEN_LM75)

#define REG_TEMP  0
#define REG_CONF  1
#define REG_THYST 2
#define REG_TOS   3
#define TICK_MS   50

struct Lm75State {
    I2CSlave parent_obj;
    QEMUTimer *timer;
    uint8_t pointer;
    uint8_t idx;            /* byte index within the register since the last start */
    bool expect_pointer;    /* next send() after START_SEND selects the register */
    uint8_t conf;
    int16_t temp, thyst, tos;   /* register format: degrees C * 256 */
    uint32_t ticks;
};

static int16_t *reg16(Lm75State *s, uint8_t r)
{
    switch (r) {
    case REG_THYST: return &s->thyst;
    case REG_TOS:   return &s->tos;
    default:        return &s->temp;
    }
}

static int lm75_event(I2CSlave *i2c, enum i2c_event event)
{
    Lm75State *s = VDEVGEN_LM75(i2c);

    switch (event) {
    case I2C_START_SEND:
        s->expect_pointer = true;
        s->idx = 0;
        break;
    case I2C_START_RECV:
        s->idx = 0;
        break;
    default:
        break;
    }
    return 0;
}

static int lm75_send(I2CSlave *i2c, uint8_t data)
{
    Lm75State *s = VDEVGEN_LM75(i2c);

    if (s->expect_pointer) {
        s->pointer = data & 3;
        s->expect_pointer = false;
        s->idx = 0;
        return 0;
    }
    if (s->pointer == REG_CONF) {
        s->conf = data;
    } else if (s->pointer != REG_TEMP) {    /* Thyst/Tos: MSB, then LSB */
        int16_t *r = reg16(s, s->pointer);
        if (s->idx == 0) {
            *r = (int16_t)((data << 8) | (*r & 0xff));
        } else if (s->idx == 1) {
            *r = (int16_t)((*r & 0xff00) | (data & 0x80));
        }
    }
    s->idx++;
    return 0;
}

static uint8_t lm75_recv(I2CSlave *i2c)
{
    Lm75State *s = VDEVGEN_LM75(i2c);
    uint16_t v;
    uint8_t b;

    if (s->pointer == REG_CONF) {
        return VDEV_FUZZ_REG("reg.CONF", s->conf, 1);
    }
    v = (uint16_t)*reg16(s, s->pointer);
    b = (s->idx++ & 1) ? (v & 0xff) : (v >> 8);
    if (s->pointer == REG_TEMP) {
        return VDEV_FUZZ_DATA("reg.TEMP", b, 1);
    }
    return VDEV_FUZZ_REG(s->pointer == REG_TOS ? "reg.TOS" : "reg.THYST", b, 1);
}

/* the measurement changes on its own: a slow triangle between 20 and 40 C */
static void lm75_tick(void *opaque)
{
    Lm75State *s = opaque;
    uint32_t step = s->ticks++ % 80;
    int32_t half_c = 40 + (step < 40 ? step : 80 - step);   /* 0.5 C units */

    if (!(s->conf & 0x01)) {                                 /* not shut down */
        s->temp = (int16_t)(half_c << 7);
    }
    timer_mod(s->timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + TICK_MS);
}

static void lm75_reset(DeviceState *dev)
{
    Lm75State *s = VDEVGEN_LM75(dev);

    s->pointer = REG_TEMP;
    s->idx = 0;
    s->expect_pointer = false;
    s->conf = 0;
    s->temp = 25 << 8;
    s->thyst = 75 << 8;
    s->tos = 80 << 8;
}

static void lm75_realize(DeviceState *dev, Error **errp)
{
    Lm75State *s = VDEVGEN_LM75(dev);

    s->timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, lm75_tick, s);
    timer_mod(s->timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + TICK_MS);
}

static void lm75_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    I2CSlaveClass *k = I2C_SLAVE_CLASS(klass);

    dc->realize = lm75_realize;
    dc->desc = "vdevgen LM75 I2C self-test device";
    device_class_set_legacy_reset(dc, lm75_reset);
    k->event = lm75_event;
    k->recv = lm75_recv;
    k->send = lm75_send;
}

static const TypeInfo lm75_info = {
    .name          = TYPE_VDEVGEN_LM75,
    .parent        = TYPE_I2C_SLAVE,
    .instance_size = sizeof(Lm75State),
    .class_init    = lm75_class_init,
};

static void lm75_register_types(void)
{
    type_register_static(&lm75_info);
}

type_init(lm75_register_types)
