/*
 * vdevgen SDIO card core (see include/hw/vdevgen/sdio.h).
 *
 * Protocol (SD Specifications Part E1, SDIO Simplified Specification):
 *   CMD0  GO_IDLE_STATE        no response
 *   CMD5  IO_SEND_OP_COND      R4: ready, number of functions, OCR
 *   CMD3  SEND_RELATIVE_ADDR   R6: RCA
 *   CMD7  SELECT_CARD          R1b
 *   CMD52 IO_RW_DIRECT         R5: one register byte
 *   CMD53 IO_RW_EXTENDED       R5, then the data on the DAT lines
 * Anything else (CMD8, CMD55/ACMD41, ...) gets no response: the host then
 * knows this is an SDIO-only card.
 *
 * Function 0: CCCR at 0x00, FBR n at 0x100*n, common CIS at 0x1000,
 * function n's CIS at 0x2000 + 0x100*(n-1).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#define VDEVGEN_NO_WRAP     /* the core is not a generated device */
#include "qemu/osdep.h"
#include "qemu/module.h"
#include "qemu/log.h"
#include "qemu/bswap.h"
#include "hw/core/qdev.h"
#include "hw/sd/sd.h"
#include "hw/vdevgen/sdio.h"

#define CIS_COMMON  0x1000
#define CIS_FUNC    0x2000

/* R5 flags (bits 15:8 of the response) */
#define R5_ILLEGAL      (1u << 14)
#define R5_STATE_DIS    0               /* 00: DIS (not selected) */
#define R5_STATE_CMD    (1u << 12)      /* 01: CMD (selected) */
#define R5_STATE_TRN    (2u << 12)
#define R5_ERROR        (1u << 11)
#define R5_FUNC_NUM     (1u << 9)
#define R5_OUT_OF_RANGE (1u << 8)

#define OCR_VOLTAGES    0x00ff8000u     /* 2.7-3.6 V */

#pragma weak sdhci_vdevgen_card_irq

static VdevSdioClass *klass_of(VdevSdioCard *c)
{
    return VDEV_SDIO_GET_CLASS(c);
}

static uint8_t func_mask(VdevSdioCard *c)
{
    return (uint8_t)(((1u << (klass_of(c)->num_funcs + 1)) - 1) & ~1u);
}

/* --------------------------------------------------------- interrupt */
static void update_irq(VdevSdioCard *c)
{
    uint8_t line = (c->ien & 1) && (c->irq_pending & c->ien & 0xfe);

    c->irq_line = line;
    if (sdhci_vdevgen_card_irq) {
        BusState *bus = qdev_get_parent_bus(DEVICE(c));
        if (bus) {
            sdhci_vdevgen_card_irq(bus);
        }
    }
}

void vdev_sdio_set_irq(VdevSdioCard *c, int func, bool level)
{
    if (func < 1 || func > VDEV_SDIO_MAX_FUNCS) {
        return;
    }
    if (level) {
        c->irq_pending |= 1u << func;
    } else {
        c->irq_pending &= ~(1u << func);
    }
    update_irq(c);
}

/* --------------------------------------------------------- function 0 */
static size_t build_cis(VdevSdioCard *c, int func, uint8_t *b)
{
    VdevSdioClass *k = klass_of(c);
    size_t n = 0;
    uint16_t blk = k->max_blksize ? k->max_blksize : 512;

    if (func == 0) {
        b[n++] = 0x20; b[n++] = 4;                      /* CISTPL_MANFID */
        b[n++] = k->vendor; b[n++] = k->vendor >> 8;
        b[n++] = k->device; b[n++] = k->device >> 8;
        b[n++] = 0x22; b[n++] = 4;                      /* CISTPL_FUNCE, common */
        b[n++] = 0x00; b[n++] = 0x00; b[n++] = 0x02;    /* fn0 max block 512 */
        b[n++] = 0x32;                                  /* 25 MHz */
    } else {
        b[n++] = 0x21; b[n++] = 2; b[n++] = 0x0c; b[n++] = 0x00;   /* CISTPL_FUNCID */
        b[n++] = 0x22; b[n++] = 42;                     /* CISTPL_FUNCE, function */
        memset(&b[n], 0, 42);
        b[n + 0] = 0x01;
        b[n + 12] = blk; b[n + 13] = blk >> 8;          /* TPLFE_MAX_BLK_SIZE */
        b[n + 28] = 10;                                 /* enable timeout: 100 ms */
        n += 42;
        b[n++] = 0x20; b[n++] = 4;                      /* CISTPL_MANFID */
        b[n++] = k->vendor; b[n++] = k->vendor >> 8;
        b[n++] = k->device; b[n++] = k->device >> 8;
    }
    b[n++] = 0xff;                                      /* CISTPL_END */
    return n;
}

static uint8_t f0_read(VdevSdioCard *c, uint32_t a)
{
    VdevSdioClass *k = klass_of(c);
    uint8_t cis[96];

    if (a >= CIS_COMMON && a < CIS_COMMON + 0x100) {
        size_t n = build_cis(c, 0, cis);
        return a - CIS_COMMON < n ? cis[a - CIS_COMMON] : 0xff;
    }
    if (a >= CIS_FUNC && a < CIS_FUNC + 0x100 * k->num_funcs) {
        uint32_t off = (a - CIS_FUNC) & 0xff;
        size_t n = build_cis(c, 1 + (a - CIS_FUNC) / 0x100, cis);
        return off < n ? cis[off] : 0xff;
    }
    if (a >= 0x100 && a < 0x100 * (k->num_funcs + 1)) {  /* FBR n */
        int f = a >> 8;
        uint32_t cisp = CIS_FUNC + 0x100 * (f - 1);
        switch (a & 0xff) {
        case 0x00: return k->func_class[f] < 0x0f ? k->func_class[f] : 0x0f;
        case 0x01: return k->func_class[f] >= 0x0f ? k->func_class[f] : 0;
        case 0x09: return cisp;
        case 0x0a: return cisp >> 8;
        case 0x0b: return cisp >> 16;
        case 0x10: return c->blksz[f];
        case 0x11: return c->blksz[f] >> 8;
        default:   return 0;
        }
    }
    switch (a) {
    case 0x00: return 0x32;                 /* SDIO 2.00, CCCR 1.20 */
    case 0x01: return 0x02;                 /* SD physical spec 2.00 */
    case 0x02: return c->ioe;
    case 0x03: return c->ioe;               /* functions are ready at once */
    case 0x04: return c->ien;
    case 0x05: return c->irq_pending & 0xfe;
    case 0x07: return c->bus_if;
    case 0x08: return 0x12;                 /* SMB (multi-block) | S4MI */
    case 0x09: return CIS_COMMON & 0xff;
    case 0x0a: return (CIS_COMMON >> 8) & 0xff;
    case 0x0b: return CIS_COMMON >> 16;
    case 0x10: return c->blksz[0];
    case 0x11: return c->blksz[0] >> 8;
    case 0x13: return 0x01 | (c->speed & 0x0e);   /* SHS */
    default:   return 0;
    }
}

static void card_io_reset(VdevSdioCard *c)
{
    VdevSdioClass *k = klass_of(c);

    c->ioe = c->ien = 0;
    c->irq_pending = 0;
    c->bus_if = 0;
    c->speed = 0;
    memset(c->blksz, 0, sizeof(c->blksz));
    c->x_left = 0;
    if (k->reset) {
        k->reset(c);
    }
    update_irq(c);
}

static void f0_write(VdevSdioCard *c, uint32_t a, uint8_t v)
{
    VdevSdioClass *k = klass_of(c);

    if (a >= 0x100 && a < 0x100 * (k->num_funcs + 1)) {
        int f = a >> 8;
        if ((a & 0xff) == 0x10) {
            c->blksz[f] = (c->blksz[f] & 0xff00) | v;
        } else if ((a & 0xff) == 0x11) {
            c->blksz[f] = (c->blksz[f] & 0x00ff) | (v << 8);
        }
        return;
    }
    switch (a) {
    case 0x02:
        c->ioe = v & func_mask(c);
        break;
    case 0x04:
        c->ien = v & (func_mask(c) | 1);
        update_irq(c);
        break;
    case 0x06:
        if (v & 0x08) {                     /* RES: I/O reset */
            card_io_reset(c);
        } else if ((v & 7) && (v & 7) == c->x_func) {
            c->x_left = 0;                  /* abort the function's transfer */
        }
        break;
    case 0x07:
        c->bus_if = v & 0x83;
        break;
    case 0x10:
        c->blksz[0] = (c->blksz[0] & 0xff00) | v;
        break;
    case 0x11:
        c->blksz[0] = (c->blksz[0] & 0x00ff) | (v << 8);
        break;
    case 0x13:
        c->speed = v & 0x0e;
        break;
    default:
        break;
    }
}

static uint8_t io_read(VdevSdioCard *c, int f, uint32_t a)
{
    VdevSdioClass *k = klass_of(c);

    if (f == 0) {
        return f0_read(c, a);
    }
    return k->read ? k->read(c, f, a) : 0xff;
}

static void io_write(VdevSdioCard *c, int f, uint32_t a, uint8_t v)
{
    VdevSdioClass *k = klass_of(c);

    if (f == 0) {
        f0_write(c, a, v);
    } else if (k->write) {
        k->write(c, f, a, v);
    }
}

/* --------------------------------------------------------- SD bus side */
static size_t put32(uint8_t *resp, uint32_t v)
{
    stl_be_p(resp, v);
    return 4;
}

static uint32_t r5_state(VdevSdioCard *c)
{
    return c->state == VDEV_SDIO_ST_CMD ? (c->x_left ? R5_STATE_TRN : R5_STATE_CMD) : R5_STATE_DIS;
}

static size_t sdio_do_command(SDState *sd, SDRequest *req, uint8_t *resp, size_t respsz)
{
    VdevSdioCard *c = VDEV_SDIO(sd);
    VdevSdioClass *k = klass_of(c);
    uint32_t arg = req->arg;

    switch (req->cmd) {
    case 0:                                         /* GO_IDLE_STATE */
        c->state = VDEV_SDIO_ST_IDLE;
        c->rca = 0;
        c->x_left = 0;
        return 0;
    case 5:                                         /* IO_SEND_OP_COND */
        if (c->state == VDEV_SDIO_ST_CMD) {
            return 0;
        }
        if (arg & OCR_VOLTAGES) {
            c->state = VDEV_SDIO_ST_READY;
        }
        return put32(resp, (1u << 31) | ((uint32_t)k->num_funcs << 28) | OCR_VOLTAGES);
    case 3:                                         /* SEND_RELATIVE_ADDR (R6) */
        if (c->state != VDEV_SDIO_ST_READY && c->state != VDEV_SDIO_ST_STBY) {
            return 0;
        }
        c->rca = 0x0001;
        c->state = VDEV_SDIO_ST_STBY;
        return put32(resp, ((uint32_t)c->rca << 16) | (3u << 9));   /* state stby */
    case 7:                                         /* SELECT/DESELECT_CARD */
        if ((arg >> 16) == c->rca && c->rca) {
            c->state = VDEV_SDIO_ST_CMD;
            return put32(resp, 3u << 9);            /* R1: was stby */
        }
        if (c->state == VDEV_SDIO_ST_CMD) {
            c->state = VDEV_SDIO_ST_STBY;
        }
        return 0;
    case 52: {                                      /* IO_RW_DIRECT */
        bool wr = arg >> 31, raw = (arg >> 27) & 1;
        int f = (arg >> 28) & 7;
        uint32_t a = (arg >> 9) & 0x1ffff;
        uint8_t v = arg & 0xff;

        if (f > k->num_funcs) {
            return put32(resp, r5_state(c) | R5_FUNC_NUM);
        }
        if (wr) {
            io_write(c, f, a, v);
            if (raw) {
                v = io_read(c, f, a);
            }
        } else {
            v = io_read(c, f, a);
        }
        return put32(resp, r5_state(c) | v);
    }
    case 53: {                                      /* IO_RW_EXTENDED */
        int f = (arg >> 28) & 7;
        bool block = (arg >> 27) & 1;
        uint32_t count = arg & 0x1ff;

        if (f > k->num_funcs) {
            return put32(resp, r5_state(c) | R5_FUNC_NUM);
        }
        if (block) {
            uint32_t bs = c->blksz[f];
            if (!bs || !count) {
                return put32(resp, r5_state(c) | R5_ERROR);
            }
            c->x_left = count * bs;
        } else {
            c->x_left = count ? count : 512;
        }
        c->x_func = f;
        c->x_write = arg >> 31;
        c->x_inc = (arg >> 26) & 1;
        c->x_addr = (arg >> 9) & 0x1ffff;
        return put32(resp, r5_state(c));
    }
    default:
        qemu_log_mask(LOG_UNIMP, "vdevgen-sdio: CMD%d not supported\n", req->cmd);
        return 0;
    }
}

static size_t sdio_read_data(SDState *sd, void *buf, size_t len)
{
    VdevSdioCard *c = VDEV_SDIO(sd);
    VdevSdioClass *k = klass_of(c);
    uint8_t *b = buf;
    size_t n = MIN(len, c->x_left);

    if (c->x_write || !n) {
        memset(buf, 0xff, len);
        return len;
    }
    if (c->x_func && k->read_block) {
        k->read_block(c, c->x_func, c->x_addr, c->x_inc, b, n);
        if (c->x_inc) {
            c->x_addr += n;
        }
    } else {
        for (size_t i = 0; i < n; i++) {
            b[i] = io_read(c, c->x_func, c->x_addr);
            if (c->x_inc) {
                c->x_addr++;
            }
        }
    }
    c->x_left -= n;
    if (n < len) {
        memset(b + n, 0xff, len - n);
    }
    return len;
}

static size_t sdio_write_data(SDState *sd, const void *buf, size_t len)
{
    VdevSdioCard *c = VDEV_SDIO(sd);
    VdevSdioClass *k = klass_of(c);
    const uint8_t *b = buf;
    size_t n = MIN(len, c->x_left);

    if (!c->x_write || !n) {
        return len;
    }
    if (c->x_func && k->write_block) {
        k->write_block(c, c->x_func, c->x_addr, c->x_inc, b, n);
        if (c->x_inc) {
            c->x_addr += n;
        }
    } else {
        for (size_t i = 0; i < n; i++) {
            io_write(c, c->x_func, c->x_addr, b[i]);
            if (c->x_inc) {
                c->x_addr++;
            }
        }
    }
    c->x_left -= n;
    return len;
}

static bool sdio_data_ready(SDState *sd)
{
    VdevSdioCard *c = VDEV_SDIO(sd);
    return c->x_left && !c->x_write;
}

static bool sdio_receive_ready(SDState *sd)
{
    VdevSdioCard *c = VDEV_SDIO(sd);
    return c->x_left && c->x_write;
}

static uint8_t sdio_get_dat_lines(SDState *sd)
{
    VdevSdioCard *c = VDEV_SDIO(sd);
    return c->irq_line ? 0x0d : 0x0f;       /* card interrupt: DAT[1] low */
}

static bool sdio_get_cmd_line(SDState *sd)
{
    return true;
}

static bool sdio_get_inserted(SDState *sd)
{
    return true;
}

static bool sdio_get_readonly(SDState *sd)
{
    return false;
}

static void sdio_set_voltage(SDState *sd, uint16_t millivolts)
{
}

static void sdio_reset(DeviceState *dev)
{
    VdevSdioCard *c = VDEV_SDIO(dev);

    c->state = VDEV_SDIO_ST_IDLE;
    c->rca = 0;
    c->irq_line = 0;
    card_io_reset(c);
}

static void sdio_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    SDCardClass *sc = (SDCardClass *)klass;

    dc->bus_type = TYPE_SD_BUS;
    dc->desc = "vdevgen SDIO card";
    device_class_set_legacy_reset(dc, sdio_reset);
    sc->do_command = sdio_do_command;
    sc->read_data = sdio_read_data;
    sc->write_data = sdio_write_data;
    sc->data_ready = sdio_data_ready;
    sc->receive_ready = sdio_receive_ready;
    sc->get_dat_lines = sdio_get_dat_lines;
    sc->get_cmd_line = sdio_get_cmd_line;
    sc->get_inserted = sdio_get_inserted;
    sc->get_readonly = sdio_get_readonly;
    sc->set_voltage = sdio_set_voltage;
}

static const TypeInfo sdio_info = {
    .name = TYPE_VDEV_SDIO,
    .parent = TYPE_DEVICE,
    .abstract = true,
    .instance_size = sizeof(VdevSdioCard),
    .class_size = sizeof(VdevSdioClass),
    .class_init = sdio_class_init,
};

static void sdio_register_types(void)
{
    type_register_static(&sdio_info);
}

type_init(sdio_register_types)
