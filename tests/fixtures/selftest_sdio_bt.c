/*
 * vdevgen self-test device for the SDIO bus: a Bluetooth Type-A SDIO
 * controller as the generic btsdio driver sees it (class 0x02, register map
 * RDAT/TDAT 0x00, PC_RRT 0x10, PC_WRT 0x11, INTRD/CL_INTRD 0x13, EN_INTRD
 * 0x14; packets with a 4-byte header: length incl. header (LE24), type).
 * Hand-written, not LLM-generated: validates the SDIO bus plugin (the
 * vdevgen SDIO card core on sdhci-pci, card interrupts, CMD52/CMD53, the
 * fuzz-source API, snapshots) without any tokens:
 *
 *   vdevgen run -m btsdio -b replay --model tests/fixtures/selftest_sdio_bt.c -n 1
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "hw/vdevgen/sdio.h"
#include "hw/vdevgen/fuzz.h"
#include "qom/object.h"

#define TYPE_VDEVGEN_BTSDIO "vdevgen-btsdio"
OBJECT_DECLARE_SIMPLE_TYPE(BtSdioState, VDEVGEN_BTSDIO)

#define EVQ      8
#define EVMAX    (2 + 255)
#define TXMAX    (4 + 3 + 255 + 1024)
#define TICK_MS  20

#define REG_DAT      0x00   /* RDAT (read) / TDAT (write) */
#define REG_PC_RRT   0x10
#define REG_PC_WRT   0x11
#define REG_RTC      0x12
#define REG_INTRD    0x13   /* read: indication; write: clear */
#define REG_EN_INTRD 0x14
#define REG_MD       0x20

struct BtSdioState {
    VdevSdioCard parent_obj;
    QEMUTimer *timer;
    uint8_t evq[EVQ][EVMAX];       /* pending events (state struct: snapshot-safe) */
    uint16_t evlen[EVQ];
    uint32_t head, count;
    bool posted;                   /* evq[head] is announced to the driver */
    uint16_t rx_off;               /* bytes of the posted packet already read */
    uint8_t intrd, en_intrd;
    uint8_t tx[TXMAX];
    uint32_t txlen;
    bool ready;                    /* the host has reset the controller */
    bool le_scan;
    bool inquiry;
    uint32_t inquiry_ticks;
    uint32_t ticks;
};

static void update_irq(BtSdioState *s)
{
    vdev_sdio_set_irq(&s->parent_obj, 1, s->en_intrd && (s->intrd & 1));
}

/* announce the next packet: INTRD bit 0 + function interrupt */
static void rx_post(BtSdioState *s)
{
    if (s->en_intrd && s->count && !s->posted) {
        s->posted = true;
        s->rx_off = 0;
        s->intrd |= 1;
    }
    update_irq(s);
}

static const uint8_t bdaddr[6] = { 0x56, 0x34, 0x12, 0xef, 0xbe, 0x0a };
static const uint8_t peer[6]   = { 0x01, 0x00, 0x00, 0x5e, 0x1f, 0x0a };

static void queue_event(BtSdioState *s, uint8_t code, const uint8_t *par, unsigned len)
{
    unsigned slot;

    if (s->count == EVQ || len > 255) {
        return;
    }
    slot = (s->head + s->count) % EVQ;
    s->evq[slot][0] = code;
    s->evq[slot][1] = len;
    memcpy(&s->evq[slot][2], par, len);
    s->evlen[slot] = len + 2;
    s->count++;
    rx_post(s);
}

static void cmd_complete(BtSdioState *s, uint16_t op, const uint8_t *rp, unsigned rlen)
{
    uint8_t b[255];

    b[0] = 1;                      /* Num_HCI_Command_Packets */
    b[1] = op & 0xff;
    b[2] = op >> 8;
    memcpy(b + 3, rp, MIN(rlen, sizeof(b) - 3));
    queue_event(s, 0x0e, b, 3 + MIN(rlen, sizeof(b) - 3));
}

static void cmd_status(BtSdioState *s, uint16_t op, uint8_t status)
{
    uint8_t b[4] = { status, 1, op & 0xff, op >> 8 };

    queue_event(s, 0x0f, b, sizeof(b));
}

static void hci_command(BtSdioState *s, const uint8_t *cmd, unsigned len)
{
    uint8_t rp[255] = { 0 };       /* rp[0]: status 0 = success */
    uint16_t op;
    const uint8_t *par;

    if (len < 3) {
        return;
    }
    op = cmd[0] | cmd[1] << 8;
    par = cmd + 3;

    switch (op) {
    case 0x0c03:                   /* Reset: pending events are dropped */
        s->count = s->posted ? 1 : 0;   /* keep a packet the driver is reading */
        s->le_scan = s->inquiry = false;
        s->ready = true;
        cmd_complete(s, op, rp, 1);
        break;
    case 0x1001: {                 /* Read Local Version Information: 5.0 */
        static const uint8_t v[] = { 0, 0x09, 0x00, 0x00, 0x09, 0xf1, 0x05, 0x00, 0x00 };
        cmd_complete(s, op, v, sizeof(v));
        break;
    }
    case 0x1002:                   /* Read Local Supported Commands: none optional */
        cmd_complete(s, op, rp, 65);
        break;
    case 0x1003: {                 /* Read Local Supported Features: BR/EDR + LE */
        static const uint8_t f[] = { 0, 0xbf, 0xfe, 0xcf, 0xfe, 0xdb, 0xff, 0x7b, 0x87 };
        cmd_complete(s, op, f, sizeof(f));
        break;
    }
    case 0x1004:                   /* Read Local Extended Features */
        rp[1] = len > 3 ? par[0] : 0;
        rp[2] = 1;
        cmd_complete(s, op, rp, 11);
        break;
    case 0x1005: {                 /* Read Buffer Size */
        static const uint8_t b[] = { 0, 0xfd, 0x03, 0x40, 0x08, 0x00, 0x08, 0x00 };
        cmd_complete(s, op, b, sizeof(b));
        break;
    }
    case 0x1009:                   /* Read BD_ADDR */
        memcpy(rp + 1, bdaddr, 6);
        cmd_complete(s, op, rp, 7);
        break;
    case 0x0c14:                   /* Read Local Name */
        memcpy(rp + 1, "vdevgen", 7);
        cmd_complete(s, op, rp, 249);
        break;
    case 0x0c23:                   /* Read Class of Device */
        cmd_complete(s, op, rp, 4);
        break;
    case 0x0c25:                   /* Read Voice Setting */
        cmd_complete(s, op, rp, 3);
        break;
    case 0x0c38:                   /* Read Number of Supported IAC */
        rp[1] = 1;
        cmd_complete(s, op, rp, 2);
        break;
    case 0x0c39:                   /* Read Current IAC LAP: GIAC */
        rp[1] = 1; rp[2] = 0x33; rp[3] = 0x8b; rp[4] = 0x9e;
        cmd_complete(s, op, rp, 5);
        break;
    case 0x0c58:                   /* Read Inquiry Response Transmit Power Level */
        cmd_complete(s, op, rp, 2);
        break;
    case 0x2002:                   /* LE Read Buffer Size */
        rp[1] = 0xfb; rp[3] = 8;
        cmd_complete(s, op, rp, 4);
        break;
    case 0x2003:                   /* LE Read Local Supported Features */
        rp[1] = 0x01;
        cmd_complete(s, op, rp, 9);
        break;
    case 0x2007:                   /* LE Read Advertising Physical Channel Tx Power */
        cmd_complete(s, op, rp, 2);
        break;
    case 0x200f:                   /* LE Read Filter Accept List Size */
        rp[1] = 8;
        cmd_complete(s, op, rp, 2);
        break;
    case 0x201c:                   /* LE Read Supported States */
        memset(rp + 1, 0xff, 5); rp[6] = 0x03;
        cmd_complete(s, op, rp, 9);
        break;
    case 0x200c:                   /* LE Set Scan Enable */
        s->le_scan = len > 3 && par[0];
        cmd_complete(s, op, rp, 1);
        break;
    case 0x0401:                   /* Inquiry: results come from the timer */
        cmd_status(s, op, 0);
        s->inquiry = true;
        s->inquiry_ticks = 0;
        break;
    case 0x0402:                   /* Inquiry Cancel */
        s->inquiry = false;
        cmd_complete(s, op, rp, 1);
        break;
    case 0x0419:                   /* Remote Name Request */
        cmd_status(s, op, 0);
        if (len >= 3 + 6) {
            memcpy(rp + 1, par, 6);
            memcpy(rp + 7, "vdevgen-peer", 12);
            queue_event(s, 0x07, rp, 255);
        }
        break;
    default:
        if ((op >> 10) == 0x01) {  /* other link control commands: unsupported */
            cmd_status(s, op, 0x01);
        } else {                   /* settings (event masks, scan, timeouts, ...) */
            cmd_complete(s, op, rp, 1);
        }
        break;
    }
}

/* the controller on its own: inquiry results, and LE advertising reports
 * (a nearby advertiser, every 2 ticks once the host reset the controller and
 * while the driver listens (EN_INTRD), so data reaches the driver without any
 * host activity) */
static void bt_tick(void *opaque)
{
    BtSdioState *s = opaque;
    uint8_t b[64];

    s->ticks++;
    if (s->inquiry && ++s->inquiry_ticks == 5) {
        b[0] = 1;                  /* Inquiry Result: one response */
        memcpy(b + 1, peer, 6);
        b[7] = 1; b[8] = 0; b[9] = 0;
        b[10] = 0x0c; b[11] = 0x01; b[12] = 0x1c;
        b[13] = 0x00; b[14] = 0x00;
        queue_event(s, 0x02, b, 15);
    } else if (s->inquiry && s->inquiry_ticks == 10) {
        b[0] = 0;                  /* Inquiry Complete */
        queue_event(s, 0x01, b, 1);
        s->inquiry = false;
    }
    if (s->ready && s->en_intrd && !s->count && s->ticks % 2 == 0) {
        static const uint8_t ad[] = { 0x02, 0x01, 0x06, 0x08, 0x09, 'v', 'd', 'e', 'v', 'g', 'e', 'n' };
        unsigned n = 0;
        b[n++] = 0x02;             /* LE Advertising Report */
        b[n++] = 1;                /* reports */
        b[n++] = 0x00;             /* ADV_IND */
        b[n++] = 0x00;             /* public address */
        memcpy(b + n, peer, 6); n += 6;
        b[n++] = sizeof(ad);
        memcpy(b + n, ad, sizeof(ad)); n += sizeof(ad);
        b[n++] = 0xc8;             /* RSSI -56 */
        queue_event(s, 0x3e, b, n);
    }
    timer_mod(s->timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + TICK_MS);
}

/* byte `off` of the posted packet: Type-A header, then the event */
static uint8_t rx_byte(BtSdioState *s, uint32_t off)
{
    uint32_t len = s->evlen[s->head] + 4;

    if (!s->posted || off >= len) {
        return 0;
    }
    switch (off) {
    case 0: return len & 0xff;
    case 1: return (len >> 8) & 0xff;
    case 2: return len >> 16;
    case 3: return 0x04;           /* HCI event packet */
    default: return s->evq[s->head][off - 4];
    }
}

static void bt_read_block(VdevSdioCard *card, int func, uint32_t addr, bool inc,
                          uint8_t *buf, size_t len)
{
    BtSdioState *s = VDEVGEN_BTSDIO(card);
    size_t i = 0;

    if (addr != REG_DAT) {         /* btsdio reads only RDAT with CMD53 */
        memset(buf, 0, len);
        return;
    }
    /* the header (lengths, type) and the event body separately */
    while (i < len) {
        size_t start = i;
        bool hdr = s->rx_off < 4;
        while (i < len && (s->rx_off < 4) == hdr) {
            buf[i++] = rx_byte(s, s->rx_off++);
        }
        if (hdr) {
            vdev_fuzz_buf("rx.header", VDEV_FUZZ_STRUCT, buf + start, i - start);
        } else {
            vdev_fuzz_buf("hci.event", VDEV_FUZZ_PAYLOAD, buf + start, i - start);
        }
    }
}

static uint8_t bt_read(VdevSdioCard *card, int func, uint32_t addr)
{
    BtSdioState *s = VDEVGEN_BTSDIO(card);
    uint8_t b;

    switch (addr) {
    case REG_DAT:
        bt_read_block(card, func, addr, false, &b, 1);
        return b;
    case REG_INTRD:
        return VDEV_FUZZ_REG("reg.INTRD", s->intrd, 1);
    case REG_EN_INTRD:
        return s->en_intrd;
    default:
        return 0;
    }
}

static void tx_byte(BtSdioState *s, uint8_t v)
{
    uint32_t len;

    if (s->txlen < TXMAX) {
        s->tx[s->txlen++] = v;
    }
    if (s->txlen < 4) {
        return;
    }
    len = s->tx[0] | s->tx[1] << 8 | s->tx[2] << 16;
    if (len < 4 || len > TXMAX) {
        s->txlen = 0;              /* garbage: resynchronise */
        return;
    }
    if (s->txlen == len) {
        if (s->tx[3] == 0x01) {    /* HCI command */
            hci_command(s, s->tx + 4, len - 4);
        }
        s->txlen = 0;
    }
}

static void bt_write_block(VdevSdioCard *card, int func, uint32_t addr, bool inc,
                           const uint8_t *buf, size_t len)
{
    BtSdioState *s = VDEVGEN_BTSDIO(card);

    if (addr == REG_DAT) {
        for (size_t i = 0; i < len; i++) {
            tx_byte(s, buf[i]);
        }
    }
}

static void bt_write(VdevSdioCard *card, int func, uint32_t addr, uint8_t v)
{
    BtSdioState *s = VDEVGEN_BTSDIO(card);

    switch (addr) {
    case REG_DAT:
        tx_byte(s, v);
        break;
    case REG_PC_RRT:
        if (v & 1) {               /* retry: deliver the packet again */
            if (s->posted) {
                s->rx_off = 0;
                s->intrd |= 1;
            }
        } else if (s->posted) {    /* packet consumed */
            s->head = (s->head + 1) % EVQ;
            s->count--;
            s->posted = false;
        }
        rx_post(s);
        break;
    case REG_PC_WRT:
        if (v & 1) {
            s->txlen = 0;
        }
        break;
    case REG_INTRD:                /* clear */
        s->intrd &= ~v;
        update_irq(s);
        break;
    case REG_EN_INTRD:
        s->en_intrd = v & 1;
        if (!s->en_intrd) {        /* hci0 closed: nothing stays pending, and no
                                    * reports until the host resets us again */
            s->count = 0;
            s->posted = false;
            s->intrd = 0;
            s->ready = s->le_scan = s->inquiry = false;
        }
        rx_post(s);
        break;
    default:
        break;
    }
}

static void bt_reset(VdevSdioCard *card)
{
    BtSdioState *s = VDEVGEN_BTSDIO(card);

    s->head = s->count = 0;
    s->posted = false;
    s->rx_off = 0;
    s->intrd = s->en_intrd = 0;
    s->txlen = 0;
    s->ready = s->le_scan = s->inquiry = false;
    s->inquiry_ticks = s->ticks = 0;
}

static void bt_realize(DeviceState *dev, Error **errp)
{
    BtSdioState *s = VDEVGEN_BTSDIO(dev);

    s->timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, bt_tick, s);
    timer_mod(s->timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + TICK_MS);
}

static void bt_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    VdevSdioClass *k = VDEV_SDIO_CLASS(klass);

    dc->realize = bt_realize;
    dc->desc = "vdevgen Bluetooth Type-A SDIO self-test device";
    k->vendor = 0x1209;            /* pid.codes test VID: no btsdio quirk */
    k->device = 0x0002;
    k->num_funcs = 1;
    k->func_class[1] = VDEV_SDIO_CLASS_BT_A;
    k->max_blksize = 512;
    k->read = bt_read;
    k->write = bt_write;
    k->read_block = bt_read_block;
    k->write_block = bt_write_block;
    k->reset = bt_reset;
}

static const TypeInfo bt_info = {
    .name          = TYPE_VDEVGEN_BTSDIO,
    .parent        = TYPE_VDEV_SDIO,
    .instance_size = sizeof(BtSdioState),
    .class_init    = bt_class_init,
};

static void bt_register_types(void)
{
    type_register_static(&bt_info);
}

type_init(bt_register_types)
