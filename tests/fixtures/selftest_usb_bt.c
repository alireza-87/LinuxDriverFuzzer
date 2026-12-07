/*
 * vdevgen self-test device for the USB bus: a minimal Bluetooth HCI
 * controller as the generic btusb driver sees it (device class e0/01/01,
 * interface 0 with interrupt IN events, bulk IN/OUT ACL; HCI commands as
 * class control requests). Hand-written, not LLM-generated: validates the USB
 * bus plugin (xHCI attach, enumeration, descriptors, control/interrupt/bulk
 * transfers through the fuzz-source API, snapshots) without any tokens:
 *
 *   vdevgen run -m btusb -b replay --model tests/fixtures/selftest_usb_bt.c -n 1
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "hw/usb/usb.h"
#include "hw/usb/desc.h"
#include "hw/vdevgen/fuzz.h"
#include "qom/object.h"

#define TYPE_VDEVGEN_BTUSB "vdevgen-btusb"
OBJECT_DECLARE_SIMPLE_TYPE(BtUsbState, VDEVGEN_BTUSB)

#define EVQ     32
#define EVMAX   (2 + 255)          /* event code, length, parameters */
#define TICK_MS 20

struct BtUsbState {
    USBDevice dev;
    USBEndpoint *ep_evt;           /* interrupt IN 1: HCI events */
    QEMUTimer *timer;
    uint8_t evq[EVQ][EVMAX];       /* pending events (state struct: snapshot-safe) */
    uint16_t evlen[EVQ];
    uint32_t head, count;
    uint16_t evoff;                /* bytes of evq[head] already delivered */
    bool ready;                    /* the host has reset the controller */
    bool waiting;                  /* the host's last event-endpoint request was NAKed */
    bool le_scan;
    bool inquiry;
    uint32_t inquiry_ticks;
    uint32_t ticks;
};

enum { STR_MANUFACTURER = 1, STR_PRODUCT, STR_SERIALNUMBER };

static const USBDescStrings desc_strings = {
    [STR_MANUFACTURER] = "vdevgen",
    [STR_PRODUCT]      = "vdevgen HCI selftest",
    [STR_SERIALNUMBER] = "1",
};

static const USBDescIface desc_iface_hci = {
    .bInterfaceNumber   = 0,
    .bNumEndpoints      = 3,
    .bInterfaceClass    = 0xe0,
    .bInterfaceSubClass = 0x01,
    .bInterfaceProtocol = 0x01,
    .eps = (USBDescEndpoint[]) {
        /* 64: an unsolicited event (<= 64 bytes) always arrives in one
         * packet, so it is never half-delivered when the host closes hci0
         * (btusb drops a partial event on close) */
        { .bEndpointAddress = USB_DIR_IN | 0x01, .bmAttributes = USB_ENDPOINT_XFER_INT,
          .wMaxPacketSize = 64, .bInterval = 1 },
        { .bEndpointAddress = USB_DIR_IN | 0x02, .bmAttributes = USB_ENDPOINT_XFER_BULK,
          .wMaxPacketSize = 512 },
        { .bEndpointAddress = USB_DIR_OUT | 0x02, .bmAttributes = USB_ENDPOINT_XFER_BULK,
          .wMaxPacketSize = 512 },
    },
};

static const USBDescDevice desc_device_hci = {
    .bcdUSB             = 0x0200,
    .bDeviceClass       = 0xe0,
    .bDeviceSubClass    = 0x01,
    .bDeviceProtocol    = 0x01,
    .bMaxPacketSize0    = 64,
    .bNumConfigurations = 1,
    .confs = (USBDescConfig[]) {
        {
            .bNumInterfaces      = 1,
            .bConfigurationValue = 1,
            .bmAttributes        = USB_CFG_ATT_ONE,
            .bMaxPower           = 50,
            .nif = 1,
            .ifs = &desc_iface_hci,
        },
    },
};

static const USBDesc desc_hci = {
    .id = {
        .idVendor      = 0x1209,   /* pid.codes test VID: in no btusb quirk list */
        .idProduct     = 0x0001,
        .bcdDevice     = 0x0100,
        .iManufacturer = STR_MANUFACTURER,
        .iProduct      = STR_PRODUCT,
        .iSerialNumber = STR_SERIALNUMBER,
    },
    .full = &desc_device_hci,
    .high = &desc_device_hci,
    .str  = desc_strings,
};

static const uint8_t bdaddr[6] = { 0x56, 0x34, 0x12, 0xef, 0xbe, 0x0a };
static const uint8_t peer[6]   = { 0x01, 0x00, 0x00, 0x5e, 0x1f, 0x0a };

static void queue_event(BtUsbState *s, uint8_t code, const uint8_t *par, unsigned len)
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
    usb_wakeup(s->ep_evt, 0);
}

static void cmd_complete(BtUsbState *s, uint16_t op, const uint8_t *rp, unsigned rlen)
{
    uint8_t b[255];

    b[0] = 1;                      /* Num_HCI_Command_Packets */
    b[1] = op & 0xff;
    b[2] = op >> 8;
    memcpy(b + 3, rp, MIN(rlen, sizeof(b) - 3));
    queue_event(s, 0x0e, b, 3 + MIN(rlen, sizeof(b) - 3));
}

static void cmd_status(BtUsbState *s, uint16_t op, uint8_t status)
{
    uint8_t b[4] = { status, 1, op & 0xff, op >> 8 };

    queue_event(s, 0x0f, b, sizeof(b));
}

static void hci_command(BtUsbState *s, const uint8_t *cmd, unsigned len)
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
        if (!s->evoff) {
            s->count = 0;
        }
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
 * (a nearby advertiser; reported every 2 ticks once the host reset the
 * controller, so data reaches the driver without any host activity) */
static void bt_tick(void *opaque)
{
    BtUsbState *s = opaque;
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
    /* unsolicited reports only while the host is reading the event endpoint
     * (not while hci0 is down or the driver unbound) and nothing else is
     * pending */
    if (s->ready && s->waiting && !s->count && s->ticks % 2 == 0) {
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

static void bt_handle_control(USBDevice *dev, USBPacket *p, int request, int value,
                              int index, int length, uint8_t *data)
{
    BtUsbState *s = VDEVGEN_BTUSB(dev);

    if (usb_desc_handle_control(dev, p, request, value, index, length, data) >= 0) {
        return;
    }
    /* btusb: HCI command = class request 0 to the device */
    if (request == (((USB_DIR_OUT | USB_TYPE_CLASS | USB_RECIP_DEVICE) << 8) | 0x00)) {
        hci_command(s, data, length);
        return;
    }
    p->status = USB_RET_STALL;
}

static void bt_handle_data(USBDevice *dev, USBPacket *p)
{
    BtUsbState *s = VDEVGEN_BTUSB(dev);
    uint8_t buf[1024];
    size_t n;

    switch (p->pid) {
    case USB_TOKEN_IN:
        if (p->ep->nr == 1) {
            if (!s->count) {
                s->waiting = true;
                p->status = USB_RET_NAK;
                return;
            }
            s->waiting = false;
            n = MIN((size_t)(s->evlen[s->head] - s->evoff), p->iov.size);
            memcpy(buf, &s->evq[s->head][s->evoff], n);
            vdev_fuzz_buf("hci.event", VDEV_FUZZ_PAYLOAD, buf, n);
            usb_packet_copy(p, buf, n);
            s->evoff += n;
            if (s->evoff >= s->evlen[s->head]) {
                s->head = (s->head + 1) % EVQ;
                s->count--;
                s->evoff = 0;
            }
            return;
        }
        if (p->ep->nr == 2) {      /* no ACL connection: no inbound ACL data */
            p->status = USB_RET_NAK;
            return;
        }
        break;
    case USB_TOKEN_OUT:
        if (p->ep->nr == 2) {      /* outbound ACL data: consumed */
            n = MIN(p->iov.size, sizeof(buf));
            usb_packet_copy(p, buf, n);
            return;
        }
        break;
    }
    p->status = USB_RET_STALL;
}

/* the host cancelled its transfers on an endpoint (driver closed hci0 or
 * unbound): it no longer listens, so nothing may wait for it there; data
 * queued now would complete the very first transfer after it reopens, before
 * the driver is ready for it */
static void bt_ep_stopped(USBDevice *dev, USBEndpoint *ep)
{
    BtUsbState *s = VDEVGEN_BTUSB(dev);

    if (ep == s->ep_evt) {
        s->waiting = false;
        if (!s->evoff) {
            s->count = 0;
        }
    }
}

static void bt_handle_reset(USBDevice *dev)
{
    BtUsbState *s = VDEVGEN_BTUSB(dev);

    s->head = s->count = 0;
    s->evoff = 0;
    s->ready = s->waiting = s->le_scan = s->inquiry = false;
}

static void bt_realize(USBDevice *dev, Error **errp)
{
    BtUsbState *s = VDEVGEN_BTUSB(dev);

    usb_desc_create_serial(dev);
    usb_desc_init(dev);
    s->ep_evt = usb_ep_get(dev, USB_TOKEN_IN, 1);
    s->timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, bt_tick, s);
    timer_mod(s->timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + TICK_MS);
}

static void bt_unrealize(USBDevice *dev)
{
    BtUsbState *s = VDEVGEN_BTUSB(dev);

    timer_free(s->timer);
}

static void bt_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    USBDeviceClass *uc = USB_DEVICE_CLASS(klass);

    uc->product_desc   = "vdevgen HCI selftest";
    uc->usb_desc       = &desc_hci;
    uc->realize        = bt_realize;
    uc->unrealize      = bt_unrealize;
    uc->handle_reset   = bt_handle_reset;
    uc->handle_control = bt_handle_control;
    uc->handle_data    = bt_handle_data;
    uc->ep_stopped     = bt_ep_stopped;
    dc->desc = "vdevgen USB Bluetooth HCI self-test device";
}

static const TypeInfo bt_info = {
    .name          = TYPE_VDEVGEN_BTUSB,
    .parent        = TYPE_USB_DEVICE,
    .instance_size = sizeof(BtUsbState),
    .class_init    = bt_class_init,
};

static void bt_register_types(void)
{
    type_register_static(&bt_info);
}

type_init(bt_register_types)
