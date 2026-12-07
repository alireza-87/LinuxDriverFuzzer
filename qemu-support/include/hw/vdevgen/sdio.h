/*
 * vdevgen SDIO card core.
 *
 * QEMU emulates SD memory cards and eMMC only. This abstract device is an
 * SDIO card on an SD bus (e.g. -device sdhci-pci): it implements the SDIO
 * protocol (CMD0/3/5/7/52/53, R4/R5/R6 responses), function 0 (CCCR, FBR,
 * CIS tuples built from the class fields below) and the card interrupt
 * (DAT[1]) towards the host controller. A device model derives from it and
 * implements only its I/O functions' registers:
 *
 *     .parent = TYPE_VDEV_SDIO,
 *     class_init:  VdevSdioClass *k = VDEV_SDIO_CLASS(klass);
 *                  k->vendor = 0x...; k->device = 0x...; k->num_funcs = 1;
 *                  k->func_class[1] = SDIO_CLASS_...; k->max_blksize = 512;
 *                  k->read = my_read; k->write = my_write; k->reset = my_reset;
 *
 * read()/write() get the function number (1..num_funcs) and the 17-bit
 * register address of every CMD52 byte access and of every byte of a CMD53
 * transfer; read_block()/write_block() (optional) get a CMD53 transfer's data
 * in chunks instead. vdev_sdio_set_irq() asserts/deasserts a function's
 * interrupt (the host sees it once the driver enabled it in CCCR IENx).
 *
 * All state here is plain data inside the instance (no pointers, no timers),
 * so the vdevgen snapshot saves it together with the device's own fields.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_VDEVGEN_SDIO_H
#define HW_VDEVGEN_SDIO_H

#include "qom/object.h"
#include "hw/core/qdev.h"
#include "hw/sd/sd.h"

#define TYPE_VDEV_SDIO "vdevgen-sdio-card"
OBJECT_DECLARE_TYPE(VdevSdioCard, VdevSdioClass, VDEV_SDIO)

#define VDEV_SDIO_MAX_FUNCS 7

/* SDIO standard function interface codes (FBR byte 0), as in Linux sdio_ids.h */
#define VDEV_SDIO_CLASS_NONE    0x00
#define VDEV_SDIO_CLASS_UART    0x01
#define VDEV_SDIO_CLASS_BT_A    0x02
#define VDEV_SDIO_CLASS_BT_B    0x03
#define VDEV_SDIO_CLASS_GPS     0x04
#define VDEV_SDIO_CLASS_CAMERA  0x05
#define VDEV_SDIO_CLASS_PHS     0x06
#define VDEV_SDIO_CLASS_WLAN    0x07
#define VDEV_SDIO_CLASS_ATA     0x08
#define VDEV_SDIO_CLASS_BT_AMP  0x09

struct VdevSdioCard {
    DeviceState parent_obj;

    /* protocol state (core) */
    uint8_t state;                  /* VDEV_SDIO_ST_* */
    uint16_t rca;
    uint8_t ioe;                    /* CCCR 0x02: enabled functions */
    uint8_t ien;                    /* CCCR 0x04: bit 0 master, bit n function n */
    uint8_t irq_pending;            /* bit n: function n asserts its interrupt */
    uint8_t irq_line;               /* level last shown to the host */
    uint8_t bus_if;                 /* CCCR 0x07 */
    uint8_t speed;                  /* CCCR 0x13 (EHS) */
    uint16_t blksz[VDEV_SDIO_MAX_FUNCS + 1];   /* 0: CCCR 0x10, n: FBR n 0x10 */

    /* the CMD53 transfer in progress */
    uint8_t x_func;
    bool x_write, x_inc;
    uint32_t x_addr, x_left;
};

struct VdevSdioClass {
    /* the SD bus calls these (filled in by the core; do not override) */
    SDCardClass parent_class;

    /* identity: CIS MANFID of the card and of every function */
    uint16_t vendor, device;
    uint8_t num_funcs;                                  /* 1..7 */
    uint8_t func_class[VDEV_SDIO_MAX_FUNCS + 1];        /* [1..num_funcs] */
    uint16_t max_blksize;                               /* per function, <= 2048 */

    /* the device's I/O functions (func = 1..num_funcs, addr < 0x20000) */
    uint8_t (*read)(VdevSdioCard *card, int func, uint32_t addr);
    void (*write)(VdevSdioCard *card, int func, uint32_t addr, uint8_t value);
    /* optional: CMD53 data in chunks (inc: incrementing address, else a FIFO
     * register); when unset, read()/write() are called per byte */
    void (*read_block)(VdevSdioCard *card, int func, uint32_t addr, bool inc,
                       uint8_t *buf, size_t len);
    void (*write_block)(VdevSdioCard *card, int func, uint32_t addr, bool inc,
                        const uint8_t *buf, size_t len);
    /* optional: power-on state of the device's own fields (machine reset and
     * CCCR I/O reset) */
    void (*reset)(VdevSdioCard *card);
};

enum {
    VDEV_SDIO_ST_IDLE = 0,
    VDEV_SDIO_ST_READY,             /* after CMD5 with a voltage window */
    VDEV_SDIO_ST_STBY,              /* has an RCA (CMD3) */
    VDEV_SDIO_ST_CMD,               /* selected (CMD7) */
};

/* Assert (level=true) or deassert function `func`'s interrupt. */
void vdev_sdio_set_irq(VdevSdioCard *card, int func, bool level);

/* host side (hw/sd/sdhci.c, vdevgen patch): the card interrupt changed */
void sdhci_vdevgen_card_irq(BusState *bus);

#endif
