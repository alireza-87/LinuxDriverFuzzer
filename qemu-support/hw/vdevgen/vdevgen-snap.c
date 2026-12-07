/*
 * vdevgen snapshot: every AFL testcase starts from the same VM state.
 *
 * Persistent fuzzing of a driver in one long-running VM is not deterministic:
 * whatever a testcase leaves behind (ring positions, driver error state,
 * timer phases, a wedged driver) changes what the next one does. Here the
 * runtime takes a snapshot when the first testcase is posted and restores it
 * before every later one, so a testcase's coverage is a function of its bytes
 * only, for any driver.
 *
 * What is saved:
 *  - guest RAM: copied once; QEMU's dirty tracking (DIRTY_MEMORY_MIGRATION)
 *    tells which pages a testcase wrote, only those are copied back (and
 *    their translated code dropped);
 *  - CPU and platform devices: QEMU's own VMState (qemu_save_device_state,
 *    as COLO does), including the icount clock;
 *  - the generated device, which has no VMState: the part of its instance
 *    after its bus parent (registers, rings, counters; embedded QOM children
 *    such as MemoryRegions and embedded timers are skipped), its timers'
 *    deadlines, and for PCI the generic PCI and MSI-X state. fuzz.h wraps
 *    type_register_static() and timer_new_*() so this needs no code in the
 *    device.
 *
 * Testcase cycle (control block, fuzz-ctl.h):
 *   shim posts seq   -> main loop: stop VM, take (first) / restore snapshot,
 *                       arm seq, start VM
 *   window closes    -> done_seq; the VM is paused until the next testcase
 *   guest crashes    -> panic -> reboot -> (-no-reboot) shutdown ->
 *                       (-action shutdown=pause) paused: crash_count++,
 *                       crash_seq = seq; the next testcase restores
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#define VDEVGEN_NO_WRAP
#include "qemu/osdep.h"
#include "qemu/timer.h"
#include "qemu/main-loop.h"
#include "qapi/error.h"
#include "qom/object.h"
#include "hw/core/qdev.h"
#include "hw/core/sysbus.h"
#include "hw/pci/pci_device.h"
#include "hw/pci/msix.h"
#include "hw/i2c/i2c.h"
#include "hw/ssi/ssi.h"
#include "hw/isa/isa.h"
#include "hw/usb/usb.h"
#include "hw/vdevgen/sdio.h"
#include "migration/vmstate.h"
#include "migration/qemu-file.h"
#include "migration/savevm.h"
#include "migration/global_state.h"
#include "io/channel-buffer.h"
#include "system/runstate.h"
#include "system/ramlist.h"
#include "system/ramblock.h"
#include "system/memory.h"
#include "exec/cputlb.h"
#include "exec/target_page.h"
#include "exec/translation-block.h"
#include "hw/core/cpu.h"
#include "hw/vdevgen/fuzz.h"
#include "hw/vdevgen/fuzz-ctl.h"
#include "vdevgen-snap.h"

/* bus parents' state: only linked in when the target has the bus */
#pragma weak vmstate_usb_device
#pragma weak vmstate_i2c_slave
#pragma weak vmstate_ssi_peripheral

#define MAX_GEN_TYPES  16
#define MAX_GEN_TIMERS 128
#define MAX_GEN_DEVS   8
#define MAX_SKIPS      64
#define MAX_RAM        16

/* ------------------------------------------------ generated types / timers */
static struct {
    const char *name, *parent;
    size_t size;
} gen_types[MAX_GEN_TYPES];
static int n_gen_types;

static struct {
    QEMUTimer *t;
    bool embedded;
    uint64_t expire;            /* saved deadline, UINT64_MAX = not pending */
} gen_timers[MAX_GEN_TIMERS];
static int n_gen_timers;

static void note_type(const TypeInfo *info)
{
    if (n_gen_types < MAX_GEN_TYPES) {
        gen_types[n_gen_types].name = info->name;
        gen_types[n_gen_types].parent = info->parent;
        gen_types[n_gen_types].size = info->instance_size;
        n_gen_types++;
    }
}

Type vdev_snap_type_register(const TypeInfo *info)
{
    note_type(info);
    return type_register_static(info);
}

void vdev_snap_type_register_array(const TypeInfo *infos, int nr_infos)
{
    for (int i = 0; i < nr_infos; i++) {
        note_type(&infos[i]);
    }
    type_register_static_array(infos, nr_infos);
}

static void note_timer(QEMUTimer *t, bool embedded)
{
    if (n_gen_timers < MAX_GEN_TIMERS) {
        gen_timers[n_gen_timers].t = t;
        gen_timers[n_gen_timers].embedded = embedded;
        n_gen_timers++;
    } else {
        fprintf(stderr, "vdevgen-snap: too many device timers, not restoring %p\n", t);
    }
}

QEMUTimer *vdev_snap_timer_new(QEMUClockType type, int scale,
                               QEMUTimerCB *cb, void *opaque)
{
    QEMUTimer *t = timer_new(type, scale, cb, opaque);

    note_timer(t, false);
    return t;
}

void vdev_snap_timer_init(QEMUTimer *ts, QEMUClockType type, int scale,
                          QEMUTimerCB *cb, void *opaque)
{
    timer_init(ts, type, scale, cb, opaque);
    note_timer(ts, true);
}

static int gen_type_index(const char *name)
{
    for (int i = 0; i < n_gen_types; i++) {
        if (!strcmp(gen_types[i].name, name)) {
            return i;
        }
    }
    return -1;
}

/* instance sizes of the bus parents a generated device can have */
static size_t known_base_size(const char *type)
{
    static const struct {
        const char *type;
        size_t size;
    } known[] = {
        { TYPE_PCI_DEVICE, sizeof(PCIDevice) },
        { TYPE_SYS_BUS_DEVICE, sizeof(SysBusDevice) },
        { TYPE_I2C_SLAVE, sizeof(I2CSlave) },
        { TYPE_SSI_PERIPHERAL, sizeof(SSIPeripheral) },
        { TYPE_ISA_DEVICE, sizeof(ISADevice) },
        { TYPE_USB_DEVICE, sizeof(USBDevice) },
        /* the SDIO core's protocol state is plain data: saved with the device */
        { TYPE_VDEV_SDIO, sizeof(DeviceState) },
        { TYPE_DEVICE, sizeof(DeviceState) },
    };

    for (size_t i = 0; i < ARRAY_SIZE(known); i++) {
        if (!strcmp(known[i].type, type)) {
            return known[i].size;
        }
    }
    return 0;
}

/* ------------------------------------------------ generated device state */
typedef struct GenDev {
    Object *obj;
    size_t base, size;                  /* own fields: [base, size) */
    struct { size_t lo, hi; } skip[MAX_SKIPS];
    int nskip;
    uint8_t *saved;                     /* copy of [base, size) */
    bool pci;                           /* + MSI-X */
    /* the bus parent's own state (machine reset resets it; the guest still
     * expects it configured): PCI config space, USB address/state, I2C
     * address, SSI chip select. SysBus/ISA parents hold wiring only. */
    const VMStateDescription *parent_vmsd;
    const char *parent_name;
    /* the PCI controller the device's bus hangs off, when that controller's
     * own VMState lacks its PCI state (sdhci-pci uses the plain SDHCI
     * VMState: without this its BAR stays unmapped after a restore) */
    PCIDevice *host_pci;
} GenDev;

static GenDev gen_devs[MAX_GEN_DEVS];
static int n_gen_devs;

static void add_skip(GenDev *d, size_t lo, size_t hi)
{
    if (d->nskip < MAX_SKIPS && lo < hi) {
        d->skip[d->nskip].lo = lo;
        d->skip[d->nskip].hi = hi;
        d->nskip++;
    }
}

static int skip_child(Object *child, void *opaque)
{
    GenDev *d = opaque;
    uintptr_t o = (uintptr_t)d->obj, c = (uintptr_t)child;
    size_t off, sz = 0;
    int gi;

    if (c < o + d->base || c >= o + d->size) {
        return 0;                       /* not embedded in the own fields */
    }
    off = c - o;
    if (object_dynamic_cast(child, TYPE_MEMORY_REGION)) {
        sz = sizeof(MemoryRegion);
    } else if ((gi = gen_type_index(object_get_typename(child))) >= 0) {
        sz = gen_types[gi].size;
    } else {
        sz = known_base_size(object_get_typename(child));
    }
    if (!sz) {
        fprintf(stderr, "vdevgen-snap: embedded %s of unknown size: not restoring the rest of %s\n",
                object_get_typename(child), object_get_typename(d->obj));
        sz = d->size - off;
    }
    add_skip(d, off, MIN(off + sz, d->size));
    return 0;
}

static int find_gen_dev(Object *obj, void *opaque)
{
    int gi = gen_type_index(object_get_typename(obj));
    ObjectClass *c;
    GenDev *d;

    if (gi < 0 || n_gen_devs >= MAX_GEN_DEVS || !object_dynamic_cast(obj, TYPE_DEVICE)) {
        return 0;
    }
    d = &gen_devs[n_gen_devs];
    memset(d, 0, sizeof(*d));
    d->obj = obj;
    d->size = gen_types[gi].size;
    /* own fields start after the nearest ancestor the device did not define */
    for (c = object_class_get_parent(object_get_class(obj)); c; c = object_class_get_parent(c)) {
        const char *n = object_class_get_name(c);
        if (gen_type_index(n) < 0) {
            d->base = known_base_size(n);
            if (d->base) {
                break;
            }
        }
    }
    if (!d->base || d->base >= d->size) {
        fprintf(stderr, "vdevgen-snap: %s: unknown bus parent, its state is not restored\n",
                object_get_typename(obj));
        return 0;
    }
    object_child_foreach(obj, skip_child, d);
    for (int i = 0; i < n_gen_timers; i++) {
        uintptr_t t = (uintptr_t)gen_timers[i].t, o = (uintptr_t)obj;
        if (gen_timers[i].embedded && t >= o + d->base && t < o + d->size) {
            add_skip(d, t - o, MIN(t - o + sizeof(QEMUTimer), d->size));
        }
    }
    d->pci = object_dynamic_cast(obj, TYPE_PCI_DEVICE) != NULL;
    if (d->pci) {
        d->parent_vmsd = &vmstate_pci_device;
        d->parent_name = "PCI + MSI-X";
    } else if (&vmstate_usb_device && object_dynamic_cast(obj, TYPE_USB_DEVICE)) {
        d->parent_vmsd = &vmstate_usb_device;
        d->parent_name = "USB";
    } else if (&vmstate_i2c_slave && object_dynamic_cast(obj, TYPE_I2C_SLAVE)) {
        d->parent_vmsd = &vmstate_i2c_slave;
        d->parent_name = "I2C";
    } else if (&vmstate_ssi_peripheral && object_dynamic_cast(obj, TYPE_SSI_PERIPHERAL)) {
        d->parent_vmsd = &vmstate_ssi_peripheral;
        d->parent_name = "SSI";
    } else if (object_dynamic_cast(obj, TYPE_VDEV_SDIO)) {
        BusState *bus = qdev_get_parent_bus(DEVICE(obj));
        d->parent_name = "SDIO card core (saved with the device's fields)";
        if (bus && bus->parent && object_dynamic_cast(OBJECT(bus->parent), TYPE_PCI_DEVICE)) {
            DeviceClass *hc = DEVICE_GET_CLASS(bus->parent);
            if (!hc->vmsd || !strstr(hc->vmsd->name, "pci")) {
                d->host_pci = PCI_DEVICE(bus->parent);
                d->parent_name = "SDIO card core (saved with the device's fields) + "
                                 "host controller's PCI state";
            }
        }
    }
    d->saved = g_malloc(d->size - d->base);
    fprintf(stderr, "vdevgen-snap: device %s: %zu bytes of own state (%d embedded objects skipped), "
            "parent state: %s\n", object_get_typename(obj), d->size - d->base, d->nskip,
            d->parent_name ? d->parent_name : "none (wiring only)");
    n_gen_devs++;
    return 0;
}

static bool skipped(GenDev *d, size_t off, size_t *next)
{
    for (int i = 0; i < d->nskip; i++) {
        if (off >= d->skip[i].lo && off < d->skip[i].hi) {
            *next = d->skip[i].hi;
            return true;
        }
    }
    return false;
}

/* copy the own fields between the device and its saved copy */
static void gen_copy(GenDev *d, bool restore)
{
    uint8_t *obj = (uint8_t *)d->obj;
    size_t off = d->base;

    while (off < d->size) {
        size_t next = d->size, end;
        if (skipped(d, off, &next)) {
            off = next;
            continue;
        }
        end = d->size;
        for (int i = 0; i < d->nskip; i++) {
            if (d->skip[i].lo > off && d->skip[i].lo < end) {
                end = d->skip[i].lo;
            }
        }
        if (restore) {
            memcpy(obj + off, d->saved + (off - d->base), end - off);
        } else {
            memcpy(d->saved + (off - d->base), obj + off, end - off);
        }
        off = end;
    }
}

/* ------------------------------------------------ RAM */
static struct {
    RAMBlock *rb;
    uint8_t *copy;
} ram[MAX_RAM];
static int n_ram;

static int save_ram_block(RAMBlock *rb, void *opaque)
{
    if (n_ram >= MAX_RAM || !rb->host || !rb->used_length) {
        return 0;
    }
    ram[n_ram].rb = rb;
    ram[n_ram].copy = g_malloc(rb->used_length);
    memcpy(ram[n_ram].copy, rb->host, rb->used_length);
    n_ram++;
    return 0;
}

static uint64_t restore_ram(void)
{
    const size_t page = qemu_target_page_size();
    uint64_t pages = 0;

    for (int i = 0; i < n_ram; i++) {
        RAMBlock *rb = ram[i].rb;
        DirtyBitmapSnapshot *snap =
            memory_region_snapshot_and_clear_dirty(rb->mr, 0, rb->used_length, DIRTY_MEMORY_MIGRATION);

        if (rb->used_length <= (2u << 20)) {
            /* small blocks (firmware blobs the machine reset regenerates
             * without dirty tracking): copy whole, it is cheap */
            memcpy(rb->host, ram[i].copy, rb->used_length);
            g_free(snap);
            continue;
        }
        for (ram_addr_t off = 0; off < rb->used_length; off += page) {
            if (memory_region_snapshot_get_dirty(rb->mr, snap, off, page)) {
                memcpy(rb->host + off, ram[i].copy + off, page);
                /* the testcase may have written code (text_poke, BPF): drop
                 * translations of the page, they are stale now */
                tb_invalidate_phys_range(NULL, rb->offset + off, rb->offset + off + page - 1);
                pages++;
            }
        }
        g_free(snap);
    }
    return pages;
}

/* ------------------------------------------------ snapshot */
static struct {
    VdevgenFuzzCtl *ctl;
    bool taken;
    GByteArray *devstate;               /* qemu_save_device_state() */
    GByteArray *genstate;               /* PCI / MSI-X of the generated devices */
    QEMUTimer *poll;
    QEMUBH *pause_bh;
    QEMUTimer *settle;                  /* virtual: window closed -> testcase done */
    int64_t settle_ns;
    uint32_t armed;                     /* testcase the VM state belongs to */
    uint32_t pause_for;
    uint32_t settle_for;
    bool verify;
    const char *crash_file;
    int64_t start_us, start_vns;        /* host / virtual time at the last vm_start */
    int debug_reads;
    int idle_polls;                     /* polls that found the guest idle before the first take */
    int wait_polls;                     /* polls with a testcase waiting for the first take */
    uint64_t verify_dev_bad;
    uint64_t restores, pages;
} snap;

/* saved into our own bytes: closing a buffer channel frees its data */
static GByteArray *save_to_buffer(bool platform)
{
    QIOChannelBuffer *bioc = qio_channel_buffer_new(1 << 20);
    GByteArray *out;
    QEMUFile *f;
    Error *err = NULL;

    f = qemu_file_new_output(QIO_CHANNEL(bioc));
    object_unref(OBJECT(bioc));         /* the file holds it */
    if (platform) {
        global_state_store();       /* as migration does: the "globalstate" section */
        if (qemu_save_device_state(f, &err) < 0) {
            error_report_err(err);
            exit(1);
        }
    } else {
        for (int i = 0; i < n_gen_devs; i++) {
            GenDev *d = &gen_devs[i];
            if (d->parent_vmsd && vmstate_save_state(f, d->parent_vmsd, d->obj, NULL, &err) < 0) {
                error_report_err(err);
                exit(1);
            }
            if (d->pci && msix_present(PCI_DEVICE(d->obj))) {
                msix_save(PCI_DEVICE(d->obj), f);
            }
            if (d->host_pci && vmstate_save_state(f, &vmstate_pci_device, d->host_pci, NULL, &err) < 0) {
                error_report_err(err);
                exit(1);
            }
        }
    }
    qemu_fflush(f);
    out = g_byte_array_new();
    g_byte_array_append(out, bioc->data, bioc->usage);
    qemu_fclose(f);
    return out;
}

static QEMUFile *buffer_reader(GByteArray *saved)
{
    QIOChannelBuffer *bioc = qio_channel_buffer_new(saved->len);
    QEMUFile *f;

    memcpy(bioc->data, saved->data, saved->len);
    bioc->usage = saved->len;
    f = qemu_file_new_input(QIO_CHANNEL(bioc));
    object_unref(OBJECT(bioc));
    return f;
}

static void snap_take(void)
{
    Error *err = NULL;

    n_gen_devs = 0;
    object_child_foreach_recursive(object_get_root(), find_gen_dev, NULL);
    if (!n_gen_devs) {
        fprintf(stderr, "vdevgen-snap: warning: no generated device found (%d types registered)\n",
                n_gen_types);
    }
    qemu_ram_foreach_block(save_ram_block, NULL);
    snap.devstate = save_to_buffer(true);
    snap.genstate = save_to_buffer(false);
    for (int i = 0; i < n_gen_devs; i++) {
        gen_copy(&gen_devs[i], false);
    }
    for (int i = 0; i < n_gen_timers; i++) {
        gen_timers[i].expire = timer_expire_time_ns(gen_timers[i].t);
    }
    if (!memory_global_dirty_log_start(GLOBAL_DIRTY_MIGRATION, &err)) {
        error_report_err(err);
        exit(1);
    }
    for (int i = 0; i < n_ram; i++) {     /* from now on: what the testcases write */
        g_free(memory_region_snapshot_and_clear_dirty(ram[i].rb->mr, 0, ram[i].rb->used_length,
                                                      DIRTY_MEMORY_MIGRATION));
    }
    snap.taken = true;
    VDEVGEN_CTL_STORE(&snap.ctl->snapshot, 1);
    fprintf(stderr, "vdevgen-snap: start state taken: %d RAM blocks, %zu bytes of device state, "
            "%d generated device(s), %d device timers\n", n_ram,
            (size_t)snap.devstate->len, n_gen_devs, n_gen_timers);
}

static void snap_restore(void)
{
    int64_t t0 = g_get_monotonic_time();
    Error *err = NULL;
    QEMUFile *f;
    CPUState *cpu;

    /* as COLO does: reset first (device post_load hooks expect devices in
     * their reset state: e.g. PCI BARs get mapped again, not twice), then
     * RAM (after the reset, which may rewrite ROMs), then device state */
    int64_t t1, t2, t3;
    uint64_t pages;

    qemu_system_reset(SHUTDOWN_CAUSE_SNAPSHOT_LOAD);
    t1 = g_get_monotonic_time();
    pages = restore_ram();
    snap.pages += pages;
    t2 = g_get_monotonic_time();
    f = buffer_reader(snap.devstate);
    if (qemu_load_device_state(f, &err) < 0) {
        error_report_err(err);
        exit(1);
    }
    qemu_fclose(f);
    t3 = g_get_monotonic_time();
    for (int i = 0; i < n_gen_devs; i++) {
        gen_copy(&gen_devs[i], true);
    }
    f = buffer_reader(snap.genstate);
    for (int i = 0; i < n_gen_devs; i++) {
        GenDev *d = &gen_devs[i];
        if (d->parent_vmsd &&
            vmstate_load_state(f, d->parent_vmsd, d->obj, d->parent_vmsd->version_id, &err) < 0) {
            error_report_err(err);
            exit(1);
        }
        if (d->pci && msix_present(PCI_DEVICE(d->obj))) {
            msix_load(PCI_DEVICE(d->obj), f);
        }
        if (d->host_pci &&
            vmstate_load_state(f, &vmstate_pci_device, d->host_pci, vmstate_pci_device.version_id, &err) < 0) {
            error_report_err(err);
            exit(1);
        }
    }
    qemu_fclose(f);
    for (int i = 0; i < n_gen_timers; i++) {
        if (gen_timers[i].expire == UINT64_MAX) {
            timer_del(gen_timers[i].t);
        } else {
            timer_mod_ns(gen_timers[i].t, gen_timers[i].expire);
        }
    }
    timer_del(snap.settle);            /* the old testcase's settle time */
    vdev_fuzz_snapshot_restored();
    CPU_FOREACH(cpu) {
        tlb_flush(cpu);
    }
    if (snap.verify) {
        const size_t page = qemu_target_page_size();
        uint64_t bad = 0;
        for (int i = 0; i < n_ram; i++) {
            for (ram_addr_t off = 0; off < ram[i].rb->used_length; off += page) {
                if (memcmp(ram[i].rb->host + off, ram[i].copy + off, page)) {
                    if (bad < 8 && snap.restores < 3) {
                        size_t b = 0;
                        while (ram[i].rb->host[off + b] == ram[i].copy[off + b]) {
                            b++;
                        }
                        fprintf(stderr, "vdevgen-snap: VERIFY: %s +0x%" PRIx64 " differs (first byte +0x%zx)\n",
                                ram[i].rb->idstr, (uint64_t)off, b);
                    }
                    bad++;
                }
            }
        }
        if (bad) {
            fprintf(stderr, "vdevgen-snap: VERIFY: %" PRIu64 " RAM pages differ after restore\n", bad);
        }
        /* devices: saving again right after the restore must give the bytes
         * saved at the snapshot */
        for (int k = 0; k < 2; k++) {
            g_autoptr(GByteArray) now = save_to_buffer(k == 0);
            GByteArray *ref = k == 0 ? snap.devstate : snap.genstate;
            if (now->len != ref->len || memcmp(now->data, ref->data, now->len)) {
                size_t b = 0;
                while (b < MIN(now->len, ref->len) && now->data[b] == ref->data[b]) {
                    b++;
                }
                if (snap.restores < 3) {
                    fprintf(stderr, "vdevgen-snap: VERIFY: %s state differs after restore "
                            "(%u vs %u bytes, first difference at %zu)\n",
                            k == 0 ? "device" : "generated-device parent", now->len, ref->len, b);
                }
                snap.verify_dev_bad++;
            }
        }
        if (snap.restores % 100 == 0) {
            fprintf(stderr, "vdevgen-snap: VERIFY: %" PRIu64 " restores, %" PRIu64
                    " with device-state differences\n", snap.restores + 1, snap.verify_dev_bad);
        }
    }
    snap.restores++;
    VDEVGEN_CTL_STORE(&snap.ctl->restore_us, (uint32_t)(g_get_monotonic_time() - t0));
    if (snap.restores <= 5 || snap.restores % 1000 == 0) {
        fprintf(stderr, "vdevgen-snap: restore #%" PRIu64 ": %" PRIu64 " pages; reset %" PRId64
                " us, RAM %" PRId64 " us, devices %" PRId64 " us, total %" PRId64 " us\n",
                snap.restores, pages, t1 - t0, t2 - t1, t3 - t2, g_get_monotonic_time() - t0);
    }
}

/* the start state is taken while the guest idles (all vCPUs halted):
 * whatever the guest was busy with when the first testcase came would
 * otherwise be re-executed before every testcase */
static bool guest_idle(void)
{
    CPUState *cpu;

    CPU_FOREACH(cpu) {
        if (!cpu->halted) {
            return false;
        }
    }
    return true;
}

/* main loop, every 100 us: start / restore for a newly posted testcase,
 * crash detection */
/* the guest is dead: panic -> reboot -> shutdown (-no-reboot, -action
 * shutdown=pause), a pvpanic device, or an emulation error */
static bool guest_dead(void)
{
    return runstate_check(RUN_STATE_SHUTDOWN) || runstate_check(RUN_STATE_GUEST_PANICKED) ||
           runstate_check(RUN_STATE_INTERNAL_ERROR);
}

static void snap_poll(void *opaque)
{
    VdevgenFuzzCtl *c = snap.ctl;
    uint32_t seq = VDEVGEN_CTL_LOAD(&c->seq);

    if (guest_dead() && snap.armed != UINT32_MAX) {
        /* the guest crashed (panic -> reboot) or powered off */
        if (!snap.taken) {
            fprintf(stderr, "vdevgen-snap: guest shut down before the first testcase\n");
            exit(1);
        }
        uint32_t n = VDEVGEN_CTL_LOAD(&c->crash_count) + 1;

        if (snap.crash_file) {          /* the testcase, before the shim moves on */
            g_autofree char *path = g_strdup_printf("%s.%u", snap.crash_file, n);
            g_file_set_contents(path, (const char *)c->data,
                                MIN(VDEVGEN_CTL_LOAD(&c->len), VDEVGEN_CTL_MAX_INPUT), NULL);
        }
        /* on the same output as the serial console and after everything the
         * guest printed for this crash: the manager splits the log here */
        fprintf(stderr, "\nVDEVGEN:SNAP-CRASH n=%u seq=%u\n", n, snap.armed);
        fflush(stderr);
        VDEVGEN_CTL_STORE(&c->crash_seq, snap.armed);
        VDEVGEN_CTL_STORE(&c->crash_count, n);
        snap.armed = UINT32_MAX;        /* restore before anything else runs */
    }
    if (VDEVGEN_CTL_LOAD(&c->recording) && seq != snap.armed &&
        (snap.taken || (guest_idle() && ++snap.idle_polls > 50) || ++snap.wait_polls > 20000) &&
        (runstate_is_running() || runstate_check(RUN_STATE_PAUSED) || guest_dead())) {
        if (runstate_is_running()) {
            vm_stop(RUN_STATE_PAUSED);
        } else if (guest_dead() && !runstate_check(RUN_STATE_GUEST_PANICKED)) {
            /* shutdown / internal-error -> running is not a valid
             * transition; -> paused is (guest-panicked -> running is) */
            runstate_set(RUN_STATE_PAUSED);
        }
        if (!snap.taken && !guest_idle()) {
            if (snap.wait_polls <= 20000) {
                vm_start();             /* woke up meanwhile: try again */
                goto out;
            }
            /* ~2 s and never idle (a busy guest): take it anyway; whatever it
             * was busy with is re-executed before every testcase */
            fprintf(stderr, "vdevgen-snap: WARNING: the guest never idled; start state taken while busy\n");
        }
        if (!snap.taken) {
            snap_take();
        } else {
            snap_restore();
        }
        snap.armed = seq;
        snap.start_us = g_get_monotonic_time();
        snap.start_vns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        vm_start();
    }
out:
    timer_mod(snap.poll, qemu_clock_get_us(QEMU_CLOCK_REALTIME) + 100);
}

static void snap_pause(void *opaque)
{
    /* only for the testcase that is still armed (a newer one may already
     * have been restored and started) */
    if (snap.pause_for == snap.armed && runstate_is_running()) {
        vm_stop(RUN_STATE_PAUSED);
    }
}

/*
 * The coverage window closed, but what the testcase set off may still be
 * running: a KASAN report and panic take tens of ms of guest time, and
 * restoring the VM for the next testcase would cut it off (a crash nobody
 * sees). The guest therefore runs on for settle_ns of virtual time (cheap
 * when it idles: icount skips idle time); only then is the testcase done and
 * the VM paused. A crash meanwhile is attributed to this testcase.
 */
static void snap_settled(void *opaque)
{
    uint32_t seq = snap.settle_for;

    if (seq == snap.armed) {
        VDEVGEN_CTL_STORE(&snap.ctl->done_seq, seq);
        snap.pause_for = seq;
        qemu_bh_schedule(snap.pause_bh);
    }
}

bool vdev_snap_window_closed(uint32_t seq)
{
    if (!snap.ctl) {
        return false;
    }
    snap.settle_for = seq;
    timer_mod(snap.settle, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + snap.settle_ns);
    return true;
}

void vdev_snap_first_read(void)
{
    if (snap.ctl && snap.debug_reads < 8) {
        snap.debug_reads++;
        fprintf(stderr, "vdevgen-snap: first read %" PRId64 " us host, %" PRId64
                " us guest time after the start\n", g_get_monotonic_time() - snap.start_us,
                (qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) - snap.start_vns) / 1000);
    }
}

bool vdev_snap_armed(uint32_t seq)
{
    return !snap.ctl || seq == snap.armed;
}

void vdev_snap_init(VdevgenFuzzCtl *ctl)
{
    const char *v = g_getenv("VDEVGEN_SNAP_VERIFY");

    snap.ctl = ctl;
    snap.armed = 0;
    snap.verify = v && *v == '1';
    snap.crash_file = g_getenv("VDEVGEN_FUZZ_CRASH_FILE");
    snap.poll = timer_new_us(QEMU_CLOCK_REALTIME, snap_poll, NULL);
    snap.pause_bh = qemu_bh_new(snap_pause, NULL);
    snap.settle = timer_new_ns(QEMU_CLOCK_VIRTUAL, snap_settled, NULL);
    v = g_getenv("VDEVGEN_FUZZ_SETTLE_MS");
    snap.settle_ns = (v && *v ? g_ascii_strtoll(v, NULL, 10) : 200) * SCALE_MS;
    timer_mod(snap.poll, qemu_clock_get_us(QEMU_CLOCK_REALTIME) + 100);
    fprintf(stderr, "vdevgen-snap: every testcase starts from the state at the first one\n");
}
