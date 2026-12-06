/*
 * vdevgen fuzz-source implementation. See include/hw/vdevgen/fuzz.h.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#define VDEVGEN_NO_WRAP         /* the runtime's own timers are not device state */
#include "qemu/osdep.h"
#include <sys/mman.h>
#include "qemu/timer.h"
#include "qemu/module.h"
#include "qemu/notify.h"
#include "system/system.h"
#include "hw/vdevgen/fuzz.h"
#include "hw/vdevgen/fuzz-ctl.h"
#include "vdevgen-snap.h"

#define VDEVGEN_RECORD_MAX (1u << 20)

typedef struct PointStat {
    VDevFuzzKind kind;
    uint64_t hits;
    uint64_t bytes;
} PointStat;

static struct {
    bool initialised;
    bool fuzzing;
    bool fuzz_struct;
    uint8_t *input;
    size_t input_len;
    size_t input_pos;
    char *trace_path;
    GHashTable *points;   /* const char *point -> PointStat* */
    GMutex lock;
    /* AFL campaign: testcases come from the shared control block */
    VdevgenFuzzCtl *ctl;
    uint32_t ctl_seq;
    uint32_t ctl_pos;
    QEMUTimer *window;        /* closes the testcase's coverage window */
    int64_t window_ns;        /* guest virtual time after the last read ... */
    int64_t starve_ns;        /* ... or, input left, without a read */
    /* seed recording: the realistic bytes the fuzz points would replace */
    FILE *record;
    size_t recorded;
} vf;

static void vdev_fuzz_dump_trace(void)
{
    GHashTableIter it;
    gpointer key, value;
    FILE *f;

    if (!vf.trace_path || !vf.points) {
        return;
    }
    f = fopen(vf.trace_path, "w");
    if (!f) {
        return;
    }
    g_mutex_lock(&vf.lock);
    /* how much fuzzer input was consumed (fuzzing harnesses use this) */
    fprintf(f, "__input__ meta %zu %zu\n", vf.input_pos, vf.input_len);
    g_hash_table_iter_init(&it, vf.points);
    while (g_hash_table_iter_next(&it, &key, &value)) {
        PointStat *s = value;
        fprintf(f, "%s %s %" PRIu64 " %" PRIu64 "\n", (const char *)key,
                s->kind == VDEV_FUZZ_PAYLOAD ? "payload" : "struct",
                s->hits, s->bytes);
    }
    g_mutex_unlock(&vf.lock);
    fclose(f);
}

static void vdev_fuzz_flush_record(void)
{
    if (vf.record) {
        fclose(vf.record);
        vf.record = NULL;
    }
}

static void vdev_fuzz_window_cb(void *opaque)
{
    VDEVGEN_CTL_STORE(&vf.ctl->closed_seq, vf.ctl_seq);
    if (!vdev_snap_window_closed(vf.ctl_seq)) {
        VDEVGEN_CTL_STORE(&vf.ctl->done_seq, vf.ctl_seq);
    }
}

void vdev_fuzz_snapshot_restored(void)
{
    if (vf.window) {
        timer_del(vf.window);
    }
}

static void vdev_fuzz_init(void)
{
    const char *in, *mode, *trace;

    if (vf.initialised) {
        return;
    }
    vf.initialised = true;
    g_mutex_init(&vf.lock);
    vf.points = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);

    in = g_getenv("VDEVGEN_FUZZ_INPUT");
    if (in && *in) {
        gchar *data = NULL;
        gsize len = 0;
        if (g_file_get_contents(in, &data, &len, NULL)) {
            vf.input = (uint8_t *)data;
            vf.input_len = len;
            vf.fuzzing = true;
        }
    }
    in = g_getenv("VDEVGEN_FUZZ_SHM");
    if (in && *in) {
        int fd = open(in, O_RDWR);
        if (fd >= 0) {
            void *m = mmap(NULL, sizeof(VdevgenFuzzCtl), PROT_READ | PROT_WRITE,
                           MAP_SHARED, fd, 0);
            close(fd);
            if (m != MAP_FAILED &&
                ((VdevgenFuzzCtl *)m)->magic == VDEVGEN_CTL_MAGIC) {
                const char *w = g_getenv("VDEVGEN_FUZZ_WINDOW_MS");

                vf.ctl = m;
                vf.fuzzing = true;
                vf.window_ns = (w && *w ? atoll(w) : 20) * 1000000LL;
                w = g_getenv("VDEVGEN_FUZZ_STARVE_MS");
                vf.starve_ns = (w && *w ? atoll(w) : 200) * 1000000LL;
                vf.window = timer_new_ns(QEMU_CLOCK_VIRTUAL, vdev_fuzz_window_cb, NULL);
                w = g_getenv("VDEVGEN_FUZZ_SNAPSHOT");
                if (w && *w == '1') {
                    vdev_snap_init(vf.ctl);
                }
            }
        }
        if (!vf.ctl) {
            fprintf(stderr, "vdevgen-fuzz: cannot map control block %s\n", in);
        }
    }
    mode = g_getenv("VDEVGEN_FUZZ_MODE");
    vf.fuzz_struct = mode && g_str_equal(mode, "all");

    in = g_getenv("VDEVGEN_FUZZ_RECORD");
    if (in && *in && !vf.fuzzing) {
        vf.record = fopen(in, "wb");
    }

    if (vf.record) {
        atexit(vdev_fuzz_flush_record);
    }
    trace = g_getenv("VDEVGEN_FUZZ_TRACE");
    if (trace && *trace) {
        vf.trace_path = g_strdup(trace);
        atexit(vdev_fuzz_dump_trace);
    }
}

static void vdev_fuzz_account(const char *point, VDevFuzzKind kind, size_t n)
{
    PointStat *s;

    if (!vf.trace_path) {
        return;
    }
    g_mutex_lock(&vf.lock);
    s = g_hash_table_lookup(vf.points, point);
    if (!s) {
        s = g_new0(PointStat, 1);
        s->kind = kind;
        g_hash_table_insert(vf.points, g_strdup(point), s);
    }
    s->hits++;
    s->bytes += n;
    g_mutex_unlock(&vf.lock);
}

/* copy up to n testcase bytes from the AFL control block into dst */
static size_t vdev_fuzz_take_ctl(void *dst, size_t n)
{
    VdevgenFuzzCtl *c = vf.ctl;
    uint32_t seq, len, take;

    if (!VDEVGEN_CTL_LOAD(&c->recording)) {
        return 0;               /* between testcases: realistic defaults */
    }
    seq = VDEVGEN_CTL_LOAD(&c->seq);
    if (!vdev_snap_armed(seq)) {
        return 0;               /* posted, but the VM is not reset for it yet */
    }
    if (seq != vf.ctl_seq) {    /* a new testcase starts: its window opens */
        vf.ctl_seq = seq;
        vf.ctl_pos = 0;
        VDEVGEN_CTL_STORE(&c->seen_seq, seq);
        vdev_snap_first_read();
        timer_mod(vf.window, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                  (VDEVGEN_CTL_LOAD(&c->len) ? vf.starve_ns : vf.window_ns));
    }
    len = MIN(VDEVGEN_CTL_LOAD(&c->len), VDEVGEN_CTL_MAX_INPUT);
    if (vf.ctl_pos >= len) {
        return 0;
    }
    take = MIN((uint32_t)n, len - vf.ctl_pos);
    memcpy(dst, c->data + vf.ctl_pos, take);
    vf.ctl_pos += take;
    c->last_take_us = g_get_monotonic_time();
    c->takes++;
    /* the driver has new data: once all of the testcase is out, the window
     * closes WINDOW after this read; while bytes remain it stays open until
     * the device goes STARVE without reading (devices deliver data on their
     * own schedule, e.g. one frame per RX period) */
    timer_mod(vf.window, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
              (vf.ctl_pos >= len ? vf.window_ns : vf.starve_ns));
    VDEVGEN_CTL_STORE(&c->pos, vf.ctl_pos);
    return take;
}

/* copy up to n fuzzer bytes into dst; returns number copied */
static size_t vdev_fuzz_take(void *dst, size_t n)
{
    size_t avail, take;

    if (vf.ctl) {
        return vdev_fuzz_take_ctl(dst, n);
    }
    avail = vf.input_len - vf.input_pos;
    take = MIN(n, avail);
    memcpy(dst, vf.input + vf.input_pos, take);
    vf.input_pos += take;
    return take;
}

static bool vdev_fuzz_active(VDevFuzzKind kind)
{
    return vf.fuzzing && (kind == VDEV_FUZZ_PAYLOAD || vf.fuzz_struct);
}

/* seed recording: write the bytes a fuzz run would replace, in order */
static void vdev_fuzz_record(VDevFuzzKind kind, const void *buf, size_t n)
{
    if (!vf.record || !(kind == VDEV_FUZZ_PAYLOAD || vf.fuzz_struct) ||
        vf.recorded >= VDEVGEN_RECORD_MAX) {
        return;
    }
    n = MIN(n, VDEVGEN_RECORD_MAX - vf.recorded);
    fwrite(buf, 1, n, vf.record);
    vf.recorded += n;
    if (vf.recorded >= VDEVGEN_RECORD_MAX) {
        fflush(vf.record);
    }
}

uint64_t vdev_fuzz_val(const char *point, VDevFuzzKind kind,
                       uint64_t dflt, unsigned size)
{
    uint64_t v = dflt;

    vdev_fuzz_init();
    size = MIN(size, 8);
    vdev_fuzz_account(point, kind, size);
    vdev_fuzz_record(kind, &dflt, size);   /* little-endian host assumed */
    if (vdev_fuzz_active(kind)) {
        uint8_t raw[8];
        size_t got;

        memcpy(raw, &dflt, sizeof(raw));
        got = vdev_fuzz_take(raw, size);
        if (got) {
            memcpy(&v, raw, sizeof(v));
            if (size < 8) {
                v &= (1ULL << (size * 8)) - 1;
            }
        }
    }
    return v;
}

void vdev_fuzz_buf(const char *point, VDevFuzzKind kind, void *buf, size_t len)
{
    vdev_fuzz_init();
    vdev_fuzz_account(point, kind, len);
    vdev_fuzz_record(kind, buf, len);
    if (vdev_fuzz_active(kind)) {
        vdev_fuzz_take(buf, len);
    }
}

/* set up before the guest runs (snapshot mode polls the control block from
 * the main loop; the device's first read may come much later) */
static void vdev_fuzz_machine_done(Notifier *n, void *data)
{
    vdev_fuzz_init();
}

static Notifier vdev_fuzz_machine_done_notifier = { .notify = vdev_fuzz_machine_done };

static void vdev_fuzz_register(void)
{
    qemu_add_machine_init_done_notifier(&vdev_fuzz_machine_done_notifier);
}

type_init(vdev_fuzz_register)
