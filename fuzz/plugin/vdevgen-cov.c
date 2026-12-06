/*
 * vdevgen-cov — QEMU TCG plugin: guest edge coverage -> AFL++ bitmap.
 *
 * Instruments the instructions in the given guest-virtual ranges (the
 * kernel's module area). Every execution of a *counted* block start (a static
 * leader, see below), in any guest context (hard IRQ, softirq, kthreads,
 * workqueues, syscalls), adds the AFL edge
 *     map[(cur ^ prev) & mask] (+= 1 | = 1) ; prev = cur >> 1
 * with cur a hash of the block's guest address.
 *
 * Which blocks count: those starting at an address listed in the "allowed
 * blocks" file (blocks=), written by the campaign manager: the static
 * basic-block leaders of the in-scope modules (fuzz/leaders.py), minus
 * excluded functions and minus blocks found unstable during calibration.
 * Every other instruction returns at once, without touching prev. Block ids
 * therefore do not depend on where TCG happens to start translation blocks. The file is (re)loaded whenever ctl->tables_gen changes.
 *
 * Edges are only recorded inside the testcase's coverage window: from the
 * device's first read of it until the fuzz runtime closes the window (guest
 * virtual time, deterministic with -icount).
 *
 * In the calibration phase (ctl->phase == VDEVGEN_PHASE_CALIB) the plugin
 * writes the counted blocks of each window to the calib= file instead of the
 * AFL map; the manager runs the same inputs several times and finds what is
 * not a function of the input: blocks that come and go (removed from the
 * allowed blocks) and edges that come and go or whose hit count varies. The
 * edges file (edges=, reloaded with the blocks) lists those edges as
 * {u32 key = cur ^ prev, u32 flag}: flag 1 = never record, 2 = record
 * presence only (the count is not reproducible).
 *
 *   -plugin vdevgen-cov.so,ctl=<file>,ranges=LO-HI[:LO-HI...],blocks=<file>
 *           [,kranges=<file>,kleaders=<file>]   (built-in kernel code in scope)
 *           [,edges=<file>] [,calib=<file>] [,counts=0] [,trace=<file>]
 *   counts=0  record edge presence only (no hit counts)
 *   trace=    diagnostics: every counted block of every AFL testcase
 *             (u64 pc; a testcase starts with 0, seq); calib= uses the same
 *             format
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <unistd.h>

#include <glib.h>
#include <qemu-plugin.h>

#include "hw/vdevgen/fuzz-ctl.h"

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

#define MAX_RANGES 16

static struct {
    uint64_t lo, hi;
} ranges[MAX_RANGES];
static int nranges;

/* code built into the kernel image (scope directories, see kscope.py):
 * the selected functions' ranges and their static block starts, fixed for
 * the campaign (no KASLR), so only those instructions get a callback */
static uint64_t (*kranges)[2];
static size_t nkranges;
static uint64_t *kleaders;
static size_t nkleaders;

static VdevgenFuzzCtl *ctl;
static uint8_t *afl_map;
static int32_t afl_id = -1;
static uint32_t map_mask;
static uint32_t prev_loc;
static uint32_t prev_seq;
static uint64_t instrumented;
static bool counts = true;
static FILE *trace, *calib;

/* allowed blocks: sorted guest addresses, generation loaded */
static const char *blocks_path;
static uint64_t *allowed;
static size_t nallowed;
static uint32_t loaded_gen;     /* 0 = nothing loaded yet */

/* edge masks: key list from the edges file, and per-map-index flags */
#define EDGE_DROP 1
#define EDGE_FLAT 2
static const char *edges_path;
static uint32_t (*edge_keys)[2];
static size_t nedge_keys;
static uint8_t *edge_flag;          /* map_mask + 1 entries, or NULL */

static void build_edge_flags(void)
{
    g_free(edge_flag);
    edge_flag = NULL;
    if (!nedge_keys || !afl_map) {
        return;
    }
    edge_flag = g_malloc0((size_t)map_mask + 1);
    for (size_t i = 0; i < nedge_keys; i++) {
        uint8_t *f = &edge_flag[edge_keys[i][0] & map_mask];
        /* two keys on one map entry: the stricter flag wins */
        if (edge_keys[i][1] == EDGE_DROP || *f != EDGE_DROP) {
            *f = (uint8_t)edge_keys[i][1];
        }
    }
}

static void load_edges(void)
{
    struct stat st;
    FILE *f;

    g_free(edge_keys);
    edge_keys = NULL;
    nedge_keys = 0;
    if (edges_path && (f = fopen(edges_path, "rb"))) {
        if (fstat(fileno(f), &st) == 0 && st.st_size >= 8) {
            size_t n = st.st_size / 8;
            edge_keys = g_malloc(n * 8);
            nedge_keys = fread(edge_keys, 8, n, f);
        }
        fclose(f);
    }
    build_edge_flags();
}

typedef struct BlockInfo {
    uint64_t pc;
    uint32_t id;
    uint32_t gen;               /* table generation `counted` refers to */
    bool counted;
} BlockInfo;

static bool in_ranges(uint64_t pc)
{
    for (int i = 0; i < nranges; i++) {
        if (pc >= ranges[i].lo && pc < ranges[i].hi) {
            return true;
        }
    }
    return false;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

    return x < y ? -1 : x > y;
}

static void load_blocks(uint32_t gen)
{
    struct stat st;
    FILE *f;
    size_t n;

    g_free(allowed);
    allowed = NULL;
    nallowed = 0;
    loaded_gen = gen;
    f = fopen(blocks_path, "rb");
    if (!f || fstat(fileno(f), &st) < 0) {
        fprintf(stderr, "vdevgen-cov: cannot read blocks file %s: nothing counts\n", blocks_path);
        if (f) {
            fclose(f);
        }
        VDEVGEN_CTL_STORE(&ctl->blocks_loaded, 0);
        load_edges();
        return;
    }
    n = st.st_size / sizeof(uint64_t);
    allowed = g_new(uint64_t, n ? n : 1);
    nallowed = fread(allowed, sizeof(uint64_t), n, f);
    fclose(f);
    qsort(allowed, nallowed, sizeof(uint64_t), cmp_u64);
    VDEVGEN_CTL_STORE(&ctl->blocks_loaded, (uint32_t)nallowed);
    load_edges();
    fprintf(stderr, "vdevgen-cov: %zu allowed blocks, %zu masked edges (tables gen %u)\n",
            nallowed, nedge_keys, gen);
}

static bool is_allowed(uint64_t pc)
{
    return nallowed && bsearch(&pc, allowed, nallowed, sizeof(uint64_t), cmp_u64);
}

static void attach_map(void)
{
    int32_t id = VDEVGEN_CTL_LOAD(&ctl->afl_shm_id);
    uint32_t afl_size = VDEVGEN_CTL_LOAD(&ctl->afl_map_size);
    struct shmid_ds ds;
    uint64_t size;

    if (id == afl_id) {
        return;
    }
    if (afl_map) {
        shmdt(afl_map);
        afl_map = NULL;
    }
    afl_id = id;
    if (id < 0) {
        return;
    }
    if (shmctl(id, IPC_STAT, &ds) < 0 || ds.shm_segsz < 64) {
        return;
    }
    /* AFL clears and classifies exactly afl_map_size bytes (what the shim's
     * AFL runtime reported); write nowhere else */
    size = MIN((uint64_t)ds.shm_segsz, afl_size ? afl_size : ds.shm_segsz);
    afl_map = shmat(id, NULL, 0);
    if (afl_map == (void *)-1) {
        afl_map = NULL;
        return;
    }
    map_mask = 1;
    while ((uint64_t)map_mask * 2 <= size && map_mask < (1u << 30)) {
        map_mask <<= 1;
    }
    VDEVGEN_CTL_STORE(&ctl->afl_map_used, map_mask);
    map_mask -= 1;
    build_edge_flags();
    fprintf(stderr, "vdevgen-cov: AFL map shm %d, segment %" PRIu64 ", AFL uses %u, writing %u\n",
            id, (uint64_t)ds.shm_segsz, afl_size, map_mask + 1);
}

static void mark(FILE *f, uint32_t seq)
{
    uint64_t m[2] = { 0, seq };

    fwrite(m, sizeof(m), 1, f);
    fflush(f);
}

static void block_exec(unsigned int vcpu, void *udata)
{
    BlockInfo *b = udata;
    uint32_t seq, phase, gen;

    if (!VDEVGEN_CTL_LOAD(&ctl->recording)) {
        return;
    }
    seq = VDEVGEN_CTL_LOAD(&ctl->seq);
    /* the window: from the device's first read of this testcase until the
     * runtime closes it (guest virtual time, see fuzz-ctl.h) */
    if (VDEVGEN_CTL_LOAD(&ctl->seen_seq) != seq || VDEVGEN_CTL_LOAD(&ctl->closed_seq) == seq) {
        return;
    }
    phase = VDEVGEN_CTL_LOAD(&ctl->phase);
    if (seq != prev_seq) {          /* new testcase: new edge chain */
        prev_seq = seq;
        prev_loc = 0;
        gen = VDEVGEN_CTL_LOAD(&ctl->tables_gen);
        if (gen != loaded_gen) {
            load_blocks(gen);
        }
        if (phase == VDEVGEN_PHASE_FUZZ) {
            attach_map();
            if (trace) {
                mark(trace, seq);
            }
        } else if (calib) {
            mark(calib, seq);
        }
    }
    if (b->gen != loaded_gen) {
        b->gen = loaded_gen;
        b->counted = is_allowed(b->pc);
    }
    if (!b->counted) {
        return;                     /* not a block of ours: no id, prev kept */
    }
    if (phase == VDEVGEN_PHASE_CALIB) {
        if (calib) {                /* small, and read right after: flush */
            fwrite(&b->pc, sizeof(b->pc), 1, calib);
            fflush(calib);
        }
        return;
    }
    if (!afl_map) {
        return;
    }
    ctl->cov_blocks++;
    if (trace) {
        fwrite(&b->pc, sizeof(b->pc), 1, trace);
    }
    {
        uint32_t idx = (b->id ^ prev_loc) & map_mask;
        uint8_t flag = edge_flag ? edge_flag[idx] : 0;

        prev_loc = b->id >> 1;
        if (flag == EDGE_DROP) {
            return;
        }
        if (counts && flag != EDGE_FLAT) {
            afl_map[idx]++;
        } else {
            afl_map[idx] = 1;
        }
    }
}

static bool in_sorted(const uint64_t *v, size_t n, uint64_t x)
{
    size_t lo = 0, hi = n;

    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (v[mid] < x) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo < n && v[lo] == x;
}

static bool in_kranges(uint64_t pc)
{
    size_t lo = 0, hi = nkranges;

    while (lo < hi) {                   /* first range ending after pc */
        size_t mid = (lo + hi) / 2;
        if (kranges[mid][1] <= pc) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo < nkranges && kranges[lo][0] <= pc;
}

static uint32_t block_hash(uint64_t pc)
{
    pc ^= pc >> 33;
    pc *= 0xff51afd7ed558ccdULL;
    pc ^= pc >> 33;
    return (uint32_t)pc;
}

static void tb_trans(struct qemu_plugin_tb *tb, void *userdata)
{
    size_t n = qemu_plugin_tb_n_insns(tb);

    /*
     * One callback per *instruction* in range, not per translation block:
     * where TCG starts a block depends on host-side events (icount budget
     * refills after the vCPU was kicked, I/O recompiles, retranslation), so
     * a leader reached by fallthrough would start a block in one run and sit
     * inside a block in the next. Per instruction, a leader counts every
     * time execution passes it; non-leaders return at once.
     */
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        BlockInfo *b;

        if (!in_ranges(pc) &&
            !(nkranges && in_kranges(pc) && in_sorted(kleaders, nkleaders, pc))) {
            continue;
        }
        /* one per translation (TBs are retranslated rarely; never freed) */
        b = g_new0(BlockInfo, 1);
        b->pc = pc;
        b->id = block_hash(pc);
        b->gen = UINT32_MAX;
        qemu_plugin_register_vcpu_insn_exec_cb(insn, block_exec, QEMU_PLUGIN_CB_NO_REGS, b);
        instrumented++;
    }
}

static void at_exit(void *p)
{
    fprintf(stderr, "vdevgen-cov: %" PRIu64 " instructions instrumented\n", instrumented);
    if (trace) {
        fclose(trace);
    }
    if (calib) {
        fclose(calib);
    }
}

static bool parse_ranges(const char *spec)
{
    gchar **parts = g_strsplit(spec, ":", -1);
    bool ok = true;

    for (int i = 0; parts[i] && *parts[i]; i++) {
        char *dash = strchr(parts[i], '-');
        if (!dash || nranges >= MAX_RANGES) {
            ok = false;
            break;
        }
        *dash = '\0';
        ranges[nranges].lo = strtoull(parts[i], NULL, 0);
        ranges[nranges].hi = strtoull(dash + 1, NULL, 0);
        nranges++;
    }
    g_strfreev(parts);
    return ok && nranges > 0;
}

static bool load_kranges(const char *path)
{
    FILE *f = fopen(path, "r");
    unsigned long long a, b;
    size_t cap = 0;

    if (!f) {
        perror(path);
        return false;
    }
    while (fscanf(f, "%llx %llx", &a, &b) == 2) {
        if (nkranges == cap) {
            cap = cap ? cap * 2 : 256;
            kranges = g_realloc(kranges, cap * sizeof(*kranges));
        }
        kranges[nkranges][0] = a;
        kranges[nkranges][1] = b;
        nkranges++;
    }
    fclose(f);
    return nkranges > 0;
}

static bool load_kleaders(const char *path)
{
    gchar *data;
    gsize len;

    if (!g_file_get_contents(path, &data, &len, NULL)) {
        perror(path);
        return false;
    }
    kleaders = (uint64_t *)data;
    nkleaders = len / sizeof(uint64_t);
    return true;
}

static FILE *open_out(const char *path)
{
    FILE *f = fopen(path, "wb");

    if (!f) {
        perror(path);
    }
    return f;
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info,
                                           int argc, char **argv)
{
    const char *ctl_path = NULL;
    int fd;

    for (int i = 0; i < argc; i++) {
        if (g_str_has_prefix(argv[i], "ctl=")) {
            ctl_path = argv[i] + 4;
        } else if (g_str_has_prefix(argv[i], "ranges=")) {
            if (!parse_ranges(argv[i] + 7)) {
                fprintf(stderr, "vdevgen-cov: bad ranges '%s'\n", argv[i] + 7);
                return -1;
            }
        } else if (g_str_has_prefix(argv[i], "kranges=")) {
            if (!load_kranges(argv[i] + 8)) {
                return -1;
            }
        } else if (g_str_has_prefix(argv[i], "kleaders=")) {
            if (!load_kleaders(argv[i] + 9)) {
                return -1;
            }
        } else if (g_str_has_prefix(argv[i], "blocks=")) {
            blocks_path = argv[i] + 7;
        } else if (g_str_has_prefix(argv[i], "edges=")) {
            edges_path = argv[i] + 6;
        } else if (g_str_has_prefix(argv[i], "counts=")) {
            counts = atoi(argv[i] + 7) != 0;
        } else if (g_str_has_prefix(argv[i], "trace=")) {
            /* appended: seqs continue over VM restarts, so markers stay unique */
            if (!(trace = fopen(argv[i] + 6, "ab"))) {
                perror(argv[i] + 6);
                return -1;
            }
        } else if (g_str_has_prefix(argv[i], "calib=")) {
            if (!(calib = open_out(argv[i] + 6))) {
                return -1;
            }
        } else {
            fprintf(stderr, "vdevgen-cov: unknown option '%s'\n", argv[i]);
            return -1;
        }
    }
    if (!ctl_path || !nranges || !blocks_path) {
        fprintf(stderr, "vdevgen-cov: needs ctl=, ranges= and blocks=\n");
        return -1;
    }
    fd = open(ctl_path, O_RDWR);
    if (fd < 0) {
        perror("vdevgen-cov: open ctl");
        return -1;
    }
    ctl = mmap(NULL, sizeof(*ctl), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (ctl == MAP_FAILED || ctl->magic != VDEVGEN_CTL_MAGIC || ctl->version != VDEVGEN_CTL_VERSION) {
        fprintf(stderr, "vdevgen-cov: %s is not a v%u vdevgen control block\n", ctl_path,
                VDEVGEN_CTL_VERSION);
        return -1;
    }
    if (nkranges) {
        fprintf(stderr, "vdevgen-cov: kernel image: %zu ranges, %zu block starts\n", nkranges, nkleaders);
    }
    qemu_plugin_register_vcpu_tb_trans_cb(id, tb_trans, NULL);
    qemu_plugin_register_atexit_cb(id, at_exit, NULL);
    return 0;
}
