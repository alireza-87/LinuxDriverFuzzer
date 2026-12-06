/*
 * vdevgen-shim — the "target program" afl-fuzz runs.
 *
 * The real target is a driver inside a QEMU guest that keeps running across
 * testcases, so nothing is executed here: AFL++'s runtime (afl-clang-fast,
 * persistent mode, shared-memory testcases) provides the forkserver protocol
 * and this loop hands each testcase to the generated device through the
 * control block (qemu-support/include/hw/vdevgen/fuzz-ctl.h):
 *
 *   1. wait until the VM is ready (the manager restarts it after a crash)
 *   2. write the testcase, set recording=1, bump seq
 *   3. wait until the device's fuzz runtime closes the testcase's coverage
 *      window (done_seq == seq): a fixed amount of guest virtual time after
 *      the device's last read of it (-icount: a fixed number of guest
 *      instructions). Deciding this on the host clock does not work: the
 *      driver's processing of the data lags behind the device's read by a
 *      host-load- and device-state-dependent amount, and a host-time window
 *      splits one testcase's coverage across two. TIMEOUT ms (host) is only
 *      a fallback, for a device that never reads the testcase (x30 once
 *      it did, a safety cap only).
 *   4. recording=0
 *
 * Coverage comes from the vdevgen-cov TCG plugin, which writes into the AFL
 * map this process publishes. If the VM dies while a testcase runs, the
 * testcase crashed the guest kernel: abort() so AFL records it.
 *
 * Built so that the shim itself carries no coverage instrumentation (its
 * polling loops would add unstable edges).
 *
 *   vdevgen-shim <ctl-file>
 *   env: VDEVGEN_TIMEOUT_MS (default 1000),
 *        VDEVGEN_READY_TIMEOUT_S (default 600),
 *        VDEVGEN_SHIM_LOG=<file>  diagnostics: one line per testcase
 *          "seq len fnv1a consumed takes blocks us end"
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <time.h>
#include <unistd.h>

#include "hw/vdevgen/fuzz-ctl.h"

__AFL_FUZZ_INIT();

extern unsigned int __afl_map_size;     /* AFL++ runtime: map size reported to afl-fuzz */

static VdevgenFuzzCtl *ctl;
static FILE *shim_log;

static uint64_t fnv1a(const unsigned char *p, uint32_t n)
{
    uint64_t h = 0xcbf29ce484222325ULL;

    while (n--) {
        h = (h ^ *p++) * 0x100000001b3ULL;
    }
    return h;
}

static uint64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);   /* same clock as g_get_monotonic_time() */
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static void nap_us(long us)
{
    struct timespec ts = { us / 1000000, (us % 1000000) * 1000 };
    nanosleep(&ts, NULL);
}

static long env_long(const char *name, long dflt)
{
    const char *v = getenv(name);
    return v && *v ? atol(v) : dflt;
}

/* wait until the VM is ready; returns its epoch */
static uint32_t wait_ready(long timeout_s)
{
    uint64_t t0 = now_us();

    while (VDEVGEN_CTL_LOAD(&ctl->vm_state) != VDEVGEN_VM_READY) {
        if (now_us() - t0 > (uint64_t)timeout_s * 1000000u) {
            fprintf(stderr, "vdevgen-shim: VM not ready after %lds\n", timeout_s);
            exit(2);
        }
        nap_us(20000);
    }
    return VDEVGEN_CTL_LOAD(&ctl->vm_epoch);
}

int main(int argc, char **argv)
{
    long timeout_us, ready_s;
    unsigned char *buf;
    int fd;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <ctl-file>\n", argv[0]);
        return 1;
    }
    fd = open(argv[1], O_RDWR);
    if (fd < 0) {
        perror("open ctl");
        return 1;
    }
    ctl = mmap(NULL, sizeof(*ctl), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (ctl == MAP_FAILED || ctl->magic != VDEVGEN_CTL_MAGIC || ctl->version != VDEVGEN_CTL_VERSION) {
        fprintf(stderr, "%s: not a vdevgen control block\n", argv[1]);
        return 1;
    }
    timeout_us = env_long("VDEVGEN_TIMEOUT_MS", 1000) * 1000;
    ready_s = env_long("VDEVGEN_READY_TIMEOUT_S", 600);
    if (getenv("VDEVGEN_SHIM_LOG") && *getenv("VDEVGEN_SHIM_LOG")) {
        shim_log = fopen(getenv("VDEVGEN_SHIM_LOG"), "a");
    }

    /* the map size afl-fuzz learns in the forkserver handshake: the shim
     * instruments nothing, so the runtime would report its default; the
     * campaign sizes the map for the blocks in its coverage scope */
    {
        const char *ms = getenv("VDEVGEN_MAP_SIZE");
        unsigned long v = ms ? strtoul(ms, NULL, 0) : 0;
        if (v >= 64 && v <= (1ul << 28)) {
            __afl_map_size = (unsigned int)v;
        }
    }
    __AFL_INIT();

    /* publish the AFL coverage map for the plugin. afl-fuzz clears and
     * classifies exactly the map size this binary's AFL runtime reported
     * (__afl_map_size), not the segment size: the plugin must write only
     * there. If the runtime ever reports more than the segment holds, AFL
     * and the plugin would disagree about the map: refuse to run. */
    {
        const char *id = getenv("__AFL_SHM_ID");
        struct shmid_ds ds;
        int32_t shm = id ? atoi(id) : -1;

        if (shm >= 0) {
            if (shmctl(shm, IPC_STAT, &ds) != 0 || __afl_map_size < 64 ||
                __afl_map_size > ds.shm_segsz) {
                fprintf(stderr, "vdevgen-shim: AFL map size %u does not fit shm segment %d\n",
                        __afl_map_size, shm);
                exit(3);
            }
            VDEVGEN_CTL_STORE(&ctl->afl_map_size, __afl_map_size);
        }
        VDEVGEN_CTL_STORE(&ctl->afl_shm_id, shm);
    }

    buf = __AFL_FUZZ_TESTCASE_BUF;
    while (__AFL_LOOP(1000000)) {
        uint32_t len = __AFL_FUZZ_TESTCASE_LEN;
        uint32_t epoch, seq;
        uint64_t t0;

        if (len > VDEVGEN_CTL_MAX_INPUT) {
            len = VDEVGEN_CTL_MAX_INPUT;
        }
        for (;;) {
            epoch = wait_ready(ready_s);
            memcpy(ctl->data, buf, len);
            VDEVGEN_CTL_STORE(&ctl->len, len);
            VDEVGEN_CTL_STORE(&ctl->pos, 0);
            /* new seq before recording=1: the plugin and the device must
             * never see this testcase's recording window with the previous
             * seq (the plugin would continue the old edge chain) */
            seq = VDEVGEN_CTL_LOAD(&ctl->seq) + 1;
            VDEVGEN_CTL_STORE(&ctl->seq, seq);
            __atomic_store_n(&ctl->recording, 1, __ATOMIC_SEQ_CST);
            /* the manager may have started a planned restart meanwhile:
             * back off instead of running into it */
            if (__atomic_load_n(&ctl->vm_state, __ATOMIC_SEQ_CST) == VDEVGEN_VM_READY &&
                VDEVGEN_CTL_LOAD(&ctl->vm_epoch) == epoch) {
                break;
            }
            VDEVGEN_CTL_STORE(&ctl->recording, 0);
        }
        t0 = now_us();
        {
        uint64_t blocks0 = VDEVGEN_CTL_LOAD(&ctl->cov_blocks), takes0 = VDEVGEN_CTL_LOAD(&ctl->takes);
        const char *end = "timeout";

        for (;;) {
            uint64_t t = now_us();

            nap_us(200);
            if (VDEVGEN_CTL_LOAD(&ctl->vm_epoch) != epoch ||
                VDEVGEN_CTL_LOAD(&ctl->vm_state) == VDEVGEN_VM_DEAD) {
                /* the guest died while this testcase ran (a planned restart
                 * waits for recording == 0 and never gets here) */
                VDEVGEN_CTL_STORE(&ctl->recording, 0);
                abort();
            }
            if (VDEVGEN_CTL_LOAD(&ctl->crash_seq) == seq) {
                /* snapshot mode: the guest crashed on this testcase; the VM
                 * is restored for the next one */
                VDEVGEN_CTL_STORE(&ctl->recording, 0);
                abort();
            }
            if (VDEVGEN_CTL_LOAD(&ctl->done_seq) == seq) {
                end = "window";
                break;              /* the runtime closed the window */
            }
            if (VDEVGEN_CTL_LOAD(&ctl->seen_seq) != seq) {
                if (t - t0 >= (uint64_t)timeout_us) {
                    break;          /* the device never read the testcase */
                }
            } else if (t - t0 >= (uint64_t)timeout_us * 30) {
                end = "hostcap";    /* window open far too long (host) */
                break;
            }
        }
        VDEVGEN_CTL_STORE(&ctl->recording, 0);
        {
            bool seen = VDEVGEN_CTL_LOAD(&ctl->seen_seq) == seq;
            bool cov = VDEVGEN_CTL_LOAD(&ctl->cov_blocks) != blocks0;

            VDEVGEN_CTL_STORE(&ctl->idle_bits, (ctl->idle_bits << 1) | !seen);
            VDEVGEN_CTL_STORE(&ctl->nocov_bits, (ctl->nocov_bits << 1) | !cov);
        }
        if (shim_log) {
            fprintf(shim_log, "%u %u %016llx %u %llu %llu %llu %s\n", seq, len,
                    (unsigned long long)fnv1a(buf, len),
                    VDEVGEN_CTL_LOAD(&ctl->seen_seq) == seq ? VDEVGEN_CTL_LOAD(&ctl->pos) : 0,
                    (unsigned long long)(VDEVGEN_CTL_LOAD(&ctl->takes) - takes0),
                    (unsigned long long)(VDEVGEN_CTL_LOAD(&ctl->cov_blocks) - blocks0),
                    (unsigned long long)(now_us() - t0), end);
            fflush(shim_log);
        }
        }
        VDEVGEN_CTL_STORE(&ctl->recording, 0);
        ctl->execs++;
    }
    return 0;
}
