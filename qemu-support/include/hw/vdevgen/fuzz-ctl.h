/*
 * vdevgen fuzzing control block — one shared-memory file per campaign
 * (/dev/shm/vdevgen-fuzz-<name>), mapped by four parties:
 *
 *   manager (fuzz/manager.py)  starts/restarts the VM, watches for crashes
 *   shim    (fuzz/shim)        AFL++ persistent target: publishes a testcase,
 *                              waits until the device consumed it
 *   device  (vdevgen-fuzz.c)   the generated device's fuzz points read the
 *                              testcase bytes from here
 *   plugin  (vdevgen-cov.c)    TCG plugin: driver edges -> AFL bitmap
 *
 * Plain C, no QEMU headers: also compiled into the plugin and the shim.
 * The layout is fixed (asserted below); fuzz/manager.py mirrors it.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_VDEVGEN_FUZZ_CTL_H
#define HW_VDEVGEN_FUZZ_CTL_H

#include <stddef.h>
#include <stdint.h>

#define VDEVGEN_CTL_MAGIC     0x43474456u   /* "VDGC" */
#define VDEVGEN_CTL_VERSION   5u   /* 2: coverage window; 3: block tables; 4: snapshots;
                                      5: closed_seq (window end) apart from done_seq */
#define VDEVGEN_CTL_MAX_INPUT (1u << 20)

enum {
    VDEVGEN_VM_BOOTING = 0,   /* VM (re)starting; testcases must wait */
    VDEVGEN_VM_READY   = 1,   /* driver bound, interfaces up */
    VDEVGEN_VM_DEAD    = 2,   /* QEMU exited (crash, panic) */
};

enum {
    VDEVGEN_PHASE_FUZZ  = 0,  /* AFL testcases: edges -> AFL map */
    VDEVGEN_PHASE_CALIB = 1,  /* manager calibration: blocks -> calib file */
};

typedef struct VdevgenFuzzCtl {
    uint32_t magic;
    uint32_t version;
    /* AFL coverage map: SysV shm id published by the shim (-1 = none) */
    int32_t  afl_shm_id;
    uint32_t afl_map_size;
    /* VM lifecycle, written by the manager */
    uint32_t vm_state;
    uint32_t vm_epoch;          /* incremented on every VM start */
    /* current testcase, written by the shim */
    uint32_t seq;               /* bumped after data/len are written */
    uint32_t len;
    uint32_t recording;         /* 1 while a testcase runs */
    /* consumption, written by the device */
    uint32_t seen_seq;          /* testcase the device is consuming */
    uint32_t pos;               /* bytes of it consumed so far */
    /* device runtime: the testcase's coverage window is over. The window
     * opens at the device's first fuzz-point read of the testcase (seen_seq)
     * and closes, in guest virtual time, WINDOW after the read that consumed
     * its last byte, or STARVE after the last read if the device stops
     * asking with bytes left. With -icount virtual time is a number of guest
     * instructions, so what the window contains does not depend on host
     * scheduling. done_seq: the testcase is finished, the shim may post the
     * next one: at the window's end, or in snapshot mode after a further
     * settle time (a crash the testcase caused is still attributed to it). */
    uint32_t done_seq;
    uint64_t last_take_us;      /* g_get_monotonic_time() of the last read */
    uint64_t takes;             /* fuzz-point reads that consumed input */
    /* statistics */
    uint64_t cov_blocks;        /* plugin: instrumented block executions recorded */
    uint64_t execs;             /* shim: testcases run */
    /* block tables (written by the manager, read by the plugin): the plugin
     * assigns block ids only at the guest addresses listed in the "allowed
     * blocks" file (static leaders of the in-scope modules, minus excluded
     * and unstable ones) and reloads that file whenever tables_gen changes */
    uint32_t phase;             /* VDEVGEN_PHASE_*: what the plugin records */
    uint32_t tables_gen;
    uint32_t blocks_loaded;     /* plugin: entries in the loaded table */
    uint32_t afl_map_used;      /* plugin: bytes of the AFL map it writes */
    /* shim: the last 32 testcases, newest in bit 0: 1 = the device did not
     * read it / no counted block ran (the manager restarts a VM whose
     * driver went dead) */
    uint32_t idle_bits;
    uint32_t nocov_bits;
    /* snapshot mode (VDEVGEN_FUZZ_SNAPSHOT=1), written by the runtime */
    uint32_t snapshot;          /* 1 once the start state is taken */
    uint32_t crash_count;       /* guest crashes (reboot/shutdown), each restored */
    uint32_t crash_seq;         /* testcase that crashed */
    uint32_t restore_us;        /* duration of the last restore */
    uint32_t closed_seq;        /* coverage window closed (the plugin stops recording) */
    uint32_t _reserved;
    uint8_t  data[VDEVGEN_CTL_MAX_INPUT];
} VdevgenFuzzCtl;

#define VDEVGEN_CTL_DATA_OFFSET 128
_Static_assert(offsetof(VdevgenFuzzCtl, last_take_us) == 48, "ctl layout");
_Static_assert(offsetof(VdevgenFuzzCtl, execs) == 72, "ctl layout");
_Static_assert(offsetof(VdevgenFuzzCtl, phase) == 80, "ctl layout");
_Static_assert(offsetof(VdevgenFuzzCtl, data) == VDEVGEN_CTL_DATA_OFFSET, "ctl layout");

#define VDEVGEN_CTL_LOAD(p)     __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define VDEVGEN_CTL_STORE(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)

#endif
