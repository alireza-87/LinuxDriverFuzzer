/*
 * vdevgen fuzz-source API.
 *
 * Every value that flows from the (virtual) hardware to the driver — MMIO/PIO
 * register reads, DMA buffers written into guest memory, config-space reads,
 * bus transfer payloads — must pass through one of these calls. Each call site
 * is a named *injection point*.
 *
 *  - Normal mode (no VDEVGEN_FUZZ_INPUT): the call returns the realistic
 *    default the device model computed, so behaviour is unchanged.
 *  - Fuzz mode: bytes come from the fuzzer input instead.
 *      VDEVGEN_FUZZ_MODE=payload  only PAYLOAD points are fuzzed (default)
 *      VDEVGEN_FUZZ_MODE=all      PAYLOAD and STRUCT points are fuzzed
 *                                 (fully hostile device)
 *    When the input is exhausted the default is returned.
 *  - VDEVGEN_FUZZ_TRACE=<file>: at exit, writes one line per point that was
 *    hit: "<point> <kind> <hits> <bytes>", plus "__input__ meta <consumed>
 *    <length>" for the fuzzer input. Used to verify the data path.
 *  - VDEVGEN_FUZZ_SHM=<file>: AFL campaign; each testcase is read from the
 *    shared control block (fuzz-ctl.h) instead of a file.
 *  - VDEVGEN_FUZZ_RECORD=<file> (normal mode): writes, in order, the bytes the
 *    active points return; replayed as fuzz input they reproduce the normal
 *    behaviour, so they are the campaign's seeds.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_VDEVGEN_FUZZ_H
#define HW_VDEVGEN_FUZZ_H

typedef enum VDevFuzzKind {
    /* data content: packet bytes, samples, events, read buffers */
    VDEV_FUZZ_PAYLOAD = 0,
    /* protocol state: status/ready bits, lengths, ring ownership flags,
     * identification registers */
    VDEV_FUZZ_STRUCT = 1,
} VDevFuzzKind;

/* Value of a register/field of `size` bytes (1, 2, 4 or 8). */
uint64_t vdev_fuzz_val(const char *point, VDevFuzzKind kind,
                       uint64_t dflt, unsigned size);

/* Buffer of `len` bytes, already filled with the realistic content; in fuzz
 * mode it is overwritten in place. */
void vdev_fuzz_buf(const char *point, VDevFuzzKind kind, void *buf, size_t len);

/* Shorthands */
#define VDEV_FUZZ_REG(point, dflt, size) \
    vdev_fuzz_val((point), VDEV_FUZZ_STRUCT, (dflt), (size))
#define VDEV_FUZZ_DATA(point, dflt, size) \
    vdev_fuzz_val((point), VDEV_FUZZ_PAYLOAD, (dflt), (size))

/*
 * Snapshot support (AFL campaigns, hw/vdevgen/vdevgen-snap.c). Every testcase
 * starts from the same VM state; QEMU's own device state covers the CPU and
 * the platform, but a generated device has no VMState of its own. These
 * wrappers let the runtime find the generated device's QOM type and its
 * timers without any code in the device: its own fields (the part of the
 * instance after the bus parent), its timers' deadlines and, for PCI, its
 * config space and MSI-X state are saved and restored with the snapshot.
 * Device sources include this header after qom/object.h and qemu/timer.h
 * (it includes them itself), so the macros only rename their calls.
 */
#include "qom/object.h"
#include "qemu/timer.h"

Type vdev_snap_type_register(const TypeInfo *info);
void vdev_snap_type_register_array(const TypeInfo *infos, int nr_infos);
QEMUTimer *vdev_snap_timer_new(QEMUClockType type, int scale,
                               QEMUTimerCB *cb, void *opaque);
void vdev_snap_timer_init(QEMUTimer *ts, QEMUClockType type, int scale,
                          QEMUTimerCB *cb, void *opaque);

#ifndef VDEVGEN_NO_WRAP
#define type_register_static(info) vdev_snap_type_register(info)
#define type_register_static_array(infos, n) vdev_snap_type_register_array((infos), (n))
#define timer_new_ns(type, cb, opaque) vdev_snap_timer_new((type), SCALE_NS, (cb), (opaque))
#define timer_new_us(type, cb, opaque) vdev_snap_timer_new((type), SCALE_US, (cb), (opaque))
#define timer_new_ms(type, cb, opaque) vdev_snap_timer_new((type), SCALE_MS, (cb), (opaque))
#define timer_init_ns(ts, type, cb, opaque) vdev_snap_timer_init((ts), (type), SCALE_NS, (cb), (opaque))
#define timer_init_us(ts, type, cb, opaque) vdev_snap_timer_init((ts), (type), SCALE_US, (cb), (opaque))
#define timer_init_ms(ts, type, cb, opaque) vdev_snap_timer_init((ts), (type), SCALE_MS, (cb), (opaque))
#endif

#endif
