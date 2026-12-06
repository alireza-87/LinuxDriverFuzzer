/*
 * vdevgen snapshot <-> fuzz runtime (internal). See vdevgen-snap.c.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_VDEVGEN_SNAP_H
#define HW_VDEVGEN_SNAP_H

#include "hw/vdevgen/fuzz-ctl.h"

/* snapshot.c */
void vdev_snap_init(VdevgenFuzzCtl *ctl);
bool vdev_snap_armed(uint32_t seq);          /* testcase may be consumed */
void vdev_snap_first_read(void);             /* diagnostics */
/* the coverage window closed: false = not in snapshot mode (the caller marks
 * the testcase done); true = done after the settle time, then the VM pauses */
bool vdev_snap_window_closed(uint32_t seq);

/* vdevgen-fuzz.c */
void vdev_fuzz_snapshot_restored(void);      /* drop runtime timers of the old testcase */

#endif
