/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Optimized C producer fixture for --indirect-global --indirect-global-extended.
 * Compiled with Clang -O2 -std=c11 without optnone, noinline, or volatile.
 * Side-effecting calls in each branch force a genuine `phi ptr` choosing between
 * local static globals in -O2 IR.
 */
#include <stdint.h>

extern void ige_touch(int32_t tag);

static uint64_t ige_c_a = 111u;
static uint64_t ige_c_b[4] = {200u, 210u, 220u, 230u};

uint64_t ige_c_phi_read(int32_t choice) {
    uint64_t *p;
    if (choice == 0) {
        ige_touch(1);
        p = &ige_c_a;
    } else if (choice == 1) {
        ige_touch(2);
        p = &ige_c_b[2];
    } else {
        ige_touch(3);
        p = &ige_c_b[3];
    }
    return *p;
}

uint64_t ige_c_mutate(uint64_t delta) {
    uint64_t old = ige_c_a;
    ige_c_a = old + delta;
    uint64_t seen = ige_c_a;
    ige_c_a = old;
    return seen;
}
