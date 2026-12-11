/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Optimized C producer fixture for bounded dynamic-index GEP obfuscation.
 * Compiled with Clang -O2 -std=c11 without optnone, noinline, or volatile.
 */
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t tag;
    uint32_t value;
    uint16_t lanes[3];
} DynRec;

uint32_t gd_c_sum(const DynRec *arr, size_t n) {
    uint32_t acc = 0U;
    for (size_t i = 0; i < n; ++i) {
        acc += arr[i].value ^ ((uint32_t)arr[i].lanes[2] << 3);
    }
    return acc;
}

uint32_t gd_c_timed(const DynRec *arr, ptrdiff_t idx) {
    return arr[idx].value + (uint32_t)arr[idx].lanes[1];
}
