/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Optimized C producer fixture for bounded multi-block acyclic outlining.
 * Compiled with Clang -O2 -std=c11 without optnone, noinline, or volatile.
 * Conditional pointer stores preserve genuine non-entry multi-block diamonds
 * through -O2 without suppressing optimization.
 */
#include <stddef.h>
#include <stdint.h>

uint64_t or_c_diamond(uint64_t x, uint64_t y, uint64_t mode, uint64_t *slot) {
    if (slot == NULL) {
        return x ^ y;
    }
    uint64_t h = ((x + 1ULL) ^ 17ULL) + y;
    uint64_t out;
    if ((mode & 1ULL) != 0ULL) {
        uint64_t a = ((h * 3ULL) ^ 91ULL) + x;
        *slot = a;
        out = a + 11ULL;
    } else {
        uint64_t b = ((h * 5ULL) - 29ULL) ^ y;
        if ((mode & 2ULL) != 0ULL) {
            *slot = b ^ 1ULL;
        }
        out = b + 17ULL;
    }
    return out ^ 7ULL;
}

uint64_t or_c_timed(uint64_t x, uint64_t y, uint64_t *sink) {
    if (sink == NULL) {
        return x + y;
    }
    uint64_t h = (x ^ 31ULL) + y;
    uint64_t acc;
    if ((x & 1ULL) != 0ULL) {
        uint64_t a = ((h * 7ULL) ^ y) + 19ULL;
        *sink = a;
        acc = a ^ 3ULL;
    } else {
        uint64_t b = ((h * 13ULL) - x) ^ 41ULL;
        if ((y & 1ULL) != 0ULL) {
            *sink = b;
        }
        acc = b + 9ULL;
    }
    return acc + 5ULL;
}
