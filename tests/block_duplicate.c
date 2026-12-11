/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Optimized C producer fixture for bounded block duplication.
 * Compiled with Clang -O2 -std=c11 without optnone, noinline, or volatile.
 * Conditional pointer stores preserve multi-predecessor merge blocks through -O2.
 */
#include <stddef.h>
#include <stdint.h>

uint64_t bd_c_merge(uint64_t x, uint64_t y, uint64_t mode, uint64_t *slot) {
    uint64_t p;
    if ((mode & 1ULL) != 0ULL) {
        p = (x + 11ULL) ^ (y * 3ULL);
        if (slot != NULL) {
            *slot = p;
        }
    } else {
        p = (y ^ 29ULL) + (x * 5ULL);
        if (slot != NULL) {
            *slot = p ^ 1ULL;
        }
    }
    uint64_t a = p + x;
    uint64_t b = a ^ y;
    uint64_t c = (b * 7ULL) + (a >> 3);
    uint64_t d = (c ^ 0x55aauLL) + (p * 13ULL);
    return d ^ (b << 1);
}

uint64_t bd_c_timed(uint64_t x, uint64_t y, uint64_t *sink) {
    uint64_t m;
    if ((x & 1ULL) != 0ULL) {
        m = (x + 31ULL) ^ y;
        *sink = m;
    } else {
        m = (y - 19ULL) + (x ^ 7ULL);
        if ((y & 1ULL) != 0ULL) {
            *sink = m ^ 3ULL;
        }
    }
    uint64_t r0 = m + x;
    uint64_t r1 = r0 ^ y;
    uint64_t r2 = (r1 * 5ULL) + (r0 >> 2);
    uint64_t r3 = (r2 ^ 77ULL) + (m * 3ULL);
    return r3 ^ (r1 << 1);
}
