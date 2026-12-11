/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Optimized C producer fixture for bounded selective function merging.
 * Compiled with Clang -O2 -std=c11 without optnone, noinline, or volatile.
 * Three independent non-tail self-recursive static helpers naturally survive
 * -O2 inlining with identical internal fastcc signatures.
 */
#include <stdint.h>

static uint64_t fm_c_rec_a(uint64_t x, uint64_t n) {
    if (n == 0) {
        return (x * 1315423911ULL) ^ 0x55aa55aa55aa55aaULL;
    }
    uint64_t l = fm_c_rec_a(x ^ (n * 2654435761ULL), n - 1);
    uint64_t r = fm_c_rec_a(x + 0x9e3779b97f4a7c15ULL, n - 1);
    return ((l << 5) | (l >> 59)) ^ (r + x);
}

static uint64_t fm_c_rec_b(uint64_t x, uint64_t n) {
    if (n == 0) {
        return (x ^ 0x123456789abcdefULL) + 40503ULL;
    }
    uint64_t l = fm_c_rec_b(x + (n * 40503ULL), n - 1);
    uint64_t r = fm_c_rec_b(x ^ 0x7f4a7c159e3779b9ULL, n - 1);
    return ((r >> 9) | (r << 55)) + (l ^ x);
}

static uint64_t fm_c_rec_c(uint64_t x, uint64_t n) {
    if (n == 0) {
        return (x - 0x0f0f0f0f0f0f0f0fULL) * 11400714819323198485ULL;
    }
    uint64_t l = fm_c_rec_c(x - (n * 65537ULL), n - 1);
    uint64_t r = fm_c_rec_c(x + 0x243f6a8885a308d3ULL, n - 1);
    return (l ^ r) + ((x << 3) | (x >> 61));
}

uint64_t fm_c_eval(uint64_t x, uint64_t y) {
    uint64_t n = (y & 1ULL) + 1ULL;
    uint64_t a = fm_c_rec_a(x, n);
    uint64_t b = fm_c_rec_b(a ^ y, n);
    uint64_t c = fm_c_rec_c(b + x, (x & 1ULL) + 1ULL);
    return a ^ b ^ c;
}

uint64_t fm_c_timed(uint64_t x, uint64_t y) {
    return fm_c_rec_a(x ^ y, 2ULL) ^ fm_c_rec_b(x + y, 2ULL);
}
