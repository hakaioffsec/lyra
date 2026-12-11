/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Optimized C producer for VM funnel-shift, min/max, and abs intrinsics.
 * Compiled with Clang -O2 -std=c11 without optnone, noinline, or volatile. */
#include <stdint.h>

static inline uint64_t rotl64(uint64_t v, unsigned k) {
    k &= 63u;
    return k == 0u ? v : ((v << k) | (v >> (64u - k)));
}

static inline uint32_t rotr32(uint32_t v, unsigned k) {
    k &= 31u;
    return k == 0u ? v : ((v >> k) | (v << (32u - k)));
}

uint64_t vm_si_c_rotate(uint64_t x, uint64_t y, uint32_t k) {
    uint64_t r1 = rotl64(x ^ y, k);
    uint32_t r2 = rotr32((uint32_t)r1, k + 5u);
    uint64_t r3 = rotl64(r1 + (uint64_t)r2, 17u);
    return (r3 ^ y) + (uint64_t)r2;
}

uint64_t vm_si_c_minmax(int64_t a, int64_t b, uint64_t u, uint64_t v) {
    int64_t slo = a < b ? a : b;
    int64_t shi = a > b ? a : b;
    uint64_t ulo = u < v ? u : v;
    uint64_t uhi = u > v ? u : v;
    return ((uint64_t)slo ^ (uint64_t)shi) + (ulo ^ uhi);
}

int64_t vm_si_c_abs(int64_t x, int32_t y) {
    int64_t ax = x < 0 ? -x : x;
    int32_t ay = y < 0 ? -y : y;
    uint64_t mix = (uint64_t)ax ^ ((uint64_t)(uint32_t)ay << 16);
    return (int64_t)(mix + 37u);
}

uint64_t vm_si_c_timed(uint64_t x, uint64_t y, uint32_t rounds) {
    uint64_t acc = rotl64(x + y, 11u);
    for (uint32_t i = 0; i < rounds; ++i) {
        uint64_t r = rotl64(acc ^ y, 7u);
        uint64_t lo = r < acc ? r : acc;
        uint64_t hi = r > x ? r : x;
        int64_t signed_lo = (int64_t)lo;
        uint64_t mag = signed_lo < 0 ? (uint64_t)(0u - (uint64_t)signed_lo) : (uint64_t)signed_lo;
        acc = (hi ^ mag) + 19u;
        if ((acc & 0xfffu) == 0x5a5u)
            break;
    }
    return acc;
}
