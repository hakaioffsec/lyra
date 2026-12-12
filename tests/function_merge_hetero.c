// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdint.h>

__attribute__((noinline))
static uint32_t fmh_one(uint32_t x, uint32_t *slot) {
    uint32_t cur = *slot;
    uint32_t next = (cur ^ x) + 0x1357u;
    *slot = next;
    return next;
}

__attribute__((noinline))
static uint32_t fmh_two(uint64_t k, uint32_t a, uint32_t b) {
    uint32_t lo = (uint32_t)(k ^ (k >> 32));
    return (lo + a * 3u) ^ (b + 19u);
}

__attribute__((noinline))
static void fmh_bump(uint32_t *slot, double scale) {
    int32_t delta = (int32_t)scale;
    *slot = (*slot) + (uint32_t)delta;
}

__attribute__((noinline))
static uint64_t fmh_fold(uint64_t v) {
    return (v * 0x9E3779B97F4A7C15ULL) ^ (v >> 17);
}

uint64_t fmh_entry(uint32_t a, uint32_t b, uint64_t k, double scale) {
    uint32_t slot = a ^ 0x5A5Au;
    uint32_t r1 = fmh_one(a + 7u, &slot);
    uint32_t r2 = fmh_two(k, r1, b);
    fmh_bump(&slot, scale);
    uint64_t combined = ((uint64_t)r2 << 32) | (uint64_t)slot;
    return fmh_fold(combined);
}
