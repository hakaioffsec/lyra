// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdint.h>

__attribute__((noinline))
static uint64_t ae_step(uint64_t x, uint32_t y) {
    uint64_t z = (x ^ 0x1122334455667788ULL) + (uint64_t)y * 131ULL;
    return ((z << 7) | (z >> 57)) ^ 0x9E3779B97F4A7C15ULL;
}

__attribute__((noinline))
static uint32_t ae_rec(uint32_t n, uint32_t acc) {
    if (n == 0U)
        return acc ^ 0x5A5A1234U;
    return ae_rec(n - 1U, acc * 33U + n);
}

__attribute__((noinline))
static uint32_t ae_indirect_target(uint32_t v) {
    return (v + 7U) ^ 0x33U;
}

uint32_t (*ae_get_callback(void))(uint32_t) {
    return ae_indirect_target;
}

uint64_t ae_entry(uint64_t x, uint32_t y, uint32_t n) {
    uint64_t a = ae_step(x, y);
    uint64_t b = ae_step(a, y + 5U);
    uint32_t r = ae_rec(n & 7U, y);
    uint32_t c = ae_indirect_target(r);
    return b ^ ((uint64_t)r << 32) ^ (uint64_t)c;
}
