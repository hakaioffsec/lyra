/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Optimized C producer fixture for bounded nonlinear polynomial MBA.
 * Compiled with Clang -O2 -std=c11 without optnone or volatile.
 */
#include <stdint.h>

uint32_t nl_c_mix32(uint32_t x, uint32_t y) {
    uint32_t a = x + y;
    uint32_t b = a - y;
    uint32_t c = b ^ x;
    uint32_t d = (c & y) | a;
    return d ^ (x + (y & 0x0f0f0f0fu));
}

uint64_t nl_c_mix64(uint64_t x, uint64_t y) {
    uint64_t a = x + y;
    uint64_t b = a ^ y;
    uint64_t c = b - x;
    uint64_t d = (c | a) & b;
    return d + (a ^ c);
}

uint64_t nl_c_timed(uint64_t x, uint64_t y) {
    uint64_t a = x + y;
    uint64_t b = a ^ y;
    uint64_t c = b - x;
    return (c | a) ^ (b + x);
}
