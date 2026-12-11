/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Optimized C producer fixture for --shuffle-blocks --shuffle-layout.
 * Compiled with Clang -O2 -std=c11 without optnone, noinline, or volatile.
 */
#include <stdint.h>

extern uint32_t sl_ext_mix(uint32_t v);

uint32_t sl_c_dag_one(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t a = (x + 17u) ^ (z * 13u);
    uint32_t b = (y ^ 29u) + (x - y);
    uint32_t c = (z << 3) - (y & 4095u);
    uint32_t d = (x | 85u) ^ (z >> 2);
    uint32_t p1 = a + b;
    uint32_t p2 = c ^ d;
    if ((int32_t)p1 > (int32_t)p2) {
        return sl_ext_mix(p1 * 3u) ^ p2;
    }
    return sl_ext_mix(p2 + 41u) - p1;
}

uint32_t sl_c_dag_two(uint32_t a, uint32_t b) {
    return ((a + 7u) ^ (a * 5u)) + ((b ^ 19u) + (b - 11u));
}

uint32_t sl_c_dag_three(uint32_t a, uint32_t b) {
    return ((a << 1) ^ (b >> 1)) - ((a | 15u) + (b & 255u));
}

uint32_t sl_c_dag_four(uint32_t a, uint32_t b) {
    return (a * 9u + (b + 31u)) ^ (a ^ b);
}

uint32_t sl_c_dag_five(uint32_t a, uint32_t b) {
    return (a - 23u) * (b ^ 61u) + (a & 1023u);
}
