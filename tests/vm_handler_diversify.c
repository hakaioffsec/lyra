/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Optimized C producer for VM handler diversification. Compiled with Clang -O2
 * without optnone, noinline, or volatile so real frontend noundef parameters
 * and arithmetic operations drive handler diversification. */
#include <stdint.h>

uint64_t vm_c_mix(uint64_t x, uint64_t y) {
    uint64_t a = x + y;
    uint64_t b = a ^ (x + 17u);
    uint64_t c = (b - y) | (x & 0xff00ff00ff00ff00ULL);
    uint64_t d = (c + a) ^ (b & y);
    return (d - x) + (c ^ 0x9e3779b97f4a7c15ULL);
}

uint32_t vm_c_variants(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t a = (x + y) ^ z;
    uint32_t b = (a + x) ^ (y + 23u);
    uint32_t c = (b + z) - (a & x);
    uint32_t d = (c + y) | (b ^ 0x5a5a5a5au);
    return (d + a) - (c ^ z);
}

uint32_t vm_c_branch(uint32_t x, uint32_t y) {
    uint32_t a = (x ^ y) + 19u;
    uint32_t b = (a & 0x0f0f0f0fu) | (x & 0xf0f0f0f0u);
    if ((b & 1u) != 0u) {
        return (b + y) ^ (a - x);
    }
    return (b - y) + (a ^ x);
}

uint64_t vm_c_timed(uint64_t x, uint64_t y, uint32_t rounds) {
    uint64_t acc = (x + y) ^ (x - 31u);
    uint64_t mask = (x & y) | 0x55aa55aa55aa55aaULL;
    for (uint32_t i = 0; i < rounds; ++i) {
        acc = (acc + mask) ^ (acc - y);
        mask = (mask ^ x) + 7u;
        if ((acc & 0xfffu) == 0x5a5u)
            break;
    }
    return (acc ^ mask) + (x & 0xffffULL);
}
