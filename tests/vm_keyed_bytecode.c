// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdint.h>

uint64_t vm_keyed_dispatch(uint64_t x, uint64_t y, uint32_t mode) {
    uint64_t a = (x ^ 0x9E3779B97F4A7C15ULL) + y;
    uint64_t b = a * 0xBF58476D1CE4E5B9ULL;
    switch (mode & 3U) {
    case 0:
        return (b ^ 0x94D049BB133111EBULL) + 0x13579BDFU;
    case 1:
        return (b + 0x2468ACE0U) ^ (x >> 3);
    case 2:
        return (b - 0xDEADBEEFULL) ^ (y << 2);
    default:
        return b ^ 0xFEEDFACECAFEBABEULL;
    }
}

uint32_t vm_keyed_loop(const uint32_t *buf, uint32_t len, uint32_t seed) {
    uint32_t acc = seed ^ 0x85EBCA6BU;
#pragma clang loop vectorize(disable) unroll(disable)
    for (uint32_t i = 0; i < len; ++i) {
        uint32_t v = buf[i] + 0xC2B2AE35U;
        acc = ((acc << 5) | (acc >> 27)) ^ v;
        acc *= 0x27D4EB2DU;
    }
    return acc ^ 0x165667B1U;
}
