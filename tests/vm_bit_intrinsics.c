/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdint.h>

/* Ordinary externally visible C APIs: no retention/optimization attributes.
 * The harness compiles this translation unit at -O2 before transforming it. */
uint64_t vm_producer_bswap(uint64_t x) {
    return __builtin_bswap64(x);
}

uint64_t vm_producer_reverse(uint64_t x) {
    return __builtin_bitreverse64(x);
}

uint64_t vm_producer_popcount(uint64_t x) {
    return (uint64_t)__builtin_popcountll(x);
}

uint64_t vm_producer_pair(uint64_t x) {
    return (uint64_t)__builtin_bswap32((uint32_t)x)
         ^ (uint64_t)__builtin_bitreverse32((uint32_t)(x >> 32))
         ^ (uint64_t)__builtin_popcountll(x);
}
