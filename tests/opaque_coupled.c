// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdint.h>

__attribute__((noinline))
uint64_t oc_branch_mix(uint64_t a, uint32_t b, uint32_t mode) {
    uint64_t acc = a ^ ((uint64_t)b * 0x9E3779B1ULL);
    if ((mode & 1u) != 0u) {
        acc = (acc * 3ULL) ^ 0x123456789ABCDEF0ULL;
    } else {
        acc = (acc + 0x55AA33CCULL) ^ ((uint64_t)b << 5);
    }
    if ((a & 3ULL) == 1ULL) {
        acc += (uint64_t)b * 7ULL;
    } else if ((a & 3ULL) == 2ULL) {
        acc ^= ((uint64_t)b + 19ULL) * 13ULL;
    } else {
        acc -= (uint64_t)(b ^ 0xA5A5u);
    }
    if ((mode & 2u) != 0u) {
        acc = (acc >> 3) ^ (acc << 7);
    }
    return acc;
}

__attribute__((noinline))
int32_t oc_loop_score(const uint32_t *buf, uint32_t len, uint32_t salt) {
    int32_t total = (int32_t)(salt ^ 0x13572468u);
#pragma clang loop vectorize(disable) unroll(disable)
    for (uint32_t i = 0; i < len; ++i) {
        uint32_t v = buf[i] ^ salt;
        if ((v & 1u) != 0u) {
            total += (int32_t)(v * 3u + 1u);
        } else {
            total -= (int32_t)((v >> 1) ^ 0x2468u);
        }
        if (total < 0) {
            total ^= 0x00FF00FF;
        }
    }
    return total;
}
