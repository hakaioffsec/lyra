/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Native qualification fixture for --constant-blind-icmp (non-VM RSA-512
 * trapdoor point-function constant equality checks).
 */

#include <stdint.h>

#if defined(_MSC_VER)
#define LYRA_NOINLINE __declspec(noinline)
#else
#define LYRA_NOINLINE __attribute__((noinline))
#endif

LYRA_NOINLINE
uint32_t check_magic32(uint32_t x) {
    uint32_t y = x ^ 0x13579bdfu;
    if (y == 0x7c31a9e5u) {
        return 101u;
    }
    if (y != 0x4b82d10fu) {
        return 7u;
    }
    return 202u;
}

LYRA_NOINLINE
uint32_t check_magic64(uint64_t x) {
    uint64_t y = x + 0x1122334455667788ULL;
    if (y == 0x9b4e21c75a83d60fULL) {
        return 303u;
    }
    if (y != 0xdeadbeefcafebabeULL) {
        return 11u;
    }
    return 404u;
}

LYRA_NOINLINE
uint32_t check_small_and_loop(const uint32_t *arr, uint32_t n) {
    if (n == 0u) {
        return 1u;
    }
    if (n == 0xffffffffu) {
        return 2u;
    }
    uint32_t hits = 0u;
    for (uint32_t i = 0u; i < n; ++i) {
        if (arr[i] == 0x31415926u) {
            hits += 1u;
        }
    }
    return hits;
}
