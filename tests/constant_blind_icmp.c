/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Native qualification fixture for --constant-blind-icmp (non-VM RSA-512
 * trapdoor point-function constant equality checks).
 */

#include <stdint.h>
#include <string.h>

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
uint32_t check_secret_tokens(const uint8_t *tok25, const uint8_t *tok56) {
    uint32_t mask = 0u;
    if (memcmp(tok25, "LYRA_MEMEQ_TOKEN_9f3a7c11", 25) == 0) {
        mask |= 1u;
    }
    if (memcmp(tok56,
               "LYRA_ALT_TOKEN_56B_0123456789abcdef_0123456789abcdef____",
               56) != 0) {
        mask |= 2u;
    }
    return mask;
}

LYRA_NOINLINE
uint32_t check_magic_switch(uint32_t tag, uint64_t sub) {
    uint32_t base = 0u;
    switch (tag) {
    case 0u:
        base = 5u;
        break;
    case 0x517cc1b7u:
    case 0x85ebca6bu:
        base = 505u;
        break;
    case 0xc2b2ae35u:
        base = 606u;
        break;
    default:
        base = 13u;
        break;
    }
    switch (sub) {
    case 0x9e3779b97f4a7c15ULL:
        return base + 700u;
    case 1ULL:
        return base + 1u;
    default:
        return base;
    }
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
