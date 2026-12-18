/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Auth / dispatch TU for Held-Out Suite v5 ("multitu"): compiled separately
 * from multitu_core.c and invokes cross-TU helpers mtu_table_mix and
 * mtu_derive_lane. Tests cross-TU boundary preservation and post-LTO IPO.
 */

#include "multitu.h"

#include <string.h>

static const char MTU_AUTH_TOKEN[] = "LYRA_MULTITU_v5_6a9c2e84b1d7";

static inline uint32_t mtu_auth_rotl32(uint32_t v, unsigned r) {
    return (v << r) | (v >> (32u - r));
}

/* Sparse high-entropy 64-bit + 32-bit nested switch dispatch.
 * All non-target paths clear bit 31; only (cmd=0x7b4e91c2308f5a6dULL,
 * sub=0x2e85c419u) returns 0xd93a7e51u. */
LYRA_NOINLINE
uint32_t mtu_dispatch_cmd(uint64_t cmd, uint32_t sub) {
    switch (cmd) {
        case 0x7b4e91c2308f5a6dULL:
            switch (sub) {
                case 0x2e85c419u:
                    return 0xd93a7e51u;
                case 0x51a73d82u:
                    return (mtu_table_mix(3u, sub) ^ 0x419c2e7bu) & 0x7fffffffu;
                case 0x8c24f065u:
                    return (mtu_table_mix(7u, sub) + 0x29b814a3u) & 0x7fffffffu;
                default:
                    return (mtu_table_mix(1u, sub) * 0x6d4b29a5u) & 0x7fffffffu;
            }
        case 0x19c6a48e5d20b731ULL:
            return ((mtu_table_mix(4u, sub) + 0x35e18c2du) ^ (sub >> 7)) & 0x7fffffffu;
        case 0xd4027b9f8a61e3c5ULL:
            return (((sub ^ mtu_table_mix(8u, sub)) * 0x27b35d11u) ^ 0x61a4927du) & 0x7fffffffu;
        case 0x4e815c3ab9720f69ULL:
            return ((mtu_table_mix(12u, sub) * 0x518d7e4bu) + 0x18c3e751u) & 0x7fffffffu;
        default: {
            uint32_t folded = (uint32_t)(cmd ^ (cmd >> 32));
            return (mtu_table_mix(0u, folded ^ sub) + 0x13579bdfu) & 0x7fffffffu;
        }
    }
}

/* 28-byte constant auth token check. Returns an odd value iff buf[0..28]
 * matches MTU_AUTH_TOKEN exactly, and an even value otherwise. */
LYRA_NOINLINE
uint32_t mtu_verify_token(const uint8_t *buf, uint32_t salt) {
    uint32_t acc = salt ^ mtu_table_mix(5u, salt);
    if (memcmp(buf, MTU_AUTH_TOKEN, 28) == 0) {
        uint32_t m = (acc ^ 0x7c491b35u) * 0x518d7e4bu;
        return ((m ^ (m >> 11)) + mtu_table_mix(10u, salt)) | 1u;
    }
    uint32_t f = (acc + (uint32_t)buf[0]) * 0x4e72a81du;
    return (f ^ (f >> 9) ^ mtu_table_mix(15u, salt)) & ~1u;
}

/* Cross-TU dynamic runtime-computed 64-bit equality handshake: calls
 * mtu_derive_lane in multitu_core.c across 4 rounds before comparing. */
LYRA_NOINLINE
uint32_t mtu_dynamic_handshake(uint64_t nonce, uint64_t response) {
    uint32_t a = (uint32_t)(nonce & 0xffffffffu) ^ mtu_table_mix(2u, 0x1f2e3d4cu);
    uint32_t b = (uint32_t)(nonce >> 32) ^ mtu_table_mix(11u, 0x5a6b7c8du);
    for (uint32_t r = 0; r < 4u; ++r) {
        uint32_t nb = mtu_derive_lane(a, b, r);
        uint32_t tmp = a;
        a = nb ^ mtu_auth_rotl32(b, 11u);
        b = tmp + mtu_auth_rotl32(nb ^ r, 13u);
    }
    uint64_t expected = ((uint64_t)b << 32) | (uint64_t)a;
    return response == expected ? 1u : 0u;
}
