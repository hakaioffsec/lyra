/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Core TU for Held-Out Suite v5 ("multitu"): owns the 16-word lookup table
 * MTU_TBL, cross-TU lane mixer mtu_derive_lane, and hot cipher loop
 * mtu_cipher_round. Compiled separately from multitu_auth.c so both native
 * multi-TU boundaries and full-LTO cross-TU IPO are exercised.
 */

#include "multitu.h"

static const uint32_t MTU_TBL[16] = {
    0xd3194a2bu, 0x6f8e21c4u, 0x91a7c503u, 0x2b5d8e61u,
    0xe4c20f97u, 0x5836b7d1u, 0x0c94f1e8u, 0xb7613845u,
    0x4a0d93f2u, 0x83e56c19u, 0xf270b4a6u, 0x19c84d7bu,
    0x7e41a28du, 0xa529f60cu, 0x36b0d85eu, 0xc8f7143au
};

static inline uint32_t mtu_rotl32(uint32_t v, unsigned r) {
    return (v << r) | (v >> (32u - r));
}

LYRA_NOINLINE
static uint32_t mtu_core_mix_a(uint32_t x, uint32_t k) {
    uint32_t a = (x ^ 0x6d4b29a5u) + (k * 0x27b35d11u);
    uint32_t b = (a >> 12) ^ (a << 9);
    return (b + 0xc1934f67u) ^ k;
}

LYRA_NOINLINE
static uint32_t mtu_core_mix_b(uint32_t x, uint32_t k) {
    uint32_t a = (x ^ 0xa3c917e1u) + (k * 0x518d7e4bu);
    uint32_t b = (a >> 10) ^ (a << 11);
    return (b + 0x4e72a81du) ^ k;
}

LYRA_NOINLINE
uint32_t mtu_table_mix(uint32_t idx, uint32_t mask) {
    uint32_t k = MTU_TBL[idx & 15u];
    return mtu_rotl32(k ^ mask, 5u) + (k * 0x1b7c35a9u);
}

LYRA_NOINLINE
uint32_t mtu_derive_lane(uint32_t a, uint32_t b, uint32_t round) {
    uint32_t k0 = MTU_TBL[(a ^ round) & 15u];
    uint32_t k1 = MTU_TBL[((b >> 5) + round * 5u) & 15u];
    uint32_t mix = mtu_rotl32(a ^ k0, 7u) + (b * 0x3a61d28bu);
    if ((mix & 1u) != 0u) {
        return (b ^ mix) + (k1 ^ 0x7c491b35u);
    }
    return (b + mix) ^ (k1 + 0x93e24a17u);
}

LYRA_NOINLINE
uint32_t mtu_cipher_round(uint32_t seed, uint32_t mode, uint32_t count) {
    uint32_t acc = seed ^ MTU_TBL[9];
    uint32_t salt = 0x5d81e429u ^ (mode * 0x3a61d28bu);
    uint32_t out = acc;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t idx = (out ^ i) & 15u;
        uint32_t k = MTU_TBL[idx];
        switch ((mode + i) & 3u) {
            case 0:
                out = mtu_core_mix_a(out + k, salt ^ i);
                break;
            case 1:
                out = mtu_core_mix_b(out ^ k, acc + i);
                break;
            case 2:
                if ((out & 1u) != 0u) {
                    uint32_t t0 = (out ^ 0x518d7e4bu) + k;
                    uint32_t t1 = (t0 ^ (t0 >> 13)) * 0x6d4b29a5u;
                    out = (t1 + MTU_TBL[(idx + 5u) & 15u]) ^ (t0 << 4);
                } else {
                    out = mtu_table_mix(idx + 2u, out) ^ (salt + i);
                }
                break;
            default: {
                uint32_t mixed = mtu_rotl32(out ^ k, 9u) + MTU_TBL[(idx + 11u) & 15u];
                out = mtu_core_mix_a(mixed, acc ^ i) ^ mtu_core_mix_b(salt + i, k);
                break;
            }
        }
        acc ^= out;
    }
    if ((acc & 1u) != 0u) {
        uint32_t f = (acc ^ MTU_TBL[13]) * 0x27b35d11u;
        acc = (f ^ (f >> 14)) + salt;
    }
    return acc ^ MTU_TBL[14];
}
