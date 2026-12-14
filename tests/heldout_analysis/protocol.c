/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Held-out Suite v2 ("protocol") behavioral fixture for reproducible
 * analysis-impact evaluation. Exercises real-world surfaces beyond the
 * original default/coupled fixtures:
 *   - Two small exported utility functions placed first (testing VM
 *     prioritization under the MAX_FUNCTIONS=4 budget)
 *   - High-entropy 64-bit + 32-bit switch dispatch (testing VM SwitchCase
 *     hardening vs non-VM --constant-blind-icmp)
 *   - 28-byte memcmp auth token check (testing ExpandMemCmp OR-tree and
 *     memcmp RSA-512 protection across VM and non-VM profiles)
 *   - Dynamic runtime-computed 64-bit equality handshake (outside RSA-512
 *     constant-equality scope)
 *   - Non-standard high-entropy 16-word lookup table K_TBL (queried at
 *     non-zero index 7) inside a hot cipher-round loop with internal helpers
 *
 * Uses only public deterministic inputs and non-secret canary strings/tables.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(_MSC_VER)
#define LYRA_NOINLINE __declspec(noinline)
#else
#define LYRA_NOINLINE __attribute__((noinline))
#endif

/* Non-standard high-entropy 16-word table (not SHA-256 / standard crypto IVs). */
static const uint32_t K_TBL[16] = {
    0xc48d33feu, 0xa2c1a0c7u, 0xab985ba7u, 0x0da33da9u,
    0x415e0e99u, 0xecfd1ea8u, 0x1871b210u, 0x6311d060u,
    0x31decfa0u, 0x717223e5u, 0xf94a0c79u, 0xed3c65c7u,
    0xb4c47992u, 0x84370d9du, 0xf9e7086cu, 0x526899edu
};

/* 28-byte constant auth token (with NUL terminator for compatibility with both
 * --string-enc and --constant-blind-icmp). */
static const char PROTO_AUTH_TOKEN[] = "LYRA_PROTO_AUTH_v2_9f3a7c11e";

static inline uint32_t rotl32(uint32_t v, unsigned r) {
    return (v << r) | (v >> (32u - r));
}

/* Two small straight-line exported utility functions placed first in the TU.
 * Naive module-order VM selection wastes 2 of its 4 slots here. */
LYRA_NOINLINE
uint32_t proto_noise_pad_a(uint32_t x) {
    uint32_t t = (x ^ 0x3b71c295u) + rotl32(x, 5u);
    return t ^ 0x62a941d3u;
}

LYRA_NOINLINE
uint32_t proto_noise_pad_b(uint32_t x) {
    uint32_t t = (x * 0x5c19a473u) ^ (x >> 11);
    return t + 0x71e4b82du;
}

/* Internal leaf mixers for call-site / clone / merge / arg-encode coverage. */
LYRA_NOINLINE
static uint32_t proto_round_mix_a(uint32_t x, uint32_t k) {
    uint32_t a = (x ^ 0x9f80b493u) + (k * 0x0904dce9u);
    uint32_t b = (a >> 13) ^ (a << 7);
    return (b + 0xb821762fu) ^ k;
}

LYRA_NOINLINE
static uint32_t proto_round_mix_b(uint32_t x, uint32_t k) {
    uint32_t a = (x ^ 0x853bbe07u) + (k * 0x6cf88fadu);
    uint32_t b = (a >> 11) ^ (a << 9);
    return (b + 0x7ab9e537u) ^ k;
}

/* Sparse high-entropy 64-bit outer switch + 32-bit inner switch.
 * All non-target paths clear bit 31, so only (cmd=0x90c857eb575b5ed8ULL,
 * sub=0x14564358u) returns 0xa026a11fu. */
LYRA_NOINLINE
uint32_t proto_dispatch_tag(uint64_t cmd, uint32_t sub) {
    switch (cmd) {
        case 0x90c857eb575b5ed8ULL:
            switch (sub) {
                case 0x14564358u:
                    return 0xa026a11fu;
                case 0x64a20bb0u:
                    return (K_TBL[2] ^ 0x5183e2c7u) & 0x7fffffffu;
                case 0x2b302482u:
                    return (K_TBL[5] + 0x38d7a913u) & 0x7fffffffu;
                default:
                    return ((sub ^ K_TBL[1]) * 0x9f80b493u) & 0x7fffffffu;
            }
        case 0x0c3a0fcab68e3dcaULL:
            return (((sub ^ K_TBL[3]) + 0x41a7c5e9u) ^ (sub >> 9)) & 0x7fffffffu;
        case 0xec3ed4eccb179243ULL:
            return (((sub + K_TBL[6]) * 0x0904dce9u) ^ 0x74c2918bu) & 0x7fffffffu;
        case 0x142fb27ca6a91d59ULL:
            return (((sub ^ K_TBL[9]) * 0xb821762fu) + 0x19e5c4a3u) & 0x7fffffffu;
        default: {
            uint32_t folded = (uint32_t)(cmd ^ (cmd >> 32));
            return ((folded ^ sub) + K_TBL[0]) & 0x7fffffffu;
        }
    }
}

/* 28-byte constant auth token check. Returns an odd value iff buf[0..28]
 * matches PROTO_AUTH_TOKEN exactly, and an even value otherwise. */
LYRA_NOINLINE
uint32_t proto_verify_token(const uint8_t *buf, uint32_t salt) {
    uint32_t acc = salt ^ K_TBL[4];
    if (memcmp(buf, PROTO_AUTH_TOKEN, 28) == 0) {
        uint32_t m = (acc ^ 0x853bbe07u) * 0x6cf88fadu;
        return ((m ^ (m >> 13)) + K_TBL[11]) | 1u;
    }
    uint32_t f = (acc + (uint32_t)buf[0]) * 0x7ab9e537u;
    return (f ^ (f >> 11) ^ K_TBL[13]) & ~1u;
}

/* Dynamic runtime-computed 64-bit equality check: expected depends on nonce
 * and K_TBL through 4 data-dependent rounds, so RSA-512 constant-ICmp folding
 * cannot apply. Returns 1u iff response equals the unique value for nonce. */
LYRA_NOINLINE
uint32_t proto_dynamic_handshake(uint64_t nonce, uint64_t response) {
    uint32_t a = (uint32_t)(nonce & 0xffffffffu) ^ K_TBL[2];
    uint32_t b = (uint32_t)(nonce >> 32) ^ K_TBL[10];
    for (uint32_t r = 0; r < 4u; ++r) {
        uint32_t k0 = K_TBL[(a ^ r) & 15u];
        uint32_t k1 = K_TBL[((b >> 4) + r * 3u) & 15u];
        uint32_t mix = rotl32(a ^ k0, 9u) + (b * 0x1fa95393u);
        if ((mix & 1u) != 0u) {
            b = (b ^ mix) + (k1 ^ 0x90c69d61u);
        } else {
            b = (b + mix) ^ (k1 + 0x9f80b493u);
        }
        uint32_t tmp = a;
        a = b ^ (mix >> 11);
        b = tmp + rotl32(k1, 13u);
    }
    uint64_t expected = ((uint64_t)b << 32) | (uint64_t)a;
    return response == expected ? 1u : 0u;
}

/* Hot stateful cipher-round loop exercising K_TBL (including K_TBL[7]) and
 * small-case dispatch alongside the utility and internal mixer helpers. */
LYRA_NOINLINE
uint32_t proto_cipher_round(uint32_t seed, uint32_t mode, uint32_t count) {
    uint32_t acc = seed ^ K_TBL[7];
    uint32_t salt = 0x853bbe07u ^ (mode * 0x1fa95393u);
    uint32_t out = acc;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t idx = (out ^ i) & 15u;
        uint32_t k = K_TBL[idx];
        switch ((mode + i) & 3u) {
            case 0:
                out = proto_round_mix_a(out + k, salt ^ i);
                break;
            case 1:
                out = proto_round_mix_b(out ^ k, acc + i);
                break;
            case 2:
                if ((out & 1u) != 0u) {
                    uint32_t t0 = (out ^ 0x6cf88fadu) + k;
                    uint32_t t1 = (t0 ^ (t0 >> 11)) * 0x9f80b493u;
                    out = (t1 + K_TBL[(idx + 7u) & 15u]) ^ (t0 << 3);
                } else {
                    out = proto_noise_pad_a(out + k) ^ (salt ^ i);
                }
                break;
            default: {
                uint32_t mixed = rotl32(out ^ k, 7u) + K_TBL[(idx + 3u) & 15u];
                out = proto_round_mix_a(mixed, acc ^ i) ^ proto_noise_pad_b(salt + i);
                break;
            }
        }
        acc ^= out;
    }
    if ((acc & 1u) != 0u) {
        uint32_t f = (acc ^ K_TBL[14]) * 0x0904dce9u;
        acc = (f ^ (f >> 15)) + salt;
    }
    return acc ^ K_TBL[15];
}
