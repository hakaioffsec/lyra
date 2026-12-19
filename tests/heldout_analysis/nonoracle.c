/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Held-Out Suite v6 ("nonoracle"): realistic C11 witness with zero trivial
 * black-box API oracles for any secret table entry, token, switch key, or
 * dynamic handshake response.
 *
 * Every exported function mixes NONORACLE_TBL through at least 6 nonlinear
 * 4-lane ARX rounds (or a 4-round boolean-returning handshake), so recovering
 * NONORACLE_TBL[11] requires genuinely defeating array encoding, MBA, and VM
 * obfuscation rather than querying a 0-round or linear exported oracle.
 *
 * Uses only public deterministic inputs and non-secret canary strings/tables.
 */

#include <stdint.h>
#include <string.h>

#if defined(_MSC_VER)
#define LYRA_NOINLINE __declspec(noinline)
#else
#define LYRA_NOINLINE __attribute__((noinline))
#endif

static const uint32_t NONORACLE_TBL[16] = {
    0x9a3d5e71u, 0x2f84c1b9u, 0xe71b642du, 0x4c9e0a53u,
    0xb562f837u, 0x1d47a9c5u, 0x83e6127bu, 0x60a94d8fu,
    0xd47c3615u, 0x3b81e9a7u, 0xf1258c4bu, 0x76c4a3e9u,
    0x0e597b63u, 0xa8f324d1u, 0x52b690e7u, 0xc90e47a3u
};

static const char NONORACLE_AUTH_TOKEN[] = "LYRA_NONORACLE_v6_9d4a7c2e5f";

static inline uint32_t no_rotl32(uint32_t v, unsigned r) {
    return (v << r) | (v >> (32u - r));
}

LYRA_NOINLINE
static uint32_t no_mix_a(uint32_t x, uint32_t k) {
    uint32_t a = (x ^ 0x6d4b29a5u) + (k * 0x27b35d11u);
    uint32_t b = (a >> 11) ^ (a << 7);
    return (b + 0xc1934f67u) ^ k;
}

LYRA_NOINLINE
static uint32_t no_mix_b(uint32_t x, uint32_t k) {
    uint32_t a = (x ^ 0xa3c917e1u) + (k * 0x518d7e4bu);
    uint32_t b = (a >> 9) ^ (a << 13);
    return (b + 0x4e72a81du) ^ k;
}

/* 4-lane nonlinear ARX + data-dependent table sponge with mandatory >= 6
 * rounds so no black-box input can invert or isolate individual table words. */
LYRA_NOINLINE
static uint32_t no_sponge(uint32_t s0, uint32_t s1, uint32_t s2,
                          uint32_t rounds) {
    uint32_t n = rounds < 6u ? 6u : (rounds > 64u ? 64u : rounds);
    uint32_t a = s0 ^ NONORACLE_TBL[11];
    uint32_t b = s1 ^ NONORACLE_TBL[3];
    uint32_t c = s2 ^ NONORACLE_TBL[7];
    uint32_t d = (s0 + s1 + s2) ^ NONORACLE_TBL[14];
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t k0 = NONORACLE_TBL[(a ^ i) & 15u];
        uint32_t k1 = NONORACLE_TBL[((b >> 5) + i * 3u) & 15u];
        uint32_t m0 = no_rotl32(a ^ k0, 7u) + (b * 0x3a61d28bu);
        uint32_t m1 = no_rotl32(c + k1, 11u) ^ (d * 0x518d7e4bu);
        uint32_t na = no_mix_a(m0 ^ c, k1 ^ i);
        uint32_t nb = no_mix_b(m1 + a, k0 + (i * 0x1b7c35a9u));
        uint32_t nc = d ^ no_rotl32(na + k0, 5u);
        uint32_t nd = b + no_rotl32(nb ^ k1, 9u);
        a = na;
        b = nb;
        c = nc;
        d = nd;
    }
    return (a ^ b) + (c ^ d);
}

/* Sparse 64-bit + 32-bit nested command dispatch. All non-target paths clear
 * bit 31 and mix through no_sponge (no raw table oracle); only
 * (cmd=0x9c3f18a6d520e74bULL, sub=0x6b1d84e3u) returns 0xe74c9b23u. */
LYRA_NOINLINE
uint32_t nonoracle_dispatch_cmd(uint64_t cmd, uint32_t sub) {
    uint32_t lo = (uint32_t)(cmd & 0xffffffffu);
    uint32_t hi = (uint32_t)(cmd >> 32);
    switch (cmd) {
        case 0x9c3f18a6d520e74bULL:
            switch (sub) {
                case 0x6b1d84e3u:
                    return 0xe74c9b23u;
                case 0x42a95f17u:
                    return no_sponge(lo ^ 0x13579bdfu, hi, sub, 6u) & 0x7fffffffu;
                case 0x8e31c74du:
                    return no_sponge(lo, hi ^ 0x2468ace1u, sub, 6u) & 0x7fffffffu;
                default:
                    return no_sponge(lo ^ sub, hi + sub, 0x5a3c91e7u, 6u) & 0x7fffffffu;
            }
        case 0x2a7d93e41f8b6059ULL:
            return no_sponge(lo + 0x35e18c2du, hi ^ sub, sub >> 5, 6u) & 0x7fffffffu;
        case 0xe5186c7a904d3b21ULL:
            return no_sponge(lo ^ sub, hi * 0x27b35d11u, 0x61a4927du, 6u) & 0x7fffffffu;
        case 0x57c04e8b29a1f3d7ULL:
            return no_sponge(lo * 0x518d7e4bu, hi + 0x18c3e751u, sub, 6u) & 0x7fffffffu;
        default:
            return no_sponge(lo ^ hi, sub ^ 0x7f4a7c15u, lo + sub, 6u) & 0x7fffffffu;
    }
}

/* 28-byte constant auth token check. Returns an odd value iff buf[0..28]
 * matches NONORACLE_AUTH_TOKEN exactly, and an even value otherwise. */
LYRA_NOINLINE
uint32_t nonoracle_verify_token(const uint8_t *buf, uint32_t salt) {
    uint32_t h = no_sponge(salt, 0x3b719e4du, 0x8c24f019u, 6u);
    if (memcmp(buf, NONORACLE_AUTH_TOKEN, 28u) == 0) {
        return h | 1u;
    }
    return h & ~1u;
}

/* Dynamic runtime-computed 64-bit equality check exercising NONORACLE_TBL
 * (including NONORACLE_TBL[11]) across 4 data-dependent rounds. */
LYRA_NOINLINE
uint32_t nonoracle_dynamic_handshake(uint64_t nonce, uint64_t response) {
    uint32_t a = (uint32_t)(nonce & 0xffffffffu) ^ NONORACLE_TBL[11];
    uint32_t b = (uint32_t)(nonce >> 32) ^ NONORACLE_TBL[4];
    for (uint32_t r = 0; r < 4u; ++r) {
        uint32_t k0 = NONORACLE_TBL[(a ^ r) & 15u];
        uint32_t k1 = NONORACLE_TBL[((b >> 5) + r * 3u) & 15u];
        uint32_t mix = no_rotl32(a ^ k0, 9u) + (b * 0x3a61d28bu);
        uint32_t st = ((mix & 1u) != 0u)
                          ? no_mix_a(b ^ mix, k1 ^ 0x7c491b35u)
                          : no_mix_b(b + mix, k1 + 0x93e24a17u);
        uint32_t tmp = a;
        a = st ^ (mix >> 11);
        b = tmp + no_rotl32(k1, 13u);
    }
    uint64_t expected = ((uint64_t)b << 32) | (uint64_t)a;
    return response == expected ? 1u : 0u;
}

/* Exported non-oracle stream MAC used for q_oracle_hex and timing benchmark.
 * Mandatory >= 6 rounds inside no_sponge prevent 0-round/linear table leaks. */
LYRA_NOINLINE
uint32_t nonoracle_stream_mac(uint32_t seed, uint32_t mode, uint32_t rounds) {
    uint32_t salt = 0x5d81e429u ^ (mode * 0x3a61d28bu);
    uint32_t tag = (seed >> 7) ^ ((mode + 1u) * 0x27b35d11u);
    return no_sponge(seed, salt, tag, rounds);
}
