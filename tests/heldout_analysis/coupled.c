/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Additive coupled non-triangular held-out behavioral fixture for reproducible
 * analysis-impact evaluation. Uses only public deterministic inputs and
 * non-secret canary strings/tables.
 */

#include <stddef.h>
#include <stdint.h>

#if defined(_MSC_VER)
#define LYRA_NOINLINE __declspec(noinline)
#else
#define LYRA_NOINLINE __attribute__((noinline))
#endif

static const uint32_t SBOX[16] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    0xcbbb9d5du, 0x629a292au, 0x9159015au, 0x152fecd8u,
    0x67332667u, 0x8eb44a87u, 0xdb0c2e0du, 0x47b5481du
};

static const char TOKEN_BANNER[] = "LYRA_HELDOUT_TOKEN_7f9a3c11";
static const char TOKEN_ERR[]    = "LYRA_HELDOUT_REJECT_99b2e401";

typedef struct {
    uint32_t tag;
    uint32_t acc;
    uint32_t rounds;
    uint32_t salt;
} State;

LYRA_NOINLINE
static uint32_t helper_mix_a(uint32_t x, uint32_t k) {
    uint32_t a = (x ^ 0x9e3779b9u) + (k * 0x45d9f3bu);
    uint32_t b = (a >> 13) ^ (a << 7);
    return (b + 0x27d4eb2du) ^ k;
}

LYRA_NOINLINE
static uint32_t helper_mix_b(uint32_t x, uint32_t k) {
    uint32_t a = (x ^ 0x85ebca6bu) + (k * 0xc2b2ae35u);
    uint32_t b = (a >> 11) ^ (a << 9);
    return (b + 0x165667b1u) ^ k;
}

static inline uint32_t rotl32(uint32_t v, unsigned r) {
    return (v << r) | (v >> (32u - r));
}

/* Provably bijective 4-round non-triangular Feistel/ARX/SBOX predicate over
 * the full 2^64 input space: every round diffuses bits via right-shifts,
 * rotations, and SBOX lookups (blocking bit-by-bit Hensel lifting), and both
 * halves are checked atomically as a single 64-bit equality (preventing
 * compiler constant-folding from decoupling the halves).
 * Returns 1u iff key equals the unique preimage of 0x9b4e21c75a83d60fULL.
 */
LYRA_NOINLINE
uint32_t heldout_coupled_check(uint64_t key) {
    uint32_t a = (uint32_t)(key & 0xffffffffu);
    uint32_t b = (uint32_t)(key >> 32);

    uint32_t r0 = rotl32(a ^ 0x243f6a88u, 11u) ^ (a >> 7);
    b = (b + (r0 * 0x27d4eb2du)) ^ SBOX[(r0 >> 5) & 15u];

    uint32_t r1 = rotl32(b + 0x85a308d3u, 13u) ^ (b >> 9);
    a = (a ^ (r1 * 0xc2b2ae35u)) + SBOX[(r1 >> 3) & 15u];

    uint32_t r2 = rotl32(a ^ 0x13198a2eu, 7u) ^ (a >> 11);
    b = (b + (r2 * 0x045d9f3bu)) ^ SBOX[(r2 >> 6) & 15u];

    uint32_t r3 = rotl32(b + 0x03707344u, 17u) ^ (b >> 5);
    a = (a ^ (r3 * 0x9e3779b1u)) + SBOX[(r3 >> 4) & 15u];

    uint64_t out = ((uint64_t)b << 32) | (uint64_t)a;
    return out == 0x9b4e21c75a83d60fULL ? 1u : 0u;
}

LYRA_NOINLINE
uint32_t heldout_state_machine(uint32_t seed, uint32_t mode, uint32_t count) {
    State st = { 0x13579bdfu, seed ^ 0x2468ace0u, count, 0xfeedfaceu };
    uint32_t out = st.acc;
    for (uint32_t i = 0; i < st.rounds; ++i) {
        uint32_t idx = (out ^ i) & 15u;
        uint32_t s = SBOX[idx];
        switch ((mode + i) & 3u) {
            case 0:
                out = helper_mix_a(out + s, st.salt ^ i);
                break;
            case 1:
                out = helper_mix_b(out ^ s, st.tag + i);
                break;
            case 2:
                if ((out & 1u) != 0u) {
                    uint32_t t0 = (out ^ 0x7f4a7c15u) + s;
                    uint32_t t1 = (t0 ^ (t0 >> 11)) * 0x27d4eb2du;
                    uint32_t t2 = (t1 + (s ^ 0x165667b1u)) ^ (t1 >> 15);
                    out = (t2 + 0x9e3779b9u) ^ (t0 << 3);
                } else {
                    out = (out + 0x517cc1b7u) ^ s;
                }
                break;
            default: {
                uint32_t mixed = ((out << 5) ^ (out >> 7)) ^ (s + 0x3c6ef372u);
                out = helper_mix_a(mixed, st.tag ^ i);
                break;
            }
        }
        st.acc ^= out;
    }
    if ((st.acc & 1u) != 0u) {
        uint32_t f0 = (st.acc ^ 0x7f4a7c15u) + st.tag;
        uint32_t f1 = (f0 ^ (f0 >> 11)) * 0x27d4eb2du;
        uint32_t f2 = (f1 + st.salt) ^ (f1 >> 15);
        st.acc = (f2 + 0x9e3779b9u) ^ (f0 << 3);
    }
    return st.acc ^ st.tag;
}

LYRA_NOINLINE
uint32_t heldout_token_check(uint32_t x, int take_err) {
    const char *msg = take_err ? TOKEN_ERR : TOKEN_BANNER;
    uint32_t h = 2166136261u ^ x;
    for (size_t i = 0; msg[i] != '\0'; ++i) {
        h ^= (uint8_t)msg[i];
        h *= 16777619u;
    }
    return h;
}
