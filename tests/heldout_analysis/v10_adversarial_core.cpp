// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Held-Out Suite v10 ("v10_adversarial") — TU 1 (Vault, Direct-Table Sponge & VM EH).
// Exercises Tier 52 shared cold VM helpers (@__lyra_vm_write_*, @__lyra_vm_tag_*,
// @__lyra_vm_read_*, @__lyra_vm_a2b_*), ConstantFP pooling, 3-output loop SuperDag
// fusion, chained RAII + multi-block C++20 catch inside VM, Tier 53 hardened
// nonlinear barrier-blinded --arg-encode/--arg-pack on non-VM + VM boundaries,
// and direct in-consumer table indexing (no standalone noinline table getter so
// --array-encode-indexed fuses split-share decoding directly inside consumers).

#include <cstdint>
#include <cstring>

#include "lyra.h"

#if defined(__clang__) || defined(__GNUC__)
#define V10_NOINLINE __attribute__((noinline))
#else
#define V10_NOINLINE
#endif

namespace {

// Direct-indexed lookup table with NO standalone getter wrapper so
// `lyra inspect` emits zero `standalone_table_getter` advisories and
// `--array-encode-indexed` fuses split-share decoding directly into consumers.
static const uint32_t V10_TBL[16] = {
    0x94d26b1fu, 0x5c81e3a7u, 0xd73a49c5u, 0x2b9f641du,
    0xe518c763u, 0x7a42d89bu, 0x1f6e35c9u, 0xc3a9127du,
    0x86f47e51u, 0x3d25a8b3u, 0xb97c41e5u, 0x4e83f629u,
    0xa1596d8fu, 0x62c493b7u, 0xf8315a4du, 0x0d76b9e3u,
};

struct FrameBounce {
    uint32_t delta;
};

struct OuterGuard {
    uint32_t &slot;
    uint32_t mask;
    OuterGuard(uint32_t &s, uint32_t m) noexcept : slot(s), mask(m) {}
    ~OuterGuard() noexcept {
        uint32_t v = slot ^ mask;
        slot = ((v << 7) | (v >> 25)) + 0x51a9d37bu;
    }
};

struct InnerGuard {
    uint32_t &slot;
    uint32_t mask;
    InnerGuard(uint32_t &s, uint32_t m) noexcept : slot(s), mask(m) {}
    ~InnerGuard() noexcept {
        uint32_t v = slot ^ mask;
        slot = ((v << 5) | (v >> 27)) + 0x2e85c419u;
    }
};

static inline uint32_t rotl32(uint32_t x, uint32_t r) noexcept {
    r &= 31u;
    return r == 0u ? x : ((x << r) | (x >> (32u - r)));
}

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V10_NOINLINE
static uint32_t v10_mix_a(uint32_t x, uint32_t y) noexcept {
    uint32_t t = (x ^ 0x5b3c81e9u) * 0x3d91a64bu;
    t ^= rotl32(y + 0x82e417c3u, 13u);
    return t + ((x >> 7) ^ (y << 5));
}

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V10_NOINLINE
static uint32_t v10_mix_b(uint32_t x, uint32_t y) noexcept {
    uint32_t t = (x + 0xa47c2e91u) * 0x6c39b517u;
    t += rotl32(y ^ 0x49d27b53u, 9u);
    return t ^ ((x << 3) + (y >> 11));
}

// 4-lane IEEE-754 float mixing virtualized inside the opaque-dispatch VM
// (exercises Tier 52 ConstantFP constant pooling + shared cold VM helpers).
LYRA_OBFUSCATE("preset=vm-hardened,strict")
V10_NOINLINE
static uint32_t v10_slp_float4_mix(uint32_t seed, uint32_t salt) noexcept {
    float a[4] = {
        static_cast<float>(seed & 0xffu) * 0.5f + 1.25f,
        static_cast<float>((seed >> 8) & 0xffu) * 0.25f + 2.5f,
        static_cast<float>((seed >> 16) & 0xffu) * 0.5f + 3.75f,
        static_cast<float>((seed >> 24) & 0xffu) * 0.25f + 4.5f,
    };
    float b[4] = {
        static_cast<float>(salt & 0xffu) * 0.25f + 0.5f,
        static_cast<float>((salt >> 8) & 0xffu) * 0.5f + 1.0f,
        static_cast<float>((salt >> 16) & 0xffu) * 0.25f + 1.5f,
        static_cast<float>((salt >> 24) & 0xffu) * 0.5f + 2.0f,
    };
    float c[4];
    for (int i = 0; i < 4; ++i) {
        c[i] = (a[i] + b[i]) * 1.5f - (a[i] * 0.25f);
    }
    uint32_t acc = 0u;
    for (int i = 0; i < 4; ++i) {
        uint32_t bits = 0u;
        std::memcpy(&bits, &c[i], sizeof(bits));
        acc = rotl32(acc ^ bits, 7u);
    }
    return acc;
}

V10_NOINLINE
static void throw_bounce(uint32_t delta) {
    throw FrameBounce{delta};
}

// Non-VM hot-loop sponge directly indexing V10_TBL (split-share fused by
// --array-encode-indexed) and invoking barrier-blinded --arg-encode helpers.
LYRA_OBFUSCATE("preset=balanced,pass=array-encode-indexed,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V10_NOINLINE
static uint32_t v10_sponge(uint32_t s0, uint32_t s1, uint32_t s2, uint32_t rounds) noexcept {
    uint32_t n = rounds < 6u ? 6u : (rounds > 24u ? 24u : rounds);
    uint32_t a = s0 ^ V10_TBL[7u];
    uint32_t b = s1 + V10_TBL[12u];
    uint32_t c = s2 ^ V10_TBL[3u];
    uint32_t d = (s0 + s1 + s2) ^ V10_TBL[15u];
    for (uint32_t i = 0u; i < n; ++i) {
        uint32_t k0 = V10_TBL[(a ^ i) & 15u];
        uint32_t k1 = V10_TBL[((b >> 5) + i * 3u) & 15u];
        uint32_t m0 = rotl32(a ^ k0, 7u) + (b * 0x5e71c39bu);
        uint32_t m1 = rotl32(c + k1, 11u) ^ (d * 0x4c82d1a7u);
        uint32_t na = v10_mix_a(m0 ^ c, k1 ^ i);
        uint32_t nb = v10_mix_b(m1 + a, k0 + i * 0x3b649271u);
        uint32_t nc = d ^ rotl32(na + k0, 5u);
        uint32_t nd = b + rotl32(nb ^ k1, 9u);
        a = na;
        b = nb;
        c = nc;
        d = nd;
    }
    return (a ^ b) + (c ^ d);
}

}  // namespace

extern "C" {

// Explicit opt-out ABI control.
LYRA_NO_OBFUSCATE
V10_NOINLINE
uint32_t v10_abi_tag(uint32_t x) noexcept {
    return (x * 0x000a0001u) ^ 0x0000a0a0u;
}

// Cross-TU sponge exported for TU 2 policy/token80 functions.
V10_NOINLINE
uint32_t v10_vault_sponge(uint32_t s0, uint32_t s1, uint32_t s2, uint32_t rounds) noexcept {
    return v10_sponge(s0, s1, s2, rounds);
}

// Dynamic handshake combining direct split-encoded table access, masked FP,
// 64-bit-fit + wide 128-bit zero-libcall ctlz divrem, 3-output loop SuperDag
// mixing, barrier-blinded local callees, and chained RAII + multi-block catch.
LYRA_OBFUSCATE("preset=vm-hardened,pass=array-encode-indexed,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V10_NOINLINE
uint32_t v10_eh_handshake(uint64_t nonce, uint64_t response) noexcept {
    uint32_t a = static_cast<uint32_t>(nonce) ^ V10_TBL[7u];
    uint32_t b = static_cast<uint32_t>(nonce >> 32) ^ V10_TBL[12u];
    uint32_t c = (a ^ b) + 0x2b9f641du;

    // 1. Masked IEEE-754 double arithmetic inside VM.
    double fa = static_cast<double>(a & 0xffffu) * 1.25;
    double fb = static_cast<double>(b & 0xffffu) * 0.75;
    double fc = fa + fb;
    uint64_t fbits = 0ULL;
    std::memcpy(&fbits, &fc, sizeof(fbits));
    a ^= static_cast<uint32_t>(fbits >> 32) ^ static_cast<uint32_t>(fbits);

    // 2. Wide 128-bit unsigned __int128 division/remainder inside VM.
    unsigned __int128 num =
        ((static_cast<unsigned __int128>(b) << 96) |
         (static_cast<unsigned __int128>(a) << 64) |
         static_cast<unsigned __int128>(nonce)) ^
        ((static_cast<unsigned __int128>(0x5e8b3c149a6f2d73ULL) << 64) |
         static_cast<unsigned __int128>(0xb472d916e3a581c9ULL));
    unsigned __int128 den =
        (static_cast<unsigned __int128>(0x0000000100000000ULL | (a & 0xffffu)) << 32) |
        static_cast<unsigned __int128>(0x9b37e41du | 1u);
    unsigned __int128 quot = num / den;
    unsigned __int128 rem = num % den;
    a ^= static_cast<uint32_t>(quot) ^ static_cast<uint32_t>(quot >> 64);
    b ^= static_cast<uint32_t>(rem) ^ static_cast<uint32_t>(rem >> 32);

    // 3. 4-round 3-output loop updating (a, b, c) for Tier 52 SuperDag fusion.
#if defined(__clang__)
#pragma clang loop unroll(disable)
#endif
    for (uint32_t r = 0u; r < 4u; ++r) {
        uint32_t k0 = V10_TBL[(a ^ r) & 15u];
        uint32_t mix = rotl32(a ^ k0, 9u) + (b * 0x5e71c39bu) + c;
        uint32_t st = ((mix & 1u) != 0u)
            ? v10_mix_a(b ^ mix, k0 ^ 0x6a4e91d7u)
            : v10_mix_b(b + mix, k0 + 0xc583a249u);
        uint32_t next_a = st ^ (mix >> 11);
        uint32_t next_b = a + rotl32(k0 ^ c, 13u);
        uint32_t next_c = rotl32(c ^ st, 5u) + k0;
        a = next_a;
        b = next_b;
        c = next_c;
    }

    // 4. Chained RAII (OuterGuard + InnerGuard) + multi-block catch inside VM.
    try {
        OuterGuard outer(a, b ^ 0x8c51e3a7u);
        InnerGuard inner(c, a ^ 0x3b74d925u);
        throw_bounce(a ^ b ^ c ^ 0x62d9f413u);
    } catch (const FrameBounce &e) {
        if ((e.delta & 1u) != 0u) {
            b ^= rotl32(e.delta ^ c, 3u) + 0x19e5c4a3u;
        } else {
            b ^= rotl32(e.delta + c, 7u) ^ 0x4b73e19du;
        }
    }

    uint64_t expected =
        (static_cast<uint64_t>(b) << 32) | static_cast<uint64_t>(a ^ (c & 0xffffu));
    return (response == expected) ? 1u : 0u;
}

LYRA_OBFUSCATE("preset=vm-hardened,pass=array-encode-indexed,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V10_NOINLINE
uint32_t v10_stream_mac(uint32_t seed, uint32_t mode, uint32_t rounds) noexcept {
    uint32_t salt = 0x7d82e541u ^ (mode * 0x5e71c39bu);
    // 64-bit-fit unsigned __int128 division/remainder inside VM (Tier 49 Fast64 path).
    unsigned __int128 num64 =
        ((static_cast<unsigned __int128>(seed) << 32) | static_cast<unsigned __int128>(salt)) ^
        static_cast<unsigned __int128>(0x4c9e2a75b81d630fULL);
    unsigned __int128 den64 =
        static_cast<unsigned __int128>(0x00010001u | (salt & 0xffffu));
    uint32_t fast64 = static_cast<uint32_t>(num64 / den64) ^ static_cast<uint32_t>(num64 % den64);
    uint32_t tag = v10_slp_float4_mix(seed, salt) ^ fast64 ^ ((mode + 1u) * 0x6c39b517u);
    return v10_sponge(seed, salt, tag, rounds);
}

}  // extern "C"
