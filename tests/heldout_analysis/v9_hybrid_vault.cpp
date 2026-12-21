// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Held-Out Suite v9 ("v9_hybrid") — TU 1 (Vault & Stream Core).
// Exercises Tier 49 shared per-module cold VM helpers (@__lyra_vm_read_*,
// @__lyra_vm_a2b_*) across multiple virtualized functions in one TU,
// inline hot-loop preservation, ctlz-accelerated zero-libcall i128 divrem
// (both 64-bit-fit fast path and wide 128-bit restoring path), masked FP +
// 4-lane SLP vector math, indexed table encoding, and C++20 RAII/throw/catch.

#include <cstdint>
#include <cstring>

#include "lyra.h"

#if defined(__clang__) || defined(__GNUC__)
#define V9_NOINLINE __attribute__((noinline))
#else
#define V9_NOINLINE
#endif

namespace {

static const uint32_t V9_TBL[16] = {
    0xa7c3194fu, 0x3e8d62b5u, 0xc9145f83u, 0x62b7e41du,
    0xd4719a2bu, 0x1f5e83c7u, 0x8b29d641u, 0x54e13c9fu,
    0xe1964b73u, 0x294cf85du, 0x7d3a91e5u, 0xb862e539u,
    0x46d51b8fu, 0x9f2874c3u, 0x31a7c6e9u, 0xc5842d17u,
};

struct FrameBounce {
    uint32_t delta;
};

struct FrameGuard {
    uint32_t &slot;
    uint32_t mask;
    FrameGuard(uint32_t &s, uint32_t m) noexcept : slot(s), mask(m) {}
    ~FrameGuard() noexcept {
        uint32_t v = slot ^ mask;
        slot = ((v << 7) | (v >> 25)) + 0x47b9c381u;
    }
};

static inline uint32_t rotl32(uint32_t x, uint32_t r) noexcept {
    r &= 31u;
    return r == 0u ? x : ((x << r) | (x >> (32u - r)));
}

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V9_NOINLINE
static uint32_t v9_mix_a(uint32_t x, uint32_t y) noexcept {
    uint32_t t = (x ^ 0x4f2a91d3u) * 0x2e71b49du;
    t ^= rotl32(y + 0x73c518e1u, 13u);
    return t + ((x >> 7) ^ (y << 5));
}

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V9_NOINLINE
static uint32_t v9_mix_b(uint32_t x, uint32_t y) noexcept {
    uint32_t t = (x + 0x91b6e247u) * 0x5a3d8163u;
    t += rotl32(y ^ 0x38d47c19u, 9u);
    return t ^ ((x << 3) + (y >> 11));
}

// Indexed table accessor hardened with indexed array encoding + balanced
// passes so V9_TBL[11] never sits in plaintext .rodata while keeping the
// 640k-call inner benchmark loop fast.
LYRA_OBFUSCATE("preset=balanced,pass=array-encode-indexed,pass=indirect-call,strict")
V9_NOINLINE
static uint32_t v9_tbl_at(uint32_t idx) noexcept {
    return V9_TBL[idx & 15u];
}

// 4-lane IEEE-754 float mixing virtualized inside the opaque-dispatch VM.
LYRA_OBFUSCATE("preset=vm-hardened,strict")
V9_NOINLINE
static uint32_t v9_slp_float4_mix(uint32_t seed, uint32_t salt) noexcept {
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

V9_NOINLINE
static void throw_bounce(uint32_t delta) {
    throw FrameBounce{delta};
}

// Hot-loop sponge staying inline in hot-loop VM handlers under Tier 49.
LYRA_OBFUSCATE("preset=balanced,pass=array-encode-indexed,pass=indirect-call,strict")
V9_NOINLINE
static uint32_t v9_sponge(uint32_t s0, uint32_t s1, uint32_t s2, uint32_t rounds) noexcept {
    uint32_t n = rounds < 6u ? 6u : (rounds > 24u ? 24u : rounds);
    uint32_t a = s0 ^ v9_tbl_at(11u);
    uint32_t b = s1 + v9_tbl_at(4u);
    uint32_t c = s2 ^ v9_tbl_at(1u);
    uint32_t d = (s0 + s1 + s2) ^ v9_tbl_at(14u);
    for (uint32_t i = 0u; i < n; ++i) {
        uint32_t k0 = v9_tbl_at(a ^ i);
        uint32_t k1 = v9_tbl_at((b >> 5) + i * 3u);
        uint32_t m0 = rotl32(a ^ k0, 7u) + (b * 0x4d63b197u);
        uint32_t m1 = rotl32(c + k1, 11u) ^ (d * 0x3b81e2d5u);
        uint32_t na = v9_mix_a(m0 ^ c, k1 ^ i);
        uint32_t nb = v9_mix_b(m1 + a, k0 + i * 0x2c5b7183u);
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
V9_NOINLINE
uint32_t v9_abi_tag(uint32_t x) noexcept {
    return (x * 0x00090001u) ^ 0x00000909u;
}

// Cross-TU sponge exported for TU 2 policy/seal functions.
V9_NOINLINE
uint32_t v9_vault_sponge(uint32_t s0, uint32_t s1, uint32_t s2, uint32_t rounds) noexcept {
    return v9_sponge(s0, s1, s2, rounds);
}

// Dynamic handshake combining masked FP, both 64-bit-fit and wide 128-bit
// zero-libcall ctlz divrem inside the VM, table/callee mixing, and C++20 EH.
LYRA_OBFUSCATE("preset=vm-hardened,pass=array-encode-indexed,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V9_NOINLINE
uint32_t v9_eh_handshake(uint64_t nonce, uint64_t response) noexcept {
    uint32_t a = static_cast<uint32_t>(nonce) ^ v9_tbl_at(11u);
    uint32_t b = static_cast<uint32_t>(nonce >> 32) ^ v9_tbl_at(4u);

    // 1. Masked IEEE-754 double arithmetic inside VM.
    double fa = static_cast<double>(a & 0xffffu) * 1.25;
    double fb = static_cast<double>(b & 0xffffu) * 0.5;
    double fc = fa + fb;
    uint64_t fbits = 0ULL;
    std::memcpy(&fbits, &fc, sizeof(fbits));
    a ^= static_cast<uint32_t>(fbits >> 32) ^ static_cast<uint32_t>(fbits);

    // 2a. 64-bit-fit unsigned __int128 division/remainder (Tier 49 Fast64 path).
    unsigned __int128 num64 =
        ((static_cast<unsigned __int128>(a) << 32) | static_cast<unsigned __int128>(b)) ^
        static_cast<unsigned __int128>(0x5a3c91e7d4b2860fULL);
    unsigned __int128 den64 =
        static_cast<unsigned __int128>(0x00010001u | (b & 0xffffu));
    unsigned __int128 q64 = num64 / den64;
    unsigned __int128 r64 = num64 % den64;
    a ^= static_cast<uint32_t>(q64) ^ static_cast<uint32_t>(r64);

    // 2b. Wide 128-bit unsigned __int128 division/remainder (Tier 49 ctlz path).
    unsigned __int128 num =
        ((static_cast<unsigned __int128>(b) << 96) |
         (static_cast<unsigned __int128>(a) << 64) |
         static_cast<unsigned __int128>(nonce)) ^
        ((static_cast<unsigned __int128>(0x6b4d91e37c2a85f1ULL) << 64) |
         static_cast<unsigned __int128>(0xc83e51a794d260b3ULL));
    unsigned __int128 den =
        (static_cast<unsigned __int128>(0x0000000100000000ULL | (a & 0xffffu)) << 32) |
        static_cast<unsigned __int128>(0x8d41f27bu | 1u);
    unsigned __int128 quot = num / den;
    unsigned __int128 rem = num % den;
    a ^= static_cast<uint32_t>(quot) ^ static_cast<uint32_t>(quot >> 64);
    b ^= static_cast<uint32_t>(rem) ^ static_cast<uint32_t>(rem >> 32);

    // 3. 4-round table + local-callee mixing (unroll disabled for compact VM).
#if defined(__clang__)
#pragma clang loop unroll(disable)
#endif
    for (uint32_t r = 0u; r < 4u; ++r) {
        uint32_t k0 = v9_tbl_at(a ^ r);
        uint32_t mix = rotl32(a ^ k0, 9u) + (b * 0x4d63b197u);
        uint32_t st = ((mix & 1u) != 0u)
            ? v9_mix_a(b ^ mix, k0 ^ 0x71e5c429u)
            : v9_mix_b(b + mix, k0 + 0xb3926d51u);
        uint32_t tmp = a;
        a = st ^ (mix >> 11);
        b = tmp + rotl32(k0, 13u);
    }

    // 4. C++20 RAII + throw/catch finalizer inside VM.
    try {
        FrameGuard guard(a, b ^ 0x9e41d627u);
        throw_bounce(a ^ b ^ 0x59c2e73bu);
    } catch (const FrameBounce &e) {
        b ^= rotl32(e.delta, 3u);
    }

    uint64_t expected = (static_cast<uint64_t>(b) << 32) | static_cast<uint64_t>(a);
    return (response == expected) ? 1u : 0u;
}

LYRA_OBFUSCATE("preset=vm-hardened,pass=array-encode-indexed,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V9_NOINLINE
uint32_t v9_stream_mac(uint32_t seed, uint32_t mode, uint32_t rounds) noexcept {
    uint32_t salt = 0x6c91f437u ^ (mode * 0x4d63b197u);
    uint32_t tag = v9_slp_float4_mix(seed, salt) ^ ((mode + 1u) * 0x5a3d8163u);
    return v9_sponge(seed, salt, tag, rounds);
}

}  // extern "C"
