// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Held-Out Suite v8 ("cpp20_eh"), TU 1: crypto/handshake vault compiled via
// `lyra compile-commands` with `include/lyra.h` annotations.
// Exercises:
//   - Tier 45 Itanium C++20 EH (`throw`/`catch`/RAII) virtualized inside VM
//   - Tier 44 masked IEEE-754 `double` + Tier 45 `<4 x float>` SLP vector in VM
//   - Tier 45 portable zero-libcall `i128` `udiv`/`urem` (`@__lyra_vm_divrem128`)
//   - Tier 44 VM-to-local-callee boundary hardening (`arg-encode`/`indirect-call`)
//   - Indexed array encoding (`V8_TBL`) with mandatory >= 6-round zero-oracle sponge

#include <bit>
#include <cstddef>
#include <cstdint>
#include "lyra.h"

#if defined(_MSC_VER)
#define V8_NOINLINE __declspec(noinline)
#else
#define V8_NOINLINE __attribute__((noinline))
#endif

#if defined(__clang__)
typedef float v8_float4 __attribute__((ext_vector_type(4)));
#endif

namespace {

// Fresh non-standard 16-word lookup table (distinct from Suites v1..v7).
static const uint32_t V8_TBL[16] = {
    0x6c4a91e5u, 0xd83f20b7u, 0x39e7c541u, 0xb2148f6du,
    0x54f0a83bu, 0x9e63d127u, 0x27b84e93u, 0xc1590a7fu,
    0x8d02f4c9u, 0x43a67b1du, 0xf6813e5bu, 0x1b9d62a3u,
    0x7e2c580fu, 0xa945b7d3u, 0x0f78c639u, 0xe4b19d25u
};

constexpr uint32_t rotl32(uint32_t v, unsigned r) noexcept {
    return (v << r) | (v >> (32u - r));
}

struct StepBounce {
    uint32_t delta;
};

struct ScopeMix {
    uint32_t &acc;
    uint32_t mask;

    ScopeMix(uint32_t &target, uint32_t m) noexcept : acc(target), mask(m) {}
    ~ScopeMix() noexcept {
        acc = rotl32(acc ^ mask, 7u) + 0x39e7c541u;
    }
};

V8_NOINLINE
static void throw_bounce(uint32_t delta) {
    throw StepBounce{delta};
}

LYRA_OBFUSCATE("preset=balanced")
V8_NOINLINE
static uint32_t v8_tbl_at(uint32_t idx) noexcept {
    return V8_TBL[idx & 15u];
}

LYRA_OBFUSCATE("preset=balanced")
V8_NOINLINE
static uint32_t v8_mix_a(uint32_t x, uint32_t k) noexcept {
    uint32_t a = (x ^ 0x62a9d315u) + (k * 0x4b73e19du);
    uint32_t b = (a >> 11) ^ (a << 7);
    return (b + 0x94c1f28bu) ^ k;
}

LYRA_OBFUSCATE("preset=balanced")
V8_NOINLINE
static uint32_t v8_mix_b(uint32_t x, uint32_t k) noexcept {
    uint32_t a = (x ^ 0xd147a839u) + (k * 0x2e85c61bu);
    uint32_t b = (a >> 9) ^ (a << 13);
    return (b + 0x57b9e34du) ^ k;
}

// 4-lane nonlinear ARX + data-dependent table sponge with mandatory >= 6
// rounds so no black-box input can invert or isolate individual table words.
LYRA_OBFUSCATE("preset=balanced")
V8_NOINLINE
static uint32_t v8_sponge(uint32_t s0, uint32_t s1, uint32_t s2, uint32_t rounds) noexcept {
    uint32_t n = rounds < 6u ? 6u : (rounds > 64u ? 64u : rounds);
    uint32_t a = s0 ^ V8_TBL[13];
    uint32_t b = s1 ^ V8_TBL[3];
    uint32_t c = s2 ^ V8_TBL[9];
    uint32_t d = (s0 + s1 + s2) ^ V8_TBL[15];
    for (uint32_t i = 0u; i < n; ++i) {
        uint32_t k0 = V8_TBL[(a ^ i) & 15u];
        uint32_t k1 = V8_TBL[((b >> 5) + (i * 3u)) & 15u];
        uint32_t m0 = rotl32(a ^ k0, 7u) + (b * 0x3b71e49du);
        uint32_t m1 = rotl32(c + k1, 11u) ^ (d * 0x2e85c61bu);
        uint32_t na = v8_mix_a(m0 ^ c, k1 ^ i);
        uint32_t nb = v8_mix_b(m1 + a, k0 + (i * 0x1d4b9273u));
        uint32_t nc = d ^ rotl32(na + k0, 5u);
        uint32_t nd = b + rotl32(nb ^ k1, 9u);
        a = na;
        b = nb;
        c = nc;
        d = nd;
    }
    return (a ^ b) + (c ^ d);
}

// Exact dyadic 4-lane IEEE-754 float vector step (<4 x float> under Clang,
// scalarized and masked inside the VM by Tiers 44 & 45).
static inline uint32_t slp_float4_mix(uint32_t a, uint32_t b) noexcept {
#if defined(__clang__)
    v8_float4 vx = {
        static_cast<float>((a & 0xffu) + 1u),
        static_cast<float>(((a >> 8) & 0xffu) + 1u),
        static_cast<float>((b & 0xffu) + 1u),
        static_cast<float>(((b >> 8) & 0xffu) + 1u),
    };
    v8_float4 scale = {2.0f, 2.0f, 2.0f, 2.0f};
    v8_float4 bias = {0.5f, 0.5f, 0.5f, 0.5f};
    v8_float4 vy = vx * scale + bias;
    uint32_t b0 = std::bit_cast<uint32_t>(vy[0]);
    uint32_t b1 = std::bit_cast<uint32_t>(vy[1]);
    uint32_t b2 = std::bit_cast<uint32_t>(vy[2]);
    uint32_t b3 = std::bit_cast<uint32_t>(vy[3]);
#else
    float y0 = static_cast<float>((a & 0xffu) + 1u) * 2.0f + 0.5f;
    float y1 = static_cast<float>(((a >> 8) & 0xffu) + 1u) * 2.0f + 0.5f;
    float y2 = static_cast<float>((b & 0xffu) + 1u) * 2.0f + 0.5f;
    float y3 = static_cast<float>(((b >> 8) & 0xffu) + 1u) * 2.0f + 0.5f;
    uint32_t b0 = std::bit_cast<uint32_t>(y0);
    uint32_t b1 = std::bit_cast<uint32_t>(y1);
    uint32_t b2 = std::bit_cast<uint32_t>(y2);
    uint32_t b3 = std::bit_cast<uint32_t>(y3);
#endif
    return (b0 ^ rotl32(b1, 5u)) + (b2 ^ rotl32(b3, 11u));
}

}  // namespace

extern "C" {

// Cross-TU sponge entry point invoked by TU 2 (`cpp20_eh_policy.cpp`).
V8_NOINLINE
uint32_t v8_vault_sponge(uint32_t s0, uint32_t s1, uint32_t s2, uint32_t rounds) noexcept {
    return v8_sponge(s0, s1, s2, rounds);
}

// Dynamic 64-bit handshake combining:
//   - C++20 throw/catch + RAII `ScopeMix` unwinding
//   - Masked IEEE-754 `double` + `<4 x float>` vector arithmetic
//   - Zero-libcall 128-bit `udiv`/`urem` (`@__lyra_vm_divrem128`)
//   - Indexed `V8_TBL` lookups and VM-to-local-callee calls
LYRA_OBFUSCATE("preset=vm-hardened,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V8_NOINLINE
uint32_t v8_eh_handshake(uint64_t nonce, uint64_t response) noexcept {
    uint32_t a = static_cast<uint32_t>(nonce) ^ v8_tbl_at(13u);
    uint32_t b = static_cast<uint32_t>(nonce >> 32) ^ v8_tbl_at(6u);

    // 1. Masked IEEE-754 double dyadic step (bit-exact across x86-64/ARM64).
    double fa = static_cast<double>(a & 0xffffu) * 1.5;
    double fb = static_cast<double>(b & 0xffffu) * 0.25;
    uint64_t fbits = std::bit_cast<uint64_t>(fa + fb);
    a ^= static_cast<uint32_t>(fbits >> 32) ^ static_cast<uint32_t>(fbits);

    // 2. Zero-libcall 128-bit unsigned division & remainder inside VM.
    unsigned __int128 num =
        ((static_cast<unsigned __int128>(b) << 96) |
         (static_cast<unsigned __int128>(a) << 64) |
         static_cast<unsigned __int128>(nonce)) ^
        ((static_cast<unsigned __int128>(0x7e2c580f6c4a91e5ULL) << 64) |
         static_cast<unsigned __int128>(0xa945b7d3d83f20b7ULL));
    unsigned __int128 den =
        (static_cast<unsigned __int128>(0x0000000100000000ULL | (a & 0xffffu)) << 32) |
        static_cast<unsigned __int128>(0x9e63d127u | 1u);
    unsigned __int128 quot = num / den;
    unsigned __int128 rem = num % den;
    a ^= static_cast<uint32_t>(quot) ^ static_cast<uint32_t>(quot >> 64);
    b ^= static_cast<uint32_t>(rem) ^ static_cast<uint32_t>(rem >> 32);

    // 3. Deterministic 4-round table + local-callee mixing (unroll disabled
    //    to keep bounded-loop VM bytecode compact) + C++20 RAII unwind step.
#if defined(__clang__)
#pragma clang loop unroll(disable)
#endif
    for (uint32_t r = 0u; r < 4u; ++r) {
        uint32_t k0 = v8_tbl_at(a ^ r);
        uint32_t mix = rotl32(a ^ k0, 9u) + (b * 0x3b71e49du);
        uint32_t st = ((mix & 1u) != 0u)
            ? v8_mix_a(b ^ mix, k0 ^ 0x62a9d315u)
            : v8_mix_b(b + mix, k0 + 0xd147a839u);
        uint32_t tmp = a;
        a = st ^ (mix >> 11);
        b = tmp + rotl32(k0, 13u);
    }

    // 5. C++20 RAII + throw/catch finalizer inside the virtualized function.
    try {
        ScopeMix guard(a, b ^ 0x8d02f4c9u);
        throw_bounce(a ^ b ^ 0x43a67b1du);
    } catch (const StepBounce &e) {
        b ^= rotl32(e.delta, 3u);
    }

    uint64_t expected = (static_cast<uint64_t>(b) << 32) | static_cast<uint64_t>(a);
    return (response == expected) ? 1u : 0u;
}

// Non-oracle stream MAC combining `<4 x float>` SLP vector mixing inside the VM
// with delegation across the VM -> local-callee boundary.
LYRA_OBFUSCATE("preset=vm-hardened,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V8_NOINLINE
uint32_t v8_stream_mac(uint32_t seed, uint32_t mode, uint32_t rounds) noexcept {
    uint32_t salt = 0x5d81e429u ^ (mode * 0x3b71e49du);
    uint32_t tag = slp_float4_mix(seed, salt) ^ ((mode + 1u) * 0x4b73e19du);
    return v8_sponge(seed, salt, tag, rounds);
}

}  // extern "C"
