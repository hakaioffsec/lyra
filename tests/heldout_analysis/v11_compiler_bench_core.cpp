// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Held-Out Suite v11 ("v11_compiler_bench") — TU 1 (DSP Fold, LUT & VM EH).
// Neutral compiler-verification benchmark exercising Tier 56 hardened non-VM
// --array-encode-indexed keystreams (dual-identity opaque zero, quadratic
// rolling key schedule, inline MBA key reconstruction, Klimov-Shamir pow2
// permutation, and rotated shift-quadratic element decoding) alongside VM
// ConstantFP pooling, 3-output loop SuperDag fusion, nonlinear --arg-encode,
// and chained RAII + multi-block C++20 catch inside VM.

#include <cstdint>
#include <cstring>

#include "lyra.h"

#if defined(__clang__) || defined(__GNUC__)
#define V11_NOINLINE __attribute__((noinline))
#else
#define V11_NOINLINE
#endif

namespace {

// Direct-indexed lookup table with no standalone getter wrapper so
// --array-encode-indexed fuses split-share decoding directly into consumers.
static const uint32_t BENCH_LUT[16] = {
    0x7c4a91d3u, 0x3e85b629u, 0xb1f26d47u, 0x49c817e5u,
    0xd623a89bu, 0x859e4c1fu, 0x2b71f36du, 0xe4198a53u,
    0x68d43e79u, 0xa73c59e1u, 0x1f62c84bu, 0x95a8712du,
    0x53e7b49fu, 0xc2916837u, 0x4d76e2a9u, 0x8b149f65u,
};

struct StepEvent {
    uint32_t delta;
};

struct OuterScope {
    uint32_t &slot;
    uint32_t mask;
    OuterScope(uint32_t &s, uint32_t m) noexcept : slot(s), mask(m) {}
    ~OuterScope() noexcept {
        uint32_t v = slot ^ mask;
        slot = ((v << 7) | (v >> 25)) + 0x62b0e48du;
    }
};

struct InnerScope {
    uint32_t &slot;
    uint32_t mask;
    InnerScope(uint32_t &s, uint32_t m) noexcept : slot(s), mask(m) {}
    ~InnerScope() noexcept {
        uint32_t v = slot ^ mask;
        slot = ((v << 5) | (v >> 27)) + 0x3f96d52bu;
    }
};

static inline uint32_t rotl32(uint32_t x, uint32_t r) noexcept {
    r &= 31u;
    return r == 0u ? x : ((x << r) | (x >> (32u - r)));
}

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V11_NOINLINE
static uint32_t bench_mix_a(uint32_t x, uint32_t y) noexcept {
    uint32_t t = (x ^ 0x6d4b92c1u) * 0x4e83a759u;
    t ^= rotl32(y + 0x91d528e7u, 11u);
    return t + ((x >> 5) ^ (y << 7));
}

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V11_NOINLINE
static uint32_t bench_mix_b(uint32_t x, uint32_t y) noexcept {
    uint32_t t = (x + 0xb58d3f73u) * 0x7a49c62bu;
    t += rotl32(y ^ 0x58e38c61u, 13u);
    return t ^ ((x << 5) + (y >> 9));
}

// 4-lane IEEE-754 float mixing virtualized inside the opaque-dispatch VM.
LYRA_OBFUSCATE("preset=vm-hardened,strict")
V11_NOINLINE
static uint32_t bench_float4_accum(uint32_t seed, uint32_t lane_salt) noexcept {
    float a[4] = {
        static_cast<float>(seed & 0xffu) * 0.5f + 1.25f,
        static_cast<float>((seed >> 8) & 0xffu) * 0.25f + 2.5f,
        static_cast<float>((seed >> 16) & 0xffu) * 0.5f + 3.75f,
        static_cast<float>((seed >> 24) & 0xffu) * 0.25f + 4.5f,
    };
    float b[4] = {
        static_cast<float>(lane_salt & 0xffu) * 0.25f + 0.5f,
        static_cast<float>((lane_salt >> 8) & 0xffu) * 0.5f + 1.0f,
        static_cast<float>((lane_salt >> 16) & 0xffu) * 0.25f + 1.5f,
        static_cast<float>((lane_salt >> 24) & 0xffu) * 0.5f + 2.0f,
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

V11_NOINLINE
static void raise_step_event(uint32_t delta) {
    throw StepEvent{delta};
}

// Non-VM hot-loop LUT consumer hardened by Tier 56 --array-encode-indexed.
LYRA_OBFUSCATE("preset=balanced,pass=array-encode-indexed,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V11_NOINLINE
static uint32_t bench_lut_fold(uint32_t s0, uint32_t s1, uint32_t s2, uint32_t steps) noexcept {
    uint32_t n = steps < 6u ? 6u : (steps > 24u ? 24u : steps);
    uint32_t a = s0 ^ BENCH_LUT[9u];
    uint32_t b = s1 + BENCH_LUT[14u];
    uint32_t c = s2 ^ BENCH_LUT[4u];
    uint32_t d = (s0 + s1 + s2) ^ BENCH_LUT[11u];
    for (uint32_t i = 0u; i < n; ++i) {
        uint32_t k0 = BENCH_LUT[(a ^ i) & 15u];
        uint32_t k1 = BENCH_LUT[((b >> 5) + i * 3u) & 15u];
        uint32_t m0 = rotl32(a ^ k0, 7u) + (b * 0x6f82d4a9u);
        uint32_t m1 = rotl32(c + k1, 11u) ^ (d * 0x5d93e2b7u);
        uint32_t na = bench_mix_a(m0 ^ c, k1 ^ i);
        uint32_t nb = bench_mix_b(m1 + a, k0 + i * 0x4c75a383u);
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
V11_NOINLINE
uint32_t bench_abi_checksum(uint32_t x) noexcept {
    return (x * 0x000b0001u) ^ 0x0000b0b0u;
}

// Cross-TU fold helper exported for TU 2 dispatch/header routines.
V11_NOINLINE
uint32_t bench_fold_export(uint32_t s0, uint32_t s1, uint32_t s2, uint32_t steps) noexcept {
    return bench_lut_fold(s0, s1, s2, steps);
}

// Frame checksum verifier combining split-encoded LUT access, masked double FP,
// wide 128-bit zero-libcall divrem, 3-output loop SuperDag, nonlinear --arg-encode,
// and chained RAII + multi-block C++20 catch inside VM.
LYRA_OBFUSCATE("preset=vm-hardened,pass=array-encode-indexed,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V11_NOINLINE
uint32_t bench_frame_verify(uint64_t frame_id, uint64_t expected_crc) noexcept {
    uint32_t a = static_cast<uint32_t>(frame_id) ^ BENCH_LUT[9u];
    uint32_t b = static_cast<uint32_t>(frame_id >> 32) ^ BENCH_LUT[14u];
    uint32_t c = (a ^ b) + 0x3c8e7529u;

    double fa = static_cast<double>(a & 0xffffu) * 1.5;
    double fb = static_cast<double>(b & 0xffffu) * 0.625;
    double fc = fa + fb;
    uint64_t fbits = 0ULL;
    std::memcpy(&fbits, &fc, sizeof(fbits));
    a ^= static_cast<uint32_t>(fbits >> 32) ^ static_cast<uint32_t>(fbits);

    unsigned __int128 num =
        ((static_cast<unsigned __int128>(b) << 96) |
         (static_cast<unsigned __int128>(a) << 64) |
         static_cast<unsigned __int128>(frame_id)) ^
        ((static_cast<unsigned __int128>(0x6f9c4d258b7e3a81ULL) << 64) |
         static_cast<unsigned __int128>(0xc583ea27f4b692d7ULL));
    unsigned __int128 den =
        (static_cast<unsigned __int128>(0x0000000100000000ULL | (a & 0xffffu)) << 32) |
        static_cast<unsigned __int128>(0x8c48f52bu | 1u);
    unsigned __int128 quot = num / den;
    unsigned __int128 rem = num % den;
    a ^= static_cast<uint32_t>(quot) ^ static_cast<uint32_t>(quot >> 64);
    b ^= static_cast<uint32_t>(rem) ^ static_cast<uint32_t>(rem >> 32);

#if defined(__clang__)
#pragma clang loop unroll(disable)
#endif
    for (uint32_t r = 0u; r < 4u; ++r) {
        uint32_t k0 = BENCH_LUT[(a ^ r) & 15u];
        uint32_t mix = rotl32(a ^ k0, 7u) + (b * 0x6f82d4a9u) + c;
        uint32_t st = ((mix & 1u) != 0u)
            ? bench_mix_a(b ^ mix, k0 ^ 0x7b5f82e3u)
            : bench_mix_b(b + mix, k0 + 0xd694b357u);
        uint32_t next_a = st ^ (mix >> 9);
        uint32_t next_b = a + rotl32(k0 ^ c, 11u);
        uint32_t next_c = rotl32(c ^ st, 7u) + k0;
        a = next_a;
        b = next_b;
        c = next_c;
    }

    try {
        OuterScope outer(a, b ^ 0x9d62f4b5u);
        InnerScope inner(c, a ^ 0x4c85e037u);
        raise_step_event(a ^ b ^ c ^ 0x73ea0521u);
    } catch (const StepEvent &e) {
        if ((e.delta & 1u) != 0u) {
            b ^= rotl32(e.delta ^ c, 3u) + 0x2af6d5b7u;
        } else {
            b ^= rotl32(e.delta + c, 7u) ^ 0x5c84f2afu;
        }
    }

    uint64_t computed =
        (static_cast<uint64_t>(b) << 32) | static_cast<uint64_t>(a ^ (c & 0xffffu));
    return (expected_crc == computed) ? 1u : 0u;
}

LYRA_OBFUSCATE("preset=vm-hardened,pass=array-encode-indexed,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V11_NOINLINE
uint32_t bench_dsp_checksum(uint32_t seed, uint32_t lane, uint32_t steps) noexcept {
    uint32_t lane_salt = 0x8e93f653u ^ (lane * 0x6f82d4a9u);
    unsigned __int128 num64 =
        ((static_cast<unsigned __int128>(seed) << 32) | static_cast<unsigned __int128>(lane_salt)) ^
        static_cast<unsigned __int128>(0x5d8f3b86c92e741aULL);
    unsigned __int128 den64 =
        static_cast<unsigned __int128>(0x00010001u | (lane_salt & 0xffffu));
    uint32_t fast64 = static_cast<uint32_t>(num64 / den64) ^ static_cast<uint32_t>(num64 % den64);
    uint32_t tag = bench_float4_accum(seed, lane_salt) ^ fast64 ^ ((lane + 1u) * 0x7a49c62bu);
    return bench_lut_fold(seed, lane_salt, tag, steps);
}

}  // extern "C"
