// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Held-Out Suite v12 ("v12_dsp_codec") — TU 1 (DSP Filter, 24-Case VM FSM,
// 128-Bit SLP <16 x i8> Vector & VM Frame Seal).
// Pure signal-processing / audio-telemetry codec benchmark exercising Tiers
// 60-62 end-to-end: deferred split-share table accumulation (Kogge-Stone A2B),
// cross-parameter & return context entanglement, VM Round 4 PoolCtx + fused
// @__lyra_vm_read_f_* outlining, balanced 24-case VM switch splitting, 128-bit
// closed SLP <16 x i8> vector scalarization, and chained RAII + C++20 catch.

#include <cstdint>
#include <cstring>

#include "lyra.h"

#if defined(__clang__) || defined(__GNUC__)
#define V12_NOINLINE __attribute__((noinline))
#else
#define V12_NOINLINE
#endif

namespace {

// 16-entry FIR filter coefficient table directly indexed by non-VM and VM
// filter routines so --array-encode-indexed applies deferred split-share fusion.
static const uint32_t CODEC_COEFF_LUT[16] = {
    0x6b2f8d41u, 0x94e1c37bu, 0x3d7a592fu, 0xc853a61du,
    0x519e7b83u, 0xe247d965u, 0x7a6c2f19u, 0xb5814e3du,
    0x4c93f1a7u, 0xd72b8653u, 0x2954e8cdu, 0x8f36a791u,
    0x63d85c2bu, 0xa17f94e5u, 0x38b261d7u, 0xc4693a8fu,
};

struct FrameTapEvent {
    uint32_t delta;
};

struct OuterTapScope {
    uint32_t &slot;
    uint32_t mask;
    OuterTapScope(uint32_t &s, uint32_t m) noexcept : slot(s), mask(m) {}
    ~OuterTapScope() noexcept {
        uint32_t v = slot ^ mask;
        slot = ((v << 7) | (v >> 25)) + 0x5d84c92bu;
    }
};

struct InnerTapScope {
    uint32_t &slot;
    uint32_t mask;
    InnerTapScope(uint32_t &s, uint32_t m) noexcept : slot(s), mask(m) {}
    ~InnerTapScope() noexcept {
        uint32_t v = slot ^ mask;
        slot = ((v << 5) | (v >> 27)) + 0x4b73e19du;
    }
};

static inline uint32_t rotl32(uint32_t x, uint32_t r) noexcept {
    r &= 31u;
    return r == 0u ? x : ((x << r) | (x >> (32u - r)));
}

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V12_NOINLINE
static uint32_t codec_mix_lo(uint32_t x, uint32_t y) noexcept {
    uint32_t t = (x ^ 0x5c3a81e7u) * 0x6b92d473u;
    t ^= rotl32(y + 0x84e739c5u, 11u);
    return t + ((x >> 5) ^ (y << 7));
}

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V12_NOINLINE
static uint32_t codec_mix_hi(uint32_t x, uint32_t y) noexcept {
    uint32_t t = (x + 0xa37c4e91u) * 0x59d6b83fu;
    t += rotl32(y ^ 0x71b594d3u, 13u);
    return t ^ ((x << 5) + (y >> 9));
}

V12_NOINLINE
static void raise_tap_event(uint32_t delta) {
    throw FrameTapEvent{delta};
}

// Non-VM hot-loop FIR coefficient consumer hardened by Tier 60 deferred
// split-share table fusion + cross-parameter/return context entanglement.
LYRA_OBFUSCATE("preset=balanced,pass=array-encode-indexed,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V12_NOINLINE
static uint32_t codec_lut_filter(uint32_t s0, uint32_t s1, uint32_t s2, uint32_t steps) noexcept {
    uint32_t n = steps < 6u ? 6u : (steps > 24u ? 24u : steps);
    uint32_t a = s0 ^ CODEC_COEFF_LUT[9u];
    uint32_t b = s1 + CODEC_COEFF_LUT[14u];
    uint32_t c = s2 ^ CODEC_COEFF_LUT[4u];
    uint32_t d = (s0 + s1 + s2) ^ CODEC_COEFF_LUT[11u];
    for (uint32_t i = 0u; i < n; ++i) {
        uint32_t k0 = CODEC_COEFF_LUT[(a ^ i) & 15u];
        uint32_t k1 = CODEC_COEFF_LUT[((b >> 5) + i * 3u) & 15u];
        uint32_t m0 = rotl32(a ^ k0, 7u) + (b * 0x7d49c62bu);
        uint32_t m1 = rotl32(c + k1, 11u) ^ (d * 0x6e85a3d7u);
        uint32_t na = codec_mix_lo(m0 ^ c, k1 ^ i);
        uint32_t nb = codec_mix_hi(m1 + a, k0 + i * 0x5b63d497u);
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

// Explicit opt-out ABI baseline control.
LYRA_NO_OBFUSCATE
V12_NOINLINE
uint32_t codec_abi_scale(uint32_t sample) noexcept {
    return (sample * 0x000d0001u) ^ 0x0000c0c0u;
}

// Tier 62: 24-case codec opcode FSM virtualized inside --vm-opaque-dispatch
// via balanced binary switch splitting (>16 cases -> <=16-case sub-switches).
LYRA_OBFUSCATE("preset=vm-hardened,strict")
V12_NOINLINE
uint32_t codec_opcode_fsm(uint32_t opcode, uint32_t acc) noexcept {
    uint32_t out = acc;
    switch (opcode & 31u) {
        case 0u:  out = (acc ^ 0x3b7192d5u) + 0x19u; break;
        case 1u:  out = (acc + 0x5e83a461u) ^ 0x2bu; break;
        case 2u:  out = rotl32(acc ^ 0x72c5b893u, 3u); break;
        case 3u:  out = (acc * 0x00010035u) ^ 0x419d273bu; break;
        case 4u:  out = (acc - 0x61a4d379u) + (acc >> 7); break;
        case 5u:  out = rotl32(acc + 0x83b7e24du, 5u); break;
        case 6u:  out = (acc ^ 0x95c2f16bu) * 3u; break;
        case 7u:  out = (acc + 0xa7d41983u) ^ (acc >> 11); break;
        case 8u:  out = rotl32(acc ^ 0xb9e63725u, 7u); break;
        case 9u:  out = (acc - 0xcbf85947u) ^ 0x9du; break;
        case 10u: out = (acc ^ 0xd10a7b69u) + (acc << 3); break;
        case 11u: out = rotl32(acc + 0xe31c9d8bu, 9u); break;
        case 12u: out = (acc * 0x0001006du) + 0x528f3a17u; break;
        case 13u: out = (acc ^ 0xf52ebfa1u) - (acc >> 5); break;
        case 14u: out = rotl32(acc ^ 0x1740d1c3u, 11u); break;
        case 15u: out = (acc + 0x2952f3e5u) ^ (acc << 5); break;
        case 16u: out = (acc - 0x3b641507u) * 5u; break;
        case 17u: out = rotl32(acc + 0x4d763729u, 13u); break;
        case 18u: out = (acc ^ 0x5f88594bu) + (acc >> 13); break;
        case 19u: out = (acc + 0x719a7b6du) ^ 0xe7u; break;
        case 20u: out = rotl32(acc ^ 0x83ac9d8fu, 15u); break;
        case 21u: out = (acc * 0x00010099u) ^ 0x64b2d853u; break;
        case 22u: out = (acc - 0x95bebfa1u) + (acc << 7); break;
        case 23u: out = rotl32(acc + 0xa7d0d1c3u, 17u); break;
        default:  out = (acc ^ 0x55aacc33u) + ((opcode & 31u) * 0x9e3779b1u); break;
    }
    return out ^ (out >> 16);
}

// Tier 62: 128-bit closed SLP <16 x i8> byte-lane filter virtualized inside
// --vm-opaque-dispatch via 16-lane i8 scalarization.
LYRA_OBFUSCATE("preset=vm-hardened,strict")
V12_NOINLINE
uint32_t codec_simd16_fold(uint64_t lo, uint64_t hi, uint8_t bias) noexcept {
    static const uint8_t LANE_BIAS[16] = {
        0x13u, 0x27u, 0x3bu, 0x4fu, 0x63u, 0x77u, 0x8bu, 0x9fu,
        0xb3u, 0xc7u, 0xdbu, 0xefu, 0x1du, 0x31u, 0x45u, 0x59u,
    };
    uint8_t buf[16];
    for (int i = 0; i < 8; ++i) {
        buf[i] = static_cast<uint8_t>((lo >> (i * 8)) & 0xffu);
        buf[i + 8] = static_cast<uint8_t>((hi >> (i * 8)) & 0xffu);
    }
    uint8_t out[16];
    for (int i = 0; i < 16; ++i) {
        uint8_t v = static_cast<uint8_t>((buf[i] ^ bias) + LANE_BIAS[i]);
        out[15 - i] = static_cast<uint8_t>(v ^ static_cast<uint8_t>(v >> 4));
    }
    uint32_t acc = 0u;
    for (int i = 0; i < 16; ++i) {
        acc = rotl32(acc ^ static_cast<uint32_t>(out[i]), 5u) +
              (static_cast<uint32_t>(out[i]) * 17u);
    }
    return acc;
}

// Cross-TU DSP filter entry exported for TU 2 band-selection routines.
V12_NOINLINE
uint32_t codec_filter_export(uint32_t s0, uint32_t s1, uint32_t s2, uint32_t steps) noexcept {
    return codec_lut_filter(s0, s1, s2, steps);
}

// Frame checksum combiner exercising deferred split-share LUT, masked IEEE-754
// double, zero-libcall 128-bit divrem, VM Round 4 small-loop PoolCtx outlining,
// cross-arg entangled helpers, and chained RAII + multi-block C++20 catch.
LYRA_OBFUSCATE("preset=vm-hardened,pass=array-encode-indexed,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V12_NOINLINE
uint32_t codec_frame_seal(uint64_t frame_id, uint64_t expected_crc) noexcept {
    uint32_t a = static_cast<uint32_t>(frame_id) ^ CODEC_COEFF_LUT[9u];
    uint32_t b = static_cast<uint32_t>(frame_id >> 32) ^ CODEC_COEFF_LUT[14u];
    uint32_t c = (a ^ b) + 0x4b7d9263u;

    double fa = static_cast<double>(a & 0xffffu) * 1.25;
    double fb = static_cast<double>(b & 0xffffu) * 0.75;
    double fc = fa + fb;
    uint64_t fbits = 0ULL;
    std::memcpy(&fbits, &fc, sizeof(fbits));
    a ^= static_cast<uint32_t>(fbits >> 32) ^ static_cast<uint32_t>(fbits);

    unsigned __int128 num =
        ((static_cast<unsigned __int128>(b) << 96) |
         (static_cast<unsigned __int128>(a) << 64) |
         static_cast<unsigned __int128>(frame_id)) ^
        ((static_cast<unsigned __int128>(0x5d8b3e197a6c4f27ULL) << 64) |
         static_cast<unsigned __int128>(0xb396d548e1c2a793ULL));
    unsigned __int128 den =
        (static_cast<unsigned __int128>(0x0000000100000000ULL | (a & 0xffffu)) << 32) |
        static_cast<unsigned __int128>(0x7b39e64du | 1u);
    unsigned __int128 quot = num / den;
    unsigned __int128 rem = num % den;
    a ^= static_cast<uint32_t>(quot) ^ static_cast<uint32_t>(quot >> 64);
    b ^= static_cast<uint32_t>(rem) ^ static_cast<uint32_t>(rem >> 32);

#if defined(__clang__)
#pragma clang loop unroll(disable)
#endif
    for (uint32_t r = 0u; r < 4u; ++r) {
        uint32_t k0 = CODEC_COEFF_LUT[(a ^ r) & 15u];
        uint32_t mix = rotl32(a ^ k0, 7u) + (b * 0x7d49c62bu) + c;
        uint32_t st = ((mix & 1u) != 0u)
            ? codec_mix_lo(b ^ mix, k0 ^ 0x6a4e91d7u)
            : codec_mix_hi(b + mix, k0 + 0xc583a249u);
        uint32_t next_a = st ^ (mix >> 9);
        uint32_t next_b = a + rotl32(k0 ^ c, 11u);
        uint32_t next_c = rotl32(c ^ st, 7u) + k0;
        a = next_a;
        b = next_b;
        c = next_c;
    }

    try {
        OuterTapScope outer(a, b ^ 0x8c51e3a9u);
        InnerTapScope inner(c, a ^ 0x3b74d925u);
        raise_tap_event(a ^ b ^ c ^ 0x62d9f417u);
    } catch (const FrameTapEvent &e) {
        if ((e.delta & 1u) != 0u) {
            b ^= rotl32(e.delta ^ c, 3u) + 0x39e5c4a7u;
        } else {
            b ^= rotl32(e.delta + c, 7u) ^ 0x6b73e19du;
        }
    }

    uint64_t computed =
        (static_cast<uint64_t>(b) << 32) | static_cast<uint64_t>(a ^ (c & 0xffffu));
    return (expected_crc == computed) ? 1u : 0u;
}

// Primary DSP stream checksum combining 24-case VM FSM, 128-bit SLP vector VM,
// and deferred split-share FIR filter consumer.
LYRA_OBFUSCATE("preset=vm-hardened,pass=array-encode-indexed,pass=arg-encode,pass=arg-pack,pass=indirect-call,strict")
V12_NOINLINE
uint32_t codec_dsp_stream(uint32_t seed, uint32_t channel, uint32_t steps) noexcept {
    uint32_t ch_salt = 0x7d82e541u ^ (channel * 0x7d49c62bu);
    uint32_t fsm_tag = codec_opcode_fsm((seed ^ channel) & 31u, ch_salt);
    uint64_t lo = (static_cast<uint64_t>(fsm_tag) << 32) | static_cast<uint64_t>(seed);
    uint64_t hi = (static_cast<uint64_t>(ch_salt) << 32) | static_cast<uint64_t>(seed ^ ch_salt);
    uint32_t simd_tag = codec_simd16_fold(lo, hi, static_cast<uint8_t>((channel * 37u) ^ 0x5au));
    uint32_t tag = fsm_tag ^ simd_tag ^ ((channel + 1u) * 0x59d6b83fu);
    return codec_lut_filter(seed, ch_salt, tag, steps);
}

}  // extern "C"
