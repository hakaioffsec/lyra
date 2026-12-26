// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Held-Out Suite v13 ("v13_telemetry_router") — TU 1 (Virtual Telemetry Stage,
// Threaded-VM Packet Router with Dynamic Shifts/Saturating/Popcount/Dense
// Switch/Dark Branch, Indexed Gain Table, & VM Frame Seal).
// Pure sensor/telemetry routing benchmark with zero security vocabulary,
// exercising Tiers 68-85 end-to-end (direct-threaded VM, zero-plaintext split
// shares, dynamic barrel shifts, saturating/ctpop intrinsics, dark-branch
// preimage coupling, hot-loop virtual dispatch awareness, and array encoding).

#include <cstdint>
#include <cstring>

#include "lyra.h"

#if defined(__clang__) || defined(__GNUC__)
#define V13_NOINLINE __attribute__((noinline))
#else
#define V13_NOINLINE
#endif

namespace {

static const uint32_t SENSOR_GAIN_LUT[16] = {
    0x73c1a549u, 0x8a4e2d93u, 0x4f91b62du, 0xd528c7a1u,
    0x628b4f3du, 0x91e53c7bu, 0x3a74d815u, 0xc962f187u,
    0x5e19a4c3u, 0xe473b829u, 0x2b58d9e1u, 0xb846e35fu,
    0x419cf26bu, 0xa7358d19u, 0x86d24b73u, 0xf2a9614du,
};

struct StageEvent {
    uint32_t delta;
};

struct StageScopeGuard {
    uint32_t &slot;
    uint32_t mask;
    StageScopeGuard(uint32_t &s, uint32_t m) noexcept : slot(s), mask(m) {}
    ~StageScopeGuard() noexcept {
        uint32_t v = slot ^ mask;
        slot = ((v << 7) | (v >> 25)) + 0x4e93c71du;
    }
};

static inline uint32_t rotl32(uint32_t x, uint32_t r) noexcept {
    r &= 31u;
    return r == 0u ? x : ((x << r) | (x >> (32u - r)));
}

static inline uint64_t rotl64(uint64_t x, uint32_t r) noexcept {
    r &= 63u;
    return r == 0u ? x : ((x << r) | (x >> (64u - r)));
}

struct TelemetryStage {
    virtual ~TelemetryStage() = default;
    // Hot virtual method invoked 100k times inside telemetry_vtable_bench:
    // exercises Tier 72 VtableSlotIndex hot-loop indirect-call awareness so
    // non-trivial constants inside the virtual method avoid 512-bit RSA traps
    // in hot loops while staying constant-blinded.
    virtual uint32_t apply_gain(uint32_t sample, uint32_t idx) const noexcept = 0;
    // Cold virtual method with a calibration tag (remains eligible for full
    // non-VM protection outside hot loops).
    virtual uint32_t stage_id() const noexcept = 0;
};

struct LinearGainStage final : TelemetryStage {
    V13_NOINLINE
    uint32_t apply_gain(uint32_t sample, uint32_t idx) const noexcept override {
        uint32_t g = SENSOR_GAIN_LUT[idx & 15u];
        uint32_t mixed = (sample ^ g) * 0x5c3a81e7u;
        if (mixed == 0x6f4a8c31u) {
            mixed ^= 0x91e53c7bu;
        }
        return rotl32(mixed, 9u) ^ (g >> 3);
    }

    V13_NOINLINE
    uint32_t stage_id() const noexcept override {
        return 0x51a7c93du;
    }
};

struct AdaptiveGainStage final : TelemetryStage {
    V13_NOINLINE
    uint32_t apply_gain(uint32_t sample, uint32_t idx) const noexcept override {
        uint32_t g = SENSOR_GAIN_LUT[(idx + 5u) & 15u];
        uint32_t mixed = (sample + g) * 0x6b92d473u;
        if (mixed == 0x7a5c39d3u) {
            mixed += 0x4f91b62du;
        }
        return rotl32(mixed, 13u) + (g >> 5);
    }

    V13_NOINLINE
    uint32_t stage_id() const noexcept override {
        return 0x82b4d6e3u;
    }
};

static const LinearGainStage kLinearStage{};
static const AdaptiveGainStage kAdaptiveStage{};

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V13_NOINLINE
static uint32_t route_mix_lo(uint32_t x, uint32_t y) noexcept {
    uint32_t t = (x ^ 0x4c93f1a7u) * 0x6b92d473u;
    t ^= rotl32(y + 0x73c1a549u, 11u);
    return t + ((x >> 5) ^ (y << 7));
}

LYRA_OBFUSCATE("preset=balanced,pass=arg-encode,pass=arg-pack,strict")
V13_NOINLINE
static uint32_t route_mix_hi(uint32_t x, uint32_t y) noexcept {
    uint32_t t = (x + 0x8a4e2d93u) * 0x59d6b83fu;
    t += rotl32(y ^ 0x628b4f3du, 13u);
    return t ^ ((x << 5) + (y >> 9));
}

V13_NOINLINE
static void raise_stage_event(uint32_t delta) {
    throw StageEvent{delta};
}

}  // namespace

extern "C" {

LYRA_NO_OBFUSCATE
V13_NOINLINE
uint32_t telemetry_abi_scale(uint32_t x) noexcept {
    return (x * 0x000b0001u) ^ 0x0000a5a5u;
}

// Threaded-VM packet router exercising Tiers 69-84:
// - 6-case dense switch (`SwitchDense` + branchless clamp + dual-check)
// - Dynamic shift amount (`<<`, `>>`, `rotl32`) + `__builtin_popcount` (`ctpop`)
// - Saturating unsigned add + signed min/max clamp + ordered range checks
// - One-way dark-branch match on calibration packet ID (`0x6f4a8c31d9b2e573ULL`)
LYRA_VM
V13_NOINLINE
uint64_t telemetry_route_packet(uint64_t pkt_id, uint64_t payload,
                                uint32_t shift_amt) noexcept {
    uint32_t s = shift_amt & 31u;
    uint32_t lo = static_cast<uint32_t>(payload);
    uint32_t hi = static_cast<uint32_t>(payload >> 32);
    uint32_t shifted = ((lo << s) ^ (hi >> s)) + rotl32(lo ^ hi, s);
    uint32_t pop = static_cast<uint32_t>(__builtin_popcount(shifted));
    uint32_t clamped = (lo > 0xf0000000u) ? 0xffffffffu : (lo + 0x0fffffffu);
    int32_t slo = static_cast<int32_t>(lo);
    int32_t shi = static_cast<int32_t>(hi);
    int32_t smn = (slo < shi) ? slo : shi;
    uint64_t acc = (payload ^ 0x517cc1b727220a95ULL) * 0x9e3779b97f4a7c15ULL;
    acc ^= (static_cast<uint64_t>(shifted ^ pop) << 32) |
           static_cast<uint64_t>(clamped ^ static_cast<uint32_t>(smn));

    uint32_t lane = static_cast<uint32_t>(pkt_id & 7ULL);
    switch (lane) {
        case 0u:
            acc = rotl64(acc + 0xa54ff53a5f1d36f1ULL, 11u);
            break;
        case 1u:
            acc = (acc * 0xbf58476d1ce4e5b9ULL) ^ 0x6a09e667f3bcc908ULL;
            break;
        case 2u:
            acc = rotl64(acc ^ 0x3c6ef372fe94f82bULL, 17u) + (payload >> 7);
            break;
        case 3u:
            acc = (acc + 0x9b05688c2b3e6c1fULL) * 0x94d049bb133111ebULL;
            break;
        case 4u:
            acc = rotl64(acc - 0x1f83d9abfb41bd6bULL, 23u) ^ pkt_id;
            break;
        case 5u:
            acc = (acc ^ 0x5be0cd19137e2179ULL) * 0x2545f4914f6cdd1dULL;
            break;
        default:
            acc = rotl64(acc ^ pkt_id, 5u) + 0xbb67ae8584caa73bULL;
            break;
    }

#ifndef V13_TARGET_PKT
#define V13_TARGET_PKT 0x6f4a8c31d9b2e573ULL
#endif
    if (pkt_id == V13_TARGET_PKT) {
        uint64_t p = (payload ^ 0x3b7e91c4a652d80fULL) * 0xbf58476d1ce4e5b9ULL;
        p ^= rotl64(acc, 19u);
        return 0x2000000000000000ULL | (p & 0x0fffffffffffffffULL);
    }
    return acc ^ (acc >> 29);
}

// Threaded-VM frame seal reading the indexed constant gain table.
LYRA_VM
V13_NOINLINE
uint32_t telemetry_frame_seal(uint64_t frame_id,
                              uint64_t expected_crc) noexcept {
    uint32_t a = static_cast<uint32_t>(frame_id) ^ SENSOR_GAIN_LUT[9];
    uint32_t b = static_cast<uint32_t>(frame_id >> 32) ^ SENSOR_GAIN_LUT[14];
    uint32_t c = (a + b) ^ SENSOR_GAIN_LUT[3];
    for (uint32_t r = 0u; r < 4u; ++r) {
        uint32_t k0 = SENSOR_GAIN_LUT[(a ^ r) & 15u];
        uint32_t mix = rotl32(a ^ k0, 7u) + (b * 0x6b92d473u) + c;
        uint32_t na = b ^ (mix + 0x73c1a549u);
        uint32_t nb = c + rotl32(mix ^ k0, 11u);
        uint32_t nc = a ^ (mix >> 5) ^ (r * 0x59d6b83fu);
        a = na;
        b = nb;
        c = nc;
    }
    uint64_t computed =
        (static_cast<uint64_t>(b) << 32) | static_cast<uint64_t>(a ^ (c & 0xffffu));
    return (expected_crc == computed) ? 1u : 0u;
}

LYRA_OBFUSCATE("preset=balanced,pass=array-encode,pass=array-encode-indexed,pass=indirect-global-extended,strict")
V13_NOINLINE
uint32_t telemetry_lut_filter(uint32_t s0, uint32_t s1, uint32_t s2,
                              uint32_t steps) noexcept {
    uint32_t n = (steps < 6u) ? 6u : ((steps > 24u) ? 24u : steps);
    uint32_t a = s0 ^ SENSOR_GAIN_LUT[9];
    uint32_t b = s1 + SENSOR_GAIN_LUT[14];
    uint32_t c = s2 ^ SENSOR_GAIN_LUT[4];
    uint32_t d = (s0 + s1 + s2) ^ SENSOR_GAIN_LUT[11];
    for (uint32_t i = 0u; i < n; ++i) {
        uint32_t k0 = SENSOR_GAIN_LUT[(a ^ i) & 15u];
        uint32_t k1 = SENSOR_GAIN_LUT[((b >> 3) + i) & 15u];
        uint32_t mix = rotl32(a + k0, 5u) ^ (b * 0x6b92d473u) ^ k1;
        uint32_t na = b ^ mix;
        uint32_t nb = c + rotl32(mix, 11u);
        uint32_t nc = d ^ (mix + 0x4c93f1a7u);
        uint32_t nd = a + (mix >> 7);
        a = na;
        b = nb;
        c = nc;
        d = nd;
    }
    return (a ^ b) + (c ^ d);
}

// Hot-loop virtual dispatch pipeline: calls virtual apply_gain() through
// base-class pointers so Tier 72 VtableSlotIndex prevents 512-bit RSA slowdown
// inside the virtual overrides.
V13_NOINLINE
uint32_t telemetry_vtable_bench(uint32_t seed, uint32_t iters) noexcept {
    const TelemetryStage *stages[2] = {&kLinearStage, &kAdaptiveStage};
    uint32_t acc = seed ^ stages[0]->stage_id() ^ stages[1]->stage_id();
    for (uint32_t i = 0u; i < iters; ++i) {
        const TelemetryStage *st = stages[i & 1u];
        acc ^= st->apply_gain(acc + i, i);
    }
    return acc;
}

V13_NOINLINE
uint32_t telemetry_stream_fold(uint32_t seed, uint32_t channel,
                               uint32_t steps) noexcept {
    uint32_t ch_salt = 0x73c1a549u ^ (channel * 0x6b92d473u);
    uint32_t mixed = route_mix_lo(seed, ch_salt) ^ route_mix_hi(ch_salt, seed);
    if ((channel & 1u) != 0u) {
        try {
            StageScopeGuard guard(mixed, 0x3a74d815u);
            raise_stage_event(ch_salt ^ 0x419cf26bu);
        } catch (const StageEvent &ev) {
            mixed ^= ev.delta;
        }
    }
    return telemetry_lut_filter(seed, ch_salt, mixed, steps);
}

}  // extern "C"
