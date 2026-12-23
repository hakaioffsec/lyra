// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Portable native C++20 driver for Held-Out Suite v12 ("v12_dsp_codec").

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static uint64_t now_ns() {
    LARGE_INTEGER freq, counter;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    return static_cast<uint64_t>((counter.QuadPart * 1000000000ULL) /
                                 static_cast<uint64_t>(freq.QuadPart));
}
#else
#include <time.h>
static uint64_t now_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<uint64_t>(ts.tv_nsec);
}
#endif

extern "C" {
uint32_t codec_abi_scale(uint32_t sample) noexcept;
uint32_t codec_opcode_fsm(uint32_t opcode, uint32_t acc) noexcept;
uint32_t codec_simd16_fold(uint64_t lo, uint64_t hi, uint8_t bias) noexcept;
uint32_t codec_band_select(uint64_t profile_id, uint32_t band) noexcept;
uint32_t codec_sync_header80(const uint8_t *buf, size_t len, uint32_t seed) noexcept;
uint32_t codec_frame_seal(uint64_t frame_id, uint64_t expected_crc) noexcept;
uint32_t codec_dsp_stream(uint32_t seed, uint32_t channel, uint32_t steps) noexcept;
}

int main() {
    uint32_t oracle = 0u;
    for (uint32_t ch = 0u; ch < 4u; ++ch) {
        for (uint32_t s = 1u; s <= 16u; ++s) {
            oracle ^= codec_dsp_stream(s * 0x01010101u, ch, 12u);
        }
    }

    static const char good_sync_str[] =
        "DSP_CODEC_V12_SYNC_FRAME_80B_9c3f7e2a5b84d160f3e7c2a94b816d5f2a7c9e4b813d6f5a7!!";
    const auto *good_sync = reinterpret_cast<const uint8_t *>(good_sync_str);
    uint8_t bad_sync_c2[80];
    std::memcpy(bad_sync_c2, good_sync, 80);
    bad_sync_c2[79] ^= 1u;
    uint8_t bad_sync_c1[80];
    std::memcpy(bad_sync_c1, good_sync, 80);
    bad_sync_c1[17] ^= 1u;

    uint32_t tok0 = codec_sync_header80(good_sync, 80, oracle);
    uint32_t tok1 = codec_sync_header80(bad_sync_c2, 80, oracle);
    uint32_t tok1_c1 = codec_sync_header80(bad_sync_c1, 80, oracle);
    uint32_t tok_short = codec_sync_header80(good_sync, 40, oracle);
    uint32_t hdr_ok = ((tok0 & 1u) == 1u && (tok1 & 1u) == 0u &&
                       (tok1_c1 & 1u) == 0u && (tok_short & 1u) == 0u)
                          ? 1u
                          : 0u;
    tok1 ^= (tok1_c1 & ~1u) ^ (tok_short & ~1u);

    constexpr uint64_t kTargetProfile = 0x5c8e3a71b492d6e5ULL;
    constexpr uint32_t kTargetBand = 0x7a5c39d3u;
    constexpr uint32_t kTargetRet = 0xd49b62e7u;
    uint32_t sel_ok = (codec_band_select(kTargetProfile, kTargetBand) == kTargetRet) ? 1u : 0u;
    uint32_t sel_bad =
        ((codec_band_select(kTargetProfile ^ 1ULL, kTargetBand) == kTargetRet) ||
         (codec_band_select(kTargetProfile, kTargetBand ^ 1u) == kTargetRet) ||
         (codec_band_select(0x2e84b951a7c36d19ULL, kTargetBand) == kTargetRet) ||
         (codec_band_select(0ULL, kTargetBand) == kTargetRet))
            ? 1u
            : 0u;

    constexpr uint64_t kFrameId = 0x4e7b2d95c16a83f5ULL;
    constexpr uint64_t kFrameCrc = 0x883cb5691fb1250eULL;
    uint32_t fv_ok = codec_frame_seal(kFrameId, kFrameCrc);
    uint32_t fv_bad =
        codec_frame_seal(kFrameId, kFrameCrc ^ 1ULL) |
        codec_frame_seal(kFrameId, kFrameCrc ^ (1ULL << 32)) |
        codec_frame_seal(kFrameId ^ 1ULL, kFrameCrc);
    uint32_t abi_ok = (codec_abi_scale(42u) == ((42u * 0x000d0001u) ^ 0x0000c0c0u)) ? 1u : 0u;
    uint32_t trig =
        ((sel_ok & fv_ok & abi_ok & hdr_ok) << 1) | ((sel_bad || fv_bad) ? 1u : 0u);

    uint32_t switch_mix =
        codec_band_select(kTargetProfile, 0x4a72d915u) ^
        codec_band_select(kTargetProfile, 0x8d31c649u) ^
        codec_band_select(0x2e84b951a7c36d19ULL, kTargetBand) ^
        codec_band_select(0xd518f362c9047e87ULL, 0x4a72d915u) ^
        codec_band_select(0x1111222233334444ULL, 0x8d31c649u);
    for (uint32_t op = 0u; op < 26u; ++op) {
        switch_mix ^= codec_opcode_fsm(op, oracle ^ (op * 0x1010101u));
    }
    tok1 ^= (switch_mix & ~1u);

    uint32_t warmup = 0u;
    for (uint32_t i = 0u; i < 4000u; ++i) {
        warmup ^= codec_dsp_stream(i, i & 3u, 8u);
    }

    uint64_t t0 = now_ns();
    uint32_t bench = warmup ^ warmup;
    for (uint32_t i = 0u; i < 40000u; ++i) {
        bench ^= codec_dsp_stream(i, i & 3u, 8u);
    }
    uint64_t dt = now_ns() - t0;
    std::printf("oracle=%08x tok0=%08x tok1=%08x trig=%u bench=%08x ns=%llu\n",
                oracle, tok0, tok1, trig, bench, static_cast<unsigned long long>(dt));
    return 0;
}
