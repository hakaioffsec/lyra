// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Portable native C++20 driver for Held-Out Suite v11 ("v11_compiler_bench").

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
uint32_t bench_abi_checksum(uint32_t x) noexcept;
uint32_t bench_dispatch_select(uint64_t key, uint32_t mode) noexcept;
uint32_t bench_verify_header80(const uint8_t *buf, size_t len, uint32_t seed) noexcept;
uint32_t bench_frame_verify(uint64_t frame_id, uint64_t expected_crc) noexcept;
uint32_t bench_dsp_checksum(uint32_t seed, uint32_t lane, uint32_t steps) noexcept;
}

int main() {
    uint32_t oracle = 0u;
    for (uint32_t lane = 0u; lane < 4u; ++lane) {
        for (uint32_t s = 1u; s <= 16u; ++s) {
            oracle ^= bench_dsp_checksum(s * 0x01010101u, lane, 12u);
        }
    }

    static const char good_hdr_str[] =
        "BENCH_V11_CALIBRATION_RECORD_80B_4a7d2c9e6f180b53e8c2a4d719f605b3c8e1d4a792f60b!";
    const auto *good_hdr = reinterpret_cast<const uint8_t *>(good_hdr_str);
    uint8_t bad_hdr_c2[80];
    std::memcpy(bad_hdr_c2, good_hdr, 80);
    bad_hdr_c2[79] ^= 1u;
    uint8_t bad_hdr_c1[80];
    std::memcpy(bad_hdr_c1, good_hdr, 80);
    bad_hdr_c1[17] ^= 1u;

    uint32_t tok0 = bench_verify_header80(good_hdr, 80, oracle);
    uint32_t tok1 = bench_verify_header80(bad_hdr_c2, 80, oracle);
    uint32_t tok1_c1 = bench_verify_header80(bad_hdr_c1, 80, oracle);
    uint32_t tok_short = bench_verify_header80(good_hdr, 40, oracle);
    uint32_t hdr_ok = ((tok0 & 1u) == 1u && (tok1 & 1u) == 0u &&
                       (tok1_c1 & 1u) == 0u && (tok_short & 1u) == 0u)
                          ? 1u
                          : 0u;
    tok1 ^= (tok1_c1 & ~1u) ^ (tok_short & ~1u);

    constexpr uint64_t kTargetKey = 0x6b4e82d9a371c5f7ULL;
    constexpr uint32_t kTargetMode = 0x6d93f2a5u;
    constexpr uint32_t kTargetRet = 0xc85e74b1u;
    uint32_t sel_ok = (bench_dispatch_select(kTargetKey, kTargetMode) == kTargetRet) ? 1u : 0u;
    uint32_t sel_bad =
        ((bench_dispatch_select(kTargetKey ^ 1ULL, kTargetMode) == kTargetRet) ||
         (bench_dispatch_select(kTargetKey, kTargetMode ^ 1u) == kTargetRet) ||
         (bench_dispatch_select(0x3f95ca62b8d47e2bULL, kTargetMode) == kTargetRet) ||
         (bench_dispatch_select(0ULL, kTargetMode) == kTargetRet))
            ? 1u
            : 0u;

    constexpr uint64_t kFrameId = 0x5a9c4e71d38b2f1dULL;
    constexpr uint64_t kFrameCrc = 0x8ab60e6464270929ULL;
    uint32_t fv_ok = bench_frame_verify(kFrameId, kFrameCrc);
    uint32_t fv_bad =
        bench_frame_verify(kFrameId, kFrameCrc ^ 1ULL) |
        bench_frame_verify(kFrameId, kFrameCrc ^ (1ULL << 32)) |
        bench_frame_verify(kFrameId ^ 1ULL, kFrameCrc);
    uint32_t abi_ok = (bench_abi_checksum(42u) == ((42u * 0x000b0001u) ^ 0x0000b0b0u)) ? 1u : 0u;
    uint32_t trig =
        ((sel_ok & fv_ok & abi_ok & hdr_ok) << 1) | ((sel_bad || fv_bad) ? 1u : 0u);

    uint32_t switch_mix =
        bench_dispatch_select(kTargetKey, 0x5b83ea27u) ^
        bench_dispatch_select(kTargetKey, 0x9e42d75bu) ^
        bench_dispatch_select(0x3f95ca62b8d47e2bULL, kTargetMode) ^
        bench_dispatch_select(0xe6290473da158f99ULL, 0x5b83ea27u) ^
        bench_dispatch_select(0x1111222233334444ULL, 0x9e42d75bu);
    tok1 ^= (switch_mix & ~1u);

    uint32_t warmup = 0u;
    for (uint32_t i = 0u; i < 4000u; ++i) {
        warmup ^= bench_dsp_checksum(i, i & 3u, 8u);
    }

    uint64_t t0 = now_ns();
    uint32_t bench = warmup ^ warmup;
    for (uint32_t i = 0u; i < 40000u; ++i) {
        bench ^= bench_dsp_checksum(i, i & 3u, 8u);
    }
    uint64_t dt = now_ns() - t0;
    std::printf("oracle=%08x tok0=%08x tok1=%08x trig=%u bench=%08x ns=%llu\n",
                oracle, tok0, tok1, trig, bench, static_cast<unsigned long long>(dt));
    return 0;
}
