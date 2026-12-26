// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Portable native C++20 driver for Held-Out Suite v13 ("v13_telemetry_router").

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <time.h>
#endif

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

static uint64_t now_ns() noexcept {
#if defined(_WIN32)
    LARGE_INTEGER freq{}, counter{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    return static_cast<uint64_t>(
        (static_cast<unsigned __int128>(counter.QuadPart) * 1000000000ULL) /
        static_cast<unsigned __int128>(freq.QuadPart));
#else
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<uint64_t>(ts.tv_nsec);
#endif
}

extern "C" {
uint32_t telemetry_abi_scale(uint32_t x) noexcept;
uint64_t telemetry_route_packet(uint64_t pkt_id, uint64_t payload,
                                uint32_t shift_amt) noexcept;
uint32_t telemetry_frame_seal(uint64_t frame_id,
                              uint64_t expected_crc) noexcept;
uint32_t telemetry_vtable_bench(uint32_t seed, uint32_t iters) noexcept;
uint32_t telemetry_stream_fold(uint32_t seed, uint32_t channel,
                               uint32_t steps) noexcept;
uint32_t telemetry_calibrate_gate(uint64_t calib_id, uint32_t band,
                                  uint32_t floor_val) noexcept;
uint32_t telemetry_sync_header80(const uint8_t *buf, size_t len,
                                 uint32_t seed) noexcept;
}

int main() {
    uint32_t oracle = 0u;
    for (uint32_t ch = 0u; ch < 4u; ++ch) {
        for (uint32_t s = 1u; s <= 16u; ++s) {
            oracle ^= telemetry_stream_fold(s * 0x01010101u, ch, 12u);
        }
    }

    static const char good_sync_str[] =
        "TELEMETRY_V13_FRAME_RECORD_80B_7d2a9e5c4b18f603a8c4e71d5b92f630c8a1e47b92d5f3a!!";
    const auto *good_sync = reinterpret_cast<const uint8_t *>(good_sync_str);
    uint8_t bad_sync_c2[80];
    std::memcpy(bad_sync_c2, good_sync, 80);
    bad_sync_c2[79] ^= 1u;
    uint8_t bad_sync_c1[80];
    std::memcpy(bad_sync_c1, good_sync, 80);
    bad_sync_c1[17] ^= 1u;

    uint32_t tok0 = telemetry_sync_header80(good_sync, 80, oracle);
    uint32_t tok1 = telemetry_sync_header80(bad_sync_c2, 80, oracle);
    uint32_t tok1_c1 = telemetry_sync_header80(bad_sync_c1, 80, oracle);
    uint32_t tok_short = telemetry_sync_header80(good_sync, 40, oracle);
    uint32_t hdr_ok = ((tok0 & 1u) == 1u && (tok1 & 1u) == 0u &&
                       (tok1_c1 & 1u) == 0u && (tok_short & 1u) == 0u)
                          ? 1u
                          : 0u;
    tok1 ^= (tok1_c1 & ~1u) ^ (tok_short & ~1u);

#ifndef V13_TARGET_CALIB
#define V13_TARGET_CALIB 0x7e3b94d2c5a186f3ULL
#endif
#ifndef V13_TARGET_BAND
#define V13_TARGET_BAND 0x6c48a92du
#endif
#ifndef V13_TARGET_RET
#define V13_TARGET_RET 0xc97e53b1u
#endif
#ifndef V13_TARGET_PKT
#define V13_TARGET_PKT 0x6f4a8c31d9b2e573ULL
#endif
    constexpr uint64_t kTargetCalib = V13_TARGET_CALIB;
    constexpr uint32_t kTargetBand = V13_TARGET_BAND;
    constexpr uint32_t kTargetRet = V13_TARGET_RET;
    uint32_t cal_ok =
        (telemetry_calibrate_gate(kTargetCalib, kTargetBand, 0x10000000u) ==
         kTargetRet)
            ? 1u
            : 0u;
    uint32_t cal_bad =
        (telemetry_calibrate_gate(kTargetCalib ^ 1ULL, kTargetBand, 0x10000000u) ==
             kTargetRet ||
         telemetry_calibrate_gate(kTargetCalib, kTargetBand ^ 1u, 0x10000000u) ==
             kTargetRet)
            ? 1u
            : 0u;

    constexpr uint64_t kTargetPkt = V13_TARGET_PKT;
    uint64_t pkt_match = telemetry_route_packet(kTargetPkt, 0x1122334455667788ULL, 11u);
    uint64_t pkt_miss = telemetry_route_packet(kTargetPkt ^ 1ULL, 0x1122334455667788ULL, 11u);
    uint32_t pkt_ok = ((pkt_match >> 60) == 2ULL && (pkt_miss >> 60) != 2ULL) ? 1u : 0u;

    uint32_t route_mix = static_cast<uint32_t>(pkt_match ^ (pkt_match >> 32) ^ pkt_miss);
    for (uint32_t lane = 0u; lane < 8u; ++lane) {
        uint64_t r = telemetry_route_packet(
            static_cast<uint64_t>(lane) | (static_cast<uint64_t>(oracle) << 8),
            (static_cast<uint64_t>(lane + 1u) * 0x0102030405060708ULL) ^ oracle,
            lane * 3u + 1u);
        route_mix ^= static_cast<uint32_t>(r ^ (r >> 32));
    }
    route_mix ^=
        telemetry_calibrate_gate(0x2e84b951a7c36d19ULL, kTargetBand, 0x70000000u) ^
        telemetry_calibrate_gate(0xd518f362c9047e87ULL, 0x4a72d915u, 0x10000000u) ^
        telemetry_calibrate_gate(0x1111222233334444ULL, 0x8d31c649u, 0x90000000u);
    tok1 ^= (route_mix & ~1u);

    constexpr uint64_t kFrameId = 0x5d8c3a91e47b62f5ULL;
    constexpr uint64_t kFrameCrc = 0x136d8cca5ce75a14ULL;
    uint32_t fv_ok = telemetry_frame_seal(kFrameId, kFrameCrc);
    uint32_t fv_bad =
        telemetry_frame_seal(kFrameId, kFrameCrc ^ 1ULL) |
        telemetry_frame_seal(kFrameId, kFrameCrc ^ (1ULL << 32)) |
        telemetry_frame_seal(kFrameId ^ 1ULL, kFrameCrc);
    uint32_t abi_ok =
        (telemetry_abi_scale(42u) == ((42u * 0x000b0001u) ^ 0x0000a5a5u)) ? 1u : 0u;
    uint32_t trig =
        ((cal_ok & pkt_ok & fv_ok & abi_ok & hdr_ok) << 1) |
        ((cal_bad || fv_bad) ? 1u : 0u);

    uint32_t warmup = telemetry_vtable_bench(oracle, 4000u);
    for (uint32_t i = 0u; i < 2000u; ++i) {
        warmup ^= telemetry_stream_fold(i, i & 3u, 8u);
    }

    uint64_t t0 = now_ns();
    uint32_t bench = warmup ^ warmup;
    bench ^= telemetry_vtable_bench(oracle, 100000u);
    for (uint32_t i = 0u; i < 20000u; ++i) {
        bench ^= telemetry_stream_fold(i, i & 3u, 8u);
    }
    uint64_t dt = now_ns() - t0;
    std::printf("oracle=%08x tok0=%08x tok1=%08x trig=%u bench=%08x ns=%llu\n",
                oracle, tok0, tok1, trig, bench, static_cast<unsigned long long>(dt));
    return 0;
}
