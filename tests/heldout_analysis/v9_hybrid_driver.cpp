// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Portable native C++20 driver for Held-Out Suite v9 ("v9_hybrid").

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
uint32_t v9_abi_tag(uint32_t x) noexcept;
uint32_t v9_eh_entropy_gate(uint64_t cmd, uint32_t sub) noexcept;
uint32_t v9_verify_seal(const uint8_t *buf, size_t len, uint32_t salt) noexcept;
uint32_t v9_eh_handshake(uint64_t nonce, uint64_t response) noexcept;
uint32_t v9_stream_mac(uint32_t seed, uint32_t mode, uint32_t rounds) noexcept;
}

int main() {
    uint32_t oracle = 0u;
    for (uint32_t m = 0u; m < 4u; ++m) {
        for (uint32_t s = 1u; s <= 16u; ++s) {
            oracle ^= v9_stream_mac(s * 0x01010101u, m, 12u);
        }
    }

    static const char good_seal_str[] = "LYRA_V9_HYBRID_SEAL_3e7b1c94";
    const auto *good_seal = reinterpret_cast<const uint8_t *>(good_seal_str);
    uint8_t bad_seal[28];
    std::memcpy(bad_seal, good_seal, 28);
    bad_seal[27] ^= 1u;

    uint32_t tok0 = v9_verify_seal(good_seal, 28, oracle);
    uint32_t tok1 = v9_verify_seal(bad_seal, 28, oracle);
    uint32_t tok_short = v9_verify_seal(good_seal, 12, oracle);
    tok1 ^= (tok_short & ~1u);

    constexpr uint64_t kTargetCmd = 0x8d4b2f61c9e37a55ULL;
    constexpr uint32_t kTargetSub = 0x6b4e93a7u;
    constexpr uint32_t kTargetRet = 0xd37f4a29u;
    uint32_t gate_ok = (v9_eh_entropy_gate(kTargetCmd, kTargetSub) == kTargetRet) ? 1u : 0u;
    uint32_t gate_bad =
        ((v9_eh_entropy_gate(kTargetCmd ^ 1ULL, kTargetSub) == kTargetRet) ||
         (v9_eh_entropy_gate(kTargetCmd, kTargetSub ^ 1u) == kTargetRet) ||
         (v9_eh_entropy_gate(0x3f71c84a92d65e13ULL, kTargetSub) == kTargetRet) ||
         (v9_eh_entropy_gate(0ULL, kTargetSub) == kTargetRet))
            ? 1u
            : 0u;

    constexpr uint64_t kHandshakeNonce = 0x7a4e29c18d53b61fULL;
    constexpr uint64_t kHandshakeResp = 0xbf9b7f847c279592ULL;
    uint32_t hs_ok = v9_eh_handshake(kHandshakeNonce, kHandshakeResp);
    uint32_t hs_bad =
        v9_eh_handshake(kHandshakeNonce, kHandshakeResp ^ 1ULL) |
        v9_eh_handshake(kHandshakeNonce, kHandshakeResp ^ (1ULL << 32)) |
        v9_eh_handshake(kHandshakeNonce ^ 1ULL, kHandshakeResp);
    uint32_t abi_ok = (v9_abi_tag(42u) == ((42u * 0x00090001u) ^ 0x00000909u)) ? 1u : 0u;
    uint32_t trig = ((gate_ok & hs_ok & abi_ok) << 1) | ((gate_bad || hs_bad) ? 1u : 0u);

    uint32_t switch_mix =
        v9_eh_entropy_gate(kTargetCmd, 0x3e91c5b7u) ^
        v9_eh_entropy_gate(kTargetCmd, 0x94d26a1fu) ^
        v9_eh_entropy_gate(0x3f71c84a92d65e13ULL, kTargetSub) ^
        v9_eh_entropy_gate(0xc629e471b83a5d97ULL, 0x3e91c5b7u) ^
        v9_eh_entropy_gate(0x1111222233334444ULL, 0x94d26a1fu);
    tok1 ^= (switch_mix & ~1u);

    uint32_t warmup = 0u;
    for (uint32_t i = 0u; i < 4000u; ++i) {
        warmup ^= v9_stream_mac(i, i & 3u, 8u);
    }

    uint64_t t0 = now_ns();
    uint32_t bench = warmup ^ warmup;
    for (uint32_t i = 0u; i < 40000u; ++i) {
        bench ^= v9_stream_mac(i, i & 3u, 8u);
    }
    uint64_t dt = now_ns() - t0;
    std::printf("oracle=%08x tok0=%08x tok1=%08x trig=%u bench=%08x ns=%llu\n",
                oracle, tok0, tok1, trig, bench, static_cast<unsigned long long>(dt));
    return 0;
}
