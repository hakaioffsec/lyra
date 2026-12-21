// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Portable native C++20 driver for Held-Out Suite v10 ("v10_adversarial").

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
uint32_t v10_abi_tag(uint32_t x) noexcept;
uint32_t v10_eh_policy_gate(uint64_t cmd, uint32_t sub) noexcept;
uint32_t v10_verify_token80(const uint8_t *buf, size_t len, uint32_t salt) noexcept;
uint32_t v10_eh_handshake(uint64_t nonce, uint64_t response) noexcept;
uint32_t v10_stream_mac(uint32_t seed, uint32_t mode, uint32_t rounds) noexcept;
}

int main() {
    uint32_t oracle = 0u;
    for (uint32_t m = 0u; m < 4u; ++m) {
        for (uint32_t s = 1u; s <= 16u; ++s) {
            oracle ^= v10_stream_mac(s * 0x01010101u, m, 12u);
        }
    }

    static const char good_tok_str[] =
        "LYRA_V10_ADVERSARIAL_TOKEN_80B_9f3c7e2a5b8d1046f2c9a4e7b3186d05a1f4c8e2b7930d6a!";
    const auto *good_tok = reinterpret_cast<const uint8_t *>(good_tok_str);
    uint8_t bad_tok_chunk2[80];
    std::memcpy(bad_tok_chunk2, good_tok, 80);
    bad_tok_chunk2[79] ^= 1u;
    uint8_t bad_tok_chunk1[80];
    std::memcpy(bad_tok_chunk1, good_tok, 80);
    bad_tok_chunk1[17] ^= 1u;

    uint32_t tok0 = v10_verify_token80(good_tok, 80, oracle);
    uint32_t tok1 = v10_verify_token80(bad_tok_chunk2, 80, oracle);
    uint32_t tok1_c1 = v10_verify_token80(bad_tok_chunk1, 80, oracle);
    uint32_t tok_short = v10_verify_token80(good_tok, 40, oracle);
    uint32_t tok_ok = ((tok0 & 1u) == 1u && (tok1 & 1u) == 0u &&
                       (tok1_c1 & 1u) == 0u && (tok_short & 1u) == 0u)
                          ? 1u
                          : 0u;
    tok1 ^= (tok1_c1 & ~1u) ^ (tok_short & ~1u);

    constexpr uint64_t kTargetCmd = 0x7d3e94a1c5b28f63ULL;
    constexpr uint32_t kTargetSub = 0x5c82e7b9u;
    constexpr uint32_t kTargetRet = 0xe94b63d5u;
    uint32_t gate_ok = (v10_eh_policy_gate(kTargetCmd, kTargetSub) == kTargetRet) ? 1u : 0u;
    uint32_t gate_bad =
        ((v10_eh_policy_gate(kTargetCmd ^ 1ULL, kTargetSub) == kTargetRet) ||
         (v10_eh_policy_gate(kTargetCmd, kTargetSub ^ 1u) == kTargetRet) ||
         (v10_eh_policy_gate(0x2e84b951a7c36d19ULL, kTargetSub) == kTargetRet) ||
         (v10_eh_policy_gate(0ULL, kTargetSub) == kTargetRet))
            ? 1u
            : 0u;

    constexpr uint64_t kHandshakeNonce = 0x6d3b8a19e5c47f2bULL;
    constexpr uint64_t kHandshakeResp = 0xd8bdbb0e697998abULL;
    uint32_t hs_ok = v10_eh_handshake(kHandshakeNonce, kHandshakeResp);
    uint32_t hs_bad =
        v10_eh_handshake(kHandshakeNonce, kHandshakeResp ^ 1ULL) |
        v10_eh_handshake(kHandshakeNonce, kHandshakeResp ^ (1ULL << 32)) |
        v10_eh_handshake(kHandshakeNonce ^ 1ULL, kHandshakeResp);
    uint32_t abi_ok = (v10_abi_tag(42u) == ((42u * 0x000a0001u) ^ 0x0000a0a0u)) ? 1u : 0u;
    uint32_t trig =
        ((gate_ok & hs_ok & abi_ok & tok_ok) << 1) | ((gate_bad || hs_bad) ? 1u : 0u);

    uint32_t switch_mix =
        v10_eh_policy_gate(kTargetCmd, 0x4a72d915u) ^
        v10_eh_policy_gate(kTargetCmd, 0x8f31c64du) ^
        v10_eh_policy_gate(0x2e84b951a7c36d19ULL, kTargetSub) ^
        v10_eh_policy_gate(0xd518f362c9a47e87ULL, 0x4a72d915u) ^
        v10_eh_policy_gate(0x1111222233334444ULL, 0x8f31c64du);
    tok1 ^= (switch_mix & ~1u);

    uint32_t warmup = 0u;
    for (uint32_t i = 0u; i < 4000u; ++i) {
        warmup ^= v10_stream_mac(i, i & 3u, 8u);
    }

    uint64_t t0 = now_ns();
    uint32_t bench = warmup ^ warmup;
    for (uint32_t i = 0u; i < 40000u; ++i) {
        bench ^= v10_stream_mac(i, i & 3u, 8u);
    }
    uint64_t dt = now_ns() - t0;
    std::printf("oracle=%08x tok0=%08x tok1=%08x trig=%u bench=%08x ns=%llu\n",
                oracle, tok0, tok1, trig, bench, static_cast<unsigned long long>(dt));
    return 0;
}
