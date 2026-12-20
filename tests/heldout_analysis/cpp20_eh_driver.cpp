// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Portable native C++20 driver for Held-Out Suite v8 ("cpp20_eh").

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
uint32_t v8_abi_tag(uint32_t x) noexcept;
uint32_t v8_dispatch_cmd(uint64_t cmd, uint32_t sub) noexcept;
uint32_t v8_verify_token(const uint8_t *buf, size_t len, uint32_t salt) noexcept;
uint32_t v8_eh_handshake(uint64_t nonce, uint64_t response) noexcept;
uint32_t v8_stream_mac(uint32_t seed, uint32_t mode, uint32_t rounds) noexcept;
}

int main() {
    uint32_t oracle = 0u;
    for (uint32_t m = 0u; m < 4u; ++m) {
        for (uint32_t s = 1u; s <= 16u; ++s) {
            oracle ^= v8_stream_mac(s * 0x01010101u, m, 12u);
        }
    }

    static const char good_tok_str[] = "LYRA_CPP20_EH_v8_6a4d9f2e7c1";
    const auto *good_tok = reinterpret_cast<const uint8_t *>(good_tok_str);
    uint8_t bad_tok[28];
    std::memcpy(bad_tok, good_tok, 28);
    bad_tok[27] ^= 1u;

    uint32_t tok0 = v8_verify_token(good_tok, 28, oracle);
    uint32_t tok1 = v8_verify_token(bad_tok, 28, oracle);
    // Also exercise the throw/catch short-length path cleanly.
    uint32_t tok_short = v8_verify_token(good_tok, 12, oracle);
    tok1 ^= (tok_short & ~1u);

    uint32_t disp_ok =
        (v8_dispatch_cmd(0x6f3c8a19e4b72d51ULL, 0x4c9e2b71u) == 0xe5a73d19u) ? 1u : 0u;
    uint32_t disp_bad =
        ((v8_dispatch_cmd(0x6f3c8a19e4b72d50ULL, 0x4c9e2b71u) == 0xe5a73d19u) ||
         (v8_dispatch_cmd(0x6f3c8a19e4b72d51ULL, 0x4c9e2b70u) == 0xe5a73d19u) ||
         (v8_dispatch_cmd(0x2b85d94071e63a19ULL, 0x4c9e2b71u) == 0xe5a73d19u) ||
         (v8_dispatch_cmd(0ULL, 0x4c9e2b71u) == 0xe5a73d19u))
            ? 1u
            : 0u;

    // Ground truth handshake response for nonce 0x5c3e91a74b82d60fULL
    // (verified against independent Python reference oracle).
    constexpr uint64_t kHandshakeNonce = 0x5c3e91a74b82d60fULL;
    constexpr uint64_t kHandshakeResp = 0xdff6b0e494e58c50ULL;
    uint32_t hs_ok = v8_eh_handshake(kHandshakeNonce, kHandshakeResp);
    uint32_t hs_bad =
        v8_eh_handshake(kHandshakeNonce, kHandshakeResp ^ 1ULL) |
        v8_eh_handshake(kHandshakeNonce, kHandshakeResp ^ (1ULL << 32)) |
        v8_eh_handshake(kHandshakeNonce ^ 1ULL, kHandshakeResp);
    uint32_t abi_ok = (v8_abi_tag(42u) == ((42u * 0x00080001u) ^ 0x00000808u)) ? 1u : 0u;
    uint32_t trig = ((disp_ok & hs_ok & abi_ok) << 1) | ((disp_bad || hs_bad) ? 1u : 0u);

    uint32_t switch_mix =
        v8_dispatch_cmd(0x6f3c8a19e4b72d51ULL, 0x2a7d5e93u) ^
        v8_dispatch_cmd(0x6f3c8a19e4b72d51ULL, 0x81b4c62du) ^
        v8_dispatch_cmd(0x2b85d94071e63a19ULL, 0x4c9e2b71u) ^
        v8_dispatch_cmd(0xd4197e628a50c3b7ULL, 0x2a7d5e93u) ^
        v8_dispatch_cmd(0x48a2f15d9c370e83ULL, 0x81b4c62du);
    tok1 ^= (switch_mix & ~1u);

    uint32_t warmup = 0u;
    for (uint32_t i = 0u; i < 4000u; ++i) {
        warmup ^= v8_stream_mac(i, i & 3u, 8u);
    }

    uint64_t t0 = now_ns();
    uint32_t bench = warmup ^ warmup;
    for (uint32_t i = 0u; i < 40000u; ++i) {
        bench ^= v8_stream_mac(i, i & 3u, 8u);
    }
    uint64_t dt = now_ns() - t0;
    std::printf("oracle=%08x tok0=%08x tok1=%08x trig=%u bench=%08x ns=%llu\n",
                oracle, tok0, tok1, trig, bench, static_cast<unsigned long long>(dt));
    return 0;
}
