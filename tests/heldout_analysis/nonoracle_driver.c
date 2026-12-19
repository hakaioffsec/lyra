/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Portable native driver for Held-Out Suite v6 ("nonoracle").
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern uint32_t nonoracle_dispatch_cmd(uint64_t cmd, uint32_t sub);
extern uint32_t nonoracle_verify_token(const uint8_t *buf, uint32_t salt);
extern uint32_t nonoracle_dynamic_handshake(uint64_t nonce, uint64_t response);
extern uint32_t nonoracle_stream_mac(uint32_t seed, uint32_t mode,
                                     uint32_t rounds);

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static uint64_t now_ns(void) {
    LARGE_INTEGER freq, counter;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    return (uint64_t)((counter.QuadPart * 1000000000ULL) / (uint64_t)freq.QuadPart);
}
#else
#include <time.h>
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

int main(void) {
    uint32_t oracle = 0;
    for (uint32_t m = 0; m < 4; ++m) {
        for (uint32_t s = 1; s <= 16; ++s) {
            oracle ^= nonoracle_stream_mac(s * 0x01010101u, m, 12u);
        }
    }

    static const char good_tok_str[] = "LYRA_NONORACLE_v6_9d4a7c2e5f";
    const uint8_t *good_tok = (const uint8_t *)good_tok_str;
    uint8_t bad_tok[28];
    memcpy(bad_tok, good_tok, 28);
    bad_tok[27] ^= 1u;

    uint32_t tok0 = nonoracle_verify_token(good_tok, oracle);
    uint32_t tok1 = nonoracle_verify_token(bad_tok, oracle);

    uint32_t disp_ok =
        (nonoracle_dispatch_cmd(0x9c3f18a6d520e74bULL, 0x6b1d84e3u) == 0xe74c9b23u)
            ? 1u
            : 0u;
    uint32_t disp_bad =
        ((nonoracle_dispatch_cmd(0x9c3f18a6d520e74aULL, 0x6b1d84e3u) == 0xe74c9b23u) ||
         (nonoracle_dispatch_cmd(0x9c3f18a6d520e74bULL, 0x6b1d84e2u) == 0xe74c9b23u) ||
         (nonoracle_dispatch_cmd(0x2a7d93e41f8b6059ULL, 0x6b1d84e3u) == 0xe74c9b23u) ||
         (nonoracle_dispatch_cmd(0ULL, 0x6b1d84e3u) == 0xe74c9b23u))
            ? 1u
            : 0u;

    uint32_t hs_ok = nonoracle_dynamic_handshake(
        0x7e29b4c18a63f05dULL, 0xbee1d229b4020599ULL);
    uint32_t hs_bad =
        nonoracle_dynamic_handshake(0x7e29b4c18a63f05dULL,
                                    0xbee1d229b4020598ULL) |
        nonoracle_dynamic_handshake(0x7e29b4c18a63f05dULL,
                                    0xbee1d228b4020599ULL) |
        nonoracle_dynamic_handshake(0x7e29b4c18a63f05cULL,
                                    0xbee1d229b4020599ULL);
    uint32_t trig = ((disp_ok & hs_ok) << 1) | ((disp_bad || hs_bad) ? 1u : 0u);

    uint32_t switch_mix =
        nonoracle_dispatch_cmd(0x9c3f18a6d520e74bULL, 0x42a95f17u) ^
        nonoracle_dispatch_cmd(0x9c3f18a6d520e74bULL, 0x8e31c74du) ^
        nonoracle_dispatch_cmd(0x2a7d93e41f8b6059ULL, 0x6b1d84e3u) ^
        nonoracle_dispatch_cmd(0xe5186c7a904d3b21ULL, 0x42a95f17u) ^
        nonoracle_dispatch_cmd(0x57c04e8b29a1f3d7ULL, 0x8e31c74du);
    tok1 ^= (switch_mix & ~1u);

    uint64_t t0 = now_ns();
    uint32_t bench = 0;
    for (uint32_t i = 0; i < 60000u; ++i) {
        bench ^= nonoracle_stream_mac(i, i & 3u, 8u);
    }
    uint64_t elapsed_ns = now_ns() - t0;

    printf("oracle=%08x tok0=%08x tok1=%08x trig=%u bench=%08x ns=%llu\n",
           oracle, tok0, tok1, trig, bench, (unsigned long long)elapsed_ns);
    return 0;
}
