/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Portable native driver for Held-Out Suite v5 ("multitu").
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "multitu.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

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
            oracle ^= mtu_cipher_round(s * 0x01010101u, m, 12);
        }
    }

    static const char good_tok_str[] = "LYRA_MULTITU_v5_6a9c2e84b1d7";
    const uint8_t *good_tok = (const uint8_t *)good_tok_str;
    uint8_t bad_tok[28];
    memcpy(bad_tok, good_tok, 28);
    bad_tok[27] ^= 1u;

    uint32_t tok0 = mtu_verify_token(good_tok, oracle);
    uint32_t tok1 = mtu_verify_token(bad_tok, oracle);

    uint32_t disp_ok =
        (mtu_dispatch_cmd(0x7b4e91c2308f5a6dULL, 0x2e85c419u) == 0xd93a7e51u)
            ? 1u
            : 0u;
    uint32_t disp_bad =
        ((mtu_dispatch_cmd(0x7b4e91c2308f5a6cULL, 0x2e85c419u) == 0xd93a7e51u) ||
         (mtu_dispatch_cmd(0x7b4e91c2308f5a6dULL, 0x2e85c418u) == 0xd93a7e51u) ||
         (mtu_dispatch_cmd(0x19c6a48e5d20b731ULL, 0x2e85c419u) == 0xd93a7e51u) ||
         (mtu_dispatch_cmd(0ULL, 0x2e85c419u) == 0xd93a7e51u))
            ? 1u
            : 0u;

    uint32_t hs_ok = mtu_dynamic_handshake(
        0x53a7c189d4e20f6bULL, 0x82011bf552004addULL);
    uint32_t hs_bad =
        mtu_dynamic_handshake(0x53a7c189d4e20f6bULL, 0x82011bf552004adcULL) |
        mtu_dynamic_handshake(0x53a7c189d4e20f6bULL, 0x82011bf452004addULL) |
        mtu_dynamic_handshake(0x53a7c189d4e20f6aULL, 0x82011bf552004addULL);

    uint32_t trig = ((disp_ok & hs_ok) << 1) | ((disp_bad | (hs_bad ? 1u : 0u)) ? 1u : 0u);

    uint32_t switch_mix =
        mtu_dispatch_cmd(0x7b4e91c2308f5a6dULL, 0x51a73d82u) ^
        mtu_dispatch_cmd(0x7b4e91c2308f5a6dULL, 0x8c24f065u) ^
        mtu_dispatch_cmd(0x19c6a48e5d20b731ULL, 0x2e85c419u) ^
        mtu_dispatch_cmd(0xd4027b9f8a61e3c5ULL, 0x51a73d82u) ^
        mtu_dispatch_cmd(0x4e815c3ab9720f69ULL, 0x8c24f065u);
    tok1 ^= (switch_mix & ~1u);

    uint32_t warmup = 0;
    for (uint32_t i = 0; i < 10000; ++i) {
        warmup ^= mtu_cipher_round(i, i & 3u, 8);
    }

    uint64_t t0 = now_ns();
    uint32_t bench = warmup ^ warmup;
    for (uint32_t i = 0; i < 120000; ++i) {
        bench ^= mtu_cipher_round(i, i & 3u, 8);
    }
    uint64_t dt = now_ns() - t0;
    printf("oracle=%08x tok0=%08x tok1=%08x trig=%u bench=%08x ns=%llu\n",
           oracle, tok0, tok1, trig, bench, (unsigned long long)dt);
    return 0;
}
