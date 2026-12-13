/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Portable native driver for the coupled non-triangular held-out fixture.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdio.h>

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

uint32_t heldout_coupled_check(uint64_t key);
uint32_t heldout_state_machine(uint32_t seed, uint32_t mode, uint32_t count);
uint32_t heldout_token_check(uint32_t x, int take_err);

int main(void) {
    uint32_t oracle = 0;
    for (uint32_t m = 0; m < 4; ++m) {
        for (uint32_t s = 1; s <= 16; ++s) {
            oracle ^= heldout_state_machine(s * 0x01010101u, m, 12);
        }
    }
    uint32_t tok0 = heldout_token_check(oracle, 0);
    uint32_t tok1 = heldout_token_check(oracle, 1);
    uint32_t trig_ok = heldout_coupled_check(0x0d52443f0a2058dfULL);
    uint32_t trig_bad = heldout_coupled_check(0x0d52443f0a2058deULL)
                      | heldout_coupled_check(0x0d52443e0a2058dfULL)
                      | heldout_coupled_check(0ULL)
                      | heldout_coupled_check(~0ULL);
    uint32_t trig = (trig_ok << 1) | (trig_bad ? 1u : 0u);

    uint32_t warmup = 0;
    for (uint32_t i = 0; i < 10000; ++i) {
        warmup ^= heldout_state_machine(i, i & 3u, 8);
    }

    uint64_t t0 = now_ns();
    uint32_t bench = warmup ^ warmup;
    for (uint32_t i = 0; i < 120000; ++i) {
        bench ^= heldout_state_machine(i, i & 3u, 8);
    }
    uint64_t dt = now_ns() - t0;
    printf("oracle=%08x tok0=%08x tok1=%08x trig=%u bench=%08x ns=%llu\n",
           oracle, tok0, tok1, trig, bench, (unsigned long long)dt);
    return 0;
}
