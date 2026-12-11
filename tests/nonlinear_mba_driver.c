/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Native oracle and bounded benchmark driver for nonlinear polynomial MBA.
 */
#define _POSIX_C_SOURCE 200809L
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#ifdef NL_MBA_PRODUCER
extern uint32_t nl_c_mix32(uint32_t x, uint32_t y);
extern uint64_t nl_c_mix64(uint64_t x, uint64_t y);
extern uint64_t nl_c_timed(uint64_t x, uint64_t y);
#else
extern uint32_t nl_mba_ops32(uint32_t x, uint32_t y);
extern uint64_t nl_mba_ops64(uint64_t x, uint64_t y);
extern uint32_t nl_mba_widths(uint32_t a8, uint32_t b8, uint32_t a16, uint32_t b16,
                              uint32_t a24, uint32_t b24);
extern uint64_t nl_mba_timed(uint64_t x, uint64_t y);
extern uint32_t nl_mba_unproven(uint32_t x, uint32_t y);
extern uint32_t nl_mba_narrow_i7(uint32_t x, uint32_t y);
extern uint64_t nl_mba_wide_i128(uint64_t x, uint64_t y);
extern double nl_mba_float(double x, double y);
#endif

static uint64_t monotonic_ns(void) {
#ifdef _WIN32
    LARGE_INTEGER freq, now;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);
    return (uint64_t)((now.QuadPart * 1000000000ULL) / (uint64_t)freq.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static uint64_t timed_call(uint64_t x, uint64_t y) {
#ifdef NL_MBA_PRODUCER
    return nl_c_timed(x, y);
#else
    return nl_mba_timed(x, y);
#endif
}

static uint64_t expected_timed(uint64_t x, uint64_t y) {
    uint64_t a = x + y;
    uint64_t b = a ^ y;
    uint64_t c = b - x;
#ifdef NL_MBA_PRODUCER
    return (c | a) ^ (b + x);
#else
    return c | a;
#endif
}

static int run_oracle(void) {
    static const uint64_t samples[] = {
        0ULL,
        1ULL,
        2ULL,
        0x7fULL,
        0x80ULL,
        0xffULL,
        0x7fffULL,
        0x8000ULL,
        0xffffULL,
        0x7fffffffULL,
        0x80000000ULL,
        0xffffffffULL,
        0x7fffffffffffffffULL,
        0x8000000000000000ULL,
        0xffffffffffffffffULL,
        0x123456789abcdef1ULL,
        0xfedcba9876543210ULL,
        0x5555555555555555ULL,
        0xaaaaaaaaaaaaaaaaULL,
    };
    const size_t n = sizeof(samples) / sizeof(samples[0]);
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            uint64_t x = samples[i];
            uint64_t y = samples[j];
#ifdef NL_MBA_PRODUCER
            uint32_t x32 = (uint32_t)x, y32 = (uint32_t)y;
            uint32_t a32 = x32 + y32;
            uint32_t b32 = a32 - y32;
            uint32_t c32 = b32 ^ x32;
            uint32_t d32 = (c32 & y32) | a32;
            uint32_t exp32 = d32 ^ (x32 + (y32 & 0x0f0f0f0fu));
            uint32_t got32 = nl_c_mix32(x32, y32);
            if (got32 != exp32) {
                fprintf(stderr, "nl_c_mix32 mismatch: got=%#x exp=%#x\n", got32, exp32);
                return 1;
            }
            uint64_t a64 = x + y;
            uint64_t b64 = a64 ^ y;
            uint64_t c64 = b64 - x;
            uint64_t d64 = (c64 | a64) & b64;
            uint64_t exp64 = d64 + (a64 ^ c64);
            uint64_t got64 = nl_c_mix64(x, y);
            if (got64 != exp64) {
                fprintf(stderr, "nl_c_mix64 mismatch: got=%#" PRIx64 " exp=%#" PRIx64 "\n", got64, exp64);
                return 1;
            }
#else
            uint32_t x32 = (uint32_t)x, y32 = (uint32_t)y;
            uint32_t a32 = x32 + y32;
            uint32_t b32 = a32 - y32;
            uint32_t c32 = b32 ^ x32;
            uint32_t d32 = c32 & y32;
            uint32_t exp32 = d32 | a32;
            if (nl_mba_ops32(x32, y32) != exp32) {
                fprintf(stderr, "nl_mba_ops32 mismatch\n");
                return 1;
            }
            uint64_t a64 = x + y;
            uint64_t b64 = a64 ^ y;
            uint64_t c64 = b64 - x;
            uint64_t d64 = c64 | a64;
            uint64_t exp64 = d64 & b64;
            if (nl_mba_ops64(x, y) != exp64) {
                fprintf(stderr, "nl_mba_ops64 mismatch\n");
                return 1;
            }
            uint8_t a8 = (uint8_t)x, b8 = (uint8_t)y;
            uint16_t a16 = (uint16_t)(x >> 8), b16 = (uint16_t)(y >> 8);
            uint32_t r8 = (uint8_t)(a8 + b8);
            uint32_t r16 = (uint16_t)(a16 ^ b16);
            uint32_t r24 = (x32 - y32) & 0x00ffffffu;
            uint32_t exp_w = (r8 | r16) ^ r24;
            if (nl_mba_widths(a8, b8, a16, b16, x32, y32) != exp_w) {
                fprintf(stderr, "nl_mba_widths mismatch\n");
                return 1;
            }
            if (nl_mba_unproven(x32, y32) != (uint32_t)(x32 + y32)) {
                fprintf(stderr, "nl_mba_unproven mismatch\n");
                return 1;
            }
            if (nl_mba_narrow_i7(x32, y32) != ((x32 + y32) & 0x7fu)) {
                fprintf(stderr, "nl_mba_narrow_i7 mismatch\n");
                return 1;
            }
            if (nl_mba_wide_i128(x, y) != (x + y)) {
                fprintf(stderr, "nl_mba_wide_i128 mismatch\n");
                return 1;
            }
#endif
            if (timed_call(x, y) != expected_timed(x, y)) {
                fprintf(stderr, "timed mismatch\n");
                return 1;
            }
        }
    }
#ifndef NL_MBA_PRODUCER
    double fd = nl_mba_float(1.5, -0.25);
    double fe = 1.25;
    uint64_t fb = 0, eb = 0;
    memcpy(&fb, &fd, sizeof(fb));
    memcpy(&eb, &fe, sizeof(eb));
    if (fb != eb) {
        fprintf(stderr, "nl_mba_float mismatch\n");
        return 1;
    }
#endif
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--bench") == 0) {
        unsigned long rounds = strtoul(argv[2], NULL, 10);
        if (rounds == 0 || rounds > 64) {
            return 2;
        }
        uint64_t checksum = 0;
        uint64_t x = 0x123456789abcdef1ULL;
        uint64_t y = 0xfedcba9876543210ULL;
        uint64_t start = monotonic_ns();
        for (unsigned long r = 0; r < rounds; ++r) {
            for (unsigned long i = 0; i < 100000UL; ++i) {
                x = timed_call(x, y);
                y ^= x + 0x9e3779b97f4a7c15ULL;
                checksum ^= x;
            }
        }
        uint64_t elapsed = monotonic_ns() - start;
        printf("work_ns=%" PRIu64 " checksum=%" PRIx64 "\n", elapsed, checksum);
        return 0;
    }
    if (run_oracle() != 0) {
        return 1;
    }
    puts(
#ifdef NL_MBA_PRODUCER
        "nonlinear-mba-producer-ok"
#else
        "nonlinear-mba-ir-ok"
#endif
    );
    return 0;
}
