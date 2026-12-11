/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Native oracle and bounded benchmark driver for selective function merging.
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

#ifdef FM_PRODUCER
extern uint64_t fm_c_eval(uint64_t x, uint64_t y);
extern uint64_t fm_c_timed(uint64_t x, uint64_t y);
static uint64_t ref_a(uint64_t x, uint64_t n) {
    if (n == 0) return (x * 1315423911ULL) ^ 0x55aa55aa55aa55aaULL;
    uint64_t l = ref_a(x ^ (n * 2654435761ULL), n - 1);
    uint64_t r = ref_a(x + 0x9e3779b97f4a7c15ULL, n - 1);
    return ((l << 5) | (l >> 59)) ^ (r + x);
}
static uint64_t ref_b(uint64_t x, uint64_t n) {
    if (n == 0) return (x ^ 0x123456789abcdefULL) + 40503ULL;
    uint64_t l = ref_b(x + (n * 40503ULL), n - 1);
    uint64_t r = ref_b(x ^ 0x7f4a7c159e3779b9ULL, n - 1);
    return ((r >> 9) | (r << 55)) + (l ^ x);
}
static uint64_t ref_c(uint64_t x, uint64_t n) {
    if (n == 0) return (x - 0x0f0f0f0f0f0f0f0fULL) * 11400714819323198485ULL;
    uint64_t l = ref_c(x - (n * 65537ULL), n - 1);
    uint64_t r = ref_c(x + 0x243f6a8885a308d3ULL, n - 1);
    return (l ^ r) + ((x << 3) | (x >> 61));
}
static uint64_t ref_eval(uint64_t x, uint64_t y) {
    uint64_t n = (y & 1ULL) + 1ULL;
    uint64_t a = ref_a(x, n);
    uint64_t b = ref_b(a ^ y, n);
    uint64_t c = ref_c(b + x, (x & 1ULL) + 1ULL);
    return a ^ b ^ c;
}
static uint64_t ref_timed(uint64_t x, uint64_t y) {
    return ref_a(x ^ y, 2ULL) ^ ref_b(x + y, 2ULL);
}
#else
extern uint64_t fm_ir_eval(uint64_t x, uint64_t y);
extern uint64_t fm_ir_timed(uint64_t x, uint64_t y);

static uint64_t ref_rec(uint64_t x, uint64_t y, int turn_a) {
    while (y != 0) {
        x += turn_a ? 3ULL : 5ULL;
        --y;
        turn_a = !turn_a;
    }
    return turn_a ? x : (x ^ 11ULL);
}
static uint64_t ref_eval(uint64_t x, uint64_t y) {
    uint32_t st = (uint32_t)((5ULL + 7ULL) ^ 3ULL);
    uint64_t a = ((x + y) ^ 27ULL) - y;
    uint64_t b = ref_rec(a, 4ULL, 1);
    uint64_t c = ref_rec(b, 3ULL, 0);
    st = (uint32_t)(st + (uint32_t)c);
    st ^= 99u;
    uint64_t at = (c - (uint64_t)st) ^ 9ULL;
    uint64_t nm = (at ^ y) + 13ULL;
    return (nm + 31ULL) ^ 7ULL;
}
static uint64_t ref_timed(uint64_t x, uint64_t y) {
    uint64_t a = ((x + y) ^ 27ULL) - y;
    return ref_rec(a, 2ULL, 1);
}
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

static uint64_t call_eval(uint64_t x, uint64_t y) {
#ifdef FM_PRODUCER
    return fm_c_eval(x, y);
#else
    return fm_ir_eval(x, y);
#endif
}

static uint64_t call_timed(uint64_t x, uint64_t y) {
#ifdef FM_PRODUCER
    return fm_c_timed(x, y);
#else
    return fm_ir_timed(x, y);
#endif
}

static int run_oracle(void) {
    static const uint64_t samples[] = {
        0ULL, 1ULL, 2ULL, 3ULL, 7ULL, 0xffULL, 0x7fffffffULL,
        0x80000000ULL, 0xffffffffULL, 0x123456789abcdef1ULL,
        0xfedcba9876543210ULL, 0xffffffffffffffffULL,
    };
    const size_t n = sizeof(samples) / sizeof(samples[0]);
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            uint64_t x = samples[i], y = samples[j];
            if (call_eval(x, y) != ref_eval(x, y)) {
                fprintf(stderr, "eval mismatch at (%#" PRIx64 ", %#" PRIx64 ")\n", x, y);
                return 1;
            }
            if (call_timed(x, y) != ref_timed(x, y)) {
                fprintf(stderr, "timed mismatch at (%#" PRIx64 ", %#" PRIx64 ")\n", x, y);
                return 1;
            }
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--bench") == 0) {
        unsigned long rounds = strtoul(argv[2], NULL, 10);
        if (rounds == 0 || rounds > 64) return 2;
        uint64_t checksum = 0;
        uint64_t x = 0x123456789abcdef1ULL;
        uint64_t y = 0xfedcba9876543210ULL;
        uint64_t start = monotonic_ns();
        for (unsigned long r = 0; r < rounds; ++r) {
            for (unsigned long i = 0; i < 50000UL; ++i) {
                x = call_timed(x, y);
                y ^= x + 0x9e3779b97f4a7c15ULL;
                checksum ^= x;
            }
        }
        uint64_t elapsed = monotonic_ns() - start;
        printf("work_ns=%" PRIu64 " checksum=%" PRIx64 "\n", elapsed, checksum);
        return 0;
    }
    if (run_oracle() != 0) return 1;
    puts(
#ifdef FM_PRODUCER
        "function-merge-producer-ok"
#else
        "function-merge-ir-ok"
#endif
    );
    return 0;
}
