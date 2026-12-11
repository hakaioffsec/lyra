/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Native semantic + bounded timing driver for bounded multi-block outlining.
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static uint64_t monotonic_ns(void) {
    LARGE_INTEGER freq, now;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);
    return (uint64_t)((now.QuadPart * 1000000000ULL) / (uint64_t)freq.QuadPart);
}
#else
#include <time.h>
static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

static uint64_t double_bits(double v) {
    uint64_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    return bits;
}

#ifdef OR_PRODUCER
extern uint64_t or_c_diamond(uint64_t x, uint64_t y, uint64_t mode, uint64_t *slot);
extern uint64_t or_c_timed(uint64_t x, uint64_t y, uint64_t *sink);

static uint64_t ref_c_diamond(uint64_t x, uint64_t y, uint64_t mode, uint64_t *slot) {
    if (slot == NULL) return x ^ y;
    uint64_t h = ((x + 1ULL) ^ 17ULL) + y;
    uint64_t out;
    if ((mode & 1ULL) != 0ULL) {
        uint64_t a = ((h * 3ULL) ^ 91ULL) + x;
        *slot = a;
        out = a + 11ULL;
    } else {
        uint64_t b = ((h * 5ULL) - 29ULL) ^ y;
        if ((mode & 2ULL) != 0ULL) *slot = b ^ 1ULL;
        out = b + 17ULL;
    }
    return out ^ 7ULL;
}

static uint64_t ref_c_timed(uint64_t x, uint64_t y, uint64_t *sink) {
    if (sink == NULL) return x + y;
    uint64_t h = (x ^ 31ULL) + y;
    uint64_t acc;
    if ((x & 1ULL) != 0ULL) {
        uint64_t a = ((h * 7ULL) ^ y) + 19ULL;
        *sink = a;
        acc = a ^ 3ULL;
    } else {
        uint64_t b = ((h * 13ULL) - x) ^ 41ULL;
        if ((y & 1ULL) != 0ULL) *sink = b;
        acc = b + 9ULL;
    }
    return acc + 5ULL;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--bench") == 0) {
        unsigned long rounds = strtoul(argv[2], NULL, 10);
        uint64_t sink = 0;
        uint64_t acc = 0x13579bdf2468ace0ULL;
        uint64_t t0 = monotonic_ns();
        for (unsigned long r = 0; r < rounds; ++r) {
            for (unsigned long k = 0; k < 50000UL; ++k) {
                acc ^= or_c_timed(acc + (uint64_t)k + (uint64_t)r, (uint64_t)k * 3ULL + 1ULL, &sink);
            }
        }
        uint64_t t1 = monotonic_ns();
        printf("work_ns=%llu checksum=%016llx\n",
               (unsigned long long)(t1 - t0), (unsigned long long)(acc ^ sink));
        return 0;
    }
    static const uint64_t xs[] = {0ULL, 1ULL, 7ULL, 42ULL, 0x123456789abcdef0ULL, UINT64_MAX};
    static const uint64_t ys[] = {0ULL, 2ULL, 19ULL, 99ULL, 0xfedcba9876543210ULL, UINT64_MAX - 1ULL};
    for (size_t i = 0; i < sizeof(xs) / sizeof(xs[0]); ++i) {
        if (or_c_diamond(xs[i], ys[i], 0ULL, NULL) != ref_c_diamond(xs[i], ys[i], 0ULL, NULL)) return 1;
        if (or_c_timed(xs[i], ys[i], NULL) != ref_c_timed(xs[i], ys[i], NULL)) return 2;
        for (uint64_t mode = 0; mode < 4; ++mode) {
            uint64_t slot = 0xaaaaULL, exp_slot = 0xaaaaULL;
            uint64_t got = or_c_diamond(xs[i], ys[i], mode, &slot);
            uint64_t exp = ref_c_diamond(xs[i], ys[i], mode, &exp_slot);
            if (got != exp || slot != exp_slot) return 3;
        }
        uint64_t sink = 0xbbbbULL, exp_sink = 0xbbbbULL;
        uint64_t got = or_c_timed(xs[i], ys[i], &sink);
        uint64_t exp = ref_c_timed(xs[i], ys[i], &exp_sink);
        if (got != exp || sink != exp_sink) return 4;
    }
    puts("outline-regions-producer-ok");
    return 0;
}
#else
extern int64_t or_diamond(int64_t x, int64_t y, bool flag, volatile int64_t *slot);
extern double or_float_triangle(double x, double y, bool flag);
extern int64_t or_two_exit(int64_t x, int64_t y, bool fast);
extern int64_t or_timed(int64_t x, int64_t y);
extern int64_t or_cyclic_neg(int64_t n, bool flag);

static int64_t ref_diamond(int64_t x, int64_t y, bool flag, int64_t *slot) {
    uint64_t ux = (uint64_t)x, uy = (uint64_t)y;
    uint64_t h1 = ((ux + 1ULL) ^ 17ULL) + uy;
    uint64_t m0;
    if (flag) {
        uint64_t a2 = ((h1 * 3ULL) ^ 91ULL) + ux;
        *slot = (int64_t)a2;
        m0 = a2;
    } else {
        m0 = ((h1 * 5ULL) - 29ULL) ^ uy;
    }
    return (int64_t)((m0 + 11ULL) ^ 7ULL);
}

static double ref_float_triangle(double x, double y, bool flag) {
    double h2 = (x + 1.5) * 2.0 - y;
    double m0 = flag ? (h2 * 3.0 + 0.25 - x) : h2;
    return (m0 + 0.5) * 4.0;
}

static int64_t ref_two_exit(int64_t x, int64_t y, bool fast) {
    uint64_t ux = (uint64_t)x, uy = (uint64_t)y;
    uint64_t s3 = (((ux + 13ULL) * 7ULL) ^ uy) + 5ULL;
    if (fast) return (int64_t)(s3 + 100ULL);
    uint64_t u3 = (((s3 * 11ULL) ^ ux) + 19ULL) - uy;
    return (int64_t)(u3 + 200ULL);
}

static int64_t ref_timed(int64_t x, int64_t y) {
    uint64_t ux = (uint64_t)x, uy = (uint64_t)y;
    uint64_t h1 = (ux ^ 31ULL) + uy;
    uint64_t j0 = (ux & 1ULL)
        ? (((h1 * 7ULL) ^ uy) + 19ULL)
        : (((h1 * 13ULL) - ux) ^ 41ULL);
    return (int64_t)(j0 + 5ULL);
}

static int64_t ref_cyclic(int64_t n, bool flag) {
    uint64_t acc = 1ULL;
    for (uint64_t i = 0; i < (uint64_t)n; ++i) {
        acc = flag ? (((acc + 3ULL) ^ i) * 5ULL) : (((acc + 7ULL) ^ i) * 9ULL);
    }
    return (int64_t)acc;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--bench") == 0) {
        unsigned long rounds = strtoul(argv[2], NULL, 10);
        uint64_t acc = 0x13579bdf2468ace0ULL;
        uint64_t t0 = monotonic_ns();
        for (unsigned long r = 0; r < rounds; ++r) {
            for (unsigned long k = 0; k < 50000UL; ++k) {
                acc ^= (uint64_t)or_timed(
                    (int64_t)(acc + (uint64_t)k + (uint64_t)r),
                    (int64_t)((uint64_t)k * 3ULL + 1ULL));
            }
        }
        uint64_t t1 = monotonic_ns();
        printf("work_ns=%llu checksum=%016llx\n",
               (unsigned long long)(t1 - t0), (unsigned long long)acc);
        return 0;
    }
    static const int64_t xs[] = {0, 1, -1, 10, 42, INT64_MAX, INT64_MIN};
    static const int64_t ys[] = {0, 4, -7, 13, 99, 1234567, -9876543};
    for (size_t i = 0; i < sizeof(xs) / sizeof(xs[0]); ++i) {
        for (int f = 0; f < 2; ++f) {
            bool flag = f != 0;
            volatile int64_t slot = 0x5555;
            int64_t exp_slot = 0x5555;
            int64_t got = or_diamond(xs[i], ys[i], flag, &slot);
            int64_t exp = ref_diamond(xs[i], ys[i], flag, &exp_slot);
            if (got != exp || slot != exp_slot) return 1;
            if (or_two_exit(xs[i], ys[i], flag) != ref_two_exit(xs[i], ys[i], flag)) return 2;
        }
        if (or_timed(xs[i], ys[i]) != ref_timed(xs[i], ys[i])) return 3;
    }
    static const double ds[][2] = {
        {0.0, 0.0}, {-0.0, 0.0}, {1.25, -2.5}, {10.5, 3.75}, {-4.0, -1.5}
    };
    for (size_t i = 0; i < sizeof(ds) / sizeof(ds[0]); ++i) {
        for (int f = 0; f < 2; ++f) {
            bool flag = f != 0;
            double got = or_float_triangle(ds[i][0], ds[i][1], flag);
            double exp = ref_float_triangle(ds[i][0], ds[i][1], flag);
            if (double_bits(got) != double_bits(exp)) return 4;
        }
    }
    for (int f = 0; f < 2; ++f) {
        if (or_cyclic_neg(5, f != 0) != ref_cyclic(5, f != 0)) return 5;
    }
    puts("outline-regions-ir-ok");
    return 0;
}
#endif
