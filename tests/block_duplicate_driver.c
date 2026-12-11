/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Native semantic + bounded timing driver for bounded block duplication.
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

#ifdef BD_PRODUCER
extern uint64_t bd_c_merge(uint64_t x, uint64_t y, uint64_t mode, uint64_t *slot);
extern uint64_t bd_c_timed(uint64_t x, uint64_t y, uint64_t *sink);

static uint64_t ref_c_merge(uint64_t x, uint64_t y, uint64_t mode, uint64_t *slot) {
    uint64_t p;
    if ((mode & 1ULL) != 0ULL) {
        p = (x + 11ULL) ^ (y * 3ULL);
        if (slot != NULL) *slot = p;
    } else {
        p = (y ^ 29ULL) + (x * 5ULL);
        if (slot != NULL) *slot = p ^ 1ULL;
    }
    uint64_t a = p + x;
    uint64_t b = a ^ y;
    uint64_t c = (b * 7ULL) + (a >> 3);
    uint64_t d = (c ^ 0x55aauLL) + (p * 13ULL);
    return d ^ (b << 1);
}

static uint64_t ref_c_timed(uint64_t x, uint64_t y, uint64_t *sink) {
    uint64_t m;
    if ((x & 1ULL) != 0ULL) {
        m = (x + 31ULL) ^ y;
        *sink = m;
    } else {
        m = (y - 19ULL) + (x ^ 7ULL);
        if ((y & 1ULL) != 0ULL) *sink = m ^ 3ULL;
    }
    uint64_t r0 = m + x;
    uint64_t r1 = r0 ^ y;
    uint64_t r2 = (r1 * 5ULL) + (r0 >> 2);
    uint64_t r3 = (r2 ^ 77ULL) + (m * 3ULL);
    return r3 ^ (r1 << 1);
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--bench") == 0) {
        unsigned long rounds = strtoul(argv[2], NULL, 10);
        uint64_t sink = 0;
        uint64_t acc = 0x13579bdf2468ace0ULL;
        uint64_t t0 = monotonic_ns();
        for (unsigned long r = 0; r < rounds; ++r) {
            for (unsigned long k = 0; k < 50000UL; ++k) {
                acc ^= bd_c_timed(acc + (uint64_t)k + (uint64_t)r, (uint64_t)k * 3ULL + 1ULL, &sink);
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
        for (uint64_t mode = 0; mode < 2; ++mode) {
            if (bd_c_merge(xs[i], ys[i], mode, NULL) != ref_c_merge(xs[i], ys[i], mode, NULL)) return 1;
            uint64_t slot = 0xaaaaULL, exp_slot = 0xaaaaULL;
            if (bd_c_merge(xs[i], ys[i], mode, &slot) != ref_c_merge(xs[i], ys[i], mode, &exp_slot) || slot != exp_slot)
                return 2;
        }
        uint64_t sink = 0xbbbbULL, exp_sink = 0xbbbbULL;
        if (bd_c_timed(xs[i], ys[i], &sink) != ref_c_timed(xs[i], ys[i], &exp_sink) || sink != exp_sink)
            return 3;
    }
    puts("block-duplicate-producer-ok");
    return 0;
}
#else
extern int64_t bd_merge_volatile(int64_t x, int64_t y, bool flag, volatile int64_t *slot);
extern int64_t bd_switch_merge(int32_t sel, int64_t x, int64_t y);
extern double bd_float_merge(double a, double b, bool flag);
extern int64_t bd_timed(int64_t x, int64_t y);
extern int64_t bd_escape_neg(int64_t x, bool flag);
extern int64_t bd_single_pred_neg(int64_t x);

static int64_t ref_merge_volatile(int64_t x, int64_t y, bool flag, int64_t *slot) {
    uint64_t ux = (uint64_t)x, uy = (uint64_t)y;
    uint64_t p = flag ? (ux + 11ULL) : (uy ^ 29ULL);
    uint64_t d = ((((p + ux) ^ uy) * 3ULL) + 17ULL);
    *slot = (int64_t)d;
    return (int64_t)d;
}

static int64_t ref_switch_merge(int32_t sel, int64_t x, int64_t y) {
    uint64_t ux = (uint64_t)x, uy = (uint64_t)y;
    uint64_t m = (sel == 0) ? (ux + 5ULL) : ((sel == 1) ? (uy + 9ULL) : (ux ^ uy));
    return (int64_t)(((((m ^ 41ULL) + ux) * 7ULL) - uy) + 100ULL);
}

static double ref_float_merge(double a, double b, bool flag) {
    double m = flag ? (a + 1.5) : (b - 2.25);
    return ((m * 2.0) + a) - b + 0.5;
}

static int64_t ref_timed(int64_t x, int64_t y) {
    uint64_t ux = (uint64_t)x, uy = (uint64_t)y;
    uint64_t m = (ux & 1ULL) ? (ux + 31ULL) : (uy - 19ULL);
    return (int64_t)((((m + ux) ^ uy) * 5ULL) + 77ULL);
}

static int64_t ref_escape(int64_t x) {
    uint64_t ux = (uint64_t)x;
    return (int64_t)(((((ux + 1ULL) ^ 2ULL) * 3ULL) + 4ULL) + 99ULL);
}

static int64_t ref_single(int64_t x) {
    uint64_t ux = (uint64_t)x;
    return (int64_t)((((ux + 1ULL) ^ 2ULL) * 3ULL) + 4ULL);
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--bench") == 0) {
        unsigned long rounds = strtoul(argv[2], NULL, 10);
        uint64_t acc = 0x13579bdf2468ace0ULL;
        uint64_t t0 = monotonic_ns();
        for (unsigned long r = 0; r < rounds; ++r) {
            for (unsigned long k = 0; k < 50000UL; ++k) {
                acc ^= (uint64_t)bd_timed(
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
            volatile int64_t slot = 0;
            int64_t exp_slot = 0;
            if (bd_merge_volatile(xs[i], ys[i], f != 0, &slot) != ref_merge_volatile(xs[i], ys[i], f != 0, &exp_slot) || slot != exp_slot)
                return 1;
            if (bd_escape_neg(xs[i], f != 0) != ref_escape(xs[i])) return 2;
        }
        for (int32_t sel = -1; sel <= 3; ++sel) {
            if (bd_switch_merge(sel, xs[i], ys[i]) != ref_switch_merge(sel, xs[i], ys[i])) return 3;
        }
        if (bd_timed(xs[i], ys[i]) != ref_timed(xs[i], ys[i])) return 4;
        if (bd_single_pred_neg(xs[i]) != ref_single(xs[i])) return 5;
    }
    static const double ds[][2] = {
        {0.0, 0.0}, {-0.0, 0.0}, {1.25, -2.5}, {10.5, 3.75}, {-4.0, -1.5}
    };
    for (size_t i = 0; i < sizeof(ds) / sizeof(ds[0]); ++i) {
        for (int f = 0; f < 2; ++f) {
            double got = bd_float_merge(ds[i][0], ds[i][1], f != 0);
            double exp = ref_float_merge(ds[i][0], ds[i][1], f != 0);
            if (double_bits(got) != double_bits(exp)) return 6;
        }
    }
    puts("block-duplicate-ir-ok");
    return 0;
}
#endif
