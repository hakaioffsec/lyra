/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Native semantic, concurrent cold-init thread-safety, and bounded timing
 * driver for --string-enc --string-lazy.
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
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
#include <pthread.h>
#include <time.h>
static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

static volatile size_t g_observed_len = 0;

void sl_observe(const char *s) {
    if (s != NULL) {
        g_observed_len = (size_t)(unsigned char)s[0];
    }
}

static void build_expected(char *out, const char *a, const char *b) {
    strcpy(out, a);
    strcat(out, b);
}

#ifdef SL_PRODUCER
extern const char *sl_c_taken(void);
extern const char *sl_c_deferred(void);
extern const char *sl_c_untaken(void);

struct ThreadArg {
    const char *expected;
    int ok;
};

#ifdef _WIN32
static DWORD WINAPI race_worker(LPVOID arg) {
    struct ThreadArg *ta = (struct ThreadArg *)arg;
    const char *s = sl_c_deferred();
    ta->ok = (s != NULL && strcmp(s, ta->expected) == 0) ? 1 : 0;
    return 0;
}
#else
static void *race_worker(void *arg) {
    struct ThreadArg *ta = (struct ThreadArg *)arg;
    const char *s = sl_c_deferred();
    ta->ok = (s != NULL && strcmp(s, ta->expected) == 0) ? 1 : 0;
    return NULL;
}
#endif

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--bench") == 0) {
        unsigned long rounds = strtoul(argv[2], NULL, 10);
        uint64_t acc = 0x13579bdf2468ace0ULL;
        uint64_t t0 = monotonic_ns();
        for (unsigned long r = 0; r < rounds; ++r) {
            for (unsigned long k = 0; k < 50000UL; ++k) {
                const char *s = sl_c_taken();
                acc = (acc * 131ULL) ^ (uint64_t)(unsigned char)s[(k + r) & 15UL];
            }
        }
        uint64_t t1 = monotonic_ns();
        printf("work_ns=%llu checksum=%016llx\n",
               (unsigned long long)(t1 - t0), (unsigned long long)acc);
        return 0;
    }
    char exp_taken[64], exp_deferred[64];
    build_expected(exp_taken, "LYRA_CLAZY_", "TAKEN_CANARY1");
    build_expected(exp_deferred, "LYRA_CLAZY_", "DEFERRED_THR2");
    const char *t1 = sl_c_taken();
    const char *t2 = sl_c_taken();
    if (t1 != t2 || strcmp(t1, exp_taken) != 0) return 1;

    struct ThreadArg args[4];
    for (int i = 0; i < 4; ++i) {
        args[i].expected = exp_deferred;
        args[i].ok = 0;
    }
#ifdef _WIN32
    HANDLE threads[4];
    for (int i = 0; i < 4; ++i) threads[i] = CreateThread(NULL, 0, race_worker, &args[i], 0, NULL);
    WaitForMultipleObjects(4, threads, TRUE, INFINITE);
    for (int i = 0; i < 4; ++i) CloseHandle(threads[i]);
#else
    pthread_t threads[4];
    for (int i = 0; i < 4; ++i) pthread_create(&threads[i], NULL, race_worker, &args[i]);
    for (int i = 0; i < 4; ++i) pthread_join(threads[i], NULL);
#endif
    for (int i = 0; i < 4; ++i) {
        if (!args[i].ok) return 2;
    }
    puts("string-lazy-producer-ok");
    return 0;
}
#else
extern const char *sl_get_taken(void);
extern const char *sl_get_deferred(void);
extern const char *sl_get_untaken(void);
extern const char *sl_get_table(void);
extern const char *sl_get_pure(void);

struct ThreadArg {
    const char *expected;
    int ok;
};

#ifdef _WIN32
static DWORD WINAPI race_worker(LPVOID arg) {
    struct ThreadArg *ta = (struct ThreadArg *)arg;
    const char *s = sl_get_deferred();
    ta->ok = (s != NULL && strcmp(s, ta->expected) == 0) ? 1 : 0;
    return 0;
}
#else
static void *race_worker(void *arg) {
    struct ThreadArg *ta = (struct ThreadArg *)arg;
    const char *s = sl_get_deferred();
    ta->ok = (s != NULL && strcmp(s, ta->expected) == 0) ? 1 : 0;
    return NULL;
}
#endif

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--bench") == 0) {
        unsigned long rounds = strtoul(argv[2], NULL, 10);
        uint64_t acc = 0x13579bdf2468ace0ULL;
        uint64_t t0 = monotonic_ns();
        for (unsigned long r = 0; r < rounds; ++r) {
            for (unsigned long k = 0; k < 50000UL; ++k) {
                const char *s = sl_get_taken();
                acc = (acc * 131ULL) ^ (uint64_t)(unsigned char)s[(k + r) & 15UL];
            }
        }
        uint64_t t1 = monotonic_ns();
        printf("work_ns=%llu checksum=%016llx\n",
               (unsigned long long)(t1 - t0), (unsigned long long)acc);
        return 0;
    }
    char exp_taken[64], exp_deferred[64], exp_table[64], exp_pure[64];
    build_expected(exp_taken, "LYRA_LAZY_", "TAKEN_CANARY42");
    build_expected(exp_deferred, "LYRA_LAZY_", "DEFERRED_RACE9");
    build_expected(exp_table, "LYRA_CTOR_", "TABLE_FALLBK11");
    build_expected(exp_pure, "LYRA_CTOR_", "PURE_FALLBK222");

    const char *t1 = sl_get_taken();
    const char *t2 = sl_get_taken();
    if (t1 != t2 || strcmp(t1, exp_taken) != 0) return 1;
    if (strcmp(sl_get_table(), exp_table) != 0) return 2;
    if (strcmp(sl_get_pure(), exp_pure) != 0) return 3;

    struct ThreadArg args[4];
    for (int i = 0; i < 4; ++i) {
        args[i].expected = exp_deferred;
        args[i].ok = 0;
    }
#ifdef _WIN32
    HANDLE threads[4];
    for (int i = 0; i < 4; ++i) threads[i] = CreateThread(NULL, 0, race_worker, &args[i], 0, NULL);
    WaitForMultipleObjects(4, threads, TRUE, INFINITE);
    for (int i = 0; i < 4; ++i) CloseHandle(threads[i]);
#else
    pthread_t threads[4];
    for (int i = 0; i < 4; ++i) pthread_create(&threads[i], NULL, race_worker, &args[i]);
    for (int i = 0; i < 4; ++i) pthread_join(threads[i], NULL);
#endif
    for (int i = 0; i < 4; ++i) {
        if (!args[i].ok) return 4;
    }
    puts("string-lazy-ir-ok");
    return 0;
}
#endif
