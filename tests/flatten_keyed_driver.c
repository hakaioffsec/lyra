/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Native semantic, recursive/multi-threaded stack-isolation, and bounded timing
 * driver for --control-flow-flatten --flatten-keyed.
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
static uint64_t now_ns(void) {
    LARGE_INTEGER freq, count;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&count);
    return (uint64_t)((count.QuadPart * 1000000000LL) / freq.QuadPart);
}
#else
#include <pthread.h>
#include <time.h>
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

uint32_t fk_mix_external(uint32_t v) {
    return (v * 0x45d9f3bu) ^ (v >> 16);
}

#ifdef FK_PRODUCER
extern uint32_t fk_c_state_machine(uint32_t x, int32_t steps);
extern uint32_t fk_c_recurse(int32_t depth, uint32_t acc);

static uint32_t ref_state_machine(uint32_t x, int32_t steps) {
    uint32_t acc = x ^ 0x9e3779b9u;
    for (int32_t i = 0; i < steps; ++i) {
        uint32_t mode = (acc + (uint32_t)i) & 3u;
        switch (mode) {
        case 0: acc = fk_mix_external(acc + 17u); break;
        case 1: acc = (acc * 33u) ^ (uint32_t)(i * 7 + 3); break;
        case 2: acc = fk_mix_external(acc ^ 0x55aau) + (uint32_t)i; break;
        default: acc = (acc >> 3) + (acc << 5) + 11u; break;
        }
    }
    return acc;
}

static uint32_t ref_recurse(int32_t depth, uint32_t acc) {
    if (depth <= 0) return acc;
    if ((depth & 1) == 0) {
        return ref_recurse(depth - 1, fk_mix_external(acc + (uint32_t)depth));
    }
    return ref_recurse(depth - 1, fk_mix_external(acc ^ (uint32_t)(depth * 13)) + 5u);
}

typedef struct {
    uint32_t tid;
    int ok;
} WorkerArg;

static void run_worker(WorkerArg *arg) {
    arg->ok = 1;
    for (uint32_t i = 0; i < 64; ++i) {
        uint32_t x = arg->tid * 100003u + i * 7919u;
        int32_t steps = (int32_t)(i % 13);
        if (fk_c_state_machine(x, steps) != ref_state_machine(x, steps)) {
            arg->ok = 0;
            return;
        }
        int32_t depth = (int32_t)(i % 9);
        if (fk_c_recurse(depth, x) != ref_recurse(depth, x)) {
            arg->ok = 0;
            return;
        }
    }
}
#else
extern int32_t fk_loop_phi(int32_t n, int32_t seed);
extern int32_t fk_switch_dup(int32_t op, int32_t x, int32_t y);
extern int32_t fk_recurse(int32_t depth, int32_t acc);
extern int32_t fk_negative_small(int32_t x);

static int32_t ref_loop_phi(int32_t n, int32_t seed) {
    uint32_t acc = (uint32_t)seed ^ 19u;
    for (int32_t i = 0; i < n; ++i) {
        if ((i & 1) != 0) {
            acc = acc * 3u + (uint32_t)i;
        } else {
            acc = (acc ^ (uint32_t)i) + 7u;
        }
    }
    return (int32_t)acc;
}

static int32_t ref_switch_dup(int32_t op, int32_t x, int32_t y) {
    switch (op) {
    case 0:
    case 2: return (int32_t)((uint32_t)x + (uint32_t)y);
    case 1: return (int32_t)((uint32_t)x - (uint32_t)y);
    case 3: return x ^ y;
    default: return x | y;
    }
}

static int32_t ref_ir_recurse(int32_t depth, int32_t acc) {
    if (depth <= 0) return acc;
    if ((depth & 1) == 0) {
        return ref_ir_recurse(depth - 1, (int32_t)((uint32_t)acc + (uint32_t)depth));
    }
    return ref_ir_recurse(depth - 1, (int32_t)((uint32_t)(acc ^ depth) + 5u));
}

typedef struct {
    uint32_t tid;
    int ok;
} WorkerArg;

static void run_worker(WorkerArg *arg) {
    arg->ok = 1;
    for (int32_t i = 0; i < 64; ++i) {
        int32_t seed = (int32_t)(arg->tid * 9973u + (uint32_t)i * 313u) - 500;
        int32_t n = (i % 15) - 2;
        if (fk_loop_phi(n, seed) != ref_loop_phi(n, seed)) {
            arg->ok = 0;
            return;
        }
        int32_t op = (i % 7) - 1;
        if (fk_switch_dup(op, seed, i * 17 - 9) != ref_switch_dup(op, seed, i * 17 - 9)) {
            arg->ok = 0;
            return;
        }
        int32_t depth = (i % 10) - 1;
        if (fk_recurse(depth, seed) != ref_ir_recurse(depth, seed)) {
            arg->ok = 0;
            return;
        }
        if (fk_negative_small(seed) != (int32_t)((uint32_t)seed + 11u)) {
            arg->ok = 0;
            return;
        }
    }
}
#endif

#ifdef _WIN32
static DWORD WINAPI thread_entry(LPVOID raw) {
    run_worker((WorkerArg *)raw);
    return 0;
}
#else
static void *thread_entry(void *raw) {
    run_worker((WorkerArg *)raw);
    return NULL;
}
#endif

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--bench") == 0) {
        int rounds = atoi(argv[2]);
        if (rounds <= 0) rounds = 1;
        uint64_t start = now_ns();
        uint64_t checksum = 0;
        for (int r = 0; r < rounds; ++r) {
            for (int i = 0; i < 50000; ++i) {
#ifdef FK_PRODUCER
                uint32_t v = fk_c_state_machine((uint32_t)(i + r), 6);
#else
                uint32_t v = (uint32_t)fk_loop_phi(6, i + r);
#endif
                checksum = (checksum * 131u) ^ (uint64_t)v;
            }
        }
        uint64_t elapsed = now_ns() - start;
        printf("work_ns=%llu checksum=%016llx\n",
               (unsigned long long)elapsed, (unsigned long long)checksum);
        return 0;
    }

    WorkerArg args[4];
#ifdef _WIN32
    HANDLE threads[4];
    for (int i = 0; i < 4; ++i) {
        args[i].tid = (uint32_t)(i + 1);
        args[i].ok = 0;
        threads[i] = CreateThread(NULL, 0, thread_entry, &args[i], 0, NULL);
        if (!threads[i]) return 2;
    }
    WaitForMultipleObjects(4, threads, TRUE, INFINITE);
    for (int i = 0; i < 4; ++i) CloseHandle(threads[i]);
#else
    pthread_t threads[4];
    for (int i = 0; i < 4; ++i) {
        args[i].tid = (uint32_t)(i + 1);
        args[i].ok = 0;
        if (pthread_create(&threads[i], NULL, thread_entry, &args[i]) != 0) return 2;
    }
    for (int i = 0; i < 4; ++i) pthread_join(threads[i], NULL);
#endif
    for (int i = 0; i < 4; ++i) {
        if (!args[i].ok) return 3;
    }
#ifdef FK_PRODUCER
    puts("flatten-keyed-producer-ok");
#else
    puts("flatten-keyed-ir-ok");
#endif
    return 0;
}
