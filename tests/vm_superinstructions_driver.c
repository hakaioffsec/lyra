// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#define _POSIX_C_SOURCE 200809L
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

extern uint32_t vm_super_timed(uint32_t, uint32_t);
extern uint32_t vm_super_effects(volatile uint32_t *, uint32_t *, uint32_t, uint32_t);
extern uint32_t vm_super_calls(uint32_t, uint32_t (*)(uint32_t));
extern uint32_t vm_super_switch(uint32_t, uint32_t);

static _Thread_local unsigned callbacks;
static uint32_t callback(uint32_t n) {
    ++callbacks;
    // Re-enter two live interpreters without invoking this callback again.
    return vm_super_calls(0, callback) + vm_super_timed(0, 1) + n;
}

static uint32_t reference(uint32_t x, uint32_t rounds) {
    for (uint32_t i = 0; i < rounds; ++i)
        for (unsigned j = 0; j < 18; ++j) x = (x + 3u) ^ 5u;
    return x;
}

static int oracle(void) {
    volatile uint32_t cell = 0;
    uint32_t counter = 0;
    callbacks = 0;
    if (vm_super_timed(0, 1) != 44 || vm_super_timed(0, 2) != 72) return 1;
    for (uint32_t i = 0; i < 32; ++i)
        if (vm_super_timed(UINT32_MAX - i, i + 1) != reference(UINT32_MAX - i, i + 1)) return 2;
    // Untaken null pointers must never be loaded, stored, or speculated.
    if (vm_super_effects(NULL, NULL, 0, UINT32_MAX) != 91) return 3;
    if (vm_super_effects(&cell, &counter, 1, 7) != 33 || cell != 20 || counter != 13) return 4;
    if (vm_super_calls(3, callback) != 704 || callbacks != 3) return 5;
    for (uint32_t selector = 0; selector < 4; ++selector) {
        uint32_t seed = selector == 2 ? 9 : 7;
        for (uint32_t n = 0; n < 5; ++n) {
            uint32_t expected = n & 1 ? 1100 + seed : seed * 100 + 11;
            if (vm_super_switch(n, selector) != expected) return 6;
        }
    }
    return 0;
}

#ifdef _WIN32
static DWORD WINAPI worker(void *result) {
#else
static void *worker(void *result) {
#endif
    *(int *)result = oracle();
    return 0;
}

static uint64_t nanos(void) {
#ifdef _WIN32
    LARGE_INTEGER ticks, frequency;
    QueryPerformanceCounter(&ticks);
    QueryPerformanceFrequency(&frequency);
    return (uint64_t)((double)ticks.QuadPart * 1000000000.0 / (double)frequency.QuadPart);
#else
    struct timespec value;
    clock_gettime(CLOCK_MONOTONIC, &value);
    return (uint64_t)value.tv_sec * UINT64_C(1000000000) + (uint64_t)value.tv_nsec;
#endif
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--bench") == 0) {
        uint32_t actual = 0, expected = 0;
        for (uint32_t i = 0; i < 2000; ++i) expected ^= reference(i, 4);
        uint64_t start = nanos();
        for (uint32_t i = 0; i < 2000; ++i) actual ^= vm_super_timed(i, 4);
        uint64_t elapsed = nanos() - start;
        if (actual != expected) return 10;
        printf("{\"work_ns\":%" PRIu64 ",\"checksum\":%" PRIu32 ",\"calls\":2000,\"rounds\":4}\n", elapsed, actual);
        return 0;
    }
    int result = oracle(), results[2] = {0, 0};
    if (result) return result;
#ifdef _WIN32
    HANDLE threads[2];
    for (unsigned i = 0; i < 2; ++i) {
        threads[i] = CreateThread(NULL, 0, worker, &results[i], 0, NULL);
        if (!threads[i]) return 11;
    }
    WaitForMultipleObjects(2, threads, TRUE, INFINITE);
    for (unsigned i = 0; i < 2; ++i) CloseHandle(threads[i]);
#else
    pthread_t threads[2];
    for (unsigned i = 0; i < 2; ++i)
        if (pthread_create(&threads[i], NULL, worker, &results[i])) return 11;
    for (unsigned i = 0; i < 2; ++i)
        if (pthread_join(threads[i], NULL)) return 12;
#endif
    if (results[0] || results[1]) return 13;
    puts("VM superinstructions ok");
    return 0;
}
