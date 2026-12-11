/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Native semantic, pointer-identity, aliasing, and bounded timing driver for
 * --indirect-global --indirect-global-extended.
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
#include <time.h>
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

static uint64_t g_touch_acc = 0;

void ige_touch(int32_t tag) {
    g_touch_acc = (g_touch_acc * 33u) ^ (uint64_t)(uint32_t)tag;
}

#ifdef IGE_PRODUCER
extern uint64_t ige_c_phi_read(int32_t choice);
extern uint64_t ige_c_mutate(uint64_t delta);

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--bench") == 0) {
        int rounds = atoi(argv[2]);
        if (rounds <= 0) rounds = 1;
        g_touch_acc = 0;
        uint64_t start = now_ns();
        uint64_t checksum = 0;
        for (int r = 0; r < rounds; ++r) {
            for (int i = 0; i < 50000; ++i) {
                uint64_t v = ige_c_phi_read((i + r) % 3);
                checksum = (checksum * 131u) ^ v;
            }
        }
        uint64_t elapsed = now_ns() - start;
        printf("work_ns=%llu checksum=%016llx\n",
               (unsigned long long)elapsed, (unsigned long long)(checksum ^ g_touch_acc));
        return 0;
    }

    if (ige_c_phi_read(0) != 111u) return 1;
    if (ige_c_phi_read(1) != 220u) return 2;
    if (ige_c_phi_read(2) != 230u) return 3;
    if (ige_c_mutate(19u) != 130u) return 4;
    if (ige_c_phi_read(0) != 111u) return 5;
    puts("indirect-global-extended-producer-ok");
    return 0;
}
#else
extern int64_t ige_phi_read(int32_t choice);
extern int64_t ige_alias_identity(void);
extern int64_t ige_alias_mutate(int64_t delta);
extern int64_t ige_protected_read(void);

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--bench") == 0) {
        int rounds = atoi(argv[2]);
        if (rounds <= 0) rounds = 1;
        g_touch_acc = 0;
        uint64_t start = now_ns();
        uint64_t checksum = 0;
        for (int r = 0; r < rounds; ++r) {
            for (int i = 0; i < 50000; ++i) {
                uint64_t v = (uint64_t)ige_phi_read((i + r) & 1);
                checksum = (checksum * 131u) ^ v;
            }
        }
        uint64_t elapsed = now_ns() - start;
        printf("work_ns=%llu checksum=%016llx\n",
               (unsigned long long)elapsed, (unsigned long long)(checksum ^ g_touch_acc));
        return 0;
    }

    if (ige_phi_read(0) != 111) return 1;
    if (ige_phi_read(1) != 220) return 2;
    if (ige_alias_identity() != 1) return 3;
    if (ige_alias_mutate(29) != 140) return 4;
    if (ige_phi_read(0) != 111) return 5;
    if (ige_protected_read() != 777) return 6;
    puts("indirect-global-extended-ir-ok");
    return 0;
}
#endif
