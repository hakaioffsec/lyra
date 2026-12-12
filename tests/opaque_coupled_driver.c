// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdint.h>
#include <stdio.h>

extern uint64_t oc_branch_mix(uint64_t a, uint32_t b, uint32_t mode);
extern int32_t oc_loop_score(const uint32_t *buf, uint32_t len, uint32_t salt);

int main(void) {
    uint64_t h = 0xCAFEBABE12345678ULL;
    for (uint32_t i = 0; i < 64u; ++i) {
        h ^= oc_branch_mix(h + i * 17ULL, i * 0x101u + 5u, i & 3u);
    }
    uint32_t data[16];
    for (uint32_t i = 0; i < 16u; ++i) {
        data[i] = i * 0x01010101u ^ 0x5A5AA5A5u;
    }
    int32_t s0 = oc_loop_score(data, 16u, 0x12345678u);
    int32_t s1 = oc_loop_score(data, 16u, 0x87654321u);
    printf("opaque_coupled_ok %016llx %08x %08x\n",
           (unsigned long long)h, (unsigned)s0, (unsigned)s1);
    return 0;
}
