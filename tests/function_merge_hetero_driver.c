// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdint.h>
#include <stdio.h>

extern uint64_t fmh_entry(uint32_t a, uint32_t b, uint64_t k, double scale);

int main(void) {
    uint64_t acc = 0;
    for (uint32_t i = 0; i < 16u; ++i) {
        acc ^= fmh_entry(i * 11u + 3u, i * 29u + 5u, 0x100001ULL * (i + 1u), (double)i * 1.5);
        acc = (acc << 7) | (acc >> 57);
    }
    printf("merge_hetero_ok %016llx\n", (unsigned long long)acc);
    return 0;
}
