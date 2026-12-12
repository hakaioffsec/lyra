// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdint.h>
#include <stdio.h>

extern uint64_t vm_keyed_dispatch(uint64_t x, uint64_t y, uint32_t mode);
extern uint32_t vm_keyed_loop(const uint32_t *buf, uint32_t len, uint32_t seed);

int main(void) {
    const uint32_t data[6] = {11U, 29U, 47U, 83U, 131U, 257U};
    uint64_t acc = 0;
    for (uint32_t m = 0; m < 8; ++m) {
        acc ^= vm_keyed_dispatch(0x10001ULL * (m + 1), 0x20003ULL * (m + 3), m);
        acc = (acc << 9) | (acc >> 55);
    }
    uint32_t l1 = vm_keyed_loop(data, 6, 0x12345678U);
    uint32_t l2 = vm_keyed_loop(data, 0, 0xABCDEF01U);
    printf("vm_keyed_ok acc=%016llx l1=%08x l2=%08x\n",
           (unsigned long long)acc, l1, l2);
    return 0;
}
