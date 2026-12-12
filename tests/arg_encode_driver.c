// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdint.h>
#include <stdio.h>

extern uint64_t ae_entry(uint64_t x, uint32_t y, uint32_t n);
extern uint32_t (*ae_get_callback(void))(uint32_t);

int main(void) {
    uint32_t (*cb)(uint32_t) = ae_get_callback();
    uint64_t acc = 0;
    for (uint32_t i = 0; i < 8; ++i) {
        acc ^= ae_entry(0x100001ULL * (i + 1), 17U * i + 3U, i);
        acc = (acc << 5) | (acc >> 59);
    }
    uint32_t cb_res = cb(0x4242U);
    printf("arg_encode_ok acc=%016llx cb=%08x\n", (unsigned long long)acc, cb_res);
    return 0;
}
