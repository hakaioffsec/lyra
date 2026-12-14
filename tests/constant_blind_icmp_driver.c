/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdint.h>
#include <stdio.h>

uint32_t check_magic32(uint32_t x);
uint32_t check_magic64(uint64_t x);
uint32_t check_small_and_loop(const uint32_t *arr, uint32_t n);

int main(void) {
    uint32_t hit32a = 0x7c31a9e5u ^ 0x13579bdfu;
    uint32_t hit32b = 0x4b82d10fu ^ 0x13579bdfu;
    uint64_t hit64a = 0x9b4e21c75a83d60fULL - 0x1122334455667788ULL;
    uint64_t hit64b = 0xdeadbeefcafebabeULL - 0x1122334455667788ULL;

    uint32_t acc = 0u;
    acc = (acc * 31u) ^ check_magic32(hit32a);
    acc = (acc * 31u) ^ check_magic32(hit32b);
    acc = (acc * 31u) ^ check_magic32(0u);
    acc = (acc * 31u) ^ check_magic32(0xffffffffu);
    for (unsigned b = 0; b < 32; ++b) {
        acc = (acc * 31u) ^ check_magic32(hit32a ^ (1u << b));
        acc = (acc * 31u) ^ check_magic32(hit32b ^ (1u << b));
    }

    acc = (acc * 31u) ^ check_magic64(hit64a);
    acc = (acc * 31u) ^ check_magic64(hit64b);
    acc = (acc * 31u) ^ check_magic64(0ULL);
    acc = (acc * 31u) ^ check_magic64(~0ULL);
    for (unsigned b = 0; b < 64; ++b) {
        acc = (acc * 31u) ^ check_magic64(hit64a ^ (1ULL << b));
        acc = (acc * 31u) ^ check_magic64(hit64b ^ (1ULL << b));
    }

    uint32_t data[6] = {1u, 0x31415926u, 2u, 0x31415926u, 3u, 4u};
    uint32_t l0 = check_small_and_loop(data, 0u);
    uint32_t l1 = check_small_and_loop(data, 0xffffffffu);
    uint32_t l2 = check_small_and_loop(data, 6u);
    printf("icmp_pf_ok %u %u %u %u %u %u %u %u\n",
           check_magic32(hit32a), check_magic32(hit32b),
           check_magic64(hit64a), check_magic64(hit64b),
           l0, l1, l2, acc);
    return 0;
}
