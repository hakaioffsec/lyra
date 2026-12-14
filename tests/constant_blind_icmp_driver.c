/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

uint32_t check_magic32(uint32_t x);
uint32_t check_magic64(uint64_t x);
uint32_t check_secret_tokens(const uint8_t *tok25, const uint8_t *tok56);
uint32_t check_magic_switch(uint32_t tag, uint64_t sub);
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

    uint8_t t25[25];
    uint8_t t56[56];
    memcpy(t25, "LYRA_MEMEQ_TOKEN_9f3a7c11", 25);
    memcpy(t56, "LYRA_ALT_TOKEN_56B_0123456789abcdef_0123456789abcdef____", 56);
    uint32_t tok_exact = check_secret_tokens(t25, t56);
    acc = (acc * 31u) ^ tok_exact;
    for (unsigned bit = 0; bit < 25u * 8u; ++bit) {
        uint8_t mut25[25];
        memcpy(mut25, t25, 25);
        mut25[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        acc = (acc * 31u) ^ check_secret_tokens(mut25, t56);
    }
    for (unsigned bit = 0; bit < 56u * 8u; ++bit) {
        uint8_t mut56[56];
        memcpy(mut56, t56, 56);
        mut56[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        acc = (acc * 31u) ^ check_secret_tokens(t25, mut56);
    }

    uint32_t sw_a = check_magic_switch(0x517cc1b7u, 0x9e3779b97f4a7c15ULL);
    uint32_t sw_b = check_magic_switch(0x85ebca6bu, 1ULL);
    uint32_t sw_c = check_magic_switch(0xc2b2ae35u, 0ULL);
    acc = (acc * 31u) ^ sw_a;
    acc = (acc * 31u) ^ sw_b;
    acc = (acc * 31u) ^ sw_c;
    acc = (acc * 31u) ^ check_magic_switch(0u, 0ULL);
    for (unsigned b = 0; b < 32; ++b) {
        acc = (acc * 31u) ^ check_magic_switch(0x517cc1b7u ^ (1u << b), 0ULL);
        acc = (acc * 31u) ^ check_magic_switch(0xc2b2ae35u ^ (1u << b), 1ULL);
    }
    for (unsigned b = 0; b < 64; ++b) {
        acc = (acc * 31u) ^ check_magic_switch(0x85ebca6bu, 0x9e3779b97f4a7c15ULL ^ (1ULL << b));
    }

    uint32_t data[6] = {1u, 0x31415926u, 2u, 0x31415926u, 3u, 4u};
    uint32_t l0 = check_small_and_loop(data, 0u);
    uint32_t l1 = check_small_and_loop(data, 0xffffffffu);
    uint32_t l2 = check_small_and_loop(data, 6u);
    printf("icmp_pf_ok %u %u %u %u %u %u %u %u %u %u %u %u\n",
           check_magic32(hit32a), check_magic32(hit32b),
           check_magic64(hit64a), check_magic64(hit64b),
           tok_exact, sw_a, sw_b, sw_c,
           l0, l1, l2, acc);
    return 0;
}
