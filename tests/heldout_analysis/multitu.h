/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Shared cross-TU declarations for Held-Out Suite v5 ("multitu").
 */

#ifndef LYRA_HELDOUT_MULTITU_H
#define LYRA_HELDOUT_MULTITU_H

#include <stdint.h>

#if defined(_MSC_VER)
#define LYRA_NOINLINE __declspec(noinline)
#else
#define LYRA_NOINLINE __attribute__((noinline))
#endif

/* Cross-TU helpers defined in multitu_core.c and called from multitu_auth.c. */
uint32_t mtu_table_mix(uint32_t idx, uint32_t mask);
uint32_t mtu_derive_lane(uint32_t a, uint32_t b, uint32_t round);
uint32_t mtu_cipher_round(uint32_t seed, uint32_t mode, uint32_t count);

/* Auth / dispatch surface defined in multitu_auth.c. */
uint32_t mtu_dispatch_cmd(uint64_t cmd, uint32_t sub);
uint32_t mtu_verify_token(const uint8_t *buf, uint32_t salt);
uint32_t mtu_dynamic_handshake(uint64_t nonce, uint64_t response);

#endif
