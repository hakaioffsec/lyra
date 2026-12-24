// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Self-contained freestanding C++20 workload for white-box trace-based
// devirtualization and VTIL-style trace-lifting evaluation
// (`scripts/eval_trace_devirt.py`). Zero OS/libc dependencies so linked
// AArch64 ELFs execute deterministically inside Unicorn.

#include <stddef.h>
#include <stdint.h>
#include "lyra.h"

#ifdef TRACE_USE_ANNOTATIONS
#define TD_VM LYRA_VM
#else
#define TD_VM
#endif

extern "C" {

// Freestanding memory intrinsics kept unobfuscated so trace metrics measure
// only the target VM functions and their runtime helpers.
LYRA_NO_OBFUSCATE __attribute__((used, noinline))
void *memset(void *dst, int val, size_t n) {
  unsigned char *p = static_cast<unsigned char *>(dst);
  unsigned char b = static_cast<unsigned char>(val);
  for (size_t i = 0; i < n; ++i)
    p[i] = b;
  return dst;
}

LYRA_NO_OBFUSCATE __attribute__((used, noinline))
void *memcpy(void *dst, const void *src, size_t n) {
  unsigned char *d = static_cast<unsigned char *>(dst);
  const unsigned char *s = static_cast<const unsigned char *>(src);
  for (size_t i = 0; i < n; ++i)
    d[i] = s[i];
  return dst;
}

static inline uint64_t rotl64(uint64_t v, unsigned r) {
  r &= 63u;
  return r == 0 ? v : ((v << r) | (v >> (64u - r)));
}

// Target 1: Pure straight-line 4-round ARX/Feistel mixer.
// Primary probe for VTIL stack/memory-normalized lifting + LLVM `opt -O3`
// algebraic collapse, backward taint slicing, and Syntia handler synthesis.
TD_VM __attribute__((used, noinline))
uint64_t td_arx_mix(uint64_t x, uint64_t y) {
  uint64_t a = x ^ 0x9e3779b97f4a7c15ULL;
  uint64_t b = y + 0xbf58476d1ce4e5b9ULL;

  a += rotl64(b, 13);
  b ^= rotl64(a, 17) + 0x517cc1b727220a95ULL;
  a = (a * 0x94d049bb133111ebULL) ^ (b >> 29);

  b += rotl64(a, 7);
  a ^= rotl64(b, 23) + 0x2545f4914f6cdd1dULL;
  b = (b * 0xbf58476d1ce4e5b9ULL) ^ (a >> 31);

  a += b ^ 0x6c62272e07bb0142ULL;
  b ^= rotl64(a, 19);
  return a ^ rotl64(b, 11);
}

// Target 2: Multi-tier range + coupon-equality policy checker.
// Primary probe for post-VTIL secret-literal survival, range-comparison
// branch flipping, and equality point-function resistance.
TD_VM __attribute__((used, noinline))
uint64_t td_tier_policy(uint64_t units, uint64_t coupon) {
  if (units == 0 || units > 10000ULL)
    return 0;

  uint64_t unit_price;
  if (units <= 9ULL) {
    unit_price = 1250ULL;
  } else if (units <= 99ULL) {
    unit_price = 1125ULL;
  } else if (units <= 9999ULL) {
    unit_price = 1000ULL;
  } else {
    unit_price = 990ULL;
  }

  uint64_t total = units * unit_price;
  if (coupon == 0x5a7c19e3ULL) {
    total = (total * 85ULL) / 100ULL;
  } else if (coupon == 0x7e41b209ULL) {
    total = total > 500ULL ? (total - 500ULL) : 1ULL;
  }
  return total;
}

// Target 3: Bounded stateful accumulator loop with conditional feedback.
// Primary probe for loop trace lifting, central dispatcher concentration
// (VMHunt landmark detection), and cross-iteration state survival.
TD_VM __attribute__((used, noinline))
uint64_t td_state_crc(uint64_t seed, uint64_t steps) {
  uint64_t n = (steps & 7ULL) + 2ULL;
  uint64_t acc = seed ^ 0xd6e8feb86659fd93ULL;
  uint64_t lane = (seed >> 17) | 1ULL;
  for (uint64_t i = 0; i < n; ++i) {
    uint64_t step_k = (i * 0x9e3779b97f4a7c15ULL) ^ lane;
    if ((acc & 1ULL) != 0) {
      acc = rotl64(acc ^ step_k, 11) + 0x5851f42d4c957f2dULL;
    } else {
      acc = (acc * 0x2545f4914f6cdd1dULL) ^ rotl64(step_k, 7);
    }
    lane = rotl64(lane + acc, 5) ^ 0x14057b7ef767814fULL;
  }
  return acc ^ lane;
}

// Target 4: Two-stage authentication predicate + derived session proof.
// Primary probe for Z3 secret-input solving and concolic branch-flipping
// forgery resistance (patching the equality branch without knowing `token`).
TD_VM __attribute__((used, noinline))
uint64_t td_auth_gate(uint64_t token, uint64_t challenge) {
  uint64_t h = (token ^ 0x428a2f98d728ae22ULL) * 0x9e3779b97f4a7c15ULL;
  h ^= rotl64(challenge + 0x7137449123ef65cdULL, 19);
  h = (h ^ (h >> 30)) * 0xbf58476d1ce4e5b9ULL;
  h ^= (h >> 27);

  // Keep a genuine multi-step conditional branch (avoiding clang collapsing
  // both arms into a single branchless `select`) so concolic VM branch-flip
  // resilience is exercised on real `Kind::Branch` / `SuperBranch` transitions.
  if (h == 0x4f91c2a7d83b6e15ULL) {
    uint64_t p = token ^ 0x61c8864680b583ebULL;
    uint64_t q = challenge * 0x94d049bb133111ebULL;
    p = rotl64(p + q, 17) ^ 0x517cc1b727220a95ULL;
    q = (p * 0xbf58476d1ce4e5b9ULL) ^ (q >> 13);
    p ^= rotl64(q, 29) + 0x9e3779b97f4a7c15ULL;
    return 0x1000000000000000ULL | (p & 0x0fffffffffffffffULL);
  }
  uint64_t rej = h ^ 0x2545f4914f6cdd1dULL;
  rej = rotl64(rej, 11) * 0x94d049bb133111ebULL;
  rej ^= challenge >> 7;
  return 0xbad0000000000000ULL | (rej & 0x0000ffffffffffffULL);
}

// Target 5: Dense 6-case command dispatcher with non-PC0 pre-mix and secret
// per-arm constants. Exercises `Kind::SwitchDense` under `--vm-threaded-dispatch`
// (branchless bitmask range selection + dual-check anti-concolic guard +
// persistent split shares).
TD_VM __attribute__((used, noinline))
uint64_t td_dense_dispatch(uint64_t cmd, uint64_t payload) {
  uint64_t acc = (payload ^ 0x3c6ef372fe94f82bULL) * 0x9e3779b97f4a7c15ULL;
  uint32_t tag = static_cast<uint32_t>(cmd & 7ULL);
  switch (tag) {
    case 0:
      acc = rotl64(acc + 0xa54ff53a5f1d36f1ULL, 13);
      break;
    case 1:
      acc = rotl64(acc ^ 0x510e527fade682d1ULL, 17);
      break;
    case 2:
      acc = (acc * 0x9b05688c2b3e6c1fULL) ^ rotl64(payload, 9);
      break;
    case 3:
      acc = rotl64(acc + payload, 23) ^ 0xa54ff53a5f1d36f1ULL;
      break;
    case 4:
      acc = (acc ^ 0x510e527fade682d1ULL) + (payload * 0x9b05688c2b3e6c1fULL);
      break;
    case 5:
      acc = rotl64(acc ^ payload, 31) + 0x3c6ef372fe94f82bULL;
      break;
    default:
      acc = (acc ^ 0x510e527fade682d1ULL) ^ rotl64(acc, 7);
      break;
  }
  return acc ^ (acc >> 29);
}

} // extern "C"
