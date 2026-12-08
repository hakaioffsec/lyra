// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "import_provider.h"
extern "C" CONSUMER_API void import_anchor_probe(int *notification) {
    lyra_provider_anchor(notification);
}
extern "C" CONSUMER_API __attribute__((noinline)) int import_scalar_probe(int value) {
    return lyra_secret_scalar_7C9A(value);
}
extern "C" CONSUMER_API __attribute__((noinline)) ImportAggregate import_aggregate_probe(ImportAggregate value, uint64_t delta) {
    return lyra_secret_aggregate_7C9A(value, delta);
}
extern "C" CONSUMER_API __attribute__((noinline)) int import_error_probe(unsigned expected, unsigned replacement) {
    return lyra_secret_error_7C9A(expected, replacement);
}
// The catch lives in a separate TU: this is an ordinary, unwinding CallInst,
// not an invoke, while still testing real C++ exception propagation.
extern "C" CONSUMER_API __attribute__((noinline)) int import_throw_probe(int value) {
    return lyra_secret_throw_7C9A(value);
}

#ifdef LYRA_GEP_OFFSET_PROBE
// Only the new mapped-all13 profiles compile this witness; all12 inputs remain
// unchanged. bswap prevents VM selection while leaving one native field GEP.
extern "C" CONSUMER_API __attribute__((noinline))
unsigned *import_gep_probe(unsigned *values, unsigned *swapped) {
    *swapped = __builtin_bswap32(values[0]);
    return values + 1;
}
#endif
