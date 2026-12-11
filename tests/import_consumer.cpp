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
// Mapped all13+ exposes both endian and numeric views of a field. The observable
// floating result is outside integer-only VM coverage, leaving a native GEP.
extern "C" CONSUMER_API __attribute__((noinline))
unsigned *import_gep_probe(unsigned *values, unsigned *swapped, double *numeric) {
    unsigned value = values[0];
    *swapped = __builtin_bswap32(value);
    *numeric = static_cast<double>(value) * 0.5;
    return values + 1;
}
#endif

#ifdef LYRA_INDIRECT_GLOBAL_PROBE
// Only mapped all14 adds this source; historical all12/all13 inputs are intact.
static unsigned import_global_value = 0x11223344u;
extern "C" CONSUMER_API __attribute__((noinline))
unsigned *import_global_probe(unsigned *swapped, double *numeric) {
    unsigned value = import_global_value;
    *swapped = __builtin_bswap32(value);
    *numeric = static_cast<double>(value) * 0.5;
    return &import_global_value;
}
// Clang infers nonnull + memory(none) before Lyra sees this pointer getter.
extern "C" CONSUMER_API __attribute__((noinline))
unsigned *import_global_identity() {
    return &import_global_value;
}
#endif

#ifdef LYRA_ARRAY_ENCODING_PROBE
// Only mapped all15 adds this source; historical all12/all13/all14 stay intact.
static const unsigned import_array_values[8] = {
    0x10203040u, 0x11223344u, 0x21324354u, 0x31425364u,
    0x41526374u, 0x51627384u, 0x61728394u, 0x718293a4u
};
extern "C" CONSUMER_API __attribute__((noinline))
unsigned import_array_probe(unsigned index) {
    return __builtin_bswap32(import_array_values[index & 7]);
}
#endif
