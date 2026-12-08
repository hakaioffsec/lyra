// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "identity.h"
#include "include with spaces/fields.h"
const char *peer_inline_address() { return lyra_inline_identity; }
const int *peer_template_address() { return lyra_template_identity<int>(); }
IdentityFunction peer_function_address() { return &lyra_template_identity<int>; }
extern "C" LYRA_NOINLINE uint64_t *lyra_cpp_field_address(LyraFields *fields) { return &fields->tail; }
static volatile uint64_t ig_cpp_value;
extern "C" LYRA_NOINLINE void lyra_cpp_global_store(uint64_t value) { ig_cpp_value = value; }
extern "C" LYRA_NOINLINE uint64_t lyra_cpp_global_load(void) { return ig_cpp_value; }
extern "C" LYRA_NOINLINE volatile uint64_t *lyra_cpp_global_address(void) { return &ig_cpp_value; }
static const uint32_t array_cpp_values[8] = {
    0, 0xffffffffu, 0x01020304u, 0x89abcdefu,
    0x80000000u, 0x7fffffffu, 0x13579bdfu, 0x2468ace0u
};
extern "C" LYRA_NOINLINE uint32_t lyra_cpp_array_lookup(uint32_t index) {
    return __builtin_bswap32(array_cpp_values[index & 7u]);
}
extern "C" LYRA_NOINLINE uint32_t lyra_cpp_vm_probe(uint32_t value) {
    return (value ^ 0x5a5a5a5au) * 3u + 7u;
}
