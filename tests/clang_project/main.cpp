// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <cstdint>
#include <cstdio>
#include <cstring>
#include "include with spaces/fields.h"
static const char expected_canary[] = "LYRA_PRIVATE_NATIVE_CANARY_9F27";
extern "C" {
std::uint32_t lyra_c_algorithm(std::uint32_t);
const char *lyra_private_string();
const char *lyra_definition();
int lyra_revision();
int lyra_cpp_effects();
}
int main(int argc, char **) {
    int effects = lyra_cpp_effects();
    if (effects != 0) {
        std::fprintf(stderr, "C++ effects failed: %d\n", effects);
        return 1;
    }
    if (std::strcmp(lyra_private_string(), expected_canary) != 0
        || std::strcmp(lyra_definition(), "definition with spaces") != 0) {
        std::fputs("C string or compiler definition mismatch\n", stderr);
        return 1;
    }
    LyraFields fields{3, {11, 22, 33}, 44};
    auto *cell = lyra_c_field_address(&fields);
    auto *tail = lyra_cpp_field_address(&fields);
    if (cell != &fields.cells[1] || tail != &fields.tail || *cell != 22 || *tail != 44) {
        std::fputs("C/C++ field address mismatch\n", stderr);
        return 1;
    }
    lyra_c_global_store(91);
    lyra_cpp_global_store(73);
    auto *c_global = lyra_c_global_address();
    auto *cpp_global = lyra_cpp_global_address();
    if (!c_global || !cpp_global || lyra_c_global_load() != 91 || *c_global != 91
        || lyra_cpp_global_load() != 73 || *cpp_global != 73) return 2;
    *c_global = 109;
    *cpp_global = 127;
    if (lyra_c_global_load() != 109 || lyra_cpp_global_load() != 127
        || lyra_c_global_address() != c_global || lyra_cpp_global_address() != cpp_global) return 3;
    const uint32_t array_expected[8] = {
        0, 0xffffffffu, 0x04030201u, 0xefcdab89u,
        0x80u, 0xffffff7fu, 0xdf9b5713u, 0xe0ac6824u
    };
    for (uint32_t index = 0; index != 32; ++index) {
        if (lyra_c_array_lookup(index) != array_expected[index & 7u]
            || lyra_cpp_array_lookup(index) != array_expected[index & 7u]) return 4;
    }
    const uint32_t vm_inputs[] = {0, 11, 0xffffffffu};
    const uint32_t vm_expected[] = {0x0f0f0f15u, 0x0f0f0efau, 0xf0f0f0f6u};
    for (unsigned i = 0; i != 3; ++i) {
        if (lyra_c_vm_probe(vm_inputs[i]) != vm_expected[i]
            || lyra_cpp_vm_probe(vm_inputs[i]) != vm_expected[i]) return 5;
    }
    std::printf("clang native: %u revision=%d\n", lyra_c_algorithm(static_cast<unsigned>(argc)), lyra_revision());
    return 0;
}
