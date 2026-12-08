// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <cstdint>
#include <cstdio>
#include <cstring>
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
    std::printf("clang native: %u revision=%d\n", lyra_c_algorithm(static_cast<unsigned>(argc)), lyra_revision());
    return 0;
}
