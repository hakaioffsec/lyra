// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <stdio.h>
#ifdef _WIN32
#define API __declspec(dllimport)
#else
#define API
#endif
API int lyra_native_anchor(int);
API int lyra_native_secret_4E21(int);
int main(int argc, char **argv) {
    (void)argv;
    if (lyra_native_anchor(argc) != 2 || lyra_native_secret_4E21(argc) != 10) return 1;
    puts("clang mapped import: 10");
    return 0;
}
