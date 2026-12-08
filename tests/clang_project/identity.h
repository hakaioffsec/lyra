// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef LYRA_NATIVE_IDENTITY_H
#define LYRA_NATIVE_IDENTITY_H
#ifdef _MSC_VER
#define LYRA_NOINLINE __declspec(noinline)
#else
#define LYRA_NOINLINE __attribute__((noinline))
#endif
inline const char lyra_inline_identity[] = "LYRA_INLINE_IDENTITY_8B31";
template<class T> LYRA_NOINLINE const T *lyra_template_identity() {
    static const T value = 31;
    return &value;
}
using IdentityFunction = const int *(*)();
const char *peer_inline_address();
const int *peer_template_address();
IdentityFunction peer_function_address();
#endif
