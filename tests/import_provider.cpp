// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#define LYRA_PROVIDER
#include "import_provider.h"
#include <errno.h>
#include <stdarg.h>
#ifdef _WIN32
#include <windows.h>
#endif
static int *notification;
extern "C" IMPORT_API void lyra_provider_anchor(int *value) {
    if (value) notification = value;
}
#ifndef LYRA_OMIT_SCALAR
extern "C" IMPORT_API int lyra_secret_scalar_7C9A(int value) { return value * 3 + 7; }
#endif
extern "C" IMPORT_API ImportAggregate lyra_secret_aggregate_7C9A(ImportAggregate v, uint64_t delta) {
    return ImportAggregate{v.e + delta, v.d ^ delta, v.c - delta, v.b * delta, v.a + v.e};
}
extern "C" IMPORT_API int lyra_secret_error_7C9A(unsigned expected, unsigned replacement) {
#ifdef _WIN32
    unsigned observed = GetLastError();
    SetLastError(replacement);
#else
    unsigned observed = static_cast<unsigned>(errno);
    errno = static_cast<int>(replacement);
#endif
    return observed == expected;
}
extern "C" IMPORT_API int lyra_secret_throw_7C9A(int value) { throw value; }
extern "C" {
IMPORT_API int lyra_excluded_startup(int x) { return x + 1; }
IMPORT_API int lyra_excluded_pure(int x) { return x + 2; }
IMPORT_API int lyra_excluded_const(int x) { return x + 3; }
IMPORT_API int lyra_excluded_address(int x) { return x + 4; }
IMPORT_API int lyra_excluded_weak(int x) { return x + 5; }
IMPORT_API int lyra_excluded_data = 19;
IMPORT_API int lyra_excluded_variadic(int x, ...) {
    va_list args;
    va_start(args, x);
    int value = va_arg(args, int);
    va_end(args);
    return x + value;
}
}
#ifdef LYRA_WRONG_PROVIDER
#ifdef _WIN32
extern "C" __declspec(dllimport) int lyra_decoy_anchor();
#else
extern "C" int lyra_decoy_anchor();
#endif
extern "C" IMPORT_API int lyra_keep_decoy() { return lyra_decoy_anchor(); }
#endif
#ifdef _WIN32
extern "C" BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_DETACH && notification) *notification = 0x51;
    return TRUE;
}
#else
__attribute__((destructor)) static void notify_unload() {
    if (notification) *notification = 0x51;
}
#endif
