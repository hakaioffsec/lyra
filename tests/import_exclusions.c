// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "import_provider.h"
IMPORT_API int lyra_excluded_startup(int);
IMPORT_API __attribute__((pure)) int lyra_excluded_pure(int);
IMPORT_API __attribute__((const)) int lyra_excluded_const(int);
IMPORT_API int lyra_excluded_address(int);
extern __attribute__((weak)) int lyra_excluded_weak(int);
IMPORT_API extern int lyra_excluded_data;
static volatile int startup_value;
IMPORT_API int lyra_excluded_variadic(int, ...);
static void startup_callback(void) { startup_value = lyra_excluded_startup(7); }
#ifdef _WIN32
#pragma section(".CRT$XCU", read)
__declspec(allocate(".CRT$XCU")) void (*startup_entry)(void) = startup_callback;
#else
__attribute__((constructor)) static void startup_entry(void) { startup_callback(); }
#endif
CONSUMER_API int import_startup_probe(int value) { return lyra_excluded_startup(value); }
CONSUMER_API int import_pure_probe(int value) { return lyra_excluded_pure(value); }
CONSUMER_API int import_const_probe(int value) { return lyra_excluded_const(value); }
CONSUMER_API int (*import_address_probe(void))(int) { return lyra_excluded_address; }
CONSUMER_API int import_weak_probe(int value) {
    return lyra_excluded_weak ? lyra_excluded_weak(value) : -1;
}
CONSUMER_API int import_data_probe(void) { return lyra_excluded_data; }
CONSUMER_API void import_exclusion_anchor(void) { lyra_provider_anchor(0); }
int main(void) {
    import_exclusion_anchor();
    return startup_value != 8 || import_startup_probe(9) != 10 ||
        import_pure_probe(9) != 11 || import_const_probe(9) != 12 ||
        import_address_probe()(9) != 13 || import_data_probe() != 19;
}
CONSUMER_API int import_variadic_probe(int value) { return lyra_excluded_variadic(value, 23); }
