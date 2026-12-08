// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#ifdef _WIN32
#define API __declspec(dllexport)
#else
#define API __attribute__((visibility("default")))
#endif
API int lyra_native_anchor(int value) { return value + 1; }
API int lyra_native_secret_4E21(int value) { return value * 3 + 7; }
