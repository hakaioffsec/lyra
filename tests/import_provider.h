// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <stdint.h>
#if defined(_WIN32)
# if defined(LYRA_PROVIDER)
#  define IMPORT_API __declspec(dllexport)
# else
#  define IMPORT_API __declspec(dllimport)
# endif
# define CONSUMER_API __declspec(dllexport)
#else
# define IMPORT_API __attribute__((visibility("default")))
# define CONSUMER_API __attribute__((visibility("default")))
#endif
#ifdef __cplusplus
extern "C" {
#endif
typedef struct ImportAggregate { uint64_t a, b, c, d, e; } ImportAggregate;
IMPORT_API void lyra_provider_anchor(int *notification);
IMPORT_API int lyra_secret_scalar_7C9A(int value);
IMPORT_API ImportAggregate lyra_secret_aggregate_7C9A(ImportAggregate value, uint64_t delta);
IMPORT_API int lyra_secret_error_7C9A(unsigned expected, unsigned replacement);
IMPORT_API int lyra_secret_throw_7C9A(int value);
#ifdef __cplusplus
}
#endif
