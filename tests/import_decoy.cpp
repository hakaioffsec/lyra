// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#define LYRA_PROVIDER
#include "import_provider.h"
extern "C" IMPORT_API int lyra_secret_scalar_7C9A(int value) { return value * 3 + 7; }
extern "C" IMPORT_API int lyra_decoy_anchor() { return 1; }
