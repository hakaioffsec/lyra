// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef LYRA_PCH_C_DECLARATIONS_H
#define LYRA_PCH_C_DECLARATIONS_H
#include "nested values.h"
#ifndef PCH_BIAS
#error PCH_BIAS must come from the compiler command
#endif
typedef unsigned int PchWord;
typedef struct PchRecord {
    PchWord value;
    PchWord revision;
} PchRecord;
#endif
