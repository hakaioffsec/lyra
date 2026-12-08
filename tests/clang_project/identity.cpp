// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "identity.h"
#include "include with spaces/fields.h"
const char *peer_inline_address() { return lyra_inline_identity; }
const int *peer_template_address() { return lyra_template_identity<int>(); }
IdentityFunction peer_function_address() { return &lyra_template_identity<int>; }
extern "C" LYRA_NOINLINE uint64_t *lyra_cpp_field_address(LyraFields *fields) { return &fields->tail; }
