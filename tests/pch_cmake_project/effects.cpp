// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "pch.hpp"

IdentityFunction peer_inline_function() { return &inline_identity; }
int *peer_inline_storage() { return &inline_identity(); }
int *peer_template_storage() { return &Box<int>::storage; }
const std::type_info *peer_type() { return &typeid(HeaderError); }
Startup *peer_startup() { return &startup; }
ThreadState *peer_tls() { return &thread_state; }

void peer_throw() {
    Guard inner;
    throw HeaderError{pch_revision + 5};
}

extern "C" __attribute__((noinline)) unsigned pch_peer_witness(unsigned value) {
    return ((value ^ 53u) + 29u) + pch_revision;
}
