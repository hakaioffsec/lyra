// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <typeinfo>
import base;
import sample;
#include "peer.hpp"

IdentityFunction peer_inline_function() { return &inline_identity; }
int *peer_inline_storage() { return &inline_identity(); }
int *peer_template_storage() { return &Box<int>::storage; }
const std::type_info *peer_type() { return &typeid(ModuleError); }
BaseStartup *peer_base_startup() { return &base_startup; }
SampleStartup *peer_sample_startup() { return &sample_startup; }
ThreadState *peer_tls() { return &thread_state; }
Polymorphic *peer_polymorphic() { static Derived value; return &value; }
Payload peer_payload(Payload value) {
    value.integer += module_revision;
    value.real += 0.5;
    value.wide += 9;
    return value;
}
void peer_throw() {
    Guard inner;
    throw ModuleError{module_revision + 5};
}
extern "C" __attribute__((noinline)) unsigned module_peer_witness(unsigned value) {
    return ((value + 23u) ^ 65u) + module_revision;
}
