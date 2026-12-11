// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
// Include after the explicit module imports in each consumer.
IdentityFunction peer_inline_function();
int *peer_inline_storage();
int *peer_template_storage();
const std::type_info *peer_type();
BaseStartup *peer_base_startup();
SampleStartup *peer_sample_startup();
ThreadState *peer_tls();
Polymorphic *peer_polymorphic();
Payload peer_payload(Payload value);
void peer_throw();
extern "C" unsigned module_peer_witness(unsigned value);
