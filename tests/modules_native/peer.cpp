// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <typeinfo>
import fixture_sample;

int *peer_inline_address() { return &module_inline_storage; }
int *peer_template_address() { return &ModuleStorage<int>::value; }
int *peer_tls_address() { return &module_tls_value; }
const std::type_info &peer_type_identity() { return typeid(ModuleDerived); }
int peer_observe_storage() { return module_inline_storage + ModuleStorage<int>::value; }
