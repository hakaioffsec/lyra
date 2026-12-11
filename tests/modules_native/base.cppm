// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
module;
extern "C" int module_base_init_tick();
export module fixture_base;

export {
int module_base_value = module_base_init_tick();
inline int module_inline_storage = 17;
template <class T> struct ModuleStorage { static inline int value = 23; };
inline thread_local int module_tls_initializations = 0;
inline int module_tls_initialize() {
    ++module_tls_initializations;
    return 11;
}
inline thread_local int module_tls_value = module_tls_initialize();

extern "C" [[gnu::noinline]] unsigned module_base_selected(unsigned value) {
    return (value ^ 0x1357u) + 29u;
}
extern "C" int *module_base_inline_address() { return &module_inline_storage; }
extern "C" int *module_base_template_address() { return &ModuleStorage<int>::value; }
extern "C" int *module_base_tls_address() { return &module_tls_value; }
}
