// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
module;
#include <typeinfo>
#if defined(_WIN32)
#define MODULE_IMPORT __declspec(dllimport)
#else
#define MODULE_IMPORT
#endif
extern "C" int module_sample_init_tick(int);
extern "C" MODULE_IMPORT int module_secret_value_7F23(int);
extern "C" MODULE_IMPORT void module_provider_anchor();
export module fixture_sample;
export import fixture_base;
export import :part;

export {
int module_sample_value = module_sample_init_tick(module_base_value);
struct ModuleRecord { long long whole; double fraction; int tag; };
struct ModuleError { int value; };
struct ModuleBase {
    virtual ~ModuleBase();
    virtual int value() const = 0;
};
struct ModuleDerived final : ModuleBase {
    ~ModuleDerived() override;
    int value() const override;
};
}

ModuleBase::~ModuleBase() = default;
ModuleDerived::~ModuleDerived() = default;
int ModuleDerived::value() const { return 67; }

export {

extern "C" [[gnu::noinline]] unsigned module_selected(unsigned value) {
    return ((value + 37u) ^ 0x5a5au) + 19u;
}
extern "C" [[gnu::noinline]] unsigned module_control(unsigned value) {
    return value + 83u;
}
extern "C" [[gnu::noinline]] int module_mapped_selected(int value) {
    module_provider_anchor();
    return module_secret_value_7F23(value) + 3;
}
extern "C" int *module_sample_inline_address() { return &module_inline_storage; }
extern "C" int *module_sample_template_address() { return &ModuleStorage<int>::value; }
extern "C" int *module_sample_tls_address() { return &module_tls_value; }
const std::type_info &module_type_identity() { return typeid(ModuleDerived); }
[[gnu::noinline]] ModuleRecord module_record(ModuleRecord value) {
    return {value.whole + 9, value.fraction * 2.0, value.tag ^ 0x35};
}
[[gnu::noinline]] void module_throw(int value, int *drops) {
    struct Guard {
        int *drops;
        ~Guard() { ++*drops; }
    } guard{drops};
    if (value > 0) throw ModuleError{value + 9};
}
}
