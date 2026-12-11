// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <cstdio>
#include <thread>
#include <typeinfo>
import fixture_sample;

static int base_initializations = 0;
static int sample_initializations = 0;
extern "C" int module_base_init_tick() { ++base_initializations; return 41; }
extern "C" int module_sample_init_tick(int base) { ++sample_initializations; return base + 1; }
int *peer_inline_address();
int *peer_template_address();
int *peer_tls_address();
const std::type_info &peer_type_identity();
int peer_observe_storage();

extern "C" [[gnu::noinline]] unsigned module_consumer_selected(unsigned value) {
    return (value ^ 0x2468u) + 31u;
}

static bool tls_identity() {
    return &module_tls_value == module_base_tls_address()
        && &module_tls_value == module_sample_tls_address()
        && &module_tls_value == peer_tls_address();
}

int main() {
    if (base_initializations != 1 || sample_initializations != 1
        || module_base_value != 41 || module_sample_value != 42
        || module_partition_base() != 41) return 10;
    if (&module_inline_storage != module_base_inline_address()
        || &module_inline_storage != module_sample_inline_address()
        || &module_inline_storage != peer_inline_address()
        || &ModuleStorage<int>::value != module_base_template_address()
        || &ModuleStorage<int>::value != module_sample_template_address()
        || &ModuleStorage<int>::value != peer_template_address()) return 11;
    if (module_inline_storage != 17 || ModuleStorage<int>::value != 23) return 12;
    module_inline_storage = 31;
    ModuleStorage<int>::value = 47;
    if (peer_observe_storage() != 78) return 13;
    const ModuleRecord record = module_record({0x100000003LL, 1.25, 7});
    if (record.whole != 0x10000000cLL || record.fraction != 2.5 || record.tag != 50) return 14;
    ModuleDerived derived;
    ModuleBase *base = &derived;
    if (dynamic_cast<ModuleDerived *>(base) != &derived || base->value() != 67
        || &typeid(*base) != &module_type_identity()
        || &typeid(*base) != &peer_type_identity()) return 15;
    int drops = 0;
    int caught = 0;
    try {
        module_throw(7, &drops);
    } catch (const ModuleError &error) {
        caught = error.value;
    } catch (...) {
        return 16;
    }
    if (caught != 16 || drops != 1) return 17;
    module_throw(0, &drops);
    if (drops != 2) return 18;
    if (!tls_identity() || module_tls_value != 11 || module_tls_initializations != 1) return 19;
    module_tls_value = 71;
    bool fresh[2] = {false, false};
    std::thread first([&] {
        fresh[0] = tls_identity() && module_tls_value == 11 && module_tls_initializations == 1;
        module_tls_value = 101;
        fresh[0] = fresh[0] && *peer_tls_address() == 101;
    });
    std::thread second([&] {
        fresh[1] = tls_identity() && module_tls_value == 11 && module_tls_initializations == 1;
        module_tls_value = 202;
        fresh[1] = fresh[1] && *peer_tls_address() == 202;
    });
    first.join();
    second.join();
    if (!fresh[0] || !fresh[1] || module_tls_value != 71 || module_tls_initializations != 1) return 20;
    // Expected values are independent literals, not a comparison against another build.
    if (module_base_selected(7) != 4973 || module_partition_selected(7) != 26
        || module_selected(7) != 23177 || module_consumer_selected(7) != 9358
        || module_control(7) != 90 || module_mapped_selected(7) != 73) return 21;
    if (base_initializations != 1 || sample_initializations != 1) return 22;
    std::puts("modules: base=41 sample=42 init=1/1 identity=78 abi=ok rtti=67 eh=16 drops=2 tls=71/101/202 arithmetic=4973/26/23177/9358 mapped=73");
}
