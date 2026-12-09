// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <atomic>
#include <cstdio>
#include <thread>
#include <typeinfo>
import sample;
import base;
#include "peer.hpp"

extern "C" __attribute__((noinline)) unsigned module_main_witness(unsigned value) {
    return ((value + 13u) ^ 37u) + module_revision;
}

int main() {
    if (peer_inline_function() != &inline_identity ||
        peer_inline_storage() != &inline_identity() ||
        peer_template_storage() != &Box<int>::storage ||
        peer_type() != &typeid(ModuleError) || peer_base_startup() != &base_startup ||
        peer_sample_startup() != &sample_startup)
        return 1;
    *peer_inline_storage() += 4;
    *peer_template_storage() += 2;
    if (inline_identity() != 27 || Box<int>::storage != 43)
        return 2;

    int caught = 0;
    try {
        Guard outer;
        peer_throw();
        return 3;
    } catch (const ModuleError &error) {
        caught = error.value;
    }
    Derived *derived = dynamic_cast<Derived *>(peer_polymorphic());
    if (!derived || derived->value != module_revision + 9 ||
        typeid(*peer_polymorphic()) != typeid(Derived))
        return 4;
    Payload payload = peer_payload(Payload{4, 2.0, 0x100000000ULL});
    if (payload.integer != module_revision + 4 || payload.real != 2.5 ||
        payload.wide != 0x100000009ULL)
        return 5;

    ThreadState *main_tls = &thread_state;
    if (peer_tls() != main_tls)
        return 6;
    const int tls_before = thread_state.value;
    peer_tls()->value += 5;
    int worker_value = 0;
    bool worker_identity = false;
    std::thread worker([&] {
        worker_identity = peer_tls() == &thread_state && &thread_state != main_tls &&
                          thread_state.value == module_revision + 3;
        peer_tls()->value += 2;
        worker_value = thread_state.value;
    });
    worker.join();
    if (!worker_identity || base_initializations != 1 || sample_initializations != 1 ||
        cleanup_count != 2 || tls_constructed.load() != 2 || tls_destroyed.load() != 1)
        return 7;

    volatile unsigned input = 9;
    const unsigned witness = module_base_witness(input) + module_part_witness(input) +
                             module_sample_witness(input) + module_main_witness(input) +
                             module_peer_witness(input);
    std::printf("Modules cmake: revision=%d identity=ok caught=%d cleanup=%d "
                "ctor=%d/%d,%d/%d tls=%d,%d,%d/%d/%d witness=%u template=%d "
                "partition=%d abi=%d,%.1f,%llu rtti=ok\n",
                module_revision, caught, cleanup_count, base_startup.value, base_initializations,
                sample_startup.value, sample_initializations, tls_before, thread_state.value,
                worker_value, tls_constructed.load(), tls_destroyed.load(), witness,
                Box<int>::evaluate(4), partition_value(3), payload.integer, payload.real, payload.wide);
    return 0;
}
