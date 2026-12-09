// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "pch.hpp"

extern "C" __attribute__((noinline)) unsigned pch_main_witness(unsigned value) {
    return ((value + 17u) ^ 85u) + pch_revision;
}

int main() {
    if (peer_inline_function() != &inline_identity ||
        peer_inline_storage() != &inline_identity() ||
        peer_template_storage() != &Box<int>::storage ||
        peer_type() != &typeid(HeaderError) || peer_startup() != &startup)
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
    } catch (const HeaderError &error) {
        caught = error.value;
    }

    ThreadState *main_tls = &thread_state;
    if (peer_tls() != main_tls)
        return 4;
    const int tls_before = thread_state.value;
    peer_tls()->value += 5;
    int worker_value = 0;
    bool worker_identity = false;
    std::thread worker([&] {
        worker_identity = peer_tls() == &thread_state && &thread_state != main_tls &&
                          thread_state.value == pch_revision + 3;
        peer_tls()->value += 2;
        worker_value = thread_state.value;
    });
    worker.join();
    if (!worker_identity || startup_count != 1 || cleanup_count != 2 ||
        tls_constructed.load() != 2 || tls_destroyed.load() != 1)
        return 5;

    volatile unsigned input = 9;
    const unsigned witness = pch_main_witness(input) + pch_peer_witness(input);
    std::printf("PCH cmake: revision=%d identity=ok caught=%d cleanup=%d ctor=%d/%d "
                "tls=%d,%d,%d/%d/%d witness=%u template=%d\n",
                pch_revision, caught, cleanup_count, startup.value, startup_count,
                tls_before, thread_state.value, worker_value, tls_constructed.load(),
                tls_destroyed.load(), witness, Box<int>::evaluate(4));
    return 0;
}
