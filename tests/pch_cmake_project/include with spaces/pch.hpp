// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <atomic>
#include <cstdio>
#include <thread>
#include <typeinfo>

inline constexpr int pch_revision = 7;
inline int startup_count = 0;
inline int cleanup_count = 0;
inline std::atomic<int> tls_constructed{0};
inline std::atomic<int> tls_destroyed{0};

struct Startup {
    int value;
    Startup() : value(pch_revision + 100) { ++startup_count; }
};
inline Startup startup;

struct ThreadState {
    int value;
    ThreadState() : value(pch_revision + 3) { ++tls_constructed; }
    ~ThreadState() { ++tls_destroyed; }
};
inline thread_local ThreadState thread_state;

struct HeaderError {
    int value;
};

struct Guard {
    ~Guard() { ++cleanup_count; }
};

template <class T> struct Box {
    inline static T storage = 41;
    static T evaluate(T value) { return value * 2 + pch_revision; }
};

inline int &inline_identity() {
    static int value = 23;
    return value;
}

using IdentityFunction = int &(*)();
IdentityFunction peer_inline_function();
int *peer_inline_storage();
int *peer_template_storage();
const std::type_info *peer_type();
Startup *peer_startup();
ThreadState *peer_tls();
void peer_throw();
extern "C" unsigned pch_main_witness(unsigned value);
extern "C" unsigned pch_peer_witness(unsigned value);
