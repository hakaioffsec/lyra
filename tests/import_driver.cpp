// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "import_provider.h"
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>
#include <errno.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif
using Scalar = int (*)(int);
using Aggregate = ImportAggregate (*)(ImportAggregate, uint64_t);
using Error = int (*)(unsigned, unsigned);
using Anchor = void (*)(int *);
#if defined(LYRA_GEP_OFFSET_PROBE) || defined(LYRA_INDIRECT_GLOBAL_PROBE)
static bool same_numeric_bits(double actual, double expected) {
    static_assert(sizeof(double) == sizeof(uint64_t));
    uint64_t actual_bits, expected_bits;
    std::memcpy(&actual_bits, &actual, sizeof(actual_bits));
    std::memcpy(&expected_bits, &expected, sizeof(expected_bits));
    return actual_bits == expected_bits;
}
#endif
#ifdef LYRA_GEP_OFFSET_PROBE
using Gep = unsigned *(*)(unsigned *, unsigned *, double *);
static int exercise_gep(Gep probe) {
    const struct { unsigned input, swapped; double numeric; } cases[] = {
        {0x11223344u, 0x44332211u, 143727010.0},
        {0, 0, 0.0},
        {0xffffffffu, 0xffffffffu, 2147483647.5},
    };
    for (const auto &test : cases) {
        unsigned values[2] = {test.input, 19}, swapped = 0;
        double numeric = -1.0;
        if (probe(values, &swapped, &numeric) != &values[1] ||
            swapped != test.swapped || !same_numeric_bits(numeric, test.numeric))
            return 27;
        *probe(values, &swapped, &numeric) = 41;
        if (values[0] != test.input || values[1] != 41 ||
            swapped != test.swapped || !same_numeric_bits(numeric, test.numeric))
            return 28;
    }
    return 0;
}
#endif
#ifdef LYRA_INDIRECT_GLOBAL_PROBE
using Global = unsigned *(*)(unsigned *, double *);
using GlobalIdentity = unsigned *(*)();
static int exercise_global(Global probe, GlobalIdentity identity) {
    unsigned *original = identity();
    if (!original || *original != 0x11223344u) return 30;
    const struct { unsigned input, swapped; double numeric; } cases[] = {
        {0x11223344u, 0x44332211u, 143727010.0},
        {0x12345678u, 0x78563412u, 152709948.0},
        {0, 0, 0.0},
        {0xffffffffu, 0xffffffffu, 2147483647.5},
    };
    for (const auto &test : cases) {
        *original = test.input;
        unsigned swapped = 0;
        double numeric = -1.0;
        if (identity() != original || probe(&swapped, &numeric) != original ||
            swapped != test.swapped || !same_numeric_bits(numeric, test.numeric))
            return 31;
    }
    *original = 0x11223344u;
    return 0;
}
#endif
#ifdef LYRA_ARRAY_ENCODING_PROBE
using Array = unsigned (*)(unsigned);
static int exercise_array(Array probe) {
    const unsigned expected[8] = {
        0x40302010u, 0x44332211u, 0x54433221u, 0x64534231u,
        0x74635241u, 0x84736251u, 0x94837261u, 0xa4938271u
    };
    for (unsigned index = 0; index < 32; ++index)
        if (probe(index) != expected[index & 7]) return 33;
    return 0;
}
#endif
#ifndef LYRA_DYNAMIC_DRIVER
extern "C" int import_scalar_probe(int);
extern "C" ImportAggregate import_aggregate_probe(ImportAggregate, uint64_t);
extern "C" int import_error_probe(unsigned, unsigned);
extern "C" int import_throw_probe(int);
extern "C" void import_anchor_probe(int *);
#ifdef LYRA_GEP_OFFSET_PROBE
extern "C" unsigned *import_gep_probe(unsigned *, unsigned *, double *);
#endif
#ifdef LYRA_INDIRECT_GLOBAL_PROBE
extern "C" unsigned *import_global_probe(unsigned *, double *);
extern "C" unsigned *import_global_identity();
#endif
#ifdef LYRA_ARRAY_ENCODING_PROBE
extern "C" unsigned import_array_probe(unsigned);
#endif
#endif
static void set_error(unsigned value) {
#ifdef _WIN32
    SetLastError(value);
#else
    errno = static_cast<int>(value);
#endif
}
static unsigned get_error() {
#ifdef _WIN32
    return GetLastError();
#else
    return static_cast<unsigned>(errno);
#endif
}
static int exercise(Scalar scalar, Aggregate aggregate, Error error, Scalar throwing) {
    if (scalar(11) != 40 || scalar(-9) != -20) return 11;
    ImportAggregate actual = aggregate({2, 3, 5, 7, 11}, 13);
    if (actual.a != 24 || actual.b != (7 ^ 13) || actual.c != uint64_t(5) - 13 ||
        actual.d != 39 || actual.e != 13) return 12;
    std::atomic<int> failed{0};
    std::atomic<unsigned> ready{0};
    std::atomic<bool> start{false};
    std::thread threads[4];
    for (unsigned index = 0; index < 4; ++index) {
        threads[index] = std::thread([=, &failed, &ready, &start] {
            ready.fetch_add(1, std::memory_order_release);
            while (!start.load(std::memory_order_acquire)) std::this_thread::yield();
            for (int i = 0; i < 32; ++i) {
                set_error(71 + index);
                if (!error(71 + index, 91 + index) || get_error() != 91 + index ||
                    scalar(i) != i * 3 + 7) failed.store(1);
            }
        });
    }
    while (ready.load(std::memory_order_acquire) != 4) std::this_thread::yield();
    start.store(true, std::memory_order_release);
    for (auto &thread : threads) thread.join();
    if (failed.load()) return 13;
    try { throwing(1234); return 14; }
    catch (int value) { if (value != 1234) return 15; }
    catch (...) { return 16; }
    return 0;
}
int main(int argc, char **argv) {
#ifdef LYRA_DYNAMIC_DRIVER
    if (argc != 2) return 20;
    int notification = 0;
    for (unsigned cycle = 0; cycle < 2; ++cycle) {
        notification = 0;
#ifdef _WIN32
        HMODULE module = LoadLibraryA(argv[1]);
        if (!module) return 21;
#define LOOKUP(name) reinterpret_cast<decltype(name)>(GetProcAddress(module, #name))
#else
        void *module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
        if (!module) { std::fprintf(stderr, "%s\n", dlerror()); return 21; }
#define LOOKUP(name) reinterpret_cast<decltype(name)>(dlsym(module, #name))
#endif
        Scalar import_scalar_probe = nullptr, import_throw_probe = nullptr;
        Aggregate import_aggregate_probe = nullptr;
        Error import_error_probe = nullptr;
        Anchor import_anchor_probe = nullptr;
        import_scalar_probe = LOOKUP(import_scalar_probe);
        import_throw_probe = LOOKUP(import_throw_probe);
        import_aggregate_probe = LOOKUP(import_aggregate_probe);
        import_error_probe = LOOKUP(import_error_probe);
        import_anchor_probe = LOOKUP(import_anchor_probe);
        if (!import_scalar_probe || !import_throw_probe || !import_aggregate_probe ||
            !import_error_probe || !import_anchor_probe) return 22;
        import_anchor_probe(&notification);
        int result = exercise(import_scalar_probe, import_aggregate_probe, import_error_probe, import_throw_probe);
#ifdef LYRA_GEP_OFFSET_PROBE
        Gep import_gep_probe = nullptr;
        import_gep_probe = LOOKUP(import_gep_probe);
        if (!import_gep_probe) return 29;
        if (!result) result = exercise_gep(import_gep_probe);
#endif
#ifdef LYRA_INDIRECT_GLOBAL_PROBE
        Global import_global_probe = nullptr;
        GlobalIdentity import_global_identity = nullptr;
        import_global_probe = LOOKUP(import_global_probe);
        import_global_identity = LOOKUP(import_global_identity);
        if (!import_global_probe || !import_global_identity) return 32;
        if (!result) result = exercise_global(import_global_probe, import_global_identity);
#endif
#ifdef LYRA_ARRAY_ENCODING_PROBE
        Array import_array_probe = nullptr;
        import_array_probe = LOOKUP(import_array_probe);
        if (!import_array_probe) return 34;
        if (!result) result = exercise_array(import_array_probe);
#endif
#ifdef _WIN32
        if (!FreeLibrary(module)) return 23;
#else
        if (dlclose(module)) return 23;
#endif
        if (notification != 0x51) return 24;
        if (result) return result;
    }
    return 0;
#else
    import_anchor_probe(nullptr);
#ifdef LYRA_GEP_OFFSET_PROBE
    if (int result = exercise_gep(import_gep_probe)) return result;
#endif
#ifdef LYRA_INDIRECT_GLOBAL_PROBE
    if (int result = exercise_global(import_global_probe, import_global_identity)) return result;
#endif
#ifdef LYRA_ARRAY_ENCODING_PROBE
    if (int result = exercise_array(import_array_probe)) return result;
#endif
    if (argc == 2 && std::strcmp(argv[1], "cost") == 0) {
        constexpr int calls = 2000;
        int checksum = 0;
        auto cold_start = std::chrono::steady_clock::now();
        int first = import_scalar_probe(11);
        auto cold_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - cold_start).count();
        if (first != 40) return 26;
        auto start = std::chrono::steady_clock::now();
        for (int i = 0; i < calls; ++i) checksum += import_scalar_probe(i);
        auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - start).count();
        if (checksum != 6011000) return 25;
        std::printf("{\"calls\":%d,\"cold_nanoseconds\":%lld,\"nanoseconds\":%lld,\"checksum\":%d}\n",
                    calls, static_cast<long long>(cold_ns), static_cast<long long>(ns), checksum);
        return 0;
    }
    return exercise(import_scalar_probe, import_aggregate_probe, import_error_probe, import_throw_probe);
#endif
}
