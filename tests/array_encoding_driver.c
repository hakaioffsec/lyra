// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdatomic.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

uint8_t array_timed(uint64_t);
uint16_t array_read16(uint64_t);
uint32_t array_read32(uint64_t);
uint64_t array_read64(uint64_t);
uint16_t array_half(uint64_t);
uint32_t array_word(uint64_t);
uint64_t array_long(uint64_t);
uint32_t array_nested_read(uint64_t, uint64_t);
uint32_t array_rust_read(uint64_t);
uint32_t array_none(void);
void array_copy_full(void *);
void array_copy_partial(void *);
void array_copy_tail(void *);
void array_copy_inline(void *);
int32_t array_cfg(int32_t);
int32_t array_vm_candidate(int32_t);
int32_t array_unknown_read(void);
const int32_t *array_escape_read(void);
int32_t array_volatile_read(void);
int32_t array_atomic_read(void);
int32_t array_startup_read(void);
int32_t array_tls_read(void);
int32_t array_sensitive_read(void);
int32_t array_select_read(bool);
int32_t array_range_read(void);
void array_badcopy_read(void *, uint64_t);
int32_t array_escape_value(void);
int32_t array_string_read(void);
int32_t array_control_flow(int32_t);
int32_t array_startup_sink;

static unsigned callback_calls;
int32_t array_callback(int32_t value, int32_t bias) {
    ++callback_calls;
    return value + bias;
}
int32_t array_unknown_callback(const int32_t *values) {
    return values[0] + values[3];
}

int32_t array_string_callback(const char *value) {
    return strcmp(value, "Array string composition") == 0;
}
#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "array oracle failed at line %d: %s\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

struct ThreadState { unsigned failed; };
static atomic_uint readers_ready;
static atomic_bool readers_start;

#ifdef _WIN32
static DWORD WINAPI concurrent_reader(void *argument) {
#else
static void *concurrent_reader(void *argument) {
#endif
    struct ThreadState *state = argument;
    static const unsigned char bytes[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!?";
    static const unsigned char copies[] = "Copy payload: readonly source never becomes a plaintext cache!!$";
    static const unsigned char rust[] = "RustByteBacked!?";
    unsigned char destination[80];
    atomic_fetch_add_explicit(&readers_ready, 1, memory_order_release);
    while (!atomic_load_explicit(&readers_start, memory_order_acquire)) {}
    for (unsigned round = 0; round < 256; ++round) {
        for (unsigned i = 0; i < 64; ++i)
            if (array_timed(i) != bytes[i]) state->failed = 1;
        memset(destination, 0xa5, sizeof(destination));
        array_copy_full(destination + 1);
        if (memcmp(destination + 1, copies, 64) || destination[0] != 0xa5 ||
            destination[65] != 0xa5) state->failed = 1;
        memset(destination, 0xa5, sizeof(destination));
        array_copy_partial(destination + 3);
        if (memcmp(destination + 3, copies + 3, 13) || destination[2] != 0xa5 ||
            destination[16] != 0xa5) state->failed = 1;
        memset(destination, 0xa5, sizeof(destination));
        array_copy_tail(destination + 1);
        if (memcmp(destination + 1, copies + 1, 63) || destination[0] != 0xa5 ||
            destination[64] != 0xa5) state->failed = 1;
        memset(destination, 0xa5, sizeof(destination));
        array_copy_inline(destination + 5);
        if (memcmp(destination + 5, rust + 2, 9) || destination[4] != 0xa5 ||
            destination[14] != 0xa5) state->failed = 1;
    }
    return 0;
}

static int run_concurrent(void) {
    struct ThreadState states[4] = {{0}};
#ifdef _WIN32
    HANDLE threads[4];
    for (unsigned i = 0; i < 4; ++i) {
        threads[i] = CreateThread(NULL, 0, concurrent_reader, &states[i], 0, NULL);
        CHECK(threads[i] != NULL);
    }
    while (atomic_load_explicit(&readers_ready, memory_order_acquire) != 4) {}
    atomic_store_explicit(&readers_start, true, memory_order_release);
    for (unsigned i = 0; i < 4; ++i) {
        CHECK(WaitForSingleObject(threads[i], INFINITE) == WAIT_OBJECT_0);
        CHECK(CloseHandle(threads[i]));
        CHECK(!states[i].failed);
    }
#else
    pthread_t threads[4];
    for (unsigned i = 0; i < 4; ++i)
        CHECK(pthread_create(&threads[i], NULL, concurrent_reader, &states[i]) == 0);
    while (atomic_load_explicit(&readers_ready, memory_order_acquire) != 4) {}
    atomic_store_explicit(&readers_start, true, memory_order_release);
    for (unsigned i = 0; i < 4; ++i) {
        CHECK(pthread_join(threads[i], NULL) == 0);
        CHECK(!states[i].failed);
    }
#endif
    return 0;
}

static int run_checks(void) {
    static const unsigned char bytes[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!?";
    static const unsigned char copies[] = "Copy payload: readonly source never becomes a plaintext cache!!$";
    static const unsigned char rust[] = "RustByteBacked!?";
    static const uint32_t nested[2][2] = {{11, 13}, {17, 19}};
    CHECK(sizeof(bytes) == 65 && sizeof(copies) == 65 && sizeof(rust) == 17);
    for (unsigned repeat = 0; repeat < 3; ++repeat) {
        for (unsigned i = 0; i < 64; ++i) {
            CHECK(array_timed(i) == bytes[i]);
            if (i + 2 <= 64) {
                uint16_t expected;
                memcpy(&expected, bytes + i, sizeof(expected));
                CHECK(array_read16(i) == expected);
            }
            if (i + 4 <= 64) {
                uint32_t expected;
                memcpy(&expected, bytes + i, sizeof(expected));
                CHECK(array_read32(i) == expected);
            }
            if (i + 8 <= 64) {
                uint64_t expected;
                memcpy(&expected, bytes + i, sizeof(expected));
                CHECK(array_read64(i) == expected);
            }
        }
        for (unsigned i = 0; i < 4; ++i) {
            CHECK(array_half(i) == 258 + 514 * i);
            CHECK(array_word(i) == 10 * (i + 1));
            CHECK(array_long(i) == UINT64_C(4294967297) * (i + 1));
            CHECK(array_nested_read(i / 2, i % 2) == nested[i / 2][i % 2]);
        }
        for (unsigned i = 0; i <= 12; ++i) {
            uint32_t expected;
            memcpy(&expected, rust + i, sizeof(expected));
            CHECK(array_rust_read(i) == expected);
        }
        CHECK(array_none() == 79);
        // Guard bytes and an unaligned destination expose overwrite and tail bugs.
        unsigned char destination[80];
        memset(destination, 0xa5, sizeof(destination));
        array_copy_full(destination + 1);
        CHECK(!memcmp(destination + 1, copies, 64));
        CHECK(destination[0] == 0xa5 && destination[65] == 0xa5);
        memset(destination, 0xa5, sizeof(destination));
        array_copy_partial(destination + 3);
        CHECK(!memcmp(destination + 3, copies + 3, 13));
        CHECK(destination[2] == 0xa5 && destination[16] == 0xa5);
        memset(destination, 0xa5, sizeof(destination));
        array_copy_tail(destination + 1);
        CHECK(!memcmp(destination + 1, copies + 1, 63));
        CHECK(destination[0] == 0xa5 && destination[64] == 0xa5);
        memset(destination, 0xa5, sizeof(destination));
        array_copy_inline(destination + 5);
        CHECK(!memcmp(destination + 5, rust + 2, 9));
        CHECK(destination[4] == 0xa5 && destination[14] == 0xa5);
    }
    CHECK(array_cfg(0) == 40);
    CHECK(array_control_flow(-128) == 51 && array_control_flow(1) == 63 && callback_calls == 2);
    CHECK(array_string_read() == 1);
    CHECK(array_vm_candidate(5) == (42 ^ 19) + 5 && array_vm_candidate(-37) == 24);
    CHECK(array_unknown_read() == 311);
    const int32_t *escaped = array_escape_read();
    CHECK(escaped == array_escape_read() && escaped[0] == 113 && escaped[3] == 137);
    CHECK(array_escape_value() == 113);
    CHECK(array_volatile_read() == 139 && array_atomic_read() == 163);
    CHECK(array_startup_sink == 181 && array_startup_read() == 181);
    CHECK(array_tls_read() == 199 && array_sensitive_read() == 229);
    CHECK(array_select_read(true) == 251 && array_select_read(false) == 257);
    CHECK(array_range_read() == 271);
    int32_t badcopy[4] = {0};
    array_badcopy_read(badcopy, sizeof(badcopy));
    CHECK(badcopy[0] == 293 && badcopy[1] == 307 && badcopy[2] == 311 && badcopy[3] == 313);
    CHECK(run_concurrent() == 0);
    puts("Array encoding ok");
    return 0;
}

static int run_cost(void) {
    const uint32_t calls = 1000000;
    uint64_t checksum = 0;
    clock_t start = clock();
    CHECK(start != (clock_t)-1);
    for (uint32_t i = 0; i < calls; ++i)
        checksum += array_timed(i & 63);
    clock_t end = clock();
    CHECK(end != (clock_t)-1 && end >= start);
    CHECK(checksum == UINT64_C(85671875));
    printf("{\"calls\":%" PRIu32 ",\"ticks\":%.0f,"
           "\"clocks_per_second\":%.0f,\"checksum\":%" PRIu64 "}\n",
           calls, (double)end - (double)start, (double)CLOCKS_PER_SEC, checksum);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 1)
        return run_checks();
    if (argc == 2 && strcmp(argv[1], "cost") == 0)
        return run_cost();
    fputs("usage: array_encoding_driver [cost]\n", stderr);
    return 2;
}
