// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

extern int32_t *const global_originals[4];
int32_t global_external_value = 71;
int32_t *global_identity(void);
int32_t *global_timed(void);
int32_t global_read(void);
void global_write(int32_t);
int32_t global_effects(void);
int32_t *global_field(void);
int32_t *global_gep(void);
int32_t *global_select(bool);
bool global_compare(void *);
int32_t global_call(int32_t);
int32_t global_cfg(int32_t);
int32_t global_vm_candidate(int32_t);
int32_t global_startup_read(void);
int32_t global_sensitive(void);
int32_t global_sensitive_read(void);
int32_t *global_tls(void);
int32_t global_weak(void);
int32_t global_external(void);

static uint32_t callback_calls;
static int32_t *callback_expected;
int32_t global_callback(int32_t *element, int32_t bias) {
    ++callback_calls;
    if (element != callback_expected)
        return INT32_MIN;
    return *element + bias;
}

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "global oracle failed at line %d: %s\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static int run_checks(void) {
    int32_t *scalar = global_originals[0], *array = global_originals[1];
    CHECK(global_identity() == scalar && global_timed() == scalar);
    CHECK(global_read() == 20 && *scalar == 20);
    *global_identity() = -12345;
    CHECK(global_read() == -12345 && *scalar == -12345);
    global_write(31);
    CHECK(global_read() == 31 && *scalar == 31 && *global_timed() == 31);
    CHECK(global_field() == &array[2] && global_gep() == &array[3]);
    *global_field() = 47;
    CHECK(array[0] == 10 && array[1] == 20 && array[2] == 47 && array[3] == 40);
    CHECK(global_select(true) == scalar && global_select(false) == global_originals[2]);
    CHECK(global_compare(scalar) && !global_compare(array) && !global_compare(NULL));
    /* Repeated calls detect missing volatile/atomic effects and lost updates. */
    CHECK(global_effects() == 41); /* 14 + 11 + 16 */
    CHECK(*global_originals[2] == 14 && *global_originals[3] == 16);
    CHECK(global_effects() == 58); /* 21 + 16 + 21 */
    CHECK(*global_originals[2] == 21 && *global_originals[3] == 21);
    callback_expected = scalar;
    CHECK(global_call(7) == 38);
    callback_expected = &array[3];
    CHECK(global_cfg(-128) == 51 && global_cfg(1) == 63 && callback_calls == 3);
    CHECK(global_vm_candidate(5) == (42 ^ 19) + 5);
    CHECK(global_vm_candidate(-37) == 24);
    CHECK(global_startup_read() == 17);
    CHECK(global_sensitive() == 13 && global_sensitive_read() == 13);
    int32_t *tls = global_tls();
    CHECK(*tls == 5);
    *tls = 53;
    CHECK(global_tls() == tls && *global_tls() == 53);
    CHECK(global_weak() == 9 && global_external() == 71);
    global_external_value = 73;
    CHECK(global_external() == 73);
    puts("Indirect globals ok");
    return 0;
}

static int run_cost(void) {
    const uint32_t calls = 1000000;
    uint64_t checksum = 0;
    clock_t start = clock();
    CHECK(start != (clock_t)-1);
    for (uint32_t i = 0; i < calls; ++i)
        checksum += (uint32_t)*(volatile int32_t *)global_timed();
    clock_t end = clock();
    CHECK(end != (clock_t)-1 && end >= start);
    CHECK(checksum == UINT64_C(20000000));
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
    fputs("usage: indirect_global_driver [cost]\n", stderr);
    return 2;
}
