// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

struct padded {
    uint8_t tag;
    int32_t value;
    uint8_t middle;
    int16_t nested[2][3];
};
#pragma pack(push, 1)
struct packed {
    uint8_t tag;
    int32_t value;
    int16_t tail;
};
#pragma pack(pop)

_Static_assert(offsetof(struct padded, value) == 4, "native padded ABI");
_Static_assert(offsetof(struct padded, nested) == 10, "native nested ABI");
_Static_assert(offsetof(struct packed, value) == 1, "native packed ABI");

void *gep_padded(void *);
void *gep_packed(void *);
void *gep_nested(void *);
void *gep_negative(void *);
void *gep_onepast(void *);
void *gep_wide_index(void *);
int32_t gep_effects(int32_t *);
int32_t gep_timed(int32_t *);
int32_t gep_cfg(int32_t *, int32_t);
int32_t gep_vm_candidate(int32_t *, int32_t);
void *gep_dynamic(void *, int64_t);
void *gep_vector(void *);
void *gep_zero(void *);
void *gep_weak(void *);

static uint32_t callback_calls;
static int32_t *callback_expected;

int32_t gep_callback(int32_t *element, int32_t bias) {
    ++callback_calls;
    if (element != callback_expected)
        return INT32_MIN;
    return *element + bias;
}

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "GEP oracle failed at line %d: %s\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static int run_checks(void) {
    struct padded value = {9, 1234567, 17, {{11, 12, 13}, {21, 22, 23}}};
    struct packed packed = {7, -7654321, 31};
    int32_t array[4] = {10, 20, 30, 40};
    CHECK(gep_padded(&value) == &value.value);
    CHECK(gep_packed(&packed) == (unsigned char *)&packed + 1);
    CHECK(gep_nested(&value) == &value.nested[1][2]);
    CHECK(gep_negative(&array[2]) == &array[0]);
    CHECK(gep_onepast(array) == array + 4);
    CHECK(gep_wide_index(array) == &array[3]);
    CHECK(gep_dynamic(array, 3) == &array[3]);
    CHECK(gep_dynamic(&array[2], -2) == &array[0]);
    CHECK(gep_vector(array) == &array[3]);
    CHECK(gep_zero(array) == array);
    CHECK(gep_weak(array) == &array[1]);

    /* Writes through returned pointers must retain aliasing and provenance. */
    *(int32_t *)gep_padded(&value) = -12345;
    *(int16_t *)gep_nested(&value) = -123;
    CHECK(value.value == -12345 && value.nested[1][2] == -123);
    int32_t packed_value = 0;
    memcpy(&packed_value, gep_packed(&packed), sizeof(packed_value));
    CHECK(packed_value == -7654321);
    packed_value = 8765432;
    memcpy(gep_packed(&packed), &packed_value, sizeof(packed_value));
    CHECK(packed.value == 8765432 && packed.tag == 7 && packed.tail == 31);

    /* Two calls distinguish volatile/atomic read-modify-write from a constant
       result or a lost update. Sentinels guard neighboring slots. */
    CHECK(gep_effects(array) == 92);  /* 27 + 30 + 35 */
    CHECK(array[0] == 10 && array[1] == 27 && array[2] == 35 && array[3] == 40);
    CHECK(gep_effects(array) == 109); /* 34 + 35 + 40 */
    CHECK(array[0] == 10 && array[1] == 34 && array[2] == 40 && array[3] == 40);
    CHECK(gep_timed(array) == 34);
    callback_expected = &array[3];
    CHECK(gep_cfg(array, -128) == 51);
    CHECK(gep_cfg(array, 1) == 63);
    CHECK(callback_calls == 2);
    CHECK(gep_vm_candidate(array, 5) == 82);
    CHECK(gep_vm_candidate(array, -37) == 40);
    puts("GEP offsets ok");
    return 0;
}

static int run_cost(void) {
    const uint32_t calls = 1000000;
    int32_t array[4] = {10, 20, 30, 40};
    uint64_t checksum = 0;
    clock_t start = clock();
    CHECK(start != (clock_t)-1);
    for (uint32_t i = 0; i < calls; ++i)
        checksum += (uint32_t)gep_timed(array);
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
    fputs("usage: gep_offset_driver [cost]\n", stderr);
    return 2;
}
