// SPDX-License-Identifier: GPL-3.0-or-later

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif
int32_t switch_sparse(int32_t input);
int32_t switch_duplicates(int32_t input, int32_t *state);
int64_t switch_loop(int32_t limit, int32_t *state);
int32_t switch_wide(uint64_t input);
int32_t switch_i1(int32_t input);
int32_t switch_empty(uint64_t input);
int32_t switch_i16(int32_t input, uint32_t *calls);
int32_t switch_max(int32_t input);
int32_t switch_wide128(uint64_t low, uint64_t high);
int32_t switch_overlimit(int32_t input);

/* Called from the IR, not from the driver's expected-value calculation. */
int32_t switch_selector_once(int32_t input, uint32_t *calls) {
    *calls += 1;
    return input;
}
#ifdef __cplusplus
}
#endif

static int check(const char *name, int64_t input, int64_t actual,
                 int64_t expected) {
    if (actual == expected)
        return 1;
    fprintf(stderr, "%s input=%" PRId64 ": got %" PRId64
                    ", expected %" PRId64 "\n",
            name, input, actual, expected);
    return 0;
}

#define CHECK(name, input, actual, expected) \
    do { \
        if (!check((name), (input), (actual), (expected))) \
            return 1; \
    } while (0)

/* Sixteen distinct cases followed by four distinct default inputs. */
static const int32_t max_inputs[20] = {
    INT32_MIN, -1000000000, -65537, -4096, -257, -17, -1, 0,
    1, 7, 42, 255, 4096, 65537, 1000000000, INT32_MAX,
    2, -2, 65536, 123456789
};

static int run_cost(void) {
    const uint32_t calls = 1000000;
    uint64_t checksum = 0;
    clock_t start = clock();
    if (start == (clock_t)-1) {
        fputs("clock() unavailable\n", stderr);
        return 1;
    }
    for (uint32_t i = 0; i < calls; ++i)
        checksum += (uint32_t)switch_max(max_inputs[i % 20]);
    clock_t end = clock();
    if (end == (clock_t)-1 || end < start) {
        fputs("clock() unavailable or wrapped\n", stderr);
        return 1;
    }
    /* 50,000 * (601 + ... + 616 + 4 * 699). */
    CHECK("cost checksum", calls, checksum, UINT64_C(626600000));
    printf("{\"calls\":%" PRIu32 ",\"ticks\":%.0f,"
           "\"clocks_per_second\":%.0f,\"checksum\":%" PRIu64 "}\n",
           calls, (double)end - (double)start, (double)CLOCKS_PER_SEC,
           checksum);
    return 0;
}

static int run_checks(void) {
    static const struct {
        int32_t input;
        int32_t expected;
    } sparse[] = {
        {INT32_MIN, 101}, {-1, 102}, {0, 103}, {42, 104},
        {INT32_MAX, 105}, {INT32_MIN + 1, 199}, {-2, 199},
        {1, 199}, {41, 199}, {43, 199}, {INT32_MAX - 1, 199}
    };
    for (size_t i = 0; i < sizeof(sparse) / sizeof(sparse[0]); ++i)
        CHECK("sparse", sparse[i].input, switch_sparse(sparse[i].input),
              sparse[i].expected);

    /* Every i8 bit pattern, repeated through positive and negative truncation. */
    for (int32_t input = -512; input < 512; ++input) {
        int32_t state = 100;
        int side = (((uint32_t)input & 255u) == 7u);
        CHECK("duplicates result", input, switch_duplicates(input, &state),
              side ? 175 : 11);
        CHECK("duplicates state", input, state, side ? 105 : 100);
    }
    /* Repeated volatile updates must observe the previous call's store. */
    int32_t state = -20;
    CHECK("duplicates chained", 7, switch_duplicates(7, &state), 55);
    CHECK("duplicates chained state", 7, state, -15);
    CHECK("duplicates shared", 255, switch_duplicates(255, &state), 11);
    CHECK("duplicates shared state", 255, state, -15);
    CHECK("duplicates chained", 263, switch_duplicates(263, &state), 60);
    CHECK("duplicates chained state", 263, state, -10);

    /* Includes zero iterations, both self-loop edges, and bounded long loops. */
    for (int32_t limit = -1; limit <= 128; ++limit) {
        state = -400;
        int64_t n = limit > 0 ? limit : 0;
        CHECK("loop result", limit, switch_loop(limit, &state), n * (n + 1) / 2);
        CHECK("loop state", limit, state, -400 + 3 * n);
    }
    state = 17;
    CHECK("loop large", 4096, switch_loop(4096, &state), INT64_C(8390656));
    CHECK("loop large state", 4096, state, 12305);

    static const struct {
        uint64_t input;
        int32_t expected;
    } wide[] = {
        {UINT64_C(0x8000000000000000), 201}, {UINT64_MAX, 202},
        {UINT64_C(0x100000001), 203}, {UINT64_C(0x123456789abcdef), 204},
        {0, 299}, {1, 299}, {UINT64_C(0x7fffffffffffffff), 299},
        {UINT64_C(0x8000000000000001), 299}, {UINT64_MAX - 1, 299},
        {UINT64_C(0x100000000), 299}, {UINT64_C(0x123456789abcdee), 299}
    };
    for (size_t i = 0; i < sizeof(wide) / sizeof(wide[0]); ++i) {
        CHECK("wide", i, switch_wide(wide[i].input), wide[i].expected);
        CHECK("empty", i, switch_empty(wide[i].input), 401);
    }
    for (int32_t input = -256; input < 256; ++input)
        CHECK("i1", input, switch_i1(input),
              ((uint32_t)input & 1u) ? 302 : 301);

    /* Every i16 pattern and two wrapping representatives, one callback each. */
    for (int32_t bits = 0; bits < 65536; ++bits) {
        int32_t expected = bits == 0 ? 501 :
                           bits == 32768 ? 502 : bits == 65535 ? 503 : 599;
        for (int32_t wrap = -1; wrap <= 1; ++wrap) {
            int32_t input = bits + wrap * 65536;
            uint32_t calls = 41;
            CHECK("i16", input, switch_i16(input, &calls), expected);
            CHECK("selector calls", input, calls, 42);
        }
    }

    for (int32_t i = 0; i < 20; ++i)
        CHECK("max", max_inputs[i], switch_max(max_inputs[i]),
              i < 16 ? 601 + i : 699);

    CHECK("wide128 zero", 0, switch_wide128(0, 0), 701);
    CHECK("wide128 upper", 1, switch_wide128(0, 1), 702);
    CHECK("wide128 all", 2, switch_wide128(UINT64_MAX, UINT64_MAX), 703);
    CHECK("wide128 low", 3, switch_wide128(1, 0), 799);
    CHECK("wide128 upper neighbor", 4, switch_wide128(1, 1), 799);
    CHECK("wide128 high bit", 5,
          switch_wide128(0, UINT64_C(0x8000000000000000)), 799);
    CHECK("wide128 low all", 6, switch_wide128(UINT64_MAX, 0), 799);
    CHECK("wide128 high all", 7, switch_wide128(0, UINT64_MAX), 799);
    for (int32_t input = -1; input <= 17; ++input)
        CHECK("overlimit", input, switch_overlimit(input),
              input >= 0 && input <= 16 ? 801 + input : 899);
    CHECK("overlimit minimum", INT32_MIN, switch_overlimit(INT32_MIN), 899);
    CHECK("overlimit maximum", INT32_MAX, switch_overlimit(INT32_MAX), 899);

    puts("indirect switches ok");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 1)
        return run_checks();
    if (argc == 2 && strcmp(argv[1], "cost") == 0)
        return run_cost();
    fputs("usage: indirect_switch_driver [cost]\n", stderr);
    return 2;
}
