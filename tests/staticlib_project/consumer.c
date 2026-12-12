// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct { uint64_t first, second; } Pair;
extern const char *static_message(void);
extern const char *static_saved_message(void);
extern const char *static_dependency_text(void);
extern uint32_t static_value(uint32_t);
extern uint32_t static_dependencies(uint32_t);
extern Pair static_pair(uint64_t);
extern uint64_t *static_field(Pair *, uint64_t);
extern uint32_t static_caught_unwind(void);
extern uint32_t static_import_value(uint32_t);
extern uint32_t static_dep_import_value(uint32_t);

int main(void) {
    const char *saved = static_saved_message();
    if (!saved || saved != static_message() || strcmp(saved, "staticlib constructor string survives every ABI call")) return 1;
    const char *dependency = static_dependency_text();
    if (strcmp(dependency, "staticlib selected dependency string lifetime")) return 2;
    const uint32_t values[] = {0, 1, 42, UINT32_MAX, 0x80000000};
    for (unsigned i = 0; i < sizeof(values)/sizeof(values[0]); ++i) {
        uint32_t x = values[i];
        if (static_value(x) != (x ^ 0x12345678u) * 3u + 11u) return 3;
        if (static_dependencies(x) != (((x ^ 0x55aa1234u) * 7u + 19u) ^ (x + 73u))) return 4;
        Pair pair = static_pair(x);
        if (static_import_value(x) != ((x + 17u) ^ (x * 13u))) return 10;
        if (static_dep_import_value(x) != ((x + 17u) ^ (x * 13u))) return 11;
        if (pair.first != (uint64_t)x + 5 || pair.second != ((uint64_t)x ^ 0xabcde)) return 5;
        if (static_field(&pair, x) != &pair.second || pair.second != x) return 6;
    }
    if (static_caught_unwind() != 7) return 7;
    if (saved != static_message() || strcmp(saved, "staticlib constructor string survives every ABI call")) return 8;
    if (dependency != static_dependency_text() || strcmp(dependency, "staticlib selected dependency string lifetime")) return 9;
    puts("staticlib ABI, lifetime, identity and caught unwind passed");
    return 0;
}
