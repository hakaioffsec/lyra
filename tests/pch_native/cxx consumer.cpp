// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
// Deliberately no fixture include: the alias and template require the PCH.
#include <stdio.h>

extern "C" __attribute__((noinline)) pch_fixture::Word
pch_cxx_selected(const pch_fixture::NativeRecord *record) {
    return (record->value + pch_fixture::bias) ^ 165u;
}

extern "C" __attribute__((noinline)) pch_fixture::Word
pch_cxx_control(const pch_fixture::NativeRecord *record) {
    return (record->value + 7u) ^ 21u;
}

int main() {
    const pch_fixture::Word inputs[] = {0u, 1u, 7u, 42u, ~0u};
    for (unsigned i = 0; i < 5; ++i) {
        volatile pch_fixture::Word value = inputs[i];
        pch_fixture::NativeRecord record = {value, PCH_REVISION};
        printf("pch cxx: %u %u revision=%u\n", pch_cxx_selected(&record),
               pch_cxx_control(&record), record.revision);
    }
    return 0;
}
