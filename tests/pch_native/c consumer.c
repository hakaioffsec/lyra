// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
// Deliberately no fixture include: these types must arrive through the PCH.
#include <stdio.h>

__attribute__((noinline)) PchWord pch_c_selected(const PchRecord *record) {
    return (record->value + PCH_BIAS) ^ 90u;
}

__attribute__((noinline)) PchWord pch_c_control(const PchRecord *record) {
    return (record->value + 7u) ^ 21u;
}

int main(void) {
    const PchWord inputs[] = {0u, 1u, 7u, 42u, ~0u};
    for (unsigned i = 0; i < 5; ++i) {
        volatile PchWord value = inputs[i];
        PchRecord record = {value, PCH_REVISION};
        printf("pch c: %u %u revision=%u\n", pch_c_selected(&record),
               pch_c_control(&record), record.revision);
    }
    return 0;
}
