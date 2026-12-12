// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdio.h>
#include <string.h>

static int check_token(const char *input) {
    return strcmp(input, "LYRA_STACK_SECRET_7741") == 0 ? 1 : 0;
}

int main(void) {
    char copy[32];
    memset(copy, 0, sizeof(copy));
    memcpy(copy, "LYRA_STACK_COPY_8822", 21);
    int matched = check_token("LYRA_STACK_SECRET_7741");
    int missed = check_token("WRONG");
    size_t len = strlen("LYRA_STACK_LEN_9933");
    printf("stack_ok matched=%d missed=%d len=%zu copy=%s\n", matched, missed, len, copy);
    return 0;
}
