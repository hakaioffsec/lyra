// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include <stdio.h>
#include <string.h>

/* File-scope static const arrays emit internal non-COMDAT storage on MSVC as
 * well as ELF/Mach-O (bare literals on MSVC use linkonce_odr COMDATs that
 * string encryption intentionally preserves untouched). */
static const char ss_secret[] = "LYRA_STACK_SECRET_7741";
static const char ss_copy[] = "LYRA_STACK_COPY_8822";
static const char ss_banner[] = "LYRA_STACK_BANNER_9933";

int main(int argc, char **argv) {
    char copy[32];
    char probe[32];
    memset(copy, 0, sizeof(copy));
    memset(probe, 0, sizeof(probe));
    memcpy(copy, ss_copy, sizeof(ss_copy));
    memcpy(probe, ss_secret, sizeof(ss_secret));
    if (argc > 99 && argv != NULL && argv[0] != NULL) {
        probe[0] = argv[0][0];
    }
    int matched = strcmp(probe, ss_secret) == 0 ? 1 : 0;
    probe[0] ^= 1;
    int missed = strcmp(probe, ss_secret) == 0 ? 1 : 0;
    puts(ss_banner);
    printf("stack_ok matched=%d missed=%d copy=%s\n", matched, missed, copy);
    return 0;
}
