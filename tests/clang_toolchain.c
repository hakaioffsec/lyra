// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

static int compare(const void *left, const void *right) {
    long a = *(const long *)left;
    long b = *(const long *)right;
    return (a > b) - (a < b);
}

int main(int argc, char **argv) {
    if (argc != 4)
        return 2;
    long values[3];
    for (int i = 0; i < 3; ++i) {
        char *end;
        errno = 0;
        values[i] = strtol(argv[i + 1], &end, 10);
        if (errno || end == argv[i + 1] || *end)
            return 2;
    }
    qsort(values, 3, sizeof(values[0]), compare);
    return printf("%ld,%ld,%ld\n", values[0], values[1], values[2]) < 0;
}
