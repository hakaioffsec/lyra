// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#include <cstdio>
#include <cstring>

static const char eh_secret[] = "LYRA_CPP_EH_STACK_SECRET_4499";

struct ScopedCounter {
    int *count;
    ~ScopedCounter() { ++(*count); }
};

__attribute__((noinline))
int inspect_and_maybe_throw(const char *s, bool do_throw) {
    int sum = 0;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        sum = sum * 31 + static_cast<unsigned char>(s[i]);
    }
    if (do_throw) {
        throw sum;
    }
    return sum;
}

__attribute__((noinline))
int run_with_raii(bool do_throw, int *dtor_count) {
    ScopedCounter guard{dtor_count};
    return inspect_and_maybe_throw(eh_secret, do_throw);
}

int main() {
    int dtors = 0;
    int normal_val = run_with_raii(false, &dtors);
    int caught_val = 0;
    try {
        (void)run_with_raii(true, &dtors);
    } catch (int v) {
        caught_val = v;
    }
    std::printf("stack_eh_ok normal=%d caught=%d dtors=%d\n", normal_val, caught_val, dtors);
    return (normal_val == caught_val && dtors == 2) ? 0 : 1;
}
