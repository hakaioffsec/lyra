// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#include <cstdio>

static int phase;
struct Probe {
    int digit;
    explicit Probe(int value) : digit(value) { phase = phase * 10 + digit; }
    ~Probe() {
        phase = phase * 10 + digit;
        std::printf("destructor: %d\n", phase);
    }
};
static Probe first(1);
static Probe second(2);

int main() {
    if (phase != 12) return 1;
    std::printf("constructors: %d\n", phase);
    return 0;
}
