// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

extern "C" int vm_unwind(int);
static int calls = 0;

extern "C" int native_throw(int value) {
  ++calls;
  if (value == 8)
    throw 99;
  return value * 3;
}

int main() {
  if (vm_unwind(2) != 14)
    return 1;
  try {
    vm_unwind(7);
    return 2;
  } catch (int value) {
    if (value != 99)
      return 3;
  } catch (...) {
    return 4;
  }
  if (calls != 2 || vm_unwind(0) != 4 || calls != 3)
    return 5;
  return 0;
}
