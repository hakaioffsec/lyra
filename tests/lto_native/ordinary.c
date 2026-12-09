/* Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdint.h>
extern uint32_t lto_selected(uint32_t);
extern uint32_t lto_control(uint32_t);
uint32_t native_selected(uint32_t value) { return lto_selected(value); }
uint32_t native_control(uint32_t value) { return lto_control(value); }
