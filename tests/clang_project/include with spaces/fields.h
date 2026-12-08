// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef LYRA_NATIVE_FIELDS_H
#define LYRA_NATIVE_FIELDS_H
#include <stdint.h>
struct LyraFields {
    uint8_t prefix;
    uint32_t cells[3];
    uint64_t tail;
};
#ifdef __cplusplus
extern "C" {
#endif
uint32_t *lyra_c_field_address(struct LyraFields *fields);
uint64_t *lyra_cpp_field_address(struct LyraFields *fields);
void lyra_c_global_store(uint64_t value);
uint64_t lyra_c_global_load(void);
volatile uint64_t *lyra_c_global_address(void);
void lyra_cpp_global_store(uint64_t value);
uint64_t lyra_cpp_global_load(void);
volatile uint64_t *lyra_cpp_global_address(void);
uint32_t lyra_c_array_lookup(uint32_t index);
uint32_t lyra_cpp_array_lookup(uint32_t index);
uint32_t lyra_c_vm_probe(uint32_t value);
uint32_t lyra_cpp_vm_probe(uint32_t value);
#ifdef __cplusplus
}
#endif
#endif
