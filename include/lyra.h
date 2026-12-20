/*
 * Copyright (c) 2026 Hakai Offensive Security.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 *
 * Zero-overhead C / C++ function annotation macros for the Lyra LLVM obfuscator.
 *
 * Under Clang (used by `lyra cc` and `lyra cmake`), each macro attaches
 * `noinline` and a `lyra:...` annotation entry to `@llvm.global.annotations`.
 * Lyra parses and scrubs all `lyra:` entries (and their `llvm.metadata` strings)
 * before running passes, leaving zero annotation strings in output binaries or IR.
 *
 * Under non-Clang compilers (e.g. GCC or plain MSVC), all macros cleanly expand
 * to nothing so non-obfuscated builds compile without modification.
 *
 * Example:
 *   #include "lyra.h"
 *
 *   LYRA_VM uint32_t verify_license(uint64_t key) { ... }
 *   LYRA_VM_HARDENED_STRICT uint64_t verify_token(uint64_t a, uint64_t b) { ... }
 *   LYRA_OBFUSCATE("preset=max-nonlinear") uint32_t dispatch(uint32_t cmd) { ... }
 *   LYRA_NO_OBFUSCATE uint64_t hot_checksum(const uint8_t *p, size_t n) { ... }
 */

#ifndef LYRA_H
#define LYRA_H

#if defined(__clang__)
#define LYRA_ANNOTATE(spec) __attribute__((noinline, annotate("lyra:" spec)))
#else
#define LYRA_ANNOTATE(spec)
#endif

/* VM virtualization (forced priority, bypasses --vm-skip-loops) */
#define LYRA_VM LYRA_ANNOTATE("vm")
#define LYRA_VM_HARDENED LYRA_ANNOTATE("vm=hardened")
#define LYRA_VM_BALANCED LYRA_ANNOTATE("vm=balanced")
#define LYRA_VM_BASIC LYRA_ANNOTATE("vm=basic")
#define LYRA_VM_STRICT LYRA_ANNOTATE("vm,strict")
#define LYRA_VM_HARDENED_STRICT LYRA_ANNOTATE("vm=hardened,strict")
#define LYRA_VM_BALANCED_STRICT LYRA_ANNOTATE("vm=balanced,strict")
#define LYRA_VM_BASIC_STRICT LYRA_ANNOTATE("vm=basic,strict")

/* Permanent source-level exclusion (maps to LLVM lyra.no_obfuscate) */
#define LYRA_NO_OBFUSCATE LYRA_ANNOTATE("no_obfuscate")

/* Arbitrary preset / pass directive string, e.g.
 * LYRA_OBFUSCATE("preset=vm-hardened,strict") or
 * LYRA_OBFUSCATE("pass=control-flow-flatten,pass=mba-nonlinear") */
#define LYRA_OBFUSCATE(spec) LYRA_ANNOTATE(spec)

/* Individual pass shorthands (stackable on the same function) */
#define LYRA_FLATTEN \
    LYRA_ANNOTATE("pass=control-flow-flatten,pass=flatten-keyed,pass=flatten-distributed")
#define LYRA_FLATTEN_BASIC LYRA_ANNOTATE("pass=control-flow-flatten")
#define LYRA_FLATTEN_KEYED LYRA_ANNOTATE("pass=control-flow-flatten,pass=flatten-keyed")

#define LYRA_MBA LYRA_ANNOTATE("pass=mba-advanced")
#define LYRA_MBA_LEGACY LYRA_ANNOTATE("pass=mba")
#define LYRA_MBA_ADVANCED LYRA_ANNOTATE("pass=mba-advanced")
#define LYRA_MBA_NONLINEAR LYRA_ANNOTATE("pass=mba-nonlinear")

#define LYRA_CONSTANT_BLIND \
    LYRA_ANNOTATE("pass=constant-blind,pass=constant-blind-fp,pass=constant-blind-icmp")
#define LYRA_CONSTANT_BLIND_INT LYRA_ANNOTATE("pass=constant-blind")

#define LYRA_OPAQUE_PREDICATES \
    LYRA_ANNOTATE("pass=opaque-predicates,pass=opaque-predicates-coupled")
#define LYRA_OPAQUE_PREDICATES_BASIC LYRA_ANNOTATE("pass=opaque-predicates")

#define LYRA_BLOCK_OUTLINE LYRA_ANNOTATE("pass=block-outline")
#define LYRA_BLOCK_DUPLICATE LYRA_ANNOTATE("pass=block-duplicate")
#define LYRA_INDIRECT_BRANCH LYRA_ANNOTATE("pass=indirect-branch")
#define LYRA_INDIRECT_CALL LYRA_ANNOTATE("pass=indirect-call")
#define LYRA_SHUFFLE_BLOCKS LYRA_ANNOTATE("pass=shuffle-blocks,pass=shuffle-layout")
#define LYRA_OPAQUE_SYMBOLS LYRA_ANNOTATE("pass=opaque-symbols")

#define LYRA_STRING_STACK LYRA_ANNOTATE("pass=string-enc,pass=string-stack")
#define LYRA_STRING_STACK_STRICT LYRA_ANNOTATE("pass=string-enc,pass=string-stack,strict")

#define LYRA_ARRAY_ENCODE LYRA_ANNOTATE("pass=array-encode,pass=array-encode-indexed")
#define LYRA_ARRAY_ENCODE_BASIC LYRA_ANNOTATE("pass=array-encode")
#define LYRA_ARRAY_ENCODE_INDEXED LYRA_ANNOTATE("pass=array-encode,pass=array-encode-indexed")
#define LYRA_ARRAY_ENCODE_STRICT \
    LYRA_ANNOTATE("pass=array-encode,pass=array-encode-indexed,strict")

#endif /* LYRA_H */
