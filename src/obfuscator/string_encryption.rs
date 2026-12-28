// Copyright (c) 2025 Hakai Offensive Security.
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU General Public License as published by the
// Free Software Foundation, either version 3 or (at your option) any later
// version. See LICENSE and the generated-output permission in LICENSE-EXCEPTION.md.
//
// String Encryption Pass (asm-stub style)
//
// Encrypts all eligible constant byte-array string globals in the module
// using a per-byte random XOR key, then injects:
//   1. A shared decryptor function `__lyra_dec_strings_<rand>__(ptr, i32, ptr)`
//      which XORs the bytes in place using the key array.
//   2. A zero-argument stub `lyra_decrypt_strings_stub` that calls the
//      decryptor once for every encrypted global.
//   3. An entry in `llvm.global_ctors` pointing at the stub, so the
//      decryption runs once at program startup, before `main`.
//
// Design notes:
// - Both C-style `[N x i8]` globals and Rust/C++-style struct-wrapped
//   string globals (e.g. `alloc_XXX = private constant <{ [N x i8] }>`)
//   are handled.
// - Only private/internal storage outside COMDAT is encrypted. Coalesced and
//   exported globals retain their initializer, linkage and address identity.
//   Eligible globals become mutable and lose unnamed_addr to prevent merging.
// - No `.str`-name filter is applied: Rust globals are named `alloc_XXX`.
// - No thread-safety flag is used; the ctor runs once before `main`.
//
// Modelled after the `amice` project's global-timing XOR pass, simplified
// for the lyra "old asm-stub" architecture.

use crate::obfuscator::coverage::{self, Counts};
use crate::obfuscator::seed;
use anyhow::{Context as _, Result};
use inkwell::attributes::{Attribute, AttributeLoc};
use inkwell::context::Context;
use inkwell::module::{Linkage, Module};
use inkwell::types::AsTypeRef;
use inkwell::values::{
    ArrayValue, AsValueRef, BasicValueEnum, FunctionValue, GlobalValue, InstructionValue,
    UnnamedAddress,
};
use inkwell::{AddressSpace, AtomicOrdering};
use rand::{Rng, RngExt};
use std::collections::{HashMap, HashSet};

/// Record of a string global that has been encrypted and needs a decrypt
/// call emitted in the ctor stub.
struct EncryptedString<'ctx> {
    /// The mutated global (initializer now holds ciphertext).
    global: GlobalValue<'ctx>,
    /// Seeded per-string affine/XOR key schedule base state (nonzero).
    key_seed: u32,
    /// Seeded per-string odd index multiplier for the key schedule.
    key_step: u32,
    /// Number of bytes in the string (ciphertext length).
    len: u32,
    /// If the string lives inside a struct, the field index. `None` means
    /// the global is a bare byte or explicitly selected wide array.
    field_idx: Option<u32>,
    /// True when the global is an explicitly selected wide i16/i32 array.
    is_wide: bool,
    /// Polymorphic decoder cluster index (`0..=3`).
    cluster: u8,
}

#[derive(Clone, Copy)]
struct PolyClusterSpec {
    sched_mul: u32,
    len_key: u32,
    odd_mul: u8,
    odd_inv: u8,
    family: u8,
    sh1: u32,
    sh2: u32,
    sh_add: u32,
    rot: u8,
    reverse: bool,
    dec_perm: [usize; 4],
    lazy_perm: [usize; 5],
}

const CTOR_DEC_PERMS: [[usize; 4]; 4] = [
    // Logical indices: 0=ptr, 1=enc_len, 2=seed, 3=step.
    // None puts ptr in arg 0 (rdi) with enc_len in arg 1 (rsi).
    [2, 3, 0, 1],
    [3, 0, 2, 1],
    [1, 3, 2, 0],
    [2, 0, 1, 3],
];

const LAZY_DEC_PERMS: [[usize; 5]; 4] = [
    // Logical indices: 0=state_ptr, 1=ptr, 2=enc_len, 3=seed, 4=step.
    [3, 0, 4, 1, 2],
    [4, 2, 0, 3, 1],
    [2, 4, 1, 0, 3],
    [3, 1, 0, 2, 4],
];

fn mod_inv_odd_u8(a: u8) -> u8 {
    let mut x = 1u8;
    for _ in 0..4 {
        x = x.wrapping_mul(2u8.wrapping_sub(a.wrapping_mul(x)));
    }
    x
}

fn build_poly_cluster_specs(module: &Module<'_>) -> [PolyClusterSpec; 4] {
    let mut crng = seed::for_pass(
        "string_encryption_poly_clusters",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let base_family = crng.random::<u8>() & 3;
    let mut specs = [PolyClusterSpec {
        sched_mul: 1,
        len_key: 1,
        odd_mul: 1,
        odd_inv: 1,
        family: 0,
        sh1: 7,
        sh2: 15,
        sh_add: 11,
        rot: 3,
        reverse: false,
        dec_perm: CTOR_DEC_PERMS[0],
        lazy_perm: LAZY_DEC_PERMS[0],
    }; 4];
    for (idx, spec) in specs.iter_mut().enumerate() {
        let mut sm = crng.random::<u32>() | 1;
        while sm == KEY_SCHEDULE_MUL || sm == 0x27D4_EB2D || sm <= 0xFFFF {
            sm = crng.random::<u32>() | 1;
        }
        let mut lk = crng.random::<u32>();
        if lk == 0 {
            lk = 0x5A3C_91E7 ^ (idx as u32 + 1);
        }
        let mut om = (crng.random::<u8>() | 1) & 0xFF;
        if om == 1 {
            om = 0x2B;
        }
        let sh1 = 5u32 + (crng.random::<u32>() % 7u32);
        let sh2 = 13u32 + (crng.random::<u32>() % 9u32);
        let sh_add = 8u32 + (crng.random::<u32>() % 9u32);
        let rot = 1u8 + (crng.random::<u8>() % 7u8);
        *spec = PolyClusterSpec {
            sched_mul: sm,
            len_key: lk,
            odd_mul: om,
            odd_inv: mod_inv_odd_u8(om),
            family: (base_family + idx as u8) & 3,
            sh1,
            sh2,
            sh_add,
            rot,
            reverse: (idx & 1) == 1,
            dec_perm: CTOR_DEC_PERMS[idx],
            lazy_perm: LAZY_DEC_PERMS[idx],
        };
    }
    specs
}

const KEY_SCHEDULE_MUL: u32 = 0x9E37_79B1;

fn draw_key_schedule(rng: &mut impl Rng) -> (u32, u32) {
    let mut buf = [0u8; 8];
    rng.fill_bytes(&mut buf);
    let mut seed = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if seed == 0 {
        seed = 0xA5A5_5A5A;
    }
    let step = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) | 1;
    (seed, step)
}

fn schedule_byte_masks_with_params(
    index: u32,
    seed: u32,
    step: u32,
    sched_mul: u32,
    sh1: u32,
    sh2: u32,
    sh_add: u32,
) -> (u8, u8) {
    let state = seed.wrapping_add(index.wrapping_mul(step));
    let mixed = state ^ (state >> sh1) ^ (state >> sh2);
    let xor_mask = (mixed & 0xFF) as u8;
    let add_mask = ((state.wrapping_mul(sched_mul) >> sh_add) & 0xFF) as u8;
    (xor_mask, add_mask)
}

#[cfg(test)]
fn schedule_byte_masks(index: u32, seed: u32, step: u32) -> (u8, u8) {
    schedule_byte_masks_with_params(index, seed, step, KEY_SCHEDULE_MUL, 7, 15, 11)
}

#[cfg(test)]
fn encrypt_scheduled_byte(plain: u8, index: u32, seed: u32, step: u32) -> u8 {
    let (xor_mask, add_mask) = schedule_byte_masks(index, seed, step);
    plain.wrapping_add(add_mask) ^ xor_mask
}

fn select_cluster(key_seed: u32, key_step: u32) -> u8 {
    (((key_seed ^ key_step.rotate_left(7)) as usize) & 3) as u8
}

fn encrypt_cluster_byte(plain: u8, index: u32, seed: u32, step: u32, spec: &PolyClusterSpec) -> u8 {
    let (xmask, amask) = schedule_byte_masks_with_params(
        index,
        seed,
        step,
        spec.sched_mul,
        spec.sh1,
        spec.sh2,
        spec.sh_add,
    );
    encode_stack_byte_family(plain, xmask, amask, spec.odd_mul, spec.family, spec.rot)
}

fn decrypt_cluster_byte(
    cipher: u8,
    index: u32,
    seed: u32,
    step: u32,
    spec: &PolyClusterSpec,
) -> u8 {
    let (xmask, amask) = schedule_byte_masks_with_params(
        index,
        seed,
        step,
        spec.sched_mul,
        spec.sh1,
        spec.sh2,
        spec.sh_add,
    );
    match spec.family & 3 {
        0 => cipher.wrapping_sub(amask).wrapping_mul(spec.odd_inv) ^ xmask,
        1 => (cipher ^ xmask)
            .wrapping_mul(spec.odd_inv)
            .wrapping_sub(amask),
        2 => (cipher.wrapping_sub(amask).wrapping_mul(spec.odd_inv) ^ xmask)
            .rotate_right(u32::from(spec.rot)),
        _ => {
            let t = xmask.wrapping_mul(xmask.wrapping_mul(2).wrapping_add(1)) ^ amask;
            cipher.wrapping_sub(xmask).wrapping_mul(spec.odd_inv) ^ t
        }
    }
}

fn emit_schedule_masks_with_params<'ctx>(
    context: &'ctx Context,
    builder: &inkwell::builder::Builder<'ctx>,
    idx: inkwell::values::IntValue<'ctx>,
    seed: inkwell::values::IntValue<'ctx>,
    step: inkwell::values::IntValue<'ctx>,
    sched_mul: u32,
    sh1: u32,
    sh2: u32,
    sh_add: u32,
) -> Result<(
    inkwell::values::IntValue<'ctx>,
    inkwell::values::IntValue<'ctx>,
)> {
    let i8_ty = context.i8_type();
    let i32_ty = context.i32_type();
    let mul = builder
        .build_int_mul(idx, step, "ks_mul")
        .context("key schedule mul failed")?;
    let state = builder
        .build_int_add(seed, mul, "ks_st")
        .context("key schedule add failed")?;
    let s1 = builder
        .build_right_shift(
            state,
            i32_ty.const_int(u64::from(sh1), false),
            false,
            "ks_s1",
        )
        .context("key schedule shr1 failed")?;
    let x1 = builder
        .build_xor(state, s1, "ks_x1")
        .context("key schedule xor1 failed")?;
    let s2 = builder
        .build_right_shift(
            state,
            i32_ty.const_int(u64::from(sh2), false),
            false,
            "ks_s2",
        )
        .context("key schedule shr2 failed")?;
    let x2 = builder
        .build_xor(x1, s2, "ks_x2")
        .context("key schedule xor2 failed")?;
    let xmask = builder
        .build_int_truncate(x2, i8_ty, "ks_xm")
        .context("key schedule trunc xmask failed")?;
    let m2 = builder
        .build_int_mul(
            state,
            i32_ty.const_int(u64::from(sched_mul), false),
            "ks_m2",
        )
        .context("key schedule mul2 failed")?;
    let m2s = builder
        .build_right_shift(
            m2,
            i32_ty.const_int(u64::from(sh_add), false),
            false,
            "ks_m2s",
        )
        .context("key schedule shr_add failed")?;
    let amask = builder
        .build_int_truncate(m2s, i8_ty, "ks_am")
        .context("key schedule trunc amask failed")?;
    Ok((xmask, amask))
}

const MAX_LAZY_STRINGS: usize = 32;
const MAX_LAZY_CALL_SITES: usize = 64;
const MAX_STACK_STRINGS: usize = 16;
const MAX_STACK_SITES: usize = 32;
const MAX_STACK_STRING_LEN: u32 = 256;
const MAX_STACK_BYTES_PER_FN: u32 = 1024;

#[cfg(test)]
pub fn apply<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    wide_globals: &[String],
) -> Result<()> {
    apply_with_mode(context, module, wide_globals, false, false)
}

#[cfg(test)]
pub fn apply_with_options<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    wide_globals: &[String],
    lazy: bool,
) -> Result<()> {
    apply_with_mode(context, module, wide_globals, lazy, false)
}

pub fn apply_with_mode<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    wide_globals: &[String],
    lazy: bool,
    stack: bool,
) -> Result<()> {
    anyhow::ensure!(
        !(lazy && stack),
        "--string-lazy and --string-stack are mutually exclusive"
    );
    tracing::debug!(
        target: "lyra::pass",
        pass = "string-enc",
        lazy = lazy,
        stack = stack,
        "applying pass"
    );

    let mut encrypted: Vec<EncryptedString<'ctx>> = Vec::new();
    let mut array_count = 0usize;
    let mut struct_count = 0usize;
    let mut counts = coverage::enabled().then(Counts::default);
    let mut wide16_count = 0usize;
    let mut wide32_count = 0usize;
    let mut wide_bytes = 0u32;
    let mut privatized_count = 0usize;

    // Snapshot globals up front - we will be adding new ones (key/state arrays)
    // and don't want them re-entered into the iteration.
    let all_globals: Vec<GlobalValue<'ctx>> = module.get_globals().collect();
    let preinit = preinit_dependencies(module);
    let priv_blocked = privatization_blocked_globals(module);
    let comdat_counts = comdat_member_counts(module);
    let protected_ctors = module
        .get_global("llvm.global_ctors")
        .is_some_and(super::util::is_protected_global);
    let wide_plan = plan_wide(
        context,
        module,
        &all_globals,
        &preinit,
        protected_ctors,
        wide_globals,
    );
    let mut rng = seed::for_pass(
        "string_encryption",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let cluster_specs = build_poly_cluster_specs(module);

    for global in all_globals {
        if let Some(counts) = counts.as_mut() {
            counts.considered += 1;
        }
        let privatizable = (!protected_ctors || lazy || stack)
            && is_privatizable_msvc_string_literal(
                &global,
                &preinit,
                &priv_blocked,
                &comdat_counts,
            );
        let exclusion = if protected_ctors && !lazy && !stack {
            // Encryption cannot proceed without extending the constructor table.
            Some("protected_constructor_table")
        } else if privatizable {
            None
        } else {
            global_exclusion(&global).or_else(|| {
                preinit
                    .contains(&(global.as_value_ref() as usize))
                    .then_some("preinit_dependency")
            })
        };
        if let Some(reason) = exclusion {
            if let Some(counts) = counts.as_mut() {
                counts.skip(reason, 1);
            }
            continue;
        }
        if protected_ctors && lazy && collect_lazy_sites(global).is_none() {
            if let Some(counts) = counts.as_mut() {
                counts.skip("protected_constructor_table", 1);
            }
            continue;
        }
        if protected_ctors && stack && collect_stack_sites(global).is_none() {
            if let Some(counts) = counts.as_mut() {
                counts.skip("protected_constructor_table", 1);
            }
            continue;
        }

        let global = if privatizable {
            let priv_global =
                privatize_unnamed_addr_string_literal(module, global, privatized_count)?;
            privatized_count += 1;
            priv_global
        } else {
            global
        };

        let Some(init) = global.get_initializer() else {
            if let Some(counts) = counts.as_mut() {
                counts.skip("declaration", 1);
            }
            continue;
        };

        match init {
            // C-style: the initializer IS a const byte array
            BasicValueEnum::ArrayValue(arr) => {
                if let Some(candidate) = wide_plan.iter().find(|plan| plan.global == global) {
                    let record = encrypt_wide_global(context, candidate, &mut rng, &cluster_specs);
                    wide_bytes += record.len;
                    if candidate.element_bytes == 2 {
                        wide16_count += 1;
                    } else {
                        wide32_count += 1;
                    }
                    encrypted.push(record);
                    if let Some(counts) = counts.as_mut() {
                        counts.eligible += 1;
                        counts.transformed += 1;
                    }
                    continue;
                }
                if let Some(bytes) = string_bytes(&arr) {
                    if bytes.len() > 1 {
                        if let Some(counts) = counts.as_mut() {
                            counts.eligible += 1;
                        }
                        if let Some(rec) = encrypt_array_global(
                            context,
                            global,
                            &arr,
                            bytes,
                            None,
                            &mut rng,
                            &cluster_specs,
                        )? {
                            encrypted.push(rec);
                            array_count += 1;
                            if let Some(counts) = counts.as_mut() {
                                counts.transformed += 1;
                            }
                        } else if let Some(counts) = counts.as_mut() {
                            counts.skip("array_length_mismatch", 1);
                        }
                    } else if let Some(counts) = counts.as_mut() {
                        counts.skip("array_too_short", 1);
                    }
                } else if let Some(counts) = counts.as_mut() {
                    counts.skip("unsupported_array", 1);
                }
            }
            // Struct-wrapped (Rust / C++ NTTP): scan every field for
            // const string arrays, encrypt each, then rebuild the struct
            // initializer in one pass.
            //
            // Never turn function-pointer-bearing RELRO tables (e.g. Rust
            // trait-object vtables `<{ ptr @drop_glue, [16 x i8], ptr @fn }>`
            // or C++ callback tables) writable, and reject binary metadata
            // byte fields (e.g. `core::panic::Location` length/line/column
            // bytes or zero-padded integer headers) inside structs.
            BasicValueEnum::StructValue(stru) => {
                if struct_contains_function_pointer(stru.as_value_ref()) {
                    if let Some(counts) = counts.as_mut() {
                        counts.skip("no_encryptable_struct_fields", 1);
                    }
                    continue;
                }
                let has_ptr_reloc = struct_contains_pointer_relocation(stru.as_value_ref());
                let mut field_records: Vec<(u32, Vec<u8>, u32, u32, u8, ArrayValue<'ctx>)> =
                    Vec::new();

                for i in 0..stru.count_fields() {
                    let Some(field) = stru.get_field_at_index(i) else {
                        continue;
                    };
                    let BasicValueEnum::ArrayValue(arr) = field else {
                        continue;
                    };
                    let Some(bytes) = string_bytes(&arr) else {
                        continue;
                    };
                    if !is_likely_struct_string_field(bytes, has_ptr_reloc) {
                        continue;
                    }

                    let (key_seed, key_step) = draw_key_schedule(&mut rng);
                    let cluster = select_cluster(key_seed, key_step);
                    let spec = &cluster_specs[cluster as usize];
                    let ciphertext: Vec<u8> = bytes
                        .iter()
                        .enumerate()
                        .map(|(idx, &b)| {
                            encrypt_cluster_byte(b, idx as u32, key_seed, key_step, spec)
                        })
                        .collect();
                    field_records.push((i, ciphertext, key_seed, key_step, cluster, arr));
                }

                if field_records.is_empty() {
                    if let Some(counts) = counts.as_mut() {
                        counts.skip("no_encryptable_struct_fields", 1);
                    }
                    continue;
                }

                // Rebuild the struct initializer with ciphertext arrays in
                // place of the plaintext array fields.
                let mut new_fields: Vec<BasicValueEnum<'ctx>> = stru.get_fields().collect();
                for (idx, ciphertext, _seed, _step, _cluster, _arr) in &field_records {
                    let new_arr = context.const_string(ciphertext, false);
                    new_fields[*idx as usize] = BasicValueEnum::ArrayValue(new_arr);
                }
                let new_init = stru.get_type().const_named_struct(&new_fields);
                global.set_initializer(&new_init);

                make_writable(&global);
                if let Some(counts) = counts.as_mut() {
                    counts.eligible += 1;
                    counts.transformed += 1;
                }

                // Emit encryption records (no static key globals)
                for (idx, _ciphertext, key_seed, key_step, cluster, arr) in field_records {
                    let len = arr.get_type().len() as u32;
                    encrypted.push(EncryptedString {
                        global,
                        key_seed,
                        key_step,
                        len,
                        field_idx: Some(idx),
                        is_wide: false,
                        cluster,
                    });
                    struct_count += 1;
                }
            }
            _ => {
                if let Some(counts) = counts.as_mut() {
                    counts.skip("unsupported_initializer", 1);
                }
            }
        }
    }

    let mut lazy_records: Vec<(EncryptedString<'ctx>, Vec<InstructionValue<'ctx>>)> = Vec::new();
    let mut stack_records: Vec<(EncryptedString<'ctx>, Vec<StackSite<'ctx>>)> = Vec::new();
    let mut ctor_records: Vec<EncryptedString<'ctx>> = Vec::new();
    let mut lazy_call_sites = 0usize;
    let mut stack_call_sites = 0usize;
    if lazy && !encrypted.is_empty() {
        // Plan lazy eligibility per distinct global before inserting calls so
        // multi-field structs either all decode lazily or all fall back cleanly.
        let mut global_sites: HashMap<usize, Option<Vec<InstructionValue<'ctx>>>> = HashMap::new();
        for rec in &encrypted {
            let key = rec.global.as_value_ref() as usize;
            global_sites
                .entry(key)
                .or_insert_with(|| collect_lazy_sites(rec.global));
        }
        let mut lazy_globals_used: HashSet<usize> = HashSet::new();
        for rec in encrypted {
            let key = rec.global.as_value_ref() as usize;
            let sites = global_sites.get(&key).and_then(|s| s.as_ref());
            let already_lazy = lazy_globals_used.contains(&key);
            let can_add = sites.is_some_and(|s| {
                (already_lazy || lazy_globals_used.len() < MAX_LAZY_STRINGS)
                    && lazy_call_sites + s.len() <= MAX_LAZY_CALL_SITES
            });
            if can_add {
                let s = sites.unwrap().clone();
                lazy_globals_used.insert(key);
                lazy_call_sites += s.len();
                lazy_records.push((rec, s));
            } else if !protected_ctors {
                ctor_records.push(rec);
            }
        }
    } else if stack && !encrypted.is_empty() {
        let mut stack_bytes_per_fn: HashMap<usize, u32> = HashMap::new();
        for rec in encrypted {
            let eligible_shape = rec.field_idx.is_none()
                && !rec.is_wide
                && rec.len >= 1
                && rec.len <= MAX_STACK_STRING_LEN;
            let sites = if eligible_shape {
                collect_stack_sites(rec.global)
            } else {
                None
            };
            let fits_budget = sites.as_ref().is_some_and(|s| {
                if stack_records.len() >= MAX_STACK_STRINGS
                    || stack_call_sites + s.len() > MAX_STACK_SITES
                {
                    return false;
                }
                let mut fn_add: HashMap<usize, u32> = HashMap::new();
                for site in s {
                    *fn_add.entry(site.func.as_value_ref() as usize).or_insert(0) += rec.len;
                }
                fn_add.into_iter().all(|(fn_key, add)| {
                    stack_bytes_per_fn
                        .get(&fn_key)
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(add)
                        <= MAX_STACK_BYTES_PER_FN
                })
            });
            if fits_budget {
                let s = sites.unwrap();
                for site in &s {
                    *stack_bytes_per_fn
                        .entry(site.func.as_value_ref() as usize)
                        .or_insert(0) += rec.len;
                }
                stack_call_sites += s.len();
                stack_records.push((rec, s));
            } else if !protected_ctors {
                ctor_records.push(rec);
            }
        }
    } else {
        ctor_records = encrypted;
    }

    let total_encrypted = lazy_records.len() + stack_records.len() + ctor_records.len();
    if let Some(counts) = counts {
        let bytes: u64 = lazy_records
            .iter()
            .map(|(r, _)| u64::from(r.len))
            .chain(stack_records.iter().map(|(r, _)| u64::from(r.len)))
            .chain(ctor_records.iter().map(|r| u64::from(r.len)))
            .sum();
        let extra = format!(
            "\"initialization_policy\":1,\"encrypted_arrays\":{},\"encrypted_fields\":{},\"encrypted_bytes\":{},\"encrypted_wide16_arrays\":{},\"encrypted_wide32_arrays\":{},\"encrypted_wide_bytes\":{},\"privatized_unnamed_addr\":{},\"lazy_strings\":{},\"lazy_call_sites\":{},\"stack_strings\":{},\"stack_call_sites\":{},\"ctor_strings\":{},",
            array_count,
            struct_count,
            bytes,
            wide16_count,
            wide32_count,
            wide_bytes,
            privatized_count,
            lazy_records.len(),
            lazy_call_sites,
            stack_records.len(),
            stack_call_sites,
            ctor_records.len()
        );
        counts.emit(
            "string-enc",
            "globals",
            module.get_name().to_str().unwrap_or("module"),
            &extra,
        );
    }
    if total_encrypted == 0 {
        tracing::info!(target: "lyra::pass", "string-enc: no eligible string globals found");
        return Ok(());
    }

    tracing::info!(
        target: "lyra::pass",
        arrays = array_count,
        structs = struct_count,
        wide = wide16_count + wide32_count,
        lazy = lazy_records.len(),
        stack = stack_records.len(),
        ctor = ctor_records.len(),
        "string-enc: encrypted {} string(s)",
        total_encrypted
    );

    if !stack_records.is_empty() {
        let dec_name = format!("__lyra_stack_dec_{:08x}__", rng.random::<u32>());
        let zero_name = format!("__lyra_stack_zero_{:08x}__", rng.random::<u32>());
        let masked_dec_name = format!("__lyra_stack_dec_masked_{:08x}__", rng.random::<u32>());
        let stack_zero_fn = build_stack_zero_function(context, module, &zero_name)?;
        emit_stack_sites(
            context,
            module,
            &dec_name,
            &masked_dec_name,
            stack_zero_fn,
            &stack_records,
            &cluster_specs,
            &mut rng,
        )?;
    }

    if !lazy_records.is_empty() || !ctor_records.is_empty() {
        // Emit 1..=4 polymorphic per-cluster decoders (distinct seeded
        // multipliers, 4 algebraic cipher families, XOR-masked lengths, and
        // permuted signatures) so no single decoder chokepoint or `(rdi=ptr,
        // rsi=len)` register pair exists.
        let dec_tag = rng.random::<u32>();
        let mut used_dec = [false; 4];
        let mut used_lazy = [false; 4];
        for (rec, _) in &lazy_records {
            used_dec[rec.cluster as usize] = true;
            used_lazy[rec.cluster as usize] = true;
        }
        for rec in &ctor_records {
            used_dec[rec.cluster as usize] = true;
        }

        let mut decrypt_fns: [Option<FunctionValue<'ctx>>; 4] = [None; 4];
        for k in 0..4usize {
            if !used_dec[k] {
                continue;
            }
            let dec_name = format!(
                "__lyra_dec_strings_{:08x}__",
                dec_tag.wrapping_add((k as u32).wrapping_mul(0x0101_0101))
            );
            let f = build_poly_decrypt_function(context, module, &dec_name, &cluster_specs[k])?;
            if used_lazy[k] {
                mark_runtime_helper(context, f);
            }
            decrypt_fns[k] = Some(f);
        }

        if !lazy_records.is_empty() {
            let lazy_tag = rng.random::<u32>();
            let mut lazy_fns: [Option<FunctionValue<'ctx>>; 4] = [None; 4];
            for k in 0..4usize {
                if !used_lazy[k] {
                    continue;
                }
                let lazy_name = format!(
                    "__lyra_lazy_dec_{:08x}__",
                    lazy_tag.wrapping_add((k as u32).wrapping_mul(0x0101_0101))
                );
                let dec_fn = decrypt_fns[k].expect("lazy cluster decoder must exist");
                lazy_fns[k] = Some(build_lazy_decrypt_function(
                    context,
                    module,
                    &lazy_name,
                    dec_fn,
                    &cluster_specs[k],
                )?);
            }
            emit_lazy_calls(context, module, &lazy_fns, &cluster_specs, &lazy_records)?;
        }

        if !ctor_records.is_empty() {
            let stub_name = format!("lyra_decrypt_strings_stub_{:08x}", rng.random::<u32>());
            let stub_fn = build_ctor_stub(
                context,
                module,
                &stub_name,
                &decrypt_fns,
                &cluster_specs,
                &ctor_records,
            )?;

            // Append into @llvm.global_ctors (priority 0 => runs very early)
            append_to_global_ctors(context, module, stub_fn, 0)?;
        }
    }

    Ok(())
}

// -----------------------------------------------------------------------------
// Candidate filtering
// -----------------------------------------------------------------------------

fn marked_preinit_section(section: &[u8]) -> bool {
    if section == b".text.lyra.preinit" {
        return true;
    }
    // Mach-O attributes follow the segment/section pair. They do not change
    // the marker identity, and executable attributes matter to MCJIT.
    let mut parts = section.split(|byte| *byte == b',');
    parts
        .next()
        .is_some_and(|part| part.trim_ascii() == b"__TEXT")
        && parts
            .next()
            .is_some_and(|part| part.trim_ascii() == b"__lyra_preinit")
}

/// Annotated entry points and priority-zero constructors may run before the
/// generated decryptor: ordering between equal-priority constructors is undefined.
/// Keep transitive data dependencies readable through calls, aliases and tables.
/// Cross-module early entry points still require an annotation on each definition.
fn preinit_dependencies(module: &Module<'_>) -> HashSet<usize> {
    use llvm_sys::core::{
        LLVMConstIntGetZExtValue, LLVMGetAggregateElement, LLVMGetFirstBasicBlock,
        LLVMGetFirstInstruction, LLVMGetInitializer, LLVMGetNextBasicBlock, LLVMGetNextInstruction,
        LLVMGetNumOperands, LLVMGetOperand, LLVMGetSection, LLVMIsAConstant, LLVMIsAFunction,
        LLVMIsAGlobalVariable, LLVMIsAInstruction,
    };
    let mut pending = Vec::new();
    for function in module.get_functions() {
        let raw = function.as_value_ref();
        let section = unsafe { LLVMGetSection(raw) };
        if !section.is_null() {
            let section = unsafe { std::ffi::CStr::from_ptr(section) }.to_bytes();
            if marked_preinit_section(section) {
                pending.push(raw);
            }
        }
    }
    if let Some(BasicValueEnum::ArrayValue(ctors)) = module
        .get_global("llvm.global_ctors")
        .and_then(|global| global.get_initializer())
    {
        for index in 0..ctors.get_type().len() {
            unsafe {
                let entry = LLVMGetAggregateElement(ctors.as_value_ref(), index);
                let priority = LLVMGetAggregateElement(entry, 0);
                if LLVMConstIntGetZExtValue(priority) == 0 {
                    pending.push(LLVMGetAggregateElement(entry, 1));
                }
            }
        }
    }
    let mut visited = HashSet::new();
    let mut globals = HashSet::new();
    while let Some(value) = pending.pop() {
        if value.is_null() || !visited.insert(value as usize) {
            continue;
        }
        unsafe {
            if !LLVMIsAFunction(value).is_null() {
                let mut block = LLVMGetFirstBasicBlock(value);
                while !block.is_null() {
                    let mut instruction = LLVMGetFirstInstruction(block);
                    while !instruction.is_null() {
                        pending.push(instruction);
                        instruction = LLVMGetNextInstruction(instruction);
                    }
                    block = LLVMGetNextBasicBlock(block);
                }
            } else if !LLVMIsAGlobalVariable(value).is_null() {
                globals.insert(value as usize);
                let initializer = LLVMGetInitializer(value);
                if !initializer.is_null() {
                    pending.push(initializer);
                }
            } else if !LLVMIsAInstruction(value).is_null() || !LLVMIsAConstant(value).is_null() {
                for index in 0..LLVMGetNumOperands(value) {
                    pending.push(LLVMGetOperand(value, index as u32));
                }
            }
        }
    }
    globals
}

/// Collects globals that must never be privatized out of `linkonce_odr` COMDAT
/// storage: anything reachable from `@llvm.used`, `@llvm.compiler.used`,
/// `@llvm.global_dtors`, or any `GlobalAlias` in the module.
fn privatization_blocked_globals(module: &Module<'_>) -> HashSet<usize> {
    use llvm_sys::core::{
        LLVMAliasGetAliasee, LLVMGetFirstGlobalAlias, LLVMGetInitializer, LLVMGetNextGlobalAlias,
        LLVMGetNumOperands, LLVMGetOperand, LLVMIsAConstant, LLVMIsAGlobalVariable,
    };
    let mut pending = Vec::new();
    for special in ["llvm.used", "llvm.compiler.used", "llvm.global_dtors"] {
        if let Some(gv) = module.get_global(special) {
            let init = unsafe { LLVMGetInitializer(gv.as_value_ref()) };
            if !init.is_null() {
                pending.push(init);
            }
        }
    }
    unsafe {
        let mut alias = LLVMGetFirstGlobalAlias(module.as_mut_ptr());
        while !alias.is_null() {
            let aliasee = LLVMAliasGetAliasee(alias);
            if !aliasee.is_null() {
                pending.push(aliasee);
            }
            alias = LLVMGetNextGlobalAlias(alias);
        }
    }
    let mut visited = HashSet::new();
    let mut blocked = HashSet::new();
    while let Some(value) = pending.pop() {
        if value.is_null() || !visited.insert(value as usize) {
            continue;
        }
        unsafe {
            if !LLVMIsAGlobalVariable(value).is_null() {
                blocked.insert(value as usize);
                let init = LLVMGetInitializer(value);
                if !init.is_null() {
                    pending.push(init);
                }
            } else if !LLVMIsAConstant(value).is_null() {
                for index in 0..LLVMGetNumOperands(value) {
                    pending.push(LLVMGetOperand(value, index as u32));
                }
            }
        }
    }
    blocked
}

fn comdat_member_counts(module: &Module<'_>) -> HashMap<usize, usize> {
    let mut counts = HashMap::new();
    for gv in module.get_globals() {
        let comdat = unsafe { llvm_sys::comdat::LLVMGetComdat(gv.as_value_ref()) };
        if !comdat.is_null() {
            *counts.entry(comdat as usize).or_insert(0) += 1;
        }
    }
    for f in module.get_functions() {
        let comdat = unsafe { llvm_sys::comdat::LLVMGetComdat(f.as_value_ref()) };
        if !comdat.is_null() {
            *counts.entry(comdat as usize).or_insert(0) += 1;
        }
    }
    counts
}

/// Safe privatization check for Windows MSVC `/GF` bare byte-string literals
/// (`linkonce_odr unnamed_addr constant [N x i8] c"...", comdat`).
///
/// LLVM LangRef specifies that `unnamed_addr` globals have insignificant
/// cross-TU address identity. Ordinary `linkonce_odr` inline variables without
/// `unnamed_addr`, multi-member or non-`any` COMDAT groups, TLS, custom
/// sections, wide strings, structs, and `@llvm.used`/alias/preinit/policy-
/// protected globals stay untouched.
fn is_privatizable_msvc_string_literal(
    g: &GlobalValue<'_>,
    preinit: &HashSet<usize>,
    priv_blocked: &HashSet<usize>,
    comdat_counts: &HashMap<usize, usize>,
) -> bool {
    use llvm_sys::comdat::{LLVMComdatSelectionKind, LLVMGetComdat, LLVMGetComdatSelectionKind};
    use llvm_sys::core::{
        LLVMGetFirstUse, LLVMGetPointerAddressSpace, LLVMIsThreadLocal, LLVMTypeOf,
    };

    if g.get_linkage() != Linkage::LinkOnceODR
        || g.get_unnamed_address() != UnnamedAddress::Global
        || !g.is_constant()
        || g.get_section().is_some()
    {
        return false;
    }
    let raw = g.as_value_ref();
    if super::util::is_protected_global(*g)
        || super::array_encoding::is_encoded(*g)
        || preinit.contains(&(raw as usize))
        || priv_blocked.contains(&(raw as usize))
    {
        return false;
    }
    unsafe {
        if LLVMIsThreadLocal(raw) != 0
            || LLVMGetPointerAddressSpace(LLVMTypeOf(raw)) != 0
            || LLVMGetFirstUse(raw).is_null()
        {
            return false;
        }
        let comdat = LLVMGetComdat(raw);
        if !comdat.is_null()
            && (LLVMGetComdatSelectionKind(comdat)
                != LLVMComdatSelectionKind::LLVMAnyComdatSelectionKind
                || comdat_counts.get(&(comdat as usize)).copied().unwrap_or(0) != 1)
        {
            return false;
        }
    }
    if let Ok(name) = g.get_name().to_str() {
        if name.starts_with("llvm.")
            || name.starts_with("__llvm_")
            || name.starts_with("lyra_str_key")
            || name.starts_with("lyra_str_state")
            || name.starts_with("__lyra_")
            || name.starts_with("lyra_decrypt_")
        {
            return false;
        }
    }
    let Some(BasicValueEnum::ArrayValue(arr)) = g.get_initializer() else {
        return false;
    };
    string_bytes(&arr).is_some_and(|bytes| bytes.len() > 1)
}

fn privatize_unnamed_addr_string_literal<'ctx>(
    module: &Module<'ctx>,
    old_global: GlobalValue<'ctx>,
    index: usize,
) -> Result<GlobalValue<'ctx>> {
    let Some(BasicValueEnum::ArrayValue(arr)) = old_global.get_initializer() else {
        anyhow::bail!("privatizable string literal missing byte-array initializer");
    };
    let name = format!(".str.lyra.priv.{index}");
    let new_global = module.add_global(arr.get_type(), Some(AddressSpace::default()), &name);
    new_global.set_linkage(Linkage::Private);
    new_global.set_constant(true);
    new_global.set_initializer(&arr);
    new_global.set_alignment(old_global.get_alignment());
    new_global.set_unnamed_address(UnnamedAddress::None);
    unsafe {
        llvm_sys::core::LLVMReplaceAllUsesWith(
            old_global.as_value_ref(),
            new_global.as_value_ref(),
        );
        llvm_sys::comdat::LLVMSetComdat(old_global.as_value_ref(), std::ptr::null_mut());
        llvm_sys::core::LLVMDeleteGlobal(old_global.as_value_ref());
    }
    Ok(new_global)
}

fn global_exclusion<'ctx>(g: &GlobalValue<'ctx>) -> Option<&'static str> {
    if super::util::is_protected_global(*g) {
        return Some("function_policy");
    }

    // Array encoding is immutable and decoded at each closed-graph use. A
    // startup decryptor would corrupt those readers and make the source mutable.
    if super::array_encoding::is_encoded(*g) {
        return Some("array_encoded");
    }

    // A process constructor cannot decrypt every thread's TLS template.
    // It only edits the loading thread's instance, leaving subsequent threads
    // with encrypted state (including Rust runtime structs encoded as bytes).
    if unsafe { llvm_sys::core::LLVMIsThreadLocal(g.as_value_ref()) } != 0 {
        return Some("thread_local");
    }

    // Skip declarations
    if g.get_initializer().is_none() {
        return Some("declaration");
    }

    // Local keys and constructor writes cannot preserve inter-TU coalescing,
    // exported address identity, or COMDAT selection constraints.
    if !matches!(g.get_linkage(), Linkage::Private | Linkage::Internal) {
        return Some("nonlocal_linkage");
    }
    if !unsafe { llvm_sys::comdat::LLVMGetComdat(g.as_value_ref()) }.is_null() {
        return Some("comdat");
    }

    // Skip things in llvm.metadata section (debug / stackmaps / etc.)
    if let Some(sec) = g.get_section() {
        if sec.to_str() == Ok("llvm.metadata") {
            return Some("metadata_section");
        }
    }

    // Skip specials
    if let Ok(name) = g.get_name().to_str() {
        if name.starts_with("llvm.") || name.starts_with("__llvm_") {
            return Some("llvm_global");
        }
        // Skip our own key globals from prior runs
        if name.starts_with("lyra_str_key")
            || name.starts_with("lyra_str_state")
            || name.starts_with("__lyra_")
            || name.starts_with("lyra_decrypt_")
        {
            return Some("lyra_global");
        }
    }

    None
}

/// Returns true if a constant struct initializer transitively references any
/// `Function` value (e.g. Rust trait-object vtables or C++ callback tables).
/// Encrypting binary fields inside such structs would move `.data.rel.ro`
/// function-pointer tables into writable `.data` and taint every referenced
/// method as startup-reachable through `llvm.global_ctors`.
fn struct_contains_function_pointer(root: llvm_sys::prelude::LLVMValueRef) -> bool {
    use llvm_sys::core::{LLVMGetNumOperands, LLVMGetOperand, LLVMIsAConstant, LLVMIsAFunction};

    let mut pending = vec![root];
    let mut visited: HashSet<usize> = HashSet::new();
    while let Some(value) = pending.pop() {
        if value.is_null() || !visited.insert(value as usize) {
            continue;
        }
        unsafe {
            if !LLVMIsAFunction(value).is_null() {
                return true;
            }
            if !LLVMIsAConstant(value).is_null() {
                for index in 0..LLVMGetNumOperands(value) {
                    pending.push(LLVMGetOperand(value, index as u32));
                }
            }
        }
    }
    false
}

/// Returns true if a constant struct initializer references any `GlobalValue`
/// pointer relocation (e.g. `core::panic::Location` `<{ ptr @file, [16 x i8] }>`).
fn struct_contains_pointer_relocation(root: llvm_sys::prelude::LLVMValueRef) -> bool {
    use llvm_sys::core::{LLVMGetNumOperands, LLVMGetOperand, LLVMIsAConstant, LLVMIsAGlobalValue};

    let mut pending = vec![root];
    let mut visited: HashSet<usize> = HashSet::new();
    while let Some(value) = pending.pop() {
        if value.is_null() || !visited.insert(value as usize) {
            continue;
        }
        unsafe {
            if !LLVMIsAGlobalValue(value).is_null() {
                return true;
            }
            if !LLVMIsAConstant(value).is_null() {
                for index in 0..LLVMGetNumOperands(value) {
                    pending.push(LLVMGetOperand(value, index as u32));
                }
            }
        }
    }
    false
}

/// Filters `[N x i8]` fields inside constant structs so binary integer metadata
/// (such as Rust `core::panic::Location` length/line/column bytes or
/// zero-padded integer headers) is not falsely encrypted as a string literal.
fn is_likely_struct_string_field(bytes: &[u8], has_ptr_reloc: bool) -> bool {
    if bytes.len() <= 1 {
        return false;
    }
    // Reject all-zero or leading-double-NUL binary headers (e.g. little-endian
    // null pointer / zero-padded integer fields like `\0\0\0\0\0\0\0\0\x14`).
    if bytes.starts_with(&[0, 0]) || bytes.iter().all(|&b| b == 0) {
        return false;
    }
    if !has_ptr_reloc {
        return true;
    }
    // Inside pointer-bearing structs (`.data.rel.ro` candidates), only encrypt
    // genuine text fields (valid UTF-8 with no interior NULs or non-whitespace
    // ASCII control bytes after trimming trailing NUL padding).
    let trailing_nuls = bytes.iter().rev().take_while(|&&b| b == 0).count();
    let core = &bytes[..bytes.len() - trailing_nuls];
    if core.len() < 2 || core.contains(&0) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(core) else {
        return false;
    };
    text.bytes()
        .all(|b| b >= 0x20 || matches!(b, b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | 0x1b))
}

fn string_bytes<'a>(arr: &'a ArrayValue<'a>) -> Option<&'a [u8]> {
    if arr.is_null() || arr.is_undef() {
        return None;
    }
    // IMPORTANT: LLVM's `LLVMIsConstantString` asserts internally that the
    // element type is i8 AND that the value is a ConstantDataSequential.
    // If we blindly call it on `[1 x ptr]`, on `[11 x i8]` ConstantArrays
    // (with poison), or similar, we hit:
    //     isa<To>(Val) && "cast<Ty>() argument of incompatible type!"
    // Guard on both the element type and on `LLVMIsAConstantDataArray`.
    let elem_ty = arr.get_type().get_element_type();
    if !elem_ty.is_int_type() {
        return None;
    }
    let int_ty = elem_ty.into_int_type();
    if int_ty.get_bit_width() != 8 {
        return None;
    }
    unsafe {
        use llvm_sys::core::LLVMIsAConstantDataArray;
        if LLVMIsAConstantDataArray(arr.as_value_ref()).is_null() {
            return None;
        }
    }
    if !arr.is_const_string() {
        return None;
    }
    arr.as_const_string()
}

const WIDE_MARKER: &str = "lyra.string_wide";
const MAX_WIDE_GLOBALS: usize = 8;
const MAX_WIDE_UNITS: u64 = 256;
const MAX_WIDE_BYTES: u32 = 4096;

struct WideCandidate<'ctx> {
    global: GlobalValue<'ctx>,
    array: ArrayValue<'ctx>,
    element_bytes: u32,
    len: u32,
}

/// The returned metadata belongs to the context, not the temporary entry list.
fn global_metadata(
    global: GlobalValue<'_>,
    kind: u32,
) -> Option<llvm_sys::prelude::LLVMMetadataRef> {
    unsafe {
        use llvm_sys::core::{
            LLVMDisposeValueMetadataEntries, LLVMGlobalCopyAllMetadata,
            LLVMValueMetadataEntriesGetKind, LLVMValueMetadataEntriesGetMetadata,
        };
        let mut count = 0;
        let entries = LLVMGlobalCopyAllMetadata(global.as_value_ref(), &mut count);
        let metadata = (0..count).find_map(|index| {
            (LLVMValueMetadataEntriesGetKind(entries, index as u32) == kind)
                .then(|| LLVMValueMetadataEntriesGetMetadata(entries, index as u32))
        });
        LLVMDisposeValueMetadataEntries(entries);
        metadata
    }
}

/// Borrow LLVM's module layout; never construct an owning TargetData wrapper
/// around it or infer a layout from the machine running this compiler.
fn wide_target_data(module: &Module<'_>) -> Option<llvm_sys::target::LLVMTargetDataRef> {
    let triple = module.get_triple();
    let architecture = triple
        .as_str()
        .to_bytes()
        .split(|byte| *byte == b'-')
        .next()?;
    if !matches!(architecture, b"x86_64" | b"aarch64" | b"arm64")
        || module.get_data_layout().as_str().to_bytes().is_empty()
    {
        return None;
    }
    unsafe {
        use llvm_sys::target::{
            LLVMByteOrder, LLVMByteOrdering, LLVMGetModuleDataLayout, LLVMPointerSizeForAS,
        };
        let data = LLVMGetModuleDataLayout(module.as_mut_ptr());
        (LLVMByteOrder(data) == LLVMByteOrdering::LLVMLittleEndian
            && LLVMPointerSizeForAS(data, 0) == 8)
            .then_some(data)
    }
}

fn wide_storage<'ctx>(
    global: GlobalValue<'ctx>,
    data: llvm_sys::target::LLVMTargetDataRef,
) -> Option<WideCandidate<'ctx>> {
    use llvm_sys::core::{LLVMGetArrayLength2, LLVMGetPointerAddressSpace, LLVMTypeOf};
    use llvm_sys::target::{LLVMABISizeOfType, LLVMStoreSizeOfType};

    if unsafe { LLVMGetPointerAddressSpace(LLVMTypeOf(global.as_value_ref())) } != 0 {
        return None;
    }
    let BasicValueEnum::ArrayValue(array) = global.get_initializer()? else {
        return None;
    };
    let array_type = array.get_type();
    let element = array_type.get_element_type();
    if !element.is_int_type() {
        return None;
    }
    let bits = element.into_int_type().get_bit_width();
    if !matches!(bits, 16 | 32) {
        return None;
    }
    let units = unsafe { LLVMGetArrayLength2(array_type.as_type_ref()) };
    if !(1..=MAX_WIDE_UNITS).contains(&units) {
        return None;
    }
    let element_bytes = bits / 8;
    let len = units as u32 * element_bytes;
    unsafe {
        if LLVMABISizeOfType(data, element.as_type_ref()) != u64::from(element_bytes)
            || LLVMStoreSizeOfType(data, element.as_type_ref()) != u64::from(element_bytes)
            || LLVMABISizeOfType(data, array_type.as_type_ref()) != u64::from(len)
        {
            return None;
        }
    }
    Some(WideCandidate {
        global,
        array,
        element_bytes,
        len,
    })
}

/// Reserve the complete bounded wide workload before changing any initializer
/// or drawing any keys. Selection never overrides the existing global policy.
fn plan_wide<'ctx>(
    context: &'ctx Context,
    module: &Module<'ctx>,
    globals: &[GlobalValue<'ctx>],
    preinit: &HashSet<usize>,
    protected_ctors: bool,
    names: &[String],
) -> Vec<WideCandidate<'ctx>> {
    use llvm_sys::core::{LLVMIsAConstantAggregateZero, LLVMIsAConstantDataArray};

    if names.is_empty() || protected_ctors {
        return Vec::new();
    }
    let Some(data) = wide_target_data(module) else {
        return Vec::new();
    };
    let marker = context.get_kind_id(WIDE_MARKER);
    let mut retained = HashSet::new();
    let mut used_globals = 0usize;
    let mut used_bytes = 0u32;
    for &global in globals {
        if global_metadata(global, marker).is_none() {
            continue;
        }
        // Charge actual storage, never untrusted metadata operands. A malformed
        // retained marker closes the wide budget rather than bypassing it.
        let Some(storage) = wide_storage(global, data) else {
            return Vec::new();
        };
        let initializer = storage.array.as_value_ref();
        if unsafe {
            LLVMIsAConstantDataArray(initializer).is_null()
                && LLVMIsAConstantAggregateZero(initializer).is_null()
        } {
            return Vec::new();
        }
        used_globals += 1;
        used_bytes += storage.len;
        if used_globals >= MAX_WIDE_GLOBALS || used_bytes >= MAX_WIDE_BYTES {
            return Vec::new();
        }
        retained.insert(global);
    }

    let mut planned = Vec::new();
    for &global in globals {
        if retained.contains(&global)
            || !names
                .iter()
                .any(|name| global.get_name().to_bytes() == name.as_bytes())
            || !global.is_constant()
            || global_exclusion(&global).is_some()
            || preinit.contains(&(global.as_value_ref() as usize))
        {
            continue;
        }
        let Some(storage) = wide_storage(global, data) else {
            continue;
        };
        if unsafe { LLVMIsAConstantDataArray(storage.array.as_value_ref()) }.is_null()
            || used_bytes + storage.len > MAX_WIDE_BYTES
        {
            continue;
        }
        used_globals += 1;
        used_bytes += storage.len;
        planned.push(storage);
        if used_globals == MAX_WIDE_GLOBALS || used_bytes == MAX_WIDE_BYTES {
            break;
        }
    }
    planned
}

fn encrypt_wide_global<'ctx>(
    context: &'ctx Context,
    candidate: &WideCandidate<'ctx>,
    rng: &mut impl Rng,
    cluster_specs: &[PolyClusterSpec; 4],
) -> EncryptedString<'ctx> {
    use llvm_sys::core::{LLVMConstIntGetZExtValue, LLVMGetAggregateElement};

    let int_type = candidate
        .array
        .get_type()
        .get_element_type()
        .into_int_type();
    let units = candidate.len / candidate.element_bytes;
    let (key_seed, key_step) = draw_key_schedule(rng);
    let cluster = select_cluster(key_seed, key_step);
    let spec = &cluster_specs[cluster as usize];
    let mut ciphertext = Vec::with_capacity(units as usize);
    for index in 0..units {
        let raw_value = unsafe {
            LLVMConstIntGetZExtValue(LLVMGetAggregateElement(
                candidate.array.as_value_ref(),
                index,
            ))
        };
        // Eligibility established little-endian, contiguous storage. Extract
        // and rebuild integer bits explicitly, independent of host byte order.
        let mut enc_value = 0u64;
        for byte in 0..candidate.element_bytes {
            let plain_byte = ((raw_value >> (byte * 8)) & 0xFF) as u8;
            let byte_index = index * candidate.element_bytes + byte;
            let enc_byte = encrypt_cluster_byte(plain_byte, byte_index, key_seed, key_step, spec);
            enc_value |= u64::from(enc_byte) << (byte * 8);
        }
        ciphertext.push(int_type.const_int(enc_value, false));
    }
    candidate
        .global
        .set_initializer(&int_type.const_array(&ciphertext));
    make_writable(&candidate.global);
    candidate
        .global
        .set_metadata(context.metadata_node(&[]), context.get_kind_id(WIDE_MARKER));
    EncryptedString {
        global: candidate.global,
        key_seed,
        key_step,
        len: candidate.len,
        field_idx: None,
        is_wide: true,
        cluster,
    }
}

// -----------------------------------------------------------------------------
// Encryption helpers
// -----------------------------------------------------------------------------

fn make_writable<'ctx>(g: &GlobalValue<'ctx>) {
    // Make the storage writable so the decryptor can patch it in place.
    g.set_constant(false);
    // Prevent LLVM from merging identical globals (our keys differ!).
    g.set_unnamed_address(UnnamedAddress::None);
}

fn encrypt_array_global<'ctx>(
    context: &'ctx Context,
    global: GlobalValue<'ctx>,
    arr: &ArrayValue<'ctx>,
    bytes: &[u8],
    field_idx: Option<u32>,
    rng: &mut impl Rng,
    cluster_specs: &[PolyClusterSpec; 4],
) -> Result<Option<EncryptedString<'ctx>>> {
    let len = arr.get_type().len() as u32;
    if len as usize != bytes.len() {
        // Shouldn't happen, but guard anyway.
        return Ok(None);
    }

    let (key_seed, key_step) = draw_key_schedule(rng);
    let cluster = select_cluster(key_seed, key_step);
    let spec = &cluster_specs[cluster as usize];
    let ciphertext: Vec<u8> = bytes
        .iter()
        .enumerate()
        .map(|(idx, &b)| encrypt_cluster_byte(b, idx as u32, key_seed, key_step, spec))
        .collect();

    // Overwrite the global's initializer with the ciphertext.
    let new_arr = context.const_string(&ciphertext, false);
    global.set_initializer(&new_arr);
    make_writable(&global);

    Ok(Some(EncryptedString {
        global,
        key_seed,
        key_step,
        len,
        field_idx,
        is_wide: false,
        cluster,
    }))
}

// -----------------------------------------------------------------------------
// Runtime code: decrypt function + ctor stub + llvm.global_ctors append
// -----------------------------------------------------------------------------

fn build_poly_decrypt_function<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    name: &str,
    spec: &PolyClusterSpec,
) -> Result<FunctionValue<'ctx>> {
    let i8_ty = context.i8_type();
    let i32_ty = context.i32_type();
    let ptr_ty = context.ptr_type(AddressSpace::default());

    let logical_tys: [inkwell::types::BasicMetadataTypeEnum<'ctx>; 4] =
        [ptr_ty.into(), i32_ty.into(), i32_ty.into(), i32_ty.into()];
    let mut param_tys = Vec::with_capacity(4);
    for &logical_idx in &spec.dec_perm {
        param_tys.push(logical_tys[logical_idx]);
    }
    let fn_ty = context.void_type().fn_type(&param_tys, false);
    let f = module.add_function(name, fn_ty, None);
    f.set_linkage(Linkage::Internal);

    let find_param = |logical: usize| -> u32 {
        spec.dec_perm
            .iter()
            .position(|&x| x == logical)
            .expect("valid perm") as u32
    };
    let ptr_param = f.get_nth_param(find_param(0)).unwrap().into_pointer_value();
    let enc_len_param = f.get_nth_param(find_param(1)).unwrap().into_int_value();
    let seed_param = f.get_nth_param(find_param(2)).unwrap().into_int_value();
    let step_param = f.get_nth_param(find_param(3)).unwrap().into_int_value();

    let entry = context.append_basic_block(f, "entry");
    let loop_head = context.append_basic_block(f, "loop_head");
    let loop_body = context.append_basic_block(f, "loop_body");
    let loop_exit = context.append_basic_block(f, "loop_exit");

    let builder = context.create_builder();
    builder.position_at_end(entry);
    let real_len = builder
        .build_xor(
            enc_len_param,
            i32_ty.const_int(u64::from(spec.len_key), false),
            "rlen",
        )
        .context("xor len_key failed")?;
    let idx_ptr = builder
        .build_alloca(i32_ty, "idx")
        .context("alloca idx failed")?;
    builder
        .build_store(idx_ptr, i32_ty.const_zero())
        .context("store 0 failed")?;
    builder
        .build_unconditional_branch(loop_head)
        .context("br loop_head failed")?;

    builder.position_at_end(loop_head);
    let cur = builder
        .build_load(i32_ty, idx_ptr, "cur")
        .context("load idx failed")?
        .into_int_value();
    let cond = builder
        .build_int_compare(inkwell::IntPredicate::ULT, cur, real_len, "cond")
        .context("icmp failed")?;
    builder
        .build_conditional_branch(cond, loop_body, loop_exit)
        .context("br cond failed")?;

    builder.position_at_end(loop_body);
    let one = i32_ty.const_int(1, false);
    let byte_idx = if spec.reverse {
        let last = builder
            .build_int_sub(real_len, one, "last")
            .context("sub last failed")?;
        builder
            .build_int_sub(last, cur, "rev_i")
            .context("sub rev_i failed")?
    } else {
        cur
    };

    let src_gep = unsafe {
        builder
            .build_gep(i8_ty, ptr_param, &[byte_idx], "src_p")
            .context("gep src failed")?
    };
    let ch = builder
        .build_load(i8_ty, src_gep, "ch")
        .context("load ch failed")?
        .into_int_value();

    let (xmask, amask) = emit_schedule_masks_with_params(
        context,
        &builder,
        byte_idx,
        seed_param,
        step_param,
        spec.sched_mul,
        spec.sh1,
        spec.sh2,
        spec.sh_add,
    )?;
    let odd_inv = i8_ty.const_int(u64::from(spec.odd_inv), false);
    let x = emit_stack_decrypt_byte_family(
        context,
        &builder,
        ch,
        xmask,
        amask,
        odd_inv,
        spec.family,
        spec.rot,
    )?;
    builder.build_store(src_gep, x).context("store x failed")?;

    let nxt = builder
        .build_int_add(cur, one, "nxt")
        .context("add 1 failed")?;
    builder
        .build_store(idx_ptr, nxt)
        .context("store nxt failed")?;
    builder
        .build_unconditional_branch(loop_head)
        .context("br loop_head 2 failed")?;

    builder.position_at_end(loop_exit);
    builder.build_return(None).context("ret void failed")?;

    Ok(f)
}

fn build_ctor_stub<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    name: &str,
    decrypt_fns: &[Option<FunctionValue<'ctx>>; 4],
    cluster_specs: &[PolyClusterSpec; 4],
    strings: &[EncryptedString<'ctx>],
) -> Result<FunctionValue<'ctx>> {
    let i32_ty = context.i32_type();
    let stub_ty = context.void_type().fn_type(&[], false);
    let stub = module.add_function(name, stub_ty, None);
    stub.set_linkage(Linkage::Internal);
    let ctor_attr = context.create_string_attribute("lyra.string_ctor", "");
    stub.add_attribute(AttributeLoc::Function, ctor_attr);

    let entry = context.append_basic_block(stub, "entry");
    let builder = context.create_builder();
    builder.position_at_end(entry);

    for s in strings {
        let data_ptr = if let Some(field_idx) = s.field_idx {
            let gp = s.global.as_pointer_value();
            let struct_ty = match s.global.get_value_type() {
                inkwell::types::AnyTypeEnum::StructType(st) => st,
                other => {
                    anyhow::bail!(
                        "expected struct global type for field access but got {:?}",
                        other
                    )
                }
            };
            builder
                .build_struct_gep(struct_ty, gp, field_idx, "field_gep")
                .map_err(|e| anyhow::anyhow!("struct_gep failed: {e:?}"))?
        } else {
            s.global.as_pointer_value()
        };

        let k = s.cluster as usize;
        let spec = &cluster_specs[k];
        let decrypt_fn = decrypt_fns[k].expect("ctor cluster decoder must exist");
        let seed_val = i32_ty.const_int(u64::from(s.key_seed), false);
        let step_val = i32_ty.const_int(u64::from(s.key_step), false);
        let enc_len_val = i32_ty.const_int(u64::from(s.len ^ spec.len_key), false);
        let logical: [inkwell::values::BasicMetadataValueEnum<'ctx>; 4] = [
            data_ptr.into(),
            enc_len_val.into(),
            seed_val.into(),
            step_val.into(),
        ];
        let args: Vec<inkwell::values::BasicMetadataValueEnum<'ctx>> =
            spec.dec_perm.iter().map(|&idx| logical[idx]).collect();

        builder
            .build_call(decrypt_fn, &args, "")
            .map_err(|e| anyhow::anyhow!("build_call failed: {e:?}"))?;
    }

    builder
        .build_return(None)
        .map_err(|e| anyhow::anyhow!("ret failed: {e:?}"))?;

    Ok(stub)
}

// -----------------------------------------------------------------------------
// Lazy per-use atomic decoding (--string-lazy)
// -----------------------------------------------------------------------------

fn mark_runtime_helper<'ctx>(context: &'ctx Context, f: FunctionValue<'ctx>) {
    let noinline = context.create_enum_attribute(Attribute::get_named_enum_kind_id("noinline"), 0);
    let nounwind = context.create_enum_attribute(Attribute::get_named_enum_kind_id("nounwind"), 0);
    let runtime = context.create_string_attribute("lyra.runtime", "");
    f.add_attribute(AttributeLoc::Function, noinline);
    f.add_attribute(AttributeLoc::Function, nounwind);
    f.add_attribute(AttributeLoc::Function, runtime);
}

fn function_lazy_safe(function: FunctionValue<'_>) -> bool {
    use llvm_sys::core::{
        LLVMGetEnumAttributeAtIndex, LLVMGetSection, LLVMGetStringAttributeAtIndex,
    };
    if super::util::should_skip_function_allowing_eh(&function) {
        return false;
    }
    let raw = function.as_value_ref();
    unsafe {
        let section = LLVMGetSection(raw);
        if !section.is_null() {
            let bytes = std::ffi::CStr::from_ptr(section).to_bytes();
            if marked_preinit_section(bytes) {
                return false;
            }
        }
        for attr_name in [
            "naked",
            "returns_twice",
            "convergent",
            "presplitcoroutine",
            "optnone",
            "memory",
            "readnone",
            "readonly",
            "argmemonly",
            "inaccessiblememonly",
            "inaccessiblemem_or_argmemonly",
        ] {
            let kind = Attribute::get_named_enum_kind_id(attr_name);
            if kind != 0
                && !LLVMGetEnumAttributeAtIndex(raw, llvm_sys::LLVMAttributeFunctionIndex, kind)
                    .is_null()
            {
                return false;
            }
        }
        let thunk = LLVMGetStringAttributeAtIndex(
            raw,
            llvm_sys::LLVMAttributeFunctionIndex,
            c"thunk".as_ptr(),
            5,
        );
        if !thunk.is_null() {
            return false;
        }
    }
    true
}

/// Collect deduplicated, dominating insertion points (one earliest point per
/// basic block) for every transitive use of `global`. Returns `None` if `global`
/// has no instruction uses, escapes to static storage/initializers, or is used
/// by any ineligible/restrictive-memory function.
fn collect_lazy_sites<'ctx>(global: GlobalValue<'ctx>) -> Option<Vec<InstructionValue<'ctx>>> {
    use llvm_sys::core::{
        LLVMCountIncoming, LLVMGetBasicBlockParent, LLVMGetBasicBlockTerminator,
        LLVMGetFirstInstruction, LLVMGetFirstUse, LLVMGetIncomingBlock, LLVMGetIncomingValue,
        LLVMGetInstructionParent, LLVMGetNextInstruction, LLVMGetNextUse, LLVMGetUser,
        LLVMIsAAllocaInst, LLVMIsACatchPadInst, LLVMIsACatchSwitchInst, LLVMIsACleanupPadInst,
        LLVMIsAConstantExpr, LLVMIsAInstruction, LLVMIsALandingPadInst, LLVMIsAPHINode,
    };
    let mut worklist = vec![global.as_value_ref()];
    let mut visited_exprs: HashSet<usize> = HashSet::new();
    let mut per_block: HashMap<usize, (llvm_sys::prelude::LLVMBasicBlockRef, HashSet<usize>)> =
        HashMap::new();
    let mut block_order: Vec<usize> = Vec::new();
    let mut win_entry_cache: HashMap<usize, Option<HashSet<usize>>> = HashMap::new();
    let mut block_lazy_allowed =
        |func: FunctionValue<'ctx>, target_bb: llvm_sys::prelude::LLVMBasicBlockRef| -> bool {
            let entry = win_entry_cache
                .entry(func.as_value_ref() as usize)
                .or_insert_with(|| super::util::windows_eh_entry_blocks(&func));
            entry
                .as_ref()
                .is_none_or(|allowed| allowed.contains(&(target_bb as usize)))
        };

    while let Some(cur) = worklist.pop() {
        let mut use_ref = unsafe { LLVMGetFirstUse(cur) };
        while !use_ref.is_null() {
            let user = unsafe { LLVMGetUser(use_ref) };
            use_ref = unsafe { LLVMGetNextUse(use_ref) };
            if user.is_null() {
                return None;
            }
            if unsafe { !LLVMIsAInstruction(user).is_null() } {
                let bb = unsafe { LLVMGetInstructionParent(user) };
                if bb.is_null() {
                    return None;
                }
                let func_raw = unsafe { LLVMGetBasicBlockParent(bb) };
                let func = unsafe { FunctionValue::new(func_raw) }?;
                if !function_lazy_safe(func) {
                    return None;
                }
                if unsafe { !LLVMIsAPHINode(user).is_null() } {
                    let incoming = unsafe { LLVMCountIncoming(user) };
                    for i in 0..incoming {
                        if unsafe { LLVMGetIncomingValue(user, i) } == cur {
                            let pred_bb = unsafe { LLVMGetIncomingBlock(user, i) };
                            let pred_term = unsafe { LLVMGetBasicBlockTerminator(pred_bb) };
                            if pred_term.is_null()
                                || unsafe { !LLVMIsACatchSwitchInst(pred_term).is_null() }
                                || !block_lazy_allowed(func, pred_bb)
                            {
                                return None;
                            }
                            let key = pred_bb as usize;
                            if let std::collections::hash_map::Entry::Vacant(e) =
                                per_block.entry(key)
                            {
                                block_order.push(key);
                                e.insert((pred_bb, HashSet::new()));
                            }
                            per_block
                                .get_mut(&key)
                                .unwrap()
                                .1
                                .insert(pred_term as usize);
                        }
                    }
                } else if unsafe {
                    !LLVMIsAAllocaInst(user).is_null()
                        || !LLVMIsALandingPadInst(user).is_null()
                        || !LLVMIsACatchPadInst(user).is_null()
                        || !LLVMIsACleanupPadInst(user).is_null()
                } || !block_lazy_allowed(func, bb)
                {
                    return None;
                } else {
                    let key = bb as usize;
                    if let std::collections::hash_map::Entry::Vacant(e) = per_block.entry(key) {
                        block_order.push(key);
                        e.insert((bb, HashSet::new()));
                    }
                    per_block.get_mut(&key).unwrap().1.insert(user as usize);
                }
            } else if unsafe { !LLVMIsAConstantExpr(user).is_null() } {
                if visited_exprs.insert(user as usize) {
                    worklist.push(user);
                }
            } else {
                // Escapes to a global initializer, alias, or static table.
                return None;
            }
        }
    }

    if block_order.is_empty() {
        return None;
    }

    let mut result = Vec::with_capacity(block_order.len());
    for key in block_order {
        let (bb, targets) = &per_block[&key];
        let mut inst = unsafe { LLVMGetFirstInstruction(*bb) };
        let mut earliest = None;
        while !inst.is_null() {
            if targets.contains(&(inst as usize)) {
                earliest = unsafe { Some(InstructionValue::new(inst)) };
                break;
            }
            inst = unsafe { LLVMGetNextInstruction(inst) };
        }
        result.push(earliest?);
    }
    Some(result)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StackSiteKind {
    Call,
    InvokeLandingPad,
    InvokeCleanupPad,
    InvokeCatchSwitch,
    LocalReadFunction,
}

struct StackSite<'ctx> {
    func: FunctionValue<'ctx>,
    call: Option<InstructionValue<'ctx>>,
    arg_indices: Vec<u32>,
    min_align: u32,
    clear_tail_calls: Vec<InstructionValue<'ctx>>,
    kind: StackSiteKind,
}

fn is_known_readonly_nocapture_sink(callee_name: &str, arg_index: u32) -> bool {
    match callee_name {
        "puts" | "strlen" | "strnlen" | "fputs" | "fwrite" => arg_index == 0,
        "strcmp" | "strncmp" | "memcmp" | "bcmp" => arg_index == 0 || arg_index == 1,
        "printf" | "fprintf" | "snprintf" => true,
        other if other.starts_with("llvm.memcpy.") || other.starts_with("llvm.memmove.") => {
            arg_index == 1
        }
        _ => false,
    }
}

fn is_supported_stack_load_type(ty: llvm_sys::prelude::LLVMTypeRef) -> bool {
    use llvm_sys::core::{LLVMGetElementType, LLVMGetTypeKind};
    use llvm_sys::LLVMTypeKind;
    let kind = unsafe { LLVMGetTypeKind(ty) };
    if kind == LLVMTypeKind::LLVMIntegerTypeKind {
        return true;
    }
    if kind == LLVMTypeKind::LLVMVectorTypeKind {
        let elem = unsafe { LLVMGetElementType(ty) };
        return !elem.is_null()
            && unsafe { LLVMGetTypeKind(elem) } == LLVMTypeKind::LLVMIntegerTypeKind;
    }
    false
}

fn is_same_base_ptr_icmp(inst: llvm_sys::prelude::LLVMValueRef) -> bool {
    use llvm_sys::core::{LLVMGetICmpPredicate, LLVMIsAICmpInst};
    use llvm_sys::LLVMIntPredicate;
    if unsafe { LLVMIsAICmpInst(inst).is_null() } {
        return false;
    }
    matches!(
        unsafe { LLVMGetICmpPredicate(inst) },
        LLVMIntPredicate::LLVMIntEQ
            | LLVMIntPredicate::LLVMIntNE
            | LLVMIntPredicate::LLVMIntULT
            | LLVMIntPredicate::LLVMIntULE
            | LLVMIntPredicate::LLVMIntUGT
            | LLVMIntPredicate::LLVMIntUGE
    )
}

fn verify_same_base_icmps(
    visited_vals: &HashSet<usize>,
    phi_selects: &[llvm_sys::prelude::LLVMValueRef],
    pending_icmps: &[llvm_sys::prelude::LLVMValueRef],
    has_non_inbounds_gep: bool,
) -> bool {
    use llvm_sys::core::{
        LLVMCountIncoming, LLVMGetICmpPredicate, LLVMGetIncomingValue, LLVMGetOperand,
        LLVMIsAPHINode,
    };
    use llvm_sys::LLVMIntPredicate;
    if pending_icmps.is_empty() {
        return true;
    }
    if has_non_inbounds_gep
        && pending_icmps.iter().any(|&cmp| {
            !matches!(
                unsafe { LLVMGetICmpPredicate(cmp) },
                LLVMIntPredicate::LLVMIntEQ | LLVMIntPredicate::LLVMIntNE
            )
        })
    {
        return false;
    }
    for &ps in phi_selects {
        if unsafe { !LLVMIsAPHINode(ps).is_null() } {
            let count = unsafe { LLVMCountIncoming(ps) };
            for i in 0..count {
                let incoming = unsafe { LLVMGetIncomingValue(ps, i) };
                if !visited_vals.contains(&(incoming as usize)) {
                    return false;
                }
            }
        } else {
            let t_val = unsafe { LLVMGetOperand(ps, 1) };
            let f_val = unsafe { LLVMGetOperand(ps, 2) };
            if !visited_vals.contains(&(t_val as usize))
                || !visited_vals.contains(&(f_val as usize))
            {
                return false;
            }
        }
    }
    for &cmp in pending_icmps {
        let lhs = unsafe { LLVMGetOperand(cmp, 0) };
        let rhs = unsafe { LLVMGetOperand(cmp, 1) };
        if !visited_vals.contains(&(lhs as usize)) || !visited_vals.contains(&(rhs as usize)) {
            return false;
        }
    }
    true
}

/// Bounded read-only non-escaping analysis for module-local defined callees
/// (for example Rust `&[u8]`/`&str` helpers whose `slice::iter()` pointer-end
/// `icmp` causes LLVM to infer `captures(address)` instead of `captures(none)`).
/// Returns the maximum required alignment (<= 64) observed on loads/sub-calls.
fn defined_callee_param_readonly_non_escaping(
    callee: llvm_sys::prelude::LLVMValueRef,
    arg_index: u32,
    depth: u8,
) -> Option<u32> {
    use llvm_sys::core::{
        LLVMCountBasicBlocks, LLVMCountParams, LLVMGetAlignment, LLVMGetCallSiteEnumAttribute,
        LLVMGetCalledValue, LLVMGetEnumAttributeAtIndex, LLVMGetEnumAttributeValue,
        LLVMGetFirstUse, LLVMGetLinkage, LLVMGetNextUse, LLVMGetNumArgOperands,
        LLVMGetNumOperandBundles, LLVMGetNumOperands, LLVMGetOperand, LLVMGetOrdering,
        LLVMGetParam, LLVMGetPointerAddressSpace, LLVMGetTailCallKind, LLVMGetTypeKind,
        LLVMGetUser, LLVMGetValueName2, LLVMGetVisibility, LLVMGetVolatile, LLVMGlobalGetValueType,
        LLVMIsAAddrSpaceCastInst, LLVMIsABitCastInst, LLVMIsACallInst, LLVMIsAFunction,
        LLVMIsAGetElementPtrInst, LLVMIsAInstruction, LLVMIsAInvokeInst, LLVMIsALoadInst,
        LLVMIsAPHINode, LLVMIsASelectInst, LLVMIsFunctionVarArg, LLVMIsInBounds, LLVMTypeOf,
    };
    use llvm_sys::{
        LLVMAtomicOrdering, LLVMLinkage, LLVMTailCallKind, LLVMTypeKind, LLVMVisibility,
    };

    const MAX_VISITED: usize = 256;
    if depth >= 2 || callee.is_null() || unsafe { LLVMIsAFunction(callee).is_null() } {
        return None;
    }
    if unsafe { LLVMCountBasicBlocks(callee) } == 0 {
        return None;
    }
    let linkage = unsafe { LLVMGetLinkage(callee) };
    let exact_local = matches!(
        linkage,
        LLVMLinkage::LLVMInternalLinkage | LLVMLinkage::LLVMPrivateLinkage
    ) || (linkage == LLVMLinkage::LLVMExternalLinkage
        && matches!(
            unsafe { LLVMGetVisibility(callee) },
            LLVMVisibility::LLVMHiddenVisibility | LLVMVisibility::LLVMProtectedVisibility
        ));
    if !exact_local {
        return None;
    }
    let fn_ty = unsafe { LLVMGlobalGetValueType(callee) };
    if fn_ty.is_null() || unsafe { LLVMIsFunctionVarArg(fn_ty) != 0 } {
        return None;
    }
    if arg_index >= unsafe { LLVMCountParams(callee) } {
        return None;
    }
    let param = unsafe { LLVMGetParam(callee, arg_index) };
    let param_ty = unsafe { LLVMTypeOf(param) };
    if unsafe { LLVMGetTypeKind(param_ty) } != LLVMTypeKind::LLVMPointerTypeKind
        || unsafe { LLVMGetPointerAddressSpace(param_ty) } != 0
    {
        return None;
    }

    let align_id = Attribute::get_named_enum_kind_id("align");
    let mut min_align = 1u32;
    let mut has_non_inbounds_gep = false;
    let mut visited_vals: HashSet<usize> = HashSet::new();
    let mut worklist: Vec<llvm_sys::prelude::LLVMValueRef> = vec![param];
    let mut phi_selects: Vec<llvm_sys::prelude::LLVMValueRef> = Vec::new();
    let mut pending_icmps: Vec<llvm_sys::prelude::LLVMValueRef> = Vec::new();
    visited_vals.insert(param as usize);

    while let Some(val) = worklist.pop() {
        let mut u = unsafe { LLVMGetFirstUse(val) };
        while !u.is_null() {
            let user = unsafe { LLVMGetUser(u) };
            u = unsafe { LLVMGetNextUse(u) };
            if user.is_null() || unsafe { LLVMIsAInstruction(user).is_null() } {
                return None;
            }
            let num_ops = unsafe { LLVMGetNumOperands(user) } as u32;
            let mut matched_ops: Vec<u32> = Vec::new();
            for op_idx in 0..num_ops {
                if unsafe { LLVMGetOperand(user, op_idx) } == val {
                    matched_ops.push(op_idx);
                }
            }
            if matched_ops.is_empty() {
                return None;
            }

            if unsafe { !LLVMIsAGetElementPtrInst(user).is_null() } {
                if matched_ops.iter().any(|&idx| idx != 0) {
                    return None;
                }
                if unsafe { LLVMIsInBounds(user) == 0 } {
                    has_non_inbounds_gep = true;
                }
                if visited_vals.insert(user as usize) {
                    if visited_vals.len() > MAX_VISITED {
                        return None;
                    }
                    worklist.push(user);
                }
            } else if unsafe { !LLVMIsABitCastInst(user).is_null() } {
                if visited_vals.insert(user as usize) {
                    if visited_vals.len() > MAX_VISITED {
                        return None;
                    }
                    worklist.push(user);
                }
            } else if unsafe { !LLVMIsAAddrSpaceCastInst(user).is_null() } {
                let res_ty = unsafe { LLVMTypeOf(user) };
                if unsafe { LLVMGetTypeKind(res_ty) } != LLVMTypeKind::LLVMPointerTypeKind
                    || unsafe { LLVMGetPointerAddressSpace(res_ty) } != 0
                {
                    return None;
                }
                if visited_vals.insert(user as usize) {
                    if visited_vals.len() > MAX_VISITED {
                        return None;
                    }
                    worklist.push(user);
                }
            } else if unsafe { !LLVMIsASelectInst(user).is_null() } {
                if matched_ops.iter().any(|&idx| idx == 0) {
                    return None;
                }
                if visited_vals.insert(user as usize) {
                    if visited_vals.len() > MAX_VISITED {
                        return None;
                    }
                    phi_selects.push(user);
                    worklist.push(user);
                }
            } else if unsafe { !LLVMIsAPHINode(user).is_null() } {
                if visited_vals.insert(user as usize) {
                    if visited_vals.len() > MAX_VISITED {
                        return None;
                    }
                    phi_selects.push(user);
                    worklist.push(user);
                }
            } else if unsafe { !LLVMIsALoadInst(user).is_null() } {
                if matched_ops.iter().any(|&idx| idx != 0) {
                    return None;
                }
                let is_vol = unsafe { LLVMGetVolatile(user) != 0 };
                let ord = unsafe { LLVMGetOrdering(user) };
                if is_vol
                    || ord != LLVMAtomicOrdering::LLVMAtomicOrderingNotAtomic
                    || !is_supported_stack_load_type(unsafe { LLVMTypeOf(user) })
                {
                    return None;
                }
                let load_align = unsafe { LLVMGetAlignment(user) };
                if load_align > 64 {
                    return None;
                }
                min_align = min_align.max(load_align);
            } else if is_same_base_ptr_icmp(user) {
                pending_icmps.push(user);
            } else if unsafe {
                !LLVMIsACallInst(user).is_null() || !LLVMIsAInvokeInst(user).is_null()
            } {
                if unsafe {
                    (!LLVMIsACallInst(user).is_null()
                        && LLVMGetTailCallKind(user) == LLVMTailCallKind::LLVMTailCallKindMustTail)
                        || LLVMGetNumOperandBundles(user) != 0
                } {
                    return None;
                }
                let sub_callee = unsafe { LLVMGetCalledValue(user) };
                if sub_callee.is_null() || unsafe { LLVMIsAFunction(sub_callee).is_null() } {
                    return None;
                }
                let mut name_len = 0usize;
                let name_ptr = unsafe { LLVMGetValueName2(sub_callee, &mut name_len) };
                if name_ptr.is_null() || name_len == 0 {
                    return None;
                }
                let Ok(sub_name) = std::str::from_utf8(unsafe {
                    std::slice::from_raw_parts(name_ptr.cast(), name_len)
                }) else {
                    return None;
                };
                let num_args = unsafe { LLVMGetNumArgOperands(user) };
                for &op_idx in &matched_ops {
                    if op_idx >= num_args {
                        return None;
                    }
                    if !is_known_readonly_nocapture_sink(sub_name, op_idx)
                        && !param_has_readonly_nocapture(user, sub_callee, op_idx)
                    {
                        let sub_align = defined_callee_param_readonly_non_escaping(
                            sub_callee,
                            op_idx,
                            depth + 1,
                        )?;
                        min_align = min_align.max(sub_align);
                    }
                    for align_attr in [
                        unsafe { LLVMGetCallSiteEnumAttribute(user, op_idx + 1, align_id) },
                        unsafe { LLVMGetEnumAttributeAtIndex(sub_callee, op_idx + 1, align_id) },
                    ] {
                        if !align_attr.is_null() {
                            let param_align =
                                unsafe { LLVMGetEnumAttributeValue(align_attr) } as u32;
                            if param_align > 64 {
                                return None;
                            }
                            min_align = min_align.max(param_align);
                        }
                    }
                }
            } else {
                return None;
            }
        }
    }

    verify_same_base_icmps(
        &visited_vals,
        &phi_selects,
        &pending_icmps,
        has_non_inbounds_gep,
    )
    .then_some(min_align)
}

fn param_has_readonly_nocapture(
    call_or_invoke: llvm_sys::prelude::LLVMValueRef,
    callee: llvm_sys::prelude::LLVMValueRef,
    arg_index: u32,
) -> bool {
    use llvm_sys::core::{
        LLVMGetCallSiteEnumAttribute, LLVMGetEnumAttributeAtIndex, LLVMGetEnumAttributeValue,
    };
    let readonly_id = Attribute::get_named_enum_kind_id("readonly");
    let captures_id = Attribute::get_named_enum_kind_id("captures");
    let attr_idx = arg_index + 1;
    let is_readonly = unsafe {
        !LLVMGetCallSiteEnumAttribute(call_or_invoke, attr_idx, readonly_id).is_null()
            || !LLVMGetEnumAttributeAtIndex(callee, attr_idx, readonly_id).is_null()
    };
    if !is_readonly {
        return false;
    }
    let cs_cap = unsafe { LLVMGetCallSiteEnumAttribute(call_or_invoke, attr_idx, captures_id) };
    if !cs_cap.is_null() && unsafe { LLVMGetEnumAttributeValue(cs_cap) } == 0 {
        return true;
    }
    let fn_cap = unsafe { LLVMGetEnumAttributeAtIndex(callee, attr_idx, captures_id) };
    !fn_cap.is_null() && unsafe { LLVMGetEnumAttributeValue(fn_cap) } == 0
}

fn first_non_phi_instruction(
    bb: llvm_sys::prelude::LLVMBasicBlockRef,
) -> Option<llvm_sys::prelude::LLVMValueRef> {
    use llvm_sys::core::{LLVMGetFirstInstruction, LLVMGetNextInstruction, LLVMIsAPHINode};
    let mut inst = unsafe { LLVMGetFirstInstruction(bb) };
    while !inst.is_null() {
        if unsafe { LLVMIsAPHINode(inst).is_null() } {
            return Some(inst);
        }
        inst = unsafe { LLVMGetNextInstruction(inst) };
    }
    None
}

fn function_stack_safe(function: FunctionValue<'_>) -> bool {
    use llvm_sys::core::{
        LLVMGetCalledValue, LLVMGetEnumAttributeAtIndex, LLVMGetFirstBasicBlock,
        LLVMGetFirstInstruction, LLVMGetNextBasicBlock, LLVMGetNextInstruction, LLVMGetSection,
        LLVMGetStringAttributeAtIndex, LLVMGetValueName2, LLVMIsACallInst, LLVMIsAFunction,
        LLVMIsAInvokeInst,
    };
    if function.get_first_basic_block().is_none()
        || !matches!(
            function.get_linkage(),
            Linkage::External | Linkage::Internal | Linkage::Private
        )
        || !unsafe { llvm_sys::comdat::LLVMGetComdat(function.as_value_ref()) }.is_null()
        || function
            .get_string_attribute(AttributeLoc::Function, "lyra.no_obfuscate")
            .is_some()
        || function
            .get_string_attribute(AttributeLoc::Function, "lyra.vm")
            .is_some()
        || function
            .get_string_attribute(AttributeLoc::Function, "lyra.runtime")
            .is_some()
    {
        return false;
    }
    if let Ok(name) = function.get_name().to_str() {
        if name.starts_with("llvm.") || name == "rust_eh_personality" {
            return false;
        }
    }
    let raw = function.as_value_ref();
    unsafe {
        let mut bb = LLVMGetFirstBasicBlock(raw);
        while !bb.is_null() {
            let mut inst = LLVMGetFirstInstruction(bb);
            while !inst.is_null() {
                if !LLVMIsACallInst(inst).is_null() || !LLVMIsAInvokeInst(inst).is_null() {
                    let callee = LLVMGetCalledValue(inst);
                    if !callee.is_null() && !LLVMIsAFunction(callee).is_null() {
                        let mut len = 0usize;
                        let ptr = LLVMGetValueName2(callee, &mut len);
                        if !ptr.is_null() && len >= 10 {
                            let bytes = std::slice::from_raw_parts(ptr.cast::<u8>(), len);
                            if bytes.starts_with(b"llvm.coro.") {
                                return false;
                            }
                        }
                    }
                }
                inst = LLVMGetNextInstruction(inst);
            }
            bb = LLVMGetNextBasicBlock(bb);
        }
        let section = LLVMGetSection(raw);
        if !section.is_null() {
            let bytes = std::ffi::CStr::from_ptr(section).to_bytes();
            if marked_preinit_section(bytes) {
                return false;
            }
        }
        for attr_name in [
            "naked",
            "returns_twice",
            "convergent",
            "presplitcoroutine",
            "optnone",
            "speculatable",
            "readnone",
            "readonly",
            "argmemonly",
            "inaccessiblememonly",
            "inaccessiblemem_or_argmemonly",
        ] {
            let kind = Attribute::get_named_enum_kind_id(attr_name);
            if kind != 0
                && !LLVMGetEnumAttributeAtIndex(raw, llvm_sys::LLVMAttributeFunctionIndex, kind)
                    .is_null()
            {
                return false;
            }
        }
        let mem_kind = Attribute::get_named_enum_kind_id("memory");
        if mem_kind != 0 {
            let mem_attr =
                LLVMGetEnumAttributeAtIndex(raw, llvm_sys::LLVMAttributeFunctionIndex, mem_kind);
            if !mem_attr.is_null() {
                // LLVM 23 MemoryEffects (IRMemLocation::InaccessibleMem = 1, 2 bits/loc):
                // stack decryption only reads immutable constant globals and reads/writes
                // a private stack alloca plus a volatile stack wipe (inaccessiblemem:
                // readwrite). Reject restrictive memory(...) without inaccessiblemem: rw.
                let effects = llvm_sys::core::LLVMGetEnumAttributeValue(mem_attr);
                let inacc_mr = (effects >> 2) & 0x3;
                if inacc_mr != 0x3 {
                    return false;
                }
            }
        }
        let thunk = LLVMGetStringAttributeAtIndex(
            raw,
            llvm_sys::LLVMAttributeFunctionIndex,
            c"thunk".as_ptr(),
            5,
        );
        if !thunk.is_null() {
            return false;
        }
    }
    true
}

fn collect_stack_sites<'ctx>(global: GlobalValue<'ctx>) -> Option<Vec<StackSite<'ctx>>> {
    if let Some(sites) = collect_direct_call_stack_sites(global) {
        return Some(sites);
    }
    collect_local_read_stack_sites(global)
}

fn collect_direct_call_stack_sites<'ctx>(
    global: GlobalValue<'ctx>,
) -> Option<Vec<StackSite<'ctx>>> {
    use llvm_sys::core::{
        LLVMGetBasicBlockParent, LLVMGetCallSiteEnumAttribute, LLVMGetCalledValue,
        LLVMGetEnumAttributeAtIndex, LLVMGetFirstUse, LLVMGetInstructionParent, LLVMGetNextUse,
        LLVMGetNormalDest, LLVMGetNumArgOperands, LLVMGetNumOperandBundles, LLVMGetOperand,
        LLVMGetTailCallKind, LLVMGetUnwindDest, LLVMGetUser, LLVMGetValueName2, LLVMIsACallInst,
        LLVMIsACleanupPadInst, LLVMIsAFunction, LLVMIsAInvokeInst, LLVMIsALandingPadInst,
    };
    use llvm_sys::{LLVMAttributeFunctionIndex, LLVMTailCallKind};

    let align_id = Attribute::get_named_enum_kind_id("align");
    let global_align = global.get_alignment();
    if global_align > 64 {
        return None;
    }
    let nounwind_id = Attribute::get_named_enum_kind_id("nounwind");
    let global_ref = global.as_value_ref();
    let mut sites_by_call: HashMap<usize, StackSite<'ctx>> = HashMap::new();
    let mut call_order: Vec<usize> = Vec::new();

    let mut use_ref = unsafe { LLVMGetFirstUse(global_ref) };
    while !use_ref.is_null() {
        let user = unsafe { LLVMGetUser(use_ref) };
        use_ref = unsafe { LLVMGetNextUse(use_ref) };
        if user.is_null() {
            return None;
        }
        let is_call = unsafe { !LLVMIsACallInst(user).is_null() };
        let is_invoke = unsafe { !LLVMIsAInvokeInst(user).is_null() };
        if !is_call && !is_invoke {
            // Any non-call/invoke use (global initializer, GEP, PHI, store, return, etc.)
            // may escape or observe pointer identity: fall back safely.
            return None;
        }
        if is_call
            && unsafe { LLVMGetTailCallKind(user) == LLVMTailCallKind::LLVMTailCallKindMustTail }
        {
            return None;
        }
        if unsafe { LLVMGetNumOperandBundles(user) != 0 } {
            // Avoid rewriting calls/invokes inside nested funclet operand bundles.
            return None;
        }
        let bb = unsafe { LLVMGetInstructionParent(user) };
        if bb.is_null() {
            return None;
        }
        let func_raw = unsafe { LLVMGetBasicBlockParent(bb) };
        let func = unsafe { FunctionValue::new(func_raw) }?;
        if !function_stack_safe(func) {
            return None;
        }
        let callee = unsafe { LLVMGetCalledValue(user) };
        if callee.is_null() || unsafe { LLVMIsAFunction(callee).is_null() } {
            return None;
        }
        let site_kind = if is_call {
            // Require nounwind on CallInst so normal control flow always reaches the wipe.
            let is_nounwind = unsafe {
                !LLVMGetCallSiteEnumAttribute(user, LLVMAttributeFunctionIndex, nounwind_id)
                    .is_null()
                    || !LLVMGetEnumAttributeAtIndex(callee, LLVMAttributeFunctionIndex, nounwind_id)
                        .is_null()
            };
            if !is_nounwind {
                return None;
            }
            StackSiteKind::Call
        } else {
            let normal_bb = unsafe { LLVMGetNormalDest(user) };
            let unwind_bb = unsafe { LLVMGetUnwindDest(user) };
            if normal_bb.is_null() || unwind_bb.is_null() || normal_bb == unwind_bb {
                return None;
            }
            let pad = first_non_phi_instruction(unwind_bb)?;
            if unsafe { !LLVMIsALandingPadInst(pad).is_null() } {
                StackSiteKind::InvokeLandingPad
            } else if unsafe { !LLVMIsACleanupPadInst(pad).is_null() } {
                StackSiteKind::InvokeCleanupPad
            } else if unsafe {
                !llvm_sys::core::LLVMIsACatchSwitchInst(pad).is_null()
                    && llvm_sys::core::LLVMGetNumOperandBundles(user) == 0
                    && !llvm_sys::core::LLVMIsAConstantTokenNone(LLVMGetOperand(pad, 0)).is_null()
            } {
                // Tier 75: entry-level Windows MSVC invoke unwinding to a
                // `catchswitch within none` gets a cleanuppad trampoline that
                // wipes the stack buffer on both caught and uncaught unwinds.
                StackSiteKind::InvokeCatchSwitch
            } else {
                return None;
            }
        };
        let mut name_len = 0usize;
        let name_ptr = unsafe { LLVMGetValueName2(callee, &mut name_len) };
        if name_ptr.is_null() || name_len == 0 {
            return None;
        }
        let callee_name =
            std::str::from_utf8(unsafe { std::slice::from_raw_parts(name_ptr.cast(), name_len) })
                .ok()?;
        let num_args = unsafe { LLVMGetNumArgOperands(user) };
        let mut matched_indices = Vec::new();
        let mut min_align = global_align.max(1);
        for idx in 0..num_args {
            if unsafe { LLVMGetOperand(user, idx) } == global_ref {
                if !is_known_readonly_nocapture_sink(callee_name, idx)
                    && !param_has_readonly_nocapture(user, callee, idx)
                {
                    let callee_align = defined_callee_param_readonly_non_escaping(callee, idx, 0)?;
                    min_align = min_align.max(callee_align);
                }
                for align_attr in [
                    unsafe { LLVMGetCallSiteEnumAttribute(user, idx + 1, align_id) },
                    unsafe { LLVMGetEnumAttributeAtIndex(callee, idx + 1, align_id) },
                ] {
                    if !align_attr.is_null() {
                        let param_align =
                            unsafe { llvm_sys::core::LLVMGetEnumAttributeValue(align_attr) } as u32;
                        if param_align > 64 {
                            return None;
                        }
                        min_align = min_align.max(param_align);
                    }
                }
                matched_indices.push(idx);
            }
        }
        if matched_indices.is_empty() {
            return None;
        }
        let key = user as usize;
        if !sites_by_call.contains_key(&key) {
            call_order.push(key);
            sites_by_call.insert(
                key,
                StackSite {
                    func,
                    call: Some(unsafe { InstructionValue::new(user) }),
                    arg_indices: matched_indices,
                    min_align,
                    clear_tail_calls: Vec::new(),
                    kind: site_kind,
                },
            );
        }
    }

    if call_order.is_empty() {
        return None;
    }
    Some(
        call_order
            .into_iter()
            .map(|k| sites_by_call.remove(&k).unwrap())
            .collect(),
    )
}

fn function_all_exits_return_without_unwind(func: FunctionValue<'_>) -> bool {
    use llvm_sys::core::{
        LLVMGetCallSiteEnumAttribute, LLVMGetCalledValue, LLVMGetEnumAttributeAtIndex,
        LLVMGetFirstBasicBlock, LLVMGetFirstInstruction, LLVMGetNextBasicBlock,
        LLVMGetNextInstruction, LLVMGetTailCallKind, LLVMIsACallBrInst, LLVMIsACallInst,
        LLVMIsACatchPadInst, LLVMIsACatchSwitchInst, LLVMIsACleanupPadInst, LLVMIsAFunction,
        LLVMIsAIndirectBrInst, LLVMIsAInvokeInst, LLVMIsALandingPadInst, LLVMIsAResumeInst,
        LLVMIsAReturnInst,
    };
    use llvm_sys::{LLVMAttributeFunctionIndex, LLVMTailCallKind};

    let nounwind_id = Attribute::get_named_enum_kind_id("nounwind");
    let raw = func.as_value_ref();
    let fn_nounwind = unsafe {
        !LLVMGetEnumAttributeAtIndex(raw, LLVMAttributeFunctionIndex, nounwind_id).is_null()
    };
    let mut return_count = 0usize;
    unsafe {
        let mut bb = LLVMGetFirstBasicBlock(raw);
        while !bb.is_null() {
            let mut inst = LLVMGetFirstInstruction(bb);
            while !inst.is_null() {
                if !LLVMIsAReturnInst(inst).is_null() {
                    return_count += 1;
                } else if !LLVMIsAInvokeInst(inst).is_null()
                    || !LLVMIsALandingPadInst(inst).is_null()
                    || !LLVMIsACleanupPadInst(inst).is_null()
                    || !LLVMIsACatchSwitchInst(inst).is_null()
                    || !LLVMIsACatchPadInst(inst).is_null()
                    || !LLVMIsAResumeInst(inst).is_null()
                    || !LLVMIsAIndirectBrInst(inst).is_null()
                    || !LLVMIsACallBrInst(inst).is_null()
                {
                    return false;
                } else if !LLVMIsACallInst(inst).is_null() {
                    if LLVMGetTailCallKind(inst) == LLVMTailCallKind::LLVMTailCallKindMustTail {
                        return false;
                    }
                    if !fn_nounwind {
                        let callee = LLVMGetCalledValue(inst);
                        let call_nw = !LLVMGetCallSiteEnumAttribute(
                            inst,
                            LLVMAttributeFunctionIndex,
                            nounwind_id,
                        )
                        .is_null();
                        let callee_nw = !callee.is_null()
                            && !LLVMIsAFunction(callee).is_null()
                            && !LLVMGetEnumAttributeAtIndex(
                                callee,
                                LLVMAttributeFunctionIndex,
                                nounwind_id,
                            )
                            .is_null();
                        if !call_nw && !callee_nw {
                            return false;
                        }
                    }
                }
                inst = LLVMGetNextInstruction(inst);
            }
            bb = LLVMGetNextBasicBlock(bb);
        }
    }
    return_count > 0
}

fn collect_local_read_stack_sites<'ctx>(global: GlobalValue<'ctx>) -> Option<Vec<StackSite<'ctx>>> {
    use llvm_sys::core::{
        LLVMGetBasicBlockParent, LLVMGetCallSiteEnumAttribute, LLVMGetCalledValue,
        LLVMGetEnumAttributeAtIndex, LLVMGetEnumAttributeValue, LLVMGetFirstUse,
        LLVMGetInstructionParent, LLVMGetNextUse, LLVMGetNumArgOperands, LLVMGetNumOperandBundles,
        LLVMGetNumOperands, LLVMGetOperand, LLVMGetOrdering, LLVMGetPointerAddressSpace,
        LLVMGetTailCallKind, LLVMGetTypeKind, LLVMGetUser, LLVMGetValueName2, LLVMGetVolatile,
        LLVMIsAAddrSpaceCastInst, LLVMIsABitCastInst, LLVMIsACallInst, LLVMIsAFunction,
        LLVMIsAGetElementPtrInst, LLVMIsAInstruction, LLVMIsALoadInst, LLVMIsAPHINode,
        LLVMIsASelectInst, LLVMTypeOf,
    };
    use llvm_sys::{
        LLVMAtomicOrdering, LLVMAttributeFunctionIndex, LLVMTailCallKind, LLVMTypeKind,
    };

    let global_align = global.get_alignment();
    if global_align > 64 {
        return None;
    }
    let align_id = Attribute::get_named_enum_kind_id("align");
    let nounwind_id = Attribute::get_named_enum_kind_id("nounwind");
    let global_ref = global.as_value_ref();

    let mut fn_order: Vec<usize> = Vec::new();
    let mut fn_map: HashMap<usize, FunctionValue<'ctx>> = HashMap::new();
    let mut use_ref = unsafe { LLVMGetFirstUse(global_ref) };
    while !use_ref.is_null() {
        let user = unsafe { LLVMGetUser(use_ref) };
        use_ref = unsafe { LLVMGetNextUse(use_ref) };
        if user.is_null() || unsafe { LLVMIsAInstruction(user).is_null() } {
            // ConstantExpr, global initializer, or non-instruction use: fall back safely.
            return None;
        }
        let bb = unsafe { LLVMGetInstructionParent(user) };
        if bb.is_null() {
            return None;
        }
        let func_raw = unsafe { LLVMGetBasicBlockParent(bb) };
        let func = unsafe { FunctionValue::new(func_raw) }?;
        let key = func_raw as usize;
        if let std::collections::hash_map::Entry::Vacant(e) = fn_map.entry(key) {
            fn_order.push(key);
            e.insert(func);
        }
    }

    if fn_order.is_empty() {
        return None;
    }

    let mut sites = Vec::with_capacity(fn_order.len());
    for fn_key in fn_order {
        let func = *fn_map.get(&fn_key)?;
        let func_raw = func.as_value_ref();
        if !function_stack_safe(func) || !function_all_exits_return_without_unwind(func) {
            return None;
        }

        let mut min_align = global_align.max(1);
        let mut has_non_inbounds_gep = false;
        let mut clear_tail_calls: Vec<InstructionValue<'ctx>> = Vec::new();
        let mut clear_tail_seen: HashSet<usize> = HashSet::new();
        let mut visited_vals: HashSet<usize> = HashSet::new();
        let mut phi_selects: Vec<llvm_sys::prelude::LLVMValueRef> = Vec::new();
        let mut pending_icmps: Vec<llvm_sys::prelude::LLVMValueRef> = Vec::new();
        let mut worklist: Vec<llvm_sys::prelude::LLVMValueRef> = vec![global_ref];
        visited_vals.insert(global_ref as usize);

        while let Some(val) = worklist.pop() {
            let mut u = unsafe { LLVMGetFirstUse(val) };
            while !u.is_null() {
                let user = unsafe { LLVMGetUser(u) };
                u = unsafe { LLVMGetNextUse(u) };
                if user.is_null() || unsafe { LLVMIsAInstruction(user).is_null() } {
                    return None;
                }
                let bb = unsafe { LLVMGetInstructionParent(user) };
                if bb.is_null() {
                    return None;
                }
                let parent_fn = unsafe { LLVMGetBasicBlockParent(bb) };
                if val == global_ref && parent_fn != func_raw {
                    continue;
                }
                if parent_fn != func_raw {
                    return None;
                }

                let num_ops = unsafe { LLVMGetNumOperands(user) } as u32;
                let mut matched_ops: Vec<u32> = Vec::new();
                for op_idx in 0..num_ops {
                    if unsafe { LLVMGetOperand(user, op_idx) } == val {
                        matched_ops.push(op_idx);
                    }
                }
                if matched_ops.is_empty() {
                    return None;
                }

                if unsafe { !LLVMIsAGetElementPtrInst(user).is_null() } {
                    if matched_ops.iter().any(|&idx| idx != 0) {
                        return None;
                    }
                    if unsafe { llvm_sys::core::LLVMIsInBounds(user) == 0 } {
                        has_non_inbounds_gep = true;
                    }
                    if visited_vals.insert(user as usize) {
                        worklist.push(user);
                    }
                } else if unsafe { !LLVMIsABitCastInst(user).is_null() } {
                    if visited_vals.insert(user as usize) {
                        worklist.push(user);
                    }
                } else if unsafe { !LLVMIsAAddrSpaceCastInst(user).is_null() } {
                    let res_ty = unsafe { LLVMTypeOf(user) };
                    if unsafe { LLVMGetTypeKind(res_ty) } != LLVMTypeKind::LLVMPointerTypeKind
                        || unsafe { LLVMGetPointerAddressSpace(res_ty) } != 0
                    {
                        return None;
                    }
                    if visited_vals.insert(user as usize) {
                        worklist.push(user);
                    }
                } else if unsafe { !LLVMIsASelectInst(user).is_null() } {
                    if matched_ops.iter().any(|&idx| idx == 0) {
                        return None;
                    }
                    if visited_vals.insert(user as usize) {
                        phi_selects.push(user);
                        worklist.push(user);
                    }
                } else if unsafe { !LLVMIsAPHINode(user).is_null() } {
                    if visited_vals.insert(user as usize) {
                        phi_selects.push(user);
                        worklist.push(user);
                    }
                } else if unsafe { !LLVMIsALoadInst(user).is_null() } {
                    if matched_ops.iter().any(|&idx| idx != 0) {
                        return None;
                    }
                    let is_vol = unsafe { LLVMGetVolatile(user) != 0 };
                    let ord = unsafe { LLVMGetOrdering(user) };
                    if is_vol
                        || ord != LLVMAtomicOrdering::LLVMAtomicOrderingNotAtomic
                        || !is_supported_stack_load_type(unsafe { LLVMTypeOf(user) })
                    {
                        return None;
                    }
                    let load_align = unsafe { llvm_sys::core::LLVMGetAlignment(user) };
                    if load_align > 64 {
                        return None;
                    }
                    min_align = min_align.max(load_align);
                } else if is_same_base_ptr_icmp(user) {
                    pending_icmps.push(user);
                } else if unsafe { !LLVMIsACallInst(user).is_null() } {
                    if unsafe {
                        LLVMGetTailCallKind(user) == LLVMTailCallKind::LLVMTailCallKindMustTail
                            || LLVMGetNumOperandBundles(user) != 0
                    } {
                        return None;
                    }
                    let callee = unsafe { LLVMGetCalledValue(user) };
                    if callee.is_null() || unsafe { LLVMIsAFunction(callee).is_null() } {
                        return None;
                    }
                    let is_nounwind = unsafe {
                        !LLVMGetCallSiteEnumAttribute(user, LLVMAttributeFunctionIndex, nounwind_id)
                            .is_null()
                            || !LLVMGetEnumAttributeAtIndex(
                                callee,
                                LLVMAttributeFunctionIndex,
                                nounwind_id,
                            )
                            .is_null()
                    };
                    if !is_nounwind {
                        return None;
                    }
                    let mut name_len = 0usize;
                    let name_ptr = unsafe { LLVMGetValueName2(callee, &mut name_len) };
                    if name_ptr.is_null() || name_len == 0 {
                        return None;
                    }
                    let callee_name = std::str::from_utf8(unsafe {
                        std::slice::from_raw_parts(name_ptr.cast(), name_len)
                    })
                    .ok()?;
                    let num_args = unsafe { LLVMGetNumArgOperands(user) };
                    for &op_idx in &matched_ops {
                        if op_idx >= num_args {
                            return None;
                        }
                        if !is_known_readonly_nocapture_sink(callee_name, op_idx)
                            && !param_has_readonly_nocapture(user, callee, op_idx)
                        {
                            let callee_align =
                                defined_callee_param_readonly_non_escaping(callee, op_idx, 0)?;
                            min_align = min_align.max(callee_align);
                        }
                        for align_attr in [
                            unsafe { LLVMGetCallSiteEnumAttribute(user, op_idx + 1, align_id) },
                            unsafe { LLVMGetEnumAttributeAtIndex(callee, op_idx + 1, align_id) },
                        ] {
                            if !align_attr.is_null() {
                                let param_align =
                                    unsafe { LLVMGetEnumAttributeValue(align_attr) } as u32;
                                if param_align > 64 {
                                    return None;
                                }
                                min_align = min_align.max(param_align);
                            }
                        }
                    }
                    if clear_tail_seen.insert(user as usize) {
                        clear_tail_calls.push(unsafe { InstructionValue::new(user) });
                    }
                } else {
                    // Reject Store, external/mismatched-base ICmp, PtrToInt, Return, Atomics, etc.
                    return None;
                }
            }
        }

        if !verify_same_base_icmps(
            &visited_vals,
            &phi_selects,
            &pending_icmps,
            has_non_inbounds_gep,
        ) {
            return None;
        }

        sites.push(StackSite {
            func,
            call: None,
            arg_indices: Vec::new(),
            min_align,
            clear_tail_calls,
            kind: StackSiteKind::LocalReadFunction,
        });
    }

    Some(sites)
}

#[derive(Clone, Copy)]
struct StackPermParams {
    start: u32,
    stride: u32,
    odd_mul: u8,
    odd_inv: u8,
    family: u8,
}

const STACK_PARAM_PERMS: [[usize; 8]; 6] = [
    [1, 2, 0, 7, 4, 3, 6, 5],
    [2, 0, 4, 1, 5, 7, 3, 6],
    [7, 3, 1, 0, 6, 2, 5, 4],
    [4, 5, 0, 2, 1, 6, 7, 3],
    [3, 1, 7, 5, 2, 0, 4, 6],
    [0, 1, 2, 3, 4, 5, 6, 7],
];

fn encode_stack_byte_family(
    plain: u8,
    xmask: u8,
    amask: u8,
    odd_mul: u8,
    family: u8,
    rot: u8,
) -> u8 {
    match family & 3 {
        0 => (plain ^ xmask).wrapping_mul(odd_mul).wrapping_add(amask),
        1 => plain.wrapping_add(amask).wrapping_mul(odd_mul) ^ xmask,
        2 => (plain.rotate_left(u32::from(rot)) ^ xmask)
            .wrapping_mul(odd_mul)
            .wrapping_add(amask),
        _ => {
            let t = xmask.wrapping_mul(xmask.wrapping_mul(2).wrapping_add(1)) ^ amask;
            (plain ^ t).wrapping_mul(odd_mul).wrapping_add(xmask)
        }
    }
}

fn emit_stack_decrypt_byte_family<'ctx>(
    context: &'ctx Context,
    builder: &inkwell::builder::Builder<'ctx>,
    c_byte: inkwell::values::IntValue<'ctx>,
    xmask: inkwell::values::IntValue<'ctx>,
    amask: inkwell::values::IntValue<'ctx>,
    odd_inv: inkwell::values::IntValue<'ctx>,
    family: u8,
    rot: u8,
) -> Result<inkwell::values::IntValue<'ctx>> {
    let i8_ty = context.i8_type();
    match family & 3 {
        0 => {
            let unadd = builder
                .build_int_sub(c_byte, amask, "unadd")
                .context("stack dec f0 unadd failed")?;
            let unaff = builder
                .build_int_mul(unadd, odd_inv, "unaff")
                .context("stack dec f0 unaff failed")?;
            builder
                .build_xor(unaff, xmask, "p")
                .context("stack dec f0 unxor failed")
        }
        1 => {
            let unx = builder
                .build_xor(c_byte, xmask, "unx")
                .context("stack dec f1 unxor failed")?;
            let unaff = builder
                .build_int_mul(unx, odd_inv, "unaff")
                .context("stack dec f1 unaff failed")?;
            builder
                .build_int_sub(unaff, amask, "p")
                .context("stack dec f1 unadd failed")
        }
        2 => {
            let r = u64::from((rot & 7).max(1));
            let unadd = builder
                .build_int_sub(c_byte, amask, "unadd")
                .context("stack dec f2 unadd failed")?;
            let unaff = builder
                .build_int_mul(unadd, odd_inv, "unaff")
                .context("stack dec f2 unaff failed")?;
            let unx = builder
                .build_xor(unaff, xmask, "unx")
                .context("stack dec f2 unxor failed")?;
            let shr = builder
                .build_right_shift(unx, i8_ty.const_int(r, false), false, "ror_r")
                .context("stack dec f2 shr failed")?;
            let shl = builder
                .build_left_shift(unx, i8_ty.const_int(8 - r, false), "ror_l")
                .context("stack dec f2 shl failed")?;
            builder
                .build_or(shr, shl, "p")
                .context("stack dec f2 ror failed")
        }
        _ => {
            let two_x_plus_1 = builder
                .build_int_add(
                    builder
                        .build_left_shift(xmask, i8_ty.const_int(1, false), "f3_2x")
                        .context("stack dec f3 shl failed")?,
                    i8_ty.const_int(1, false),
                    "f3_2x1",
                )
                .context("stack dec f3 add1 failed")?;
            let t_quad = builder
                .build_int_mul(xmask, two_x_plus_1, "f3_q")
                .context("stack dec f3 mul failed")?;
            let t = builder
                .build_xor(t_quad, amask, "f3_t")
                .context("stack dec f3 t failed")?;
            let unadd = builder
                .build_int_sub(c_byte, xmask, "unadd")
                .context("stack dec f3 unadd failed")?;
            let unaff = builder
                .build_int_mul(unadd, odd_inv, "unaff")
                .context("stack dec f3 unaff failed")?;
            builder
                .build_xor(unaff, t, "p")
                .context("stack dec f3 unxor failed")
        }
    }
}

fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

fn mod_inv_u8(a: u8) -> u8 {
    debug_assert!(a & 1 == 1, "mod_inv_u8 requires an odd multiplier");
    let mut x = 1u8;
    for _ in 0..4 {
        x = x.wrapping_mul(2u8.wrapping_sub(a.wrapping_mul(x)));
    }
    debug_assert_eq!(a.wrapping_mul(x), 1);
    x
}

fn derive_stack_perm_params(len: u32, rng: &mut impl RngExt) -> StackPermParams {
    let (start, stride) = if len <= 1 {
        (0, 1)
    } else if len == 2 {
        (1, 1)
    } else {
        let start = 1 + (rng.random::<u32>() % (len - 1));
        let base = 2 + (rng.random::<u32>() % (len - 2));
        let mut stride = len - 1;
        for off in 0..(len - 2) {
            let cand = 2 + ((base - 2 + off) % (len - 2));
            if gcd_u32(cand, len) == 1 {
                stride = cand;
                break;
            }
        }
        (start, stride)
    };
    let mut odd_mul = rng.random::<u8>() | 1;
    if odd_mul == 1 || odd_mul == 255 {
        odd_mul = 0x5d;
    }
    let odd_inv = mod_inv_u8(odd_mul);
    StackPermParams {
        start,
        stride,
        odd_mul,
        odd_inv,
        family: 0,
    }
}

fn reencode_stack_global_permuted<'ctx>(
    context: &'ctx Context,
    rec: &EncryptedString<'ctx>,
    perm: StackPermParams,
    cluster_specs: &[PolyClusterSpec; 4],
) -> Result<()> {
    let init = rec
        .global
        .get_initializer()
        .ok_or_else(|| anyhow::anyhow!("stack string global missing initializer"))?;
    let BasicValueEnum::ArrayValue(arr) = init else {
        anyhow::bail!("stack string global initializer is not a byte array");
    };
    let old_cipher = string_bytes(&arr)
        .ok_or_else(|| anyhow::anyhow!("stack string global initializer is not const bytes"))?;
    anyhow::ensure!(
        old_cipher.len() == rec.len as usize,
        "stack string global length mismatch"
    );
    let spec = &cluster_specs[rec.cluster as usize];
    let plain: Vec<u8> = old_cipher
        .iter()
        .enumerate()
        .map(|(i, &c)| decrypt_cluster_byte(c, i as u32, rec.key_seed, rec.key_step, spec))
        .collect();
    let len = rec.len;
    let mut new_cipher = vec![0u8; len as usize];
    let mut pos = perm.start;
    let stack_spec = &cluster_specs[0];
    for slot in new_cipher.iter_mut() {
        let (xmask, amask) = schedule_byte_masks_with_params(
            pos,
            rec.key_seed,
            rec.key_step,
            stack_spec.sched_mul,
            stack_spec.sh1,
            stack_spec.sh2,
            stack_spec.sh_add,
        );
        *slot = encode_stack_byte_family(
            plain[pos as usize],
            xmask,
            amask,
            perm.odd_mul,
            perm.family,
            stack_spec.rot,
        );
        pos += perm.stride;
        if pos >= len {
            pos -= len;
        }
    }
    let new_arr = context.const_string(&new_cipher, false);
    rec.global.set_initializer(&new_arr);
    rec.global.set_constant(true);
    Ok(())
}

struct PolymorphicStackDecoder<'ctx> {
    func: FunctionValue<'ctx>,
    family: u8,
    perm: [usize; 8],
}

fn permute_stack_args<'ctx>(
    canonical: [inkwell::values::BasicMetadataValueEnum<'ctx>; 8],
    perm: [usize; 8],
) -> [inkwell::values::BasicMetadataValueEnum<'ctx>; 8] {
    [
        canonical[perm[0]],
        canonical[perm[1]],
        canonical[perm[2]],
        canonical[perm[3]],
        canonical[perm[4]],
        canonical[perm[5]],
        canonical[perm[6]],
        canonical[perm[7]],
    ]
}

fn emit_inline_stack_decode<'ctx>(
    context: &'ctx Context,
    builder: &inkwell::builder::Builder<'ctx>,
    dst_ptr: inkwell::values::PointerValue<'ctx>,
    src_ptr: inkwell::values::PointerValue<'ctx>,
    rec: &EncryptedString<'ctx>,
    perm: StackPermParams,
    stack_spec: &PolyClusterSpec,
) -> Result<()> {
    let i8_ty = context.i8_type();
    let i32_ty = context.i32_type();
    let seed_val = i32_ty.const_int(u64::from(rec.key_seed), false);
    let step_val = i32_ty.const_int(u64::from(rec.key_step), false);
    let odd_inv = i8_ty.const_int(u64::from(perm.odd_inv), false);
    let mut pos = perm.start;
    for idx in 0..rec.len {
        let idx_v = i32_ty.const_int(u64::from(idx), false);
        let pos_v = i32_ty.const_int(u64::from(pos), false);
        let s_gep = unsafe { builder.build_in_bounds_gep(i8_ty, src_ptr, &[idx_v], "is") }
            .context("inline stack dec src gep failed")?;
        let d_gep = unsafe { builder.build_in_bounds_gep(i8_ty, dst_ptr, &[pos_v], "id") }
            .context("inline stack dec dst gep failed")?;
        let c_byte = builder
            .build_load(i8_ty, s_gep, "icb")
            .context("inline stack dec load failed")?
            .into_int_value();
        let (xmask, amask) = emit_schedule_masks_with_params(
            context,
            builder,
            pos_v,
            seed_val,
            step_val,
            stack_spec.sched_mul,
            stack_spec.sh1,
            stack_spec.sh2,
            stack_spec.sh_add,
        )?;
        let p_byte = emit_stack_decrypt_byte_family(
            context,
            builder,
            c_byte,
            xmask,
            amask,
            odd_inv,
            perm.family,
            stack_spec.rot,
        )?;
        builder
            .build_store(d_gep, p_byte)
            .context("inline stack dec store failed")?;
        pos += perm.stride;
        if pos >= rec.len {
            pos -= rec.len;
        }
    }
    Ok(())
}

fn build_stack_decrypt_function<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    name: &str,
    family: u8,
    perm: [usize; 8],
    stack_spec: &PolyClusterSpec,
) -> Result<FunctionValue<'ctx>> {
    let i8_ty = context.i8_type();
    let i32_ty = context.i32_type();
    let ptr_ty = context.ptr_type(AddressSpace::default());
    let canonical_tys: [inkwell::types::BasicMetadataTypeEnum<'ctx>; 8] = [
        ptr_ty.into(),
        ptr_ty.into(),
        i32_ty.into(),
        i32_ty.into(),
        i32_ty.into(),
        i32_ty.into(),
        i32_ty.into(),
        i8_ty.into(),
    ];
    let permuted_tys = [
        canonical_tys[perm[0]],
        canonical_tys[perm[1]],
        canonical_tys[perm[2]],
        canonical_tys[perm[3]],
        canonical_tys[perm[4]],
        canonical_tys[perm[5]],
        canonical_tys[perm[6]],
        canonical_tys[perm[7]],
    ];
    let fn_ty = context.void_type().fn_type(&permuted_tys, false);
    let f = module.add_function(name, fn_ty, None);
    f.set_linkage(Linkage::Internal);
    mark_runtime_helper(context, f);
    f.add_attribute(
        AttributeLoc::Function,
        context.create_enum_attribute(Attribute::get_named_enum_kind_id("noinline"), 0),
    );
    f.add_attribute(
        AttributeLoc::Function,
        context.create_enum_attribute(Attribute::get_named_enum_kind_id("nounwind"), 0),
    );

    let entry = context.append_basic_block(f, "entry");
    let cond_bb = context.append_basic_block(f, "cond");
    let body_bb = context.append_basic_block(f, "body");
    let exit_bb = context.append_basic_block(f, "exit");

    let builder = context.create_builder();
    let mut inv_pos = [0u32; 8];
    for (slot, &canon) in perm.iter().enumerate() {
        inv_pos[canon] = slot as u32;
    }
    let dst_ptr = f.get_nth_param(inv_pos[0]).unwrap().into_pointer_value();
    let src_ptr = f.get_nth_param(inv_pos[1]).unwrap().into_pointer_value();
    let len_val = f.get_nth_param(inv_pos[2]).unwrap().into_int_value();
    let seed_val = f.get_nth_param(inv_pos[3]).unwrap().into_int_value();
    let step_val = f.get_nth_param(inv_pos[4]).unwrap().into_int_value();
    let start_val = f.get_nth_param(inv_pos[5]).unwrap().into_int_value();
    let stride_val = f.get_nth_param(inv_pos[6]).unwrap().into_int_value();
    let odd_inv = f.get_nth_param(inv_pos[7]).unwrap().into_int_value();

    builder.position_at_end(entry);
    let idx_slot = builder
        .build_alloca(i32_ty, "i")
        .context("stack dec alloca failed")?;
    let pos_slot = builder
        .build_alloca(i32_ty, "pos")
        .context("stack dec pos alloca failed")?;
    builder
        .build_store(idx_slot, i32_ty.const_zero())
        .context("stack dec init store failed")?;
    builder
        .build_store(pos_slot, start_val)
        .context("stack dec pos store failed")?;
    builder
        .build_unconditional_branch(cond_bb)
        .context("stack dec br cond failed")?;

    builder.position_at_end(cond_bb);
    let idx = builder
        .build_load(i32_ty, idx_slot, "idx")
        .context("stack dec load idx failed")?
        .into_int_value();
    let cmp = builder
        .build_int_compare(inkwell::IntPredicate::ULT, idx, len_val, "cmp")
        .context("stack dec cmp failed")?;
    builder
        .build_conditional_branch(cmp, body_bb, exit_bb)
        .context("stack dec cbr failed")?;

    builder.position_at_end(body_bb);
    let pos = builder
        .build_load(i32_ty, pos_slot, "cur_pos")
        .context("stack dec load pos failed")?
        .into_int_value();
    let s_gep = unsafe { builder.build_in_bounds_gep(i8_ty, src_ptr, &[idx], "s") }
        .context("stack dec src gep failed")?;
    let d_gep = unsafe { builder.build_in_bounds_gep(i8_ty, dst_ptr, &[pos], "d") }
        .context("stack dec dst gep failed")?;
    let c_byte = builder
        .build_load(i8_ty, s_gep, "cb")
        .context("stack dec load c failed")?
        .into_int_value();
    let (xmask, amask) = emit_schedule_masks_with_params(
        context,
        &builder,
        pos,
        seed_val,
        step_val,
        stack_spec.sched_mul,
        stack_spec.sh1,
        stack_spec.sh2,
        stack_spec.sh_add,
    )?;
    let p_byte = emit_stack_decrypt_byte_family(
        context,
        &builder,
        c_byte,
        xmask,
        amask,
        odd_inv,
        family,
        stack_spec.rot,
    )?;
    builder
        .build_store(d_gep, p_byte)
        .context("stack dec store failed")?;

    let pos_next = builder
        .build_int_add(pos, stride_val, "pos_next")
        .context("stack dec pos add failed")?;
    let wrap = builder
        .build_int_compare(inkwell::IntPredicate::UGE, pos_next, len_val, "pos_wrap")
        .context("stack dec pos wrap cmp failed")?;
    let pos_sub = builder
        .build_int_sub(pos_next, len_val, "pos_sub")
        .context("stack dec pos sub failed")?;
    let pos_upd = builder
        .build_select(wrap, pos_sub, pos_next, "pos_upd")
        .context("stack dec pos select failed")?
        .into_int_value();
    builder
        .build_store(pos_slot, pos_upd)
        .context("stack dec store pos failed")?;

    let next = builder
        .build_int_add(idx, i32_ty.const_int(1, false), "next")
        .context("stack dec add failed")?;
    builder
        .build_store(idx_slot, next)
        .context("stack dec store next failed")?;
    builder
        .build_unconditional_branch(cond_bb)
        .context("stack dec backedge failed")?;

    builder.position_at_end(exit_bb);
    builder.build_return(None).context("stack dec ret failed")?;
    Ok(f)
}

fn build_stack_decrypt_masked_function<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    name: &str,
    stack_spec: &PolyClusterSpec,
    dyn_spec: &PolyClusterSpec,
) -> Result<FunctionValue<'ctx>> {
    let i8_ty = context.i8_type();
    let i32_ty = context.i32_type();
    let ptr_ty = context.ptr_type(AddressSpace::default());
    let fn_ty = context.void_type().fn_type(
        &[
            ptr_ty.into(), // 0: dst_2n ([2*len x i8]: [0..len)=U, [len..2*len)=reversed E)
            ptr_ty.into(), // 1: src (permuted ciphertext)
            i32_ty.into(), // 2: len
            i32_ty.into(), // 3: seed
            i32_ty.into(), // 4: step
            i32_ty.into(), // 5: start
            i32_ty.into(), // 6: stride
            i8_ty.into(),  // 7: odd_inv
            i32_ty.into(), // 8: dyn_seed
            i8_ty.into(),  // 9: a_odd
            i8_ty.into(),  // 10: c_dyn
            i8_ty.into(),  // 11: k_dyn
        ],
        false,
    );
    let f = module.add_function(name, fn_ty, None);
    f.set_linkage(Linkage::Internal);
    mark_runtime_helper(context, f);
    f.add_attribute(
        AttributeLoc::Function,
        context.create_enum_attribute(Attribute::get_named_enum_kind_id("noinline"), 0),
    );
    f.add_attribute(
        AttributeLoc::Function,
        context.create_enum_attribute(Attribute::get_named_enum_kind_id("nounwind"), 0),
    );

    let entry = context.append_basic_block(f, "entry");
    let cond_bb = context.append_basic_block(f, "cond");
    let body_bb = context.append_basic_block(f, "body");
    let exit_bb = context.append_basic_block(f, "exit");

    let builder = context.create_builder();
    let dst_ptr = f.get_nth_param(0).unwrap().into_pointer_value();
    let src_ptr = f.get_nth_param(1).unwrap().into_pointer_value();
    let len_val = f.get_nth_param(2).unwrap().into_int_value();
    let seed_val = f.get_nth_param(3).unwrap().into_int_value();
    let step_val = f.get_nth_param(4).unwrap().into_int_value();
    let start_val = f.get_nth_param(5).unwrap().into_int_value();
    let stride_val = f.get_nth_param(6).unwrap().into_int_value();
    let odd_inv = f.get_nth_param(7).unwrap().into_int_value();
    let dyn_seed = f.get_nth_param(8).unwrap().into_int_value();
    let a_odd = f.get_nth_param(9).unwrap().into_int_value();
    let c_dyn = f.get_nth_param(10).unwrap().into_int_value();
    let k_dyn = f.get_nth_param(11).unwrap().into_int_value();

    builder.position_at_end(entry);
    let idx_slot = builder
        .build_alloca(i32_ty, "i")
        .context("masked stack dec alloca failed")?;
    let pos_slot = builder
        .build_alloca(i32_ty, "pos")
        .context("masked stack dec pos alloca failed")?;
    let two_len = builder
        .build_left_shift(len_val, i32_ty.const_int(1, false), "two_len")
        .context("masked stack dec 2*len failed")?;
    let rev_base = builder
        .build_int_sub(two_len, i32_ty.const_int(1, false), "rev_base")
        .context("masked stack dec rev_base failed")?;
    builder
        .build_store(idx_slot, i32_ty.const_zero())
        .context("masked stack dec init store failed")?;
    builder
        .build_store(pos_slot, start_val)
        .context("masked stack dec pos store failed")?;
    builder
        .build_unconditional_branch(cond_bb)
        .context("masked stack dec br cond failed")?;

    builder.position_at_end(cond_bb);
    let idx = builder
        .build_load(i32_ty, idx_slot, "idx")
        .context("masked stack dec load idx failed")?
        .into_int_value();
    let cmp = builder
        .build_int_compare(inkwell::IntPredicate::ULT, idx, len_val, "cmp")
        .context("masked stack dec cmp failed")?;
    builder
        .build_conditional_branch(cmp, body_bb, exit_bb)
        .context("masked stack dec cbr failed")?;

    builder.position_at_end(body_bb);
    let pos = builder
        .build_load(i32_ty, pos_slot, "cur_pos")
        .context("masked stack dec load pos failed")?
        .into_int_value();
    let s_gep = unsafe { builder.build_in_bounds_gep(i8_ty, src_ptr, &[idx], "s") }
        .context("masked stack dec src gep failed")?;
    let c_byte = builder
        .build_load(i8_ty, s_gep, "cb")
        .context("masked stack dec load c failed")?
        .into_int_value();
    let (xmask, amask) = emit_schedule_masks_with_params(
        context,
        &builder,
        pos,
        seed_val,
        step_val,
        stack_spec.sched_mul,
        stack_spec.sh1,
        stack_spec.sh2,
        stack_spec.sh_add,
    )?;
    // Unwrap affine layer only: c_unaff == plain[pos] ^ xmask (plaintext never forms).
    let unadd = builder
        .build_int_sub(c_byte, amask, "unadd")
        .context("masked stack dec unadd failed")?;
    let c_unaff = builder
        .build_int_mul(unadd, odd_inv, "c_unaff")
        .context("masked stack dec unaff failed")?;

    // Fresh per-call dynamic mask r = dyn_mask(pos, dyn_seed) using per-module
    // seeded multiplier and shifts (zero hardcoded 0x27D4_EB2D / 11 / 19).
    let dm_mul = builder
        .build_int_mul(
            pos,
            i32_ty.const_int(u64::from(dyn_spec.sched_mul), false),
            "dm_mul",
        )
        .context("masked stack dec dm mul failed")?;
    let dm_st = builder
        .build_int_add(dyn_seed, dm_mul, "dm_st")
        .context("masked stack dec dm add failed")?;
    let dm_s1 = builder
        .build_right_shift(
            dm_st,
            i32_ty.const_int(u64::from(dyn_spec.sh_add), false),
            false,
            "dm_s1",
        )
        .context("masked stack dec dm shr1 failed")?;
    let dm_x1 = builder
        .build_xor(dm_st, dm_s1, "dm_x1")
        .context("masked stack dec dm xor1 failed")?;
    let dm_s2 = builder
        .build_right_shift(
            dm_x1,
            i32_ty.const_int(u64::from(dyn_spec.sh2), false),
            false,
            "dm_s2",
        )
        .context("masked stack dec dm shr2 failed")?;
    let dm_x2 = builder
        .build_xor(dm_x1, dm_s2, "dm_x2")
        .context("masked stack dec dm xor2 failed")?;
    let r_byte = builder
        .build_int_truncate(dm_x2, i8_ty, "r_byte")
        .context("masked stack dec trunc r failed")?;

    // Re-mask directly from static mask to dynamic mask without forming plaintext:
    // u = (plain ^ xmask) ^ (xmask ^ r) == plain ^ r.
    let xmask_r = builder
        .build_xor(xmask, r_byte, "xm_r")
        .context("masked stack dec xm_r failed")?;
    let u_byte = builder
        .build_xor(c_unaff, xmask_r, "u_byte")
        .context("masked stack dec u_byte failed")?;
    // Encode shadow mask byte: e = ((r + c_dyn) * a_odd) ^ k_dyn.
    let r_add = builder
        .build_int_add(r_byte, c_dyn, "r_add")
        .context("masked stack dec r_add failed")?;
    let r_mul = builder
        .build_int_mul(r_add, a_odd, "r_mul")
        .context("masked stack dec r_mul failed")?;
    let e_byte = builder
        .build_xor(r_mul, k_dyn, "e_byte")
        .context("masked stack dec e_byte failed")?;

    let du_gep = unsafe { builder.build_in_bounds_gep(i8_ty, dst_ptr, &[pos], "du") }
        .context("masked stack dec du gep failed")?;
    builder
        .build_store(du_gep, u_byte)
        .context("masked stack dec store u failed")?;
    let rev_pos = builder
        .build_int_sub(rev_base, pos, "rev_pos")
        .context("masked stack dec rev_pos failed")?;
    let de_gep = unsafe { builder.build_in_bounds_gep(i8_ty, dst_ptr, &[rev_pos], "de") }
        .context("masked stack dec de gep failed")?;
    builder
        .build_store(de_gep, e_byte)
        .context("masked stack dec store e failed")?;

    let pos_next = builder
        .build_int_add(pos, stride_val, "pos_next")
        .context("masked stack dec pos add failed")?;
    let wrap = builder
        .build_int_compare(inkwell::IntPredicate::UGE, pos_next, len_val, "pos_wrap")
        .context("masked stack dec pos wrap cmp failed")?;
    let pos_sub = builder
        .build_int_sub(pos_next, len_val, "pos_sub")
        .context("masked stack dec pos sub failed")?;
    let pos_upd = builder
        .build_select(wrap, pos_sub, pos_next, "pos_upd")
        .context("masked stack dec pos select failed")?
        .into_int_value();
    builder
        .build_store(pos_slot, pos_upd)
        .context("masked stack dec store pos failed")?;

    let next = builder
        .build_int_add(idx, i32_ty.const_int(1, false), "next")
        .context("masked stack dec add failed")?;
    builder
        .build_store(idx_slot, next)
        .context("masked stack dec store next failed")?;
    builder
        .build_unconditional_branch(cond_bb)
        .context("masked stack dec backedge failed")?;

    builder.position_at_end(exit_bb);
    builder
        .build_return(None)
        .context("masked stack dec ret failed")?;
    Ok(f)
}

fn build_stack_zero_function<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    name: &str,
) -> Result<FunctionValue<'ctx>> {
    let i8_ty = context.i8_type();
    let i32_ty = context.i32_type();
    let ptr_ty = context.ptr_type(AddressSpace::default());
    let fn_ty = context
        .void_type()
        .fn_type(&[ptr_ty.into(), i32_ty.into()], false);
    let f = module.add_function(name, fn_ty, None);
    f.set_linkage(Linkage::Internal);
    mark_runtime_helper(context, f);
    f.add_attribute(
        AttributeLoc::Function,
        context.create_enum_attribute(Attribute::get_named_enum_kind_id("noinline"), 0),
    );
    f.add_attribute(
        AttributeLoc::Function,
        context.create_enum_attribute(Attribute::get_named_enum_kind_id("nounwind"), 0),
    );

    let entry = context.append_basic_block(f, "entry");
    let cond_bb = context.append_basic_block(f, "cond");
    let body_bb = context.append_basic_block(f, "body");
    let exit_bb = context.append_basic_block(f, "exit");

    let builder = context.create_builder();
    let dst_ptr = f.get_nth_param(0).unwrap().into_pointer_value();
    let len_val = f.get_nth_param(1).unwrap().into_int_value();

    builder.position_at_end(entry);
    let idx_slot = builder
        .build_alloca(i32_ty, "i")
        .context("stack zero alloca failed")?;
    builder
        .build_store(idx_slot, i32_ty.const_zero())
        .context("stack zero init store failed")?;
    builder
        .build_unconditional_branch(cond_bb)
        .context("stack zero br cond failed")?;

    builder.position_at_end(cond_bb);
    let idx = builder
        .build_load(i32_ty, idx_slot, "idx")
        .context("stack zero load idx failed")?
        .into_int_value();
    let cmp = builder
        .build_int_compare(inkwell::IntPredicate::ULT, idx, len_val, "cmp")
        .context("stack zero cmp failed")?;
    builder
        .build_conditional_branch(cmp, body_bb, exit_bb)
        .context("stack zero cbr failed")?;

    builder.position_at_end(body_bb);
    let d_gep = unsafe { builder.build_in_bounds_gep(i8_ty, dst_ptr, &[idx], "d") }
        .context("stack zero gep failed")?;
    let store = builder
        .build_store(d_gep, i8_ty.const_zero())
        .context("stack zero volatile store failed")?;
    store
        .set_volatile(true)
        .map_err(|e| anyhow::anyhow!("set volatile zero store failed: {e}"))?;
    let next = builder
        .build_int_add(idx, i32_ty.const_int(1, false), "next")
        .context("stack zero add failed")?;
    builder
        .build_store(idx_slot, next)
        .context("stack zero store next failed")?;
    builder
        .build_unconditional_branch(cond_bb)
        .context("stack zero backedge failed")?;

    builder.position_at_end(exit_bb);
    builder
        .build_return(None)
        .context("stack zero ret failed")?;
    Ok(f)
}

fn rewrite_phi_predecessor(
    builder: &inkwell::builder::Builder<'_>,
    target_bb: llvm_sys::prelude::LLVMBasicBlockRef,
    old_pred: llvm_sys::prelude::LLVMBasicBlockRef,
    new_pred: llvm_sys::prelude::LLVMBasicBlockRef,
) {
    use llvm_sys::core::{
        LLVMAddIncoming, LLVMBuildPhi, LLVMCountIncoming, LLVMGetFirstInstruction,
        LLVMGetIncomingBlock, LLVMGetIncomingValue, LLVMGetNextInstruction,
        LLVMInstructionEraseFromParent, LLVMIsAPHINode, LLVMPositionBuilderBefore,
        LLVMReplaceAllUsesWith, LLVMTypeOf,
    };
    let mut phis = Vec::new();
    let mut inst = unsafe { LLVMGetFirstInstruction(target_bb) };
    while !inst.is_null() {
        if unsafe { LLVMIsAPHINode(inst).is_null() } {
            break;
        }
        phis.push(inst);
        inst = unsafe { LLVMGetNextInstruction(inst) };
    }
    for phi in phis {
        let count = unsafe { LLVMCountIncoming(phi) };
        let mut vals = Vec::with_capacity(count as usize);
        let mut bbs = Vec::with_capacity(count as usize);
        let mut changed = false;
        for i in 0..count {
            let v = unsafe { LLVMGetIncomingValue(phi, i) };
            let mut b = unsafe { LLVMGetIncomingBlock(phi, i) };
            if b == old_pred {
                b = new_pred;
                changed = true;
            }
            vals.push(v);
            bbs.push(b);
        }
        if !changed {
            continue;
        }
        unsafe {
            LLVMPositionBuilderBefore(builder.as_mut_ptr(), phi);
            let new_phi = LLVMBuildPhi(builder.as_mut_ptr(), LLVMTypeOf(phi), c"".as_ptr());
            LLVMAddIncoming(new_phi, vals.as_mut_ptr(), bbs.as_mut_ptr(), count);
            LLVMReplaceAllUsesWith(phi, new_phi);
            LLVMInstructionEraseFromParent(phi);
        }
    }
}

struct ClosedMaskedGroup {
    loads: Vec<llvm_sys::prelude::LLVMValueRef>,
    phis: Vec<llvm_sys::prelude::LLVMValueRef>,
    selects: Vec<llvm_sys::prelude::LLVMValueRef>,
    gep_indices: HashMap<usize, llvm_sys::prelude::LLVMValueRef>,
}

fn extract_byte_gep_index(
    gep: llvm_sys::prelude::LLVMValueRef,
) -> Option<llvm_sys::prelude::LLVMValueRef> {
    use llvm_sys::core::{
        LLVMConstIntGetZExtValue, LLVMGetElementType, LLVMGetGEPSourceElementType,
        LLVMGetIntTypeWidth, LLVMGetNumIndices, LLVMGetOperand, LLVMGetTypeKind,
        LLVMIsAConstantInt, LLVMTypeOf,
    };
    use llvm_sys::LLVMTypeKind;
    unsafe {
        let src_ty = LLVMGetGEPSourceElementType(gep);
        let num_idx = LLVMGetNumIndices(gep);
        let idx = match LLVMGetTypeKind(src_ty) {
            LLVMTypeKind::LLVMIntegerTypeKind
                if LLVMGetIntTypeWidth(src_ty) == 8 && num_idx == 1 =>
            {
                LLVMGetOperand(gep, 1)
            }
            LLVMTypeKind::LLVMArrayTypeKind if num_idx == 2 => {
                let elem_ty = LLVMGetElementType(src_ty);
                if LLVMGetTypeKind(elem_ty) != LLVMTypeKind::LLVMIntegerTypeKind
                    || LLVMGetIntTypeWidth(elem_ty) != 8
                {
                    return None;
                }
                let idx0 = LLVMGetOperand(gep, 1);
                if LLVMIsAConstantInt(idx0).is_null() || LLVMConstIntGetZExtValue(idx0) != 0 {
                    return None;
                }
                LLVMGetOperand(gep, 2)
            }
            _ => return None,
        };
        let idx_ty = LLVMTypeOf(idx);
        if LLVMGetTypeKind(idx_ty) != LLVMTypeKind::LLVMIntegerTypeKind
            || LLVMGetIntTypeWidth(idx_ty) > 64
        {
            return None;
        }
        Some(idx)
    }
}

fn analyze_closed_masked_group<'ctx>(
    func: FunctionValue<'ctx>,
    local_globals: &[llvm_sys::prelude::LLVMValueRef],
) -> Option<ClosedMaskedGroup> {
    use llvm_sys::core::{
        LLVMCountIncoming, LLVMGetBasicBlockParent, LLVMGetFirstUse, LLVMGetIncomingValue,
        LLVMGetInstructionParent, LLVMGetIntTypeWidth, LLVMGetNextUse, LLVMGetNumOperands,
        LLVMGetOperand, LLVMGetOrdering, LLVMGetPointerAddressSpace, LLVMGetTypeKind, LLVMGetUser,
        LLVMGetVolatile, LLVMIsAAddrSpaceCastInst, LLVMIsABitCastInst, LLVMIsAGetElementPtrInst,
        LLVMIsAInstruction, LLVMIsALoadInst, LLVMIsAPHINode, LLVMIsASelectInst, LLVMTypeOf,
    };
    use llvm_sys::{LLVMAtomicOrdering, LLVMTypeKind};

    let func_raw = func.as_value_ref();
    let global_set: HashSet<usize> = local_globals.iter().map(|&g| g as usize).collect();
    let mut closed_ptrs: HashSet<usize> = global_set.clone();
    let mut worklist: Vec<llvm_sys::prelude::LLVMValueRef> = local_globals.to_vec();
    let mut loads: Vec<llvm_sys::prelude::LLVMValueRef> = Vec::new();
    let mut load_seen: HashSet<usize> = HashSet::new();
    let mut phis: Vec<llvm_sys::prelude::LLVMValueRef> = Vec::new();
    let mut selects: Vec<llvm_sys::prelude::LLVMValueRef> = Vec::new();
    let mut gep_indices: HashMap<usize, llvm_sys::prelude::LLVMValueRef> = HashMap::new();

    while let Some(val) = worklist.pop() {
        let is_global = global_set.contains(&(val as usize));
        let mut u = unsafe { LLVMGetFirstUse(val) };
        while !u.is_null() {
            let user = unsafe { LLVMGetUser(u) };
            u = unsafe { LLVMGetNextUse(u) };
            if user.is_null() || unsafe { LLVMIsAInstruction(user).is_null() } {
                return None;
            }
            let bb = unsafe { LLVMGetInstructionParent(user) };
            if bb.is_null() {
                return None;
            }
            let parent_fn = unsafe { LLVMGetBasicBlockParent(bb) };
            if is_global && parent_fn != func_raw {
                continue;
            }
            if parent_fn != func_raw {
                return None;
            }

            let num_ops = unsafe { LLVMGetNumOperands(user) } as u32;
            let mut matched_ops: Vec<u32> = Vec::new();
            for op_idx in 0..num_ops {
                if unsafe { LLVMGetOperand(user, op_idx) } == val {
                    matched_ops.push(op_idx);
                }
            }
            if matched_ops.is_empty() {
                return None;
            }

            if unsafe { !LLVMIsAGetElementPtrInst(user).is_null() } {
                if matched_ops.iter().any(|&idx| idx != 0) {
                    return None;
                }
                let idx_val = extract_byte_gep_index(user)?;
                gep_indices.insert(user as usize, idx_val);
                if closed_ptrs.insert(user as usize) {
                    worklist.push(user);
                }
            } else if unsafe { !LLVMIsABitCastInst(user).is_null() } {
                if closed_ptrs.insert(user as usize) {
                    worklist.push(user);
                }
            } else if unsafe { !LLVMIsAAddrSpaceCastInst(user).is_null() } {
                let res_ty = unsafe { LLVMTypeOf(user) };
                if unsafe { LLVMGetTypeKind(res_ty) } != LLVMTypeKind::LLVMPointerTypeKind
                    || unsafe { LLVMGetPointerAddressSpace(res_ty) } != 0
                {
                    return None;
                }
                if closed_ptrs.insert(user as usize) {
                    worklist.push(user);
                }
            } else if unsafe { !LLVMIsASelectInst(user).is_null() } {
                if matched_ops.iter().any(|&idx| idx == 0) {
                    return None;
                }
                if closed_ptrs.insert(user as usize) {
                    selects.push(user);
                    worklist.push(user);
                }
            } else if unsafe { !LLVMIsAPHINode(user).is_null() } {
                if closed_ptrs.insert(user as usize) {
                    phis.push(user);
                    worklist.push(user);
                }
            } else if unsafe { !LLVMIsALoadInst(user).is_null() } {
                if matched_ops.iter().any(|&idx| idx != 0) {
                    return None;
                }
                let is_vol = unsafe { LLVMGetVolatile(user) != 0 };
                let ord = unsafe { LLVMGetOrdering(user) };
                let res_ty = unsafe { LLVMTypeOf(user) };
                if is_vol
                    || ord != LLVMAtomicOrdering::LLVMAtomicOrderingNotAtomic
                    || unsafe { LLVMGetTypeKind(res_ty) } != LLVMTypeKind::LLVMIntegerTypeKind
                    || unsafe { LLVMGetIntTypeWidth(res_ty) } != 8
                {
                    return None;
                }
                if load_seen.insert(user as usize) {
                    loads.push(user);
                }
            } else {
                // Any call, store, pointer icmp, ptrtoint, etc. falls back to Layer 1A.
                return None;
            }
        }
    }

    if loads.is_empty() {
        return None;
    }

    // Strict closure: every arm of every select and phi in the graph must stay
    // inside closed_ptrs so no external unmasked pointer ever mixes with masked buffers.
    for &sel in &selects {
        let t_arm = unsafe { LLVMGetOperand(sel, 1) };
        let f_arm = unsafe { LLVMGetOperand(sel, 2) };
        if !closed_ptrs.contains(&(t_arm as usize)) || !closed_ptrs.contains(&(f_arm as usize)) {
            return None;
        }
    }
    for &phi in &phis {
        let n = unsafe { LLVMCountIncoming(phi) };
        if n == 0 {
            return None;
        }
        for i in 0..n {
            let inc = unsafe { LLVMGetIncomingValue(phi, i) };
            if !closed_ptrs.contains(&(inc as usize)) {
                return None;
            }
        }
    }

    Some(ClosedMaskedGroup {
        loads,
        phis,
        selects,
        gep_indices,
    })
}

fn lu_linear_u8(v: u8, shift_a: u8, shift_b: u8) -> u8 {
    let t = v ^ v.wrapping_shl(u32::from(shift_a));
    t ^ t.wrapping_shr(u32::from(shift_b))
}

fn emit_lu_linear_u8<'ctx>(
    context: &'ctx Context,
    builder: &inkwell::builder::Builder<'ctx>,
    v: inkwell::values::IntValue<'ctx>,
    shift_a: u8,
    shift_b: u8,
) -> Result<inkwell::values::IntValue<'ctx>> {
    let i8_ty = context.i8_type();
    let shl = builder
        .build_left_shift(v, i8_ty.const_int(u64::from(shift_a), false), "str.lu.shl")
        .context("masked stack lu shl failed")?;
    let x1 = builder
        .build_xor(v, shl, "str.lu.x1")
        .context("masked stack lu x1 failed")?;
    let lshr = builder
        .build_right_shift(
            x1,
            i8_ty.const_int(u64::from(shift_b), false),
            false,
            "str.lu.lshr",
        )
        .context("masked stack lu lshr failed")?;
    builder
        .build_xor(x1, lshr, "str.lu.x2")
        .context("masked stack lu x2 failed")
}

fn is_fusible_binop_raw(
    src: llvm_sys::prelude::LLVMValueRef,
    user: llvm_sys::prelude::LLVMValueRef,
    src_bb: llvm_sys::prelude::LLVMBasicBlockRef,
) -> bool {
    use llvm_sys::core::{
        LLVMGetInstructionOpcode, LLVMGetInstructionParent, LLVMGetOperand, LLVMTypeOf,
    };
    use llvm_sys::LLVMOpcode;
    unsafe {
        if LLVMGetInstructionParent(user) != src_bb {
            return false;
        }
        if !matches!(
            LLVMGetInstructionOpcode(user),
            LLVMOpcode::LLVMXor
                | LLVMOpcode::LLVMAnd
                | LLVMOpcode::LLVMOr
                | LLVMOpcode::LLVMAdd
                | LLVMOpcode::LLVMSub
                | LLVMOpcode::LLVMMul
        ) {
            return false;
        }
        if LLVMTypeOf(user) != LLVMTypeOf(src) {
            return false;
        }
        let op0 = LLVMGetOperand(user, 0);
        let op1 = LLVMGetOperand(user, 1);
        !(op0 == src && op1 == src)
    }
}

fn collect_unique_users(
    val: llvm_sys::prelude::LLVMValueRef,
) -> Vec<llvm_sys::prelude::LLVMValueRef> {
    use llvm_sys::core::{LLVMGetFirstUse, LLVMGetNextUse, LLVMGetUser};
    let mut users = Vec::new();
    let mut seen = HashSet::new();
    let mut u = unsafe { LLVMGetFirstUse(val) };
    while !u.is_null() {
        let usr = unsafe { LLVMGetUser(u) };
        u = unsafe { LLVMGetNextUse(u) };
        if !usr.is_null() && seen.insert(usr as usize) {
            users.push(usr);
        }
    }
    users
}

fn emit_masked_b2a_pair<'ctx>(
    builder: &inkwell::builder::Builder<'ctx>,
    u_val: inkwell::values::IntValue<'ctx>,
    r_val: inkwell::values::IntValue<'ctx>,
    bias_val: inkwell::values::IntValue<'ctx>,
    other_f: inkwell::values::IntValue<'ctx>,
) -> Result<(
    inkwell::values::IntValue<'ctx>,
    inkwell::values::IntValue<'ctx>,
)> {
    let ty = other_f.get_type();
    let gamma = builder
        .build_xor(other_f, bias_val, "str.b2a.gam")
        .context("str b2a gamma failed")?;
    let u2 = builder
        .build_xor(u_val, gamma, "str.b2a.u")
        .context("str b2a u failed")?;
    let r2 = builder
        .build_xor(r_val, gamma, "str.b2a.r")
        .context("str b2a r failed")?;
    let and = builder
        .build_and(u2, r2, "str.b2a.and")
        .context("str b2a and failed")?;
    let carry = builder
        .build_left_shift(and, ty.const_int(1, false), "str.b2a.shl")
        .context("str b2a shl failed")?;
    let arith_a = builder
        .build_int_sub(u2, carry, "str.b2a.a")
        .context("str b2a sub failed")?;
    Ok((arith_a, r2))
}

#[allow(clippy::too_many_arguments)]
fn fuse_masked_binop_user<'ctx>(
    builder: &inkwell::builder::Builder<'ctx>,
    src: llvm_sys::prelude::LLVMValueRef,
    bo: llvm_sys::prelude::LLVMValueRef,
    u_val: inkwell::values::IntValue<'ctx>,
    r_val: inkwell::values::IntValue<'ctx>,
    bias_val: inkwell::values::IntValue<'ctx>,
    protected_batch: &mut HashSet<usize>,
) -> Result<()> {
    use llvm_sys::core::{
        LLVMBuildFreeze, LLVMGetInstructionOpcode, LLVMGetInstructionParent, LLVMGetOperand,
        LLVMInstructionEraseFromParent, LLVMPositionBuilderBefore, LLVMReplaceAllUsesWith,
        LLVMTypeOf,
    };
    use llvm_sys::LLVMOpcode;

    let bo_op = unsafe { LLVMGetInstructionOpcode(bo) };
    let op0 = unsafe { LLVMGetOperand(bo, 0) };
    let op1 = unsafe { LLVMGetOperand(bo, 1) };
    let src_is_lhs = op0 == src;
    let other_raw = if src_is_lhs { op1 } else { op0 };
    let other = unsafe { inkwell::values::IntValue::new(other_raw) };

    unsafe { LLVMPositionBuilderBefore(builder.as_mut_ptr(), bo) };

    if bo_op == LLVMOpcode::LLVMXor {
        let t1 = builder
            .build_xor(other, u_val, "str.fuse.x1")
            .context("str fuse x1 failed")?;
        // Two-stage xor -> mul/add/sub fusion: avoids materializing (other ^ plain).
        let bo_users = collect_unique_users(bo);
        if bo_users.len() == 1 {
            let next_bo = bo_users[0];
            let next_op = unsafe { LLVMGetInstructionOpcode(next_bo) };
            let bo_bb = unsafe { LLVMGetInstructionParent(bo) };
            if matches!(
                next_op,
                LLVMOpcode::LLVMAdd | LLVMOpcode::LLVMSub | LLVMOpcode::LLVMMul
            ) && unsafe { LLVMGetInstructionParent(next_bo) == bo_bb }
                && unsafe { LLVMTypeOf(next_bo) == LLVMTypeOf(bo) }
                && !protected_batch.contains(&(next_bo as usize))
            {
                let n0 = unsafe { LLVMGetOperand(next_bo, 0) };
                let n1 = unsafe { LLVMGetOperand(next_bo, 1) };
                let next_lhs = n0 == bo;
                let next_other_raw = if next_lhs { n1 } else { n0 };
                if n0 != n1
                    && next_other_raw != src
                    && !protected_batch.contains(&(next_other_raw as usize))
                {
                    protected_batch.insert(next_bo as usize);
                    unsafe { LLVMPositionBuilderBefore(builder.as_mut_ptr(), next_bo) };
                    let other2_f = unsafe {
                        inkwell::values::IntValue::new(LLVMBuildFreeze(
                            builder.as_mut_ptr(),
                            next_other_raw,
                            c"str.fuse2.xf".as_ptr(),
                        ))
                    };
                    let (arith_a, r2) =
                        emit_masked_b2a_pair(builder, t1, r_val, bias_val, other2_f)?;
                    let fused2 = match next_op {
                        LLVMOpcode::LLVMAdd => {
                            let a1 = builder
                                .build_int_add(other2_f, arith_a, "str.fuse2.add1")
                                .context("str fuse2 add1 failed")?;
                            builder
                                .build_int_add(a1, r2, "str.fuse2.add2")
                                .context("str fuse2 add2 failed")?
                        }
                        LLVMOpcode::LLVMSub => {
                            if next_lhs {
                                let s1 = builder
                                    .build_int_sub(arith_a, other2_f, "str.fuse2.sub1")
                                    .context("str fuse2 sub1 failed")?;
                                builder
                                    .build_int_add(s1, r2, "str.fuse2.sub2")
                                    .context("str fuse2 sub2 failed")?
                            } else {
                                let s1 = builder
                                    .build_int_sub(other2_f, arith_a, "str.fuse2.sub1")
                                    .context("str fuse2 sub1 failed")?;
                                builder
                                    .build_int_sub(s1, r2, "str.fuse2.sub2")
                                    .context("str fuse2 sub2 failed")?
                            }
                        }
                        LLVMOpcode::LLVMMul => {
                            let m1 = builder
                                .build_int_mul(other2_f, arith_a, "str.fuse2.mul1")
                                .context("str fuse2 mul1 failed")?;
                            let m2 = builder
                                .build_int_mul(other2_f, r2, "str.fuse2.mul2")
                                .context("str fuse2 mul2 failed")?;
                            builder
                                .build_int_add(m1, m2, "str.fuse2.mul3")
                                .context("str fuse2 mul3 failed")?
                        }
                        _ => unreachable!(),
                    };
                    unsafe {
                        LLVMReplaceAllUsesWith(next_bo, fused2.as_value_ref());
                        LLVMInstructionEraseFromParent(next_bo);
                        LLVMInstructionEraseFromParent(bo);
                    }
                    return Ok(());
                }
            }
        }
        let fused = builder
            .build_xor(t1, r_val, "str.fuse.x2")
            .context("str fuse x2 failed")?;
        unsafe {
            LLVMReplaceAllUsesWith(bo, fused.as_value_ref());
            LLVMInstructionEraseFromParent(bo);
        }
        return Ok(());
    }

    let other_f = unsafe {
        inkwell::values::IntValue::new(LLVMBuildFreeze(
            builder.as_mut_ptr(),
            other_raw,
            c"str.fuse.xf".as_ptr(),
        ))
    };
    let fused = match bo_op {
        LLVMOpcode::LLVMAnd => {
            let a1 = builder
                .build_and(other_f, u_val, "str.fuse.a1")
                .context("str fuse a1 failed")?;
            let a2 = builder
                .build_and(other_f, r_val, "str.fuse.a2")
                .context("str fuse a2 failed")?;
            builder
                .build_xor(a1, a2, "str.fuse.a3")
                .context("str fuse a3 failed")?
        }
        LLVMOpcode::LLVMOr => {
            let not_x = builder
                .build_not(other_f, "str.fuse.on")
                .context("str fuse not failed")?;
            let o1 = builder
                .build_and(not_x, u_val, "str.fuse.o1")
                .context("str fuse o1 failed")?;
            let o2 = builder
                .build_and(not_x, r_val, "str.fuse.o2")
                .context("str fuse o2 failed")?;
            let o3 = builder
                .build_xor(o1, o2, "str.fuse.o3")
                .context("str fuse o3 failed")?;
            builder
                .build_xor(other_f, o3, "str.fuse.o4")
                .context("str fuse o4 failed")?
        }
        LLVMOpcode::LLVMAdd => {
            let (arith_a, r2) = emit_masked_b2a_pair(builder, u_val, r_val, bias_val, other_f)?;
            let a1 = builder
                .build_int_add(other_f, arith_a, "str.fuse.add1")
                .context("str fuse add1 failed")?;
            builder
                .build_int_add(a1, r2, "str.fuse.add2")
                .context("str fuse add2 failed")?
        }
        LLVMOpcode::LLVMSub => {
            let (arith_a, r2) = emit_masked_b2a_pair(builder, u_val, r_val, bias_val, other_f)?;
            if src_is_lhs {
                let s1 = builder
                    .build_int_sub(arith_a, other_f, "str.fuse.sub1")
                    .context("str fuse sub1 failed")?;
                builder
                    .build_int_add(s1, r2, "str.fuse.sub2")
                    .context("str fuse sub2 failed")?
            } else {
                let s1 = builder
                    .build_int_sub(other_f, arith_a, "str.fuse.sub1")
                    .context("str fuse sub1 failed")?;
                builder
                    .build_int_sub(s1, r2, "str.fuse.sub2")
                    .context("str fuse sub2 failed")?
            }
        }
        LLVMOpcode::LLVMMul => {
            let (arith_a, r2) = emit_masked_b2a_pair(builder, u_val, r_val, bias_val, other_f)?;
            let m1 = builder
                .build_int_mul(other_f, arith_a, "str.fuse.mul1")
                .context("str fuse mul1 failed")?;
            let m2 = builder
                .build_int_mul(other_f, r2, "str.fuse.mul2")
                .context("str fuse mul2 failed")?;
            builder
                .build_int_add(m1, m2, "str.fuse.mul3")
                .context("str fuse mul3 failed")?
        }
        _ => unreachable!(),
    };
    unsafe {
        LLVMReplaceAllUsesWith(bo, fused.as_value_ref());
        LLVMInstructionEraseFromParent(bo);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn fuse_byte_node_users<'ctx>(
    context: &'ctx Context,
    builder: &inkwell::builder::Builder<'ctx>,
    src: llvm_sys::prelude::LLVMValueRef,
    u_val: inkwell::values::IntValue<'ctx>,
    r_val: inkwell::values::IntValue<'ctx>,
    e_val: inkwell::values::IntValue<'ctx>,
    fallback_anchor: llvm_sys::prelude::LLVMValueRef,
    shift_a: u8,
    shift_b: u8,
    skip_phis: &HashSet<usize>,
    protected_batch: &mut HashSet<usize>,
) -> Result<()> {
    use llvm_sys::core::{
        LLVMConstIntGetZExtValue, LLVMGetICmpPredicate, LLVMGetInstructionParent,
        LLVMGetIntTypeWidth, LLVMGetNumOperands, LLVMGetOperand, LLVMGetTypeKind,
        LLVMInstructionEraseFromParent, LLVMIsAConstantInt, LLVMIsAICmpInst, LLVMIsAZExtInst,
        LLVMPositionBuilderBefore, LLVMSetOperand, LLVMTypeOf,
    };
    use llvm_sys::{LLVMIntPredicate, LLVMTypeKind};

    let i8_ty = context.i8_type();
    let src_bb = unsafe { LLVMGetInstructionParent(src) };
    let users = collect_unique_users(src);
    let mut unfused_users: Vec<llvm_sys::prelude::LLVMValueRef> = Vec::new();
    let mut icmp_users: Vec<llvm_sys::prelude::LLVMValueRef> = Vec::new();
    let mut zext_users: Vec<llvm_sys::prelude::LLVMValueRef> = Vec::new();
    let mut direct_binops: Vec<llvm_sys::prelude::LLVMValueRef> = Vec::new();

    for usr in users {
        if skip_phis.contains(&(usr as usize)) {
            continue;
        }
        if unsafe { !LLVMIsAICmpInst(usr).is_null() } {
            let pred = unsafe { LLVMGetICmpPredicate(usr) };
            let op0 = unsafe { LLVMGetOperand(usr, 0) };
            let op1 = unsafe { LLVMGetOperand(usr, 1) };
            if matches!(
                pred,
                LLVMIntPredicate::LLVMIntEQ | LLVMIntPredicate::LLVMIntNE
            ) && unsafe { LLVMGetInstructionParent(usr) == src_bb }
                && !(op0 == src && op1 == src)
            {
                icmp_users.push(usr);
                protected_batch.insert(usr as usize);
                continue;
            }
        }
        if unsafe { !LLVMIsAZExtInst(usr).is_null() } {
            let dst_ty = unsafe { LLVMTypeOf(usr) };
            if unsafe { LLVMGetTypeKind(dst_ty) } == LLVMTypeKind::LLVMIntegerTypeKind
                && matches!(unsafe { LLVMGetIntTypeWidth(dst_ty) }, 16 | 32 | 64)
            {
                let z_bb = unsafe { LLVMGetInstructionParent(usr) };
                let z_users = collect_unique_users(usr);
                if !z_users.is_empty()
                    && z_users
                        .iter()
                        .all(|&zu| is_fusible_binop_raw(usr, zu, z_bb))
                {
                    zext_users.push(usr);
                    protected_batch.insert(usr as usize);
                    for zu in z_users {
                        protected_batch.insert(zu as usize);
                    }
                    continue;
                }
            }
        }
        if is_fusible_binop_raw(src, usr, src_bb) {
            direct_binops.push(usr);
            protected_batch.insert(usr as usize);
            continue;
        }
        unfused_users.push(usr);
    }

    for ic in icmp_users {
        unsafe { LLVMPositionBuilderBefore(builder.as_mut_ptr(), ic) };
        let op0 = unsafe { LLVMGetOperand(ic, 0) };
        let op1 = unsafe { LLVMGetOperand(ic, 1) };
        let other = if op0 == src { op1 } else { op0 };
        let lu = emit_lu_linear_u8(context, builder, u_val, shift_a, shift_b)?;
        let lr = emit_lu_linear_u8(context, builder, r_val, shift_a, shift_b)?;
        let rhs = if unsafe { !LLVMIsAConstantInt(other).is_null() } {
            let c = (unsafe { LLVMConstIntGetZExtValue(other) } & 0xff) as u8;
            let lc = lu_linear_u8(c, shift_a, shift_b);
            if lc == 0 {
                lr
            } else {
                builder
                    .build_xor(lr, i8_ty.const_int(u64::from(lc), false), "str.cmp.rhs")
                    .context("masked stack cmp rhs const failed")?
            }
        } else {
            let other_v = unsafe { inkwell::values::IntValue::new(other) };
            let lo = emit_lu_linear_u8(context, builder, other_v, shift_a, shift_b)?;
            builder
                .build_xor(lr, lo, "str.cmp.rhs")
                .context("masked stack cmp rhs dyn failed")?
        };
        let odd_m = builder
            .build_or(e_val, i8_ty.const_int(1, false), "str.cmp.odd")
            .context("masked stack cmp odd failed")?;
        let lhs_m = builder
            .build_int_mul(lu, odd_m, "str.cmp.ml")
            .context("masked stack cmp mul lhs failed")?;
        let rhs_m = builder
            .build_int_mul(rhs, odd_m, "str.cmp.mr")
            .context("masked stack cmp mul rhs failed")?;
        unsafe {
            LLVMSetOperand(ic, 0, lhs_m.as_value_ref());
            LLVMSetOperand(ic, 1, rhs_m.as_value_ref());
        }
    }

    for zext in zext_users {
        let dst_ty_raw = unsafe { LLVMTypeOf(zext) };
        let dst_ty = unsafe { inkwell::types::IntType::new(dst_ty_raw) };
        unsafe { LLVMPositionBuilderBefore(builder.as_mut_ptr(), zext) };
        let u_ext = builder
            .build_int_z_extend(u_val, dst_ty, "str.zext.u")
            .context("masked stack zext u failed")?;
        let r_ext = builder
            .build_int_z_extend(r_val, dst_ty, "str.zext.r")
            .context("masked stack zext r failed")?;
        let e_ext = builder
            .build_int_z_extend(e_val, dst_ty, "str.zext.e")
            .context("masked stack zext e failed")?;
        let z_users = collect_unique_users(zext);
        for zu in z_users {
            fuse_masked_binop_user(builder, zext, zu, u_ext, r_ext, e_ext, protected_batch)?;
        }
        unsafe { LLVMInstructionEraseFromParent(zext) };
    }

    for bo in direct_binops {
        fuse_masked_binop_user(builder, src, bo, u_val, r_val, e_val, protected_batch)?;
    }

    if !unfused_users.is_empty() {
        unsafe { LLVMPositionBuilderBefore(builder.as_mut_ptr(), fallback_anchor) };
        let plain = builder
            .build_xor(u_val, r_val, "str.unmask")
            .context("masked stack fallback xor failed")?;
        let plain_ref = plain.as_value_ref();
        for usr in unfused_users {
            let n = unsafe { LLVMGetNumOperands(usr) } as u32;
            for i in 0..n {
                if unsafe { LLVMGetOperand(usr, i) } == src {
                    unsafe { LLVMSetOperand(usr, i, plain_ref) };
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_masked_local_read_function<'ctx>(
    context: &'ctx Context,
    func: FunctionValue<'ctx>,
    group: &ClosedMaskedGroup,
    items: &[(&EncryptedString<'ctx>, &StackSite<'ctx>, StackPermParams)],
    masked_dec_fn: FunctionValue<'ctx>,
    stack_zero_fn: FunctionValue<'ctx>,
    rng: &mut impl RngExt,
) -> Result<()> {
    use llvm_sys::core::{
        LLVMAddIncoming, LLVMBuildAddrSpaceCast, LLVMBuildBitCast, LLVMBuildFreeze, LLVMBuildGEP2,
        LLVMBuildLoad2, LLVMBuildPhi, LLVMBuildSelect, LLVMBuildSub, LLVMCountIncoming,
        LLVMGetFirstBasicBlock, LLVMGetFirstInstruction, LLVMGetIncomingBlock,
        LLVMGetIncomingValue, LLVMGetInstructionParent, LLVMGetIntTypeWidth, LLVMGetNextBasicBlock,
        LLVMGetNextInstruction, LLVMGetNumOperands, LLVMGetOperand, LLVMGetTypeKind,
        LLVMInstructionEraseFromParent, LLVMIsAAddrSpaceCastInst, LLVMIsAAllocaInst,
        LLVMIsABitCastInst, LLVMIsAGetElementPtrInst, LLVMIsAPHINode, LLVMIsAReturnInst,
        LLVMIsASelectInst, LLVMPositionBuilderBefore, LLVMSetAlignment, LLVMSetMetadata,
        LLVMSetOperand, LLVMTypeOf,
    };
    use llvm_sys::LLVMTypeKind;

    let i8_ty = context.i8_type();
    let i32_ty = context.i32_type();
    let ptr_ty = context.ptr_type(AddressSpace::default());
    let i8_ty_ref = i8_ty.as_type_ref();
    let ptr_ty_ref = ptr_ty.as_type_ref();
    let builder = context.create_builder();

    let entry = func
        .get_first_basic_block()
        .ok_or_else(|| anyhow::anyhow!("masked stack string caller missing entry block"))?;

    // 1. Allocate contiguous [2 * len x i8] buffers in the entry block.
    let mut bufs: Vec<inkwell::values::PointerValue<'ctx>> = Vec::with_capacity(items.len());
    for &(rec, site, _perm) in items {
        if let Some(first) = entry.get_first_instruction() {
            builder.position_before(&first);
        } else {
            builder.position_at_end(entry);
        }
        let doubled_ty = i8_ty.array_type(rec.len * 2);
        let buf = builder
            .build_alloca(doubled_ty, "lyra.str.stack")
            .context("masked stack alloca failed")?;
        let global_align = rec.global.get_alignment().max(1);
        if let Some(inst) = buf.as_instruction() {
            let _ = inst.set_alignment(site.min_align.max(global_align));
        }
        bufs.push(buf);
    }

    // 2. Entry anchor right after static allocas: barrier-blinded per-call mask params.
    let mut dec_anchor = unsafe { LLVMGetFirstInstruction(entry.as_mut_ptr()) };
    while !dec_anchor.is_null() && unsafe { !LLVMIsAAllocaInst(dec_anchor).is_null() } {
        dec_anchor = unsafe { LLVMGetNextInstruction(dec_anchor) };
    }
    anyhow::ensure!(
        !dec_anchor.is_null(),
        "masked stack entry block missing non-alloca instruction"
    );
    let anchor_inst = unsafe { InstructionValue::new(dec_anchor) };

    let mut root_u32 = rng.random::<u32>();
    if root_u32 == 0 {
        root_u32 = 0x51F3_A92B;
    }
    let mut a_odd_u8 = rng.random::<u8>() | 1;
    if a_odd_u8 == 1 || a_odd_u8 == 255 {
        a_odd_u8 = 0x6b;
    }
    let a_inv_u8 = mod_inv_u8(a_odd_u8);
    let c_dyn_u8 = rng.random::<u8>() | 1;
    let k_dyn_u8 = rng.random::<u8>() | 1;
    let root8_u8 = (root_u32 & 0xff) as u8;
    let shift_a = 1 + (rng.random::<u8>() % 3);
    let mut shift_b = 1 + (rng.random::<u8>() % 3);
    if shift_a == shift_b {
        shift_b = (shift_b % 3) + 1;
    }

    let marker = context.get_kind_id("lyra.string_stack");
    let mut decoder =
        super::integer_decoder::Decoder::new(context, marker, c"str.opaque", "str.decode");
    let opaque_root =
        decoder.emit_barrier(anchor_inst, i32_ty.const_int(u64::from(root_u32), false))?;

    builder.position_before(&anchor_inst);
    // Mix opaque_root with integer function parameters so dyn_seed varies per call.
    let mut dyn_seed = opaque_root;
    let mut mix_c: u32 = 0x9E37_79B9;
    for param in func.get_param_iter() {
        if let BasicValueEnum::IntValue(iv) = param {
            let bw = iv.get_type().get_bit_width();
            if bw <= 64 {
                let p32 = if bw < 32 {
                    builder
                        .build_int_z_extend(iv, i32_ty, "str.dm.zext")
                        .context("masked stack param zext failed")?
                } else if bw > 32 {
                    builder
                        .build_int_truncate(iv, i32_ty, "str.dm.tr")
                        .context("masked stack param trunc failed")?
                } else {
                    iv
                };
                let pm = builder
                    .build_int_mul(p32, i32_ty.const_int(u64::from(mix_c), false), "str.dm.pm")
                    .context("masked stack param mul failed")?;
                dyn_seed = builder
                    .build_xor(dyn_seed, pm, "str.dm.mix")
                    .context("masked stack param mix failed")?;
                mix_c = mix_c.wrapping_mul(0x85EB_CA6B) | 1;
            }
        }
    }

    let root8 = builder
        .build_int_truncate(opaque_root, i8_ty, "str.rt8")
        .context("masked stack root8 trunc failed")?;
    let a_odd = builder
        .build_xor(
            root8,
            i8_ty.const_int(u64::from(a_odd_u8 ^ root8_u8), false),
            "str.k.a",
        )
        .context("masked stack a_odd unblind failed")?;
    let a_inv = builder
        .build_xor(
            root8,
            i8_ty.const_int(u64::from(a_inv_u8 ^ root8_u8), false),
            "str.k.ai",
        )
        .context("masked stack a_inv unblind failed")?;
    let c_dyn = builder
        .build_xor(
            root8,
            i8_ty.const_int(u64::from(c_dyn_u8 ^ root8_u8), false),
            "str.k.c",
        )
        .context("masked stack c_dyn unblind failed")?;
    let k_dyn = builder
        .build_xor(
            root8,
            i8_ty.const_int(u64::from(k_dyn_u8 ^ root8_u8), false),
            "str.k.k",
        )
        .context("masked stack k_dyn unblind failed")?;

    // 3. Call masked decryptor for each string and record buf / shadow_base.
    let mut dec_call_refs: HashSet<usize> = HashSet::new();
    let mut global_to_buf: HashMap<usize, llvm_sys::prelude::LLVMValueRef> = HashMap::new();
    let mut shadow_map: HashMap<usize, llvm_sys::prelude::LLVMValueRef> = HashMap::new();
    for (idx, &(rec, _site, perm)) in items.iter().enumerate() {
        let buf = bufs[idx];
        let len_val = i32_ty.const_int(u64::from(rec.len), false);
        let seed_val = i32_ty.const_int(u64::from(rec.key_seed), false);
        let step_val = i32_ty.const_int(u64::from(rec.key_step), false);
        let start_val = i32_ty.const_int(u64::from(perm.start), false);
        let stride_val = i32_ty.const_int(u64::from(perm.stride), false);
        let odd_inv_val = i8_ty.const_int(u64::from(perm.odd_inv), false);
        let dec_call = builder
            .build_call(
                masked_dec_fn,
                &[
                    buf.into(),
                    rec.global.as_pointer_value().into(),
                    len_val.into(),
                    seed_val.into(),
                    step_val.into(),
                    start_val.into(),
                    stride_val.into(),
                    odd_inv_val.into(),
                    dyn_seed.into(),
                    a_odd.into(),
                    c_dyn.into(),
                    k_dyn.into(),
                ],
                "",
            )
            .context("masked stack decode call failed")?;
        dec_call_refs.insert(dec_call.as_value_ref() as usize);
        let rev_off = i32_ty.const_int(u64::from(rec.len * 2 - 1), false);
        let sh_base = unsafe { builder.build_gep(i8_ty, buf, &[rev_off], "str.sh.base") }
            .context("masked stack shadow base gep failed")?;
        let g_key = rec.global.as_value_ref() as usize;
        global_to_buf.insert(g_key, buf.as_value_ref());
        shadow_map.insert(g_key, sh_base.as_value_ref());
    }

    // 4. Three-phase SSA shadow pointer construction across phi/select/gep/casts.
    // Phase 4a: Pre-create empty shadow PHIs right before each closed pointer PHI.
    for &phi in &group.phis {
        unsafe {
            LLVMPositionBuilderBefore(builder.as_mut_ptr(), phi);
            let sh_phi = LLVMBuildPhi(builder.as_mut_ptr(), ptr_ty_ref, c"str.sh.phi".as_ptr());
            shadow_map.insert(phi as usize, sh_phi);
        }
    }

    // Phase 4b: Recursively resolve shadows for select/gep/bitcast/addrspacecast.
    fn resolve_shadow<'ctx>(
        builder: &inkwell::builder::Builder<'ctx>,
        i8_ty_ref: llvm_sys::prelude::LLVMTypeRef,
        val: llvm_sys::prelude::LLVMValueRef,
        gep_indices: &HashMap<usize, llvm_sys::prelude::LLVMValueRef>,
        shadow_map: &mut HashMap<usize, llvm_sys::prelude::LLVMValueRef>,
    ) -> Result<llvm_sys::prelude::LLVMValueRef> {
        if let Some(&existing) = shadow_map.get(&(val as usize)) {
            return Ok(existing);
        }
        unsafe {
            if !LLVMIsASelectInst(val).is_null() {
                let t_arm = LLVMGetOperand(val, 1);
                let f_arm = LLVMGetOperand(val, 2);
                let sh_t = resolve_shadow(builder, i8_ty_ref, t_arm, gep_indices, shadow_map)?;
                let sh_f = resolve_shadow(builder, i8_ty_ref, f_arm, gep_indices, shadow_map)?;
                let cond = LLVMGetOperand(val, 0);
                LLVMPositionBuilderBefore(builder.as_mut_ptr(), val);
                let frozen_cond =
                    LLVMBuildFreeze(builder.as_mut_ptr(), cond, c"str.sel.cond".as_ptr());
                LLVMSetOperand(val, 0, frozen_cond);
                let next = LLVMGetNextInstruction(val);
                anyhow::ensure!(!next.is_null(), "masked stack select missing next inst");
                LLVMPositionBuilderBefore(builder.as_mut_ptr(), next);
                let sh_sel = LLVMBuildSelect(
                    builder.as_mut_ptr(),
                    frozen_cond,
                    sh_t,
                    sh_f,
                    c"str.sh.sel".as_ptr(),
                );
                shadow_map.insert(val as usize, sh_sel);
                return Ok(sh_sel);
            }
            if !LLVMIsAGetElementPtrInst(val).is_null() {
                let base_ptr = LLVMGetOperand(val, 0);
                let sh_base =
                    resolve_shadow(builder, i8_ty_ref, base_ptr, gep_indices, shadow_map)?;
                let idx_val = *gep_indices
                    .get(&(val as usize))
                    .ok_or_else(|| anyhow::anyhow!("missing byte gep index"))?;
                let next = LLVMGetNextInstruction(val);
                anyhow::ensure!(!next.is_null(), "masked stack gep missing next inst");
                LLVMPositionBuilderBefore(builder.as_mut_ptr(), next);
                let idx_ty = LLVMTypeOf(idx_val);
                let zero = llvm_sys::core::LLVMConstNull(idx_ty);
                let mut neg_idx =
                    LLVMBuildSub(builder.as_mut_ptr(), zero, idx_val, c"str.sh.neg".as_ptr());
                let sh_gep = LLVMBuildGEP2(
                    builder.as_mut_ptr(),
                    i8_ty_ref,
                    sh_base,
                    &mut neg_idx,
                    1,
                    c"str.sh.gep".as_ptr(),
                );
                shadow_map.insert(val as usize, sh_gep);
                return Ok(sh_gep);
            }
            if !LLVMIsABitCastInst(val).is_null() {
                let op0 = LLVMGetOperand(val, 0);
                let sh_op0 = resolve_shadow(builder, i8_ty_ref, op0, gep_indices, shadow_map)?;
                let next = LLVMGetNextInstruction(val);
                anyhow::ensure!(!next.is_null(), "masked stack bitcast missing next inst");
                LLVMPositionBuilderBefore(builder.as_mut_ptr(), next);
                let sh_cast = LLVMBuildBitCast(
                    builder.as_mut_ptr(),
                    sh_op0,
                    LLVMTypeOf(val),
                    c"str.sh.bc".as_ptr(),
                );
                shadow_map.insert(val as usize, sh_cast);
                return Ok(sh_cast);
            }
            if !LLVMIsAAddrSpaceCastInst(val).is_null() {
                let op0 = LLVMGetOperand(val, 0);
                let sh_op0 = resolve_shadow(builder, i8_ty_ref, op0, gep_indices, shadow_map)?;
                let next = LLVMGetNextInstruction(val);
                anyhow::ensure!(
                    !next.is_null(),
                    "masked stack addrspacecast missing next inst"
                );
                LLVMPositionBuilderBefore(builder.as_mut_ptr(), next);
                let sh_cast = LLVMBuildAddrSpaceCast(
                    builder.as_mut_ptr(),
                    sh_op0,
                    LLVMTypeOf(val),
                    c"str.sh.asc".as_ptr(),
                );
                shadow_map.insert(val as usize, sh_cast);
                return Ok(sh_cast);
            }
        }
        anyhow::bail!("unexpected pointer value in closed masked stack group")
    }

    for &sel in &group.selects {
        resolve_shadow(
            &builder,
            i8_ty_ref,
            sel,
            &group.gep_indices,
            &mut shadow_map,
        )?;
    }
    for &load in &group.loads {
        let ptr_op = unsafe { LLVMGetOperand(load, 0) };
        resolve_shadow(
            &builder,
            i8_ty_ref,
            ptr_op,
            &group.gep_indices,
            &mut shadow_map,
        )?;
    }
    // Phase 4c: Populate incoming arms of every shadow PHI.
    for &phi in &group.phis {
        let sh_phi = shadow_map[&(phi as usize)];
        let n = unsafe { LLVMCountIncoming(phi) };
        let mut inc_vals = Vec::with_capacity(n as usize);
        let mut inc_bbs = Vec::with_capacity(n as usize);
        for i in 0..n {
            let inc_v = unsafe { LLVMGetIncomingValue(phi, i) };
            let inc_b = unsafe { LLVMGetIncomingBlock(phi, i) };
            let sh_inc = resolve_shadow(
                &builder,
                i8_ty_ref,
                inc_v,
                &group.gep_indices,
                &mut shadow_map,
            )?;
            inc_vals.push(sh_inc);
            inc_bbs.push(inc_b);
        }
        unsafe { LLVMAddIncoming(sh_phi, inc_vals.as_mut_ptr(), inc_bbs.as_mut_ptr(), n) };
    }

    // 5. Replace direct global uses inside func (except our dec_call_refs) with bufs,
    //    and collect all return instructions for wiping.
    let mut returns: Vec<InstructionValue<'ctx>> = Vec::new();
    unsafe {
        let mut bb = LLVMGetFirstBasicBlock(func.as_value_ref());
        while !bb.is_null() {
            let mut inst = LLVMGetFirstInstruction(bb);
            while !inst.is_null() {
                if !dec_call_refs.contains(&(inst as usize)) {
                    let num_ops = LLVMGetNumOperands(inst) as u32;
                    for op_idx in 0..num_ops {
                        let op = LLVMGetOperand(inst, op_idx);
                        if let Some(&buf_ref) = global_to_buf.get(&(op as usize)) {
                            LLVMSetOperand(inst, op_idx, buf_ref);
                        }
                    }
                }
                if !LLVMIsAReturnInst(inst).is_null() {
                    returns.push(InstructionValue::new(inst));
                }
                inst = LLVMGetNextInstruction(inst);
            }
            bb = LLVMGetNextBasicBlock(bb);
        }
    }

    // 6. Discover closed i8 PHINodes whose incoming values all come from group.loads
    //    (or other closed i8 PHIs) so loops like `heldout_token_check` stay fused too.
    let load_set: HashSet<usize> = group.loads.iter().map(|&l| l as usize).collect();
    let mut byte_phi_set: HashSet<usize> = HashSet::new();
    let mut byte_phi_work: Vec<llvm_sys::prelude::LLVMValueRef> = Vec::new();
    for &l in &group.loads {
        for usr in collect_unique_users(l) {
            if unsafe { !LLVMIsAPHINode(usr).is_null() } {
                let ty = unsafe { LLVMTypeOf(usr) };
                if unsafe { LLVMGetTypeKind(ty) } == LLVMTypeKind::LLVMIntegerTypeKind
                    && unsafe { LLVMGetIntTypeWidth(ty) } == 8
                    && byte_phi_set.insert(usr as usize)
                {
                    byte_phi_work.push(usr);
                }
            }
        }
    }
    while let Some(pn) = byte_phi_work.pop() {
        for usr in collect_unique_users(pn) {
            if unsafe { !LLVMIsAPHINode(usr).is_null() } {
                let ty = unsafe { LLVMTypeOf(usr) };
                if unsafe { LLVMGetTypeKind(ty) } == LLVMTypeKind::LLVMIntegerTypeKind
                    && unsafe { LLVMGetIntTypeWidth(ty) } == 8
                    && byte_phi_set.insert(usr as usize)
                {
                    byte_phi_work.push(usr);
                }
            }
        }
    }
    loop {
        let mut removed = Vec::new();
        for &pn_key in &byte_phi_set {
            let pn = pn_key as llvm_sys::prelude::LLVMValueRef;
            let n = unsafe { LLVMCountIncoming(pn) };
            let mut ok = n > 0;
            for i in 0..n {
                let inc = unsafe { LLVMGetIncomingValue(pn, i) } as usize;
                if !load_set.contains(&inc) && !byte_phi_set.contains(&inc) {
                    ok = false;
                    break;
                }
            }
            if !ok {
                removed.push(pn_key);
            }
        }
        if removed.is_empty() {
            break;
        }
        for k in removed {
            byte_phi_set.remove(&k);
        }
    }
    let mut closed_byte_phis: Vec<llvm_sys::prelude::LLVMValueRef> = Vec::new();
    let mut seen_bp = HashSet::new();
    for &l in &group.loads {
        for usr in collect_unique_users(l) {
            if byte_phi_set.contains(&(usr as usize)) && seen_bp.insert(usr as usize) {
                closed_byte_phis.push(usr);
            }
        }
    }
    let mut bp_idx = 0;
    while bp_idx < closed_byte_phis.len() {
        let pn = closed_byte_phis[bp_idx];
        bp_idx += 1;
        for usr in collect_unique_users(pn) {
            if byte_phi_set.contains(&(usr as usize)) && seen_bp.insert(usr as usize) {
                closed_byte_phis.push(usr);
            }
        }
    }

    // Create shadow (phi_u, phi_r, phi_e) for each closed i8 PHI.
    let mut byte_phi_triples: HashMap<
        usize,
        (
            inkwell::values::IntValue<'ctx>,
            inkwell::values::IntValue<'ctx>,
            inkwell::values::IntValue<'ctx>,
        ),
    > = HashMap::new();
    for &pn in &closed_byte_phis {
        unsafe {
            LLVMPositionBuilderBefore(builder.as_mut_ptr(), pn);
            let pu = LLVMBuildPhi(builder.as_mut_ptr(), i8_ty_ref, c"str.phi.u".as_ptr());
            let pr = LLVMBuildPhi(builder.as_mut_ptr(), i8_ty_ref, c"str.phi.r".as_ptr());
            let pe = LLVMBuildPhi(builder.as_mut_ptr(), i8_ty_ref, c"str.phi.e".as_ptr());
            byte_phi_triples.insert(
                pn as usize,
                (
                    inkwell::values::IntValue::new(pu),
                    inkwell::values::IntValue::new(pr),
                    inkwell::values::IntValue::new(pe),
                ),
            );
        }
    }

    // 7. At each closed load i8: strip MD_range, load shadow E, unwrap R, record (U, R, E).
    let range_md_kind = context.get_kind_id("range");
    let mut load_triples: HashMap<
        usize,
        (
            inkwell::values::IntValue<'ctx>,
            inkwell::values::IntValue<'ctx>,
            inkwell::values::IntValue<'ctx>,
            llvm_sys::prelude::LLVMValueRef,
        ),
    > = HashMap::new();
    for &load in &group.loads {
        let ptr_op = unsafe { LLVMGetOperand(load, 0) };
        let sh_ptr = if let Some(&p) = shadow_map.get(&(ptr_op as usize)) {
            p
        } else {
            // If load directly used a global already replaced with buf, look up via global_to_buf reverse.
            let mut found = None;
            for (&g_key, &b_ref) in &global_to_buf {
                if b_ref == ptr_op {
                    found = shadow_map.get(&g_key).copied();
                    break;
                }
            }
            found.ok_or_else(|| anyhow::anyhow!("masked stack load missing shadow pointer"))?
        };
        unsafe { LLVMSetMetadata(load, range_md_kind, std::ptr::null_mut()) };
        let after_load = unsafe { LLVMGetNextInstruction(load) };
        anyhow::ensure!(!after_load.is_null(), "masked stack load missing next inst");
        unsafe { LLVMPositionBuilderBefore(builder.as_mut_ptr(), after_load) };
        let e_raw = unsafe {
            let l = LLVMBuildLoad2(
                builder.as_mut_ptr(),
                i8_ty_ref,
                sh_ptr,
                c"str.sh.e".as_ptr(),
            );
            LLVMSetAlignment(l, 1);
            l
        };
        let e_val = unsafe { inkwell::values::IntValue::new(e_raw) };
        let ex = builder
            .build_xor(e_val, k_dyn, "str.sh.ex")
            .context("masked stack unxor e failed")?;
        let em = builder
            .build_int_mul(ex, a_inv, "str.sh.em")
            .context("masked stack unmul e failed")?;
        let r_val = builder
            .build_int_sub(em, c_dyn, "str.sh.r")
            .context("masked stack unsub e failed")?;
        let u_val = unsafe { inkwell::values::IntValue::new(load) };
        load_triples.insert(load as usize, (u_val, r_val, e_val, after_load));
    }

    // Populate incoming values of closed i8 PHIs.
    for &pn in &closed_byte_phis {
        let (pu, pr, pe) = byte_phi_triples[&(pn as usize)];
        let n = unsafe { LLVMCountIncoming(pn) };
        let mut u_vals = Vec::with_capacity(n as usize);
        let mut r_vals = Vec::with_capacity(n as usize);
        let mut e_vals = Vec::with_capacity(n as usize);
        let mut bbs = Vec::with_capacity(n as usize);
        for i in 0..n {
            let inc = unsafe { LLVMGetIncomingValue(pn, i) } as usize;
            let bb = unsafe { LLVMGetIncomingBlock(pn, i) };
            let (iu, ir, ie) = if let Some(&(u, r, e, _)) = load_triples.get(&inc) {
                (u, r, e)
            } else {
                byte_phi_triples[&inc]
            };
            u_vals.push(iu.as_value_ref());
            r_vals.push(ir.as_value_ref());
            e_vals.push(ie.as_value_ref());
            bbs.push(bb);
        }
        unsafe {
            LLVMAddIncoming(pu.as_value_ref(), u_vals.as_mut_ptr(), bbs.as_mut_ptr(), n);
            LLVMAddIncoming(pr.as_value_ref(), r_vals.as_mut_ptr(), bbs.as_mut_ptr(), n);
            LLVMAddIncoming(pe.as_value_ref(), e_vals.as_mut_ptr(), bbs.as_mut_ptr(), n);
        }
    }

    // 8. Fuse consumers of every load and closed i8 PHI.
    let mut skip_phis = byte_phi_set.clone();
    let mut protected_batch: HashSet<usize> = HashSet::new();
    for &l in &group.loads {
        protected_batch.insert(l as usize);
    }
    for &pn in &closed_byte_phis {
        protected_batch.insert(pn as usize);
        let (pu, pr, pe) = byte_phi_triples[&(pn as usize)];
        skip_phis.insert(pu.as_value_ref() as usize);
        skip_phis.insert(pr.as_value_ref() as usize);
        skip_phis.insert(pe.as_value_ref() as usize);
        protected_batch.insert(pu.as_value_ref() as usize);
    }
    for &l in &group.loads {
        let (u_val, r_val, e_val, after_load) = load_triples[&(l as usize)];
        fuse_byte_node_users(
            context,
            &builder,
            l,
            u_val,
            r_val,
            e_val,
            after_load,
            shift_a,
            shift_b,
            &skip_phis,
            &mut protected_batch,
        )?;
    }
    for &pn in &closed_byte_phis {
        let (pu, pr, pe) = byte_phi_triples[&(pn as usize)];
        let bb = unsafe { LLVMGetInstructionParent(pn) };
        let non_phi = first_non_phi_instruction(bb)
            .ok_or_else(|| anyhow::anyhow!("masked stack phi block missing non-phi inst"))?;
        fuse_byte_node_users(
            context,
            &builder,
            pn,
            pu,
            pr,
            pe,
            non_phi,
            shift_a,
            shift_b,
            &skip_phis,
            &mut protected_batch,
        )?;
    }
    for &pn in &closed_byte_phis {
        unsafe { LLVMInstructionEraseFromParent(pn) };
    }

    // 9. Wipe each contiguous [2 * len x i8] stack buffer before every return.
    for ret_inst in returns {
        builder.position_before(&ret_inst);
        for (idx, &(rec, _site, _perm)) in items.iter().enumerate() {
            let wipe_len = i32_ty.const_int(u64::from(rec.len * 2), false);
            builder
                .build_call(stack_zero_fn, &[bufs[idx].into(), wipe_len.into()], "")
                .context("masked stack return zero call failed")?;
        }
    }
    Ok(())
}

fn emit_stack_sites<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    dec_name: &str,
    masked_dec_name: &str,
    stack_zero_fn: FunctionValue<'ctx>,
    records: &[(EncryptedString<'ctx>, Vec<StackSite<'ctx>>)],
    cluster_specs: &[PolyClusterSpec; 4],
    rng: &mut impl RngExt,
) -> Result<()> {
    use inkwell::types::AsTypeRef;
    use llvm_sys::core::{
        LLVMBuildCallWithOperandBundles, LLVMCreateOperandBundle, LLVMGetFirstBasicBlock,
        LLVMGetFirstInstruction, LLVMGetInstructionParent, LLVMGetNextBasicBlock,
        LLVMGetNextInstruction, LLVMGetNormalDest, LLVMGetNumOperands, LLVMGetOperand,
        LLVMGetUnwindDest, LLVMIsAAllocaInst, LLVMIsAReturnInst, LLVMSetNormalDest, LLVMSetOperand,
        LLVMSetTailCall,
    };

    // Derive per-string physical permutation + odd affine multiplier (re-encoding
    // is finalized below once Layer 1B masked vs polymorphic Layer 1A clusters are
    // assigned so each plain cluster uses its distinct key-schedule family!).
    let mut perms: Vec<StackPermParams> = Vec::with_capacity(records.len());
    for (rec, _sites) in records {
        perms.push(derive_stack_perm_params(rec.len, rng));
    }

    // Group LocalReadFunction sites per function and check Layer 1B eligibility
    // (pure closed `load i8` graph + 2*len fits within MAX_STACK_BYTES_PER_FN).
    let mut total_bytes_per_fn: HashMap<usize, u32> = HashMap::new();
    let mut local_by_fn_order: Vec<usize> = Vec::new();
    let mut local_by_fn: HashMap<usize, Vec<(usize, usize)>> = HashMap::new();
    for (rec_idx, (rec, sites)) in records.iter().enumerate() {
        for (site_idx, site) in sites.iter().enumerate() {
            let fn_key = site.func.as_value_ref() as usize;
            *total_bytes_per_fn.entry(fn_key).or_insert(0) += rec.len;
            if site.kind == StackSiteKind::LocalReadFunction {
                local_by_fn
                    .entry(fn_key)
                    .or_insert_with(|| {
                        local_by_fn_order.push(fn_key);
                        Vec::new()
                    })
                    .push((rec_idx, site_idx));
            }
        }
    }

    let mut masked_groups: HashMap<usize, ClosedMaskedGroup> = HashMap::new();
    for &fn_key in &local_by_fn_order {
        let pairs = &local_by_fn[&fn_key];
        let mut all_pure = true;
        let mut extra_bytes = 0u32;
        let mut local_globals = Vec::with_capacity(pairs.len());
        let func = records[pairs[0].0].1[pairs[0].1].func;
        for &(rec_idx, site_idx) in pairs {
            let rec = &records[rec_idx].0;
            let site = &records[rec_idx].1[site_idx];
            if !site.clear_tail_calls.is_empty() {
                all_pure = false;
                break;
            }
            extra_bytes = extra_bytes.saturating_add(rec.len);
            local_globals.push(rec.global.as_value_ref());
        }
        let base_bytes = total_bytes_per_fn.get(&fn_key).copied().unwrap_or(0);
        if all_pure && base_bytes.saturating_add(extra_bytes) <= MAX_STACK_BYTES_PER_FN {
            if let Some(group) = analyze_closed_masked_group(func, &local_globals) {
                masked_groups.insert(fn_key, group);
            }
        }
    }

    let need_masked = !masked_groups.is_empty();
    let need_plain = records.iter().any(|(_, sites)| {
        sites.iter().any(|site| {
            site.kind != StackSiteKind::LocalReadFunction
                || !masked_groups.contains_key(&(site.func.as_value_ref() as usize))
        })
    });

    let stack_spec = &cluster_specs[0];
    let dyn_spec = &cluster_specs[1];
    let masked_dec_fn = if need_masked {
        Some(build_stack_decrypt_masked_function(
            context,
            module,
            masked_dec_name,
            stack_spec,
            dyn_spec,
        )?)
    } else {
        None
    };

    // Upgrade 6B: Assign each plain stack-string record to one of 1..=4
    // polymorphic decoder clusters, each with a distinct key-schedule family
    // (`0..=3`) and a distinct permuted 8-parameter signature. Records used by
    // Layer 1B (`masked_groups`) retain family 0 for the masked helper.
    let plain_indices: Vec<usize> = records
        .iter()
        .enumerate()
        .filter(|(_, (_, sites))| {
            sites.iter().any(|site| {
                site.kind != StackSiteKind::LocalReadFunction
                    || !masked_groups.contains_key(&(site.func.as_value_ref() as usize))
            })
        })
        .map(|(idx, _)| idx)
        .collect();
    let num_clusters = plain_indices.len().clamp(1, 4);
    let base_family = rng.random::<u8>() & 3;
    let base_perm = (rng.random::<u32>() as usize) % STACK_PARAM_PERMS.len();
    let mut cluster_of_rec: Vec<usize> = vec![0; records.len()];
    let mut decoders: Vec<PolymorphicStackDecoder<'ctx>> = Vec::new();
    if need_plain {
        for c_idx in 0..num_clusters {
            let family = (base_family.wrapping_add(c_idx as u8)) & 3;
            let param_perm = STACK_PARAM_PERMS[(base_perm + c_idx) % STACK_PARAM_PERMS.len()];
            let helper_name = if c_idx == 0 {
                dec_name.to_owned()
            } else {
                format!("__lyra_stack_dec_{:08x}__", rng.random::<u32>())
            };
            let func = build_stack_decrypt_function(
                context,
                module,
                &helper_name,
                family,
                param_perm,
                stack_spec,
            )?;
            decoders.push(PolymorphicStackDecoder {
                func,
                family,
                perm: param_perm,
            });
        }
        for (pos_i, &rec_idx) in plain_indices.iter().enumerate() {
            let used_by_masked = records[rec_idx].1.iter().any(|site| {
                site.kind == StackSiteKind::LocalReadFunction
                    && masked_groups.contains_key(&(site.func.as_value_ref() as usize))
            });
            if used_by_masked {
                // Keep family 0 compatible with masked Layer 1B; find/use cluster 0
                // or match family 0 cleanly.
                let c_idx = decoders.iter().position(|d| d.family == 0).unwrap_or(0);
                cluster_of_rec[rec_idx] = c_idx;
                perms[rec_idx].family = decoders[c_idx].family;
            } else {
                let c_idx = pos_i % num_clusters;
                cluster_of_rec[rec_idx] = c_idx;
                perms[rec_idx].family = decoders[c_idx].family;
            }
        }
    }
    // Re-encode every stack string global with its assigned cluster family!
    for (rec_idx, (rec, _)) in records.iter().enumerate() {
        reencode_stack_global_permuted(context, rec, perms[rec_idx], cluster_specs)?;
    }

    // Emit Layer 1B functions first (consuming all their LocalReadFunction sites).
    if let Some(mdec_fn) = masked_dec_fn {
        for &fn_key in &local_by_fn_order {
            if let Some(group) = masked_groups.get(&fn_key) {
                let pairs = &local_by_fn[&fn_key];
                let func = records[pairs[0].0].1[pairs[0].1].func;
                let items: Vec<(&EncryptedString<'ctx>, &StackSite<'ctx>, StackPermParams)> = pairs
                    .iter()
                    .map(|&(r_idx, s_idx)| {
                        (&records[r_idx].0, &records[r_idx].1[s_idx], perms[r_idx])
                    })
                    .collect();
                emit_masked_local_read_function(
                    context,
                    func,
                    group,
                    &items,
                    mdec_fn,
                    stack_zero_fn,
                    rng,
                )?;
            }
        }
    }

    if decoders.is_empty() {
        return Ok(());
    }

    let i8_ty = context.i8_type();
    let i32_ty = context.i32_type();
    let align_id = Attribute::get_named_enum_kind_id("align");
    let builder = context.create_builder();

    for (rec_idx, (rec, sites)) in records.iter().enumerate() {
        let perm = perms[rec_idx];
        let global_align = rec.global.get_alignment().max(1);
        let arr_ty = i8_ty.array_type(rec.len);
        let len_val = i32_ty.const_int(u64::from(rec.len), false);
        let cipher_ptr = rec.global.as_pointer_value();
        let seed_val = i32_ty.const_int(u64::from(rec.key_seed), false);
        let step_val = i32_ty.const_int(u64::from(rec.key_step), false);
        let start_val = i32_ty.const_int(u64::from(perm.start), false);
        let stride_val = i32_ty.const_int(u64::from(perm.stride), false);
        let odd_inv_val = i8_ty.const_int(u64::from(perm.odd_inv), false);
        let cluster_dec = &decoders[cluster_of_rec[rec_idx]];
        let use_inline_short = records.len() >= 4 && rec.len <= 32;

        for site in sites {
            if site.kind == StackSiteKind::LocalReadFunction {
                if masked_groups.contains_key(&(site.func.as_value_ref() as usize)) {
                    continue;
                }
                let entry = site
                    .func
                    .get_first_basic_block()
                    .ok_or_else(|| anyhow::anyhow!("stack string caller missing entry block"))?;
                if let Some(first) = entry.get_first_instruction() {
                    builder.position_before(&first);
                } else {
                    builder.position_at_end(entry);
                }
                let buf = builder
                    .build_alloca(arr_ty, "lyra.str.stack")
                    .context("stack string alloca failed")?;
                if let Some(inst) = buf.as_instruction() {
                    let _ = inst.set_alignment(site.min_align.max(global_align));
                }

                // Decode right after static entry allocas so all local reads see plaintext.
                let mut dec_anchor = unsafe { LLVMGetFirstInstruction(entry.as_mut_ptr()) };
                while !dec_anchor.is_null() && unsafe { !LLVMIsAAllocaInst(dec_anchor).is_null() } {
                    dec_anchor = unsafe { LLVMGetNextInstruction(dec_anchor) };
                }
                anyhow::ensure!(
                    !dec_anchor.is_null(),
                    "stack string entry block missing non-alloca instruction"
                );
                let anchor_inst = unsafe { InstructionValue::new(dec_anchor) };
                let mut skip_insts: HashSet<usize> = HashSet::new();
                if use_inline_short {
                    let mut pre_existing: HashSet<usize> = HashSet::new();
                    unsafe {
                        let mut cur = LLVMGetFirstInstruction(entry.as_mut_ptr());
                        while !cur.is_null() {
                            pre_existing.insert(cur as usize);
                            cur = LLVMGetNextInstruction(cur);
                        }
                    }
                    builder.position_before(&anchor_inst);
                    emit_inline_stack_decode(
                        context, &builder, buf, cipher_ptr, rec, perm, stack_spec,
                    )?;
                    unsafe {
                        let mut cur = LLVMGetFirstInstruction(entry.as_mut_ptr());
                        while !cur.is_null() {
                            if !pre_existing.contains(&(cur as usize)) {
                                skip_insts.insert(cur as usize);
                            }
                            cur = LLVMGetNextInstruction(cur);
                        }
                    }
                } else {
                    builder.position_before(&anchor_inst);
                    let call_args = permute_stack_args(
                        [
                            buf.into(),
                            cipher_ptr.into(),
                            len_val.into(),
                            seed_val.into(),
                            step_val.into(),
                            start_val.into(),
                            stride_val.into(),
                            odd_inv_val.into(),
                        ],
                        cluster_dec.perm,
                    );
                    let dec_call = builder
                        .build_call(cluster_dec.func, &call_args, "")
                        .context("stack string decode call failed")?;
                    skip_insts.insert(dec_call.as_value_ref() as usize);
                }

                // Replace all direct uses of the ciphertext global inside this function
                // (skipping our own stack decode instructions) with the stack buffer.
                let global_ref = rec.global.as_value_ref();
                let buf_ref = buf.as_value_ref();
                let mut returns: Vec<InstructionValue<'ctx>> = Vec::new();
                unsafe {
                    let mut bb = LLVMGetFirstBasicBlock(site.func.as_value_ref());
                    while !bb.is_null() {
                        let mut inst = LLVMGetFirstInstruction(bb);
                        while !inst.is_null() {
                            if !skip_insts.contains(&(inst as usize)) {
                                let num_ops = LLVMGetNumOperands(inst) as u32;
                                for op_idx in 0..num_ops {
                                    if LLVMGetOperand(inst, op_idx) == global_ref {
                                        LLVMSetOperand(inst, op_idx, buf_ref);
                                    }
                                }
                            }
                            if !LLVMIsAReturnInst(inst).is_null() {
                                returns.push(InstructionValue::new(inst));
                            }
                            inst = LLVMGetNextInstruction(inst);
                        }
                        bb = LLVMGetNextBasicBlock(bb);
                    }
                }
                for call in &site.clear_tail_calls {
                    unsafe { LLVMSetTailCall(call.as_value_ref(), 0) };
                }
                for ret_inst in returns {
                    builder.position_before(&ret_inst);
                    builder
                        .build_call(stack_zero_fn, &[buf.into(), len_val.into()], "")
                        .context("stack string local-read return zero call failed")?;
                }
                continue;
            }

            let call_inst = site
                .call
                .ok_or_else(|| anyhow::anyhow!("call/invoke stack site missing instruction"))?;
            let mut req_align = global_align.max(site.min_align);
            for &idx in &site.arg_indices {
                let attr = unsafe {
                    llvm_sys::core::LLVMGetCallSiteEnumAttribute(
                        call_inst.as_value_ref(),
                        idx + 1,
                        align_id,
                    )
                };
                if !attr.is_null() {
                    let v = unsafe { llvm_sys::core::LLVMGetEnumAttributeValue(attr) } as u32;
                    req_align = req_align.max(v);
                }
            }
            let entry = site
                .func
                .get_first_basic_block()
                .ok_or_else(|| anyhow::anyhow!("stack string caller missing entry block"))?;
            if let Some(first) = entry.get_first_instruction() {
                builder.position_before(&first);
            } else {
                builder.position_at_end(entry);
            }
            let buf = builder
                .build_alloca(arr_ty, "lyra.str.stack")
                .context("stack string alloca failed")?;
            if let Some(inst) = buf.as_instruction() {
                let _ = inst.set_alignment(req_align);
            }

            builder.position_before(&call_inst);
            let call_args = permute_stack_args(
                [
                    buf.into(),
                    cipher_ptr.into(),
                    len_val.into(),
                    seed_val.into(),
                    step_val.into(),
                    start_val.into(),
                    stride_val.into(),
                    odd_inv_val.into(),
                ],
                cluster_dec.perm,
            );
            builder
                .build_call(cluster_dec.func, &call_args, "")
                .context("stack string decode call failed")?;

            for &idx in &site.arg_indices {
                assert!(call_inst.set_operand(idx, buf));
            }

            match site.kind {
                StackSiteKind::Call => {
                    unsafe { LLVMSetTailCall(call_inst.as_value_ref(), 0) };
                    let next_raw = unsafe { LLVMGetNextInstruction(call_inst.as_value_ref()) };
                    anyhow::ensure!(
                        !next_raw.is_null(),
                        "stack string call must have a following instruction"
                    );
                    let next_inst = unsafe { InstructionValue::new(next_raw) };
                    builder.position_before(&next_inst);
                    builder
                        .build_call(stack_zero_fn, &[buf.into(), len_val.into()], "")
                        .context("stack string zero call failed")?;
                }
                StackSiteKind::InvokeLandingPad
                | StackSiteKind::InvokeCleanupPad
                | StackSiteKind::InvokeCatchSwitch => {
                    let invoke_ref = call_inst.as_value_ref();
                    let invoke_bb = unsafe { LLVMGetInstructionParent(invoke_ref) };
                    let normal_bb_raw = unsafe { LLVMGetNormalDest(invoke_ref) };
                    let unwind_bb_raw = unsafe { LLVMGetUnwindDest(invoke_ref) };
                    let normal_bb = unsafe { inkwell::basic_block::BasicBlock::new(normal_bb_raw) }
                        .ok_or_else(|| anyhow::anyhow!("invoke missing normal destination"))?;

                    // 1. Normal exit trampoline: zero buffer, then branch to original normal dest.
                    let norm_tramp = context.append_basic_block(site.func, "lyra.str.stack.norm");
                    builder.position_at_end(norm_tramp);
                    builder
                        .build_call(stack_zero_fn, &[buf.into(), len_val.into()], "")
                        .context("stack string normal-edge zero call failed")?;
                    builder
                        .build_unconditional_branch(normal_bb)
                        .context("stack string normal-edge branch failed")?;
                    unsafe { LLVMSetNormalDest(invoke_ref, norm_tramp.as_mut_ptr()) };
                    rewrite_phi_predecessor(
                        &builder,
                        normal_bb_raw,
                        invoke_bb,
                        norm_tramp.as_mut_ptr(),
                    );

                    if site.kind == StackSiteKind::InvokeCatchSwitch {
                        // 2. Windows MSVC catchswitch unwind trampoline:
                        //    `invoke ... unwind label %lyra.str.stack.unwind`
                        //    `%cp = cleanuppad within none []`
                        //    `call void @stack_zero(buf, len) [ "funclet"(token %cp) ]`
                        //    `cleanupret from %cp unwind label %orig_catchswitch`
                        let pad_raw =
                            first_non_phi_instruction(unwind_bb_raw).ok_or_else(|| {
                                anyhow::anyhow!("invoke unwind dest missing catchswitch")
                            })?;
                        let parent_pad = unsafe { LLVMGetOperand(pad_raw, 0) };
                        let unwind_tramp =
                            context.append_basic_block(site.func, "lyra.str.stack.unwind");
                        builder.position_at_end(unwind_tramp);
                        let mut cp_raw = unsafe {
                            llvm_sys::core::LLVMBuildCleanupPad(
                                builder.as_mut_ptr(),
                                parent_pad,
                                std::ptr::null_mut(),
                                0,
                                c"lyra.str.cp".as_ptr(),
                            )
                        };
                        let bundle = unsafe {
                            LLVMCreateOperandBundle(c"funclet".as_ptr(), 7, &mut cp_raw, 1)
                        };
                        let mut call_args = [buf.as_value_ref(), len_val.as_value_ref()];
                        let mut bundles = [bundle];
                        unsafe {
                            LLVMBuildCallWithOperandBundles(
                                builder.as_mut_ptr(),
                                stack_zero_fn.get_type().as_type_ref(),
                                stack_zero_fn.as_value_ref(),
                                call_args.as_mut_ptr(),
                                2,
                                bundles.as_mut_ptr(),
                                1,
                                c"".as_ptr(),
                            );
                            llvm_sys::core::LLVMDisposeOperandBundle(bundle);
                            llvm_sys::core::LLVMBuildCleanupRet(
                                builder.as_mut_ptr(),
                                cp_raw,
                                unwind_bb_raw,
                            );
                            llvm_sys::core::LLVMSetUnwindDest(
                                invoke_ref,
                                unwind_tramp.as_mut_ptr(),
                            );
                        }
                        rewrite_phi_predecessor(
                            &builder,
                            unwind_bb_raw,
                            invoke_bb,
                            unwind_tramp.as_mut_ptr(),
                        );
                    } else {
                        // 2. Unwind exit cleanup: zero buffer immediately after landingpad / cleanuppad.
                        let pad_raw = first_non_phi_instruction(unwind_bb_raw)
                            .ok_or_else(|| anyhow::anyhow!("invoke unwind dest missing EH pad"))?;
                        let after_pad_raw = unsafe { LLVMGetNextInstruction(pad_raw) };
                        anyhow::ensure!(
                            !after_pad_raw.is_null(),
                            "EH pad must have a following instruction"
                        );
                        let after_pad = unsafe { InstructionValue::new(after_pad_raw) };
                        builder.position_before(&after_pad);
                        if site.kind == StackSiteKind::InvokeLandingPad {
                            builder
                                .build_call(stack_zero_fn, &[buf.into(), len_val.into()], "")
                                .context("stack string landingpad zero call failed")?;
                        } else {
                            // Windows MSVC cleanuppad requires a matching "funclet" operand bundle.
                            let mut pad_arg = pad_raw;
                            let bundle = unsafe {
                                LLVMCreateOperandBundle(c"funclet".as_ptr(), 7, &mut pad_arg, 1)
                            };
                            let mut call_args = [buf.as_value_ref(), len_val.as_value_ref()];
                            let mut bundles = [bundle];
                            unsafe {
                                LLVMBuildCallWithOperandBundles(
                                    builder.as_mut_ptr(),
                                    stack_zero_fn.get_type().as_type_ref(),
                                    stack_zero_fn.as_value_ref(),
                                    call_args.as_mut_ptr(),
                                    2,
                                    bundles.as_mut_ptr(),
                                    1,
                                    c"".as_ptr(),
                                );
                                llvm_sys::core::LLVMDisposeOperandBundle(bundle);
                            }
                        }
                    }
                }
                StackSiteKind::LocalReadFunction => unreachable!(),
            }
        }
    }
    Ok(())
}

fn create_state_global<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    for_global: &GlobalValue<'ctx>,
    field_idx: u32,
) -> GlobalValue<'ctx> {
    let base = for_global
        .get_name()
        .to_str()
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("anon_{:x}", for_global.as_value_ref() as usize));
    let state_name = format!("lyra_str_state.{base}.{field_idx}");
    let i8_ty = context.i8_type();
    let state = module.add_global(i8_ty, None, &state_name);
    state.set_initializer(&i8_ty.const_zero());
    state.set_linkage(Linkage::Private);
    state.set_constant(false);
    state.set_alignment(1);
    state.set_unnamed_address(UnnamedAddress::None);
    state
}

fn build_lazy_decrypt_function<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    name: &str,
    decrypt_fn: FunctionValue<'ctx>,
    spec: &PolyClusterSpec,
) -> Result<FunctionValue<'ctx>> {
    let i8_ty = context.i8_type();
    let i32_ty = context.i32_type();
    let ptr_ty = context.ptr_type(AddressSpace::default());

    let logical_tys: [inkwell::types::BasicMetadataTypeEnum<'ctx>; 5] = [
        ptr_ty.into(),
        ptr_ty.into(),
        i32_ty.into(),
        i32_ty.into(),
        i32_ty.into(),
    ];
    let param_tys: Vec<inkwell::types::BasicMetadataTypeEnum<'ctx>> =
        spec.lazy_perm.iter().map(|&i| logical_tys[i]).collect();
    let fn_ty = context.void_type().fn_type(&param_tys, false);
    let f = module.add_function(name, fn_ty, None);
    f.set_linkage(Linkage::Internal);
    mark_runtime_helper(context, f);

    let find_param = |logical: usize| -> u32 {
        spec.lazy_perm
            .iter()
            .position(|&x| x == logical)
            .expect("valid lazy perm") as u32
    };
    let entry = context.append_basic_block(f, "entry");
    let try_claim = context.append_basic_block(f, "try_claim");
    let decrypt_bb = context.append_basic_block(f, "decrypt");
    let wait_bb = context.append_basic_block(f, "wait");
    let exit = context.append_basic_block(f, "exit");

    let builder = context.create_builder();
    let state_ptr = f.get_nth_param(find_param(0)).unwrap().into_pointer_value();
    let buf_ptr = f.get_nth_param(find_param(1)).unwrap().into_pointer_value();
    let len_val = f.get_nth_param(find_param(2)).unwrap().into_int_value();
    let seed_val = f.get_nth_param(find_param(3)).unwrap().into_int_value();
    let step_val = f.get_nth_param(find_param(4)).unwrap().into_int_value();
    let zero = i8_ty.const_zero();
    let one = i8_ty.const_int(1, false);
    let two = i8_ty.const_int(2, false);

    // Fast path: acquire load of state byte; return immediately when == 2.
    builder.position_at_end(entry);
    let cur_val = builder
        .build_load(i8_ty, state_ptr, "cur")
        .context("lazy acquire load failed")?
        .into_int_value();
    if let Some(inst) = cur_val.as_instruction() {
        inst.set_atomic_ordering(AtomicOrdering::Acquire)
            .map_err(|e| anyhow::anyhow!("set acquire ordering failed: {e}"))?;
        inst.set_alignment(1)
            .map_err(|e| anyhow::anyhow!("set align failed: {e}"))?;
    }
    let done = builder
        .build_int_compare(inkwell::IntPredicate::EQ, cur_val, two, "done")
        .context("lazy icmp failed")?;
    builder
        .build_conditional_branch(done, exit, try_claim)
        .context("lazy fast br failed")?;

    // Cold path: claim decryption via cmpxchg 0 -> 1 (acq_rel / acquire).
    builder.position_at_end(try_claim);
    let cx = builder
        .build_cmpxchg(
            state_ptr,
            zero,
            one,
            AtomicOrdering::AcquireRelease,
            AtomicOrdering::Acquire,
        )
        .map_err(|e| anyhow::anyhow!("lazy cmpxchg failed: {e}"))?;
    let won = builder
        .build_extract_value(cx, 1, "won")
        .context("extract cmpxchg ok failed")?
        .into_int_value();
    builder
        .build_conditional_branch(won, decrypt_bb, wait_bb)
        .context("lazy claim br failed")?;

    // Winner decrypts bytes in place, then publishes state = 2 with release ordering.
    builder.position_at_end(decrypt_bb);
    let dec_logical: [inkwell::values::BasicMetadataValueEnum<'ctx>; 4] = [
        buf_ptr.into(),
        len_val.into(),
        seed_val.into(),
        step_val.into(),
    ];
    let dec_args: Vec<inkwell::values::BasicMetadataValueEnum<'ctx>> =
        spec.dec_perm.iter().map(|&i| dec_logical[i]).collect();
    builder
        .build_call(decrypt_fn, &dec_args, "")
        .context("lazy decrypt call failed")?;
    let rel_store = builder
        .build_store(state_ptr, two)
        .context("lazy release store failed")?;
    rel_store
        .set_atomic_ordering(AtomicOrdering::Release)
        .map_err(|e| anyhow::anyhow!("set release ordering failed: {e}"))?;
    rel_store
        .set_alignment(1)
        .map_err(|e| anyhow::anyhow!("set store align failed: {e}"))?;
    builder
        .build_unconditional_branch(exit)
        .context("lazy decrypt exit br failed")?;

    // Concurrent loser waits until winner publishes state == 2.
    builder.position_at_end(wait_bb);
    let w_val = builder
        .build_load(i8_ty, state_ptr, "w")
        .context("lazy wait load failed")?
        .into_int_value();
    if let Some(inst) = w_val.as_instruction() {
        inst.set_atomic_ordering(AtomicOrdering::Acquire)
            .map_err(|e| anyhow::anyhow!("set wait acquire ordering failed: {e}"))?;
        inst.set_alignment(1)
            .map_err(|e| anyhow::anyhow!("set wait align failed: {e}"))?;
    }
    let ready = builder
        .build_int_compare(inkwell::IntPredicate::EQ, w_val, two, "ready")
        .context("lazy wait icmp failed")?;
    builder
        .build_conditional_branch(ready, exit, wait_bb)
        .context("lazy wait br failed")?;

    builder.position_at_end(exit);
    builder.build_return(None).context("lazy ret failed")?;
    Ok(f)
}

fn emit_lazy_calls<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    lazy_fns: &[Option<FunctionValue<'ctx>>; 4],
    cluster_specs: &[PolyClusterSpec; 4],
    records: &[(EncryptedString<'ctx>, Vec<InstructionValue<'ctx>>)],
) -> Result<()> {
    let i32_ty = context.i32_type();
    let builder = context.create_builder();
    for (rec, sites) in records {
        let k = rec.cluster as usize;
        let spec = &cluster_specs[k];
        let lazy_fn = lazy_fns[k].expect("lazy cluster helper must exist");
        let state_global =
            create_state_global(context, module, &rec.global, rec.field_idx.unwrap_or(0));
        let state_ptr = state_global.as_pointer_value();
        let seed_val = i32_ty.const_int(u64::from(rec.key_seed), false);
        let step_val = i32_ty.const_int(u64::from(rec.key_step), false);
        let enc_len_val = i32_ty.const_int(u64::from(rec.len ^ spec.len_key), false);
        for site in sites {
            builder.position_before(site);
            let data_ptr = if let Some(field_idx) = rec.field_idx {
                let gp = rec.global.as_pointer_value();
                let struct_ty = match rec.global.get_value_type() {
                    inkwell::types::AnyTypeEnum::StructType(st) => st,
                    other => {
                        anyhow::bail!(
                            "expected struct global type for lazy field access but got {:?}",
                            other
                        )
                    }
                };
                builder
                    .build_struct_gep(struct_ty, gp, field_idx, "lazy_field_gep")
                    .map_err(|e| anyhow::anyhow!("lazy struct_gep failed: {e:?}"))?
            } else {
                rec.global.as_pointer_value()
            };
            let logical: [inkwell::values::BasicMetadataValueEnum<'ctx>; 5] = [
                state_ptr.into(),
                data_ptr.into(),
                enc_len_val.into(),
                seed_val.into(),
                step_val.into(),
            ];
            let args: Vec<inkwell::values::BasicMetadataValueEnum<'ctx>> =
                spec.lazy_perm.iter().map(|&i| logical[i]).collect();
            builder
                .build_call(lazy_fn, &args, "")
                .context("emit lazy decrypt call failed")?;
        }
    }
    Ok(())
}

/// Append a ctor entry into `llvm.global_ctors`. If the variable already
/// exists, its existing initializer entries are preserved; otherwise a new
/// appending-linkage global is created.
fn append_to_global_ctors<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    function: FunctionValue<'ctx>,
    priority: i32,
) -> Result<()> {
    let i32_ty = context.i32_type();
    let ptr_ty = context.ptr_type(AddressSpace::default());

    // struct { i32, ptr, ptr }
    let ctor_struct_ty = context.struct_type(&[i32_ty.into(), ptr_ty.into(), ptr_ty.into()], false);

    let fn_ptr = function.as_global_value().as_pointer_value();

    // Build the new entry: { i32 <priority>, ptr @function, ptr null }
    let new_entry = ctor_struct_ty.const_named_struct(&[
        i32_ty.const_int(priority as u64, true).into(),
        fn_ptr.into(),
        ptr_ty.const_null().into(),
    ]);

    // Collect existing entries if @llvm.global_ctors is already present.
    let mut entries: Vec<inkwell::values::StructValue<'ctx>> = Vec::new();
    let existing = module.get_global("llvm.global_ctors");

    if let Some(existing_gv) = existing {
        if let Some(init) = existing_gv.get_initializer() {
            if let BasicValueEnum::ArrayValue(arr) = init {
                // We have to extract each struct element. inkwell doesn't
                // expose `LLVMGetAggregateElement` directly, but the
                // ArrayValue type we can at least count via its array type
                // length.
                let count = arr.get_type().len();
                // Use LLVM C API to grab each element
                use llvm_sys::core::LLVMGetAggregateElement;
                for i in 0..count {
                    let raw = unsafe { LLVMGetAggregateElement(arr.as_value_ref(), i) };
                    if raw.is_null() {
                        continue;
                    }
                    // Each element is a { i32, ptr, ptr } struct value.
                    let sv = unsafe { inkwell::values::StructValue::new(raw) };
                    entries.push(sv);
                }
            }
        }
        // Remove the existing global so we can recreate with a bigger array.
        unsafe {
            use llvm_sys::core::LLVMDeleteGlobal;
            LLVMDeleteGlobal(existing_gv.as_value_ref());
        }
    }

    entries.push(new_entry);

    // Build the new array initializer
    let arr_ty = ctor_struct_ty.array_type(entries.len() as u32);
    let arr_init = ctor_struct_ty.const_array(&entries);

    // Sanity: recreate the global
    let new_global = module.add_global(arr_ty, None, "llvm.global_ctors");
    new_global.set_linkage(Linkage::Appending);
    new_global.set_initializer(&arr_init);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::values::AnyValue;
    use inkwell::OptimizationLevel;
    use llvm_sys::core::LLVMGetOperand;

    fn parse<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let mut bytes = ir.as_bytes().to_vec();
        bytes.push(0);
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes,
                "string-safety",
            ))
            .unwrap();
        module.verify().unwrap();
        module
    }

    #[test]
    fn function_policy_keeps_protected_storage_readable_and_encrypts_neighbors() {
        let context = Context::create();
        let mut module = parse(
            &context,
            r#"
            @protected = private constant [4 x i8] c"one\00", !lyra.no_obfuscate !0
            @wrapped = internal constant { [4 x i8] } { [4 x i8] c"two\00" }, !lyra.no_obfuscate !0
            @selected = private constant [4 x i8] c"yes\00"
            @selected_wrapped = internal constant { [4 x i8] } { [4 x i8] c"new\00" }
            define ptr @protected_address() "lyra.no_obfuscate" { ret ptr @protected }
            define ptr @wrapped_address() "lyra.no_obfuscate" { ret ptr @wrapped }
            define ptr @selected_address() { ret ptr @selected }
            define ptr @selected_wrapped_address() { ret ptr @selected_wrapped }
            !0 = !{!"source opt-out"}
            "#,
        );
        super::super::util::set_native_test_target(&module);
        let globals: Vec<_> = module
            .get_globals()
            .map(|global| (global, global.print_to_string(), global.get_initializer()))
            .collect();
        let bodies: Vec<_> = module
            .get_functions()
            .map(|function| (function, function.print_to_string()))
            .collect();
        apply(&context, &mut module, &[]).unwrap();
        module.verify().unwrap();
        for (global, before, initializer) in globals {
            if matches!(global.get_name().to_str(), Ok("protected" | "wrapped")) {
                assert_eq!(global.print_to_string(), before);
                assert!(global.is_constant());
            } else {
                assert_ne!(global.get_initializer(), initializer);
                assert!(!global.is_constant());
            }
        }
        for (function, before) in bodies {
            assert_eq!(function.print_to_string(), before);
        }
        let constructor = module
            .get_functions()
            .find(|function| {
                function
                    .get_name()
                    .to_bytes()
                    .starts_with(b"lyra_decrypt_strings_stub_")
            })
            .unwrap()
            .get_name()
            .to_str()
            .unwrap()
            .to_owned();
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::None)
            .unwrap();
        unsafe {
            type Address = unsafe extern "C" fn() -> *const u8;
            for (name, expected) in [
                ("protected_address", b"one\0"),
                ("wrapped_address", b"two\0"),
            ] {
                let pointer = engine.get_function::<Address>(name).unwrap().call();
                assert_eq!(std::slice::from_raw_parts(pointer, 4), expected);
            }
            engine
                .get_function::<unsafe extern "C" fn()>(&constructor)
                .unwrap()
                .call();
            for (name, expected) in [
                ("protected_address", b"one\0"),
                ("wrapped_address", b"two\0"),
                ("selected_address", b"yes\0"),
                ("selected_wrapped_address", b"new\0"),
            ] {
                let pointer = engine.get_function::<Address>(name).unwrap().call();
                assert_eq!(std::slice::from_raw_parts(pointer, 4), expected);
            }
        }
    }

    #[test]
    fn function_policy_protected_constructor_table_prevents_storage_mutation() {
        let context = Context::create();
        let mut module = parse(
            &context,
            r#"
            @text = private constant [4 x i8] c"yes\00"
            @llvm.global_ctors = appending global [1 x { i32, ptr, ptr }]
                [{ i32, ptr, ptr } { i32 65535, ptr @ctor, ptr null }], !lyra.no_obfuscate !0
            define void @ctor() { ret void }
            !0 = !{}
            "#,
        );
        let before = module.print_to_string();
        apply(&context, &mut module, &[]).unwrap();
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn coalesced_exported_and_tls_storage_remains_intact() {
        let context = Context::create();
        let mut module = parse(
            &context,
            r#"
            $group = comdat any
            @once = linkonce constant [4 x i8] c"one\00"
            @odr = linkonce_odr hidden constant [4 x i8] c"two\00", comdat($group)
            @weak = weak constant [4 x i8] c"tri\00"
            @weak_odr = weak_odr protected constant { [4 x i8] } { [4 x i8] c"for\00" }
            @exported = constant [4 x i8] c"pub\00"
            @available = available_externally constant [4 x i8] c"ext\00"
            @common = common global [4 x i8] zeroinitializer
            @group_local = internal constant [4 x i8] c"grp\00", comdat($group)
            @tls = internal thread_local constant [4 x i8] c"tls\00"
            @tls_struct = internal thread_local constant { [4 x i8] } { [4 x i8] c"thr\00" }
            @private = private constant [4 x i8] c"yes\00"
            @internal = internal constant { [4 x i8] } { [4 x i8] c"loc\00" }
            "#,
        );
        let protected: Vec<_> = module
            .get_globals()
            .filter(|global| !matches!(global.get_name().to_str(), Ok("private" | "internal")))
            .map(|global| {
                (
                    global,
                    global.get_initializer(),
                    global.get_linkage(),
                    global.get_visibility(),
                    unsafe { llvm_sys::comdat::LLVMGetComdat(global.as_value_ref()) },
                )
            })
            .collect();
        let local_initializers: Vec<_> = ["private", "internal"]
            .map(|name| {
                let global = module.get_global(name).unwrap();
                (global, global.get_initializer(), global.get_linkage())
            })
            .into_iter()
            .collect();
        apply(&context, &mut module, &[]).unwrap();
        module.verify().unwrap();
        for (global, initializer, linkage, visibility, comdat) in protected {
            assert_eq!(global.get_initializer(), initializer);
            assert_eq!(global.get_linkage(), linkage);
            assert_eq!(global.get_visibility(), visibility);
            assert_eq!(
                unsafe { llvm_sys::comdat::LLVMGetComdat(global.as_value_ref()) },
                comdat
            );
        }
        for (global, initializer, linkage) in local_initializers {
            assert_ne!(global.get_initializer(), initializer);
            assert!(!global.is_constant());
            assert_eq!(global.get_linkage(), linkage);
        }
    }

    #[test]
    fn separately_transformed_inline_storage_has_one_linked_address() {
        let context = Context::create();
        let mut units = Vec::new();
        for name in ["left", "right"] {
            let mut module = parse(
                &context,
                &format!(
                    "$inline_text = comdat any\n\
                     @inline_text = linkonce_odr constant [4 x i8] c\"odr\\00\", comdat\n\
                     @local = private constant [4 x i8] c\"yes\\00\"\n\
                     define ptr @{name}() {{ ret ptr @inline_text }}\n"
                ),
            );
            apply(&context, &mut module, &[]).unwrap();
            units.push(module);
        }
        let linked = units.remove(0);
        linked.link_in_module(units.pop().unwrap()).unwrap();
        linked.verify().unwrap();
        let canonical = linked.get_global("inline_text").unwrap();
        assert_eq!(canonical.get_linkage(), Linkage::LinkOnceODR);
        for name in ["left", "right"] {
            let ret = linked
                .get_function(name)
                .unwrap()
                .get_first_basic_block()
                .unwrap()
                .get_terminator()
                .unwrap();
            assert_eq!(
                unsafe { LLVMGetOperand(ret.as_value_ref(), 0) },
                canonical.as_value_ref(),
                "{name} must return the shared inline variable, not a TU-local copy"
            );
        }
    }

    #[test]
    fn priority_zero_dependencies_stay_readable_before_private_string_decryption() {
        let context = Context::create();
        let mut module = parse(
            &context,
            r#"
            @early_text = private constant [6 x i8] c"early\00"
            @normal_text = private constant [6 x i8] c"later\00"
            @wrapped_text = private constant { [5 x i8] } { [5 x i8] c"wrap\00" }
            @table = internal constant [1 x ptr] [ptr @early_text]
            @helper_alias = internal alias i8 (), ptr @helper
            @early_seen = global i8 0
            @late_seen = global i8 0
            @llvm.global_ctors = appending global [2 x { i32, ptr, ptr }] [
              { i32, ptr, ptr } { i32 0, ptr @early, ptr null },
              { i32, ptr, ptr } { i32 65535, ptr @late, ptr null }]
            define internal i8 @helper() {
              %p = load ptr, ptr @table
              %v = load i8, ptr %p
              ret i8 %v
            }
            define void @early() {
              %v = call i8 @helper_alias()
              store i8 %v, ptr @early_seen
              ret void
            }
            define internal void @late() {
              %v = load i8, ptr @normal_text
              store i8 %v, ptr @late_seen
              ret void
            }
            define i32 @result() {
              %a = load i8, ptr @early_seen
              %b = load i8, ptr @late_seen
              %c = load i8, ptr @wrapped_text
              %ac = icmp eq i8 %a, 101
              %bc = icmp eq i8 %b, 108
              %cc = icmp eq i8 %c, 119
              %ab = and i1 %ac, %bc
              %ok = and i1 %ab, %cc
              %r = zext i1 %ok to i32
              ret i32 %r
            }
            "#,
        );
        super::super::util::set_native_test_target(&module);
        let early = module.get_global("early_text").unwrap();
        let normal = module.get_global("normal_text").unwrap();
        let early_initializer = early.get_initializer();
        let normal_initializer = normal.get_initializer();
        apply(&context, &mut module, &[]).unwrap();
        module.verify().unwrap();
        assert_eq!(early.get_initializer(), early_initializer);
        assert!(early.is_constant());
        assert_ne!(normal.get_initializer(), normal_initializer);
        // Dispatch in native priority order rather than relying on MCJIT's
        // array-order constructor runner. Stable sorting exercises the worst
        // tie: the user's priority-zero ctor runs before our appended stub.
        let ctors = module
            .get_global("llvm.global_ctors")
            .unwrap()
            .get_initializer()
            .unwrap()
            .into_array_value();
        let mut callbacks: Vec<_> = (0..ctors.get_type().len())
            .map(|index| unsafe {
                use llvm_sys::core::{LLVMConstIntGetZExtValue, LLVMGetAggregateElement};
                let entry = LLVMGetAggregateElement(ctors.as_value_ref(), index);
                let priority = LLVMConstIntGetZExtValue(LLVMGetAggregateElement(entry, 0));
                let function = FunctionValue::new(LLVMGetAggregateElement(entry, 1)).unwrap();
                (priority, function.get_name().to_str().unwrap().to_owned())
            })
            .collect();
        callbacks.sort_by_key(|(priority, _)| *priority);
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::None)
            .unwrap();
        unsafe {
            for (_, name) in callbacks {
                engine
                    .get_function::<unsafe extern "C" fn()>(&name)
                    .unwrap()
                    .call();
            }
            assert_eq!(
                engine
                    .get_function::<unsafe extern "C" fn() -> i32>("result")
                    .unwrap()
                    .call(),
                1
            );
        }
    }

    fn wide_names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn wide_array(name: &str, bits: u32, units: usize) -> String {
        let values = (0..units)
            .map(|index| format!("i{bits} {}", index + 1))
            .collect::<Vec<_>>()
            .join(", ");
        format!("@{name} = internal constant [{units} x i{bits}] [{values}]\n")
    }

    fn constructor_names(module: &Module<'_>) -> Vec<String> {
        let constructors = module
            .get_global("llvm.global_ctors")
            .unwrap()
            .get_initializer()
            .unwrap()
            .into_array_value();
        let mut names: Vec<_> = (0..constructors.get_type().len())
            .map(|index| unsafe {
                use llvm_sys::core::{LLVMConstIntGetZExtValue, LLVMGetAggregateElement};
                let entry = LLVMGetAggregateElement(constructors.as_value_ref(), index);
                let priority = LLVMConstIntGetZExtValue(LLVMGetAggregateElement(entry, 0));
                let function = FunctionValue::new(LLVMGetAggregateElement(entry, 1)).unwrap();
                (priority, function.get_name().to_str().unwrap().to_owned())
            })
            .collect();
        names.sort_by_key(|(priority, _)| *priority);
        names.into_iter().map(|(_, name)| name).collect()
    }

    #[test]
    fn selected_wide_storage_preserves_native_bits_type_alignment_and_identity() {
        let context = Context::create();
        let mut module = parse(
            &context,
            r#"
            @wide16 = private unnamed_addr constant [6 x i16]
                [i16 65, i16 0, i16 55296, i16 56320, i16 65535, i16 0], align 16, !user.tag !0
            @wide32 = internal constant [6 x i32]
                [i32 65, i32 0, i32 128512, i32 55296, i32 4294967295, i32 0], align 32, !user.tag !0
            @numeric16 = internal constant [6 x i16]
                [i16 65, i16 0, i16 55296, i16 56320, i16 65535, i16 0]
            @numeric32 = internal constant [6 x i32]
                [i32 65, i32 0, i32 128512, i32 55296, i32 4294967295, i32 0]
            @addresses = internal constant [2 x ptr] [ptr @wide16, ptr @wide32]
            define ptr @address16() { ret ptr @wide16 }
            define ptr @address32() { ret ptr @wide32 }
            define ptr @indirect16() { %p = load ptr, ptr @addresses ret ptr %p }
            !0 = !{i32 73}
            "#,
        );
        super::super::util::set_native_test_target(&module);
        let tag = context.get_kind_id("user.tag");
        let selected: Vec<_> = ["wide16", "wide32"]
            .map(|name| {
                let global = module.get_global(name).unwrap();
                (
                    name,
                    global,
                    global.get_initializer(),
                    global.get_value_type(),
                    global.get_alignment(),
                    global.get_linkage(),
                    global_metadata(global, tag),
                )
            })
            .into_iter()
            .collect();
        let controls: Vec<_> = ["numeric16", "numeric32", "addresses"]
            .map(|name| {
                let global = module.get_global(name).unwrap();
                (global, global.print_to_string())
            })
            .into_iter()
            .collect();

        // Merely having a supported layout never opts numeric storage in.
        let untouched = module.print_to_string();
        apply(&context, &mut module, &[]).unwrap();
        assert_eq!(module.print_to_string(), untouched);
        apply(
            &context,
            &mut module,
            &wide_names(&["wide16", "wide32", "wide16", "missing"]),
        )
        .unwrap();
        module.verify().unwrap();
        for (name, global, initializer, ty, alignment, linkage, metadata) in selected {
            assert_eq!(module.get_global(name), Some(global));
            assert_eq!(global.get_value_type(), ty);
            assert_ne!(global.get_initializer(), initializer);
            assert_eq!(
                global
                    .get_initializer()
                    .unwrap()
                    .into_array_value()
                    .get_type()
                    .as_type_ref(),
                ty.as_type_ref()
            );
            assert_eq!(global.get_alignment(), alignment);
            assert_eq!(global.get_linkage(), linkage);
            assert_eq!(global_metadata(global, tag), metadata);
            assert!(global_metadata(global, context.get_kind_id(WIDE_MARKER)).is_some());
            assert!(!global.is_constant());
            assert_eq!(global.get_unnamed_address(), UnnamedAddress::None);
            let ret = module
                .get_function(if name == "wide16" {
                    "address16"
                } else {
                    "address32"
                })
                .unwrap()
                .get_first_basic_block()
                .unwrap()
                .get_terminator()
                .unwrap();
            assert_eq!(
                unsafe { LLVMGetOperand(ret.as_value_ref(), 0) },
                global.as_value_ref()
            );
        }
        for (global, before) in controls {
            assert_eq!(global.print_to_string(), before);
        }
        // A retained marker also survives serialization and prevents duplicate
        // startup decoding, even if the same names are selected again.
        let transformed = module.print_to_string();
        let mut reloaded = parse(&context, transformed.to_str().unwrap());
        apply(&context, &mut reloaded, &wide_names(&["wide16", "wide32"])).unwrap();
        assert_eq!(reloaded.print_to_string(), transformed);

        let constructors = constructor_names(&module);
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::None)
            .unwrap();
        unsafe {
            type Address16 = unsafe extern "C" fn() -> *const u16;
            type Address32 = unsafe extern "C" fn() -> *const u32;
            let address16 = engine.get_function::<Address16>("address16").unwrap();
            let address32 = engine.get_function::<Address32>("address32").unwrap();
            let before16 = address16.call();
            let before32 = address32.call();
            assert_eq!(
                before16,
                engine
                    .get_function::<Address16>("indirect16")
                    .unwrap()
                    .call()
            );
            for name in constructors {
                engine
                    .get_function::<unsafe extern "C" fn()>(&name)
                    .unwrap()
                    .call();
            }
            assert_eq!(before16, address16.call());
            assert_eq!(before32, address32.call());
            assert_eq!(
                std::slice::from_raw_parts(before16, 6),
                &[65u16, 0, 0xd800, 0xdc00, 0xffff, 0]
            );
            assert_eq!(
                std::slice::from_raw_parts(before32, 6),
                &[65u32, 0, 0x1f600, 0xd800, 0xffff_ffff, 0]
            );
        }
    }

    #[test]
    fn wide_selection_preserves_policy_and_unsupported_storage() {
        let context = Context::create();
        let mut module = parse(
            &context,
            r#"
            $group = comdat any
            @protected = private constant [2 x i16] [i16 65, i16 0], !lyra.no_obfuscate !0
            @tls = internal thread_local constant [2 x i32] [i32 65, i32 0]
            @preinit = internal constant [2 x i16] [i16 66, i16 0]
            @early = internal constant [2 x i32] [i32 67, i32 0]
            @weak = weak constant [2 x i16] [i16 65, i16 0]
            @comdat = internal constant [2 x i32] [i32 65, i32 0], comdat($group)
            @mutable = internal global [2 x i16] [i16 65, i16 0]
            @undef = internal constant [2 x i16] undef
            @poison = internal constant [2 x i32] [i32 65, i32 poison]
            @poison_array = internal constant [2 x i16] poison
            @pointers = internal constant [1 x ptr] [ptr @good]
            @i64 = internal constant [2 x i64] [i64 65, i64 0]
            @wrapped = internal constant { [2 x i16] } { [2 x i16] [i16 65, i16 0] }
            @zero = internal constant [2 x i32] zeroinitializer
            @as1 = internal addrspace(1) constant [2 x i16] [i16 65, i16 0]
            @encoded = internal constant [2 x i16] [i16 65, i16 0], !lyra.array_encode !0
            @declaration = external constant [2 x i16]
            @good = internal constant [2 x i16] [i16 68, i16 0]
            @later = internal constant [2 x i32] [i32 69, i32 0]
            @early_seen = global i32 0
            @late_seen = global i32 0
            @llvm.global_ctors = appending global [2 x { i32, ptr, ptr }] [
                { i32, ptr, ptr } { i32 0, ptr @early_ctor, ptr null },
                { i32, ptr, ptr } { i32 100, ptr @late_ctor, ptr null }]
            define ptr @preinit_address() section ".text.lyra.preinit" { ret ptr @preinit }
            define void @early_ctor() {
                %v = load i32, ptr @early
                store i32 %v, ptr @early_seen
                ret void
            }
            define void @late_ctor() {
                %v = load i32, ptr @later
                store i32 %v, ptr @late_seen
                ret void
            }
            define i32 @result() {
                %a = load i32, ptr @early_seen
                %b = load i32, ptr @late_seen
                %c = add i32 %a, %b
                ret i32 %c
            }
            !0 = !{}
            "#,
        );
        super::super::util::set_native_test_target(&module);
        let names: Vec<_> = module
            .get_globals()
            .map(|g| g.get_name().to_str().unwrap().to_owned())
            .collect();
        let preserved: Vec<_> = module
            .get_globals()
            .filter(|g| {
                !matches!(
                    g.get_name().to_str(),
                    Ok("good" | "later" | "llvm.global_ctors")
                )
            })
            .map(|g| (g, g.print_to_string()))
            .collect();
        apply(&context, &mut module, &names).unwrap();
        module.verify().unwrap();
        for (global, before) in preserved {
            assert_eq!(global.print_to_string(), before);
        }
        for name in ["good", "later"] {
            let global = module.get_global(name).unwrap();
            assert!(!global.is_constant());
            assert!(global_metadata(global, context.get_kind_id(WIDE_MARKER)).is_some());
        }
    }

    #[test]
    fn native_wide_startup_preserves_preinit_and_priority_zero_reads() {
        let context = Context::create();
        // Keep target-specific unsupported objects (notably COMDAT on Mach-O)
        // in the static policy fixture, separate from native code generation.
        let mut module = parse(
            &context,
            r#"
            @preinit = internal constant [2 x i16] [i16 66, i16 0]
            @early = internal constant [2 x i32] [i32 67, i32 0]
            @later16 = internal constant [2 x i16] [i16 68, i16 0]
            @later32 = internal constant [2 x i32] [i32 69, i32 0]
            @early_seen = global i32 0
            @late_seen = global i32 0
            @llvm.global_ctors = appending global [2 x { i32, ptr, ptr }] [
                { i32, ptr, ptr } { i32 0, ptr @early_ctor, ptr null },
                { i32, ptr, ptr } { i32 100, ptr @late_ctor, ptr null }]
            define ptr @preinit_address() section ".text.lyra.preinit" { ret ptr @preinit }
            define void @early_ctor() {
                %v = load i32, ptr @early
                store i32 %v, ptr @early_seen
                ret void
            }
            define void @late_ctor() {
                %a = load i16, ptr @later16
                %b = zext i16 %a to i32
                %c = load i32, ptr @later32
                %v = add i32 %b, %c
                store i32 %v, ptr @late_seen
                ret void
            }
            define i32 @result() {
                %a = load i32, ptr @early_seen
                %b = load i32, ptr @late_seen
                %c = add i32 %a, %b
                ret i32 %c
            }
        "#,
        );
        super::super::util::set_native_test_target(&module);
        module
            .get_function("preinit_address")
            .unwrap()
            .as_global_value()
            .set_section(Some(if cfg!(target_os = "macos") {
                "__TEXT,__lyra_preinit,regular,pure_instructions"
            } else {
                ".text.lyra.preinit"
            }));
        apply(
            &context,
            &mut module,
            &wide_names(&["preinit", "early", "later16", "later32"]),
        )
        .unwrap();
        module.verify().unwrap();
        assert!(module.get_global("preinit").unwrap().is_constant());
        assert!(module.get_global("early").unwrap().is_constant());
        assert!(!module.get_global("later16").unwrap().is_constant());
        assert!(!module.get_global("later32").unwrap().is_constant());
        let constructors = constructor_names(&module);
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::None)
            .unwrap();
        unsafe {
            let preinit = engine
                .get_function::<unsafe extern "C" fn() -> *const u16>("preinit_address")
                .unwrap()
                .call();
            assert_eq!(std::slice::from_raw_parts(preinit, 2), &[66u16, 0]);
            for name in constructors {
                engine
                    .get_function::<unsafe extern "C" fn()>(&name)
                    .unwrap()
                    .call();
            }
            assert_eq!(
                engine
                    .get_function::<unsafe extern "C" fn() -> i32>("result")
                    .unwrap()
                    .call(),
                204
            );
        }
    }

    #[test]
    fn macho_preinit_attributes_preserve_marker_identity() {
        for section in [
            "__TEXT,__lyra_preinit",
            "__TEXT,__lyra_preinit,regular,pure_instructions",
            " __TEXT , __lyra_preinit ,regular,pure_instructions",
        ] {
            let context = Context::create();
            let mut module = parse(
                &context,
                &format!(
                    r#"
                    @early = internal constant [2 x i16] [i16 65, i16 0]
                    @ordinary = internal constant [2 x i16] [i16 66, i16 0]
                    define ptr @early_address() section "{section}" {{ ret ptr @early }}
                    define ptr @ordinary_address() section "__TEXT,__lyra_preinitx,regular,pure_instructions" {{ ret ptr @ordinary }}
                    "#
                ),
            );
            super::super::util::set_native_test_target(&module);
            let early = module.get_global("early").unwrap();
            let ordinary = module.get_global("ordinary").unwrap();
            let early_before = early.print_to_string();
            let ordinary_before = ordinary.get_initializer();
            apply(&context, &mut module, &wide_names(&["early", "ordinary"])).unwrap();
            module.verify().unwrap();
            assert_eq!(early.print_to_string(), early_before);
            assert_ne!(ordinary.get_initializer(), ordinary_before);
            assert!(!ordinary.is_constant());
        }
    }

    #[test]
    fn selected_wide_storage_respects_protected_constructor_table() {
        let context = Context::create();
        let mut module = parse(
            &context,
            r#"
            @wide = internal constant [2 x i16] [i16 65, i16 0]
            @llvm.global_ctors = appending global [1 x { i32, ptr, ptr }]
                [{ i32, ptr, ptr } { i32 65535, ptr @ctor, ptr null }], !lyra.no_obfuscate !0
            define void @ctor() { ret void }
            !0 = !{}
        "#,
        );
        super::super::util::set_native_test_target(&module);
        let before = module.print_to_string();
        apply(&context, &mut module, &wide_names(&["wide"])).unwrap();
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn wide_storage_requires_an_explicit_supported_contiguous_layout() {
        let context = Context::create();
        let arrays = format!(
            "{}{}",
            wide_array("wide16", 16, 2),
            wide_array("wide32", 32, 2)
        );
        for (triple, layout) in [
            ("", ""),
            ("x86_64-unknown-linux-gnu", ""),
            ("", "e-p:64:64"),
            ("x86_64-unknown-linux-gnu", "E-p:64:64"),
            ("x86_64-unknown-linux-gnu", "e-p:32:32"),
            ("x86_64-unknown-linux-gnu", "e-p:64:64-i16:32-i32:64"),
            ("powerpc64le-unknown-linux-gnu", "e-p:64:64"),
            ("aarch64_be-unknown-linux-gnu", "e-p:64:64"),
            ("arm64_32-apple-watchos", "e-p:64:64"),
        ] {
            let mut module = parse(
                &context,
                &format!(
                    "target triple = \"{triple}\"\ntarget datalayout = \"{layout}\"\n{arrays}"
                ),
            );
            let before = module.print_to_string();
            apply(&context, &mut module, &wide_names(&["wide16", "wide32"])).unwrap();
            assert_eq!(module.print_to_string(), before, "{triple}: {layout}");
        }
        for architecture in ["x86_64", "aarch64", "arm64"] {
            let mut module = parse(&context, &format!(
                "target triple = \"{architecture}-unknown-linux-gnu\"\ntarget datalayout = \"e-p:64:64-i16:16-i32:32\"\n{arrays}"
            ));
            apply(&context, &mut module, &wide_names(&["wide16", "wide32"])).unwrap();
            module.verify().unwrap();
            for name in ["wide16", "wide32"] {
                assert!(!module.get_global(name).unwrap().is_constant());
            }
        }
    }

    #[test]
    fn wide_selection_matches_exact_utf8_names_and_bounds_each_array() {
        let context = Context::create();
        let mut ir = String::from("@\"wide λ\" = internal constant [1 x i16] [i16 65]\n");
        for bits in [16, 32] {
            for units in [0, 1, 256, 257] {
                ir.push_str(&wide_array(&format!("w{bits}_{units}"), bits, units));
            }
        }
        let mut module = parse(&context, &ir);
        super::super::util::set_native_test_target(&module);
        let before = module.print_to_string();
        apply(
            &context,
            &mut module,
            &wide_names(&["wide", "λ", "w16_", "missing"]),
        )
        .unwrap();
        assert_eq!(module.print_to_string(), before);
        let originals: Vec<_> = module
            .get_globals()
            .map(|g| (g, g.print_to_string()))
            .collect();
        let names = originals
            .iter()
            .map(|(g, _)| g.get_name().to_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        apply(&context, &mut module, &names).unwrap();
        module.verify().unwrap();
        for (global, original) in originals {
            let name = global.get_name().to_str().unwrap();
            if name.ends_with("_0") || name.ends_with("_257") {
                assert_eq!(global.print_to_string(), original);
            } else {
                assert!(!global.is_constant(), "{name}");
                assert!(global_metadata(global, context.get_kind_id(WIDE_MARKER)).is_some());
            }
        }
    }

    #[test]
    fn wide_global_and_byte_budgets_are_cumulative_across_applications() {
        let context = Context::create();
        for (bits, units, total, first, expected) in [(16, 1, 9, 4, 8), (32, 256, 5, 2, 4)] {
            let ir = (0..total)
                .map(|index| wide_array(&format!("w{index}"), bits, units))
                .collect::<String>();
            let mut module = parse(&context, &ir);
            super::super::util::set_native_test_target(&module);
            let globals: Vec<_> = module
                .get_globals()
                .map(|g| (g, g.print_to_string()))
                .collect();
            let names = (0..total)
                .map(|index| format!("w{index}"))
                .collect::<Vec<_>>();
            apply(&context, &mut module, &names[..first]).unwrap();
            apply(&context, &mut module, &names).unwrap();
            module.verify().unwrap();
            for (index, (global, original)) in globals.into_iter().enumerate() {
                if index < expected {
                    assert!(!global.is_constant());
                    assert!(global_metadata(global, context.get_kind_id(WIDE_MARKER)).is_some());
                } else {
                    assert_eq!(global.print_to_string(), original);
                }
            }
            let before = module.print_to_string();
            apply(&context, &mut module, &names).unwrap();
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn malformed_retained_wide_markers_cannot_bypass_budgets() {
        let context = Context::create();
        for retained in [
            "@retained = internal global i64 7",
            "@retained = internal global [2 x i16] undef",
            "@retained = internal global [2 x i32] poison",
            "@retained = internal global [257 x i16] zeroinitializer",
            "@retained = internal addrspace(1) global [2 x i16] [i16 65, i16 0]",
        ] {
            let mut module = parse(
                &context,
                &format!(
                    "{retained}, !lyra.string_wide !0\n{}\n!0 = !{{i64 0}}\n",
                    wide_array("selected", 16, 2)
                ),
            );
            super::super::util::set_native_test_target(&module);
            let before = module.print_to_string();
            apply(
                &context,
                &mut module,
                &wide_names(&["retained", "selected"]),
            )
            .unwrap();
            assert_eq!(module.print_to_string(), before);
        }
        // Even plausible storage with bogus zero-cost metadata is charged for
        // its full type. All-zero ciphertext is a valid retained initializer.
        for (count, units) in [(8, 1), (4, 256)] {
            let mut ir = (0..count).map(|index| format!(
                "@retained{index} = internal global [{units} x i32] zeroinitializer, !lyra.string_wide !0\n"
            )).collect::<String>();
            ir.push_str(&wide_array("selected", 16, 1));
            ir.push_str("!0 = !{i64 0}\n");
            let mut module = parse(&context, &ir);
            super::super::util::set_native_test_target(&module);
            let before = module.print_to_string();
            apply(&context, &mut module, &wide_names(&["selected"])).unwrap();
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn lazy_mode_decodes_on_first_use_without_ctor_and_falls_back_for_static_tables() {
        let ir = r#"
            @lazy_taken = private unnamed_addr constant [12 x i8] c"LAZY_TAKEN!\00", align 1
            @lazy_untaken = private unnamed_addr constant [14 x i8] c"LAZY_UNTAKEN!\00", align 1
            @table_str = private unnamed_addr constant [12 x i8] c"TABLE_FALL!\00", align 1
            @static_table = internal constant [1 x ptr] [ptr @table_str], align 8

            declare void @sink(ptr)

            define i8 @read_taken(i32 %idx) {
            entry:
              call void @sink(ptr @lazy_taken)
              %p = getelementptr [12 x i8], ptr @lazy_taken, i32 0, i32 %idx
              %v = load i8, ptr %p, align 1
              ret i8 %v
            }

            define i8 @read_untaken(i32 %idx) {
            entry:
              call void @sink(ptr @lazy_untaken)
              %p = getelementptr [14 x i8], ptr @lazy_untaken, i32 0, i32 %idx
              %v = load i8, ptr %p, align 1
              ret i8 %v
            }

            define ptr @read_table() {
            entry:
              %p = load ptr, ptr @static_table, align 8
              ret ptr %p
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        apply_with_options(&context, &mut module, &[], true).unwrap();
        module.verify().unwrap();
        let printed = module.print_to_string().to_string();
        assert!(!printed.contains("LAZY_TAKEN!"));
        assert!(!printed.contains("LAZY_UNTAKEN!"));
        assert!(!printed.contains("TABLE_FALL!"));
        assert!(printed.contains("__lyra_lazy_dec_"));
        assert!(printed.contains("lyra_str_state.lazy_taken.0"));
        assert!(printed.contains("lyra_str_state.lazy_untaken.0"));
        // Static-table string fell back to global_ctors; lazy strings did not.
        assert!(!printed.contains("lyra_str_state.table_str.0"));
        assert!(printed.contains("llvm.global_ctors"));

        // Pure lazy-only module must NOT create llvm.global_ctors at all.
        let lazy_only_ir = r#"
            @only_lazy = private unnamed_addr constant [11 x i8] c"ONLY_LAZY!\00", align 1
            declare void @sink(ptr)
            define void @caller() {
            entry:
              call void @sink(ptr @only_lazy)
              ret void
            }
        "#;
        let mut lazy_only = parse(&context, lazy_only_ir);
        apply_with_options(&context, &mut lazy_only, &[], true).unwrap();
        lazy_only.verify().unwrap();
        let lo_text = lazy_only.print_to_string().to_string();
        assert!(!lo_text.contains("ONLY_LAZY!"));
        assert!(lo_text.contains("__lyra_lazy_dec_"));
        assert!(!lo_text.contains("llvm.global_ctors"));
    }

    #[test]
    fn stack_string_decodes_to_alloca_zeroes_on_exit_and_keeps_ciphertext_readonly() {
        let ir = r#"
            @stack_ok = private unnamed_addr constant [13 x i8] c"STACK_CANARY\00", align 1
            @escaping = private unnamed_addr constant [13 x i8] c"ESCAPE_TABLE\00", align 1
            @table = internal global ptr @escaping, align 8

            declare i32 @puts(ptr) nounwind
            declare i64 @strlen(ptr) nounwind

            define i64 @use_stack() {
            entry:
              %n = call i64 @strlen(ptr @stack_ok)
              %r = call i32 @puts(ptr @stack_ok)
              ret i64 %n
            }

            define ptr @use_escape() {
            entry:
              %p = load ptr, ptr @table, align 8
              ret ptr %p
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        apply_with_mode(&context, &mut module, &[], false, true).unwrap();
        module.verify().unwrap();
        let text = module.print_to_string().to_string();
        assert!(!text.contains("STACK_CANARY"));
        assert!(!text.contains("ESCAPE_TABLE"));
        assert!(text.contains("__lyra_stack_dec_"));
        assert!(text.contains("__lyra_stack_zero_"));
        assert!(text.contains("store volatile i8 0"));
        assert!(text.contains("lyra.str.stack"));
        assert!(module.get_global("stack_ok").unwrap().is_constant());
        assert!(text.contains("llvm.global_ctors"));

        // Closed stack-only module must emit zero llvm.global_ctors.
        let closed_ir = r#"
            @only_stack = private unnamed_addr constant [12 x i8] c"ONLY_STACK!\00", align 1
            declare i64 @strlen(ptr) nounwind
            define i64 @measure() {
            entry:
              %n = call i64 @strlen(ptr @only_stack)
              ret i64 %n
            }
        "#;
        let mut closed = parse(&context, closed_ir);
        apply_with_mode(&context, &mut closed, &[], false, true).unwrap();
        closed.verify().unwrap();
        let closed_text = closed.print_to_string().to_string();
        assert!(!closed_text.contains("ONLY_STACK!"));
        assert!(closed_text.contains("__lyra_stack_dec_"));
        assert!(closed_text.contains("__lyra_stack_zero_"));
        assert!(!closed_text.contains("llvm.global_ctors"));
        assert!(closed.get_global("only_stack").unwrap().is_constant());

        // Over-aligned globals / call-site align(16) attributes (e.g. x86-64 SSE memcpy)
        // must be preserved on the ephemeral stack alloca.
        let aligned_ir = r#"
            @aligned_str = internal constant [21 x i8] c"LYRA_ALIGN16_STRING!\00", align 16
            declare void @llvm.memcpy.p0.p0.i64(ptr noalias writeonly, ptr noalias readonly, i64, i1 immarg) nounwind
            define void @copy_out(ptr %dst) {
            entry:
              call void @llvm.memcpy.p0.p0.i64(ptr align 16 %dst, ptr align 16 @aligned_str, i64 21, i1 false)
              ret void
            }
        "#;
        let mut aligned = parse(&context, aligned_ir);
        apply_with_mode(&context, &mut aligned, &[], false, true).unwrap();
        aligned.verify().unwrap();
        let aligned_text = aligned.print_to_string().to_string();
        assert!(
            aligned_text.contains("alloca [21 x i8], align 16"),
            "expected align 16 stack alloca, got:\n{aligned_text}"
        );
    }

    #[test]
    fn stack_mode_wipes_on_both_normal_and_unwind_edges_for_itanium_and_msvc_eh() {
        let context = Context::create();
        // 1. Itanium EH: invoke readonly captures(none) callee with PHI on normal dest.
        let itanium_ir = r#"
            @eh_secret = private constant [18 x i8] c"ITANIUM_EH_SECRET\00", align 1
            declare i32 @__gxx_personality_v0(...)
            declare i32 @may_throw_read(ptr readonly captures(none))
            define i32 @try_call(i1 %flag) personality ptr @__gxx_personality_v0 {
            entry:
              br i1 %flag, label %do_invoke, label %join
            do_invoke:
              %r = invoke i32 @may_throw_read(ptr @eh_secret)
                      to label %join unwind label %lpad
            join:
              %val = phi i32 [ 0, %entry ], [ %r, %do_invoke ]
              ret i32 %val
            lpad:
              %lp = landingpad { ptr, i32 }
                      cleanup
              resume { ptr, i32 } %lp
            }
        "#;
        let mut itanium = parse(&context, itanium_ir);
        apply_with_mode(&context, &mut itanium, &[], false, true).unwrap();
        itanium.verify().unwrap();
        let it_text = itanium.print_to_string().to_string();
        assert!(!it_text.contains("ITANIUM_EH_SECRET"));
        assert!(!it_text.contains("llvm.global_ctors"));
        assert!(it_text.contains("lyra.str.stack.norm"));
        assert!(it_text.contains("__lyra_stack_dec_"));
        assert_eq!(it_text.matches("call void @__lyra_stack_zero_").count(), 2);
        assert!(itanium.get_global("eh_secret").unwrap().is_constant());

        // 2. Windows MSVC EH: invoke unwinding to cleanuppad receives funclet operand bundle.
        let msvc_ir = r#"
            @msvc_secret = private constant [15 x i8] c"MSVC_EH_SECRET\00", align 1
            declare i32 @__CxxFrameHandler3(...)
            declare i32 @may_throw_win(ptr readonly captures(none))
            define i32 @try_win() personality ptr @__CxxFrameHandler3 {
            entry:
              %r = invoke i32 @may_throw_win(ptr @msvc_secret)
                      to label %done unwind label %ehcleanup
            done:
              ret i32 %r
            ehcleanup:
              %cp = cleanuppad within none []
              cleanupret from %cp unwind to caller
            }
        "#;
        let mut msvc = parse(&context, msvc_ir);
        apply_with_mode(&context, &mut msvc, &[], false, true).unwrap();
        msvc.verify().unwrap();
        let msvc_text = msvc.print_to_string().to_string();
        assert!(!msvc_text.contains("MSVC_EH_SECRET"));
        assert!(!msvc_text.contains("llvm.global_ctors"));
        assert!(msvc_text.contains("[ \"funclet\"(token %cp) ]"));
        assert_eq!(
            msvc_text.matches("call void @__lyra_stack_zero_").count(),
            2
        );
        assert!(msvc.get_global("msvc_secret").unwrap().is_constant());

        // 3. Tier 75 Windows MSVC catchswitch unwind: inserts a cleanuppad
        //    trampoline (`cleanupret unwind label %catch.dispatch`) and lowers
        //    cleanly to both x86_64 and aarch64 Windows MSVC COFF.
        let msvc_cs_ir = r#"
            @msvc_cs_secret = private constant [18 x i8] c"MSVC_CS_SECRET_75\00", align 1
            declare i32 @__CxxFrameHandler3(...)
            declare i32 @may_throw_win(ptr readonly captures(none))
            define i32 @try_win_catchswitch() personality ptr @__CxxFrameHandler3 {
            entry:
              %r = invoke i32 @may_throw_win(ptr @msvc_cs_secret)
                      to label %done unwind label %catch.dispatch
            done:
              ret i32 %r
            catch.dispatch:
              %cs = catchswitch within none [label %catch] unwind to caller
            catch:
              %cp = catchpad within %cs [ptr null, i32 64, ptr null]
              catchret from %cp to label %caught
            caught:
              ret i32 -1
            }
        "#;
        super::super::util::init_llvm_test_targets();
        for (triple_str, cpu, dl) in [
            (
                "x86_64-pc-windows-msvc",
                "x86-64",
                "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
            ),
            (
                "aarch64-pc-windows-msvc",
                "generic",
                "e-m:w-p:64:64-i32:32-i64:64-i128:128-n32:64-S128-Fn32",
            ),
        ] {
            let mut cs_mod = parse(&context, msvc_cs_ir);
            let triple = inkwell::targets::TargetTriple::create(triple_str);
            cs_mod.set_triple(&triple);
            let tm = inkwell::targets::Target::from_triple(&triple)
                .unwrap()
                .create_target_machine(
                    &triple,
                    cpu,
                    "",
                    inkwell::OptimizationLevel::Aggressive,
                    inkwell::targets::RelocMode::Default,
                    inkwell::targets::CodeModel::Default,
                )
                .unwrap();
            cs_mod.set_data_layout(&inkwell::targets::TargetData::create(dl).get_data_layout());
            apply_with_mode(&context, &mut cs_mod, &[], false, true).unwrap();
            cs_mod.verify().unwrap();
            let cs_text = cs_mod.print_to_string().to_string();
            assert!(!cs_text.contains("MSVC_CS_SECRET_75"), "{cs_text}");
            assert!(!cs_text.contains("llvm.global_ctors"), "{cs_text}");
            assert!(cs_text.contains("lyra.str.stack.unwind"), "{cs_text}");
            assert!(cs_text.contains("cleanuppad within none"), "{cs_text}");
            assert!(
                cs_text.contains("cleanupret from %lyra.str.cp unwind label %catch.dispatch"),
                "{cs_text}"
            );
            assert_eq!(cs_text.matches("call void @__lyra_stack_zero_").count(), 2);
            assert!(cs_mod.get_global("msvc_cs_secret").unwrap().is_constant());
            let obj = tm
                .write_to_memory_buffer(&cs_mod, inkwell::targets::FileType::Object)
                .unwrap();
            assert!(!obj.as_slice().is_empty());
        }
    }

    #[test]
    fn key_schedule_emits_no_static_key_globals_and_is_bijective() {
        for (seed, step) in [(0x1234_5678u32, 0x9E37_79B1u32), (0xA5A5_5A5A, 1)] {
            for idx in 0..512u32 {
                let (xm, am) = schedule_byte_masks(idx, seed, step);
                for plain in 0..=255u8 {
                    let enc = encrypt_scheduled_byte(plain, idx, seed, step);
                    let dec = (enc ^ xm).wrapping_sub(am);
                    assert_eq!(dec, plain);
                }
            }
        }

        let context = Context::create();
        let ir = r#"
            @banner = private constant [20 x i8] c"SCHEDULE_NO_KEY_123\00", align 1
            declare i32 @puts(ptr) nounwind
            define i32 @show() {
            entry:
              %r = call i32 @puts(ptr @banner)
              ret i32 %r
            }
        "#;
        for (lazy, stack) in [(false, false), (true, false), (false, true)] {
            let mut module = parse(&context, ir);
            apply_with_mode(&context, &mut module, &[], lazy, stack).unwrap();
            module.verify().unwrap();
            let text = module.print_to_string().to_string();
            assert!(!text.contains("SCHEDULE_NO_KEY_123"));
            assert!(
                !text.contains("lyra_str_key"),
                "static key global should not be emitted (lazy={lazy}, stack={stack})"
            );
        }
    }

    #[test]
    fn stack_mode_supports_nonescaping_select_phi_gep_load_loops_and_wipes_all_returns() {
        let ir = r#"
            @tok_a = private constant [14 x i8] c"LOCAL_TOKEN_A\00", align 1
            @tok_b = private constant [14 x i8] c"LOCAL_TOKEN_B\00", align 1

            define i32 @hash_selected(i32 %seed, i1 %take_b, i1 %early) {
            entry:
              %msg = select i1 %take_b, ptr @tok_b, ptr @tok_a
              br i1 %early, label %early_exit, label %loop

            early_exit:
              %first = load i8, ptr %msg, align 1
              %first_ext = zext i8 %first to i32
              %early_res = xor i32 %seed, %first_ext
              ret i32 %early_res

            loop:
              %p = phi ptr [ %msg, %entry ], [ %next_p, %body ]
              %h = phi i32 [ %seed, %entry ], [ %next_h, %body ]
              %ch = load i8, ptr %p, align 1
              %done = icmp eq i8 %ch, 0
              br i1 %done, label %exit, label %body

            body:
              %ch32 = zext i8 %ch to i32
              %x = xor i32 %h, %ch32
              %next_h = mul i32 %x, 16777619
              %next_p = getelementptr inbounds i8, ptr %p, i64 1
              br label %loop

            exit:
              ret i32 %h
            }
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        super::super::util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(inkwell::OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        super::super::util::set_native_test_target(&obf);
        apply_with_mode(&context, &mut obf, &[], false, true).unwrap();
        obf.verify().unwrap();

        let text = obf.print_to_string().to_string();
        assert!(!text.contains("LOCAL_TOKEN_A"));
        assert!(!text.contains("LOCAL_TOKEN_B"));
        assert!(
            !text.contains("llvm.global_ctors"),
            "non-escaping local read loops must not require startup ctors: {text}"
        );
        assert!(obf.get_global("tok_a").unwrap().is_constant());
        assert!(obf.get_global("tok_b").unwrap().is_constant());
        assert_eq!(text.matches("call void @__lyra_stack_dec_").count(), 2);
        // 2 stack buffers wiped before each of the 2 `ret` exits = 4 wipes.
        assert_eq!(text.matches("call void @__lyra_stack_zero_").count(), 4);

        for opt in [
            inkwell::OptimizationLevel::None,
            inkwell::OptimizationLevel::Aggressive,
        ] {
            let mut obf_run = parse(&context, ir);
            super::super::util::set_native_test_target(&obf_run);
            apply_with_mode(&context, &mut obf_run, &[], false, true).unwrap();
            let engine = obf_run.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type HashFn = unsafe extern "C" fn(u32, bool, bool) -> u32;
                let ref_fn = plain_engine
                    .get_function::<HashFn>("hash_selected")
                    .unwrap();
                let obf_fn = engine.get_function::<HashFn>("hash_selected").unwrap();
                for seed in [0u32, 42, 0x811c_9dc5, u32::MAX] {
                    for take_b in [false, true] {
                        for early in [false, true] {
                            assert_eq!(
                                obf_fn.call(seed, take_b, early),
                                ref_fn.call(seed, take_b, early)
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn stack_mode_local_read_rejects_escapes_identity_and_unwinding_calls() {
        let context = Context::create();
        let cases = [
            // Pointer identity comparison (`icmp eq ptr`) could observe stack vs global address.
            r#"
                @s = private constant [12 x i8] c"ID_SENSITIV\00", align 1
                define i1 @cmp_id(ptr %other) {
                entry:
                  %p = getelementptr inbounds i8, ptr @s, i64 1
                  %eq = icmp eq ptr %p, %other
                  ret i1 %eq
                }
            "#,
            // Store escape.
            r#"
                @s = private constant [12 x i8] c"STORE_ESCAP\00", align 1
                @slot = internal global ptr null
                define void @store_it() {
                entry:
                  %p = getelementptr inbounds i8, ptr @s, i64 0
                  store ptr %p, ptr @slot, align 8
                  ret void
                }
            "#,
            // Return escape.
            r#"
                @s = private constant [12 x i8] c"RET_ESCAPES\00", align 1
                define ptr @ret_it() {
                entry:
                  %p = getelementptr inbounds i8, ptr @s, i64 1
                  ret ptr %p
                }
            "#,
            // ptrtoint escape.
            r#"
                @s = private constant [12 x i8] c"P2I_ESCAPES\00", align 1
                define i64 @p2i_it() {
                entry:
                  %p = getelementptr inbounds i8, ptr @s, i64 0
                  %v = ptrtoint ptr %p to i64
                  ret i64 %v
                }
            "#,
            // Potentially unwinding call inside function: cannot guarantee ret-only wipe runs.
            r#"
                @s = private constant [12 x i8] c"MAY_UNWINDS\00", align 1
                declare void @might_throw()
                define i8 @with_throw() {
                entry:
                  %ch = load i8, ptr @s, align 1
                  call void @might_throw()
                  ret i8 %ch
                }
            "#,
            // Restrictive memory(read) function must stay untouched by volatile stack wipes.
            r#"
                @s = private constant [12 x i8] c"MEM_READ_FN\00", align 1
                define i8 @read_only_fn() memory(read) {
                entry:
                  %ch = load i8, ptr @s, align 1
                  ret i8 %ch
                }
            "#,
            // Volatile load must not be redirected to an ephemeral stack buffer.
            r#"
                @s = private constant [12 x i8] c"VOL_LOAD_FN\00", align 1
                define i8 @vol_read() {
                entry:
                  %ch = load volatile i8, ptr @s, align 1
                  ret i8 %ch
                }
            "#,
        ];
        for ir in cases {
            let mut module = parse(&context, ir);
            apply_with_mode(&context, &mut module, &[], false, true).unwrap();
            module.verify().unwrap();
            let text = module.print_to_string().to_string();
            assert!(
                !text.contains("__lyra_stack_dec_"),
                "unsafe local-read case must fall back to ctor, not stack-decode: {ir}\n{text}"
            );
            assert!(
                text.contains("llvm.global_ctors"),
                "fallback must still encrypt via ctor: {ir}\n{text}"
            );
        }
    }

    #[test]
    fn stack_mode_masked_different_lengths_phi_icmp_and_open_select_fallback() {
        let ir = r#"
            @tok_a = private constant [28 x i8] c"LYRA_HELDOUT_TOKEN_7f9a3c11\00", align 1
            @tok_b = private constant [29 x i8] c"LYRA_HELDOUT_REJECT_99b2e401\00", align 1
            @open_s = private constant [13 x i8] c"OPEN_SELECT!\00", align 1
            @call_s = private constant [15 x i8] c"PERMUTED_CALL!\00", align 1

            define i32 @sink_sum(ptr readonly captures(none) %p, i32 %n) nounwind {
            entry:
              br label %loop
            loop:
              %i = phi i32 [ 0, %entry ], [ %next, %loop ]
              %acc = phi i32 [ 0, %entry ], [ %acc2, %loop ]
              %gep = getelementptr inbounds i8, ptr %p, i32 %i
              %b = load i8, ptr %gep, align 1
              %bz = zext i8 %b to i32
              %acc2 = add i32 %acc, %bz
              %next = add i32 %i, 1
              %done = icmp eq i32 %next, %n
              br i1 %done, label %exit, label %loop
            exit:
              ret i32 %acc2
            }

            define i32 @call_site_sum() {
            entry:
              %r = call i32 @sink_sum(ptr @call_s, i32 14)
              ret i32 %r
            }

            define i32 @diff_len_token_hash(i32 %seed, i32 %pick, i8 %target) {
            entry:
              %c = icmp eq i32 %pick, 0
              %base = select i1 %c, ptr @tok_a, ptr @tok_b
              %h0 = xor i32 %seed, -2128831035
              %ch0 = load i8, ptr %base, align 1
              %z0 = icmp eq i8 %ch0, 0
              br i1 %z0, label %done, label %loop

            loop:
              %ch = phi i8 [ %ch0, %entry ], [ %chn, %loop ]
              %idx = phi i64 [ 0, %entry ], [ %next, %loop ]
              %h = phi i32 [ %h0, %entry ], [ %hn2, %loop ]
              %hit = icmp eq i8 %ch, %target
              %bonus = select i1 %hit, i32 17, i32 0
              %ext = zext i8 %ch to i32
              %x = xor i32 %h, %ext
              %hn = mul i32 %x, 16777619
              %hn2 = add i32 %hn, %bonus
              %next = add i64 %idx, 1
              %gep = getelementptr inbounds i8, ptr %base, i64 %next
              %chn = load i8, ptr %gep, align 1
              %zn = icmp eq i8 %chn, 0
              br i1 %zn, label %done, label %loop

            done:
              %out = phi i32 [ %h0, %entry ], [ %hn2, %loop ]
              ret i32 %out
            }

            define i8 @open_select_reader(ptr %ext, i1 %use_local) {
            entry:
              %p = select i1 %use_local, ptr @open_s, ptr %ext
              %ch = load i8, ptr %p, align 1
              ret i8 %ch
            }
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        super::super::util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(inkwell::OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        super::super::util::set_native_test_target(&obf);
        apply_with_mode(&context, &mut obf, &[], false, true).unwrap();
        obf.verify().unwrap();

        let text = obf.print_to_string().to_string();
        assert!(!text.contains("LYRA_HELDOUT_TOKEN"));
        assert!(!text.contains("LYRA_HELDOUT_REJECT"));
        assert!(!text.contains("OPEN_SELECT"));
        assert!(!text.contains("PERMUTED_CALL"));
        assert!(!text.contains("llvm.global_ctors"));
        assert!(text.contains("__lyra_stack_dec_masked_"));
        assert!(text.contains("str.phi.u"));
        assert!(text.contains("str.cmp.ml"));
        assert!(text.contains("str.fuse2."));
        // Closed masked function must not emit any fallback unmask XOR.
        let diff_body = text
            .split("define i32 @diff_len_token_hash")
            .nth(1)
            .unwrap()
            .split("\n}\n")
            .next()
            .unwrap();
        assert!(
            !diff_body.contains("str.unmask"),
            "closed masked function must not materialize plaintext via str.unmask:\n{diff_body}"
        );
        // Open select must fall back to Layer 1A (never Layer 1B masked).
        let open_body = text
            .split("define i8 @open_select_reader")
            .nth(1)
            .unwrap()
            .split("\n}\n")
            .next()
            .unwrap();
        assert!(
            open_body.contains("__lyra_stack_dec_") || open_body.contains("lyra.str.stack"),
            "open select must use Layer 1A stack decode (cluster helper or inline)"
        );
        assert!(open_body.contains("__lyra_stack_zero_"));
        assert!(!open_body.contains("__lyra_stack_dec_masked_"));
        // Permuted decode helpers must be division-free (no urem/udiv).
        assert!(!text.contains(" urem ") && !text.contains(" udiv "));

        for opt in [
            inkwell::OptimizationLevel::None,
            inkwell::OptimizationLevel::Aggressive,
        ] {
            let mut obf_run = parse(&context, ir);
            super::super::util::set_native_test_target(&obf_run);
            apply_with_mode(&context, &mut obf_run, &[], false, true).unwrap();
            let engine = obf_run.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type CallSumFn = unsafe extern "C" fn() -> u32;
                type DiffFn = unsafe extern "C" fn(u32, u32, u8) -> u32;
                type OpenFn = unsafe extern "C" fn(*const u8, bool) -> u8;
                let r_sum = plain_engine
                    .get_function::<CallSumFn>("call_site_sum")
                    .unwrap();
                let o_sum = engine.get_function::<CallSumFn>("call_site_sum").unwrap();
                assert_eq!(o_sum.call(), r_sum.call());

                let r_diff = plain_engine
                    .get_function::<DiffFn>("diff_len_token_hash")
                    .unwrap();
                let o_diff = engine
                    .get_function::<DiffFn>("diff_len_token_hash")
                    .unwrap();
                for seed in [0u32, 42, 0x1234_5678, u32::MAX] {
                    for pick in [0u32, 1, 2] {
                        for target in [b'L', b'7', b'9', b'Z', 0u8] {
                            assert_eq!(
                                o_diff.call(seed, pick, target),
                                r_diff.call(seed, pick, target)
                            );
                        }
                    }
                }

                let r_open = plain_engine
                    .get_function::<OpenFn>("open_select_reader")
                    .unwrap();
                let o_open = engine.get_function::<OpenFn>("open_select_reader").unwrap();
                let ext = b"XYZ\0";
                for use_local in [false, true] {
                    assert_eq!(
                        o_open.call(ext.as_ptr(), use_local),
                        r_open.call(ext.as_ptr(), use_local)
                    );
                }
            }
        }
    }

    #[test]
    fn stack_mode_tier17_in_memory_constants_lower_on_x86_64() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        use inkwell::OptimizationLevel;

        super::super::util::init_llvm_test_targets();
        let ir = r#"
            @tok_a = private constant [18 x i8] c"X64_MASKED_TOK_A!\00", align 1
            @tok_b = private constant [19 x i8] c"X64_MASKED_TOK_BB!\00", align 1
            @call_s = private constant [12 x i8] c"X64_CALL_S!\00", align 1

            declare i32 @ext_sink(ptr readonly captures(none)) nounwind

            define i32 @call_wrapper() {
            entry:
              %r = call i32 @ext_sink(ptr @call_s)
              ret i32 %r
            }

            define i32 @masked_loop(i32 %seed, i1 %pick) {
            entry:
              %base = select i1 %pick, ptr @tok_a, ptr @tok_b
              br label %loop
            loop:
              %p = phi ptr [ %base, %entry ], [ %np, %body ]
              %h = phi i32 [ %seed, %entry ], [ %nh, %body ]
              %ch = load i8, ptr %p, align 1
              %done = icmp eq i8 %ch, 0
              br i1 %done, label %exit, label %body
            body:
              %z = zext i8 %ch to i32
              %x = xor i32 %h, %z
              %nh = mul i32 %x, 16777619
              %np = getelementptr inbounds i8, ptr %p, i64 1
              br label %loop
            exit:
              ret i32 %h
            }
        "#;
        for triple_name in ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"] {
            let triple = TargetTriple::create(triple_name);
            let target = Target::from_triple(&triple).unwrap();
            let machine = target
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::Static,
                    CodeModel::Large,
                )
                .unwrap();
            let layout = machine.get_target_data().get_data_layout();
            for seed in [0u64, 1, 42] {
                let context = Context::create();
                let mut module = parse(&context, ir);
                module.set_name(&format!("stack_x64_seed_{seed}"));
                module.set_triple(&triple);
                module.set_data_layout(&layout);
                apply_with_mode(&context, &mut module, &[], false, true).unwrap();
                module.verify().unwrap();
                for func in module.get_functions() {
                    for bb in func.get_basic_blocks() {
                        for inst in bb.get_instructions() {
                            for op in inst.get_operands().flatten() {
                                if let inkwell::values::Operand::Value(BasicValueEnum::IntValue(
                                    iv,
                                )) = op
                                {
                                    let bw = iv.get_type().get_bit_width();
                                    if iv.is_const() && (1..64).contains(&bw) {
                                        if let Some(raw) = iv.get_zero_extended_constant() {
                                            let max_val = (1u64 << bw) - 1;
                                            assert!(
                                                raw <= max_val,
                                                "dirty APInt on {triple_name} seed={seed}: i{bw} value {raw:#x} > {max_val:#x}"
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                let obj = machine
                    .write_to_memory_buffer(&module, FileType::Object)
                    .unwrap_or_else(|e| {
                        panic!("in-memory x86_64 emit failed ({triple_name}, seed={seed}): {e}")
                    });
                assert!(!obj.as_slice().is_empty());
            }
        }
    }

    #[test]
    fn tier42_rust_non_escaping_slice_and_vector_loads_stack_decrypt_and_fail_closed() {
        let ir = r#"
            @slice_tok = private unnamed_addr constant [32 x i8] c"LYRA_RUST_SLICE_ITER_SECRET_0123", align 1
            @vec_tok = private unnamed_addr constant [32 x i8] c"LYRA_RUST_VEC16_LOAD_SECRET_4567", align 1
            @bcmp_tok = private unnamed_addr constant [16 x i8] c"LYRA_BCMP_SINK!\00", align 1
            @ext_vis_tok = private unnamed_addr constant [20 x i8] c"LYRA_EXT_VIS_BLOCK!\00", align 1
            @ext_cmp_tok = private unnamed_addr constant [20 x i8] c"LYRA_EXT_CMP_BLOCK!\00", align 1
            @oob_gep_tok = private unnamed_addr constant [20 x i8] c"LYRA_OOB_GEP_BLOCK!\00", align 1

            declare i32 @bcmp(ptr, ptr, i64) nounwind

            ; Simulates Rust slice::iter() helper with captures(address) due to ptr-end icmp.
            define internal i64 @rust_slice_hash(ptr readonly %p, i64 %len) nounwind noinline {
            entry:
              %end = getelementptr inbounds i8, ptr %p, i64 %len
              %empty = icmp eq ptr %p, %end
              br i1 %empty, label %exit, label %loop
            loop:
              %cur = phi ptr [ %p, %entry ], [ %next, %loop ]
              %acc = phi i64 [ 14695981039346656037, %entry ], [ %nacc, %loop ]
              %b = load i8, ptr %cur, align 1
              %z = zext i8 %b to i64
              %x = xor i64 %acc, %z
              %nacc = mul i64 %x, 1099511628211
              %next = getelementptr inbounds i8, ptr %cur, i64 1
              %done = icmp eq ptr %next, %end
              br i1 %done, label %exit, label %loop
            exit:
              %res = phi i64 [ 14695981039346656037, %entry ], [ %nacc, %loop ]
              ret i64 %res
            }

            ; Simulates auto-vectorized <16 x i8> align 16 slice load in a local helper.
            define internal i32 @rust_vec16_sum(ptr readonly %p) nounwind noinline {
            entry:
              %v0 = load <16 x i8>, ptr %p, align 16
              %p1 = getelementptr inbounds i8, ptr %p, i64 16
              %v1 = load <16 x i8>, ptr %p1, align 16
              %vx = xor <16 x i8> %v0, %v1
              %e0 = extractelement <16 x i8> %vx, i32 0
              %e15 = extractelement <16 x i8> %vx, i32 15
              %z0 = zext i8 %e0 to i32
              %z15 = zext i8 %e15 to i32
              %s = add i32 %z0, %z15
              ret i32 %s
            }

            ; External default-visibility helper without captures(none) must fail closed.
            define i64 @external_default_vis_reader(ptr readonly %p) nounwind noinline {
            entry:
              %b = load i8, ptr %p, align 1
              %z = zext i8 %b to i64
              ret i64 %z
            }

            ; External pointer-identity comparison must fail closed.
            define internal i1 @cmp_against_other(ptr %p, ptr %other) nounwind noinline {
            entry:
              %eq = icmp eq ptr %p, %other
              ret i1 %eq
            }

            ; Ordered pointer comparison with non-inbounds GEP must fail closed.
            define internal i1 @ordered_non_inbounds(ptr %p) nounwind noinline {
            entry:
              %end = getelementptr i8, ptr %p, i64 8
              %lt = icmp ult ptr %p, %end
              ret i1 %lt
            }

            define i64 @use_slice_helper() memory(argmem: read, inaccessiblemem: readwrite) {
            entry:
              %h = call i64 @rust_slice_hash(ptr @slice_tok, i64 32)
              ret i64 %h
            }

            define i32 @use_vec16_helper() {
            entry:
              %s = call i32 @rust_vec16_sum(ptr @vec_tok)
              ret i32 %s
            }

            define i32 @use_bcmp_sink(ptr %buf) {
            entry:
              %c = call i32 @bcmp(ptr @bcmp_tok, ptr %buf, i64 16)
              ret i32 %c
            }

            define i64 @use_blocked_cases(ptr %other) {
            entry:
              %a = call i64 @external_default_vis_reader(ptr @ext_vis_tok)
              %b = call i1 @cmp_against_other(ptr @ext_cmp_tok, ptr %other)
              %c = call i1 @ordered_non_inbounds(ptr @oob_gep_tok)
              %bz = zext i1 %b to i64
              %cz = zext i1 %c to i64
              %s0 = add i64 %a, %bz
              %s1 = add i64 %s0, %cz
              ret i64 %s1
            }
        "#;

        let context = Context::create();
        let plain = parse(&context, ir);
        super::super::util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(inkwell::OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        super::super::util::set_native_test_target(&obf);
        apply_with_mode(&context, &mut obf, &[], false, true).unwrap();
        obf.verify().unwrap();

        // Eligible Rust slice, vec16, and bcmp globals stay constant (stack-decrypted, never ctor-decrypted).
        for eligible in ["slice_tok", "vec_tok", "bcmp_tok"] {
            let g = obf.get_global(eligible).unwrap();
            assert!(
                g.is_constant(),
                "{eligible} should remain constant under --string-stack"
            );
            let g_ir = g.print_to_string().to_string();
            assert!(
                !g_ir.contains("LYRA_"),
                "{eligible} plaintext should be encrypted: {g_ir}"
            );
        }
        // Stack alloca for vec_tok must propagate align 16 from inside rust_vec16_sum!
        let vec_caller_ir = obf
            .get_function("use_vec16_helper")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            vec_caller_ir.contains("alloca [32 x i8], align 16")
                && vec_caller_ir.contains("__lyra_stack_dec_")
                && vec_caller_ir.contains("__lyra_stack_zero_"),
            "expected align-16 stack decrypt+wipe in use_vec16_helper:\n{vec_caller_ir}"
        );
        let slice_caller_ir = obf
            .get_function("use_slice_helper")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            slice_caller_ir.contains("__lyra_stack_dec_")
                && slice_caller_ir.contains("__lyra_stack_zero_"),
            "expected stack decrypt+wipe in use_slice_helper:\n{slice_caller_ir}"
        );
        let bcmp_caller_ir = obf
            .get_function("use_bcmp_sink")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            bcmp_caller_ir.contains("__lyra_stack_dec_")
                && bcmp_caller_ir.contains("__lyra_stack_zero_"),
            "expected stack decrypt+wipe in use_bcmp_sink:\n{bcmp_caller_ir}"
        );
        // Blocked cases must fail closed to startup decryption (non-constant globals, no stack dec in use_blocked_cases).
        for blocked in ["ext_vis_tok", "ext_cmp_tok", "oob_gep_tok"] {
            let g = obf.get_global(blocked).unwrap();
            assert!(
                !g.is_constant(),
                "{blocked} must fail closed out of --string-stack"
            );
        }
        let blocked_caller_ir = obf
            .get_function("use_blocked_cases")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !blocked_caller_ir.contains("__lyra_stack_dec_"),
            "blocked cases must not stack-decrypt:\n{blocked_caller_ir}"
        );

        // Execute stack-decrypted slice/vec16 functions via MCJIT and verify exact parity.
        let obf_eng = obf
            .create_jit_execution_engine(inkwell::OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let r_slice = plain_eng
                .get_function::<unsafe extern "C" fn() -> u64>("use_slice_helper")
                .unwrap();
            let o_slice = obf_eng
                .get_function::<unsafe extern "C" fn() -> u64>("use_slice_helper")
                .unwrap();
            assert_eq!(o_slice.call(), r_slice.call());

            let r_vec = plain_eng
                .get_function::<unsafe extern "C" fn() -> i32>("use_vec16_helper")
                .unwrap();
            let o_vec = obf_eng
                .get_function::<unsafe extern "C" fn() -> i32>("use_vec16_helper")
                .unwrap();
            assert_eq!(o_vec.call(), r_vec.call());
        }
    }

    #[test]
    fn msvc_linkonce_odr_unnamed_addr_comdat_literals_privatize_and_encrypt_safely() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        super::super::util::init_llvm_test_targets();
        let ir = r#"
            target triple = "x86_64-pc-windows-msvc"
            target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
            $"??_C@_0CA@stack@LYRA_MSVC_GF_STACK_SECRET_12345?$AA@" = comdat any
            $"??_C@_0BK@ctor@LYRA_MSVC_GF_CTOR_RET_999?$AA@" = comdat any
            $odr_no_unnamed = comdat any
            $used_odr = comdat any
            $aliased_odr = comdat any
            $multi_a = comdat any

            @"??_C@_0CA@stack@LYRA_MSVC_GF_STACK_SECRET_12345?$AA@" = linkonce_odr dso_local unnamed_addr constant [32 x i8] c"LYRA_MSVC_GF_STACK_SECRET_12345\00", comdat, align 1
            @"??_C@_0BK@ctor@LYRA_MSVC_GF_CTOR_RET_999?$AA@" = linkonce_odr dso_local unnamed_addr constant [26 x i8] c"LYRA_MSVC_GF_CTOR_RET_999\00", comdat, align 1
            @odr_no_unnamed = linkonce_odr constant [16 x i8] c"KEEP_ODR_ADDR_1\00", comdat, align 1
            @used_odr = linkonce_odr unnamed_addr constant [16 x i8] c"KEEP_USED_LIT_1\00", comdat, align 1
            @aliased_odr = linkonce_odr unnamed_addr constant [16 x i8] c"KEEP_ALIAS_LIT1\00", comdat, align 1
            @alias_ref = alias [16 x i8], ptr @aliased_odr
            @multi_a = linkonce_odr unnamed_addr constant [16 x i8] c"KEEP_MULTI_COMA\00", comdat($multi_a), align 1
            @multi_b = linkonce_odr unnamed_addr constant [16 x i8] c"KEEP_MULTI_COMB\00", comdat($multi_a), align 1
            @llvm.used = appending global [1 x ptr] [ptr @used_odr], section "llvm.metadata"

            declare i32 @strcmp(ptr, ptr) nounwind

            define i32 @check_msvc_lit(ptr %probe) {
            entry:
                %c = call i32 @strcmp(ptr %probe, ptr @"??_C@_0CA@stack@LYRA_MSVC_GF_STACK_SECRET_12345?$AA@")
                %eq = icmp eq i32 %c, 0
                %r = zext i1 %eq to i32
                ret i32 %r
            }

            define ptr @ret_msvc_lit() {
                ret ptr @"??_C@_0BK@ctor@LYRA_MSVC_GF_CTOR_RET_999?$AA@"
            }

            define ptr @ret_controls(i32 %k) {
            entry:
                %c0 = icmp eq i32 %k, 0
                br i1 %c0, label %b0, label %b1
            b0:
                ret ptr @odr_no_unnamed
            b1:
                %c1 = icmp eq i32 %k, 1
                br i1 %c1, label %b2, label %b3
            b2:
                ret ptr @multi_a
            b3:
                ret ptr @multi_b
            }
        "#;
        let context = Context::create();
        for (lazy, stack) in [(false, false), (true, false), (false, true)] {
            let mut module = parse(&context, ir);
            apply_with_mode(&context, &mut module, &[], lazy, stack).unwrap();
            module.verify().unwrap();
            let text = module.print_to_string().to_string();
            assert!(
                !text.contains("LYRA_MSVC_GF_STACK_SECRET_12345")
                    && !text.contains("LYRA_MSVC_GF_CTOR_RET_999")
                    && !text.contains("??_C@"),
                "MSVC /GF unnamed_addr literals and mangled symbol names must be privatized & encrypted (lazy={lazy}, stack={stack}):\n{text}"
            );
            for keep in [
                "KEEP_ODR_ADDR_1",
                "KEEP_USED_LIT_1",
                "KEEP_ALIAS_LIT1",
                "KEEP_MULTI_COMA",
                "KEEP_MULTI_COMB",
            ] {
                assert!(
                    text.contains(keep),
                    "negative control {keep} must remain intact (lazy={lazy}, stack={stack}):\n{text}"
                );
            }
            for name in [
                "odr_no_unnamed",
                "used_odr",
                "aliased_odr",
                "multi_a",
                "multi_b",
            ] {
                assert_eq!(
                    module.get_global(name).unwrap().get_linkage(),
                    Linkage::LinkOnceODR,
                    "{name} must keep linkonce_odr linkage"
                );
            }
            if stack {
                let fn_ir = module
                    .get_function("check_msvc_lit")
                    .unwrap()
                    .print_to_string()
                    .to_string();
                assert!(
                    fn_ir.contains("__lyra_stack_dec_") && fn_ir.contains("__lyra_stack_zero_"),
                    "privatized MSVC literal in strcmp must use --string-stack:\n{fn_ir}"
                );
            }
            let triple = TargetTriple::create("x86_64-pc-windows-msvc");
            let tm = Target::from_triple(&triple)
                .unwrap()
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    inkwell::OptimizationLevel::Aggressive,
                    RelocMode::Default,
                    CodeModel::Default,
                )
                .unwrap();
            assert!(tm
                .write_to_memory_buffer(&module, FileType::Object)
                .expect("Windows MSVC module with privatized and retained COMDAT globals must lower to COFF")
                .as_slice()
                .len()
                > 64);
        }

        // Native MCJIT execution check (without retained COMDATs so Mach-O MCJIT lowers cleanly).
        let jit_ir = r#"
            @"??_C@_0CA@stack@LYRA_MSVC_GF_STACK_SECRET_12345?$AA@" = linkonce_odr dso_local unnamed_addr constant [32 x i8] c"LYRA_MSVC_GF_STACK_SECRET_12345\00", align 1
            declare i32 @strcmp(ptr, ptr) nounwind
            define i32 @check_msvc_lit_jit(ptr %probe) {
            entry:
                %c = call i32 @strcmp(ptr %probe, ptr @"??_C@_0CA@stack@LYRA_MSVC_GF_STACK_SECRET_12345?$AA@")
                %eq = icmp eq i32 %c, 0
                %r = zext i1 %eq to i32
                ret i32 %r
            }
        "#;
        let mut jit_mod = parse(&context, jit_ir);
        super::super::util::set_native_test_target(&jit_mod);
        apply_with_mode(&context, &mut jit_mod, &[], false, true).unwrap();
        jit_mod.verify().unwrap();
        let eng = jit_mod
            .create_jit_execution_engine(inkwell::OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type F = unsafe extern "C" fn(*const u8) -> i32;
            let f = eng.get_function::<F>("check_msvc_lit_jit").unwrap();
            assert_eq!(f.call(b"LYRA_MSVC_GF_STACK_SECRET_12345\0".as_ptr()), 1);
            assert_eq!(f.call(b"LYRA_MSVC_GF_STACK_SECRET_12346\0".as_ptr()), 0);
        }
    }

    #[test]
    fn tier53_string_lazy_works_in_itanium_eh_and_entry_color_msvc_eh() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let context = Context::create();
        let itanium_ir = r#"
            @eh_str = private unnamed_addr constant [21 x i8] c"LYRA_EH_LAZY_SECRET!\00", align 1
            declare i32 @__gxx_personality_v0(...)
            declare i32 @strcmp(ptr, ptr) nounwind
            define i32 @noop_check() noinline {
                ret i32 0
            }
            define i32 @check_eh_lazy(ptr %probe) personality ptr @__gxx_personality_v0 {
            entry:
                %ok = invoke i32 @noop_check() to label %cont unwind label %lpad
            cont:
                %c = call i32 @strcmp(ptr %probe, ptr @eh_str)
                %eq = icmp eq i32 %c, 0
                %r = zext i1 %eq to i32
                %out = add i32 %ok, %r
                ret i32 %out
            lpad:
                %lp = landingpad { ptr, i32 } cleanup
                resume { ptr, i32 } %lp
            }
        "#;
        let mut imod = parse(&context, itanium_ir);
        super::super::util::set_native_test_target(&imod);
        apply_with_mode(&context, &mut imod, &[], true, false).unwrap();
        imod.verify().unwrap();
        let itext = imod.print_to_string().to_string();
        assert!(!itext.contains("LYRA_EH_LAZY_SECRET!"), "{itext}");
        assert!(itext.contains("__lyra_lazy_dec_"), "{itext}");
        // Native MCJIT on Linux/macOS executes the Itanium EH lazy path directly;
        // on Windows MSVC, legacy MCJIT RuntimeDyldCOFF cannot resolve
        // IMAGE_REL_AMD64_REL32 against COFF .bss state globals (ordinary COFF
        // linking in clang_smoke/ci_smoke handles .bss natively), so verify
        // ELF lowering on all hosts instead.
        #[cfg(not(windows))]
        {
            let eng = imod
                .create_jit_execution_engine(inkwell::OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type F = unsafe extern "C" fn(*const u8) -> i32;
                let f = eng.get_function::<F>("check_eh_lazy").unwrap();
                assert_eq!(f.call(b"LYRA_EH_LAZY_SECRET!\0".as_ptr()), 1);
                assert_eq!(f.call(b"LYRA_EH_LAZY_WRONG!!\0".as_ptr()), 0);
            }
        }
        #[cfg(windows)]
        {
            super::super::util::init_llvm_test_targets();
            let elf_triple = TargetTriple::create("x86_64-unknown-linux-gnu");
            let elf_tm = Target::from_triple(&elf_triple)
                .unwrap()
                .create_target_machine(
                    &elf_triple,
                    "x86-64",
                    "",
                    inkwell::OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            imod.set_triple(&elf_triple);
            imod.set_data_layout(&elf_tm.get_target_data().get_data_layout());
            assert!(
                elf_tm
                    .write_to_memory_buffer(&imod, FileType::Object)
                    .unwrap()
                    .as_slice()
                    .len()
                    > 64
            );
        }

        // Windows MSVC EH: entry-color string uses lazy decoding, while funclet-used
        // string falls back cleanly to eager constructor decryption (no un-bundled call in funclet).
        let msvc_ir = r#"
            @entry_str = private unnamed_addr constant [22 x i8] c"LYRA_MSVC_ENTRY_LAZY!\00", align 1
            @funclet_str = private unnamed_addr constant [24 x i8] c"LYRA_MSVC_FUNCLET_ONLY!\00", align 1
            declare i32 @__CxxFrameHandler3(...)
            declare void @may_throw()
            declare void @sink(ptr) nounwind
            define void @msvc_eh_lazy() personality ptr @__CxxFrameHandler3 {
            entry:
                call void @sink(ptr @entry_str)
                invoke void @may_throw() to label %ok unwind label %ehcleanup
            ok:
                ret void
            ehcleanup:
                %cp = cleanuppad within none []
                call void @sink(ptr @funclet_str) [ "funclet"(token %cp) ]
                cleanupret from %cp unwind to caller
            }
        "#;
        super::super::util::init_llvm_test_targets();
        let mut mmod = parse(&context, msvc_ir);
        let triple = TargetTriple::create("x86_64-pc-windows-msvc");
        let tm = Target::from_triple(&triple)
            .unwrap()
            .create_target_machine(
                &triple,
                "x86-64",
                "",
                inkwell::OptimizationLevel::Aggressive,
                RelocMode::Default,
                CodeModel::Default,
            )
            .unwrap();
        mmod.set_triple(&triple);
        mmod.set_data_layout(&tm.get_target_data().get_data_layout());
        apply_with_mode(&context, &mut mmod, &[], true, false).unwrap();
        mmod.verify().unwrap();
        let mtext = mmod.print_to_string().to_string();
        assert!(!mtext.contains("LYRA_MSVC_ENTRY_LAZY!"), "{mtext}");
        assert!(!mtext.contains("LYRA_MSVC_FUNCLET_ONLY!"), "{mtext}");
        assert!(mtext.contains("__lyra_lazy_dec_"), "{mtext}");
        // Verify no lazy-decode call was inserted inside ehcleanup without funclet bundle,
        // and module lowers cleanly to COFF x86-64.
        assert!(
            tm.write_to_memory_buffer(&mmod, FileType::Object)
                .unwrap()
                .as_slice()
                .len()
                > 64
        );
    }

    #[test]
    fn vtable_and_location_structs_stay_relro_and_do_not_taint_startup_reachability() {
        let ir = r#"
            @secret_str = private unnamed_addr constant [12 x i8] c"api-secret!\00", align 1
            @text_struct = private unnamed_addr constant <{ ptr, [12 x i8] }> <{ ptr @secret_str, [12 x i8] c"hello-world\00" }>, align 8
            @vtable.0 = private unnamed_addr constant <{ ptr, [16 x i8], ptr }> <{ ptr @drop_helper, [16 x i8] c"\08\00\00\00\00\00\00\00\08\00\00\00\00\00\00\00", ptr @protocol_dispatch }>, align 8
            @loc_meta = private unnamed_addr constant <{ ptr, [16 x i8] }> <{ ptr @secret_str, [16 x i8] c"c\00\00\00\00\00\00\00\B7\00\00\002\00\00\00" }>, align 8
            @bin_hdr = private unnamed_addr constant <{ [9 x i8] }> <{ [9 x i8] c"\00\00\00\00\00\00\00\00\14" }>, align 8
            @local_cfg = private unnamed_addr constant i64 42, align 8

            define internal void @drop_helper(ptr %p) noinline {
            entry:
              ret void
            }

            define internal i32 @protocol_dispatch(i32 noundef %cmd, i32 noundef %a) noinline {
            entry:
              %is_magic = icmp eq i32 %cmd, 305419896
              %v = load i64, ptr @local_cfg, align 8
              %v32 = trunc i64 %v to i32
              %sum = add i32 %a, %v32
              %res = select i1 %is_magic, i32 %sum, i32 0
              ret i32 %res
            }

            define i32 @run_probe(i32 noundef %cmd, i32 noundef %a) noinline {
            entry:
              %vt_fn_slot = getelementptr inbounds <{ ptr, [16 x i8], ptr }>, ptr @vtable.0, i32 0, i32 2
              %vt_fn = load ptr, ptr %vt_fn_slot, align 8
              %r = call i32 %vt_fn(i32 noundef %cmd, i32 noundef %a)
              %s0 = load i8, ptr @secret_str, align 1
              %ts_ptr = getelementptr inbounds <{ ptr, [12 x i8] }>, ptr @text_struct, i32 0, i32 1, i32 0
              %t0 = load i8, ptr %ts_ptr, align 1
              %loc_ptr = getelementptr inbounds <{ ptr, [16 x i8] }>, ptr @loc_meta, i32 0, i32 1, i32 0
              %l0 = load i8, ptr %loc_ptr, align 1
              %b_ptr = getelementptr inbounds <{ [9 x i8] }>, ptr @bin_hdr, i32 0, i32 0, i32 8
              %b8 = load i8, ptr %b_ptr, align 1
              %z0 = zext i8 %s0 to i32
              %z1 = zext i8 %t0 to i32
              %z2 = zext i8 %l0 to i32
              %z3 = zext i8 %b8 to i32
              %x0 = add i32 %r, %z0
              %x1 = add i32 %x0, %z1
              %x2 = add i32 %x1, %z2
              %x3 = add i32 %x2, %z3
              ret i32 %x3
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        super::super::util::set_native_test_target(&module);

        apply_with_mode(&context, &mut module, &[], false, false).unwrap();
        module.verify().unwrap();

        // Only @secret_str and @text_struct are genuine string globals;
        // vtables, Location metadata, and zero-padded binary headers stay read-only RELRO.
        assert!(module.get_global("vtable.0").unwrap().is_constant());
        assert!(module.get_global("loc_meta").unwrap().is_constant());
        assert!(module.get_global("bin_hdr").unwrap().is_constant());
        assert!(!module.get_global("secret_str").unwrap().is_constant());
        assert!(!module.get_global("text_struct").unwrap().is_constant());

        // Downstream passes using startup_analysis.h must NOT see @protocol_dispatch
        // or @local_cfg falsely tainted via llvm.global_ctors -> lyra_decrypt_strings_stub_*.
        super::super::constant_blinding::apply_with_options(&context, &mut module, false, true)
            .unwrap();
        super::super::indirect_global::apply_with_options(&context, &mut module, false).unwrap();
        module.verify().unwrap();

        let obf_ir = module.print_to_string().to_string();
        assert!(
            obf_ir.contains("@__lyra_pf_check("),
            "expected constant-blind-icmp to protect @protocol_dispatch after string-enc:\n{obf_ir}"
        );
        assert!(
            obf_ir.contains("lyra.indirect_global"),
            "expected indirect-global to rewrite @local_cfg in @protocol_dispatch after string-enc:\n{obf_ir}"
        );

        // Execute constructor + probe via MCJIT and check exact semantic equivalence.
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            for ctor in constructor_names(&module) {
                let init = engine
                    .get_function::<unsafe extern "C" fn()>(&ctor)
                    .unwrap();
                init.call();
            }
            let probe = engine
                .get_function::<unsafe extern "C" fn(i32, i32) -> i32>("run_probe")
                .unwrap();
            let base = i32::from(b'a') + i32::from(b'h') + i32::from(b'c') + 0x14;
            assert_eq!(probe.call(0x1234_5678, 100), 142 + base);
            assert_eq!(probe.call(0x1234_5679, 100), base);
        }
    }

    #[test]
    fn upgrade6b_polymorphic_cluster_and_inline_stack_decoders_preserve_exact_semantics() {
        let ir = r#"
@s0 = private unnamed_addr constant [14 x i8] c"ALPHA_KEY_001\00", align 1
@s1 = private unnamed_addr constant [14 x i8] c"BRAVO_KEY_002\00", align 1
@s2 = private unnamed_addr constant [14 x i8] c"CHARLIE_K_003\00", align 1
@s3 = private unnamed_addr constant [40 x i8] c"DELTA_LONG_SECRET_TOKEN_OVER_32_BYTES!!\00", align 1

define internal i32 @sink_read(ptr readonly captures(none) %p, i32 %n) noinline nounwind {
entry:
  br label %lp
lp:
  %i = phi i32 [ 0, %entry ], [ %ni, %bd ]
  %h = phi i32 [ 2166136261, %entry ], [ %nh, %bd ]
  %done = icmp uge i32 %i, %n
  br i1 %done, label %ex, label %bd
bd:
  %q = getelementptr inbounds i8, ptr %p, i32 %i
  %b = load i8, ptr %q, align 1
  %bz = zext i8 %b to i32
  %x = xor i32 %h, %bz
  %nh = mul i32 %x, 16777619
  %ni = add i32 %i, 1
  br label %lp
ex:
  ret i32 %h
}

define i32 @read_four_clusters() {
entry:
  %h0 = call i32 @sink_read(ptr @s0, i32 13)
  %h1 = call i32 @sink_read(ptr @s1, i32 13)
  %h2 = call i32 @sink_read(ptr @s2, i32 13)
  %h3 = call i32 @sink_read(ptr @s3, i32 39)
  %a0 = xor i32 %h0, %h1
  %a1 = add i32 %h2, %h3
  %out = xor i32 %a0, %a1
  ret i32 %out
}

; Local-read caller (using i16 load so it takes Layer 1A rather than Layer 1B i8-masked)
; exercising direct inline unrolled short-string stack decode (<=32B with >=3 records).
define i32 @read_inline_short(i32 %idx) {
entry:
  %i = and i32 %idx, 6
  %p = getelementptr inbounds i8, ptr @s0, i32 %i
  %w = load i16, ptr %p, align 1
  %z = zext i16 %w to i32
  ret i32 %z
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        super::super::util::set_native_test_target(&plain);
        let mut obf = parse(&context, ir);
        super::super::util::set_native_test_target(&obf);
        apply_with_mode(&context, &mut obf, &[], false, true).unwrap();
        obf.verify().unwrap();

        let text = obf.print_to_string().to_string();
        for secret in [
            "ALPHA_KEY_001",
            "BRAVO_KEY_002",
            "CHARLIE_K_003",
            "DELTA_LONG_SECRET_TOKEN_OVER_32_BYTES!!",
        ] {
            assert!(!text.contains(secret), "plaintext leaked: {secret}");
        }
        // Verify 4 distinct polymorphic stack decoder helpers with distinct signatures!
        let dec_fns: Vec<_> = obf
            .get_functions()
            .filter(|f| {
                let n = f.get_name().to_string_lossy();
                n.starts_with("__lyra_stack_dec_") && !n.starts_with("__lyra_stack_dec_masked_")
            })
            .collect();
        assert_eq!(
            dec_fns.len(),
            4,
            "expected 4 polymorphic per-cluster stack decoders, got {}",
            dec_fns.len()
        );
        let unique_sigs: HashSet<String> = dec_fns
            .iter()
            .map(|f| f.get_type().print_to_string().to_string())
            .collect();
        assert_eq!(
            unique_sigs.len(),
            4,
            "each polymorphic stack decoder cluster must have a distinct permuted parameter signature: {unique_sigs:?}"
        );
        // Verify @read_inline_short decoded inline without calling any @__lyra_stack_dec_ helper!
        let inline_ir = obf
            .get_function("read_inline_short")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !inline_ir.contains("call void @__lyra_stack_dec_"),
            "short local-read stack string should decode inline without helper call:\n{inline_ir}"
        );

        let ee_plain = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let pf = ee_plain
                .get_function::<unsafe extern "C" fn() -> i32>("read_four_clusters")
                .unwrap();
            let of = ee_obf
                .get_function::<unsafe extern "C" fn() -> i32>("read_four_clusters")
                .unwrap();
            assert_eq!(pf.call(), of.call());

            let pi = ee_plain
                .get_function::<unsafe extern "C" fn(i32) -> i32>("read_inline_short")
                .unwrap();
            let oi = ee_obf
                .get_function::<unsafe extern "C" fn(i32) -> i32>("read_inline_short")
                .unwrap();
            for k in 0..8 {
                assert_eq!(pi.call(k), oi.call(k), "idx={k}");
            }
        }

        // 5-target native lowering check.
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        super::super::util::init_llvm_test_targets();
        for triple_str in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&context, ir);
            let triple = TargetTriple::create(triple_str);
            m.set_triple(&triple);
            let target = Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            apply_with_mode(&context, &mut m, &[], false, true).unwrap();
            m.verify().unwrap();
            let obj = tm
                .write_to_memory_buffer(&m, FileType::Object)
                .unwrap_or_else(|e| panic!("lowering failed on {triple_str}: {e}"));
            assert!(!obj.as_slice().is_empty(), "empty obj on {triple_str}");
        }
    }

    #[test]
    fn polymorphic_ctor_and_lazy_string_clusters_hide_mul_and_permute_args_with_exact_mcjit() {
        let context = Context::create();
        let mut ir = String::new();
        for i in 0..16u32 {
            let s = format!("port_record_{i:02}_alpha\0");
            ir.push_str(&format!(
                "@.str.{i} = private unnamed_addr constant [{} x i8] c\"{}\", align 1\n",
                s.len(),
                s.replace('\0', "\\00")
            ));
        }
        ir.push_str("define i32 @sum_all() {\nentry:\n");
        let mut prev = String::from("0");
        for i in 0..16u32 {
            ir.push_str(&format!(
                "  %p{i} = getelementptr inbounds [22 x i8], ptr @.str.{i}, i64 0, i64 12\n\
                 %b{i} = load i8, ptr %p{i}, align 1\n\
                 %z{i} = zext i8 %b{i} to i32\n\
                 %a{i} = add i32 {prev}, %z{i}\n"
            ));
            prev = format!("%a{i}");
        }
        ir.push_str(&format!("  ret i32 {prev}\n}}\n"));

        let plain = parse(&context, &ir);
        let mut obf = parse(&context, &ir);
        apply_with_mode(&context, &mut obf, &[], true, false).unwrap();
        obf.verify().unwrap();

        let obf_ir = obf.print_to_string().to_string();
        assert!(
            !obf_ir.contains("2654435761") && !obf_ir.contains("-1640531535"),
            "polymorphic ctor/lazy string decoders must not contain hardcoded 0x9E3779B1:\n{obf_ir}"
        );
        let dec_sigs: std::collections::HashSet<String> = obf
            .get_functions()
            .filter(|f| {
                f.get_name()
                    .to_string_lossy()
                    .starts_with("__lyra_dec_strings_")
            })
            .map(|f| {
                f.print_to_string()
                    .to_string()
                    .lines()
                    .find(|l| l.starts_with("define "))
                    .unwrap_or("")
                    .split('(')
                    .nth(1)
                    .unwrap_or("")
                    .split(')')
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .collect();
        assert!(
            dec_sigs.len() >= 3,
            "expected >=3 distinct polymorphic decoder signatures across 16 strings, got {dec_sigs:?}"
        );
        for sig in &dec_sigs {
            assert!(
                !sig.starts_with("ptr %0, i32 %1"),
                "no polymorphic cluster may expose legacy (ptr, len) in (rdi, rsi): {sig}"
            );
        }

        let ee_p = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee_o = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let fp = unsafe {
            ee_p.get_function::<unsafe extern "C" fn() -> i32>("sum_all")
                .unwrap()
        };
        let fo = unsafe {
            ee_o.get_function::<unsafe extern "C" fn() -> i32>("sum_all")
                .unwrap()
        };
        assert_eq!(unsafe { fp.call() }, unsafe { fo.call() });

        // Also confirm `--string-stack` eliminates hardcoded 0x9E3779B1 completely.
        let mut obf_stack = parse(&context, &ir);
        apply_with_mode(&context, &mut obf_stack, &[], false, true).unwrap();
        obf_stack.verify().unwrap();
        let stack_ir = obf_stack.print_to_string().to_string();
        assert!(
            !stack_ir.contains("2654435761") && !stack_ir.contains("-1640531535"),
            "stack string decoders must not contain hardcoded 0x9E3779B1:\n{stack_ir}"
        );
    }
}
