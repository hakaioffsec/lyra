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

fn schedule_byte_masks(index: u32, seed: u32, step: u32) -> (u8, u8) {
    let state = seed.wrapping_add(index.wrapping_mul(step));
    let mixed = state ^ (state >> 7) ^ (state >> 15);
    let xor_mask = (mixed & 0xFF) as u8;
    let add_mask = ((state.wrapping_mul(KEY_SCHEDULE_MUL) >> 11) & 0xFF) as u8;
    (xor_mask, add_mask)
}

fn encrypt_scheduled_byte(plain: u8, index: u32, seed: u32, step: u32) -> u8 {
    let (xor_mask, add_mask) = schedule_byte_masks(index, seed, step);
    plain.wrapping_add(add_mask) ^ xor_mask
}

fn emit_scheduled_decrypt_byte<'ctx>(
    context: &'ctx Context,
    builder: &inkwell::builder::Builder<'ctx>,
    cipher_byte: inkwell::values::IntValue<'ctx>,
    idx: inkwell::values::IntValue<'ctx>,
    seed: inkwell::values::IntValue<'ctx>,
    step: inkwell::values::IntValue<'ctx>,
) -> Result<inkwell::values::IntValue<'ctx>> {
    let i8_ty = context.i8_type();
    let i32_ty = context.i32_type();
    let mul = builder
        .build_int_mul(idx, step, "ks_mul")
        .context("key schedule mul failed")?;
    let state = builder
        .build_int_add(seed, mul, "ks_st")
        .context("key schedule add failed")?;
    let s7 = builder
        .build_right_shift(state, i32_ty.const_int(7, false), false, "ks_s7")
        .context("key schedule shr7 failed")?;
    let x1 = builder
        .build_xor(state, s7, "ks_x1")
        .context("key schedule xor1 failed")?;
    let s15 = builder
        .build_right_shift(state, i32_ty.const_int(15, false), false, "ks_s15")
        .context("key schedule shr15 failed")?;
    let x2 = builder
        .build_xor(x1, s15, "ks_x2")
        .context("key schedule xor2 failed")?;
    let xmask = builder
        .build_int_truncate(x2, i8_ty, "ks_xm")
        .context("key schedule trunc xmask failed")?;
    let m2 = builder
        .build_int_mul(
            state,
            i32_ty.const_int(u64::from(KEY_SCHEDULE_MUL), false),
            "ks_m2",
        )
        .context("key schedule mul2 failed")?;
    let m2s = builder
        .build_right_shift(m2, i32_ty.const_int(11, false), false, "ks_m2s")
        .context("key schedule shr11 failed")?;
    let amask = builder
        .build_int_truncate(m2s, i8_ty, "ks_am")
        .context("key schedule trunc amask failed")?;
    let unx = builder
        .build_xor(cipher_byte, xmask, "ks_unx")
        .context("key schedule unxor failed")?;
    builder
        .build_int_sub(unx, amask, "ks_plain")
        .context("key schedule unadd failed")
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
    println!("[*] Applying String Encryption...");

    let mut encrypted: Vec<EncryptedString<'ctx>> = Vec::new();
    let mut array_count = 0usize;
    let mut struct_count = 0usize;
    let mut counts = coverage::enabled().then(Counts::default);
    let mut wide16_count = 0usize;
    let mut wide32_count = 0usize;
    let mut wide_bytes = 0u32;

    // Snapshot globals up front - we will be adding new ones (key/state arrays)
    // and don't want them re-entered into the iteration.
    let all_globals: Vec<GlobalValue<'ctx>> = module.get_globals().collect();
    let preinit = preinit_dependencies(module);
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

    for global in all_globals {
        if let Some(counts) = counts.as_mut() {
            counts.considered += 1;
        }
        let exclusion = if protected_ctors && !lazy && !stack {
            // Encryption cannot proceed without extending the constructor table.
            Some("protected_constructor_table")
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
                    let record = encrypt_wide_global(context, candidate, &mut rng);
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
                        if let Some(rec) =
                            encrypt_array_global(context, global, &arr, bytes, None, &mut rng)?
                        {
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
            BasicValueEnum::StructValue(stru) => {
                let mut field_records: Vec<(u32, Vec<u8>, u32, u32, ArrayValue<'ctx>)> = Vec::new();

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
                    if bytes.len() <= 1 {
                        continue;
                    }

                    let (key_seed, key_step) = draw_key_schedule(&mut rng);
                    let ciphertext: Vec<u8> = bytes
                        .iter()
                        .enumerate()
                        .map(|(idx, &b)| encrypt_scheduled_byte(b, idx as u32, key_seed, key_step))
                        .collect();
                    field_records.push((i, ciphertext, key_seed, key_step, arr));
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
                for (idx, ciphertext, _seed, _step, _arr) in &field_records {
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
                for (idx, _ciphertext, key_seed, key_step, arr) in field_records {
                    let len = arr.get_type().len() as u32;
                    encrypted.push(EncryptedString {
                        global,
                        key_seed,
                        key_step,
                        len,
                        field_idx: Some(idx),
                        is_wide: false,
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
            "\"initialization_policy\":1,\"encrypted_arrays\":{},\"encrypted_fields\":{},\"encrypted_bytes\":{},\"encrypted_wide16_arrays\":{},\"encrypted_wide32_arrays\":{},\"encrypted_wide_bytes\":{},\"lazy_strings\":{},\"lazy_call_sites\":{},\"stack_strings\":{},\"stack_call_sites\":{},\"ctor_strings\":{},",
            array_count,
            struct_count,
            bytes,
            wide16_count,
            wide32_count,
            wide_bytes,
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
        println!("        (no eligible string globals found)");
        return Ok(());
    }

    println!(
        "        ✓ Encrypted {} string(s) ({} byte array, {} struct-wrapped, {} wide array, {} lazy / {} stack / {} ctor)",
        total_encrypted,
        array_count,
        struct_count,
        wide16_count + wide32_count,
        lazy_records.len(),
        stack_records.len(),
        ctor_records.len()
    );

    if !stack_records.is_empty() {
        let dec_name = format!("__lyra_stack_dec_{:08x}__", rng.random::<u32>());
        let zero_name = format!("__lyra_stack_zero_{:08x}__", rng.random::<u32>());
        let stack_dec_fn = build_stack_decrypt_function(context, module, &dec_name)?;
        let stack_zero_fn = build_stack_zero_function(context, module, &zero_name)?;
        emit_stack_sites(context, stack_dec_fn, stack_zero_fn, &stack_records)?;
    }

    if !lazy_records.is_empty() || !ctor_records.is_empty() {
        // Shared decryptor: void decrypt(i8* ptr, i32 len, i8* key)
        let dec_name = format!("__lyra_dec_strings_{:08x}__", rng.random::<u32>());
        let decrypt_fn = build_decrypt_function(context, module, &dec_name)?;

        if !lazy_records.is_empty() {
            mark_runtime_helper(context, decrypt_fn);
            let lazy_name = format!("__lyra_lazy_dec_{:08x}__", rng.random::<u32>());
            let lazy_fn = build_lazy_decrypt_function(context, module, &lazy_name, decrypt_fn)?;
            emit_lazy_calls(context, module, lazy_fn, &lazy_records)?;
        }

        if !ctor_records.is_empty() {
            // Stub: void lyra_decrypt_strings_stub() that calls decrypt(...) for each
            let stub_name = format!("lyra_decrypt_strings_stub_{:08x}", rng.random::<u32>());
            let stub_fn = build_ctor_stub(context, module, &stub_name, decrypt_fn, &ctor_records)?;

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
) -> EncryptedString<'ctx> {
    use llvm_sys::core::{LLVMConstIntGetZExtValue, LLVMGetAggregateElement};

    let int_type = candidate
        .array
        .get_type()
        .get_element_type()
        .into_int_type();
    let units = candidate.len / candidate.element_bytes;
    let (key_seed, key_step) = draw_key_schedule(rng);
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
            let enc_byte = encrypt_scheduled_byte(plain_byte, byte_index, key_seed, key_step);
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
) -> Result<Option<EncryptedString<'ctx>>> {
    let len = arr.get_type().len() as u32;
    if len as usize != bytes.len() {
        // Shouldn't happen, but guard anyway.
        return Ok(None);
    }

    let (key_seed, key_step) = draw_key_schedule(rng);
    let ciphertext: Vec<u8> = bytes
        .iter()
        .enumerate()
        .map(|(idx, &b)| encrypt_scheduled_byte(b, idx as u32, key_seed, key_step))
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
    }))
}

// -----------------------------------------------------------------------------
// Runtime code: decrypt function + ctor stub + llvm.global_ctors append
// -----------------------------------------------------------------------------

fn build_decrypt_function<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    name: &str,
) -> Result<FunctionValue<'ctx>> {
    let i8_ty = context.i8_type();
    let i32_ty = context.i32_type();
    let ptr_ty = context.ptr_type(AddressSpace::default());

    let fn_ty = context.void_type().fn_type(
        &[ptr_ty.into(), i32_ty.into(), i32_ty.into(), i32_ty.into()],
        false,
    );
    let f = module.add_function(name, fn_ty, None);
    f.set_linkage(Linkage::Internal);

    let entry = context.append_basic_block(f, "entry");
    let loop_head = context.append_basic_block(f, "loop_head");
    let loop_body = context.append_basic_block(f, "loop_body");
    let loop_exit = context.append_basic_block(f, "loop_exit");

    let builder = context.create_builder();

    // entry:
    //   %idx = alloca i32
    //   store i32 0, i32* %idx
    //   br label %loop_head
    builder.position_at_end(entry);
    let idx_ptr = builder
        .build_alloca(i32_ty, "idx")
        .context("alloca idx failed")?;
    builder
        .build_store(idx_ptr, i32_ty.const_zero())
        .context("store 0 failed")?;
    builder
        .build_unconditional_branch(loop_head)
        .context("br loop_head failed")?;

    // loop_head:
    //   %cur = load i32, i32* %idx
    //   %cond = icmp ult i32 %cur, %len
    //   br i1 %cond, label %loop_body, label %loop_exit
    builder.position_at_end(loop_head);
    let cur = builder
        .build_load(i32_ty, idx_ptr, "cur")
        .context("load idx failed")?
        .into_int_value();
    let len_param = f.get_nth_param(1).unwrap().into_int_value();
    let cond = builder
        .build_int_compare(inkwell::IntPredicate::ULT, cur, len_param, "cond")
        .context("icmp failed")?;
    builder
        .build_conditional_branch(cond, loop_body, loop_exit)
        .context("br cond failed")?;

    // loop_body:
    //   %src_p = gep i8, i8* %ptr, i32 %cur
    //   %ch = load i8, i8* %src_p
    //   %key_p = gep i8, i8* %key, i32 %cur
    //   %k = load i8, i8* %key_p
    //   %x = xor i8 %ch, %k
    //   store i8 %x, i8* %src_p
    //   %nxt = add i32 %cur, 1
    //   store i32 %nxt, i32* %idx
    //   br label %loop_head
    builder.position_at_end(loop_body);
    let ptr_param = f.get_nth_param(0).unwrap().into_pointer_value();
    let seed_param = f.get_nth_param(2).unwrap().into_int_value();
    let step_param = f.get_nth_param(3).unwrap().into_int_value();

    let src_gep = unsafe {
        builder
            .build_gep(i8_ty, ptr_param, &[cur], "src_p")
            .context("gep src failed")?
    };
    let ch = builder
        .build_load(i8_ty, src_gep, "ch")
        .context("load ch failed")?
        .into_int_value();

    let x = emit_scheduled_decrypt_byte(context, &builder, ch, cur, seed_param, step_param)?;
    builder.build_store(src_gep, x).context("store x failed")?;

    let one = i32_ty.const_int(1, false);
    let nxt = builder
        .build_int_add(cur, one, "nxt")
        .context("add 1 failed")?;
    builder
        .build_store(idx_ptr, nxt)
        .context("store nxt failed")?;
    builder
        .build_unconditional_branch(loop_head)
        .context("br loop_head 2 failed")?;

    // loop_exit: ret void
    builder.position_at_end(loop_exit);
    builder.build_return(None).context("ret void failed")?;

    Ok(f)
}

fn build_ctor_stub<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    name: &str,
    decrypt_fn: FunctionValue<'ctx>,
    strings: &[EncryptedString<'ctx>],
) -> Result<FunctionValue<'ctx>> {
    let i32_ty = context.i32_type();
    let stub_ty = context.void_type().fn_type(&[], false);
    let stub = module.add_function(name, stub_ty, None);
    stub.set_linkage(Linkage::Internal);

    let entry = context.append_basic_block(stub, "entry");
    let builder = context.create_builder();
    builder.position_at_end(entry);

    for s in strings {
        // Resolve data pointer: either `@global` (array global) or
        // `getelementptr %Struct, ptr @global, i32 0, i32 field_idx`.
        let data_ptr = if let Some(field_idx) = s.field_idx {
            // Build struct GEP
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

        let seed_val = i32_ty.const_int(u64::from(s.key_seed), false);
        let step_val = i32_ty.const_int(u64::from(s.key_step), false);
        let len_val = i32_ty.const_int(s.len as u64, false);

        builder
            .build_call(
                decrypt_fn,
                &[
                    data_ptr.into(),
                    len_val.into(),
                    seed_val.into(),
                    step_val.into(),
                ],
                "",
            )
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
    if super::util::should_skip_function(&function) {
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
                } {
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
        "strcmp" | "strncmp" | "memcmp" => arg_index == 0 || arg_index == 1,
        "printf" | "fprintf" | "snprintf" => true,
        other if other.starts_with("llvm.memcpy.") => arg_index == 1,
        _ => false,
    }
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
            } else {
                // E.g. catchswitch cannot host instructions before its terminator.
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
        for idx in 0..num_args {
            if unsafe { LLVMGetOperand(user, idx) } == global_ref {
                if !is_known_readonly_nocapture_sink(callee_name, idx)
                    && !param_has_readonly_nocapture(user, callee, idx)
                {
                    return None;
                }
                let param_align_attr =
                    unsafe { LLVMGetCallSiteEnumAttribute(user, idx + 1, align_id) };
                if !param_align_attr.is_null() {
                    let param_align =
                        unsafe { llvm_sys::core::LLVMGetEnumAttributeValue(param_align_attr) };
                    if param_align > 64 {
                        return None;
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
                    min_align: global_align.max(1),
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
        let mut clear_tail_calls: Vec<InstructionValue<'ctx>> = Vec::new();
        let mut clear_tail_seen: HashSet<usize> = HashSet::new();
        let mut visited_vals: HashSet<usize> = HashSet::new();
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
                        worklist.push(user);
                    }
                } else if unsafe { !LLVMIsAPHINode(user).is_null() } {
                    if visited_vals.insert(user as usize) {
                        worklist.push(user);
                    }
                } else if unsafe { !LLVMIsALoadInst(user).is_null() } {
                    if matched_ops.iter().any(|&idx| idx != 0) {
                        return None;
                    }
                    let is_vol = unsafe { LLVMGetVolatile(user) != 0 };
                    let ord = unsafe { LLVMGetOrdering(user) };
                    let res_kind = unsafe { LLVMGetTypeKind(LLVMTypeOf(user)) };
                    if is_vol
                        || ord != LLVMAtomicOrdering::LLVMAtomicOrderingNotAtomic
                        || res_kind != LLVMTypeKind::LLVMIntegerTypeKind
                    {
                        return None;
                    }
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
                            return None;
                        }
                        let param_align_attr =
                            unsafe { LLVMGetCallSiteEnumAttribute(user, op_idx + 1, align_id) };
                        if !param_align_attr.is_null() {
                            let param_align =
                                unsafe { LLVMGetEnumAttributeValue(param_align_attr) } as u32;
                            if param_align > 64 {
                                return None;
                            }
                            min_align = min_align.max(param_align);
                        }
                    }
                    if clear_tail_seen.insert(user as usize) {
                        clear_tail_calls.push(unsafe { InstructionValue::new(user) });
                    }
                } else {
                    // Reject Store, ICmp (pointer identity), PtrToInt, Return, Atomics, etc.
                    return None;
                }
            }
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

fn build_stack_decrypt_function<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    name: &str,
) -> Result<FunctionValue<'ctx>> {
    let i8_ty = context.i8_type();
    let i32_ty = context.i32_type();
    let ptr_ty = context.ptr_type(AddressSpace::default());
    let fn_ty = context.void_type().fn_type(
        &[
            ptr_ty.into(),
            ptr_ty.into(),
            i32_ty.into(),
            i32_ty.into(),
            i32_ty.into(),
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

    builder.position_at_end(entry);
    let idx_slot = builder
        .build_alloca(i32_ty, "i")
        .context("stack dec alloca failed")?;
    builder
        .build_store(idx_slot, i32_ty.const_zero())
        .context("stack dec init store failed")?;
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
    let s_gep = unsafe { builder.build_in_bounds_gep(i8_ty, src_ptr, &[idx], "s") }
        .context("stack dec src gep failed")?;
    let d_gep = unsafe { builder.build_in_bounds_gep(i8_ty, dst_ptr, &[idx], "d") }
        .context("stack dec dst gep failed")?;
    let c_byte = builder
        .build_load(i8_ty, s_gep, "cb")
        .context("stack dec load c failed")?
        .into_int_value();
    let p_byte = emit_scheduled_decrypt_byte(context, &builder, c_byte, idx, seed_val, step_val)?;
    builder
        .build_store(d_gep, p_byte)
        .context("stack dec store failed")?;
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

fn emit_stack_sites<'ctx>(
    context: &'ctx Context,
    stack_dec_fn: FunctionValue<'ctx>,
    stack_zero_fn: FunctionValue<'ctx>,
    records: &[(EncryptedString<'ctx>, Vec<StackSite<'ctx>>)],
) -> Result<()> {
    use inkwell::types::AsTypeRef;
    use llvm_sys::core::{
        LLVMBuildCallWithOperandBundles, LLVMCreateOperandBundle, LLVMDisposeOperandBundle,
        LLVMGetFirstBasicBlock, LLVMGetFirstInstruction, LLVMGetInstructionParent,
        LLVMGetNextBasicBlock, LLVMGetNextInstruction, LLVMGetNormalDest, LLVMGetNumOperands,
        LLVMGetOperand, LLVMGetUnwindDest, LLVMIsAAllocaInst, LLVMIsAReturnInst, LLVMSetNormalDest,
        LLVMSetOperand, LLVMSetTailCall,
    };

    let i8_ty = context.i8_type();
    let i32_ty = context.i32_type();
    let align_id = Attribute::get_named_enum_kind_id("align");
    let builder = context.create_builder();

    for (rec, sites) in records {
        // Keep ciphertext immutable in read-only storage; plaintext only lives
        // ephemerally in per-call stack buffers.
        rec.global.set_constant(true);
        let global_align = rec.global.get_alignment().max(1);
        let arr_ty = i8_ty.array_type(rec.len);
        let len_val = i32_ty.const_int(rec.len as u64, false);
        let cipher_ptr = rec.global.as_pointer_value();
        let seed_val = i32_ty.const_int(u64::from(rec.key_seed), false);
        let step_val = i32_ty.const_int(u64::from(rec.key_step), false);

        for site in sites {
            if site.kind == StackSiteKind::LocalReadFunction {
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
                builder.position_before(&anchor_inst);
                let dec_call = builder
                    .build_call(
                        stack_dec_fn,
                        &[
                            buf.into(),
                            cipher_ptr.into(),
                            len_val.into(),
                            seed_val.into(),
                            step_val.into(),
                        ],
                        "",
                    )
                    .context("stack string decode call failed")?;
                let dec_call_ref = dec_call.as_value_ref();

                // Replace all direct uses of the ciphertext global inside this function
                // (skipping our own stack_dec_fn call) with the stack buffer.
                let global_ref = rec.global.as_value_ref();
                let buf_ref = buf.as_value_ref();
                let mut returns: Vec<InstructionValue<'ctx>> = Vec::new();
                unsafe {
                    let mut bb = LLVMGetFirstBasicBlock(site.func.as_value_ref());
                    while !bb.is_null() {
                        let mut inst = LLVMGetFirstInstruction(bb);
                        while !inst.is_null() {
                            if inst != dec_call_ref {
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
            builder
                .build_call(
                    stack_dec_fn,
                    &[
                        buf.into(),
                        cipher_ptr.into(),
                        len_val.into(),
                        seed_val.into(),
                        step_val.into(),
                    ],
                    "",
                )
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
                StackSiteKind::InvokeLandingPad | StackSiteKind::InvokeCleanupPad => {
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
                            LLVMDisposeOperandBundle(bundle);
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
) -> Result<FunctionValue<'ctx>> {
    let i8_ty = context.i8_type();
    let i32_ty = context.i32_type();
    let ptr_ty = context.ptr_type(AddressSpace::default());

    let fn_ty = context.void_type().fn_type(
        &[
            ptr_ty.into(),
            ptr_ty.into(),
            i32_ty.into(),
            i32_ty.into(),
            i32_ty.into(),
        ],
        false,
    );
    let f = module.add_function(name, fn_ty, None);
    f.set_linkage(Linkage::Internal);
    mark_runtime_helper(context, f);

    let entry = context.append_basic_block(f, "entry");
    let try_claim = context.append_basic_block(f, "try_claim");
    let decrypt_bb = context.append_basic_block(f, "decrypt");
    let wait_bb = context.append_basic_block(f, "wait");
    let exit = context.append_basic_block(f, "exit");

    let builder = context.create_builder();
    let state_ptr = f.get_nth_param(0).unwrap().into_pointer_value();
    let buf_ptr = f.get_nth_param(1).unwrap().into_pointer_value();
    let len_val = f.get_nth_param(2).unwrap().into_int_value();
    let seed_val = f.get_nth_param(3).unwrap().into_int_value();
    let step_val = f.get_nth_param(4).unwrap().into_int_value();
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
    builder
        .build_call(
            decrypt_fn,
            &[
                buf_ptr.into(),
                len_val.into(),
                seed_val.into(),
                step_val.into(),
            ],
            "",
        )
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
    lazy_fn: FunctionValue<'ctx>,
    records: &[(EncryptedString<'ctx>, Vec<InstructionValue<'ctx>>)],
) -> Result<()> {
    let i32_ty = context.i32_type();
    let builder = context.create_builder();
    for (rec, sites) in records {
        let state_global =
            create_state_global(context, module, &rec.global, rec.field_idx.unwrap_or(0));
        let state_ptr = state_global.as_pointer_value();
        let seed_val = i32_ty.const_int(u64::from(rec.key_seed), false);
        let step_val = i32_ty.const_int(u64::from(rec.key_step), false);
        let len_val = i32_ty.const_int(rec.len as u64, false);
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
            builder
                .build_call(
                    lazy_fn,
                    &[
                        state_ptr.into(),
                        data_ptr.into(),
                        len_val.into(),
                        seed_val.into(),
                        step_val.into(),
                    ],
                    "",
                )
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
}
