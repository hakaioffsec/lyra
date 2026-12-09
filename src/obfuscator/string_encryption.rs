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

use anyhow::{Context as _, Result};
use inkwell::context::Context;
use inkwell::module::{Linkage, Module};
use inkwell::values::{
    ArrayValue, AsValueRef, BasicValueEnum, FunctionValue, GlobalValue, UnnamedAddress,
};
use inkwell::AddressSpace;
use rand::{Rng, RngExt};
use std::collections::HashSet;

use crate::obfuscator::coverage::{self, Counts};
use crate::obfuscator::seed;

/// Record of a string global that has been encrypted and needs a decrypt
/// call emitted in the ctor stub.
struct EncryptedString<'ctx> {
    /// The mutated global (initializer now holds ciphertext).
    global: GlobalValue<'ctx>,
    /// Global holding the per-byte XOR key stream.
    key_global: GlobalValue<'ctx>,
    /// Number of bytes in the string (ciphertext length).
    len: u32,
    /// If the string lives inside a struct, the field index. `None` means
    /// the global *is* a bare `[N x i8]` array.
    field_idx: Option<u32>,
}

pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    println!("[*] Applying String Encryption...");

    let mut rng = seed::for_pass(
        "string_encryption",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut encrypted: Vec<EncryptedString<'ctx>> = Vec::new();
    let mut array_count = 0usize;
    let mut struct_count = 0usize;
    let mut counts = coverage::enabled().then(Counts::default);

    // Snapshot globals up front - we will be adding new ones (key arrays)
    // and don't want them re-entered into the iteration.
    let all_globals: Vec<GlobalValue<'ctx>> = module.get_globals().collect();
    let preinit = preinit_dependencies(module);
    let protected_ctors = module
        .get_global("llvm.global_ctors")
        .is_some_and(super::util::is_protected_global);

    for global in all_globals {
        if let Some(counts) = counts.as_mut() {
            counts.considered += 1;
        }
        let exclusion = if protected_ctors {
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

        let Some(init) = global.get_initializer() else {
            if let Some(counts) = counts.as_mut() {
                counts.skip("declaration", 1);
            }
            continue;
        };

        match init {
            // C-style: the initializer IS a const byte array
            BasicValueEnum::ArrayValue(arr) => {
                if let Some(bytes) = string_bytes(&arr) {
                    if bytes.len() > 1 {
                        if let Some(counts) = counts.as_mut() {
                            counts.eligible += 1;
                        }
                        if let Some(rec) = encrypt_array_global(
                            context, module, global, &arr, bytes, None, &mut rng,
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
            BasicValueEnum::StructValue(stru) => {
                let mut field_records: Vec<(u32, Vec<u8>, Vec<u8>, ArrayValue<'ctx>)> = Vec::new();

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

                    // Generate per-byte key and ciphertext
                    let key: Vec<u8> = (0..bytes.len())
                        .map(|_| {
                            let mut b = [0u8; 1];
                            rng.fill_bytes(&mut b);
                            if b[0] == 0 {
                                0xA5
                            } else {
                                b[0]
                            }
                        })
                        .collect();
                    let mut ciphertext = bytes.to_vec();
                    for (c, k) in ciphertext.iter_mut().zip(key.iter()) {
                        *c ^= *k;
                    }
                    field_records.push((i, ciphertext, key, arr));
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
                for (idx, ciphertext, _key, _arr) in &field_records {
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

                // Emit key globals and encryption records
                for (idx, _ciphertext, key, arr) in field_records {
                    let len = arr.get_type().len() as u32;
                    let key_global = create_key_global(context, module, &global, idx, &key);
                    encrypted.push(EncryptedString {
                        global,
                        key_global,
                        len,
                        field_idx: Some(idx),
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

    if let Some(counts) = counts {
        let bytes: u64 = encrypted.iter().map(|record| u64::from(record.len)).sum();
        let extra = format!(
            "\"initialization_policy\":1,\"encrypted_arrays\":{},\"encrypted_fields\":{},\"encrypted_bytes\":{},",
            array_count, struct_count, bytes
        );
        counts.emit(
            "string-enc",
            "globals",
            module.get_name().to_str().unwrap_or("module"),
            &extra,
        );
    }
    if encrypted.is_empty() {
        println!("        (no eligible string globals found)");
        return Ok(());
    }

    println!(
        "        ✓ Encrypted {} string(s) ({} array, {} struct-wrapped)",
        encrypted.len(),
        array_count,
        struct_count
    );

    // Shared decryptor: void decrypt(i8* ptr, i32 len, i8* key)
    let dec_name = format!("__lyra_dec_strings_{:08x}__", rng.random::<u32>());
    let decrypt_fn = build_decrypt_function(context, module, &dec_name)?;

    // Stub: void lyra_decrypt_strings_stub() that calls decrypt(...) for each
    let stub_name = format!("lyra_decrypt_strings_stub_{:08x}", rng.random::<u32>());
    let stub_fn = build_ctor_stub(context, module, &stub_name, decrypt_fn, &encrypted)?;

    // Append into @llvm.global_ctors (priority 0 => runs very early)
    append_to_global_ctors(context, module, stub_fn, 0)?;

    Ok(())
}

// -----------------------------------------------------------------------------
// Candidate filtering
// -----------------------------------------------------------------------------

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
            if matches!(section, b".text.lyra.preinit" | b"__TEXT,__lyra_preinit") {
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

// -----------------------------------------------------------------------------
// Encryption helpers
// -----------------------------------------------------------------------------

fn make_writable<'ctx>(g: &GlobalValue<'ctx>) {
    // Make the storage writable so the decryptor can patch it in place.
    g.set_constant(false);
    // Prevent LLVM from merging identical globals (our keys differ!).
    g.set_unnamed_address(UnnamedAddress::None);
}

fn create_key_global<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    for_global: &GlobalValue<'ctx>,
    field_idx: u32,
    key: &[u8],
) -> GlobalValue<'ctx> {
    let base = for_global
        .get_name()
        .to_str()
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("anon_{:x}", for_global.as_value_ref() as usize));

    // Sanitize name: LLVM tolerates most chars but dots/dollar-signs are
    // safer to keep and '.' is conventional in Rust mangled names.
    let key_name = format!("lyra_str_key.{base}.{field_idx}");

    let i8_ty = context.i8_type();
    let arr_ty = i8_ty.array_type(key.len() as u32);
    let key_global = module.add_global(arr_ty, None, &key_name);

    let key_vals: Vec<_> = key
        .iter()
        .map(|b| i8_ty.const_int(*b as u64, false))
        .collect();
    let init = i8_ty.const_array(&key_vals);
    key_global.set_initializer(&init);
    key_global.set_linkage(Linkage::Private);
    key_global.set_constant(true);
    key_global.set_unnamed_address(UnnamedAddress::None);

    key_global
}

fn encrypt_array_global<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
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

    // Per-byte random key (avoiding zero so no-op XOR doesn't leak plaintext)
    let key: Vec<u8> = (0..bytes.len())
        .map(|_| {
            let mut b = [0u8; 1];
            rng.fill_bytes(&mut b);
            if b[0] == 0 {
                0xA5
            } else {
                b[0]
            }
        })
        .collect();
    let mut ciphertext = bytes.to_vec();
    for (c, k) in ciphertext.iter_mut().zip(key.iter()) {
        *c ^= *k;
    }

    // Overwrite the global's initializer with the ciphertext.
    let new_arr = context.const_string(&ciphertext, false);
    global.set_initializer(&new_arr);
    make_writable(&global);

    let key_global = create_key_global(context, module, &global, 0, &key);

    Ok(Some(EncryptedString {
        global,
        key_global,
        len,
        field_idx,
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

    let fn_ty = context
        .void_type()
        .fn_type(&[ptr_ty.into(), i32_ty.into(), ptr_ty.into()], false);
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
    let key_param = f.get_nth_param(2).unwrap().into_pointer_value();

    let src_gep = unsafe {
        builder
            .build_gep(i8_ty, ptr_param, &[cur], "src_p")
            .context("gep src failed")?
    };
    let ch = builder
        .build_load(i8_ty, src_gep, "ch")
        .context("load ch failed")?
        .into_int_value();

    let key_gep = unsafe {
        builder
            .build_gep(i8_ty, key_param, &[cur], "key_p")
            .context("gep key failed")?
    };
    let k = builder
        .build_load(i8_ty, key_gep, "k")
        .context("load k failed")?
        .into_int_value();

    let x = builder.build_xor(ch, k, "x").context("xor failed")?;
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

        let key_ptr = s.key_global.as_pointer_value();
        let len_val = i32_ty.const_int(s.len as u64, false);

        builder
            .build_call(
                decrypt_fn,
                &[data_ptr.into(), len_val.into(), key_ptr.into()],
                "",
            )
            .map_err(|e| anyhow::anyhow!("build_call failed: {e:?}"))?;
    }

    builder
        .build_return(None)
        .map_err(|e| anyhow::anyhow!("ret failed: {e:?}"))?;

    Ok(stub)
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
        apply(&context, &mut module).unwrap();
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
        apply(&context, &mut module).unwrap();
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
        apply(&context, &mut module).unwrap();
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
            apply(&context, &mut module).unwrap();
            units.push(module);
        }
        let mut linked = units.remove(0);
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
        apply(&context, &mut module).unwrap();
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
}
