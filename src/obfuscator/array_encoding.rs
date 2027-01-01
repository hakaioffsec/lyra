// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Immutable arrays with a closed pointer-use graph. A uniform nonzero byte XOR
//! permits scalar reads of any supported width/alignment, independently of byte
//! order. Cipher loads feed the shared pure register barrier, then XOR; bounded
//! copies store decoded source chunks directly to their original destination.
//!
//! The native planner accepts whole globals only: 8 arrays/module, 4096 bytes
//! per array/16384 per module, 32 loads and 4 copies per array/128 and 16 per
//! module. Growth is charged cumulatively at 2 per scalar and at most 6 per
//! 8/4/2/1-byte copy chunk minus the intrinsic (zero-length copies charge zero),
//! bounded by 256/function and 2048/module. Typed versioned metadata retains
//! charges through reparsing/repeated runs; malformed state fails closed.

use anyhow::{anyhow, Result};
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::values::{AsValueRef, GlobalValue, InstructionValue, IntValue};
use llvm_sys::prelude::{LLVMModuleRef, LLVMValueRef};
use rand::RngExt;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};

use super::coverage::{self, Counts};
use super::integer_decoder::{Decoder, Exclusions};
use super::{seed, util};

pub(super) const MARKER: &str = "lyra.array_encode";
type DecodeCallback =
    unsafe extern "C" fn(*mut c_void, LLVMValueRef, LLVMValueRef, u64) -> LLVMValueRef;
type BarrierCallback =
    unsafe extern "C" fn(*mut c_void, LLVMValueRef, LLVMValueRef) -> LLVMValueRef;

unsafe extern "C" {
    fn lyra_array_encoding_create(module: LLVMModuleRef) -> *mut c_void;
    fn lyra_array_encoding_destroy(handle: *mut c_void);
    fn lyra_array_encoding_exclude(handle: *mut c_void, function: LLVMValueRef);
    fn lyra_array_encoding_plan(
        handle: *mut c_void,
        global: LLVMValueRef,
        want_indexed: bool,
        out_use_indexed: *mut bool,
        out_elem_bits: *mut u32,
        out_group_size: *mut u32,
        out_select_group: *mut bool,
    ) -> u32;
    fn lyra_array_encoding_planned_global(handle: *mut c_void, index: u32) -> LLVMValueRef;
    fn lyra_array_encoding_materialize(
        handle: *mut c_void,
        key: u8,
        decode: DecodeCallback,
        state: *mut c_void,
        added: *mut i64,
    ) -> bool;
    fn lyra_array_encoding_materialize_indexed(
        handle: *mut c_void,
        mul: u64,
        mul_inv: u64,
        k0: u64,
        k1: u64,
        b0: u64,
        b1: u64,
        barrier: BarrierCallback,
        state: *mut c_void,
        added: *mut i64,
    ) -> bool;
    fn lyra_array_encoding_materialize_indexed_group(
        handle: *mut c_void,
        keys_flat: *const u64,
        group_size: u32,
        barrier: BarrierCallback,
        state: *mut c_void,
        added: *mut i64,
    ) -> bool;
    fn lyra_array_encoding_is_encoded(global: LLVMValueRef) -> bool;
}

struct Policy(*mut c_void);
impl Drop for Policy {
    fn drop(&mut self) {
        unsafe { lyra_array_encoding_destroy(self.0) };
    }
}

pub(super) fn is_encoded(global: GlobalValue<'_>) -> bool {
    unsafe { lyra_array_encoding_is_encoded(global.as_value_ref()) }
}

struct Callback<'ctx> {
    decoder: Decoder<'ctx>,
    error: Option<anyhow::Error>,
}

// C++ supplies only supported integer values and a live insertion instruction.
// Catch both builder errors and Rust panics here; no unwind crosses the C ABI.
// A failure invalidates the in-progress transformation: apply returns Err and
// the caller must not emit that module. The policy is still released by Drop.
unsafe extern "C" fn decode(
    state: *mut c_void,
    before: LLVMValueRef,
    value: LLVMValueRef,
    key: u64,
) -> LLVMValueRef {
    let state = unsafe { &mut *state.cast::<Callback<'_>>() };
    let result = catch_unwind(AssertUnwindSafe(|| {
        state.decoder.emit_value(
            unsafe { InstructionValue::new(before) },
            unsafe { IntValue::new(value) },
            key,
        )
    }));
    match result {
        Ok(Ok(value)) => value.as_value_ref(),
        Ok(Err(error)) => {
            state.error = Some(error);
            std::ptr::null_mut()
        }
        Err(_) => {
            state.error = Some(anyhow!("array decoder panicked"));
            std::ptr::null_mut()
        }
    }
}

unsafe extern "C" fn barrier(
    state: *mut c_void,
    before: LLVMValueRef,
    value: LLVMValueRef,
) -> LLVMValueRef {
    let state = unsafe { &mut *state.cast::<Callback<'_>>() };
    let result = catch_unwind(AssertUnwindSafe(|| {
        state
            .decoder
            .emit_barrier(unsafe { InstructionValue::new(before) }, unsafe {
                IntValue::new(value)
            })
    }));
    match result {
        Ok(Ok(value)) => value.as_value_ref(),
        Ok(Err(error)) => {
            state.error = Some(error);
            std::ptr::null_mut()
        }
        Err(_) => {
            state.error = Some(anyhow!("array barrier panicked"));
            std::ptr::null_mut()
        }
    }
}

fn mod_inverse_pow2(odd: u64, bits: u32) -> u64 {
    let mask = if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(odd.wrapping_mul(inv)));
    }
    inv & mask
}

#[derive(Default, Debug, PartialEq, Eq)]
struct Added {
    arrays: usize,
    indexed_arrays: usize,
    bytes: i64,
    loads: i64,
    copies: i64,
    ephemeral_zeroized_copies: i64,
    instructions: i64,
}

fn reason(code: u32) -> &'static str {
    match code {
        1 => "already_encoded",
        2 => "unsupported_target",
        3 => "inline_assembly",
        4 => "invalid_state",
        5 => "unsupported_global",
        6 => "startup_dependency",
        7 => "unsupported_use",
        8 => "unsupported_copy",
        9 => "array_budget",
        10 => "no_readers",
        11 => "module_budget",
        12 => "function_budget",
        _ => unreachable!("unknown array encoding policy reason"),
    }
}

#[cfg(test)]
pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    apply_with_options(context, module, false)
}

pub fn apply_with_options<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    indexed: bool,
) -> Result<()> {
    tracing::debug!(target: "lyra::pass", pass = "array-encode", indexed = indexed, "applying pass");
    let mut rng = seed::for_pass(
        "array_encoding",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::default);
    let result = transform(context, module, &mut rng, counts.as_mut(), indexed);
    if let Some(counts) = counts.as_mut() {
        if result.is_err() {
            counts.skip(
                "pass_aborted",
                counts.considered - counts.transformed - counts.skipped,
            );
        }
        let empty = Added::default();
        let added = result.as_ref().unwrap_or(&empty);
        counts.emit(
            "array-encode",
            "globals",
            module.get_name().to_str().unwrap_or("module"),
            &format!(
                "\"complete\":{},\"indexed_arrays\":{},\"encoded_bytes\":{},\"scalar_loads\":{},\"copies\":{},\"ephemeral_zeroized_copies\":{},\"instructions_added\":{},",
                result.is_ok(), added.indexed_arrays, added.bytes, added.loads, added.copies, added.ephemeral_zeroized_copies, added.instructions
            ),
        );
    }
    let added = result?;
    tracing::info!(
        target: "lyra::pass",
        indexed = added.indexed_arrays,
        bytes = added.bytes,
        "array-encode: encoded {} array(s)",
        added.arrays
    );
    Ok(())
}

fn draw_indexed_key(rng: &mut impl RngExt, elem_bits: u32) -> [u64; 6] {
    let mask_w = if elem_bits == 64 {
        u64::MAX
    } else {
        (1u64 << elem_bits) - 1
    };
    let mut mul = (rng.random::<u64>() | 1) & mask_w;
    if mul <= 1 {
        mul = 3 & mask_w;
    }
    let mul_inv = mod_inverse_pow2(mul, elem_bits);
    let mut k0 = rng.random::<u64>();
    if k0 == 0 {
        k0 = 0x9E37_79B9_7F4A_7C15;
    }
    let k1 = rng.random::<u64>() | 1;
    let mut b0 = rng.random::<u64>();
    if b0 == 0 {
        b0 = 0xBF58_476D_1CE4_E5B9;
    }
    let b1 = rng.random::<u64>() | 1;
    [mul, mul_inv, k0, k1, b0, b1]
}

fn transform<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
    indexed: bool,
) -> Result<Added> {
    let policy = Policy(unsafe { lyra_array_encoding_create(module.as_mut_ptr()) });
    let exclusions = Exclusions::new();
    for function in module.get_functions() {
        if exclusions.reason_allowing_eh(function).is_some() {
            unsafe { lyra_array_encoding_exclude(policy.0, function.as_value_ref()) };
        }
    }
    let marker = context.get_kind_id(MARKER);
    let mut decoder = Decoder::new(context, marker, c"array.opaque", "array.decode");
    if indexed {
        decoder.enable_opaque_zero(rng.random::<u64>(), marker);
    }
    let mut callback = Callback {
        decoder,
        error: None,
    };
    let mut added = Added::default();
    let mut grouped_done = std::collections::HashSet::<LLVMValueRef>::new();
    // Materialization adds no globals/functions; the live iterator remains valid.
    for global in module.get_globals() {
        if let Some(counts) = counts.as_deref_mut() {
            counts.considered += 1;
        }
        if grouped_done.contains(&global.as_value_ref()) {
            if let Some(counts) = counts.as_deref_mut() {
                counts.eligible += 1;
                counts.transformed += 1;
            }
            continue;
        }
        let mut use_indexed = false;
        let mut elem_bits = 0u32;
        let mut group_size = 0u32;
        let mut select_group = false;
        let code = unsafe {
            lyra_array_encoding_plan(
                policy.0,
                global.as_value_ref(),
                indexed,
                &mut use_indexed,
                &mut elem_bits,
                &mut group_size,
                &mut select_group,
            )
        };
        if let Some(counts) = counts.as_deref_mut() {
            if matches!(code, 0 | 9 | 11 | 12) {
                counts.eligible += 1;
            }
        }
        if code != 0 {
            if let Some(counts) = counts.as_deref_mut() {
                counts.skip(reason(code), 1);
            }
            continue;
        }
        let mut delta = [0i64; 5];
        let success = if use_indexed && select_group {
            let mut keys_flat = Vec::with_capacity((group_size as usize) * 6);
            let mut members = Vec::with_capacity(group_size as usize);
            for i in 0..group_size {
                let member = unsafe { lyra_array_encoding_planned_global(policy.0, i) };
                if !member.is_null() {
                    members.push(member);
                }
                keys_flat.extend_from_slice(&draw_indexed_key(rng, elem_bits));
            }
            let ok = unsafe {
                lyra_array_encoding_materialize_indexed_group(
                    policy.0,
                    keys_flat.as_ptr(),
                    group_size,
                    barrier,
                    (&mut callback as *mut Callback<'_>).cast(),
                    delta.as_mut_ptr(),
                )
            };
            if ok {
                for &m in &members {
                    if m != global.as_value_ref() {
                        grouped_done.insert(m);
                    }
                }
            }
            ok
        } else if use_indexed {
            let [mul, mul_inv, k0, k1, b0, b1] = draw_indexed_key(rng, elem_bits);
            unsafe {
                lyra_array_encoding_materialize_indexed(
                    policy.0,
                    mul,
                    mul_inv,
                    k0,
                    k1,
                    b0,
                    b1,
                    barrier,
                    (&mut callback as *mut Callback<'_>).cast(),
                    delta.as_mut_ptr(),
                )
            }
        } else {
            // Draw only for an accepted whole global. Avoid zero without retries.
            let key = rng.random_range(1..=u8::MAX);
            unsafe {
                lyra_array_encoding_materialize(
                    policy.0,
                    key,
                    decode,
                    (&mut callback as *mut Callback<'_>).cast(),
                    delta.as_mut_ptr(),
                )
            }
        };
        if !success {
            return Err(callback
                .error
                .take()
                .unwrap_or_else(|| anyhow!("array materialization failed")));
        }
        let encoded_count = if use_indexed && select_group {
            group_size as usize
        } else {
            1
        };
        added.arrays += encoded_count;
        if use_indexed {
            added.indexed_arrays += encoded_count;
        }
        added.bytes += delta[0];
        added.loads += delta[1];
        added.copies += delta[2];
        added.instructions += delta[3];
        added.ephemeral_zeroized_copies += delta[4];
        if let Some(counts) = counts.as_deref_mut() {
            counts.transformed += 1;
        }
    }
    added.instructions += callback.decoder.extra_instructions_added() as i64;
    util::verify_module(module)?;
    Ok(added)
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::values::{AnyValue, InstructionOpcode};
    use inkwell::OptimizationLevel;
    use rand::{rngs::StdRng, SeedableRng};

    fn parse<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                ir.as_bytes(),
                "array-test",
            ))
            .unwrap();
        module.verify().unwrap();
        module
    }

    fn targeted<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        parse(
            context,
            &format!(
                "target triple = \"x86_64-unknown-linux-gnu\"\n\
                 target datalayout = \"e-p:64:64-i64:64-n8:16:32:64-S128\"\n{ir}"
            ),
        )
    }

    fn run<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>, seed: u64) -> (Counts, Added) {
        run_mode(context, module, seed, false)
    }

    fn run_mode<'ctx>(
        context: &'ctx Context,
        module: &mut Module<'ctx>,
        seed: u64,
        indexed: bool,
    ) -> (Counts, Added) {
        let before = instruction_count(module);
        let mut counts = Counts::default();
        let added = transform(
            context,
            module,
            &mut StdRng::seed_from_u64(seed),
            Some(&mut counts),
            indexed,
        )
        .unwrap();
        assert_eq!(counts.considered, counts.transformed + counts.skipped);
        assert_eq!(counts.transformed, added.arrays);
        assert_eq!(instruction_count(module) - before, added.instructions);
        (counts, added)
    }

    fn instruction_count(module: &Module<'_>) -> i64 {
        module
            .get_functions()
            .flat_map(|f| f.get_basic_block_iter().collect::<Vec<_>>())
            .flat_map(|b| b.get_instructions().collect::<Vec<_>>())
            .count() as i64
    }

    fn reader(name: &str, global: &str, width: u32) -> String {
        let tail = if width == 64 {
            "ret i64 %v".to_owned()
        } else {
            format!("%wide = zext i{width} %v to i64\nret i64 %wide")
        };
        format!(
            "define i64 @{name}(i64 %index) memory(read) nounwind willreturn {{\n\
             %p = getelementptr i8, ptr @{global}, i64 %index\n\
             %v = load i{width}, ptr %p, align 1\n{tail}\n}}\n"
        )
    }

    fn byte_array(name: &str, length: usize) -> String {
        let values = (0..length)
            .map(|i| format!("i8 {}", (i * 37 + 19) % 256))
            .collect::<Vec<_>>()
            .join(", ");
        format!("@{name} = private constant [{length} x i8] [{values}], align 8\n")
    }

    #[test]
    fn native_dynamic_widths_subranges_nested_and_rust_storage() {
        let mut ir = byte_array("bytes", 32);
        ir.push_str(
            "@shorts = internal constant [4 x i16] [i16 0, i16 65535, i16 32768, i16 3]\n\
             @words = private constant [2 x i32] [i32 2147483648, i32 3735928559]\n\
             @longs = private constant [2 x i64] [i64 -1, i64 -9223372036854775808]\n\
             @nested = private constant [2 x [2 x i32]] [[2 x i32] [i32 5, i32 7], [2 x i32] [i32 11, i32 13]]\n\
             @rust = private constant <{ [16 x i8] }> <{ [16 x i8] c\"Rust byte backed\" }>, align 8\n",
        );
        let mut cases = Vec::new();
        for (global, size) in [
            ("bytes", 32),
            ("shorts", 8),
            ("words", 8),
            ("longs", 16),
            ("nested", 16),
            ("rust", 16),
        ] {
            for width in [8, 16, 32, 64] {
                let name = format!("{global}{width}");
                ir.push_str(&reader(&name, global, width));
                cases.push((name, size - width / 8 + 1));
            }
        }
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let context = Context::create();
            let mut module = parse(&context, &ir);
            util::set_native_test_target(&module);
            let plain_module = module.clone();
            let plain = plain_module.create_jit_execution_engine(level).unwrap();
            let functions = module.get_functions().count();
            let (counts, added) = run(&context, &mut module, 42);
            assert_eq!(counts.transformed, 6);
            assert_eq!(
                (added.bytes, added.loads, added.copies, added.instructions),
                (96, 24, 0, 48)
            );
            assert_eq!(module.get_functions().count(), functions);
            assert_eq!(module.get_globals().count(), 6);
            assert!(module
                .get_globals()
                .all(|g| g.is_constant() && is_encoded(g)));
            let encoded = module.create_jit_execution_engine(level).unwrap();
            type Read = unsafe extern "C" fn(u64) -> u64;
            for (name, length) in &cases {
                unsafe {
                    let original = plain.get_function::<Read>(name).unwrap();
                    let changed = encoded.get_function::<Read>(name).unwrap();
                    for index in 0..*length {
                        assert_eq!(
                            changed.call(index as u64),
                            original.call(index as u64),
                            "{name}:{index}"
                        );
                    }
                }
            }
            // Keep both engines alive across concurrent readers; only addresses
            // (not the non-Send engine handles) cross the thread boundary.
            let a = plain.get_function_address("bytes64").unwrap();
            let b = encoded.get_function_address("bytes64").unwrap();
            std::thread::scope(|scope| {
                for lane in 0..4 {
                    scope.spawn(move || unsafe {
                        let original: Read = std::mem::transmute(a);
                        let changed: Read = std::mem::transmute(b);
                        for turn in 0..128 {
                            let index = (turn + lane) % 25;
                            assert_eq!(changed(index), original(index));
                        }
                    });
                }
            });
        }
    }

    #[test]
    fn native_copy_tails_subranges_and_writeonly_destinations() {
        for length in [0u64, 1, 2, 3, 7, 8, 9, 13, 63, 64] {
            for inline in [false, true] {
                let intrinsic = if inline {
                    "llvm.memcpy.inline.p0.p0.i64"
                } else {
                    "llvm.memcpy.p0.p0.i64"
                };
                let ir = format!(
                    "{}\n\
                     declare void @{intrinsic}(ptr noalias writeonly, ptr noalias readonly, i64{}, i1 immarg)\n\
                     define void @copy(ptr noundef writeonly %out) memory(argmem: write) nounwind {{\n\
                     %src = getelementptr i8, ptr @data, i64 7\n\
                     call void @{intrinsic}(ptr align 1 %out, ptr align 1 %src, i64 {length}, i1 false)\n\
                     ret void\n}}\n",
                    format!("{}{}", byte_array("data", 80), if length == 0 { reader("read", "data", 8) } else { String::new() }),
                    if inline { " immarg" } else { "" },
                );
                let context = Context::create();
                let mut module = parse(&context, &ir);
                util::set_native_test_target(&module);
                let (counts, added) = run(&context, &mut module, 123);
                let chunks = length / 8
                    + u64::from(length & 4 != 0)
                    + u64::from(length & 2 != 0)
                    + (length & 1);
                assert_eq!(counts.transformed, 1);
                assert_eq!((added.loads, added.copies), (i64::from(length == 0), 1));
                assert_eq!(
                    added.instructions,
                    if chunks == 0 {
                        1
                    } else {
                        6 * chunks as i64 - 3
                    }
                );
                let function = module.get_function("copy").unwrap();
                let loads = function
                    .get_basic_block_iter()
                    .flat_map(|b| b.get_instructions())
                    .filter(|i| i.get_opcode() == InstructionOpcode::Load)
                    .count();
                assert_eq!(loads, chunks as usize);
                // No temporary alloca, destination read, helper or extra frame.
                assert!(function
                    .get_basic_block_iter()
                    .flat_map(|b| b.get_instructions())
                    .all(|i| i.get_opcode() != InstructionOpcode::Alloca));
                let engine = module
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                type Copy = unsafe extern "C" fn(*mut u8);
                let copy = unsafe { engine.get_function::<Copy>("copy").unwrap() };
                for _ in 0..3 {
                    let mut output = [0xa5u8; 82];
                    unsafe { copy.call(output.as_mut_ptr().add(1)) };
                    assert_eq!(output[0], 0xa5);
                    for i in 0..length as usize {
                        assert_eq!(output[i + 1], (((i + 7) * 37 + 19) % 256) as u8);
                    }
                    assert!(output[length as usize + 1..].iter().all(|&b| b == 0xa5));
                }
                // Reusing output and the immutable global never needs a lifetime
                // protocol or constructor. Retained metadata forbids reencoding.
                assert_eq!(run(&context, &mut module, 999).1, Added::default());
            }
        }
    }

    #[test]
    fn function_policy_preserves_shared_readers_copies_and_marked_storage() {
        let context = Context::create();
        let mut ir = String::from(
            "@shared = private constant [4 x i8] c\"abcd\"\n\
             @copied = private constant [4 x i8] c\"efgh\"\n\
             @marked = private constant [4 x i8] c\"ijkl\", !lyra.no_obfuscate !0\n\
             @selected = private constant [4 x i8] c\"mnop\"\n\
             declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1 immarg)\n\
             !0 = !{!\"source opt-out\"}\n",
        );
        ir.push_str(&reader("excluded", "shared", 8).replace(
            "nounwind willreturn",
            "nounwind willreturn \"lyra.no_obfuscate\"",
        ));
        for (name, global) in [
            ("shared_reader", "shared"),
            ("copied_reader", "copied"),
            ("marked_reader", "marked"),
            ("selected_reader", "selected"),
        ] {
            ir.push_str(&reader(name, global, 8));
        }
        for (name, global, attributes) in [
            ("excluded_copy", "copied", "\"lyra.no_obfuscate\""),
            ("selected_copy", "selected", ""),
        ] {
            ir.push_str(&format!(
                "define void @{name}(ptr noundef %out) {attributes} {{\n\
                 call void @llvm.memcpy.p0.p0.i64(ptr %out, ptr @{global}, i64 4, i1 false)\n\
                 ret void\n}}\n"
            ));
        }
        let mut module = parse(&context, &ir);
        util::set_native_test_target(&module);
        let storage: Vec<_> = ["shared", "copied", "marked"]
            .into_iter()
            .map(|name| {
                let global = module.get_global(name).unwrap();
                (global, global.print_to_string())
            })
            .collect();
        let bodies: Vec<_> = [
            "excluded",
            "excluded_copy",
            "shared_reader",
            "copied_reader",
            "marked_reader",
        ]
        .into_iter()
        .map(|name| {
            let function = module.get_function(name).unwrap();
            (function, function.print_to_string())
        })
        .collect();
        let selected = module.get_global("selected").unwrap();
        let initializer = selected.get_initializer();
        let (counts, added) = run(&context, &mut module, 42);
        assert_eq!((counts.transformed, added.loads, added.copies), (1, 1, 1));
        assert_ne!(selected.get_initializer(), initializer);
        assert!(selected.is_constant());
        for (global, before) in storage {
            assert_eq!(global.print_to_string(), before);
        }
        for (function, before) in bodies {
            assert_eq!(function.print_to_string(), before);
        }
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type Read = unsafe extern "C" fn(u64) -> u64;
            for (name, expected) in [
                ("excluded", b"abcd"),
                ("shared_reader", b"abcd"),
                ("copied_reader", b"efgh"),
                ("marked_reader", b"ijkl"),
                ("selected_reader", b"mnop"),
            ] {
                let function = engine.get_function::<Read>(name).unwrap();
                for (index, byte) in expected.iter().enumerate() {
                    assert_eq!(function.call(index as u64), u64::from(*byte), "{name}");
                }
            }
            type Copy = unsafe extern "C" fn(*mut u8);
            for (name, expected) in [("excluded_copy", b"efgh"), ("selected_copy", b"mnop")] {
                let mut bytes = [0xa5; 6];
                engine
                    .get_function::<Copy>(name)
                    .unwrap()
                    .call(bytes.as_mut_ptr().add(1));
                assert_eq!(&bytes[1..5], expected);
                assert_eq!((bytes[0], bytes[5]), (0xa5, 0xa5));
            }
        }
    }

    #[test]
    fn mixed_unsupported_readers_leave_entire_initializer_and_ir_untouched() {
        let bad_uses = [
            "define ptr @bad() { ret ptr @data }",
            "define i1 @bad(ptr %p) { %v = icmp eq ptr @data, %p\nret i1 %v }",
            "@alias = internal alias [16 x i8], ptr @data",
            "@escape = private constant ptr @data",
            "define i8 @bad() { %v = load volatile i8, ptr @data\nret i8 %v }",
            "define i8 @bad() { %v = load atomic i8, ptr @data monotonic, align 1\nret i8 %v }",
            "define float @bad() { %v = load float, ptr @data, align 1\nret float %v }",
            "define ptr @bad() { %v = load ptr, ptr @data, align 1\nret ptr %v }",
            "define <2 x i8> @bad() { %v = load <2 x i8>, ptr @data, align 1\nret <2 x i8> %v }",
            "define i128 @bad() { %v = load i128, ptr @data, align 1\nret i128 %v }",
            "define i8 @bad() { %v = load i8, ptr @data, !range !0\nret i8 %v }\n!0 = !{i8 0, i8 100}",
            "define i8 @bad(i1 %c, ptr %other) { %p = select i1 %c, ptr @data, ptr %other\n%v = load i8, ptr %p\nret i8 %v }",
            "define i8 @bad(i1 %c, ptr %other) { br i1 %c, label %a, label %b\na: br label %end\nb: br label %end\nend: %p = phi ptr [@data, %a], [%other, %b]\n%v = load i8, ptr %p\nret i8 %v }",
            "declare void @unknown(ptr)\ndefine void @bad() { call void @unknown(ptr @data)\nret void }",
            "define void @bad() { store i8 1, ptr @data\nret void }",
        ];
        for bad in bad_uses {
            let context = Context::create();
            let mut module = targeted(
                &context,
                &format!(
                    "{}{}{bad}\n",
                    byte_array("data", 16),
                    reader("good", "data", 8)
                ),
            );
            let before = module.print_to_string();
            assert_eq!(run(&context, &mut module, 42).1, Added::default(), "{bad}");
            assert_eq!(module.print_to_string(), before, "{bad}");
        }
    }

    #[test]
    fn unsupported_copies_do_not_partially_encode_scalar_readers() {
        let bad_calls = [
            (
                "ptr noundef %out, i64 %n",
                "ptr %out, ptr @data, i64 %n, i1 false",
            ),
            ("ptr noundef %out", "ptr %out, ptr @data, i64 65, i1 false"),
            ("ptr noundef %out", "ptr %out, ptr @data, i64 8, i1 true"),
            ("ptr %out", "ptr %out, ptr @data, i64 8, i1 false"),
            (
                "ptr noundef %out",
                "ptr %out, ptr getelementptr (i8, ptr @data, i64 60), i64 8, i1 false",
            ),
            (
                "ptr noundef %out",
                "ptr %out, ptr getelementptr (i8, ptr @data, i64 -1), i64 8, i1 false",
            ),
        ];
        for (args, operands) in bad_calls {
            let context = Context::create();
            let ir = format!(
                "{}{}\n\
                 declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1 immarg)\n\
                 define void @bad({args}) {{\ncall void @llvm.memcpy.p0.p0.i64({operands})\nret void\n}}\n",
                byte_array("data", 64), reader("good", "data", 32),
            );
            let mut module = targeted(&context, &ir);
            let before = module.print_to_string();
            assert_eq!(run(&context, &mut module, 42).1, Added::default());
            assert_eq!(module.print_to_string(), before);
        }
        for intrinsic in [
            "llvm.memmove.p0.p0.i64",
            "llvm.memcpy.element.unordered.atomic.p0.p0.i64",
        ] {
            let atomic = intrinsic.contains("atomic");
            let context = Context::create();
            let ir = format!(
                "{}{}\ndeclare void @{intrinsic}(ptr, ptr, i64, {})\n\
                 define void @bad(ptr noundef %out) {{ call void @{intrinsic}(ptr align 1 %out, ptr align 1 @data, i64 8, {})\nret void }}",
                byte_array("data", 16), reader("good", "data", 8),
                if atomic { "i32 immarg" } else { "i1 immarg" },
                if atomic { "i32 1" } else { "i1 false" },
            );
            let mut module = targeted(&context, &ir);
            let before = module.print_to_string();
            assert_eq!(run(&context, &mut module, 1).1, Added::default());
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn startup_tls_comdat_external_and_annotation_boundaries() {
        for definition in [
            "@data = private thread_local constant [4 x i8] c\"abcd\"",
            "$g = comdat any\n@data = internal constant [4 x i8] c\"abcd\", comdat($g)",
            "@data = private constant [4 x i8] c\"abcd\", section \".rodata\"",
            "@data = private externally_initialized constant [4 x i8] c\"abcd\"",
            "@data = constant [4 x i8] c\"abcd\"",
            "@data = external constant [4 x i8]",
            "@data = private global [4 x i8] c\"abcd\"",
            "@data = private constant [4 x i8] [i8 1, i8 undef, i8 2, i8 3]",
            "@data = private constant [4 x i8] [i8 1, i8 poison, i8 2, i8 3]",
            "@data = private constant { [4 x i8], i32 } { [4 x i8] c\"abcd\", i32 0 }",
            "@data = private constant [1 x ptr] [ptr @good]",
            "@data = private constant [1 x [1 x [1 x [1 x [4 x i8]]]]] zeroinitializer",
            "@data = private constant [4 x i8] c\"abcd\", !lyra.runtime !0\n!0 = !{}",
            "@data = private constant [4 x i8] c\"abcd\", !lyra.no_arrays !0\n!0 = !{}",
            "@data = private constant [0 x i8] zeroinitializer",
            "@data = private constant [18446744073709551615 x [0 x i8]] zeroinitializer",
            "@data = private constant [4294967296 x [4294967296 x i8]] zeroinitializer",
        ] {
            let context = Context::create();
            let mut module = targeted(
                &context,
                &format!("{definition}\n{}", reader("good", "data", 8)),
            );
            let before = module.print_to_string();
            assert_eq!(
                run(&context, &mut module, 42).1,
                Added::default(),
                "{definition}"
            );
            assert_eq!(module.print_to_string(), before);
        }
        for boundary in [
            "@llvm.global_ctors = appending global [1 x {i32, ptr, ptr}] [{i32, ptr, ptr} {i32 65535, ptr @early, ptr null}]",
            "@llvm.global_dtors = appending global [1 x {i32, ptr, ptr}] [{i32, ptr, ptr} {i32 65535, ptr @early, ptr null}]",
            "@loader = private constant ptr @early, section \".init_array\"",
            "define void @DllMain() { call void @early()\nret void }",
            "define void @boundary() \"lyra.no_arrays\" { call void @early()\nret void }",
        ] {
            let context = Context::create();
            let ir = format!("{}{}\n{boundary}\ndefine void @early() {{ %v = call i64 @good(i64 0)\nret void }}", byte_array("data", 16), reader("good", "data", 8));
            let mut module = targeted(&context, &ir);
            let before = module.print_to_string();
            assert_eq!(run(&context, &mut module, 1).1, Added::default());
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn hidden_asm_references_and_unsupported_layouts_fail_closed() {
        for extra in [
            "module asm \".globl hidden\"",
            "define void @asm() { call void asm sideeffect \"nop\", \"\"()\nret void }",
        ] {
            let context = Context::create();
            let mut module = targeted(
                &context,
                &format!(
                    "{extra}\n{}{}",
                    byte_array("data", 8),
                    reader("good", "data", 8)
                ),
            );
            let before = module.print_to_string();
            let (counts, added) = run(&context, &mut module, 42);
            assert_eq!(added, Added::default());
            assert_eq!(counts.skip_reasons.get("inline_assembly"), Some(&1));
            assert_eq!(module.print_to_string(), before);
        }
        for (triple, layout, accepted) in [
            ("x86_64-unknown-linux-gnu", "e-p:64:64-i64:64", true),
            ("aarch64-unknown-linux-gnu", "E-p:64:64-i64:64", true),
            ("arm64-apple-darwin", "e-p:32:32-i64:64", true),
            ("x86_64-unknown-linux-gnu", "e-p:64:64:64:32-i64:64", true),
            ("riscv64-unknown-linux-gnu", "e-p:64:64", false),
            ("x86_64-unknown-linux-gnu", "", false),
            ("x86_64-unknown-linux-gnu", "e-p:16:16", false),
        ] {
            let context = Context::create();
            let ir = format!(
                "target triple = \"{triple}\"\ntarget datalayout = \"{layout}\"\n{}{}",
                byte_array("data", 8),
                reader("good", "data", 8)
            );
            let mut module = parse(&context, &ir);
            assert_eq!(
                run(&context, &mut module, 42).1.arrays,
                usize::from(accepted)
            );
        }
    }

    #[test]
    fn whole_global_limits_and_persistent_reparse_budgets() {
        // Only eight arrays can be admitted; serialized state also accounts for
        // transformations whose original load sites no longer exist.
        let context = Context::create();
        let ir = (0..9)
            .map(|i| {
                format!(
                    "{}{}",
                    byte_array(&format!("a{i}"), 8),
                    reader(&format!("f{i}"), &format!("a{i}"), 8)
                )
            })
            .collect::<String>();
        let mut module = targeted(&context, &ir);
        let (counts, added) = run(&context, &mut module, 42);
        assert_eq!((added.arrays, added.bytes, added.loads), (8, 64, 8));
        assert_eq!(counts.skip_reasons.get("module_budget"), Some(&1));
        let encoded = module.print_to_string();
        let mut reparsed = parse(&context, encoded.to_str().unwrap());
        let (again, delta) = run(&context, &mut reparsed, 99);
        assert_eq!(delta, Added::default());
        assert_eq!(again.skip_reasons.get("already_encoded"), Some(&8));
        assert_eq!(again.skip_reasons.get("module_budget"), Some(&1));
        assert_eq!(reparsed.print_to_string(), encoded);

        // The 4096-byte per-array and 16384-byte cumulative bounds are exact.
        let ir = (0..5)
            .map(|i| {
                format!(
                    "@b{i} = private constant [4096 x i8] zeroinitializer\n{}",
                    reader(&format!("g{i}"), &format!("b{i}"), 8)
                )
            })
            .collect::<String>();
        let mut module = targeted(&context, &ir);
        let (counts, added) = run(&context, &mut module, 42);
        assert_eq!((added.arrays, added.bytes), (4, 16384));
        assert_eq!(counts.skip_reasons.get("module_budget"), Some(&1));
        let mut module = targeted(
            &context,
            &format!(
                "@large = private constant [4097 x i8] zeroinitializer\n{}",
                reader("read", "large", 8)
            ),
        );
        assert_eq!(run(&context, &mut module, 42).1, Added::default());

        // No partial encoding when the 33rd scalar load exceeds an array cap.
        for loads in [32, 33] {
            let ir = format!(
                "{}{}",
                byte_array("data", 8),
                (0..loads)
                    .map(|i| reader(&format!("read{i}"), "data", 8))
                    .collect::<String>()
            );
            let mut module = targeted(&context, &ir);
            let before = module.print_to_string();
            let (_, added) = run(&context, &mut module, 42);
            assert_eq!(added.arrays, usize::from(loads == 32));
            if loads == 33 {
                assert_eq!(module.print_to_string(), before);
            }
        }

        // At most 128 scalar sites across distinct arrays/functions.
        let ir = (0..5)
            .map(|i| {
                format!(
                    "{}{}",
                    byte_array(&format!("c{i}"), 8),
                    (0..32)
                        .map(|j| reader(&format!("r{i}_{j}"), &format!("c{i}"), 8))
                        .collect::<String>()
                )
            })
            .collect::<String>();
        let mut module = targeted(&context, &ir);
        let (counts, added) = run(&context, &mut module, 42);
        assert_eq!((added.arrays, added.loads), (4, 128));
        assert_eq!(counts.skip_reasons.get("module_budget"), Some(&1));
    }

    #[test]
    fn copy_caps_and_function_growth_use_full_tail_chunk_charge() {
        let context = Context::create();
        for copies in [4, 5] {
            let calls = (0..copies)
                .map(|_| {
                    "call void @llvm.memcpy.p0.p0.i64(ptr %out, ptr @data, i64 63, i1 false)\n"
                })
                .collect::<String>();
            let ir = format!("{}\ndeclare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1 immarg)\ndefine void @copy(ptr noundef %out) {{ {calls} ret void }}", byte_array("data", 64));
            let mut module = targeted(&context, &ir);
            let before = module.print_to_string();
            let (_, added) = run(&context, &mut module, 42);
            assert_eq!(added.arrays, usize::from(copies == 4));
            if copies == 4 {
                assert_eq!((added.copies, added.instructions), (4, 4 * 57));
            } else {
                assert_eq!(module.print_to_string(), before);
            }
        }
        // Four 63-byte copies cost 236; eleven scalar loads would make 258.
        // The mixed whole global is rejected, not reduced to a smaller subset.
        let loads = (0..11)
            .map(|i| format!("%v{i} = load i8, ptr @data\n"))
            .collect::<String>();
        let calls =
            "call void @llvm.memcpy.p0.p0.i64(ptr %out, ptr @data, i64 63, i1 false)\n".repeat(4);
        let ir = format!("{}\ndeclare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1 immarg)\ndefine i8 @copy(ptr noundef %out) {{ {loads}{calls} ret i8 %v10 }}", byte_array("data", 64));
        let mut module = targeted(&context, &ir);
        let before = module.print_to_string();
        let (counts, added) = run(&context, &mut module, 42);
        assert_eq!(added, Added::default());
        assert_eq!(counts.skip_reasons.get("function_budget"), Some(&1));
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn seed_determinism_and_composition_preserve_dynamic_readers() {
        let ir = format!("{}{}", byte_array("data", 32), reader("read", "data", 32));
        let context = Context::create();
        let mut first = targeted(&context, &ir);
        let mut same = targeted(&context, &ir);
        let mut different = targeted(&context, &ir);
        run(&context, &mut first, 42);
        run(&context, &mut same, 42);
        run(&context, &mut different, 43);
        assert_eq!(first.print_to_string(), same.print_to_string());
        assert_ne!(
            first.get_global("data").unwrap().get_initializer(),
            different.get_global("data").unwrap().get_initializer()
        );

        let mut module = parse(&context, &ir);
        util::set_native_test_target(&module);
        let baseline = module.clone();
        let plain = baseline
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        run(&context, &mut module, 42);
        let cipher = module.get_global("data").unwrap().print_to_string();
        super::super::string_encryption::apply(&context, &mut module, &[]).unwrap();
        assert_eq!(module.get_global("data").unwrap().print_to_string(), cipher);
        assert!(module.get_global("llvm.global_ctors").is_none());
        super::super::indirect_global::apply(&context, &mut module).unwrap();
        super::super::gep_offset::apply(&context, &mut module).unwrap();
        let marker = context.get_kind_id(MARKER);
        let generated: Vec<_> = module
            .get_function("read")
            .unwrap()
            .get_basic_block_iter()
            .flat_map(|b| b.get_instructions())
            .filter(|i| i.get_metadata(marker).is_some())
            .map(|i| (i, i.print_to_string()))
            .collect();
        super::super::constant_blinding::apply(&context, &mut module).unwrap();
        for (instruction, original) in generated {
            assert_eq!(instruction.print_to_string(), original);
        }
        assert!(module.get_globals().any(|g| g
            .get_name()
            .to_bytes()
            .starts_with(b"lyra.indirect_global.table")));
        assert_eq!(run(&context, &mut module, 100).1, Added::default());
        let encoded = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type Read = unsafe extern "C" fn(u64) -> u64;
        unsafe {
            let a = plain.get_function::<Read>("read").unwrap();
            let b = encoded.get_function::<Read>("read").unwrap();
            for i in 0..29 {
                assert_eq!(a.call(i), b.call(i));
            }
        }
    }

    #[test]
    fn debug_records_definedness_and_memory_metadata_survive_cipher_loads() {
        let context = Context::create();
        let mut module = parse(
            &context,
            r#"
            @data = private constant [2 x i32] [i32 12345, i32 67890], align 8
            define i32 @read(i64 %index) !dbg !4 {
                %p = getelementptr [2 x i32], ptr @data, i64 0, i64 %index
                %value = load i32, ptr %p, align 4, !dbg !7, !noundef !8, !invariant.load !8, !alias.scope !13, !noalias !15, !tbaa !18
                #dbg_value(i32 %value, !9, !DIExpression(), !7)
                ret i32 %value, !dbg !7
            }
            !llvm.dbg.cu = !{!0}
            !llvm.module.flags = !{!1}
            !0 = distinct !DICompileUnit(language: DW_LANG_C, file: !2, producer: "lyra-test", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug)
            !1 = !{i32 2, !"Debug Info Version", i32 3}
            !2 = !DIFile(filename: "array.c", directory: ".")
            !3 = !DISubroutineType(types: !5)
            !4 = distinct !DISubprogram(name: "read", scope: !2, file: !2, line: 1, type: !3, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0)
            !5 = !{!6}
            !6 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
            !7 = !DILocation(line: 2, column: 1, scope: !4)
            !8 = !{}
            !9 = !DILocalVariable(name: "value", scope: !4, file: !2, line: 2, type: !6)
            !10 = distinct !{!10, !"domain"}
            !11 = distinct !{!11, !10, !"source"}
            !12 = distinct !{!12, !10, !"other"}
            !13 = !{!11}
            !15 = !{!12}
            !16 = !{!"root"}
            !17 = !{!"int", !16, i64 0}
            !18 = !{!17, !17, i64 0}
        "#,
        );
        util::set_native_test_target(&module);
        let function = module.get_function("read").unwrap();
        let original = function
            .get_basic_block_iter()
            .flat_map(|b| b.get_instructions())
            .find(|i| i.get_opcode() == InstructionOpcode::Load)
            .unwrap();
        let kinds = [
            "dbg",
            "noundef",
            "invariant.load",
            "alias.scope",
            "noalias",
            "tbaa",
        ]
        .map(|name| context.get_kind_id(name));
        let metadata = kinds.map(|kind| original.get_metadata(kind).unwrap());
        assert_eq!(run(&context, &mut module, 42).1.loads, 1);
        let cipher = function
            .get_basic_block_iter()
            .flat_map(|b| b.get_instructions())
            .find(|i| i.get_opcode() == InstructionOpcode::Load)
            .unwrap();
        for (kind, expected) in kinds.into_iter().zip(metadata) {
            assert_eq!(cipher.get_metadata(kind), Some(expected));
        }
        assert_eq!(
            unsafe { llvm_sys::core::LLVMGetAlignment(cipher.as_value_ref()) },
            4
        );
        let text = function.print_to_string().to_string();
        assert!(text.contains("%value = xor"));
        assert!(text.contains("#dbg_value(i32 %value,"));
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type Read = unsafe extern "C" fn(u64) -> u32;
        unsafe {
            let read = engine.get_function::<Read>("read").unwrap();
            assert_eq!(read.call(0), 12345);
            assert_eq!(read.call(1), 67890);
        }
    }

    #[test]
    fn padded_integer_storage_and_zero_copy_only_globals_are_not_encoded() {
        let context = Context::create();
        let mut module = parse(&context, &format!(
            "target triple = \"x86_64-unknown-linux-gnu\"\ntarget datalayout = \"e-p:64:64-i16:32\"\n\
             @data = private constant [2 x i16] [i16 1, i16 2]\n{}", reader("read", "data", 16)));
        let before = module.print_to_string();
        assert_eq!(run(&context, &mut module, 1).1, Added::default());
        assert_eq!(module.print_to_string(), before);
        let mut module = targeted(&context, &format!(
            "{}\ndeclare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1 immarg)\n\
             define void @copy(ptr noundef %out) {{ call void @llvm.memcpy.p0.p0.i64(ptr %out, ptr @data, i64 0, i1 false)\nret void }}",
            byte_array("data", 8)));
        let before = module.print_to_string();
        let (counts, added) = run(&context, &mut module, 1);
        assert_eq!(added, Added::default());
        assert_eq!(counts.skip_reasons.get("no_readers"), Some(&1));
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn malformed_retained_state_fails_closed_without_consuming_plaintext() {
        for state in [
            "!lyra.array_encode.budget = !{!0}\n!0 = !{i64 2, i64 0, i64 0, i64 0, i64 0, i64 0}",
            "!lyra.array_encode.budget = !{!0}\n!0 = !{i64 1, i64 9, i64 0, i64 0, i64 0, i64 0}",
            "!lyra.array_encode.budget = !{!0}\n!0 = !{i64 1, i64 0}",
            "@marked = private constant [8 x i8] zeroinitializer, !lyra.array_encode !0\n!0 = !{}",
            "@marked = private constant [8 x i8] zeroinitializer, !lyra.array_encode !0\n!0 = !{i64 1, i64 8, i64 1, i64 0, i64 2}",
        ] {
            let context = Context::create();
            let mut module = targeted(&context, &format!("{}{}\n{state}", byte_array("data", 8), reader("read", "data", 8)));
            let before = module.print_to_string();
            let (counts, added) = run(&context, &mut module, 1);
            assert_eq!(added, Added::default());
            assert_eq!(counts.skip_reasons.get("invalid_state"), Some(&counts.considered));
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn module_copy_budget_and_function_growth_remain_charged_after_reparse() {
        let context = Context::create();
        let mut ir = "declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1 immarg)\n".to_owned();
        for i in 0..5 {
            ir.push_str(&byte_array(&format!("data{i}"), 8));
            ir.push_str(&format!("define void @copy{i}(ptr noundef %out) {{\n"));
            for _ in 0..4 {
                ir.push_str(&format!(
                    "call void @llvm.memcpy.p0.p0.i64(ptr %out, ptr @data{i}, i64 8, i1 false)\n"
                ));
            }
            ir.push_str("ret void\n}\n");
        }
        let mut module = targeted(&context, &ir);
        let (counts, added) = run(&context, &mut module, 1);
        assert_eq!(
            (added.arrays, added.copies, added.instructions),
            (4, 16, 48)
        );
        assert_eq!(counts.skip_reasons.get("module_budget"), Some(&1));
        let text = module.print_to_string();
        let mut reparsed = parse(&context, text.to_str().unwrap());
        assert_eq!(run(&context, &mut reparsed, 2).1, Added::default());
        assert_eq!(reparsed.print_to_string(), text);

        let mut ir = "declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1 immarg)\n".to_owned();
        for i in 0..3 {
            ir.push_str(&byte_array(&format!("data{i}"), 64));
        }
        ir.push_str("define void @copy(ptr noundef %out) {\n");
        for i in 0..3 {
            for _ in 0..2 {
                ir.push_str(&format!(
                    "call void @llvm.memcpy.p0.p0.i64(ptr %out, ptr @data{i}, i64 63, i1 false)\n"
                ));
            }
        }
        ir.push_str("ret void\n}\n");
        let mut module = targeted(&context, &ir);
        let (counts, added) = run(&context, &mut module, 1);
        assert_eq!(
            (added.arrays, added.copies, added.instructions),
            (2, 4, 228)
        );
        assert_eq!(counts.skip_reasons.get("function_budget"), Some(&1));
        let text = module.print_to_string();
        let mut reparsed = parse(&context, text.to_str().unwrap());
        let (counts, added) = run(&context, &mut reparsed, 2);
        assert_eq!(added, Added::default());
        assert_eq!(counts.skip_reasons.get("function_budget"), Some(&1));
        assert_eq!(reparsed.print_to_string(), text);
    }

    #[test]
    fn copies_preserve_raw_pointer_address_spaces_and_reject_unknown_metadata() {
        let context = Context::create();
        for body in [
            "declare void @llvm.memcpy.p1.p0.i64(ptr addrspace(1), ptr, i64, i1 immarg)\n\
             define void @copy(ptr noundef %out) {\n\
             %p = addrspacecast ptr %out to ptr addrspace(1)\n\
             call void @llvm.memcpy.p1.p0.i64(ptr addrspace(1) %p, ptr @data, i64 8, i1 false)\nret void }",
            "declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1 immarg)\n\
             define void @copy(ptr noundef %out) {\n\
             call void @llvm.memcpy.p0.p0.i64(ptr %out, ptr @data, i64 8, i1 false), !custom !0\nret void }\n!0 = !{}",
        ] {
            let mut module = targeted(&context, &format!("{}{}{body}", byte_array("data", 8), reader("read", "data", 8)));
            let before = module.print_to_string();
            assert_eq!(run(&context, &mut module, 1).1, Added::default());
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn native_alloca_copy_destinations_and_pure_scalar_functions() {
        let context = Context::create();
        let mut module = parse(
            &context,
            r#"
            @data = private constant [2 x i64] [i64 123456789, i64 99887766], align 8
            declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1 immarg)
            define i64 @local() {
                %out = alloca [2 x i64], align 8
                call void @llvm.memcpy.p0.p0.i64(ptr align 8 %out, ptr align 8 @data, i64 16, i1 false)
                %p = getelementptr i64, ptr %out, i64 1
                %v = load i64, ptr %p, align 8
                ret i64 %v
            }
            define i64 @pure() memory(none) nounwind willreturn {
                %v = load i64, ptr @data, align 8
                ret i64 %v
            }
        "#,
        );
        util::set_native_test_target(&module);
        let (_, added) = run(&context, &mut module, 42);
        assert_eq!(
            (added.arrays, added.loads, added.copies, added.instructions),
            (1, 1, 1, 11)
        );
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type Read = unsafe extern "C" fn() -> u64;
        unsafe {
            assert_eq!(
                engine.get_function::<Read>("local").unwrap().call(),
                99887766
            );
            assert_eq!(
                engine.get_function::<Read>("pure").unwrap().call(),
                123456789
            );
        }
    }

    #[test]
    fn indexed_mode_encodes_per_element_with_distinct_masks_and_preserves_native_semantics() {
        let ir = r#"
            @t8 = private constant [6 x i8] [i8 11, i8 22, i8 33, i8 44, i8 55, i8 66], align 1
            @t16 = private constant [4 x i16] [i16 1001, i16 2002, i16 3003, i16 65535], align 2
            @t32 = private constant [4 x i32] [i32 1779033703, i32 -1150833019, i32 1013904242, i32 -1521486534], align 4
            @t64 = private constant [3 x i64] [i64 1, i64 -1, i64 81985529216486895], align 8
            @mixed = private constant [4 x i32] [i32 10, i32 20, i32 30, i32 40], align 4

            define i64 @read8(i64 %i) memory(none) nounwind willreturn {
                %p = getelementptr inbounds [6 x i8], ptr @t8, i64 0, i64 %i
                %v = load i8, ptr %p, align 1
                %z = zext i8 %v to i64
                ret i64 %z
            }
            define i64 @read16(i64 %i) memory(none) nounwind willreturn {
                %p = getelementptr inbounds [4 x i16], ptr @t16, i64 0, i64 %i
                %v = load i16, ptr %p, align 2
                %z = zext i16 %v to i64
                ret i64 %z
            }
            define i64 @read32(i32 %i) memory(none) nounwind willreturn {
                %e = zext i32 %i to i64
                %p = getelementptr inbounds [4 x i32], ptr @t32, i64 0, i64 %e
                %v = load i32, ptr %p, align 4
                %z = zext i32 %v to i64
                ret i64 %z
            }
            define i64 @read32_const() memory(none) nounwind willreturn {
                %p = getelementptr inbounds [4 x i32], ptr @t32, i64 0, i64 2
                %v = load i32, ptr %p, align 4
                %z = zext i32 %v to i64
                ret i64 %z
            }
            define i64 @read64(i64 %i) memory(none) nounwind willreturn {
                %p = getelementptr inbounds [3 x i64], ptr @t64, i64 0, i64 %i
                %v = load i64, ptr %p, align 8
                ret i64 %v
            }
            define i64 @read_mixed_byte(i64 %off) memory(read) nounwind willreturn {
                %p = getelementptr i8, ptr @mixed, i64 %off
                %v = load i8, ptr %p, align 1
                %z = zext i8 %v to i64
                ret i64 %z
            }
        "#;

        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let context = Context::create();
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let plain_mod = module.clone();
            let plain = plain_mod.create_jit_execution_engine(level).unwrap();
            let (counts, added) = run_mode(&context, &mut module, 42, true);
            assert_eq!(counts.transformed, 5);
            assert_eq!(added.arrays, 5);
            assert_eq!(added.indexed_arrays, 4);

            // Verify @t32's encoded elements do NOT share a uniform XOR mask.
            let t32 = module.get_global("t32").unwrap();
            let init = t32.get_initializer().unwrap().into_array_value();
            let plain_vals = [1779033703u32, 0xbb67ae85u32, 1013904242u32, 0xa54ff53au32];
            let mut xor_diffs = std::collections::HashSet::new();
            for (idx, &orig) in plain_vals.iter().enumerate() {
                let enc = unsafe {
                    llvm_sys::core::LLVMConstIntGetZExtValue(
                        llvm_sys::core::LLVMGetAggregateElement(init.as_value_ref(), idx as u32),
                    )
                } as u32;
                xor_diffs.insert(enc ^ orig);
            }
            assert!(
                xor_diffs.len() >= 3,
                "expected distinct per-element masks, got {xor_diffs:?}"
            );

            let encoded = module.create_jit_execution_engine(level).unwrap();
            type Read64 = unsafe extern "C" fn(u64) -> u64;
            type Read32 = unsafe extern "C" fn(u32) -> u64;
            type ReadConst = unsafe extern "C" fn() -> u64;
            unsafe {
                for (name, len) in [
                    ("read8", 6u64),
                    ("read16", 4),
                    ("read64", 3),
                    ("read_mixed_byte", 16),
                ] {
                    let a = plain.get_function::<Read64>(name).unwrap();
                    let b = encoded.get_function::<Read64>(name).unwrap();
                    for i in 0..len {
                        assert_eq!(b.call(i), a.call(i), "{name}:{i}");
                    }
                }
                let a32 = plain.get_function::<Read32>("read32").unwrap();
                let b32 = encoded.get_function::<Read32>("read32").unwrap();
                for i in 0..4u32 {
                    assert_eq!(b32.call(i), a32.call(i), "read32:{i}");
                }
                let bc = encoded.get_function::<ReadConst>("read32_const").unwrap();
                assert_eq!(bc.call(), u64::from(plain_vals[2]), "read32_const");
                // LLVM 23's RuntimeDyldCOFFAArch64 extracts the scaled imm12 field of
                // `IMAGE_REL_ARM64_PAGEOFFSET_12L` without shifting by access size,
                // mis-relocating the unmodified plain `-O3` `ldr w0, [x8, #0x18]`
                // `.rdata` offset in MCJIT while Lyra's encoded load stays exact.
                if !(cfg!(all(windows, target_arch = "aarch64"))
                    && level == OptimizationLevel::Aggressive)
                {
                    let ac = plain.get_function::<ReadConst>("read32_const").unwrap();
                    assert_eq!(ac.call(), u64::from(plain_vals[2]), "read32_const plain");
                }
            }
        }
    }

    #[test]
    fn indexed_select_groups_encode_nested_and_offset_selects_and_skip_string_enc() {
        let ir = r#"
            @msg_a = private constant [12 x i8] c"ALPHA_TOKEN\00", align 1
            @msg_b = private constant [11 x i8] c"BETA_ERROR\00", align 1
            @tbl_a = private constant [4 x i32] [i32 101, i32 202, i32 303, i32 404], align 4
            @tbl_b = private constant [4 x i32] [i32 505, i32 606, i32 707, i32 808], align 4
            @tbl_c = private constant [4 x i32] [i32 909, i32 1010, i32 1111, i32 1212], align 4
            @single = private constant [5 x i32] [i32 11, i32 22, i32 33, i32 44, i32 55], align 4

            define i32 @hash_msg(i32 %seed, i32 %pick) memory(read) nounwind willreturn {
            entry:
                %c = icmp eq i32 %pick, 0
                %base = select i1 %c, ptr @msg_a, ptr @msg_b
                %first = load i8, ptr %base, align 1
                %done0 = icmp eq i8 %first, 0
                br i1 %done0, label %exit, label %loop
            loop:
                %ch = phi i8 [ %first, %entry ], [ %next_ch, %loop ]
                %idx = phi i64 [ 0, %entry ], [ %next_idx, %loop ]
                %acc = phi i32 [ %seed, %entry ], [ %acc2, %loop ]
                %z = zext i8 %ch to i32
                %acc1 = xor i32 %acc, %z
                %acc2 = mul i32 %acc1, 16777619
                %next_idx = add i64 %idx, 1
                %ptr = getelementptr inbounds i8, ptr %base, i64 %next_idx
                %next_ch = load i8, ptr %ptr, align 1
                %done = icmp eq i8 %next_ch, 0
                br i1 %done, label %exit, label %loop
            exit:
                %out = phi i32 [ %seed, %entry ], [ %acc2, %loop ]
                ret i32 %out
            }

            define i32 @read_ternary_offset(i32 %c1, i32 %c2, i64 %base_off, i64 %idx) memory(read) nounwind willreturn {
                %b1 = icmp ne i32 %c1, 0
                %b2 = icmp ne i32 %c2, 0
                %a_off = getelementptr inbounds [4 x i32], ptr @tbl_a, i64 0, i64 1
                %b_off = getelementptr inbounds [4 x i32], ptr @tbl_b, i64 0, i64 %base_off
                %inner = select i1 %b2, ptr %b_off, ptr @tbl_c
                %outer = select i1 %b1, ptr %a_off, ptr %inner
                %elem_ptr = getelementptr inbounds i32, ptr %outer, i64 %idx
                %v = load i32, ptr %elem_ptr, align 4
                ret i32 %v
            }

            define i32 @read_tbl_a_direct(i64 %idx) memory(read) nounwind willreturn {
                %p = getelementptr inbounds [4 x i32], ptr @tbl_a, i64 0, i64 %idx
                %v = load i32, ptr %p, align 4
                ret i32 %v
            }

            define i32 @read_same_global_select(i32 %flag, i64 %idx) memory(read) nounwind willreturn {
                %b = icmp ne i32 %flag, 0
                %p1 = getelementptr inbounds [5 x i32], ptr @single, i64 0, i64 1
                %p2 = getelementptr inbounds [5 x i32], ptr @single, i64 0, i64 2
                %s = select i1 %b, ptr %p1, ptr %p2
                %p = getelementptr inbounds i32, ptr %s, i64 %idx
                %v = load i32, ptr %p, align 4
                ret i32 %v
            }
        "#;

        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let context = Context::create();
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let plain_mod = module.clone();
            let plain = plain_mod.create_jit_execution_engine(level).unwrap();

            let (counts, added) = run_mode(&context, &mut module, 42, true);
            assert_eq!(counts.considered, 6);
            assert_eq!(counts.eligible, 6);
            assert_eq!(counts.transformed, 6);
            assert_eq!(counts.skipped, 0);
            assert_eq!(added.arrays, 6);
            assert_eq!(added.indexed_arrays, 6);

            for name in ["msg_a", "msg_b", "tbl_a", "tbl_b", "tbl_c", "single"] {
                let g = module.get_global(name).unwrap();
                assert!(is_encoded(g), "{name} should be marked encoded");
                assert!(g.is_constant(), "{name} must remain constant");
            }
            let ir_text = module.print_to_string().to_string();
            assert!(!ir_text.contains("ALPHA_TOKEN"));
            assert!(!ir_text.contains("BETA_ERROR"));

            // Repeated invocation is a verified idempotent no-op.
            let before_repeat = module.print_to_string().to_string();
            let (repeat_counts, repeat_added) = run_mode(&context, &mut module, 99, true);
            assert_eq!(repeat_counts.transformed, 0);
            assert_eq!(repeat_added.arrays, 0);
            assert_eq!(module.print_to_string().to_string(), before_repeat);

            // Running string encryption afterwards must skip both already-encoded strings.
            crate::obfuscator::string_encryption::apply_with_mode(
                &context,
                &mut module,
                &[],
                false,
                false,
            )
            .unwrap();
            assert!(
                module.get_global("llvm.global_ctors").is_none(),
                "no startup constructors should be emitted for array-encoded strings"
            );

            let encoded = module.create_jit_execution_engine(level).unwrap();
            type HashFn = unsafe extern "C" fn(u32, i32) -> u32;
            type TernaryFn = unsafe extern "C" fn(i32, i32, u64, u64) -> u32;
            type DirectFn = unsafe extern "C" fn(u64) -> u32;
            type SameFn = unsafe extern "C" fn(i32, u64) -> u32;
            unsafe {
                let ha = plain.get_function::<HashFn>("hash_msg").unwrap();
                let hb = encoded.get_function::<HashFn>("hash_msg").unwrap();
                for pick in [0, 1] {
                    for seed in [0u32, 0x811c_9dc5, 0xdead_beef] {
                        assert_eq!(hb.call(seed, pick), ha.call(seed, pick));
                    }
                }
                let ta = plain
                    .get_function::<TernaryFn>("read_ternary_offset")
                    .unwrap();
                let tb = encoded
                    .get_function::<TernaryFn>("read_ternary_offset")
                    .unwrap();
                for c1 in [0, 1] {
                    for c2 in [0, 1] {
                        for base_off in [0u64, 1] {
                            for idx in [0u64, 1, 2] {
                                assert_eq!(
                                    tb.call(c1, c2, base_off, idx),
                                    ta.call(c1, c2, base_off, idx),
                                    "ternary({c1},{c2},{base_off},{idx})"
                                );
                            }
                        }
                    }
                }
                let da = plain.get_function::<DirectFn>("read_tbl_a_direct").unwrap();
                let db = encoded
                    .get_function::<DirectFn>("read_tbl_a_direct")
                    .unwrap();
                for idx in 0..4u64 {
                    assert_eq!(db.call(idx), da.call(idx));
                }
                let sa = plain
                    .get_function::<SameFn>("read_same_global_select")
                    .unwrap();
                let sb = encoded
                    .get_function::<SameFn>("read_same_global_select")
                    .unwrap();
                for flag in [0, 1] {
                    for idx in 0..3u64 {
                        assert_eq!(sb.call(flag, idx), sa.call(flag, idx));
                    }
                }
            }
        }
    }

    #[test]
    fn select_groups_fail_closed_for_legacy_mode_open_arms_mismatched_widths_and_cycles() {
        let closed_ir = r#"
            @a = private constant [4 x i8] c"abcd", align 1
            @b = private constant [4 x i8] c"efgh", align 1
            define i8 @read(i1 %c, i64 %i) {
                %s = select i1 %c, ptr @a, ptr @b
                %p = getelementptr inbounds i8, ptr %s, i64 %i
                %v = load i8, ptr %p, align 1
                ret i8 %v
            }
        "#;
        // Legacy (non-indexed) mode leaves select groups untouched.
        {
            let context = Context::create();
            let mut module = targeted(&context, closed_ir);
            let before = module.print_to_string().to_string();
            let (counts, added) = run_mode(&context, &mut module, 42, false);
            assert_eq!(counts.transformed, 0);
            assert_eq!(added.arrays, 0);
            assert_eq!(module.print_to_string().to_string(), before);
        }

        let cases = [
            // Partner global escapes to an external call.
            r#"
                @a = private constant [4 x i8] c"abcd", align 1
                @b = private constant [4 x i8] c"efgh", align 1
                declare void @sink(ptr)
                define i8 @read(i1 %c) {
                    call void @sink(ptr @b)
                    %s = select i1 %c, ptr @a, ptr @b
                    %v = load i8, ptr %s, align 1
                    ret i8 %v
                }
            "#,
            // Mismatched element bit widths (i8 vs i32).
            r#"
                @a = private constant [4 x i8] c"abcd", align 1
                @b = private constant [2 x i32] [i32 1, i32 2], align 4
                define i8 @read(i1 %c) {
                    %s = select i1 %c, ptr @a, ptr @b
                    %v = load i8, ptr %s, align 1
                    ret i8 %v
                }
            "#,
            // Partner global protected with lyra.no_obfuscate.
            r#"
                @a = private constant [4 x i8] c"abcd", align 1
                @b = private constant [4 x i8] c"efgh", align 1, !lyra.no_obfuscate !0
                define i8 @read(i1 %c) {
                    %s = select i1 %c, ptr @a, ptr @b
                    %v = load i8, ptr %s, align 1
                    ret i8 %v
                }
                !0 = !{}
            "#,
            // Partner global read by an excluded (optnone) function.
            r#"
                @a = private constant [4 x i8] c"abcd", align 1
                @b = private constant [4 x i8] c"efgh", align 1
                define i8 @read(i1 %c) {
                    %s = select i1 %c, ptr @a, ptr @b
                    %v = load i8, ptr %s, align 1
                    ret i8 %v
                }
                define i8 @excluded() #0 {
                    %v = load i8, ptr @b, align 1
                    ret i8 %v
                }
                attributes #0 = { optnone noinline }
            "#,
            // Self-referential select cycle in an unreachable block.
            r#"
                @a = private constant [4 x i8] c"abcd", align 1
                define i8 @read(i1 %c) {
                entry:
                    ret i8 0
                dead:
                    %s = select i1 %c, ptr %s, ptr @a
                    %v = load i8, ptr %s, align 1
                    ret i8 %v
                }
            "#,
        ];

        for (idx, ir) in cases.iter().enumerate() {
            let context = Context::create();
            let mut module = targeted(&context, ir);
            let before = module.print_to_string().to_string();
            let (counts, added) = run_mode(&context, &mut module, 42, true);
            assert_eq!(counts.transformed, 0, "case {idx} must reject select group");
            assert_eq!(added.arrays, 0, "case {idx} must not encode any array");
            assert_eq!(
                module.print_to_string().to_string(),
                before,
                "case {idx} must leave module unchanged"
            );
        }
    }

    #[test]
    fn indexed_consumer_fusion_eliminates_plaintext_materialization_across_all_ops_and_widths() {
        let ir = r#"
            @t8  = private constant [4 x i8]  [i8 17, i8 -55, i8 127, i8 -128], align 1
            @t16 = private constant [4 x i16] [i16 4660, i16 -21555, i16 32767, i16 -32768], align 2
            @t32 = private constant [4 x i32] [i32 1779033703, i32 -1150833019, i32 1013904242, i32 -1521486534], align 4
            @t64 = private constant [4 x i64] [i64 81985529216486895, i64 -81985529216486896, i64 1, i64 -1], align 8
            @sel_a = private constant [4 x i32] [i32 10101, i32 20202, i32 30303, i32 40404], align 4
            @sel_b = private constant [4 x i32] [i32 50505, i32 60606, i32 70707, i32 80808], align 4

            define i32 @fuse_all_ops_32(i32 %x, i64 %i, i64 %j) memory(read) nounwind willreturn {
                %p0 = getelementptr inbounds [4 x i32], ptr @t32, i64 0, i64 %i
                %v0 = load i32, ptr %p0, align 4
                %a0 = xor i32 %x, %v0
                %p1 = getelementptr inbounds [4 x i32], ptr @t32, i64 0, i64 %j
                %v1 = load i32, ptr %p1, align 4
                %a1 = add nuw nsw i32 %a0, %v1
                %a2 = sub i32 %a1, %v1
                %a3 = sub i32 %v1, %a2
                %p2 = getelementptr inbounds [4 x i32], ptr @t32, i64 0, i64 %i
                %v2 = load i32, ptr %p2, align 4
                %a4 = mul i32 %a3, %v2
                %a5 = and i32 %a4, %v2
                %a6 = or i32 %a5, %v2
                ret i32 %a6
            }

            define i32 @fuse_two_loads_same_binop(i64 %i, i64 %j) memory(read) nounwind willreturn {
                %pi = getelementptr inbounds [4 x i32], ptr @t32, i64 0, i64 %i
                %pj = getelementptr inbounds [4 x i32], ptr @t32, i64 0, i64 %j
                %vi = load i32, ptr %pi, align 4
                %vj = load i32, ptr %pj, align 4
                %s = add i32 %vi, %vj
                %pi2 = getelementptr inbounds [4 x i32], ptr @t32, i64 0, i64 %i
                %pj2 = getelementptr inbounds [4 x i32], ptr @t32, i64 0, i64 %j
                %vi2 = load i32, ptr %pi2, align 4
                %vj2 = load i32, ptr %pj2, align 4
                %x = xor i32 %vi2, %vj2
                %r = xor i32 %s, %x
                ret i32 %r
            }

            define i64 @fuse_widths(i64 %x, i64 %i) memory(read) nounwind willreturn {
                %p8 = getelementptr inbounds [4 x i8], ptr @t8, i64 0, i64 %i
                %v8 = load i8, ptr %p8, align 1
                %x8 = trunc i64 %x to i8
                %r8 = add i8 %x8, %v8
                %p16 = getelementptr inbounds [4 x i16], ptr @t16, i64 0, i64 %i
                %v16 = load i16, ptr %p16, align 2
                %x16 = trunc i64 %x to i16
                %r16 = sub i16 %v16, %x16
                %p64 = getelementptr inbounds [4 x i64], ptr @t64, i64 0, i64 %i
                %v64 = load i64, ptr %p64, align 8
                %r64 = mul i64 %x, %v64
                %z8 = zext i8 %r8 to i64
                %z16 = zext i16 %r16 to i64
                %t = xor i64 %r64, %z8
                %out = add i64 %t, %z16
                ret i64 %out
            }

            define i32 @fuse_select_group(i32 %pick, i32 %x, i64 %i) memory(read) nounwind willreturn {
                %c = icmp eq i32 %pick, 0
                %base = select i1 %c, ptr @sel_a, ptr @sel_b
                %p = getelementptr inbounds i32, ptr %base, i64 %i
                %v = load i32, ptr %p, align 4
                %r = add i32 %x, %v
                ret i32 %r
            }
        "#;

        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let context = Context::create();
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let plain_mod = module.clone();
            let plain = plain_mod.create_jit_execution_engine(level).unwrap();
            let (counts, added) = run_mode(&context, &mut module, 42, true);
            assert_eq!(counts.transformed, 6);
            assert_eq!(added.indexed_arrays, 6);

            let text = module.print_to_string().to_string();
            // Consumer-coupled functions should fuse directly via Goubin B2A / split XOR
            // without materializing standalone `array.decode` in fuse_all_ops_32,
            // fuse_widths, or fuse_select_group.
            assert!(
                text.contains("array.b2a.shl"),
                "expected zero-A2B masked B2A fusion:\n{text}"
            );
            assert!(
                text.contains("array.b2a.a"),
                "expected masked B2A subtraction output:\n{text}"
            );
            assert!(
                text.contains("array.fuse.x1"),
                "expected split XOR fusion:\n{text}"
            );
            let fuse_all_section = text
                .split("define i32 @fuse_all_ops_32")
                .nth(1)
                .unwrap()
                .split("\n}\n")
                .next()
                .unwrap();
            assert!(
                !fuse_all_section.contains("array.decode"),
                "plaintext array.decode must not materialize in fuse_all_ops_32:\n{fuse_all_section}"
            );

            let encoded = module.create_jit_execution_engine(level).unwrap();
            unsafe {
                type F32 = unsafe extern "C" fn(u32, u64, u64) -> u32;
                type F2 = unsafe extern "C" fn(u64, u64) -> u32;
                type F64 = unsafe extern "C" fn(u64, u64) -> u64;
                type FSel = unsafe extern "C" fn(u32, u32, u64) -> u32;
                let a32 = plain.get_function::<F32>("fuse_all_ops_32").unwrap();
                let b32 = encoded.get_function::<F32>("fuse_all_ops_32").unwrap();
                for &x in &[0u32, 1, 0x1234_5678, u32::MAX] {
                    for i in 0..4u64 {
                        for j in 0..4u64 {
                            assert_eq!(b32.call(x, i, j), a32.call(x, i, j));
                        }
                    }
                }
                let a2 = plain
                    .get_function::<F2>("fuse_two_loads_same_binop")
                    .unwrap();
                let b2 = encoded
                    .get_function::<F2>("fuse_two_loads_same_binop")
                    .unwrap();
                for i in 0..4u64 {
                    for j in 0..4u64 {
                        assert_eq!(b2.call(i, j), a2.call(i, j));
                    }
                }
                let a64 = plain.get_function::<F64>("fuse_widths").unwrap();
                let b64 = encoded.get_function::<F64>("fuse_widths").unwrap();
                for &x in &[0u64, 1, 0xdead_beef_cafe_babe, u64::MAX] {
                    for i in 0..4u64 {
                        assert_eq!(b64.call(x, i), a64.call(x, i));
                    }
                }
                let asel = plain.get_function::<FSel>("fuse_select_group").unwrap();
                let bsel = encoded.get_function::<FSel>("fuse_select_group").unwrap();
                for pick in [0u32, 1] {
                    for &x in &[0u32, 0x55aa_ff00, u32::MAX] {
                        for i in 0..4u64 {
                            assert_eq!(bsel.call(pick, x, i), asel.call(pick, x, i));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn indexed_cross_block_switch_fusion_and_inner_loop_guard() {
        let ir = r#"
            @tbl_sw = internal unnamed_addr constant [4 x i32] [i32 1779033703, i32 -1150833019, i32 1013904242, i32 -1521486534], align 4
            @tbl_hoist = internal unnamed_addr constant [4 x i32] [i32 1359893119, i32 -1694144372, i32 528734635, i32 1541459225], align 4

            define i32 @cross_block_switch(i32 %x, i64 %idx, i32 %mode) nounwind {
            entry:
                %i = and i64 %idx, 3
                %p = getelementptr inbounds [4 x i32], ptr @tbl_sw, i64 0, i64 %i
                %v = load i32, ptr %p, align 4
                switch i32 %mode, label %c3 [
                    i32 0, label %c0
                    i32 1, label %c1
                    i32 2, label %c2
                ]
            c0:
                %r0 = add i32 %x, %v
                ret i32 %r0
            c1:
                %r1 = xor i32 %x, %v
                ret i32 %r1
            c2:
                %r2 = sub i32 %x, %v
                ret i32 %r2
            c3:
                %r3 = mul i32 %x, %v
                ret i32 %r3
            }

            define i32 @hoisted_loop_load(i32 %x, i64 %idx, i32 %n) nounwind {
            entry:
                %i = and i64 %idx, 3
                %p = getelementptr inbounds [4 x i32], ptr @tbl_hoist, i64 0, i64 %i
                %v = load i32, ptr %p, align 4
                br label %loop
            loop:
                %cnt = phi i32 [ 0, %entry ], [ %next, %loop ]
                %acc = phi i32 [ %x, %entry ], [ %upd, %loop ]
                %upd = add i32 %acc, %v
                %next = add i32 %cnt, 1
                %done = icmp uge i32 %next, %n
                br i1 %done, label %exit, label %loop
            exit:
                ret i32 %upd
            }
        "#;

        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let context = Context::create();
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let plain_mod = module.clone();
            let plain = plain_mod.create_jit_execution_engine(level).unwrap();
            let (counts, added) = run_mode(&context, &mut module, 42, true);
            assert_eq!(counts.transformed, 2);
            assert_eq!(added.indexed_arrays, 2);

            let text = module.print_to_string().to_string();
            let sw_body = text
                .split("define i32 @cross_block_switch")
                .nth(1)
                .unwrap()
                .split("\n}\n")
                .next()
                .unwrap();
            assert!(
                !sw_body.contains("array.decode"),
                "dominated cross-block switch consumers must fuse without plaintext array.decode:\n{sw_body}"
            );
            assert!(sw_body.contains("array.b2a.shl"));
            assert!(sw_body.contains("array.fuse.x1"));

            let loop_body = text
                .split("define i32 @hoisted_loop_load")
                .nth(1)
                .unwrap()
                .split("\n}\n")
                .next()
                .unwrap();
            assert!(
                !loop_body.contains("array.b2a.shl")
                    && loop_body.contains("xor i32 %array.s0, %array.ks.xm1"),
                "hoisted load outside inner loop must NOT sink fusion into inner loop:\n{loop_body}"
            );

            let encoded = module.create_jit_execution_engine(level).unwrap();
            unsafe {
                type FSw = unsafe extern "C" fn(u32, u64, u32) -> u32;
                let asw = plain.get_function::<FSw>("cross_block_switch").unwrap();
                let bsw = encoded.get_function::<FSw>("cross_block_switch").unwrap();
                let alp = plain.get_function::<FSw>("hoisted_loop_load").unwrap();
                let blp = encoded.get_function::<FSw>("hoisted_loop_load").unwrap();
                for &x in &[0u32, 1, 0xdead_beef, u32::MAX] {
                    for idx in 0..4u64 {
                        for mode in 0..4u32 {
                            assert_eq!(bsw.call(x, idx, mode), asw.call(x, idx, mode));
                        }
                        assert_eq!(blp.call(x, idx, 5), alp.call(x, idx, 5));
                    }
                }
            }
        }
    }

    #[test]
    fn indexed_permutation_3share_phi_icmp_and_wrapper_fusion_execute_and_blind_keys() {
        let ir = r#"
declare i32 @llvm.fshl.i32(i32, i32, i32)

@ktbl = internal constant [16 x i32] [
  i32 1779033703, i32 -1150833019, i32 1013904242, i32 -1521486534,
  i32 1359893119, i32 -1694144372, i32 528734635, i32 1541459225,
  i32 -876896931, i32 1654270250, i32 -1856437926, i32 355462360,
  i32 1731405415, i32 -1900787065, i32 -619958771, i32 1203062813
], align 4
@prime_tbl = internal constant [13 x i32] [
  i32 11, i32 29, i32 47, i32 71, i32 101, i32 137, i32 173,
  i32 211, i32 251, i32 293, i32 347, i32 401, i32 461
], align 4
@tok_short = internal constant [11 x i8] c"SHORT_OK_1\00", align 1
@tok_long  = internal constant [15 x i8] c"LONGER_TOK_99!\00", align 1

define i32 @wrap_pow2(i32 %x, i64 %i) {
entry:
  %idx = and i64 %i, 15
  %p = getelementptr inbounds [16 x i32], ptr @ktbl, i64 0, i64 %idx
  %v = load i32, ptr %p, align 4
  %rot = call i32 @llvm.fshl.i32(i32 %v, i32 %v, i32 13)
  %a = add i32 %rot, %x
  %sh = lshr i32 %v, 5
  %b = xor i32 %a, %sh
  %tr = trunc i32 %v to i16
  %tx = xor i16 %tr, 21845
  %tz = zext i16 %tx to i32
  %res = add i32 %b, %tz
  ret i32 %res
}

define i32 @non_pow2_reader(i32 %x, i64 %i) {
entry:
  %idx = urem i64 %i, 13
  %p = getelementptr inbounds [13 x i32], ptr @prime_tbl, i64 0, i64 %idx
  %v = load i32, ptr %p, align 4
  %eq = icmp eq i32 %v, 101
  %s = select i1 %eq, i32 999, i32 0
  %m = xor i32 %x, %v
  %r = add i32 %m, %s
  ret i32 %r
}

define i32 @select_phi_token(i32 %seed, i32 %pick) {
entry:
  %c = icmp eq i32 %pick, 0
  %base = select i1 %c, ptr @tok_short, ptr @tok_long
  %h0 = xor i32 %seed, -2128831035
  %ch0 = load i8, ptr %base, align 1
  %z0 = icmp eq i8 %ch0, 0
  br i1 %z0, label %done, label %loop

loop:
  %ch = phi i8 [ %ch0, %entry ], [ %chn, %loop ]
  %idx = phi i64 [ 0, %entry ], [ %next, %loop ]
  %h = phi i32 [ %h0, %entry ], [ %hn, %loop ]
  %ext = zext i8 %ch to i32
  %x = xor i32 %h, %ext
  %hn = mul i32 %x, 16777619
  %next = add i64 %idx, 1
  %gep = getelementptr inbounds i8, ptr %base, i64 %next
  %chn = load i8, ptr %gep, align 1
  %zn = icmp eq i8 %chn, 0
  br i1 %zn, label %done, label %loop

done:
  %out = phi i32 [ %h0, %entry ], [ %hn, %loop ]
  ret i32 %out
}
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain = plain_mod
            .create_jit_execution_engine(OptimizationLevel::None)
            .unwrap();

        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let (_, added) = run_mode(&context, &mut module, 42, true);
            assert_eq!(added.arrays, 4);
            let text = module.print_to_string().to_string();
            assert!(
                !text.contains("array.decode"),
                "all consumers (wrappers, icmp, closed phi, select group) must fuse without plaintext array.decode:\n{text}"
            );
            assert!(text.contains("array.p.idx"));
            assert!(text.contains("array.key.k0"));
            assert!(text.contains("array.s0"));
            assert!(text.contains("array.ks.xm2"));
            assert!(text.contains("array.rot.u"));
            assert!(text.contains("array.phi.s0"));
            assert!(text.contains("array.cmp.ml"));
            assert!(text.contains("array.fuse2."));
            assert!(!text.contains("SHORT_OK_1"));
            assert!(!text.contains("LONGER_TOK_99!"));

            let encoded = module.create_jit_execution_engine(level).unwrap();
            unsafe {
                type FPow = unsafe extern "C" fn(u32, u64) -> u32;
                type FTok = unsafe extern "C" fn(u32, u32) -> u32;
                let aw = plain.get_function::<FPow>("wrap_pow2").unwrap();
                let bw = encoded.get_function::<FPow>("wrap_pow2").unwrap();
                let an = plain.get_function::<FPow>("non_pow2_reader").unwrap();
                let bn = encoded.get_function::<FPow>("non_pow2_reader").unwrap();
                let at = plain.get_function::<FTok>("select_phi_token").unwrap();
                let bt = encoded.get_function::<FTok>("select_phi_token").unwrap();
                for &x in &[0u32, 1, 0x1357_9bdf, u32::MAX] {
                    for i in 0..16u64 {
                        assert_eq!(bw.call(x, i), aw.call(x, i));
                        assert_eq!(bn.call(x, i), an.call(x, i));
                    }
                    for pick in [0u32, 1, 2] {
                        assert_eq!(bt.call(x, pick), at.call(x, pick));
                    }
                }
            }
        }
    }

    #[test]
    fn indexed_tier17_in_memory_constants_lower_on_x86_64() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        use inkwell::values::BasicValueEnum;

        util::init_llvm_test_targets();
        let ir = r#"
declare i32 @llvm.fshl.i32(i32, i32, i32)

@t8 = internal constant [10 x i8] c"012345678\00", align 1
@t8b = internal constant [13 x i8] c"ABCDEFGHIJKL\00", align 1
@t16 = internal constant [8 x i16] [i16 11, i16 22, i16 33, i16 44, i16 55, i16 66, i16 77, i16 88], align 2
@t32 = internal constant [16 x i32] [i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7, i32 8, i32 9, i32 10, i32 11, i32 12, i32 13, i32 14, i32 15, i32 16], align 4

define i32 @mixed_widths(i32 %x, i64 %i, i1 %sel) {
entry:
  %b = select i1 %sel, ptr @t8, ptr @t8b
  %c = load i8, ptr %b, align 1
  %eq8 = icmp eq i8 %c, 48
  %e8 = zext i8 %c to i32
  %m8 = xor i32 %x, %e8
  %m8p = mul i32 %m8, 16777619
  %i16 = and i64 %i, 7
  %p16 = getelementptr inbounds [8 x i16], ptr @t16, i64 0, i64 %i16
  %v16 = load i16, ptr %p16, align 2
  %eq16 = icmp ne i16 %v16, 44
  %e16 = zext i16 %v16 to i32
  %i32 = and i64 %i, 15
  %p32 = getelementptr inbounds [16 x i32], ptr @t32, i64 0, i64 %i32
  %v32 = load i32, ptr %p32, align 4
  %rot = call i32 @llvm.fshl.i32(i32 %v32, i32 %v32, i32 9)
  %s0 = add i32 %m8p, %e16
  %s1 = add i32 %s0, %rot
  %b0 = select i1 %eq8, i32 1, i32 0
  %b1 = select i1 %eq16, i32 2, i32 0
  %s2 = xor i32 %s1, %b0
  %out = xor i32 %s2, %b1
  ret i32 %out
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
                module.set_triple(&triple);
                module.set_data_layout(&layout);
                let (_, added) = run_mode(&context, &mut module, seed, true);
                assert_eq!(added.arrays, 4);
                assert!(module.verify().is_ok());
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
    fn byte_backed_rust_table_uses_permuted_three_share_indexed_encoding() {
        // Mirrors rustc's lowering of `static TBL: [u32; 4] = [0x11223344, 0x55667788, 0x99aabbcc, 0xddeeff00]`:
        // constant `[16 x i8]` accessed via `getelementptr [4 x i8]` + `load i32`.
        let ir = r#"
            @rust_tbl = internal unnamed_addr constant [16 x i8] c"\44\33\22\11\88\77\66\55\cc\bb\aa\99\00\ff\ee\dd", align 4

            define i32 @lookup_and_xor(i64 %idx, i32 %salt) memory(read) nounwind willreturn {
            entry:
                %m = and i64 %idx, 3
                %p = getelementptr inbounds [4 x i8], ptr @rust_tbl, i64 %m
                %v = load i32, ptr %p, align 4
                %out = xor i32 %v, %salt
                ret i32 %out
            }
        "#;
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let context = Context::create();
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let plain_mod = module.clone();
            let plain = plain_mod.create_jit_execution_engine(level).unwrap();

            let (counts, added) = run_mode(&context, &mut module, 42, true);
            assert_eq!(counts.transformed, 1);
            assert_eq!(added.indexed_arrays, 1);
            let ir_text = module.print_to_string().to_string();
            assert!(
                !ir_text.contains("array.decode"),
                "expected xor consumer fusion without array.decode fallback: {ir_text}"
            );
            assert!(
                ir_text.contains("array.p.ptr"),
                "expected physical permutation on byte-backed Rust table"
            );

            let encoded = module.create_jit_execution_engine(level).unwrap();
            unsafe {
                type LookupFn = unsafe extern "C" fn(u64, u32) -> u32;
                let ref_fn = plain.get_function::<LookupFn>("lookup_and_xor").unwrap();
                let obf_fn = encoded.get_function::<LookupFn>("lookup_and_xor").unwrap();
                for idx in 0u64..8u64 {
                    for salt in [0u32, 0x1234_5678, 0xffff_ffff] {
                        assert_eq!(obf_fn.call(idx, salt), ref_fn.call(idx, salt));
                    }
                }
            }
        }
    }

    #[test]
    fn array_encode_keys_carry_marker_and_preserve_constant_blinding_budget() {
        let ir = r#"
            @tbl = internal constant [8 x i32] [
                i32 1001, i32 2002, i32 3003, i32 4004,
                i32 5005, i32 6006, i32 7007, i32 8008
            ], align 4

            define i32 @mix_tbl(i64 %i, i32 %x) {
                %m = and i64 %i, 7
                %p = getelementptr inbounds [8 x i32], ptr @tbl, i64 0, i64 %m
                %v = load i32, ptr %p, align 4
                %a = xor i32 %v, 1662111840
                %b = xor i32 %a, %x
                %c = add i32 %b, -2059682297
                %d = mul i32 %c, 531190675
                %e = xor i32 %d, 1383002635
                ret i32 %e
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);

        let (counts, added) = run_mode(&context, &mut module, 42, true);
        assert_eq!(counts.transformed, 1);
        assert_eq!(added.indexed_arrays, 1);

        let marker = context.get_kind_id(MARKER);
        let func = module.get_function("mix_tbl").unwrap();
        let mut key_insts = 0usize;
        for bb in func.get_basic_block_iter() {
            for inst in bb.get_instructions() {
                let name = inst.get_name().and_then(|n| n.to_str().ok()).unwrap_or("");
                if name.starts_with("array.key.") || name.starts_with("array.perm.") {
                    key_insts += 1;
                    assert!(
                        inst.get_metadata(marker).is_some(),
                        "expected {MARKER} metadata on {name}"
                    );
                }
            }
        }
        assert!(key_insts >= 5, "expected hoisted array key instructions");

        super::super::constant_blinding::apply(&context, &mut module).unwrap();
        let ir_text = module.print_to_string().to_string();
        for lit in ["1662111840", "-2059682297", "531190675", "1383002635"] {
            assert!(
                !ir_text.contains(lit),
                "source high-entropy constant {lit} should not be starved by array keys:\n{ir_text}"
            );
        }
    }

    #[test]
    fn indexed_rolling_keys_and_pow2_perm_masks_hide_upper_bits_and_execute_exactly() {
        let ir = r#"
            @tbl_a = internal constant [16 x i32] [
                i32 11, i32 22, i32 33, i32 44, i32 55, i32 66, i32 77, i32 88,
                i32 99, i32 110, i32 121, i32 132, i32 143, i32 154, i32 165, i32 176
            ], align 4
            @tbl_b = internal constant [16 x i32] [
                i32 101, i32 202, i32 303, i32 404, i32 505, i32 606, i32 707, i32 808,
                i32 909, i32 1010, i32 1111, i32 1212, i32 1313, i32 1414, i32 1515, i32 1616
            ], align 4
            @tbl_solo = internal constant [16 x i32] [
                i32 314, i32 159, i32 265, i32 358, i32 979, i32 323, i32 846, i32 264,
                i32 338, i32 327, i32 950, i32 288, i32 419, i32 716, i32 939, i32 937
            ], align 4

            define i32 @read_solo(i64 %i) {
                %m = and i64 %i, 15
                %p = getelementptr inbounds [16 x i32], ptr @tbl_solo, i64 0, i64 %m
                %v = load i32, ptr %p, align 4
                ret i32 %v
            }

            define i32 @read_sel(i1 %cond, i64 %i) {
                %m = and i64 %i, 15
                %base = select i1 %cond, ptr @tbl_a, ptr @tbl_b
                %p = getelementptr inbounds i32, ptr %base, i64 %m
                %v = load i32, ptr %p, align 4
                ret i32 %v
            }
        "#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf_mod = parse(&context, ir);
        util::set_native_test_target(&obf_mod);
        let (counts, added) = run_mode(&context, &mut obf_mod, 42, true);
        assert_eq!(counts.transformed, 3);
        assert_eq!(added.indexed_arrays, 3);
        assert!(obf_mod.verify().is_ok());

        let solo_ir = obf_mod
            .get_function("read_solo")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            solo_ir.contains("array.key.rm") && solo_ir.contains("array.key.rx"),
            "expected nonlinear rolling key state in hoisted array key derivation:\n{solo_ir}"
        );
        // Extract 64-bit immediates from array.perm.{x,m,a} and verify upper 60 bits are distinct.
        let mut perm_imms: Vec<u64> = Vec::new();
        for line in solo_ir.lines() {
            if line.contains("%array.perm.x =")
                || line.contains("%array.perm.m =")
                || line.contains("%array.perm.a =")
            {
                let rhs = line.split(',').nth(1).unwrap().trim();
                let tok = rhs.split_whitespace().next().unwrap();
                let val: i64 = tok.parse().unwrap();
                perm_imms.push(val as u64);
            }
        }
        assert_eq!(
            perm_imms.len(),
            3,
            "expected 3 pow2 permutation masks:\n{solo_ir}"
        );
        assert_ne!(
            perm_imms[0] & !0xfu64,
            perm_imms[1] & !0xfu64,
            "upper 60 bits of perm.x and perm.m must not match"
        );
        assert_ne!(
            perm_imms[1] & !0xfu64,
            perm_imms[2] & !0xfu64,
            "upper 60 bits of perm.m and perm.a must not match"
        );
        assert_ne!(
            perm_imms[0] & !0xfu64,
            perm_imms[2] & !0xfu64,
            "upper 60 bits of perm.x and perm.a must not match"
        );

        let obf_engine = obf_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type SoloFn = unsafe extern "C" fn(u64) -> i32;
            type SelFn = unsafe extern "C" fn(bool, u64) -> i32;
            let ref_solo = plain_engine.get_function::<SoloFn>("read_solo").unwrap();
            let obf_solo = obf_engine.get_function::<SoloFn>("read_solo").unwrap();
            let ref_sel = plain_engine.get_function::<SelFn>("read_sel").unwrap();
            let obf_sel = obf_engine.get_function::<SelFn>("read_sel").unwrap();
            for i in 0..32u64 {
                assert_eq!(obf_solo.call(i), ref_solo.call(i));
                assert_eq!(obf_sel.call(true, i), ref_sel.call(true, i));
                assert_eq!(obf_sel.call(false, i), ref_sel.call(false, i));
            }
        }
    }

    #[test]
    fn tier23_barriered_two_stage_xor_rotate_add_fusion_executes_exactly() {
        let ir = r#"
            @ktbl = internal constant [16 x i32] [
                i32 195935983, i32 -1412567295, i32 823415789, i32 -1982341213,
                i32 1193046511, i32 -876543211, i32 456789123, i32 1662111840,
                i32 -234567891, i32 987654321, i32 -1543219877, i32 678912345,
                i32 -1111111111, i32 222222223, i32 -555555559, i32 777777773
            ], align 4

            declare i32 @llvm.fshl.i32(i32, i32, i32)

            define i32 @bridged_ops(i64 %i, i32 %a, i32 %b) {
                %m0 = and i64 %i, 15
                %p0 = getelementptr inbounds [16 x i32], ptr @ktbl, i64 0, i64 %m0
                %k0 = load i32, ptr %p0, align 4
                %x0 = xor i32 %k0, %a
                %r0 = call i32 @llvm.fshl.i32(i32 %x0, i32 %x0, i32 9)
                %s0 = add i32 %r0, %b

                %m1 = xor i64 %m0, 3
                %p1 = getelementptr inbounds [16 x i32], ptr @ktbl, i64 0, i64 %m1
                %k1 = load i32, ptr %p1, align 4
                %x1 = xor i32 %k1, %s0
                %r1 = shl i32 %x1, 5
                %s1 = sub i32 %b, %r1

                %m2 = xor i64 %m0, 7
                %p2 = getelementptr inbounds [16 x i32], ptr @ktbl, i64 0, i64 %m2
                %k2 = load i32, ptr %p2, align 4
                %x2 = xor i32 %k2, %s1
                %r2 = lshr i32 %x2, 3
                %s2 = mul i32 %r2, %a
                ret i32 %s2
            }
        "#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_mod = parse(&context, ir);
            util::set_native_test_target(&obf_mod);
            let (counts, added) = run_mode(&context, &mut obf_mod, 42, true);
            assert_eq!(counts.transformed, 1);
            assert_eq!(added.indexed_arrays, 1);
            assert!(obf_mod.verify().is_ok());

            let fn_ir = obf_mod
                .get_function("bridged_ops")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                fn_ir.contains("array.fuse2.r0")
                    && fn_ir.contains("array.fuse2.s0")
                    && fn_ir.contains("array.fuse.x1b")
                    && fn_ir.contains("array.b2a.ub")
                    && fn_ir.contains("array.fuse2.add1b")
                    && fn_ir.contains("array.fuse2.sub1b")
                    && fn_ir.contains("array.fuse2.mul1b"),
                "expected barriered bridged 2-stage fusion in bridged_ops:\n{fn_ir}"
            );
            assert!(
                !fn_ir.contains("array.decode"),
                "bridged_ops should not fall back to plain decode:\n{fn_ir}"
            );

            let obf_engine = obf_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(u64, u32, u32) -> u32;
                let ref_fn = plain_engine.get_function::<FnTy>("bridged_ops").unwrap();
                let obf_fn = obf_engine.get_function::<FnTy>("bridged_ops").unwrap();
                for i in 0..16u64 {
                    for &(a, b) in &[
                        (0u32, 0u32),
                        (1, u32::MAX),
                        (0x1357_9bdf, 0x2468_ace0),
                        (0xdead_beef, 0xcafe_babe),
                    ] {
                        assert_eq!(obf_fn.call(i, a, b), ref_fn.call(i, a, b));
                    }
                }
            }
        }
    }

    #[test]
    fn tier30_padding_free_struct_arrays_and_padded_rejections() {
        let ir = r#"
            %pair8 = type { i8, i8 }
            %pair32 = type { i32, i32 }
            %packed5 = type <{ i32, i8 }>
            %padded = type { i8, i32 }
            %tailpad = type { i32, i8 }
            %hasptr = type { ptr, i64 }

            @s_pairs = internal constant [4 x %pair8] [
                %pair8 { i8 1, i8 11 },
                %pair8 { i8 2, i8 22 },
                %pair8 { i8 3, i8 33 },
                %pair8 { i8 4, i8 44 }
            ], align 2
            @s_words = private constant [2 x %pair32] [
                %pair32 { i32 305419896, i32 -1985229329 },
                %pair32 { i32 287454020, i32 1432778632 }
            ], align 4
            @s_packed = private constant [2 x %packed5] [
                %packed5 <{ i32 1144201745, i8 90 }>,
                %packed5 <{ i32 -1412567295, i8 -91 }>
            ], align 1
            @s_padded = private constant [2 x %padded] [
                %padded { i8 1, i32 2 },
                %padded { i8 3, i32 4 }
            ], align 4
            @s_tailpad = private constant [2 x %tailpad] [
                %tailpad { i32 5, i8 6 },
                %tailpad { i32 7, i8 8 }
            ], align 4
            @s_hasptr = private constant [1 x %hasptr] [
                %hasptr { ptr @s_pairs, i64 8 }
            ], align 8

            define i32 @read_pairs(i64 %idx) {
                %m = and i64 %idx, 3
                %p0 = getelementptr inbounds [4 x %pair8], ptr @s_pairs, i64 0, i64 %m, i32 0
                %p1 = getelementptr inbounds [4 x %pair8], ptr @s_pairs, i64 0, i64 %m, i32 1
                %a = load i8, ptr %p0, align 1
                %b = load i8, ptr %p1, align 1
                %az = zext i8 %a to i32
                %bz = zext i8 %b to i32
                %sh = shl i32 %bz, 8
                %out = or i32 %az, %sh
                ret i32 %out
            }

            define i32 @read_words(i64 %idx) {
                %m = and i64 %idx, 1
                %p0 = getelementptr inbounds [2 x %pair32], ptr @s_words, i64 0, i64 %m, i32 0
                %p1 = getelementptr inbounds [2 x %pair32], ptr @s_words, i64 0, i64 %m, i32 1
                %a = load i32, ptr %p0, align 4
                %b = load i32, ptr %p1, align 4
                %out = xor i32 %a, %b
                ret i32 %out
            }

            define i32 @read_packed(i64 %idx) {
                %m = and i64 %idx, 1
                %p0 = getelementptr inbounds [2 x %packed5], ptr @s_packed, i64 0, i64 %m, i32 0
                %p1 = getelementptr inbounds [2 x %packed5], ptr @s_packed, i64 0, i64 %m, i32 1
                %a = load i32, ptr %p0, align 1
                %b = load i8, ptr %p1, align 1
                %bz = zext i8 %b to i32
                %out = add i32 %a, %bz
                ret i32 %out
            }

            define i32 @read_padded(i64 %idx) {
                %m = and i64 %idx, 1
                %p = getelementptr inbounds [2 x %padded], ptr @s_padded, i64 0, i64 %m, i32 1
                %v = load i32, ptr %p, align 4
                ret i32 %v
            }

            define i32 @read_tailpad(i64 %idx) {
                %m = and i64 %idx, 1
                %p = getelementptr inbounds [2 x %tailpad], ptr @s_tailpad, i64 0, i64 %m, i32 0
                %v = load i32, ptr %p, align 4
                ret i32 %v
            }

            define i64 @read_hasptr() {
                %p = getelementptr inbounds [1 x %hasptr], ptr @s_hasptr, i64 0, i64 0, i32 1
                %v = load i64, ptr %p, align 8
                ret i64 %v
            }
        "#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for indexed in [false, true] {
            let mut obf_mod = parse(&context, ir);
            util::set_native_test_target(&obf_mod);
            let padded_before = obf_mod.get_global("s_padded").unwrap().print_to_string();
            let tailpad_before = obf_mod.get_global("s_tailpad").unwrap().print_to_string();
            let hasptr_before = obf_mod.get_global("s_hasptr").unwrap().print_to_string();

            let (counts, added) = run_mode(&context, &mut obf_mod, 42, indexed);
            // @s_pairs is referenced by @s_hasptr (unsupported global pointer escape),
            // so only @s_words and @s_packed are encoded; padded/tailpad/hasptr stay untouched!
            assert_eq!(counts.transformed, 2, "indexed={indexed}");
            assert_eq!(added.arrays, 2, "indexed={indexed}");
            assert!(is_encoded(obf_mod.get_global("s_words").unwrap()));
            assert!(is_encoded(obf_mod.get_global("s_packed").unwrap()));
            assert!(!is_encoded(obf_mod.get_global("s_pairs").unwrap()));
            assert_eq!(
                obf_mod.get_global("s_padded").unwrap().print_to_string(),
                padded_before
            );
            assert_eq!(
                obf_mod.get_global("s_tailpad").unwrap().print_to_string(),
                tailpad_before
            );
            assert_eq!(
                obf_mod.get_global("s_hasptr").unwrap().print_to_string(),
                hasptr_before
            );

            let obf_engine = obf_mod
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type ReadFn = unsafe extern "C" fn(u64) -> i32;
                for name in ["read_pairs", "read_words", "read_packed"] {
                    let ref_fn = plain_engine.get_function::<ReadFn>(name).unwrap();
                    let obf_fn = obf_engine.get_function::<ReadFn>(name).unwrap();
                    for i in 0..4u64 {
                        assert_eq!(obf_fn.call(i), ref_fn.call(i), "{name}:{i}");
                    }
                }
            }
        }

        // Also verify standalone padding-free [4 x { i8, i8 }] encodes cleanly when non-escaping.
        let solo_ir = r#"
            %pair8 = type { i8, i8 }
            @solo_pairs = internal constant [4 x %pair8] [
                %pair8 { i8 10, i8 20 },
                %pair8 { i8 30, i8 40 },
                %pair8 { i8 50, i8 60 },
                %pair8 { i8 70, i8 80 }
            ], align 2
            define i32 @read_solo_pairs(i64 %idx) {
                %m = and i64 %idx, 3
                %p0 = getelementptr inbounds [4 x %pair8], ptr @solo_pairs, i64 0, i64 %m, i32 0
                %p1 = getelementptr inbounds [4 x %pair8], ptr @solo_pairs, i64 0, i64 %m, i32 1
                %a = load i8, ptr %p0, align 1
                %b = load i8, ptr %p1, align 1
                %az = zext i8 %a to i32
                %bz = zext i8 %b to i32
                %sum = add i32 %az, %bz
                ret i32 %sum
            }
        "#;
        let mut solo_mod = parse(&context, solo_ir);
        util::set_native_test_target(&solo_mod);
        let (counts, _) = run_mode(&context, &mut solo_mod, 7, true);
        assert_eq!(counts.transformed, 1);
        assert!(is_encoded(solo_mod.get_global("solo_pairs").unwrap()));
        let solo_engine = solo_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type ReadFn = unsafe extern "C" fn(u64) -> i32;
            let f = solo_engine
                .get_function::<ReadFn>("read_solo_pairs")
                .unwrap();
            assert_eq!(f.call(0), 30);
            assert_eq!(f.call(1), 70);
            assert_eq!(f.call(2), 110);
            assert_eq!(f.call(3), 150);
        }
    }

    #[test]
    fn tier30_eh_functions_encode_arrays_and_lower_itanium_and_msvc_seh() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        util::init_llvm_test_targets();

        // 1) Itanium EH (landingpad + invoke + memcpy + indexed load)
        let itanium_ir = r#"
            target triple = "x86_64-unknown-linux-gnu"
            target datalayout = "e-p:64:64-i64:64-n8:16:32:64-S128"

            @eh_tbl = private constant [4 x i32] [i32 111, i32 222, i32 333, i32 444], align 4
            @eh_str = private constant [8 x i8] c"RAII_OK\00", align 1
            @linkonce_tbl = private constant [4 x i32] [i32 1, i32 2, i32 3, i32 4], align 4

            declare i32 @__gxx_personality_v0(...)
            declare void @may_throw()
            declare void @llvm.memcpy.p0.p0.i64(ptr noalias writeonly, ptr noalias readonly, i64, i1 immarg)

            define i32 @eh_reader(i64 %idx, ptr noundef %out) personality ptr @__gxx_personality_v0 {
            entry:
                %m = and i64 %idx, 3
                %p = getelementptr inbounds [4 x i32], ptr @eh_tbl, i64 0, i64 %m
                %v = load i32, ptr %p, align 4
                call void @llvm.memcpy.p0.p0.i64(ptr align 1 %out, ptr align 1 @eh_str, i64 8, i1 false)
                invoke void @may_throw() to label %cont unwind label %lpad
            cont:
                %r = xor i32 %v, 19
                ret i32 %r
            lpad:
                %lp = landingpad { ptr, i32 } catch ptr null
                %v2 = load i32, ptr @eh_tbl, align 4
                %r2 = add i32 %v2, 5
                ret i32 %r2
            }

            define linkonce_odr i32 @odr_reader(i64 %idx) {
                %m = and i64 %idx, 3
                %p = getelementptr inbounds [4 x i32], ptr @linkonce_tbl, i64 0, i64 %m
                %v = load i32, ptr %p, align 4
                ret i32 %v
            }
        "#;
        let context = Context::create();
        for indexed in [false, true] {
            let mut module = parse(&context, itanium_ir);
            let odr_before = module.get_global("linkonce_tbl").unwrap().print_to_string();
            let (counts, _) = run_mode(&context, &mut module, 42, indexed);
            assert_eq!(counts.transformed, 2, "indexed={indexed}");
            assert!(is_encoded(module.get_global("eh_tbl").unwrap()));
            assert!(is_encoded(module.get_global("eh_str").unwrap()));
            // linkonce_odr must remain strictly excluded for COMDAT/ODR safety.
            assert!(!is_encoded(module.get_global("linkonce_tbl").unwrap()));
            assert_eq!(
                module.get_global("linkonce_tbl").unwrap().print_to_string(),
                odr_before
            );
            let triple = TargetTriple::create("x86_64-unknown-linux-gnu");
            let tm = Target::from_triple(&triple)
                .unwrap()
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            let obj = tm
                .write_to_memory_buffer(&module, FileType::Object)
                .unwrap();
            assert!(!obj.as_slice().is_empty());
        }

        // 2) Windows MSVC SEH (__CxxFrameHandler3 with catchpad + cleanuppad)
        let msvc_ir = r#"
            target triple = "x86_64-pc-windows-msvc"
            target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"

            @seh_tbl = private constant [4 x i32] [i32 71, i32 82, i32 93, i32 104], align 4

            declare i32 @__CxxFrameHandler3(...)
            declare void @may_throw()
            declare void @dtor()

            define i32 @seh_reader(i64 %idx) personality ptr @__CxxFrameHandler3 {
            entry:
                %m = and i64 %idx, 3
                %p = getelementptr inbounds [4 x i32], ptr @seh_tbl, i64 0, i64 %m
                %v = load i32, ptr %p, align 4
                invoke void @may_throw() to label %cont unwind label %cs
            cont:
                %r = xor i32 %v, 7
                ret i32 %r
            cs:
                %sw = catchswitch within none [label %catch] unwind label %ehcleanup
            catch:
                %cp = catchpad within %sw [ptr null, i32 64, ptr null]
                %p2 = getelementptr inbounds [4 x i32], ptr @seh_tbl, i64 0, i64 %m
                %v2 = load i32, ptr %p2, align 4
                %r2 = add i32 %v2, 3
                catchret from %cp to label %after_catch
            after_catch:
                ret i32 %r2
            ehcleanup:
                %cl = cleanuppad within none []
                call void @dtor() [ "funclet"(token %cl) ]
                cleanupret from %cl unwind to caller
            }
        "#;
        for indexed in [false, true] {
            let mut module = parse(&context, msvc_ir);
            let (counts, _) = run_mode(&context, &mut module, 42, indexed);
            assert_eq!(counts.transformed, 1, "msvc indexed={indexed}");
            assert!(is_encoded(module.get_global("seh_tbl").unwrap()));
            let triple = TargetTriple::create("x86_64-pc-windows-msvc");
            let tm = Target::from_triple(&triple)
                .unwrap()
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            let obj = tm
                .write_to_memory_buffer(&module, FileType::Object)
                .unwrap();
            assert!(!obj.as_slice().is_empty());
        }
    }

    #[test]
    fn tier36_decompiler_opaque_qr_zero_hides_step_keys_without_extra_globals() {
        let ir = r#"
            @tbl = private constant [16 x i32] [
                i32 1992598505, i32 1285425747, i32 1387696359, i32 -1707254159,
                i32 797229497,  i32 -417635283, i32 -1251805129, i32 491235781,
                i32 -2082073989, i32 1621708175, i32 -730057195, i32 998369703,
                i32 -249197493, i32 240745315, i32 -1460460335, i32 -921811037
            ], align 4

            define i32 @read_tbl_loop(i32 noundef %seed, i32 noundef %n) memory(read) nounwind willreturn {
            entry:
                br label %loop
            loop:
                %i = phi i32 [ 0, %entry ], [ %next, %loop ]
                %acc = phi i32 [ %seed, %entry ], [ %acc2, %loop ]
                %idx32 = and i32 %acc, 15
                %idx = zext i32 %idx32 to i64
                %p = getelementptr inbounds [16 x i32], ptr @tbl, i64 0, i64 %idx
                %v = load i32, ptr %p, align 4
                %acc1 = xor i32 %acc, %v
                %acc2 = add i32 %acc1, %i
                %next = add i32 %i, 1
                %cond = icmp ult i32 %next, %n
                br i1 %cond, label %loop, label %exit
            exit:
                ret i32 %acc2
            }
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let globals_before = obf.get_globals().count();
        let (counts, added) = run_mode(&context, &mut obf, 42, true);
        assert_eq!(counts.transformed, 1);
        assert_eq!(added.indexed_arrays, 1);
        assert_eq!(
            obf.get_globals().count(),
            globals_before,
            "register-only QR zero must not emit additional globals"
        );
        let text = obf.print_to_string().to_string();
        assert!(
            text.contains("array.key.zsq") && text.contains("array.key.zz0"),
            "expected decompiler-opaque quadratic-residue zero in indexed key derivation"
        );
        assert!(
            !text.contains("1992598505"),
            "encoded table must not retain plaintext constant"
        );

        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type LoopFn = unsafe extern "C" fn(u32, u32) -> u32;
            let r = plain_eng.get_function::<LoopFn>("read_tbl_loop").unwrap();
            let o = obf_eng.get_function::<LoopFn>("read_tbl_loop").unwrap();
            for seed in [0u32, 1, 0x1234_5678, 0xdead_beef, u32::MAX] {
                for n in [1u32, 4, 16] {
                    assert_eq!(o.call(seed, n), r.call(seed, n), "seed={seed:#x} n={n}");
                }
            }
        }
    }

    #[test]
    fn tier56_hardened_indexed_keystream_klimov_shamir_perm_and_mba_unblind() {
        // Exercises all 4 integer widths (i8, i16, i32, i64), Klimov-Shamir
        // pow2 permutations across N=2..=64, select-grouped pow2 arrays,
        // dual-identity opaque zeros across seeds (all 4 MBA zero kinds &
        // all 3 MBA key-unblind modes), and cross-target object emission.
        let mut ir = String::from(
            r#"
            @tbl8 = internal constant [8 x i8] [
                i8 17, i8 -43, i8 91, i8 -120, i8 54, i8 -9, i8 103, i8 -77
            ], align 1
            @tbl16 = internal constant [16 x i16] [
                i16 1234, i16 -5678, i16 9012, i16 -3456,
                i16 7890, i16 -2345, i16 6789, i16 -8901,
                i16 4321, i16 -6543, i16 2109, i16 -8765,
                i16 1357, i16 -2468, i16 3579, i16 -4680
            ], align 2
            @tbl32 = internal constant [64 x i32] [
"#,
        );
        for i in 0..64u32 {
            let v = (0x94d2_6b1fu32.wrapping_add(i.wrapping_mul(0x9e37_79b9))) as i32;
            if i > 0 {
                ir.push_str(", ");
            }
            ir.push_str(&format!("i32 {v}"));
        }
        ir.push_str(
            r#"
            ], align 4
            @tbl64_a = internal constant [4 x i64] [
                i64 11400714819323198485, i64 -4658895280553007687,
                i64 -7723592293110705685, i64 6364136223846793005
            ], align 8
            @tbl64_b = internal constant [4 x i64] [
                i64 2862933555777941757, i64 -7046029254386353131,
                i64 7664345821815920749, i64 -2676586395008836901
            ], align 8

            define i64 @eval_all(i64 %idx, i32 %sel_in) {
            entry:
                %i8 = and i64 %idx, 7
                %p8 = getelementptr inbounds [8 x i8], ptr @tbl8, i64 0, i64 %i8
                %v8 = load i8, ptr %p8, align 1
                %e8 = zext i8 %v8 to i64

                %i16 = and i64 %idx, 15
                %p16 = getelementptr inbounds [16 x i16], ptr @tbl16, i64 0, i64 %i16
                %v16 = load i16, ptr %p16, align 2
                %e16 = zext i16 %v16 to i64

                %i32 = and i64 %idx, 63
                %p32 = getelementptr inbounds [64 x i32], ptr @tbl32, i64 0, i64 %i32
                %v32 = load i32, ptr %p32, align 4
                %e32 = zext i32 %v32 to i64

                %cond = trunc i32 %sel_in to i1
                %i64 = and i64 %idx, 3
                %base = select i1 %cond, ptr @tbl64_a, ptr @tbl64_b
                %p64 = getelementptr inbounds i64, ptr %base, i64 %i64
                %v64 = load i64, ptr %p64, align 8

                %s0 = xor i64 %e8, %e16
                %s1 = add i64 %s0, %e32
                %s2 = xor i64 %s1, %v64
                ret i64 %s2
            }
        "#,
        );

        let context = Context::create();
        let plain = parse(&context, &ir);
        util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for seed in [0u64, 1, 7, 42, 99] {
            let mut obf = parse(&context, &ir);
            util::set_native_test_target(&obf);
            let globals_before = obf.get_globals().count();
            let (counts, added) = run_mode(&context, &mut obf, seed, true);
            assert_eq!(counts.transformed, 5, "seed={seed}");
            assert_eq!(added.indexed_arrays, 5, "seed={seed}");
            assert_eq!(
                obf.get_globals().count(),
                globals_before,
                "Tier 56 hardened indexed encoding must not add globals"
            );

            let text = obf.print_to_string().to_string();
            // Dual-identity opaque zero without telltale `| 1` on array.key.zt0.
            assert!(
                text.contains("array.key.zsq")
                    && text.contains("array.key.zz0")
                    && text.contains("array.key.zmz")
                    && text.contains("array.key.zza0")
                    && text.contains("array.key.zzb0"),
                "expected dual-identity opaque-zero lanes for seed={seed}"
            );
            assert!(
                !text.lines().any(|l| l.contains("%array.key.zt0 = or i64")),
                "always-odd affine QR lane must not emit telltale `| 1`:\n{text}"
            );
            // Quadratic key schedule + Klimov-Shamir permutation + rotated shift-quadratic decode.
            for needle in [
                "array.key.rq0",
                "array.p.sq",
                "array.p.tc",
                "array.p.x2",
                "array.ks.sq",
                "array.dec.u2",
                "array.dec.qm",
            ] {
                assert!(
                    text.contains(needle),
                    "missing Tier 56 IR marker {needle} for seed={seed}"
                );
            }

            // Distinct per-array shift schedules (not hardcoded 17 everywhere).
            let mut s0_shifts: Vec<u64> = Vec::new();
            for line in text.lines() {
                if line.contains("= lshr i64 %array.ks.st") && line.contains("array.ks.s0") {
                    if let Some(tok) = line.split(',').nth(1) {
                        if let Ok(sh) = tok.trim().parse::<u64>() {
                            s0_shifts.push(sh);
                        }
                    }
                }
            }
            assert!(s0_shifts.len() >= 4, "expected 4 indexed keystream shifts");
            assert!(
                s0_shifts.iter().any(|&sh| sh != 17),
                "keystream shifts should be seeded per array, got {s0_shifts:?}"
            );

            for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
                let jit_mod = parse(&context, &text);
                util::set_native_test_target(&jit_mod);
                let eng = jit_mod.create_jit_execution_engine(level).unwrap();
                unsafe {
                    type EvalFn = unsafe extern "C" fn(u64, u32) -> u64;
                    let r = plain_eng.get_function::<EvalFn>("eval_all").unwrap();
                    let o = eng.get_function::<EvalFn>("eval_all").unwrap();
                    for idx in 0..64u64 {
                        for sel in [0u32, 1] {
                            assert_eq!(
                                o.call(idx, sel),
                                r.call(idx, sel),
                                "mismatch seed={seed} level={level:?} idx={idx} sel={sel}"
                            );
                        }
                    }
                }
            }
        }

        // Cross-target object lowering across ELF and COFF x86-64/ARM64.
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        util::init_llvm_test_targets();
        for (triple_str, cpu) in [
            ("x86_64-unknown-linux-gnu", "x86-64"),
            ("aarch64-unknown-linux-gnu", "generic"),
            ("x86_64-pc-windows-msvc", "x86-64"),
            ("aarch64-pc-windows-msvc", "generic"),
        ] {
            let mut m = parse(&context, &ir);
            let triple = TargetTriple::create(triple_str);
            let tm = Target::from_triple(&triple)
                .unwrap()
                .create_target_machine(
                    &triple,
                    cpu,
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::Default,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_triple(&triple);
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let (counts, added) = run_mode(&context, &mut m, 42, true);
            assert_eq!(counts.transformed, 5, "triple={triple_str}");
            assert_eq!(added.indexed_arrays, 5, "triple={triple_str}");
            m.verify().unwrap();
            assert!(
                tm.write_to_memory_buffer(&m, FileType::Object)
                    .unwrap()
                    .as_slice()
                    .len()
                    > 64,
                "empty object for {triple_str}"
            );
        }
    }

    #[test]
    fn tier60_deferred_a2b_add_rot_xor_add_sub_xor_xor_and_multi_user_share_refresh() {
        let ir = r#"
declare i32 @llvm.fshl.i32(i32, i32, i32)
declare i32 @llvm.fshr.i32(i32, i32, i32)
declare i64 @llvm.fshl.i64(i64, i64, i64)

@lut32 = internal constant [16 x i32] [
  i32 2085261779, i32 1048950313, i32 -1309512377, i32 1237850085,
  i32 -702306149, i32 -2053223393, i32 728888173, i32 -468088237,
  i32 1758740089, i32 -1489217055, i32 526567499, i32 -1784123091,
  i32 1407693983, i32 -1030657993, i32 1299636905, i32 -1961582747
], align 4

@lut64 = internal constant [8 x i64] [
  i64 81985529216486895, i64 -81985529216486896, i64 60673241938471291, i64 -29384719283746519,
  i64 11400714819323198485, i64 7046029254386353131, i64 1, i64 -1
], align 8

@lut8 = internal constant [8 x i8] [
  i8 17, i8 -55, i8 127, i8 -128, i8 0, i8 1, i8 -1, i8 83
], align 1

define i32 @fuse_deferred_32(i32 %a, i32 %b, i32 %c, i64 %idx) memory(read) nounwind willreturn {
entry:
  %i = and i64 %idx, 15
  %p = getelementptr inbounds [16 x i32], ptr @lut32, i64 0, i64 %i
  %v = load i32, ptr %p, align 4
  ; 1) Add -> rotl -> Xor (Kogge-Stone A2B 2-stage)
  %s1 = add i32 %a, %v
  %r1 = call i32 @llvm.fshl.i32(i32 %s1, i32 %s1, i32 11)
  %x1 = xor i32 %r1, %b
  ; 2) Sub(Other, Plain) -> rotr -> Xor (NegR2 + Kogge-Stone A2B 2-stage)
  %s2 = sub i32 %b, %v
  %r2 = call i32 @llvm.fshr.i32(i32 %s2, i32 %s2, i32 7)
  %x2 = xor i32 %r2, %c
  ; 3) Xor -> rotl -> Xor (2-stage boolean xor bridge)
  %s3 = xor i32 %c, %v
  %r3 = call i32 @llvm.fshl.i32(i32 %s3, i32 %s3, i32 5)
  %x3 = xor i32 %r3, %a
  ; 4) Add -> Sub associative 2-stage
  %s4 = add i32 %a, %v
  %x4 = sub i32 %c, %s4
  %t0 = xor i32 %x1, %x2
  %t1 = add i32 %t0, %x3
  %out = xor i32 %t1, %x4
  ret i32 %out
}

define i64 @fuse_deferred_64_and_8(i64 %a, i64 %b, i64 %idx) memory(read) nounwind willreturn {
entry:
  %i = and i64 %idx, 7
  %p64 = getelementptr inbounds [8 x i64], ptr @lut64, i64 0, i64 %i
  %v64 = load i64, ptr %p64, align 8
  %s64 = sub i64 %v64, %a
  %r64 = call i64 @llvm.fshl.i64(i64 %s64, i64 %s64, i64 13)
  %x64 = xor i64 %r64, %b
  %a64 = add i64 %b, %v64
  %y64 = add i64 %a64, %a
  %p8 = getelementptr inbounds [8 x i8], ptr @lut8, i64 0, i64 %i
  %v8 = load i8, ptr %p8, align 1
  %a8 = trunc i64 %a to i8
  %b8 = trunc i64 %b to i8
  %s8 = add i8 %a8, %v8
  %x8 = xor i8 %s8, %b8
  %z8 = zext i8 %x8 to i64
  %out0 = xor i64 %x64, %y64
  %out = add i64 %out0, %z8
  ret i64 %out
}
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain = plain_mod
            .create_jit_execution_engine(OptimizationLevel::None)
            .unwrap();

        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let (counts, added) = run_mode(&context, &mut module, 42, true);
            assert_eq!(counts.transformed, 3);
            assert_eq!(added.indexed_arrays, 3);
            let text = module.print_to_string().to_string();
            assert!(
                !text.contains("array.decode"),
                "deferred 2-stage consumers must not fall back to plaintext array.decode:\n{text}"
            );
            assert!(
                text.contains("array.a2b.b0b")
                    && text.contains("array.fuse2.ax1b")
                    && text.contains("array.fuse2.x1b")
                    && text.contains("array.fuse2.sa1b")
                    && text.contains("array.fuse2.aa1b")
                    && text.contains("array.rf.r1"),
                "expected Kogge-Stone A2B, 2-stage xor/add/sub, and multi-user share refresh:\n{text}"
            );
            let eng = module.create_jit_execution_engine(level).unwrap();
            unsafe {
                type F32 = unsafe extern "C" fn(u32, u32, u32, u64) -> u32;
                type F64 = unsafe extern "C" fn(u64, u64, u64) -> u64;
                let p32 = plain.get_function::<F32>("fuse_deferred_32").unwrap();
                let o32 = eng.get_function::<F32>("fuse_deferred_32").unwrap();
                let p64 = plain.get_function::<F64>("fuse_deferred_64_and_8").unwrap();
                let o64 = eng.get_function::<F64>("fuse_deferred_64_and_8").unwrap();
                for &(a, b, c) in &[
                    (0u32, 0u32, 0u32),
                    (1, 2, 3),
                    (u32::MAX, 0x8000_0000, 0x1234_5678),
                    (0xdead_beef, 0xcafe_babe, 0x55aa_ff00),
                ] {
                    for idx in 0..16u64 {
                        assert_eq!(
                            o32.call(a, b, c, idx),
                            p32.call(a, b, c, idx),
                            "32 mismatch level={level:?} idx={idx}"
                        );
                    }
                }
                for &(a, b) in &[
                    (0u64, 0u64),
                    (1, u64::MAX),
                    (0x8000_0000_0000_0000, 0x7fff_ffff_ffff_ffff),
                    (0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210),
                ] {
                    for idx in 0..8u64 {
                        assert_eq!(
                            o64.call(a, b, idx),
                            p64.call(a, b, idx),
                            "64/8 mismatch level={level:?} idx={idx}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn indexed_copy_only_byte_array_uses_per_byte_keystream_and_opaque_zero() {
        let ir = r#"
@field_key = private unnamed_addr constant [11 x i8] c"total_cents", align 1
declare void @llvm.memcpy.p0.p0.i64(ptr noalias writeonly captures(none), ptr noalias readonly captures(none), i64, i1 immarg)

define i64 @copy_field_key(ptr %dst, i64 %salt) nounwind {
entry:
  call void @llvm.memcpy.p0.p0.i64(ptr align 1 %dst, ptr align 1 @field_key, i64 11, i1 false)
  %b0 = load i8, ptr %dst, align 1
  %z0 = zext i8 %b0 to i64
  %out = xor i64 %z0, %salt
  ret i64 %out
}
"#;
        let context = Context::create();
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let before = instruction_count(&module);
            let (counts, added) = run_mode(&context, &mut module, 42, true);
            assert_eq!(counts.transformed, 1);
            assert_eq!(added.copies, 1);
            assert_eq!(instruction_count(&module) - before, added.instructions);

            let text = module.print_to_string().to_string();
            assert!(
                !text.contains("total_cents"),
                "plaintext field name must not appear in encoded global:\n{text}"
            );
            assert!(
                text.contains("%lyra.z = sub") && text.contains("%decode.mix = add"),
                "indexed copy-only array decode must mix in MBA opaque zero:\n{text}"
            );
            // Verify the encoded global bytes differ from every single-byte XOR broadcast of "total_cents".
            let gv = module.get_global("field_key").unwrap();
            let init = gv.get_initializer().unwrap().into_array_value();
            let mut encoded_bytes = [0u8; 11];
            for (i, slot) in encoded_bytes.iter_mut().enumerate() {
                let elem = unsafe {
                    llvm_sys::core::LLVMGetAggregateElement(init.as_value_ref(), i as u32)
                };
                *slot = unsafe { llvm_sys::core::LLVMConstIntGetZExtValue(elem) } as u8;
            }
            let plain = b"total_cents";
            let first_mask = encoded_bytes[0] ^ plain[0];
            assert!(
                encoded_bytes
                    .iter()
                    .zip(plain.iter())
                    .any(|(&e, &p)| (e ^ p) != first_mask),
                "copy-only byte array must use a non-repeating per-byte keystream (got constant mask 0x{first_mask:02x})"
            );

            let eng = module.create_jit_execution_engine(level).unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(*mut u8, u64) -> u64;
                let f = eng.get_function::<FnTy>("copy_field_key").unwrap();
                let mut buf = [0u8; 16];
                let ret = f.call(buf.as_mut_ptr(), 0x1234);
                assert_eq!(&buf[..11], b"total_cents", "level={level:?}");
                assert_eq!(ret, (b't' as u64) ^ 0x1234, "level={level:?}");
            }
        }
    }

    #[test]
    fn tier94_indexed_ephemeral_stack_copy_zeroizes_on_normal_and_itanium_eh_paths() {
        let ir = r#"
@secret_key = private unnamed_addr constant [16 x i8] c"0123456789abcdef", align 1
declare void @llvm.memcpy.p0.p0.i64(ptr noalias writeonly captures(none), ptr noalias readonly captures(none), i64, i1 immarg)
declare i32 @__gxx_personality_v0(...)
declare i64 @may_throw_use(ptr)

define i64 @use_stack_secret(i64 %salt) nounwind {
entry:
  %buf = alloca [16 x i8], align 1
  call void @llvm.memcpy.p0.p0.i64(ptr align 1 %buf, ptr align 1 @secret_key, i64 16, i1 false)
  %b0 = load i8, ptr %buf, align 1
  %p15 = getelementptr inbounds i8, ptr %buf, i64 15
  %b15 = load i8, ptr %p15, align 1
  %z0 = zext i8 %b0 to i64
  %z15 = zext i8 %b15 to i64
  %mix = xor i64 %z0, %z15
  %out = add i64 %mix, %salt
  ret i64 %out
}

define i64 @use_stack_secret_eh() personality ptr @__gxx_personality_v0 {
entry:
  %buf = alloca [16 x i8], align 1
  call void @llvm.memcpy.p0.p0.i64(ptr align 1 %buf, ptr align 1 @secret_key, i64 16, i1 false)
  %r = invoke i64 @may_throw_use(ptr %buf) to label %ok unwind label %lpad

ok:
  ret i64 %r

lpad:
  %lp = landingpad { ptr, i32 } cleanup
  resume { ptr, i32 } %lp
}
"#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let before = instruction_count(&module);
        let (counts, added) = run_mode(&context, &mut module, 42, true);
        assert_eq!(counts.transformed, 1);
        assert_eq!(added.copies, 2);
        assert_eq!(added.ephemeral_zeroized_copies, 2);
        assert_eq!(instruction_count(&module) - before, added.instructions);
        module.verify().unwrap();

        let f_norm = module
            .get_function("use_stack_secret")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            f_norm.contains("llvm.memset.inline.p0.i64") && f_norm.contains("i1 true"),
            "missing volatile ephemeral stack wipe on normal return:\n{f_norm}"
        );
        let f_eh = module
            .get_function("use_stack_secret_eh")
            .unwrap()
            .print_to_string()
            .to_string();
        assert_eq!(
            f_eh.matches("llvm.memset.inline.p0.i64").count(),
            2,
            "expected volatile ephemeral stack wipes before both ret and EH resume:\n{f_eh}"
        );

        let eng = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let f = unsafe {
            eng.get_function::<unsafe extern "C" fn(u64) -> u64>("use_stack_secret")
                .unwrap()
        };
        assert_eq!(
            unsafe { f.call(100) },
            ((b'0' as u64) ^ (b'f' as u64)) + 100
        );
    }

    #[test]
    fn polymorphic_four_family_element_cipher_executes_exactly_across_seeds() {
        let ir = r#"
@lut32 = private unnamed_addr constant [16 x i32] [
  i32 1942070601, i32 -1974588013, i32 408121658, i32 -1528558161,
  i32 829945872, i32 1506771793, i32 1894066811, i32 -123456789,
  i32 305419896, i32 -19088744, i32 1737075661, i32 987654321,
  i32 -559038737, i32 1356598014, i32 -889275714, i32 287454020
], align 16

define i32 @lut_mix(i32 %x, i32 %idx) {
entry:
  %m = and i32 %idx, 15
  %z = zext i32 %m to i64
  %p = getelementptr inbounds [16 x i32], ptr @lut32, i64 0, i64 %z
  %v = load i32, ptr %p, align 4
  %r = xor i32 %v, %x
  ret i32 %r
}
"#;
        type MixFn = unsafe extern "C" fn(i32, i32) -> i32;
        let mut distinct_ir = std::collections::HashSet::new();
        for seed in 0u64..16 {
            let ctx = Context::create();
            let plain = parse(&ctx, ir);
            util::set_native_test_target(&plain);
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let (counts, _added) = run_mode(&ctx, &mut obf, seed, true);
            assert_eq!(counts.transformed, 1);
            obf.verify().unwrap();
            let fn_ir = obf
                .get_function("lut_mix")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                fn_ir.contains("array.cm.mk") && fn_ir.contains("array.unm"),
                "expected per-call argument-masked hoisted array keys:\n{fn_ir}"
            );
            distinct_ir.insert(fn_ir);
            let plain_ee = plain
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fp = unsafe { plain_ee.get_function::<MixFn>("lut_mix") }.unwrap();
            let fo = unsafe { obf_ee.get_function::<MixFn>("lut_mix") }.unwrap();
            for idx in 0..16 {
                assert_eq!(
                    unsafe { fo.call(0x1357_9bdf, idx) },
                    unsafe { fp.call(0x1357_9bdf, idx) },
                    "array cipher family mismatch at seed {seed}, idx {idx}"
                );
            }
        }
        assert!(
            distinct_ir.len() >= 4,
            "expected polymorphic element cipher to vary across seeds"
        );
    }

    #[test]
    fn target_f_closed_readonly_nocapture_call_sinks_ephemeral_stack_decode_and_zeroize() {
        let ir = r#"
@expected_key = private unnamed_addr constant [20 x i8] c"LYRA_EPHEMERAL_KEY20", align 4
@cstring_key = private unnamed_addr constant [16 x i8] c"CSTRING_FOR_STR\00", align 1
@captured_key = private unnamed_addr constant [16 x i8] c"CAPTURED_DO_SKIP", align 1
@writable_key = private unnamed_addr constant [16 x i8] c"WRITABLE_DO_SKIP", align 1
@throwing_key = private unnamed_addr constant [16 x i8] c"THROWING_DO_SKIP", align 1

declare i32 @capture_sink(ptr readonly) nounwind
declare i32 @write_sink(ptr captures(none)) nounwind
declare i32 @may_throw_ro(ptr readonly captures(none))

define i64 @ro_sum_slice(ptr readonly captures(none) %p, i64 %len) noinline nounwind {
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %acc = phi i64 [ 0, %entry ], [ %acc2, %loop ]
  %gep = getelementptr inbounds i8, ptr %p, i64 %i
  %b = load i8, ptr %gep, align 1
  %z = zext i8 %b to i64
  %acc2 = add i64 %acc, %z
  %next = add i64 %i, 1
  %cond = icmp ult i64 %next, %len
  br i1 %cond, label %loop, label %done
done:
  ret i64 %acc2
}

define i64 @call_ephemeral_sinks(i64 %salt) nounwind {
entry:
  %s0 = tail call i64 @ro_sum_slice(ptr readonly captures(none) @expected_key, i64 20)
  %off = getelementptr inbounds [20 x i8], ptr @expected_key, i64 0, i64 5
  %s1 = call i64 @ro_sum_slice(ptr readonly captures(none) %off, i64 15)
  %r = add i64 %s0, %s1
  %out = xor i64 %r, %salt
  ret i64 %out
}

define i32 @negative_controls() {
entry:
  %a = call i32 @capture_sink(ptr readonly @captured_key)
  %b = call i32 @write_sink(ptr captures(none) @writable_key)
  %c = call i32 @may_throw_ro(ptr readonly captures(none) @throwing_key)
  %d = call i64 @ro_sum_slice(ptr readonly captures(none) @cstring_key, i64 16)
  %d32 = trunc i64 %d to i32
  %s = add i32 %a, %b
  %t = add i32 %s, %c
  %u = add i32 %t, %d32
  ret i32 %u
}
"#;
        type CallFn = unsafe extern "C" fn(u64) -> u64;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let mut obf = parse(&ctx, ir);
        util::set_native_test_target(&obf);
        let before = instruction_count(&obf);
        let (counts, added) = run_mode(&ctx, &mut obf, 42, true);
        assert_eq!(counts.transformed, 1, "only @expected_key should transform");
        assert_eq!(added.copies, 2);
        assert_eq!(added.ephemeral_zeroized_copies, 2);
        assert_eq!(instruction_count(&obf) - before, added.instructions);
        obf.verify().unwrap();

        let full_ir = obf.print_to_string().to_string();
        assert!(
            !full_ir.contains("LYRA_EPHEMERAL_KEY20"),
            "plaintext key bytes must not remain in @expected_key:\n{full_ir}"
        );
        // Negative controls (including NUL-terminated C strings owned by string-enc) must remain untouched.
        assert!(full_ir.contains("CSTRING_FOR_STR"));
        assert!(full_ir.contains("CAPTURED_DO_SKIP"));
        assert!(full_ir.contains("WRITABLE_DO_SKIP"));
        assert!(full_ir.contains("THROWING_DO_SKIP"));

        let caller_ir = obf
            .get_function("call_ephemeral_sinks")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            caller_ir.contains("array.stack.buf")
                && caller_ir.contains("array.stack.arg")
                && caller_ir.matches("llvm.memset.inline.p0.i64").count() == 2
                && !caller_ir.contains("tail call i64 @ro_sum_slice"),
            "expected entry-block stack decode, offset arg, tail-call clear, and volatile wipe:\n{caller_ir}"
        );

        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_ee = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let fp = unsafe { plain_ee.get_function::<CallFn>("call_ephemeral_sinks") }.unwrap();
        let fo = unsafe { obf_ee.get_function::<CallFn>("call_ephemeral_sinks") }.unwrap();
        for salt in [0u64, 1, 0x1234_5678_9abc_def0] {
            assert_eq!(unsafe { fo.call(salt) }, unsafe { fp.call(salt) });
        }
    }

    #[test]
    fn target_f_ephemeral_copy_and_call_sinks_lower_cleanly_under_itanium_and_windows_msvc_eh() {
        let itanium_ir = r#"
target triple = "x86_64-unknown-linux-gnu"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
@itanium_key = private unnamed_addr constant [16 x i8] c"ITANIUM_EH_KEY16", align 1
declare i32 @__gxx_personality_v0(...)
declare i64 @may_throw_ro(ptr readonly captures(none))

define i64 @invoke_itanium_ro() personality ptr @__gxx_personality_v0 {
entry:
  %r = invoke i64 @may_throw_ro(ptr readonly captures(none) @itanium_key) to label %ok unwind label %lpad
ok:
  ret i64 %r
lpad:
  %lp = landingpad { ptr, i32 } cleanup
  resume { ptr, i32 } %lp
}
"#;
        let ctx = Context::create();
        let mut imod = parse(&ctx, itanium_ir);
        let before_i = instruction_count(&imod);
        let (icounts, iadded) = run_mode(&ctx, &mut imod, 7, true);
        assert_eq!(icounts.transformed, 1);
        assert_eq!(iadded.ephemeral_zeroized_copies, 1);
        assert_eq!(instruction_count(&imod) - before_i, iadded.instructions);
        imod.verify().unwrap();
        let ifn = imod
            .get_function("invoke_itanium_ro")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            ifn.contains("array.stack.norm")
                && ifn.matches("llvm.memset.inline.p0.i64").count() == 2,
            "expected normal trampoline and landingpad volatile wipes:\n{ifn}"
        );

        let win_template = r#"
@win_copy_key = private unnamed_addr constant [16 x i8] c"WIN_COPY_KEY_016", align 1
@win_cp_key = private unnamed_addr constant [16 x i8] c"WIN_CPAD_KEY_016", align 1
@win_cs_key = private unnamed_addr constant [16 x i8] c"WIN_CSWT_KEY_016", align 1
declare void @llvm.memcpy.p0.p0.i64(ptr noalias writeonly captures(none), ptr noalias readonly captures(none), i64, i1 immarg)
declare i32 @__CxxFrameHandler3(...)
declare i64 @win_may_throw(ptr)
declare i64 @win_may_throw_ro(ptr readonly captures(none))

define i64 @win_copy_cleanuppad() personality ptr @__CxxFrameHandler3 {
entry:
  %buf = alloca [16 x i8], align 1
  call void @llvm.memcpy.p0.p0.i64(ptr align 1 %buf, ptr align 1 @win_copy_key, i64 16, i1 false)
  %r = invoke i64 @win_may_throw(ptr %buf) to label %ok unwind label %ehcleanup
ok:
  ret i64 %r
ehcleanup:
  %cp = cleanuppad within none []
  cleanupret from %cp unwind to caller
}

define i64 @win_call_cleanuppad() personality ptr @__CxxFrameHandler3 {
entry:
  %r = invoke i64 @win_may_throw_ro(ptr readonly captures(none) @win_cp_key) to label %ok unwind label %ehcleanup
ok:
  ret i64 %r
ehcleanup:
  %cp = cleanuppad within none []
  cleanupret from %cp unwind to caller
}

define i64 @win_call_catchswitch() personality ptr @__CxxFrameHandler3 {
entry:
  %r = invoke i64 @win_may_throw_ro(ptr readonly captures(none) @win_cs_key) to label %ok unwind label %catch.dispatch
ok:
  ret i64 %r
catch.dispatch:
  %cs = catchswitch within none [label %catch] unwind to caller
catch:
  %cp = catchpad within %cs [ptr null, i32 64, ptr null]
  catchret from %cp to label %caught
caught:
  ret i64 0
}
"#;
        use inkwell::targets::{
            CodeModel, FileType, InitializationConfig, RelocMode, Target, TargetTriple,
        };
        Target::initialize_all(&InitializationConfig::default());
        for (triple, dl) in [
            (
                "x86_64-pc-windows-msvc",
                "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
            ),
            (
                "aarch64-pc-windows-msvc",
                "e-m:w-p:64:64-i32:32-i64:64-i128:128-n32:64-S128-Fn32",
            ),
        ] {
            let win_ir = format!(
                "target triple = \"{triple}\"\ntarget datalayout = \"{dl}\"\n{win_template}"
            );
            let mut wmod = parse(&ctx, &win_ir);
            let before_w = instruction_count(&wmod);
            let (wcounts, wadded) = run_mode(&ctx, &mut wmod, 11, true);
            assert_eq!(wcounts.transformed, 3, "triple={triple}");
            assert_eq!(wadded.ephemeral_zeroized_copies, 3, "triple={triple}");
            assert_eq!(
                instruction_count(&wmod) - before_w,
                wadded.instructions,
                "exact instruction delta on {triple}"
            );
            wmod.verify().unwrap();
            let wtext = wmod.print_to_string().to_string();
            assert!(!wtext.contains("WIN_COPY_KEY_016"));
            assert!(!wtext.contains("WIN_CPAD_KEY_016"));
            assert!(!wtext.contains("WIN_CSWT_KEY_016"));
            assert!(
                wtext.contains("store volatile i64 0") && wtext.contains("array.stack.unwind"),
                "expected volatile funclet zeroing and catchswitch cleanuppad trampoline on {triple}:\n{wtext}"
            );
            let target = Target::from_triple(&TargetTriple::create(triple)).unwrap();
            let tm = target
                .create_target_machine(
                    &TargetTriple::create(triple),
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::Default,
                    CodeModel::Default,
                )
                .unwrap();
            let obj = tm.write_to_memory_buffer(&wmod, FileType::Object).unwrap();
            assert!(
                !obj.as_slice().is_empty(),
                "COFF lowering failed on {triple}"
            );
        }
    }

    #[test]
    fn target_k_feistel_index_bijection_and_whitebox_paired_tables_execute_across_5_targets() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        let ir = r#"
@sbox16 = private unnamed_addr constant [16 x i32] [
  i32 608135816, i32 -2052912941, i32 320440878, i32 57701188,
  i32 -1542899678, i32 698298832, i32 -1372485312, i32 1502002290,
  i32 1236535329, i32 -165796510, i32 -1069501632, i32 643717713,
  i32 -373897302, i32 -701558691, i32 38016083, i32 -660478335
], align 4
@rcon6 = private unnamed_addr constant [6 x i32] [
  i32 608135816, i32 -2052912941, i32 320440878,
  i32 57701188, i32 -1542899678, i32 698298832
], align 4
@odd7 = private unnamed_addr constant [7 x i16] [
  i16 4660, i16 -21555, i16 12345, i16 -32000, i16 777, i16 25001, i16 -13
], align 2
@tri3 = private unnamed_addr constant [3 x i8] [i8 19, i8 -77, i8 123], align 1
@sel_a = private unnamed_addr constant [8 x i64] [
  i64 111111111111, i64 222222222222, i64 333333333333, i64 444444444444,
  i64 555555555555, i64 666666666666, i64 777777777777, i64 888888888888
], align 8
@sel_b = private unnamed_addr constant [8 x i64] [
  i64 -111111111111, i64 -222222222222, i64 -333333333333, i64 -444444444444,
  i64 -555555555555, i64 -666666666666, i64 -777777777777, i64 -888888888888
], align 8

define i32 @eval_sbox(i64 %idx, i32 %salt) {
entry:
  %i = and i64 %idx, 15
  %p = getelementptr inbounds [16 x i32], ptr @sbox16, i64 0, i64 %i
  %v = load i32, ptr %p, align 4
  %r = xor i32 %v, %salt
  ret i32 %r
}

define i64 @eval_nonpow2_and_select(i64 %idx, i32 %sel) {
entry:
  %i6 = urem i64 %idx, 6
  %p6 = getelementptr inbounds [6 x i32], ptr @rcon6, i64 0, i64 %i6
  %v6 = load i32, ptr %p6, align 4
  %i7 = urem i64 %idx, 7
  %p7 = getelementptr inbounds [7 x i16], ptr @odd7, i64 0, i64 %i7
  %v7 = load i16, ptr %p7, align 2
  %i3 = urem i64 %idx, 3
  %p3 = getelementptr inbounds [3 x i8], ptr @tri3, i64 0, i64 %i3
  %v3 = load i8, ptr %p3, align 1
  %c = icmp ne i32 %sel, 0
  %base = select i1 %c, ptr @sel_a, ptr @sel_b
  %i8 = and i64 %idx, 7
  %ps = getelementptr inbounds [8 x i64], ptr %base, i64 0, i64 %i8
  %vs = load i64, ptr %ps, align 8
  %e6 = zext i32 %v6 to i64
  %e7 = zext i16 %v7 to i64
  %e3 = zext i8 %v3 to i64
  %m0 = xor i64 %vs, %e6
  %m1 = add i64 %m0, %e7
  %out = xor i64 %m1, %e3
  ret i64 %out
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type SboxFn = unsafe extern "C" fn(u64, u32) -> u32;
        type NonPow2Fn = unsafe extern "C" fn(u64, u32) -> u64;
        let ref_sbox = unsafe { plain_ee.get_function::<SboxFn>("eval_sbox") }.unwrap();
        let ref_mix =
            unsafe { plain_ee.get_function::<NonPow2Fn>("eval_nonpow2_and_select") }.unwrap();

        for seed in [0u64, 1, 42] {
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let globals_before = obf.get_globals().count();
            let before_insts = instruction_count(&obf);
            let (counts, added) = run_mode(&ctx, &mut obf, seed, true);
            assert_eq!(counts.transformed, 6, "seed={seed}");
            assert_eq!(added.indexed_arrays, 6, "seed={seed}");
            assert_eq!(
                obf.get_globals().count(),
                globals_before,
                "Target K white-box paired tables must not add extra globals (seed={seed})"
            );
            assert_eq!(
                instruction_count(&obf) - before_insts,
                added.instructions,
                "exact instruction accounting for Target K (seed={seed})"
            );
            obf.verify().unwrap();

            let text = obf.print_to_string().to_string();
            for marker in [
                "array.pf.out",
                "array.pf.l3",
                "array.pf.in",
                "array.wb.mptr",
                "array.wb.mcipher",
                "array.wb.unmix",
                "array.wb.tail",
            ] {
                assert!(
                    text.contains(marker),
                    "expected Target K marker {marker} (seed={seed})"
                );
            }

            // Verify exact runtime equivalence across every table index and select arm.
            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let obf_sbox = unsafe { obf_ee.get_function::<SboxFn>("eval_sbox") }.unwrap();
            let obf_mix =
                unsafe { obf_ee.get_function::<NonPow2Fn>("eval_nonpow2_and_select") }.unwrap();
            for idx in 0..42u64 {
                assert_eq!(
                    unsafe { obf_sbox.call(idx, (idx as u32).wrapping_mul(0x9e37_79b9)) },
                    unsafe { ref_sbox.call(idx, (idx as u32).wrapping_mul(0x9e37_79b9)) },
                    "sbox mismatch seed={seed} idx={idx}"
                );
                for sel in [0u32, 1] {
                    assert_eq!(
                        unsafe { obf_mix.call(idx, sel) },
                        unsafe { ref_mix.call(idx, sel) },
                        "nonpow2/select mismatch seed={seed} idx={idx} sel={sel}"
                    );
                }
            }

            // Prove genuine 2-cell white-box pair entanglement: flipping 1 bit in
            // physical cell 0 of `@sbox16` MUST corrupt >= 2 distinct logical indices!
            let tampered = parse(&ctx, &text);
            util::set_native_test_target(&tampered);
            let gv = tampered.get_global("sbox16").unwrap();
            let init_ref = gv.get_initializer().unwrap().as_value_ref();
            let i32_ty = ctx.i32_type();
            let mut elems = Vec::with_capacity(16);
            for k in 0..16u32 {
                let v = unsafe {
                    let el = llvm_sys::core::LLVMGetAggregateElement(init_ref, k);
                    llvm_sys::core::LLVMConstIntGetZExtValue(el)
                };
                let nv = if k == 0 { v ^ 1 } else { v };
                elems.push(i32_ty.const_int(nv, false));
            }
            gv.set_initializer(&i32_ty.const_array(&elems));
            let tamp_ee = tampered
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let tamp_sbox = unsafe { tamp_ee.get_function::<SboxFn>("eval_sbox") }.unwrap();
            let corrupted_indices = (0..16u64)
                .filter(|&i| unsafe { tamp_sbox.call(i, 0) != ref_sbox.call(i, 0) })
                .count();
            assert!(
                corrupted_indices >= 2,
                "1-bit physical cell corruption must affect >= 2 paired logical indices (got {corrupted_indices}, seed={seed})"
            );

            // Verify opaque-symbols renames all internal table symbols cleanly.
            super::super::opaque_symbols::apply(&ctx, &mut obf).unwrap();
            obf.verify().unwrap();
            let clean = obf.print_to_string().to_string();
            for sym in [
                "@sbox_pow2",
                "@tbl_np2_6",
                "@tbl_np2_7",
                "@tbl_np2_3",
                "@sel_a",
                "@sel_b",
            ] {
                assert!(
                    !clean.contains(sym),
                    "opaque_symbols should rename {sym} (seed={seed})"
                );
            }
        }

        // Cross-target object lowering across all 5 native CI triples.
        util::init_llvm_test_targets();
        for (triple, dl) in [
            (
                "x86_64-unknown-linux-gnu",
                "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
            ),
            (
                "aarch64-unknown-linux-gnu",
                "e-m:e-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128",
            ),
            (
                "aarch64-apple-darwin",
                "e-m:o-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-n32:64-S128-Fn32",
            ),
            (
                "x86_64-pc-windows-msvc",
                "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
            ),
            (
                "aarch64-pc-windows-msvc",
                "e-m:w-p:64:64-i32:32-i64:64-i128:128-n32:64-S128",
            ),
        ] {
            let full = format!("target triple = \"{triple}\"\ntarget datalayout = \"{dl}\"\n{ir}");
            let mut m = parse(&ctx, &full);
            let (counts, _) = run_mode(&ctx, &mut m, 42, true);
            assert_eq!(counts.transformed, 6, "triple={triple}");
            super::super::opaque_symbols::apply(&ctx, &mut m).unwrap();
            m.verify().unwrap();
            let target = Target::from_triple(&TargetTriple::create(triple)).unwrap();
            let tm = target
                .create_target_machine(
                    &TargetTriple::create(triple),
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "lowering failed on {triple}");
        }
    }
}
