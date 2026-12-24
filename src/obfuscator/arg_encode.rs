// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Inter-procedural bijective argument and return-value encoding for strictly
//! module-local, direct-called functions.
//!
//! For eligible scalar i32/i64 parameters and return values, call sites encode
//! values via `(v * odd_a) ^ k` and callees (or call sites for returns) decode
//! via `(enc ^ k) * odd_a_inv (mod 2^w)`, marking transformed callees `noinline`
//! so callers and callees cannot be analyzed independently.

use anyhow::{ensure, Result};
use inkwell::context::Context;
use inkwell::module::Module;
use llvm_sys::prelude::LLVMModuleRef;
use rand::RngExt;

use super::coverage::{self, Counts};
use super::seed;

pub const MARKER: &str = "lyra.arg_encode";

const REASONS: [&str; 8] = [
    "policy_excluded",
    "nonlocal_linkage",
    "startup_excluded",
    "unsafe_function",
    "unsupported_use",
    "no_calls",
    "no_eligible_value",
    "module_budget",
];

#[repr(C)]
#[derive(Default)]
struct ArgEncodeStats {
    considered: u64,
    eligible: u64,
    functions_encoded: u64,
    params_encoded: u64,
    returns_encoded: u64,
    calls_rewritten: u64,
    instructions_added: u64,
    param_pairs_packed: u64,
    skipped: [u64; 8],
}

unsafe extern "C" {
    fn lyra_arg_encode_module(
        module: LLVMModuleRef,
        seed: u64,
        enable_pack: u32,
        stats: *mut ArgEncodeStats,
    ) -> i32;
}

#[allow(dead_code)]
pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    apply_with_options(context, module, false)
}

pub fn apply_with_options<'ctx>(
    _context: &'ctx Context,
    module: &mut Module<'ctx>,
    pack: bool,
) -> Result<()> {
    tracing::debug!(target: "lyra::pass", pass = "arg-encode", pack = pack, "applying pass");
    let mut rng = seed::for_pass(
        if pack {
            "arg_encode_pack"
        } else {
            "arg_encode"
        },
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let cov_enabled = coverage::enabled();
    let pre_encoded: std::collections::HashSet<String> = if cov_enabled {
        module
            .get_functions()
            .filter(|f| {
                f.count_basic_blocks() != 0
                    && f.get_string_attribute(inkwell::attributes::AttributeLoc::Function, MARKER)
                        .is_some()
            })
            .map(|f| f.get_name().to_string_lossy().into_owned())
            .collect()
    } else {
        std::collections::HashSet::new()
    };
    let mut stats = ArgEncodeStats::default();
    let status = unsafe {
        lyra_arg_encode_module(
            module.as_mut_ptr(),
            rng.random(),
            u32::from(pack),
            &mut stats,
        )
    };
    let ok = status == 0;
    if cov_enabled {
        let mut counts = Counts::with_function_tracking();
        counts.considered = stats.considered as usize;
        counts.eligible = stats.eligible as usize;
        counts.transformed = stats.functions_encoded as usize;
        if ok && stats.functions_encoded > 0 {
            for f in module.get_functions() {
                if f.count_basic_blocks() != 0
                    && f.get_string_attribute(inkwell::attributes::AttributeLoc::Function, MARKER)
                        .is_some()
                {
                    let name = f.get_name().to_string_lossy();
                    if !pre_encoded.contains(name.as_ref()) {
                        counts.record_function(&name);
                    }
                }
            }
        }
        for (reason, &count) in REASONS.iter().zip(stats.skipped.iter()) {
            if count > 0 {
                counts.skip(reason, count as usize);
            }
        }
        counts.emit(
            "arg-encode",
            "functions",
            module.get_name().to_str().unwrap_or("module"),
            &format!(
                "\"complete\":{},\"pack\":{},\"params_encoded\":{},\"param_pairs_packed\":{},\"returns_encoded\":{},\"calls_rewritten\":{},\"instructions_added\":{},",
                ok,
                pack,
                stats.params_encoded,
                stats.param_pairs_packed,
                stats.returns_encoded,
                stats.calls_rewritten,
                stats.instructions_added,
            ),
        );
    }
    ensure!(ok, "argument encoding bridge failed");
    module
        .verify()
        .map_err(|error| anyhow::anyhow!("arg-encode verification failed: {error}"))?;
    tracing::info!(
        target: "lyra::pass",
        params = stats.params_encoded,
        packed = stats.param_pairs_packed,
        returns = stats.returns_encoded,
        calls = stats.calls_rewritten,
        added = stats.instructions_added,
        "arg-encode: encoded {} function(s)",
        stats.functions_encoded
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::OptimizationLevel;

    fn parse<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let mut bytes = ir.as_bytes().to_vec();
        bytes.push(0);
        let buf = MemoryBuffer::create_from_memory_range_copy(&bytes, "arg-encode-test");
        let module = context.create_module_from_ir(buf).unwrap();
        module.verify().unwrap();
        module
    }

    #[test]
    fn encodes_internal_params_returns_and_self_recursion_identically() {
        let context = Context::create();
        let ir = r#"
            define internal i64 @helper(i64 %a, i32 %b) {
            entry:
                %ext = sext i32 %b to i64
                %sum = add i64 %a, %ext
                %mix = xor i64 %sum, 305419896
                ret i64 %mix
            }
            define internal i32 @fact(i32 %n) {
            entry:
                %cmp = icmp ule i32 %n, 1
                br i1 %cmp, label %base, label %rec
            base:
                ret i32 1
            rec:
                %nm1 = sub i32 %n, 1
                %sub = call i32 @fact(i32 %nm1)
                %res = mul i32 %n, %sub
                ret i32 %res
            }
            define internal i32 @passthrough(i32 %x) {
            entry:
                %r = call i32 @fact(i32 %x)
                ret i32 %r
            }
            define i64 @entry_fn(i64 %x, i32 %y) {
            entry:
                %h = call i64 @helper(i64 %x, i32 %y)
                %f = call i32 @passthrough(i32 %y)
                %f64 = zext i32 %f to i64
                %out = add i64 %h, %f64
                ret i64 %out
            }
        "#;
        let plain = parse(&context, ir);
        let obf = parse(&context, ir);
        let mut stats = ArgEncodeStats::default();
        let status = unsafe { lyra_arg_encode_module(obf.as_mut_ptr(), 42, 0, &mut stats) };
        assert_eq!(status, 0);
        assert_eq!(stats.functions_encoded, 3);
        assert_eq!(stats.params_encoded, 4);
        assert_eq!(stats.returns_encoded, 3);
        assert_eq!(stats.calls_rewritten, 4);
        obf.verify().unwrap();

        // Repeated application must be idempotent.
        let before_repeat = obf.print_to_string();
        let mut stats2 = ArgEncodeStats::default();
        assert_eq!(
            unsafe { lyra_arg_encode_module(obf.as_mut_ptr(), 99, 0, &mut stats2) },
            0
        );
        assert_eq!(stats2.functions_encoded, 0);
        assert_eq!(obf.print_to_string(), before_repeat);

        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type EntryFn = unsafe extern "C" fn(i64, i32) -> i64;
            let p = plain_eng.get_function::<EntryFn>("entry_fn").unwrap();
            let o = obf_eng.get_function::<EntryFn>("entry_fn").unwrap();
            for (x, y) in [(0, 0), (1, 1), (-42, 5), (i64::MAX, 7), (i64::MIN, 10)] {
                assert_eq!(o.call(x, y), p.call(x, y));
            }
        }
    }

    #[test]
    fn skips_address_taken_excluded_caller_and_external_functions() {
        let context = Context::create();
        let ir = r#"
            @fp = global ptr @addr_taken
            define internal i32 @addr_taken(i32 %x) {
                %r = add i32 %x, 1
                ret i32 %r
            }
            define internal i32 @called_by_excluded(i32 %x) {
                %r = add i32 %x, 2
                ret i32 %r
            }
            define i32 @excluded_caller(i32 %x) "lyra.no_obfuscate" {
                %r = call i32 @called_by_excluded(i32 %x)
                ret i32 %r
            }
            define i32 @public_fn(i32 %x) {
                %a = call i32 @addr_taken(i32 %x)
                ret i32 %a
            }
        "#;
        let module = parse(&context, ir);
        let before = module.print_to_string();
        let mut stats = ArgEncodeStats::default();
        assert_eq!(
            unsafe { lyra_arg_encode_module(module.as_mut_ptr(), 7, 1, &mut stats) },
            0
        );
        assert_eq!(stats.functions_encoded, 0);
        assert_eq!(stats.skipped[4], 2);
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn packs_narrow_scalar_pairs_including_self_recursion_and_preserves_semantics() {
        let context = Context::create();
        let ir = r#"
            define internal i64 @mix_narrow(i8 noundef %a, i16 noundef %b, i32 noundef %c) {
            entry:
                %a64 = zext i8 %a to i64
                %b64 = zext i16 %b to i64
                %c64 = zext i32 %c to i64
                %m0 = mul i64 %a64, 257
                %m1 = xor i64 %m0, %b64
                %m2 = add i64 %m1, %c64
                ret i64 %m2
            }
            define internal i32 @rec_pair(i32 noundef %n, i32 noundef %acc) {
            entry:
                %done = icmp eq i32 %n, 0
                br i1 %done, label %base, label %step
            base:
                ret i32 %acc
            step:
                %nm1 = sub i32 %n, 1
                %nacc = add i32 %acc, %n
                %r = call i32 @rec_pair(i32 noundef %nm1, i32 noundef %nacc)
                ret i32 %r
            }
            define i64 @driver(i8 noundef %a, i16 noundef %b, i32 noundef %n) {
            entry:
                %r0 = call i64 @mix_narrow(i8 noundef %a, i16 noundef %b, i32 noundef %n)
                %r1 = call i32 @rec_pair(i32 noundef %n, i32 noundef 17)
                %r1_64 = zext i32 %r1 to i64
                %out = xor i64 %r0, %r1_64
                ret i64 %out
            }
        "#;
        let plain = parse(&context, ir);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        for seed in [0u64, 1, 42] {
            let obf = parse(&context, ir);
            let mut stats = ArgEncodeStats::default();
            let status = unsafe { lyra_arg_encode_module(obf.as_mut_ptr(), seed, 1, &mut stats) };
            assert_eq!(status, 0);
            assert_eq!(stats.functions_encoded, 2);
            assert_eq!(stats.param_pairs_packed, 2);
            // mix_narrow reduced from 3 params (i8, i16, i32) -> 2 params (i64, i32)
            assert_eq!(obf.get_function("mix_narrow").unwrap().count_params(), 2);
            // rec_pair reduced from 2 params (i32, i32) -> 1 param (i64)
            assert_eq!(obf.get_function("rec_pair").unwrap().count_params(), 1);
            // Packed i64 parameter must preserve noundef so downstream MBA passes
            // can prove definedness across unpacked parameters.
            let noundef_attr = inkwell::attributes::Attribute::get_named_enum_kind_id("noundef");
            assert!(
                obf.get_function("mix_narrow")
                    .unwrap()
                    .get_enum_attribute(inkwell::attributes::AttributeLoc::Param(0), noundef_attr)
                    .is_some(),
                "packed i64 param on mix_narrow must retain noundef"
            );
            assert!(
                obf.get_function("rec_pair")
                    .unwrap()
                    .get_enum_attribute(inkwell::attributes::AttributeLoc::Param(0), noundef_attr)
                    .is_some(),
                "packed i64 param on rec_pair must retain noundef"
            );
            assert!(
                obf.print_to_string()
                    .to_string()
                    .contains("!lyra.arg_encode"),
                "synthetic arg_encode decoder/encoder ops must be tagged with !lyra.arg_encode"
            );
            obf.verify().unwrap();
            let obf_eng = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type DriverFn = unsafe extern "C" fn(u8, u16, u32) -> i64;
                let p = plain_eng.get_function::<DriverFn>("driver").unwrap();
                let o = obf_eng.get_function::<DriverFn>("driver").unwrap();
                for (a, b, n) in [(0, 0, 0), (0xFF, 0xFFFF, 5), (0xA5, 0x1234, 12)] {
                    assert_eq!(o.call(a, b, n), p.call(a, b, n));
                }
            }
        }
    }

    #[test]
    fn tier42_vm_boundary_encodes_vm_caller_and_vm_callee_with_blinded_keys() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let context = Context::create();
        let ir = r#"
            @vm_tbl = private constant [1 x ptr] [ptr blockaddress(@vm_callee, %body)]

            declare i32 @rust_eh_personality(...)
            declare void @may_throw()

            ; Unused personality (common in rustc IR) must remain eligible for arg-encode + pack.
            define internal i64 @local_helper(i32 noundef %a, i32 noundef %b) personality ptr @rust_eh_personality {
            entry:
                %a64 = zext i32 %a to i64
                %b64 = zext i32 %b to i64
                %m = mul i64 %a64, 65537
                %x = xor i64 %m, %b64
                %out = add i64 %x, 991
                ret i64 %out
            }

            ; Itanium EH callee (invoke/landingpad/resume) is eligible for arg-encode.
            define internal i64 @eh_callee(i32 noundef %a) personality ptr @rust_eh_personality {
            entry:
                invoke void @may_throw() to label %ok unwind label %lpad
            ok:
                %z = zext i32 %a to i64
                ret i64 %z
            lpad:
                %lp = landingpad { ptr, i32 } cleanup
                resume { ptr, i32 } %lp
            }

            define internal i64 @vm_callee(i32 noundef %a, i32 noundef %b) "lyra.vm" {
            entry:
                %dst = load ptr, ptr @vm_tbl, align 8
                indirectbr ptr %dst, [label %body]
            body:
                %r = call i64 @local_helper(i32 noundef %a, i32 noundef %b)
                %out = xor i64 %r, 31337
                ret i64 %out
            }

            define i64 @driver(i32 noundef %a, i32 noundef %b) {
            entry:
                %r = call i64 @vm_callee(i32 noundef %a, i32 noundef %b)
                ret i64 %r
            }

            define i64 @eh_caller(i32 noundef %a) {
            entry:
                %r = call i64 @eh_callee(i32 noundef %a)
                ret i64 %r
            }
        "#;
        let plain = parse(&context, ir);
        super::super::util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for seed in [0u64, 1, 42] {
            let obf = parse(&context, ir);
            super::super::util::set_native_test_target(&obf);
            let mut stats = ArgEncodeStats::default();
            let status = unsafe { lyra_arg_encode_module(obf.as_mut_ptr(), seed, 1, &mut stats) };
            assert_eq!(status, 0);
            // local_helper, vm_callee, and Itanium eh_callee are all encoded.
            assert_eq!(stats.functions_encoded, 3);
            // Only local_helper is packed; vm_callee must NOT be spliced/packed because of blockaddress.
            assert_eq!(stats.param_pairs_packed, 1);
            assert_eq!(obf.get_function("local_helper").unwrap().count_params(), 1);
            assert_eq!(obf.get_function("vm_callee").unwrap().count_params(), 2);

            let ir_text = obf.print_to_string().to_string();
            // Keys inside lyra.vm (both caller and callee sites) are blinded via inline-asm barriers.
            assert!(
                ir_text.contains("lyra.pack.km.op") && ir_text.contains("lyra.ret.dkx.op"),
                "expected blinded pack/return keys inside lyra.vm caller:\n{ir_text}"
            );
            assert!(
                ir_text.contains("lyra.arg.dkx.op") && ir_text.contains("lyra.ret.ekm.op"),
                "expected blinded arg/return keys inside lyra.vm callee:\n{ir_text}"
            );
            obf.verify().unwrap();
            let obf_eng = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type DriverFn = unsafe extern "C" fn(u32, u32) -> i64;
                let p = plain_eng.get_function::<DriverFn>("driver").unwrap();
                let o = obf_eng.get_function::<DriverFn>("driver").unwrap();
                for (a, b) in [(0, 0), (1, 2), (0xdead_beef, 0xcafe_babe), (u32::MAX, 17)] {
                    assert_eq!(o.call(a, b), p.call(a, b), "seed={seed} a={a} b={b}");
                }
            }
        }

        // Cross-target object lowering across Linux x86-64, Linux ARM64, and Windows MSVC.
        super::super::util::init_llvm_test_targets();
        for (triple_str, cpu) in [
            ("x86_64-unknown-linux-gnu", "x86-64"),
            ("aarch64-unknown-linux-gnu", "generic"),
            ("x86_64-pc-windows-msvc", "x86-64"),
        ] {
            let obf = parse(&context, ir);
            let triple = TargetTriple::create(triple_str);
            let target = Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    cpu,
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::Default,
                    CodeModel::Default,
                )
                .unwrap();
            obf.set_triple(&triple);
            obf.set_data_layout(&tm.get_target_data().get_data_layout());
            let mut stats = ArgEncodeStats::default();
            assert_eq!(
                unsafe { lyra_arg_encode_module(obf.as_mut_ptr(), 42, 1, &mut stats) },
                0,
                "{triple_str}"
            );
            assert_eq!(stats.functions_encoded, 3, "{triple_str}");
            assert!(obf.verify().is_ok(), "{triple_str}");
            let obj = tm.write_to_memory_buffer(&obf, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "{triple_str}");
        }
    }

    #[test]
    fn tier53_non_vm_nonlinear_permutation_and_blinded_keys_with_msvc_eh_caller() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        use inkwell::values::AnyValue;
        let context = Context::create();
        let ir = r#"
            @tbl = private constant [16 x i32] [
                i32 305419896, i32 -1455048749, i32 1513922161, i32 -559038737,
                i32 2271560481, i32 19088743, i32 -1985229329, i32 4275878552,
                i32 1029384756, i32 2048392011, i32 3098765432, i32 -1201478343,
                i32 765432109, i32 1987654321, i32 2999888777, i32 3999777666
            ]

            define internal i32 @tbl_at(i32 noundef %idx) noinline {
            entry:
                %m = and i32 %idx, 15
                %p = getelementptr inbounds [16 x i32], ptr @tbl, i64 0, i32 %m
                %v = load i32, ptr %p, align 4
                ret i32 %v
            }

            define i32 @plain_caller(i32 noundef %x) {
            entry:
                %v = call i32 @tbl_at(i32 noundef %x)
                %r = xor i32 %v, %x
                ret i32 %r
            }
        "#;
        let plain = parse(&context, ir);
        super::super::util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        for seed in [0u64, 1, 42] {
            let obf = parse(&context, ir);
            super::super::util::set_native_test_target(&obf);
            let mut stats = ArgEncodeStats::default();
            assert_eq!(
                unsafe { lyra_arg_encode_module(obf.as_mut_ptr(), seed, 1, &mut stats) },
                0
            );
            assert_eq!(stats.functions_encoded, 1);
            let caller_ir = obf
                .get_function("plain_caller")
                .unwrap()
                .print_to_string()
                .to_string();
            // Non-VM caller must emit runtime-entangled opaque zero, shift-quadratic
            // round, and inline-asm blinded keys (never bare linear affine keys).
            assert!(
                caller_ir.contains("lyra.arg.zsq")
                    && caller_ir.contains("lyra.arg.e.sq")
                    && caller_ir.contains("lyra.arg.ekm.op")
                    && caller_ir.contains("lyra.ret.dkx.op"),
                "expected nonlinear blinded keys in non-VM caller:\n{caller_ir}"
            );
            let callee_ir = obf
                .get_function("tbl_at")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                callee_ir.contains("lyra.arg.d.sq")
                    && callee_ir.contains("lyra.arg.dkx.op")
                    && callee_ir.contains("lyra.ret.ekm.op"),
                "expected nonlinear blinded keys in non-VM callee:\n{callee_ir}"
            );
            obf.verify().unwrap();
            let obf_eng = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type CallerFn = unsafe extern "C" fn(u32) -> u32;
                let p = plain_eng.get_function::<CallerFn>("plain_caller").unwrap();
                let o = obf_eng.get_function::<CallerFn>("plain_caller").unwrap();
                for x in [0u32, 1, 11, 15, 16, 0x1234_5678, u32::MAX] {
                    assert_eq!(o.call(x), p.call(x), "seed={seed} x={x}");
                }
            }
        }

        // Windows MSVC EH caller: entry-color call site gets blinded keys and lowers to COFF.
        let msvc_ir = r#"
            declare i32 @__CxxFrameHandler3(...)
            declare void @may_throw()
            declare void @dtor(ptr) nounwind

            define internal i64 @local_mix(i64 noundef %a) noinline {
            entry:
                %r = xor i64 %a, 123456789012345
                ret i64 %r
            }

            define i64 @msvc_eh_caller(i64 noundef %x) personality ptr @__CxxFrameHandler3 {
            entry:
                %slot = alloca i64, align 8
                %v = call i64 @local_mix(i64 noundef %x)
                store i64 %v, ptr %slot, align 8
                invoke void @may_throw() to label %ok unwind label %ehcleanup
            ok:
                ret i64 %v
            ehcleanup:
                %cp = cleanuppad within none []
                call void @dtor(ptr %slot) [ "funclet"(token %cp) ]
                cleanupret from %cp unwind to caller
            }
        "#;
        super::super::util::init_llvm_test_targets();
        let msvc_mod = parse(&context, msvc_ir);
        let triple = TargetTriple::create("x86_64-pc-windows-msvc");
        let tm = Target::from_triple(&triple)
            .unwrap()
            .create_target_machine(
                &triple,
                "x86-64",
                "",
                OptimizationLevel::Aggressive,
                RelocMode::Default,
                CodeModel::Default,
            )
            .unwrap();
        msvc_mod.set_triple(&triple);
        msvc_mod.set_data_layout(&tm.get_target_data().get_data_layout());
        let mut stats = ArgEncodeStats::default();
        assert_eq!(
            unsafe { lyra_arg_encode_module(msvc_mod.as_mut_ptr(), 42, 1, &mut stats) },
            0
        );
        assert_eq!(stats.functions_encoded, 1);
        msvc_mod.verify().unwrap();
        let obj = tm
            .write_to_memory_buffer(&msvc_mod, FileType::Object)
            .unwrap();
        assert!(obj.as_slice().len() > 64);
    }

    #[test]
    fn tier60_cross_param_and_return_entanglement_with_pack_recursion_and_poison_safety() {
        let context = Context::create();
        let ir = r#"
            define internal i64 @packed_plus_extra(i32 noundef %a, i32 noundef %b, i64 %c, i32 %d) noinline {
            entry:
                %a64 = zext i32 %a to i64
                %b64 = zext i32 %b to i64
                %d64 = sext i32 %d to i64
                %t0 = mul i64 %a64, 11400714819323198485
                %t1 = xor i64 %t0, %b64
                %t2 = add i64 %t1, %c
                %out = xor i64 %t2, %d64
                ret i64 %out
            }

            define internal i32 @multi_rec(i32 %n, i32 %acc) noinline {
            entry:
                %done = icmp eq i32 %n, 0
                br i1 %done, label %base, label %step
            base:
                ret i32 %acc
            step:
                %nm1 = sub i32 %n, 1
                %nacc = xor i32 %acc, %n
                %nacc2 = add i32 %nacc, 37
                %r = call i32 @multi_rec(i32 %nm1, i32 %nacc2)
                ret i32 %r
            }

            define internal i32 @ignore_poison_first(i32 %unused_or_poison, i32 %live) noinline {
            entry:
                %r = add i32 %live, 12345
                ret i32 %r
            }

            define i64 @driver(i32 noundef %a, i32 noundef %b, i64 %c, i32 %d) {
            entry:
                %p = call i64 @packed_plus_extra(i32 noundef %a, i32 noundef %b, i64 %c, i32 %d)
                %n = and i32 %a, 7
                %rec = call i32 @multi_rec(i32 %n, i32 %d)
                %safe = call i32 @ignore_poison_first(i32 poison, i32 %d)
                %rec64 = zext i32 %rec to i64
                %safe64 = zext i32 %safe to i64
                %s0 = xor i64 %p, %rec64
                %out = add i64 %s0, %safe64
                ret i64 %out
            }
        "#;
        let plain = parse(&context, ir);
        super::super::util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for enable_pack in [0u32, 1u32] {
            let obf = parse(&context, ir);
            super::super::util::set_native_test_target(&obf);
            let mut stats = ArgEncodeStats::default();
            assert_eq!(
                unsafe { lyra_arg_encode_module(obf.as_mut_ptr(), 42, enable_pack, &mut stats) },
                0
            );
            assert_eq!(stats.functions_encoded, 3);
            assert_eq!(stats.returns_encoded, 3);
            obf.verify().unwrap();
            let text = obf.print_to_string().to_string();
            assert!(
                text.contains("lyra.arg.cm.out")
                    && text.contains("lyra.arg.dec.cm")
                    && text.contains("lyra.ret.cm")
                    && text.contains("lyra.ret.dec.cm"),
                "expected cross-param and return context entanglement (pack={enable_pack}):\n{text}"
            );
            let eng = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type DriverFn = unsafe extern "C" fn(u32, u32, u64, i32) -> u64;
                let p = plain_eng.get_function::<DriverFn>("driver").unwrap();
                let o = eng.get_function::<DriverFn>("driver").unwrap();
                for &(a, b, c, d) in &[
                    (0u32, 0u32, 0u64, 0i32),
                    (1, 2, 3, -5),
                    (7, u32::MAX, 0xdead_beef_cafe_babe, i32::MIN),
                    (0x1234_5678, 0x8765_4321, u64::MAX, i32::MAX),
                ] {
                    assert_eq!(
                        o.call(a, b, c, d),
                        p.call(a, b, c, d),
                        "pack={enable_pack} a={a} b={b} c={c} d={d}"
                    );
                }
            }
        }
    }

    #[test]
    fn tier66_itanium_eh_arg_encode_pack_and_invoke_callers_with_msvc_fail_closed() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let context = Context::create();
        let ir = r#"
            declare i32 @rust_eh_personality(...)
            declare void @may_throw(i32 noundef)

            ; Itanium EH callee with 2 narrow noundef params (packed) + i64 return,
            ; called via both `call` and `invoke` (unique-pred normal dest).
            define internal i64 @eh_pack_callee(i32 noundef %a, i32 noundef %b) personality ptr @rust_eh_personality {
            entry:
                invoke void @may_throw(i32 noundef %a) to label %ok unwind label %lpad
            ok:
                %a64 = zext i32 %a to i64
                %b64 = zext i32 %b to i64
                %m = mul i64 %a64, 1315423911
                %x = xor i64 %m, %b64
                ret i64 %x
            lpad:
                %lp = landingpad { ptr, i32 } cleanup
                resume { ptr, i32 } %lp
            }

            ; Itanium EH callee whose invoke caller has a critical multi-pred normal dest:
            ; params still pack/encode while return encoding safely skips.
            define internal i64 @eh_crit_callee(i32 noundef %a, i32 noundef %b) personality ptr @rust_eh_personality {
            entry:
                invoke void @may_throw(i32 noundef %a) to label %ok unwind label %lpad
            ok:
                %s = add i32 %a, %b
                %z = zext i32 %s to i64
                ret i64 %z
            lpad:
                %lp = landingpad { ptr, i32 } cleanup
                resume { ptr, i32 } %lp
            }

            define i64 @invoke_driver(i32 noundef %a, i32 noundef %b, i1 %flag) personality ptr @rust_eh_personality {
            entry:
                %c = call i64 @eh_pack_callee(i32 noundef %a, i32 noundef %b)
                %inv = invoke i64 @eh_pack_callee(i32 noundef %b, i32 noundef %a)
                    to label %norm unwind label %lpad
            norm:
                %sum = add i64 %c, %inv
                br i1 %flag, label %do_crit, label %merge
            do_crit:
                %crit = invoke i64 @eh_crit_callee(i32 noundef %a, i32 noundef %b)
                    to label %merge unwind label %lpad
            merge:
                %out = phi i64 [ %sum, %norm ], [ %crit, %do_crit ]
                ret i64 %out
            lpad:
                %lp = landingpad { ptr, i32 } cleanup
                resume { ptr, i32 } %lp
            }
        "#;
        let obf = parse(&context, ir);
        super::super::util::set_native_test_target(&obf);
        let mut stats = ArgEncodeStats::default();
        assert_eq!(
            unsafe { lyra_arg_encode_module(obf.as_mut_ptr(), 42, 1, &mut stats) },
            0
        );
        assert_eq!(stats.functions_encoded, 2);
        assert_eq!(stats.param_pairs_packed, 2);
        // Only eh_pack_callee encodes its return; eh_crit_callee skips return encoding due to multi-pred normal dest.
        assert_eq!(stats.returns_encoded, 1);
        assert_eq!(stats.calls_rewritten, 3);
        assert_eq!(
            obf.get_function("eh_pack_callee").unwrap().count_params(),
            1
        );
        assert_eq!(
            obf.get_function("eh_crit_callee").unwrap().count_params(),
            1
        );
        let text = obf.print_to_string().to_string();
        assert!(text.contains("invoke i64 @eh_pack_callee(i64"), "{text}");
        assert!(text.contains("invoke i64 @eh_crit_callee(i64"), "{text}");
        assert!(text.contains("lyra.ret.dec"), "{text}");
        obf.verify().unwrap();

        // Tier 75: Windows MSVC EH callee (with cleanuppad/catchswitch and
        // entry-color invoke caller) encodes & packs cleanly and lowers to
        // both x86_64 and aarch64 Windows MSVC COFF, while a callee invoked
        // inside a funclet (carrying a `"funclet"` operand bundle) stays fail-closed.
        let msvc_ir = r#"
            declare i32 @__CxxFrameHandler3(...)
            declare void @may_throw()
            declare void @use_i32(i32)

            define internal i64 @msvc_eh_callee(i32 noundef %a, i32 noundef %b) personality ptr @__CxxFrameHandler3 {
            entry:
                invoke void @may_throw() to label %ok unwind label %ehcleanup
            ok:
                %s = add i32 %a, %b
                %z = zext i32 %s to i64
                ret i64 %z
            ehcleanup:
                %cp = cleanuppad within none []
                call void @use_i32(i32 %a) [ "funclet"(token %cp) ]
                cleanupret from %cp unwind to caller
            }

            define internal i64 @msvc_funclet_called(i32 noundef %x) {
            entry:
                %z = zext i32 %x to i64
                ret i64 %z
            }

            define i64 @caller(i32 noundef %a, i32 noundef %b) personality ptr @__CxxFrameHandler3 {
            entry:
                %r = invoke i64 @msvc_eh_callee(i32 noundef %a, i32 noundef %b)
                        to label %done unwind label %ehcleanup
            done:
                ret i64 %r
            ehcleanup:
                %cp = cleanuppad within none []
                %ig = call i64 @msvc_funclet_called(i32 noundef %a) [ "funclet"(token %cp) ]
                cleanupret from %cp unwind to caller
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
            let mmod = parse(&context, msvc_ir);
            let triple = TargetTriple::create(triple_str);
            mmod.set_triple(&triple);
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
            mmod.set_data_layout(&inkwell::targets::TargetData::create(dl).get_data_layout());
            let mut mstats = ArgEncodeStats::default();
            assert_eq!(
                unsafe { lyra_arg_encode_module(mmod.as_mut_ptr(), 42, 1, &mut mstats) },
                0
            );
            assert_eq!(mstats.functions_encoded, 1);
            assert_eq!(mstats.params_encoded, 2);
            assert_eq!(mstats.param_pairs_packed, 1);
            assert_eq!(mstats.returns_encoded, 1);
            let mt = mmod.print_to_string().to_string();
            assert!(mt.contains("invoke i64 @msvc_eh_callee(i64"), "{mt}");
            assert!(mt.contains("call i64 @msvc_funclet_called(i32"), "{mt}");
            mmod.verify().unwrap();
            let obj = tm.write_to_memory_buffer(&mmod, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty());
        }
    }
}
