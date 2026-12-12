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
    skipped: [u64; 8],
}

unsafe extern "C" {
    fn lyra_arg_encode_module(module: LLVMModuleRef, seed: u64, stats: *mut ArgEncodeStats) -> i32;
}

pub fn apply<'ctx>(_context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    println!("[*] Applying Argument/Return Encoding...");
    let mut rng = seed::for_pass(
        "arg_encode",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut stats = ArgEncodeStats::default();
    let status = unsafe { lyra_arg_encode_module(module.as_mut_ptr(), rng.random(), &mut stats) };
    let ok = status == 0;
    if coverage::enabled() {
        let mut counts = Counts::default();
        counts.considered = stats.considered as usize;
        counts.eligible = stats.eligible as usize;
        counts.transformed = stats.functions_encoded as usize;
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
                "\"complete\":{},\"params_encoded\":{},\"returns_encoded\":{},\"calls_rewritten\":{},\"instructions_added\":{},",
                ok,
                stats.params_encoded,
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
    println!(
        "        Encoded {} function(s) ({} param(s), {} return(s), {} call site(s), {} added IR instructions)",
        stats.functions_encoded,
        stats.params_encoded,
        stats.returns_encoded,
        stats.calls_rewritten,
        stats.instructions_added,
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
        let status = unsafe { lyra_arg_encode_module(obf.as_mut_ptr(), 42, &mut stats) };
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
            unsafe { lyra_arg_encode_module(obf.as_mut_ptr(), 99, &mut stats2) },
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
            unsafe { lyra_arg_encode_module(module.as_mut_ptr(), 7, &mut stats) },
            0
        );
        assert_eq!(stats.functions_encoded, 0);
        assert_eq!(stats.skipped[4], 2);
        assert_eq!(module.print_to_string(), before);
    }
}
