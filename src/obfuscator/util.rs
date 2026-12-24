// Copyright (c) 2025 Hakai Offensive Security.
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU General Public License as published by the
// Free Software Foundation, either version 3 or (at your option) any later
// version. See LICENSE and the generated-output permission in LICENSE-EXCEPTION.md.
//
// Shared helpers used across obfuscation passes.
//
// The logic here was salvaged from the legacy (pre-rewrite) passes — the
// actual transformation code of the old instruction-sub / BCF / CFF passes
// was deleted for quality reasons, but their rules for deciding *which*
// functions and basic blocks are safe to touch are still worth keeping
// because every CFG-altering pass needs them.
//
// Most helpers are currently unused (no passes built on top yet); this
// module is a library of reusable building blocks for ROADMAP Sprint 1+
// passes. The `#![allow(dead_code)]` is intentional.
#![allow(dead_code)]

use std::collections::HashSet;

use inkwell::attributes::AttributeLoc;
use inkwell::module::{Linkage, Module};
use inkwell::values::{AsValueRef, FunctionValue, GlobalValue, InstructionOpcode};
use llvm_sys::prelude::{LLVMBasicBlockRef, LLVMValueRef};

unsafe extern "C" {
    fn lyra_collect_windows_entry_blocks(
        function: LLVMValueRef,
        out_blocks: *mut LLVMBasicBlockRef,
        capacity: u32,
    ) -> i32;
}

/// Native execution fixtures need the host ABI and symbol mangling, not only
/// a pointer width. In particular, Mach-O JIT symbols require its `m:o` layout.
/// Deliberately non-native layout tests must not call this helper.
#[cfg(test)]
pub(crate) fn init_llvm_test_targets() {
    use inkwell::targets::{InitializationConfig, Target};
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        Target::initialize_native(&InitializationConfig::default()).expect("native LLVM target");
        Target::initialize_x86(&InitializationConfig::default());
        Target::initialize_aarch64(&InitializationConfig::default());
    });
}

#[cfg(test)]
pub(crate) fn set_native_test_target(module: &Module) {
    use inkwell::targets::{CodeModel, RelocMode, Target, TargetMachine};
    use inkwell::OptimizationLevel;
    init_llvm_test_targets();
    let triple = TargetMachine::get_default_triple();
    let machine = Target::from_triple(&triple)
        .expect("native target triple")
        .create_target_machine(
            &triple,
            "generic",
            "",
            OptimizationLevel::None,
            RelocMode::Default,
            CodeModel::Default,
        )
        .expect("native target machine");
    module.set_triple(&triple);
    module.set_data_layout(&machine.get_target_data().get_data_layout());
}

/// Global metadata lookup stays in LLVM rather than copying every attachment.
pub(super) fn is_protected_global(global: GlobalValue<'_>) -> bool {
    unsafe extern "C" {
        fn lyra_global_is_protected(global: llvm_sys::prelude::LLVMValueRef) -> bool;
    }
    unsafe { lyra_global_is_protected(global.as_value_ref()) }
}

/// Returns true if the function should be left alone entirely by a pass
/// that alters control flow or instruction selection.
///
/// Skip rules:
/// - Declarations (no body).
/// - Explicit or temporary policy opt-outs (`lyra.no_obfuscate`).
/// - COMDAT and non-unique definitions (weak/linkonce/available-externally).
///   Private tables or blockaddresses must not outlive a discarded definition,
///   and randomized bodies must not violate ExactMatch/SameSize selection.
/// - Virtualized functions (`lyra.vm`): their interpreter and register state
///   form one execution model, not new candidates for subsequent passes.
/// - Generated runtime helpers (`lyra.runtime`), whose loader contracts must
///   not be changed by subsequent obfuscation passes.
/// - LLVM intrinsics (`llvm.*`).
/// - `rust_eh_personality` (the Rust language runtime personality
///   function — touching it breaks unwinding).
/// - Any function containing an exception-handling pad (`landingpad`,
///   `catchpad`, `cleanuppad`, `catchswitch`). MSVC SEH and Itanium
///   EH both attach metadata that most transformation passes can't
///   preserve correctly.
/// - Any function that calls `llvm.coro.begin` — coroutine splitting
///   runs much later in the pipeline and expects the IR in a very
///   specific shape.
pub fn should_skip_function(function: &FunctionValue) -> bool {
    should_skip_function_inner(function, false, false)
}

/// Like `should_skip_function`, but permits functions containing exception-
/// handling pads (`landingpad`, `catchpad`, `cleanuppad`, `catchswitch`).
/// Only safe for local non-CFG, non-unwinding rewrites such as `array_encoding`,
/// which never split basic blocks or alter unwind edges.
pub fn should_skip_function_allowing_eh(function: &FunctionValue) -> bool {
    should_skip_function_inner(function, true, false)
}

/// Like `should_skip_function`, but permits virtualized functions (`lyra.vm`).
/// Only safe for call-site boundary passes such as `indirect_call` that rewrite
/// direct callee operands without altering VM dispatch blocks or blockaddresses.
pub fn should_skip_function_allowing_vm(function: &FunctionValue) -> bool {
    should_skip_function_inner(function, false, true)
}

/// Like `should_skip_function`, but permits both exception-handling pads and
/// virtualized functions (`lyra.vm`). Used by call-site boundary passes that
/// respect Windows MSVC funclet coloring via `windows_eh_entry_blocks`.
pub fn should_skip_function_allowing_eh_and_vm(function: &FunctionValue) -> bool {
    should_skip_function_inner(function, true, true)
}

/// Returns true if `function` contains any Windows MSVC EH pad instruction
/// (`catchpad`, `cleanuppad`, `catchswitch`).
pub fn has_windows_eh_pads(function: &FunctionValue) -> bool {
    for bb in function.get_basic_block_iter() {
        for inst in bb.get_instructions() {
            if matches!(
                inst.get_opcode(),
                InstructionOpcode::CatchPad
                    | InstructionOpcode::CleanupPad
                    | InstructionOpcode::CatchSwitch
            ) {
                return true;
            }
        }
    }
    false
}

/// For functions containing Windows MSVC EH pads (`catchswitch`, `catchpad`,
/// `cleanuppad`), computes LLVM's exact `colorEHFunclets` set of non-EHPad
/// basic blocks whose sole funclet color is the function entry block (safe for
/// un-bundled calls and inline asm). Returns `None` when the function has no
/// Windows EH pads (including Itanium `landingpad` EH), meaning no funclet
/// block filtering is required. Fails closed to `Some(empty)` on error.
pub fn windows_eh_entry_blocks(function: &FunctionValue) -> Option<HashSet<usize>> {
    if !has_windows_eh_pads(function) {
        return None;
    }
    let cap = function.count_basic_blocks() as usize;
    let mut buf: Vec<LLVMBasicBlockRef> = vec![std::ptr::null_mut(); cap];
    let rc = unsafe {
        lyra_collect_windows_entry_blocks(function.as_value_ref(), buf.as_mut_ptr(), cap as u32)
    };
    if rc <= 0 || (rc as usize) > cap {
        return Some(HashSet::new());
    }
    Some(
        buf.into_iter()
            .take(rc as usize)
            .map(|bb| bb as usize)
            .collect(),
    )
}

fn should_skip_function_inner(function: &FunctionValue, allow_eh: bool, allow_vm: bool) -> bool {
    if function.get_first_basic_block().is_none()
        || !matches!(
            function.get_linkage(),
            Linkage::External | Linkage::Internal | Linkage::Private
        )
        || !unsafe { llvm_sys::comdat::LLVMGetComdat(function.as_value_ref()) }.is_null()
        || function
            .get_string_attribute(AttributeLoc::Function, "lyra.no_obfuscate")
            .is_some()
        || (!allow_vm
            && function
                .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                .is_some())
        || function
            .get_string_attribute(AttributeLoc::Function, "lyra.runtime")
            .is_some()
    {
        return true;
    }

    if let Ok(name) = function.get_name().to_str() {
        if name.starts_with("llvm.") || name == "rust_eh_personality" {
            return true;
        }
    }

    for bb in function.get_basic_block_iter() {
        for inst in bb.get_instructions() {
            match inst.get_opcode() {
                InstructionOpcode::LandingPad
                | InstructionOpcode::CatchPad
                | InstructionOpcode::CleanupPad
                | InstructionOpcode::CatchSwitch
                    if !allow_eh =>
                {
                    return true;
                }
                InstructionOpcode::Call => {
                    if callee_name_matches(&inst, |n| n.starts_with("llvm.coro.")) {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }

    false
}

/// Returns true if the call instruction's callee is a function whose name
/// passes `pred`. Used to filter out calls to specific intrinsics without
/// walking the whole module.
fn callee_name_matches<F>(inst: &inkwell::values::InstructionValue, pred: F) -> bool
where
    F: Fn(&str) -> bool,
{
    let n = inst.get_num_operands();
    if n == 0 {
        return false;
    }
    // On a `call`, the last operand is the callee.
    let Some(op) = inst.get_operand(n - 1) else {
        return false;
    };
    let Some(val) = op.value() else {
        return false;
    };
    unsafe {
        use llvm_sys::core::LLVMIsAFunction;
        let raw = val.as_value_ref();
        if LLVMIsAFunction(raw).is_null() {
            return false;
        }
        let func = match FunctionValue::new(raw) {
            Some(f) => f,
            None => return false,
        };
        if let Ok(name) = func.get_name().to_str() {
            pred(name)
        } else {
            false
        }
    }
}

/// Verify the whole module after a pass finishes. On failure, prints the
/// LLVM-reported errors to stderr and returns `Err`. Callers can choose
/// to bail or to continue.
#[allow(dead_code)]
pub fn verify_module(module: &Module) -> anyhow::Result<()> {
    module
        .verify()
        .map_err(|e| anyhow::anyhow!("module verification failed: {}", e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obfuscator::{
        advanced_mba, array_encoding, block_duplicate, block_outline, constant_blinding,
        control_flow_flatten, function_merge, gep_offset, indirect_branch, indirect_call,
        indirect_global, mba, nonlinear_mba, opaque_predicates, shuffle_blocks, virtualization,
    };
    use inkwell::context::Context;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::values::AnyValue;
    use inkwell::OptimizationLevel;

    #[test]
    fn function_policy_preserves_bodies_while_selected_neighbors_execute() {
        type Pass = for<'ctx> fn(&'ctx Context, &mut Module<'ctx>) -> anyhow::Result<()>;
        let passes: [(&str, Pass); 20] = [
            ("mba", mba::apply),
            ("advanced-mba", advanced_mba::apply),
            ("nonlinear-mba", nonlinear_mba::apply),
            ("outline", block_outline::apply),
            ("duplicate", block_duplicate::apply),
            ("constant", constant_blinding::apply),
            ("flatten", control_flow_flatten::apply),
            ("gep", gep_offset::apply),
            ("branch", indirect_branch::apply),
            ("call", indirect_call::apply),
            ("global", indirect_global::apply),
            ("opaque", opaque_predicates::apply),
            ("vm", |context, module| {
                virtualization::apply(
                    context,
                    module,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    virtualization::DEFAULT_MAX_FUNCTIONS,
                )
            }),
            ("vm-superinstructions", |context, module| {
                virtualization::apply(
                    context,
                    module,
                    true,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    virtualization::DEFAULT_MAX_FUNCTIONS,
                )
            }),
            ("vm-handler-diversify", |context, module| {
                virtualization::apply(
                    context,
                    module,
                    false,
                    true,
                    false,
                    false,
                    false,
                    false,
                    false,
                    virtualization::DEFAULT_MAX_FUNCTIONS,
                )
            }),
            ("vm-handler-nonlinear", |context, module| {
                virtualization::apply(
                    context,
                    module,
                    false,
                    true,
                    false,
                    true,
                    false,
                    false,
                    false,
                    virtualization::DEFAULT_MAX_FUNCTIONS,
                )
            }),
            ("vm-keyed-bytecode", |context, module| {
                virtualization::apply(
                    context,
                    module,
                    false,
                    false,
                    true,
                    false,
                    false,
                    false,
                    false,
                    virtualization::DEFAULT_MAX_FUNCTIONS,
                )
            }),
            ("vm-opaque-dispatch", |context, module| {
                virtualization::apply(
                    context,
                    module,
                    false,
                    false,
                    true,
                    false,
                    true,
                    false,
                    false,
                    virtualization::DEFAULT_MAX_FUNCTIONS,
                )
            }),
            ("vm-threaded-dispatch", |context, module| {
                virtualization::apply(
                    context,
                    module,
                    false,
                    false,
                    true,
                    false,
                    true,
                    true,
                    false,
                    virtualization::DEFAULT_MAX_FUNCTIONS,
                )
            }),
            ("vm-skip-loops", |context, module| {
                virtualization::apply(
                    context,
                    module,
                    false,
                    false,
                    true,
                    false,
                    true,
                    false,
                    true,
                    virtualization::DEFAULT_MAX_FUNCTIONS,
                )
            }),
        ];
        let mut ir = String::from(
            "@cell = internal global i32 17\n\
             define internal i32 @leaf(i32 %x) { ret i32 %x }\n",
        );
        for (name, attributes) in [("protected", "\"lyra.no_obfuscate\""), ("selected", "")] {
            ir.push_str(&format!(
                "define i32 @{name}(i32 noundef %x, i32 noundef %y, ptr %base) {attributes} {{\n\
                 entry:\n\
                 %ptr = getelementptr i32, ptr %base, i64 1\n\
                 %loaded = load i32, ptr %ptr\n\
                 %global = load i32, ptr @cell\n\
                 %call = call i32 @leaf(i32 %x)\n\
                 %condition = icmp ult i32 %x, %y\n\
                 br i1 %condition, label %yes, label %no\n\
                 yes:\n\
                 %a = add i32 %x, %y\n%b = xor i32 %a, 90\n\
                 %c = add i32 %b, %x\n%d = xor i32 %c, %y\n\
                 %e = add i32 %d, 17\n%f = xor i32 %e, 33\n\
                 %g = add i32 %f, %x\n%h = xor i32 %g, %y\n\
                 br label %end\n\
                 no:\n%other = sub i32 %x, %y\nbr label %end\n\
                 end:\n%choice = phi i32 [%h, %yes], [%other, %no]\n\
                 %r0 = add i32 %choice, %loaded\n%r1 = add i32 %r0, %global\n\
                 %r2 = add i32 %r1, %call\nret i32 %r2\n}}\n"
            ));
        }
        for (name, pass) in passes {
            let context = Context::create();
            let mut module = context
                .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                    ir.as_bytes(),
                    "function-policy",
                ))
                .unwrap();
            set_native_test_target(&module);
            module.verify().unwrap();
            let plain_module = module.clone();
            let plain = plain_module
                .create_jit_execution_engine(OptimizationLevel::None)
                .unwrap();
            let protected = module.get_function("protected").unwrap();
            let selected = module.get_function("selected").unwrap();
            let protected_before = protected.print_to_string();
            let selected_before = selected.print_to_string();
            pass(&context, &mut module).unwrap();
            module.verify().unwrap();
            assert_eq!(protected.print_to_string(), protected_before, "{name}");
            assert_ne!(selected.print_to_string(), selected_before, "{name}");
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::None)
                .unwrap();
            unsafe {
                type Probe = unsafe extern "C" fn(u32, u32, *const u32) -> u32;
                for function in ["protected", "selected"] {
                    let original = plain.get_function::<Probe>(function).unwrap();
                    let transformed = engine.get_function::<Probe>(function).unwrap();
                    for x in [0u32, 1, 42, u32::MAX] {
                        for y in [0u32, 7, u32::MAX] {
                            let branch = if x < y {
                                let a = x.wrapping_add(y) ^ 90;
                                let b = a.wrapping_add(x) ^ y;
                                let c = b.wrapping_add(17) ^ 33;
                                c.wrapping_add(x) ^ y
                            } else {
                                x.wrapping_sub(y)
                            };
                            let expected = branch.wrapping_add(30).wrapping_add(x);
                            let data = [99, 13];
                            assert_eq!(original.call(x, y, data.as_ptr()), expected);
                            assert_eq!(
                                transformed.call(x, y, data.as_ptr()),
                                expected,
                                "{name}: {function}({x}, {y})"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn coalesced_definitions_retain_bodies_and_have_no_private_tables() {
        type Pass = for<'ctx> fn(&'ctx Context, &mut Module<'ctx>) -> anyhow::Result<()>;
        let passes: [Pass; 15] = [
            advanced_mba::apply,
            nonlinear_mba::apply,
            array_encoding::apply,
            function_merge::apply,
            block_outline::apply,
            block_duplicate::apply,
            constant_blinding::apply,
            control_flow_flatten::apply,
            gep_offset::apply,
            indirect_branch::apply,
            indirect_call::apply,
            indirect_global::apply,
            mba::apply,
            opaque_predicates::apply,
            shuffle_blocks::apply,
        ];
        let mut ir = String::from(
            "$any = comdat any\n$exact = comdat exactmatch\n$sized = comdat samesize\n\
             @coalesced_probe = private global i32 17\n\
             @array_probe = private constant [2 x i32] [i32 123, i32 456]\ndeclare i32 @callee(i32)\n",
        );
        for (index, (linkage, group)) in [
            ("linkonce", ""),
            ("linkonce_odr", ""),
            ("weak", ""),
            ("weak_odr", ""),
            ("available_externally", ""),
            ("", "comdat($any)"),
            ("", "comdat($exact)"),
            ("", "comdat($sized)"),
        ]
        .into_iter()
        .enumerate()
        {
            ir.push_str(&format!(
                "define {linkage} i32 @f{index}(i32 noundef %x, i32 noundef %y, ptr %base) {group} {{\n\
                 entry:\n%field = getelementptr i32, ptr %base, i64 1\n%loaded = load i32, ptr %field\n\
                 %global = load i32, ptr @coalesced_probe\n%array = load i32, ptr @array_probe\n\
                 %sum = add i32 %x, %y\n%local = add i32 %sum, %loaded\n\
                 %combined = add i32 %local, %global\n%a = add i32 %combined, %array\n%c = icmp eq i32 %a, 42\n\
                 br i1 %c, label %yes, label %no\n\
                 yes:\n%r = call i32 @callee(i32 %a)\nret i32 %r\n\
                 no:\n%v = xor i32 %a, 12345\nret i32 %v\n}}\n"
            ));
        }
        for pass in passes {
            let context = Context::create();
            let mut bytes = ir.as_bytes().to_vec();
            bytes.push(0);
            let mut module = context
                .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                    &bytes,
                    "coalesced-functions",
                ))
                .unwrap();
            module.verify().unwrap();
            set_native_test_target(&module);
            let before = module.print_to_string();
            pass(&context, &mut module).unwrap();
            module.verify().unwrap();
            assert_eq!(module.print_to_string(), before);
            // Ordinary exported definitions must remain eligible.
            let external =
                module.add_function("exported", context.void_type().fn_type(&[], false), None);
            let block = context.append_basic_block(external, "entry");
            let builder = context.create_builder();
            builder.position_at_end(block);
            builder.build_return(None).unwrap();
            assert!(!should_skip_function(&external));
        }
    }
}
