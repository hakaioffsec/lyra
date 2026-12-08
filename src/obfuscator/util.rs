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

use inkwell::attributes::AttributeLoc;
use inkwell::module::{Linkage, Module};
use inkwell::values::{AsValueRef, FunctionValue, InstructionOpcode};

/// Native execution fixtures need the host ABI and symbol mangling, not only
/// a pointer width. In particular, Mach-O JIT symbols require its `m:o` layout.
/// Deliberately non-native layout tests must not call this helper.
#[cfg(test)]
pub(crate) fn set_native_test_target(module: &Module) {
    use inkwell::targets::{CodeModel, InitializationConfig, RelocMode, Target, TargetMachine};
    use inkwell::OptimizationLevel;
    Target::initialize_native(&InitializationConfig::default()).expect("native LLVM target");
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

/// Returns true if the function should be left alone entirely by a pass
/// that alters control flow or instruction selection.
///
/// Skip rules:
/// - Declarations (no body).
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
    if function.count_basic_blocks() == 0
        || !matches!(
            function.get_linkage(),
            Linkage::External | Linkage::Internal | Linkage::Private
        )
        || !unsafe { llvm_sys::comdat::LLVMGetComdat(function.as_value_ref()) }.is_null()
        || function
            .get_string_attribute(AttributeLoc::Function, "lyra.vm")
            .is_some()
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

    for bb in function.get_basic_blocks() {
        for inst in bb.get_instructions() {
            match inst.get_opcode() {
                InstructionOpcode::LandingPad
                | InstructionOpcode::CatchPad
                | InstructionOpcode::CleanupPad
                | InstructionOpcode::CatchSwitch => return true,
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
        advanced_mba, array_encoding, block_outline, constant_blinding, control_flow_flatten,
        gep_offset, indirect_branch, indirect_call, indirect_global, mba, opaque_predicates,
        shuffle_blocks,
    };
    use inkwell::context::Context;
    use inkwell::memory_buffer::MemoryBuffer;

    #[test]
    fn coalesced_definitions_retain_bodies_and_have_no_private_tables() {
        type Pass = for<'ctx> fn(&'ctx Context, &mut Module<'ctx>) -> anyhow::Result<()>;
        let passes: [Pass; 12] = [
            advanced_mba::apply,
            array_encoding::apply,
            block_outline::apply,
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
