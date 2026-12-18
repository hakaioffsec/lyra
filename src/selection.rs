// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::Result;
use inkwell::attributes::AttributeLoc;
use inkwell::module::Module;
use inkwell::values::{AsValueRef, FunctionValue};
use llvm_sys::core::*;
use llvm_sys::prelude::LLVMValueRef;
use std::collections::HashSet;

const MARKER: &str = "lyra.no_obfuscate";
const MAX_NAMES: usize = 256;
const MAX_NAME_BYTES: usize = 4096;

pub(crate) fn validate_names(names: &[String]) -> Result<()> {
    validate_selector_names(names, "function")
}

pub(crate) fn validate_wide_names(names: &[String]) -> Result<()> {
    validate_selector_names(names, "wide-string-global")
}

fn validate_selector_names(names: &[String], kind: &str) -> Result<()> {
    anyhow::ensure!(
        names.len() <= MAX_NAMES,
        "at most 256 names per {kind} selector list"
    );
    for name in names {
        anyhow::ensure!(
            !name.is_empty() && name.len() <= MAX_NAME_BYTES && !name.contains('\0'),
            "{kind} selectors must contain 1..4096 UTF-8 bytes without NUL"
        );
    }
    Ok(())
}

/// Restrict existing eligibility, without changing ABI or permanent source policy.
/// The caller must keep the module and its excluded definitions alive until drop.
pub(crate) struct SelectionGuard<'ctx> {
    functions: Vec<FunctionValue<'ctx>>,
    globals: Vec<LLVMValueRef>,
    metadata_kind: u32,
}

impl<'ctx> SelectionGuard<'ctx> {
    /// # Safety
    /// Keep the module alive and do not remove its excluded functions or protected
    /// globals until the guard is dropped. Passes must honor both marker kinds.
    pub(crate) unsafe fn apply(
        module: &Module<'ctx>,
        include: &[String],
        exclude: &[String],
    ) -> Self {
        let included: HashSet<&[u8]> = include.iter().map(|name| name.as_bytes()).collect();
        let excluded_names: HashSet<&[u8]> = exclude.iter().map(|name| name.as_bytes()).collect();
        let mut selected = HashSet::new();
        for function in module.get_functions() {
            if function.count_basic_blocks() == 0 {
                continue;
            }
            let name = function.get_name().to_bytes();
            let excluded =
                (!included.is_empty() && !included.contains(name)) || excluded_names.contains(name);
            if !excluded {
                selected.insert(function.as_value_ref());
            }
        }
        unsafe { Self::apply_selected(module, &selected) }
    }

    /// # Safety
    /// Keep the module alive and do not remove its excluded functions or protected
    /// globals until the guard is dropped. Every defined function not in `selected`
    /// (as well as any source `lyra.no_obfuscate` function) is protected along with
    /// its reachable constant globals/aliases until the guard drops.
    pub(crate) unsafe fn apply_selected(
        module: &Module<'ctx>,
        selected: &HashSet<LLVMValueRef>,
    ) -> Self {
        let context = module.get_context();
        let metadata_kind = unsafe {
            LLVMGetMDKindIDInContext(context.raw(), MARKER.as_ptr().cast(), MARKER.len() as u32)
        };
        let mut guard = Self {
            functions: Vec::new(),
            globals: Vec::new(),
            metadata_kind,
        };
        let mut pending = Vec::new();
        for function in module.get_functions() {
            if function.count_basic_blocks() == 0 {
                continue;
            }
            let source_opt_out = function
                .get_string_attribute(AttributeLoc::Function, MARKER)
                .is_some();
            let excluded = source_opt_out || !selected.contains(&function.as_value_ref());
            if !excluded {
                continue;
            }
            if !source_opt_out {
                function.add_attribute(
                    AttributeLoc::Function,
                    context.create_string_attribute(MARKER, ""),
                );
                guard.functions.push(function);
            }
            // Function operands also include personality, prefix and prologue data.
            unsafe {
                push_constant_operands(function.as_value_ref(), &mut pending);
            }
            // Scan every instruction, including operands in unreachable blocks and
            // bundles. Do not follow selected callees into their bodies.
            for block in function.get_basic_blocks() {
                for instruction in block.get_instructions() {
                    unsafe {
                        push_constant_operands(instruction.as_value_ref(), &mut pending);
                    }
                }
            }
        }
        let mut visited = HashSet::new();
        while let Some(value) = pending.pop() {
            if !visited.insert(value) {
                continue;
            }
            unsafe {
                if !LLVMIsAFunction(value).is_null() || !LLVMIsABlockAddress(value).is_null() {
                    continue;
                }
                if !LLVMIsAGlobalVariable(value).is_null() {
                    if !has_metadata(value) {
                        let node = LLVMMDNodeInContext2(context.raw(), std::ptr::null_mut(), 0);
                        LLVMGlobalSetMetadata(value, metadata_kind, node);
                        guard.globals.push(value);
                    }
                    let initializer = LLVMGetInitializer(value);
                    if !initializer.is_null() {
                        pending.push(initializer);
                    }
                } else if !LLVMIsAGlobalAlias(value).is_null() {
                    pending.push(LLVMAliasGetAliasee(value));
                } else {
                    push_constant_operands(value, &mut pending);
                }
            }
        }
        guard
    }
}

unsafe fn push_constant_operands(value: LLVMValueRef, pending: &mut Vec<LLVMValueRef>) {
    for index in 0..LLVMGetNumOperands(value) {
        let operand = LLVMGetOperand(value, index as u32);
        if !operand.is_null() && !LLVMIsAConstant(operand).is_null() {
            pending.push(operand);
        }
    }
}

unsafe fn has_metadata(global: LLVMValueRef) -> bool {
    unsafe extern "C" {
        fn lyra_global_is_protected(global: LLVMValueRef) -> bool;
    }
    unsafe { lyra_global_is_protected(global) }
}

impl Drop for SelectionGuard<'_> {
    fn drop(&mut self) {
        for function in &self.functions {
            function.remove_string_attribute(AttributeLoc::Function, MARKER);
        }
        for &global in &self.globals {
            unsafe {
                LLVMGlobalEraseMetadata(global, self.metadata_kind);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::context::Context;
    use inkwell::memory_buffer::MemoryBuffer;

    #[test]
    fn exact_names_and_exclusion_precedence_restore_on_success() {
        let context = Context::create();
        let module = context.create_module("exact names");
        let names = [
            " spaces\tquotes'\"雪 ".to_owned(),
            "--leading-hyphen".into(),
            format!("{}a", "x".repeat(1100)),
            format!("{}b", "x".repeat(1100)),
        ];
        let builder = context.create_builder();
        for name in &names {
            let function = module.add_function(name, context.void_type().fn_type(&[], false), None);
            builder.position_at_end(context.append_basic_block(function, "entry"));
            builder.build_return(None).unwrap();
        }
        let before = module.print_to_string().to_string();
        {
            let _guard = unsafe {
                SelectionGuard::apply(
                    &module,
                    &[names[0].clone(), names[2].clone(), names[3].clone()],
                    &[names[3].clone()],
                )
            };
            for (index, name) in names.iter().enumerate() {
                assert_eq!(
                    module
                        .get_function(name)
                        .unwrap()
                        .get_string_attribute(AttributeLoc::Function, MARKER)
                        .is_some(),
                    index == 1 || index == 3
                );
            }
        }
        assert_eq!(module.print_to_string().to_string(), before);
    }

    #[test]
    fn selectors_bound_bytes_not_characters_and_keep_exact_names() {
        for invalid in [
            vec![String::new()],
            vec!["a\0b".into()],
            vec!["雪".repeat(1366)],
            vec!["a".into(); 257],
        ] {
            assert!(validate_names(&invalid).is_err());
        }
        validate_names(&[
            " ".into(),
            "--flag".into(),
            "雪'\"".into(),
            "x".repeat(4096),
        ])
        .unwrap();
    }

    #[test]
    fn restoration_preserves_source_marks_and_does_not_follow_selected_callees() {
        let context = Context::create();
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                br#"
            @shared = private constant i32 7
            @kept = private constant i32 8, !lyra.no_obfuscate !0
            @selected_only = private constant i32 9
            @table = private constant ptr getelementptr (i8, ptr @alias, i64 1)
            @alias = internal alias i32, ptr @shared
            define ptr @excluded() { call void @selected()
                ret ptr @table }
            define void @selected() { %x = load i32, ptr @selected_only
                ret void }
            define ptr @source() "lyra.no_obfuscate"="source-value" { ret ptr @kept }
            declare void @declaration()
            !0 = !{i32 17}
        "#,
                "selection",
            ))
            .unwrap();
        module.verify().unwrap();
        let before = module.print_to_string().to_string();
        for _ in 0..2 {
            let result: Result<()> = (|| {
                let _guard = unsafe {
                    SelectionGuard::apply(&module, &["selected".into(), "source".into()], &[])
                };
                assert!(module
                    .get_function("excluded")
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, MARKER)
                    .is_some());
                assert!(module
                    .get_function("selected")
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, MARKER)
                    .is_none());
                assert!(module
                    .get_function("declaration")
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, MARKER)
                    .is_none());
                for global in ["shared", "table", "kept"] {
                    assert!(unsafe {
                        has_metadata(module.get_global(global).unwrap().as_value_ref())
                    });
                }
                assert!(!unsafe {
                    has_metadata(module.get_global("selected_only").unwrap().as_value_ref())
                });
                anyhow::bail!("pipeline failure")
            })();
            assert!(result.is_err());
            assert_eq!(module.print_to_string().to_string(), before);
        }
    }
}
