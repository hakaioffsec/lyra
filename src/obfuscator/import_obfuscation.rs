// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Explicit, provider-anchored import resolution. The native bridge owns LLVM
//! eligibility and rewriting; this boundary validates configuration, verifies
//! modules, supplies the pass-specific seed, and accounts for every mapping.

use std::ffi::{c_char, CString};
use std::fmt;
use std::str::FromStr;

use anyhow::{bail, ensure, Result};
use inkwell::context::Context;
use inkwell::module::Module;
use llvm_sys::prelude::LLVMModuleRef;
use rand::RngExt;

use super::coverage::{self, Counts};
use super::seed;

const MAX_MAPPINGS: usize = 64;
const MAX_NAME_BYTES: usize = 128;
const UNREPORTED: u64 = u64::MAX;
const REASONS: [&str; 14] = [
    "transformed",
    "not_present",
    "not_declaration",
    "unsafe_symbol",
    "missing_anchor",
    "unsafe_anchor",
    "unsupported_target",
    "unsupported_use",
    "unsafe_abi",
    "startup_dependency",
    "effect_contract",
    "budget",
    "runtime_conflict",
    "unused_import",
];

/// An ordinary exported function and a separate, retained provider import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportMapping {
    pub symbol: String,
    pub anchor: String,
}

fn identifier(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_NAME_BYTES
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

impl FromStr for ImportMapping {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let (symbol, anchor) = value
            .split_once('=')
            .ok_or_else(|| "import mapping must be SYMBOL=ANCHOR".to_owned())?;
        if !identifier(symbol) || !identifier(anchor) {
            return Err(format!(
                "import mapping {value:?} requires ASCII C identifiers of 1..={MAX_NAME_BYTES} bytes"
            ));
        }
        if symbol == anchor {
            return Err(format!("import {symbol} cannot be its own provider anchor"));
        }
        Ok(Self {
            symbol: symbol.to_owned(),
            anchor: anchor.to_owned(),
        })
    }
}

impl fmt::Display for ImportMapping {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(output, "{}={}", self.symbol, self.anchor)
    }
}

/// Validate the complete configuration before opening or changing any module.
/// Anchors may be shared, but cannot themselves be selected targets.
pub fn validate_mappings(mappings: &[ImportMapping]) -> Result<()> {
    ensure!(
        !mappings.is_empty(),
        "--import-obfuscate requires at least one --import-map SYMBOL=ANCHOR"
    );
    ensure!(
        mappings.len() <= MAX_MAPPINGS,
        "at most {MAX_MAPPINGS} import mappings are supported"
    );
    for (index, mapping) in mappings.iter().enumerate() {
        ensure!(
            identifier(&mapping.symbol) && identifier(&mapping.anchor),
            "import mapping {mapping} requires ASCII C identifiers of 1..={MAX_NAME_BYTES} bytes"
        );
        ensure!(
            mapping.symbol != mapping.anchor,
            "import {} cannot be its own provider anchor",
            mapping.symbol
        );
        ensure!(
            !mappings[..index]
                .iter()
                .any(|previous| previous.symbol == mapping.symbol),
            "duplicate import mapping for {}",
            mapping.symbol
        );
        ensure!(
            !mappings.iter().any(|other| other.symbol == mapping.anchor),
            "provider anchor {} is also a selected import",
            mapping.anchor
        );
    }
    Ok(())
}

#[repr(C)]
struct ImportSpec {
    symbol: *const c_char,
    anchor: *const c_char,
}

// Keep field order and widths synchronized with the native bulk bridge.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct ImportStats {
    reason: u64,
    calls: u64,
    instructions_added: u64,
    eligible: u64,
}

unsafe extern "C" {
    fn lyra_obfuscate_imports(
        module: LLVMModuleRef,
        specs: *const ImportSpec,
        count: u32,
        seed: u64,
        stats: *mut ImportStats,
    ) -> i32;
}

#[derive(Default)]
struct Report {
    counts: Counts,
    calls_rewritten: u64,
    instructions_added: u64,
}

pub fn apply<'ctx>(
    _context: &'ctx Context,
    module: &mut Module<'ctx>,
    mappings: &[ImportMapping],
) -> Result<()> {
    tracing::debug!(target: "lyra::pass", pass = "import-obfuscate", "applying pass");
    let mut rng = seed::for_pass(
        "import_obfuscation",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut report = Report::default();
    let result = transform(module, mappings, rng.random(), &mut report);
    if coverage::enabled() {
        report.counts.emit(
            "import-obfuscate",
            "configured_imports",
            module.get_name().to_str().unwrap_or("module"),
            &format!(
                "\"complete\":{},\"calls_rewritten\":{},\"instructions_added\":{},",
                result.is_ok(),
                report.calls_rewritten,
                report.instructions_added
            ),
        );
    }
    result?;
    tracing::info!(
        target: "lyra::pass",
        calls = report.calls_rewritten,
        added = report.instructions_added,
        "import-obfuscate: obfuscated {} import(s)",
        report.counts.transformed
    );
    Ok(())
}

fn transform(
    module: &mut Module<'_>,
    mappings: &[ImportMapping],
    seed: u64,
    report: &mut Report,
) -> Result<()> {
    validate_mappings(mappings)?;
    report.counts.considered = mappings.len();
    let result = (|| {
        module.verify().map_err(|error| {
            anyhow::anyhow!("import-obfuscate input verification failed: {error}")
        })?;
        // Own the C strings until the synchronous bulk call returns. No LLVM
        // references or temporary CString pointers escape this boundary.
        let names: Vec<_> = mappings
            .iter()
            .map(|mapping| {
                (
                    CString::new(mapping.symbol.as_str()).unwrap(),
                    CString::new(mapping.anchor.as_str()).unwrap(),
                )
            })
            .collect();
        let specs: Vec<_> = names
            .iter()
            .map(|(symbol, anchor)| ImportSpec {
                symbol: symbol.as_ptr(),
                anchor: anchor.as_ptr(),
            })
            .collect();
        let mut stats = vec![
            ImportStats {
                reason: UNREPORTED,
                calls: 0,
                instructions_added: 0,
                eligible: 0,
            };
            mappings.len()
        ];
        let status = unsafe {
            lyra_obfuscate_imports(
                module.as_mut_ptr(),
                specs.as_ptr(),
                specs.len() as u32,
                seed,
                stats.as_mut_ptr(),
            )
        };
        for stat in stats {
            if stat.reason == UNREPORTED && status != 0 {
                continue;
            }
            let Some(reason) = REASONS.get(stat.reason as usize) else {
                bail!(
                    "import-obfuscate bridge returned invalid reason {}",
                    stat.reason
                );
            };
            ensure!(
                stat.eligible <= 1,
                "import-obfuscate bridge returned invalid eligibility {}",
                stat.eligible
            );
            report.counts.eligible += stat.eligible as usize;
            if stat.reason == 0 {
                ensure!(
                    stat.eligible == 1 && (1..=32).contains(&stat.calls),
                    "import-obfuscate bridge reported an empty or over-budget transformation"
                );
                ensure!(
                    (stat.calls..=1024 + stat.calls).contains(&stat.instructions_added),
                    "import-obfuscate bridge exceeded resolver growth bounds"
                );
                report.counts.transformed += 1;
                report.calls_rewritten += stat.calls;
                report.instructions_added += stat.instructions_added;
            } else {
                report.counts.skip(reason, 1);
            }
        }
        ensure!(
            report.counts.transformed <= 8
                && report.calls_rewritten <= 32
                && report.instructions_added <= 8224,
            "import-obfuscate bridge exceeded module bounds"
        );
        ensure!(
            status == 0,
            "import-obfuscate native bridge failed ({status})"
        );
        module.verify().map_err(|error| {
            anyhow::anyhow!("import-obfuscate output verification failed: {error}")
        })?;
        Ok(())
    })();
    if result.is_err() {
        report.counts.skip(
            "pass_aborted",
            report.counts.considered - report.counts.transformed - report.counts.skipped,
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::attributes::{Attribute, AttributeLoc};
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::values::{AnyValue, AsValueRef, FunctionValue, InstructionOpcode};
    use llvm_sys::core::*;
    use llvm_sys::LLVMAttributeFunctionIndex;

    const LINUX: &str = "x86_64-unknown-linux-gnu";
    const LAYOUT: &str = "e-p:64:64-i64:64-n8:16:32:64-S128";
    const BASIC: &str = "declare i32 @hidden(i32)\ndeclare i32 @anchor()\ndefine i32 @consumer(i32 %x) { %v = call i32 @hidden(i32 %x)\nret i32 %v }\n";

    fn maps(values: &[&str]) -> Vec<ImportMapping> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    fn parse<'ctx>(
        context: &'ctx Context,
        triple: &str,
        layout: &str,
        pic: Option<u32>,
        body: &str,
    ) -> Module<'ctx> {
        let mut ir =
            format!("target datalayout = \"{layout}\"\ntarget triple = \"{triple}\"\n{body}\n");
        if let Some(level) = pic {
            ir.push_str(&format!(
                "!llvm.module.flags = !{{!900}}\n!900 = !{{i32 8, !\"PIC Level\", i32 {level}}}\n"
            ));
        }
        let mut bytes = ir.into_bytes();
        bytes.push(0);
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes,
                "import-test",
            ))
            .unwrap();
        module.verify().unwrap();
        module
    }

    fn linux<'ctx>(context: &'ctx Context, body: &str) -> Module<'ctx> {
        parse(context, LINUX, LAYOUT, Some(2), body)
    }

    fn run(module: &mut Module<'_>, mappings: &[ImportMapping], seed: u64) -> Report {
        let mut report = Report::default();
        transform(module, mappings, seed, &mut report).unwrap();
        assert_eq!(report.counts.considered, mappings.len());
        assert_eq!(
            report.counts.considered,
            report.counts.transformed + report.counts.skipped
        );
        module.verify().unwrap();
        report
    }

    fn instructions(module: &Module<'_>) -> usize {
        module
            .get_functions()
            .flat_map(|f| f.get_basic_blocks())
            .map(|b| b.get_instructions().count())
            .sum()
    }

    fn resolvers<'ctx>(module: &Module<'ctx>) -> Vec<FunctionValue<'ctx>> {
        module
            .get_functions()
            .filter(|f| {
                f.get_string_attribute(AttributeLoc::Function, "lyra.import_resolver")
                    .is_some()
            })
            .collect()
    }

    fn unchanged(body: &str, reason: &str) {
        let context = Context::create();
        let mut module = linux(&context, body);
        let before = module.print_to_string().to_string();
        let report = run(&mut module, &maps(&["hidden=anchor"]), 42);
        assert_eq!(report.counts.transformed, 0, "{body}");
        assert_eq!(
            report.counts.skip_reasons.get(reason),
            Some(&1),
            "{}",
            report.counts.json()
        );
        assert_eq!(report.calls_rewritten, 0);
        assert_eq!(report.instructions_added, 0);
        assert_eq!(module.print_to_string().to_string(), before);
    }

    #[test]
    fn mapping_parser_plain_identifiers_and_limits() {
        for value in ["hidden=anchor", "_target9=_provider2"] {
            let mapping: ImportMapping = value.parse().unwrap();
            assert_eq!(mapping.to_string(), value);
            validate_mappings(&[mapping]).unwrap();
        }
        let longest = format!("{}={}", "s".repeat(128), "a".repeat(128));
        validate_mappings(&maps(&[&longest])).unwrap();
        for value in [
            "",
            "hidden",
            "=anchor",
            "hidden=",
            "hidden=anchor=other",
            "hidden =anchor",
            "hidden=anchor\n",
            "9hidden=anchor",
            "hidden=9anchor",
            "héllo=anchor",
            "hidden@VERSION=anchor",
            "hidden=path.dll",
            "hidden=hidden",
            "hidden\0=anchor",
        ] {
            assert!(value.parse::<ImportMapping>().is_err(), "{value:?}");
        }
        assert!(format!("{}=anchor", "s".repeat(129))
            .parse::<ImportMapping>()
            .is_err());
        assert!(format!("hidden={}", "a".repeat(129))
            .parse::<ImportMapping>()
            .is_err());
    }

    #[test]
    fn mapping_configuration_conflicts_before_mutation() {
        let context = Context::create();
        let mut module = linux(&context, BASIC);
        let before = module.print_to_string().to_string();
        let invalid = [
            vec![],
            maps(&["hidden=anchor", "hidden=other"]),
            maps(&["hidden=anchor", "anchor=other"]),
            maps(&["hidden=anchor", "anchor=hidden"]),
            vec![ImportMapping {
                symbol: "bad name".into(),
                anchor: "anchor".into(),
            }],
            vec![ImportMapping {
                symbol: "hidden".into(),
                anchor: "hidden".into(),
            }],
            (0..65)
                .map(|n| ImportMapping {
                    symbol: format!("target{n}"),
                    anchor: "anchor".into(),
                })
                .collect(),
        ];
        for mappings in invalid {
            assert!(validate_mappings(&mappings).is_err());
            assert!(transform(&mut module, &mappings, 0, &mut Report::default()).is_err());
            assert_eq!(module.print_to_string().to_string(), before);
        }
        let limit: Vec<_> = (0..64)
            .map(|n| ImportMapping {
                symbol: format!("target{n}"),
                anchor: "anchor".into(),
            })
            .collect();
        validate_mappings(&limit).unwrap();
        validate_mappings(&maps(&["one=anchor", "two=anchor"])).unwrap();
    }

    #[test]
    fn whole_import_rewrites_preserve_calls_and_accurate_coverage() {
        let context = Context::create();
        let body = format!("{BASIC}\ndefine i32 @second(i32 %x) {{ %v = call i32 @hidden(i32 %x), !custom !0\nret i32 %v }}\n!0 = !{{i32 91}}\n");
        let mut module = linux(&context, &body);
        let second = module.get_function("second").unwrap();
        let original = second
            .get_first_basic_block()
            .unwrap()
            .get_first_instruction()
            .unwrap();
        let operand = unsafe { LLVMGetOperand(original.as_value_ref(), 0) };
        let metadata = original.get_metadata(context.get_kind_id("custom"));
        let before = instructions(&module);
        let report = run(&mut module, &maps(&["hidden=anchor", "absent=anchor"]), 42);
        assert_eq!(
            (
                report.counts.considered,
                report.counts.eligible,
                report.counts.transformed,
                report.counts.skipped
            ),
            (2, 1, 1, 1)
        );
        assert_eq!(report.counts.skip_reasons.get("not_present"), Some(&1));
        assert_eq!(report.calls_rewritten, 2);
        assert_eq!(
            instructions(&module) - before,
            report.instructions_added as usize
        );
        assert!(module.get_function("hidden").is_none());
        assert!(
            !unsafe { LLVMGetFirstUse(module.get_function("anchor").unwrap().as_value_ref()) }
                .is_null()
        );
        assert_eq!(
            original.get_metadata(context.get_kind_id("custom")),
            metadata
        );
        unsafe {
            assert_eq!(LLVMGetOperand(original.as_value_ref(), 0), operand);
            assert!(!LLVMIsACallInst(LLVMGetCalledValue(original.as_value_ref())).is_null());
            assert_eq!(LLVMGetInstructionCallConv(original.as_value_ref()), 0);
        }
        let helpers = resolvers(&module);
        assert_eq!(helpers.len(), 1);
        assert!(helpers[0]
            .get_string_attribute(AttributeLoc::Function, "lyra.runtime")
            .is_some());
        assert!(helpers[0]
            .get_enum_attribute(
                AttributeLoc::Function,
                Attribute::get_named_enum_kind_id("noinline")
            )
            .is_some());
        assert!(helpers[0]
            .get_enum_attribute(
                AttributeLoc::Function,
                Attribute::get_named_enum_kind_id("nounwind")
            )
            .is_some());
        assert!(!module.print_to_string().to_string().contains("hidden"));
    }

    #[test]
    fn one_unsafe_use_excludes_the_entire_import() {
        unchanged(
            &format!("@escaped = global ptr @hidden\n{BASIC}"),
            "unsupported_use",
        );
        unchanged(&format!("{BASIC}\ndefine i32 @tail(i32 %x) {{ %v = musttail call i32 @hidden(i32 %x)\nret i32 %v }}"), "unsupported_use");
        unchanged(&format!("{BASIC}\ndefine i32 @bundled(i32 %x) {{ %v = call i32 @hidden(i32 %x) [ \"deopt\"(i32 0) ]\nret i32 %v }}"), "unsupported_use");
    }

    #[test]
    fn function_policy_rejects_whole_import_but_not_selected_callee_imports() {
        let context = Context::create();
        let mut module = linux(
            &context,
            &format!(
                "{BASIC}\n\
                 declare i32 @other_hidden(i32)\n\
                 define i32 @excluded(i32 %x) \"lyra.no_obfuscate\" {{\n\
                 %a = call i32 @hidden(i32 %x)\n\
                 %b = call i32 @neighbor(i32 %a)\nret i32 %b\n}}\n\
                 define i32 @neighbor(i32 %x) {{\n\
                 %v = call i32 @other_hidden(i32 %x), !custom !0\nret i32 %v\n}}\n\
                 !0 = !{{i32 91}}\n"
            ),
        );
        let unchanged: Vec<_> = ["hidden", "consumer", "excluded"]
            .into_iter()
            .map(|name| {
                let function = module.get_function(name).unwrap();
                (function, function.print_to_string())
            })
            .collect();
        let neighbor = module.get_function("neighbor").unwrap();
        let before = neighbor.print_to_string();
        let call = neighbor
            .get_first_basic_block()
            .unwrap()
            .get_first_instruction()
            .unwrap();
        let argument = unsafe { LLVMGetOperand(call.as_value_ref(), 0) };
        let metadata = call.get_metadata(context.get_kind_id("custom"));
        let report = run(
            &mut module,
            &maps(&["hidden=anchor", "other_hidden=anchor"]),
            42,
        );
        assert_eq!((report.counts.transformed, report.calls_rewritten), (1, 1));
        assert_eq!(report.counts.skip_reasons.get("unsupported_use"), Some(&1));
        for (function, original) in unchanged {
            assert_eq!(function.print_to_string(), original);
        }
        assert_ne!(neighbor.print_to_string(), before);
        assert!(module.get_function("other_hidden").is_none());
        assert_eq!(call.get_metadata(context.get_kind_id("custom")), metadata);
        unsafe {
            assert_eq!(LLVMGetOperand(call.as_value_ref(), 0), argument);
            assert!(!LLVMIsACallInst(LLVMGetCalledValue(call.as_value_ref())).is_null());
            let returned = neighbor
                .get_last_basic_block()
                .unwrap()
                .get_terminator()
                .unwrap();
            assert_eq!(
                LLVMGetOperand(returned.as_value_ref(), 0),
                call.as_value_ref()
            );
        }
    }

    #[test]
    fn coalesced_callers_keep_direct_imports_without_private_resolvers() {
        for (linkage, group) in [
            ("linkonce", ""),
            ("linkonce_odr", ""),
            ("weak", ""),
            ("weak_odr", ""),
            ("available_externally", ""),
            ("", "comdat($exact)"),
            ("", "comdat($sized)"),
        ] {
            unchanged(
                &format!(
                    "$exact = comdat exactmatch\n$sized = comdat samesize\n{BASIC}\n\
                     define {linkage} i32 @coalesced(i32 %x) {group} {{\n\
                     %v = call i32 @hidden(i32 %x)\nret i32 %v\n}}\n"
                ),
                "unsupported_use",
            );
        }
    }

    #[test]
    fn zero_and_partial_mapping_transformation_are_distinct() {
        unchanged(
            "declare i32 @hidden(i32)\ndeclare i32 @anchor()",
            "unused_import",
        );
        unchanged("declare i32 @hidden(i32)\ndefine i32 @consumer() { %v = call i32 @hidden(i32 1)\nret i32 %v }", "missing_anchor");
        unchanged(
            &BASIC.replace(
                "declare i32 @hidden(i32)",
                "define i32 @hidden(i32 %x) { ret i32 %x }",
            ),
            "not_declaration",
        );
        unchanged(
            &BASIC.replace("declare i32 @anchor()", "declare extern_weak i32 @anchor()"),
            "unsafe_anchor",
        );
        unchanged(
            &BASIC.replace(
                "declare i32 @hidden(i32)",
                "declare extern_weak i32 @hidden(i32)",
            ),
            "unsafe_symbol",
        );
        unchanged(
            &BASIC.replace(
                "declare i32 @hidden(i32)",
                "declare dso_local i32 @hidden(i32)",
            ),
            "unsafe_symbol",
        );
        unchanged(
            &BASIC.replace(
                "declare i32 @hidden(i32)",
                "declare hidden i32 @hidden(i32)",
            ),
            "unsafe_symbol",
        );
        unchanged(
            &BASIC.replace("declare i32 @anchor()", "declare dso_local i32 @anchor()"),
            "unsafe_anchor",
        );
        unchanged(
            &BASIC.replace("declare i32 @anchor()", "declare hidden i32 @anchor()"),
            "unsafe_anchor",
        );
        let context = Context::create();
        let mut module = linux(
            &context,
            &format!("{BASIC}\ndeclare i32 @escaped(i32)\n@address = global ptr @escaped"),
        );
        let report = run(
            &mut module,
            &maps(&["escaped=anchor", "hidden=anchor", "absent=anchor"]),
            0,
        );
        assert_eq!(
            (
                report.counts.transformed,
                report.counts.skipped,
                report.counts.eligible
            ),
            (1, 2, 1)
        );
        assert_eq!(report.calls_rewritten, 1);
        assert!(module.get_function("hidden").is_none());
        assert!(module.get_function("escaped").is_some());
        assert_eq!(report.counts.skip_reasons.get("unsupported_use"), Some(&1));
        assert_eq!(report.counts.skip_reasons.get("not_present"), Some(&1));
    }

    #[test]
    fn abi_attributes_are_inherited_without_replacing_original_call() {
        let context = Context::create();
        let mut module = linux(&context, "declare void @hidden(ptr sret({i64, i64}) align 8, ptr byval({i64, i64}) align 8)\ndeclare void @anchor()\ndefine void @consumer(ptr %out, ptr %input) { call void @hidden(ptr sret({i64, i64}) align 8 %out, ptr byval({i64, i64}) align 8 %input)\nret void }");
        let call = module
            .get_function("consumer")
            .unwrap()
            .get_first_basic_block()
            .unwrap()
            .get_first_instruction()
            .unwrap();
        let report = run(&mut module, &maps(&["hidden=anchor"]), 1);
        assert_eq!(report.counts.transformed, 1);
        for (index, name) in [(1, "sret"), (2, "byval"), (1, "align"), (2, "align")] {
            let attr = unsafe {
                LLVMGetCallSiteEnumAttribute(
                    call.as_value_ref(),
                    index,
                    Attribute::get_named_enum_kind_id(name),
                )
            };
            assert!(!attr.is_null(), "missing {name}");
        }
        let mut module = linux(&context, "declare signext i8 @hidden(i8 signext)\ndeclare void @anchor()\ndefine i8 @consumer(i8 %x) { %v = call i8 @hidden(i8 %x)\nret i8 %v }");
        let call = module
            .get_function("consumer")
            .unwrap()
            .get_first_basic_block()
            .unwrap()
            .get_first_instruction()
            .unwrap();
        assert_eq!(
            run(&mut module, &maps(&["hidden=anchor"]), 1)
                .counts
                .transformed,
            1
        );
        for index in [0, 1] {
            assert!(!unsafe {
                LLVMGetCallSiteEnumAttribute(
                    call.as_value_ref(),
                    index,
                    Attribute::get_named_enum_kind_id("signext"),
                )
            }
            .is_null());
        }
    }

    #[test]
    fn unsafe_abi_and_variadic_imports_are_unchanged() {
        unchanged("declare fastcc i32 @hidden(i32)\ndeclare i32 @anchor()\ndefine i32 @consumer(i32 %x) { %v = call fastcc i32 @hidden(i32 %x)\nret i32 %v }", "unsafe_abi");
        unchanged("declare i32 @hidden(i32, ...)\ndeclare i32 @anchor()\ndefine i32 @consumer(i32 %x) { %v = call i32 (i32, ...) @hidden(i32 %x, i32 1)\nret i32 %v }", "unsafe_abi");
        unchanged("declare void @hidden(ptr nest)\ndeclare i32 @anchor()\ndefine void @consumer(ptr %x) { call void @hidden(ptr nest %x)\nret void }", "unsafe_abi");
    }

    #[test]
    fn target_pointer_and_pic_restrictions_do_not_mutate() {
        for (triple, layout, pic) in [
            (LINUX, LAYOUT, None),
            (LINUX, LAYOUT, Some(0)),
            ("i686-unknown-linux-gnu", "e-p:32:32", Some(2)),
            ("x86_64-unknown-linux-musl", LAYOUT, Some(2)),
            ("x86_64-unknown-freebsd", LAYOUT, Some(2)),
            ("arm64e-apple-darwin", LAYOUT, Some(2)),
            ("arm64ec-pc-windows-msvc", LAYOUT, None),
            (LINUX, "e-p:32:32", Some(2)),
            (LINUX, "e-p:64:64-p1:64:64-A1", Some(2)),
            (LINUX, "e-p:64:64-p1:64:64-P1", Some(2)),
            (LINUX, "e-p:64:64-p1:64:64-G1", Some(2)),
        ] {
            let context = Context::create();
            let mut module = parse(&context, triple, layout, pic, BASIC);
            let before = module.print_to_string().to_string();
            let report = run(&mut module, &maps(&["hidden=anchor"]), 0);
            assert_eq!(
                report.counts.skip_reasons.get("unsupported_target"),
                Some(&1),
                "{triple} {layout} {pic:?}"
            );
            assert_eq!(module.print_to_string().to_string(), before);
        }
    }

    #[test]
    fn control_flow_hardening_is_not_silently_weakened() {
        for key in [
            "cfguard",
            "kcfi",
            "branch-target-enforcement",
            "sign-return-address",
        ] {
            let context = Context::create();
            let mut module = linux(&context, BASIC);
            module.add_basic_value_flag(
                key,
                inkwell::module::FlagBehavior::Error,
                context.i32_type().const_int(1, false),
            );
            let before = module.print_to_string();
            let report = run(&mut module, &maps(&["hidden=anchor"]), 42);
            assert_eq!(
                report.counts.skip_reasons.get("unsupported_target"),
                Some(&1)
            );
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn supported_targets_generate_real_platform_loader_calls() {
        for (triple, windows) in [
            (LINUX, false),
            ("aarch64-unknown-linux-gnu", false),
            ("x86_64-apple-darwin", false),
            ("aarch64-apple-darwin", false),
            ("arm64-apple-darwin", false),
            ("x86_64-pc-windows-msvc", true),
            ("aarch64-pc-windows-msvc", true),
            ("x86_64-pc-windows-gnu", true),
            ("aarch64-pc-windows-gnu", true),
            ("x86_64-pc-windows-gnullvm", true),
            ("aarch64-pc-windows-gnullvm", true),
        ] {
            let context = Context::create();
            let body = if windows {
                BASIC.replace("declare i32", "declare dllimport i32")
            } else {
                BASIC.to_owned()
            };
            let mut module = parse(&context, triple, LAYOUT, (!windows).then_some(2), &body);
            assert_eq!(
                run(&mut module, &maps(&["hidden=anchor"]), 42)
                    .counts
                    .transformed,
                1,
                "{triple}"
            );
            for name in if windows {
                &[
                    "GetLastError",
                    "SetLastError",
                    "GetModuleHandleExW",
                    "GetProcAddress",
                    "ExitProcess",
                ][..]
            } else {
                &["dladdr", "dlopen", "dlsym", "dlclose", "_exit"][..]
            } {
                assert!(
                    !unsafe { LLVMGetFirstUse(module.get_function(name).unwrap().as_value_ref()) }
                        .is_null(),
                    "{triple}: {name}"
                );
            }
            assert!(module
                .get_function(if triple.contains("apple") {
                    "__error"
                } else if windows {
                    "GetLastError"
                } else {
                    "__errno_location"
                })
                .is_some());
        }
        let context = Context::create();
        let mut module = parse(&context, "x86_64-pc-windows-msvc", LAYOUT, None, BASIC);
        let before = module.print_to_string().to_string();
        assert_eq!(
            run(&mut module, &maps(&["hidden=anchor"]), 42)
                .counts
                .transformed,
            0
        );
        assert_eq!(module.print_to_string().to_string(), before);
    }

    #[test]
    fn restrictive_effect_contracts_close_over_in_module_callers() {
        for attr in [
            "memory(none)",
            "memory(read)",
            "memory(argmem: readwrite)",
            "nosync",
            "nofree",
            "speculatable",
        ] {
            unchanged(
                &BASIC.replace(
                    "@consumer(i32 %x) {",
                    &format!("@consumer(i32 %x) {attr} {{"),
                ),
                "effect_contract",
            );
            unchanged(&format!("{BASIC}\ndefine i32 @outer(i32 %x) {attr} {{ %v = call i32 @consumer(i32 %x)\nret i32 %v }}"), "effect_contract");
            unchanged(&format!("{BASIC}\ndefine i32 @middle(i32 %x) {{ %v = call i32 @consumer(i32 %x)\nret i32 %v }}\ndefine i32 @outer(i32 %x) {attr} {{ %v = call i32 @middle(i32 %x)\nret i32 %v }}"), "effect_contract");
        }
    }

    #[test]
    fn startup_roots_include_constructor_tables_and_transitive_data() {
        for root in ["llvm.global_ctors", "llvm.global_dtors"] {
            unchanged(&format!("{BASIC}\n@{root} = appending global [1 x {{i32, ptr, ptr}}] [{{i32, ptr, ptr}} {{i32 65535, ptr @startup, ptr null}}]\ndefine void @startup() {{ %v = call i32 @consumer(i32 3)\nret void }}"), "startup_dependency");
        }
        for section in [
            ".init_array",
            ".preinit_array",
            ".fini_array",
            ".CRT$XCU",
            "__DATA,__mod_init_func",
            "__DATA,__mod_term_func",
        ] {
            unchanged(&format!("{BASIC}\n@callbacks = internal global [1 x ptr] [ptr @consumer]\n@entry = global ptr @callbacks, section \"{section}\""), "startup_dependency");
        }
        for section in [
            ".text.lyra.preinit",
            "__TEXT,__lyra_preinit",
            "__TEXT,__lyra_preinit,regular,pure_instructions",
            " __TEXT , __lyra_preinit ,regular,pure_instructions",
        ] {
            unchanged(
                &BASIC.replace(
                    "@consumer(i32 %x) {",
                    &format!("@consumer(i32 %x) section \"{section}\" {{"),
                ),
                "startup_dependency",
            );
        }
        for section in [
            "__TEXT,__lyra_preinitx,regular,pure_instructions",
            "__DATA,__lyra_preinit",
        ] {
            let context = Context::create();
            let mut module = linux(
                &context,
                &BASIC.replace(
                    "@consumer(i32 %x) {",
                    &format!("@consumer(i32 %x) section \"{section}\" {{"),
                ),
            );
            let report = run(&mut module, &maps(&["hidden=anchor"]), 42);
            assert_eq!(report.counts.transformed, 1, "{section}");
            assert_eq!(report.calls_rewritten, 1);
        }
        unchanged(
            &BASIC.replace(
                "@consumer(i32 %x) {",
                "@consumer(i32 %x) \"lyra.no_imports\" {",
            ),
            "startup_dependency",
        );
        for name in ["DllMain", "_DllMainCRTStartup", "DllMainCRTStartup"] {
            unchanged(&format!("{BASIC}\ndefine i32 @{name}(i32 %x) {{ %v = call i32 @consumer(i32 %x)\nret i32 %v }}"), "startup_dependency");
        }
    }

    #[test]
    fn runtime_api_conflicts_leave_imports_and_module_untouched() {
        for conflict in [
            "declare i32 @dlsym(ptr, ptr)",
            "define ptr @dlsym(ptr %handle, ptr %name) { ret ptr null }",
            "@dlsym = global ptr null",
            "declare fastcc ptr @dlsym(ptr, ptr)",
            "declare ptr @dlsym(ptr, ptr) memory(none)",
        ] {
            unchanged(&format!("{BASIC}\n{conflict}"), "runtime_conflict");
        }
        let context = Context::create();
        let body = format!("{BASIC}\ndeclare ptr @dlsym(ptr, ptr)");
        let mut module = linux(&context, &body);
        assert_eq!(
            run(&mut module, &maps(&["hidden=anchor"]), 0)
                .counts
                .transformed,
            1
        );
        assert_eq!(
            module
                .get_functions()
                .filter(|f| f.get_name().to_bytes().starts_with(b"dlsym"))
                .count(),
            1
        );
    }

    fn many_imports(count: usize, calls: usize) -> (String, Vec<ImportMapping>) {
        let mut body = "declare i32 @anchor()\n".to_owned();
        let mut mappings = Vec::new();
        for index in 0..count {
            body.push_str(&format!(
                "declare i32 @target{index}(i32)\ndefine i32 @consumer{index}(i32 %x) {{\n"
            ));
            for call in 0..calls {
                body.push_str(&format!("%v{call} = call i32 @target{index}(i32 %x)\n"));
            }
            body.push_str(&format!("ret i32 %v{}\n}}\n", calls - 1));
            mappings.push(ImportMapping {
                symbol: format!("target{index}"),
                anchor: "anchor".into(),
            });
        }
        (body, mappings)
    }

    #[test]
    fn cumulative_helper_budget_and_repeat_are_deterministic() {
        let context = Context::create();
        let (body, mappings) = many_imports(10, 1);
        let mut module = linux(&context, &body);
        let report = run(&mut module, &mappings, 42);
        assert_eq!(
            (
                report.counts.transformed,
                report.counts.eligible,
                report.calls_rewritten
            ),
            (8, 10, 8)
        );
        assert_eq!(report.counts.skip_reasons.get("budget"), Some(&2));
        assert_eq!(resolvers(&module).len(), 8);
        assert!(report.instructions_added <= 8224);
        let once = module.print_to_string().to_string();
        let repeat = run(&mut module, &mappings, 7);
        assert_eq!(repeat.counts.transformed, 0);
        assert_eq!(repeat.counts.skip_reasons.get("not_present"), Some(&8));
        assert_eq!(repeat.counts.skip_reasons.get("budget"), Some(&2));
        assert_eq!(repeat.calls_rewritten, 0);
        assert_eq!(module.print_to_string().to_string(), once);
        let mut roundtrip = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                once.as_bytes(),
                "roundtrip",
            ))
            .unwrap();
        assert_eq!(run(&mut roundtrip, &mappings, 42).counts.transformed, 0);
        assert_eq!(resolvers(&roundtrip).len(), 8);
        let mut same = linux(&context, &body);
        run(&mut same, &mappings, 42);
        assert_eq!(same.print_to_string().to_string(), once);
        let mut different = linux(&context, &body);
        run(&mut different, &mappings, 1);
        assert_ne!(different.print_to_string().to_string(), once);
        for index in 0..10 {
            assert_eq!(
                different.get_function(&format!("target{index}")).is_some(),
                index >= 8
            );
        }
    }

    #[test]
    fn call_budget_selects_whole_imports_and_survives_repeat() {
        let context = Context::create();
        let (body, mappings) = many_imports(3, 16);
        let mut module = linux(&context, &body);
        let report = run(&mut module, &mappings, 0);
        assert_eq!(
            (
                report.counts.transformed,
                report.counts.eligible,
                report.calls_rewritten
            ),
            (2, 3, 32)
        );
        assert_eq!(report.counts.skip_reasons.get("budget"), Some(&1));
        assert!(module.get_function("target2").is_some());
        assert_eq!(resolvers(&module).len(), 2);
        let before = module.print_to_string().to_string();
        assert_eq!(run(&mut module, &mappings, 42).counts.transformed, 0);
        assert_eq!(module.print_to_string().to_string(), before);
        let (body, mappings) = many_imports(1, 33);
        let mut oversized = linux(&context, &body);
        let before = oversized.print_to_string().to_string();
        let report = run(&mut oversized, &mappings, 0);
        assert_eq!((report.counts.transformed, report.counts.eligible), (0, 1));
        assert_eq!(report.counts.skip_reasons.get("budget"), Some(&1));
        assert_eq!(report.calls_rewritten, 0);
        assert_eq!(oversized.print_to_string().to_string(), before);
    }

    #[test]
    fn maximum_name_decoder_is_bounded_and_not_plaintext() {
        let context = Context::create();
        let name = "Canary".repeat(21) + "AB";
        let mut module = linux(&context, &BASIC.replace("hidden", &name));
        let mapping = ImportMapping {
            symbol: name.clone(),
            anchor: "anchor".into(),
        };
        assert_eq!(run(&mut module, &[mapping], 42).counts.transformed, 1);
        let helpers = resolvers(&module);
        assert_eq!(helpers.len(), 1);
        let instructions: Vec<_> = helpers[0]
            .get_basic_block_iter()
            .flat_map(|b| b.get_instructions())
            .collect();
        assert!(instructions.len() <= 1024);
        let mut opaque_bytes = 0;
        for instruction in instructions {
            if instruction.get_opcode() != InstructionOpcode::Call {
                continue;
            }
            let call = instruction.as_value_ref();
            if unsafe { LLVMIsAInlineAsm(LLVMGetCalledValue(call)).is_null() } {
                continue;
            }
            opaque_bytes += 1;
            for attr in ["memory", "nounwind", "willreturn"] {
                assert!(!unsafe {
                    LLVMGetCallSiteEnumAttribute(
                        call,
                        LLVMAttributeFunctionIndex,
                        Attribute::get_named_enum_kind_id(attr),
                    )
                }
                .is_null());
            }
        }
        assert_eq!(opaque_bytes, name.len() + 1);
        assert!(!module.print_to_string().to_string().contains(&name));
    }

    #[test]
    fn excluded_function_contracts_preserve_entire_import() {
        for attr in [
            "naked",
            "returns_twice",
            "convergent",
            "noduplicate",
            "presplitcoroutine",
            "optnone noinline",
            "\"thunk\"",
            "\"lyra.vm\"",
            "\"lyra.runtime\"",
        ] {
            let context = Context::create();
            // Naked functions cannot use their formal arguments, even in IR.
            // The exclusion contract does not depend on argument provenance.
            let body = BASIC
                .replace(
                    "@consumer(i32 %x) {",
                    &format!("@consumer(i32 %x) {attr} {{"),
                )
                .replace("call i32 @hidden(i32 %x)", "call i32 @hidden(i32 7)");
            let mut module = linux(&context, &body);
            let before = module.print_to_string().to_string();
            let report = run(&mut module, &maps(&["hidden=anchor"]), 0);
            assert_eq!(
                (report.counts.transformed, report.counts.skipped),
                (0, 1),
                "{attr}"
            );
            assert_eq!(module.print_to_string().to_string(), before, "{attr}");
        }
        let context = Context::create();
        let mut module = linux(
            &context,
            &BASIC.replace("@consumer", "@rust_eh_personality"),
        );
        let before = module.print_to_string().to_string();
        assert_eq!(
            run(&mut module, &maps(&["hidden=anchor"]), 0)
                .counts
                .transformed,
            0
        );
        assert_eq!(module.print_to_string().to_string(), before);
    }

    #[test]
    fn invoke_and_eh_pad_callers_are_excluded_without_partial_rewrites() {
        let context = Context::create();
        let body = format!("{BASIC}\ndeclare i32 @personality(...)\ndefine i32 @throwing(i32 %x) personality ptr @personality {{\nentry:\n%v = invoke i32 @hidden(i32 %x) to label %ok unwind label %failed\nok:\nret i32 %v\nfailed:\n%exception = landingpad {{ptr, i32}} cleanup\nresume {{ptr, i32}} %exception\n}}");
        let mut module = linux(&context, &body);
        let before = module.print_to_string().to_string();
        assert_eq!(
            run(&mut module, &maps(&["hidden=anchor"]), 0)
                .counts
                .transformed,
            0
        );
        assert_eq!(module.print_to_string().to_string(), before);
        let body = "declare i32 @hidden(i32)\ndeclare i32 @anchor()\ndeclare void @may_throw()\ndeclare i32 @personality(...)\ndefine i32 @consumer(i32 %x) personality ptr @personality {\nentry:\n%v = call i32 @hidden(i32 %x)\ninvoke void @may_throw() to label %ok unwind label %failed\nok:\nret i32 %v\nfailed:\n%exception = landingpad {ptr, i32} cleanup\nresume {ptr, i32} %exception\n}";
        let mut module = linux(&context, body);
        let before = module.print_to_string().to_string();
        assert_eq!(
            run(&mut module, &maps(&["hidden=anchor"]), 0)
                .counts
                .transformed,
            0
        );
        assert_eq!(module.print_to_string().to_string(), before);

        // An EH-pad or COMDAT outer caller (e.g., C++ `main()` with RAII
        // destructors under `--whole-program-lto`) must NOT poison non-EH
        // callees with `effect_contract`: direct imports inside the EH/COMDAT
        // caller stay skipped, while non-EH callees remain eligible.
        let lto_eh_body = format!(
            "$grp = comdat any\n{BASIC}\n\
             declare i32 @personality(...)\n\
             define i32 @main_with_eh(i32 %x) personality ptr @personality {{\n\
             entry:\n\
               %v = invoke i32 @consumer(i32 %x) to label %ok unwind label %failed\n\
             ok:\n\
               ret i32 %v\n\
             failed:\n\
               %ex = landingpad {{ptr, i32}} cleanup\n\
               resume {{ptr, i32}} %ex\n\
             }}\n\
             define linkonce_odr i32 @comdat_caller(i32 %x) comdat($grp) {{\n\
               %v = call i32 @consumer(i32 %x)\n\
               ret i32 %v\n\
             }}"
        );
        let mut module = linux(&context, &lto_eh_body);
        let report = run(&mut module, &maps(&["hidden=anchor"]), 42);
        assert_eq!(
            report.counts.transformed, 1,
            "non-EH callee of EH-pad/COMDAT callers must remain import-obfuscation eligible"
        );
        assert_eq!(report.calls_rewritten, 1);
    }

    #[test]
    fn call_profile_metadata_and_mismatched_prototypes_are_unchanged() {
        unchanged(
            &BASIC
                .replace(
                    "%v = call i32 @hidden(i32 %x)",
                    "%v = call i64 @hidden(i32 %x)\n%truncated = trunc i64 %v to i32",
                )
                .replace("ret i32 %v", "ret i32 %truncated"),
            "unsafe_abi",
        );
        unchanged(
            &format!(
                "{}\n!0 = !{{!\"branch_weights\", i32 10}}",
                BASIC.replace(
                    "call i32 @hidden(i32 %x)",
                    "call i32 @hidden(i32 %x), !prof !0"
                )
            ),
            "unsupported_use",
        );
    }

    #[test]
    fn oversized_import_does_not_starve_later_mapping() {
        let context = Context::create();
        let (mut body, mut mappings) = many_imports(1, 33);
        body.push_str(&BASIC.replace("declare i32 @anchor()\n", ""));
        mappings.extend(maps(&["hidden=anchor"]));
        let mut module = linux(&context, &body);
        let report = run(&mut module, &mappings, 42);
        assert_eq!(
            (
                report.counts.transformed,
                report.counts.eligible,
                report.calls_rewritten
            ),
            (1, 2, 1)
        );
        assert_eq!(report.counts.skip_reasons.get("budget"), Some(&1));
        assert!(module.get_function("target0").is_some());
        assert!(module.get_function("hidden").is_none());
        let calls = module
            .get_function("consumer0")
            .unwrap()
            .get_basic_block_iter()
            .flat_map(|b| b.get_instructions())
            .filter(|i| i.get_opcode() == InstructionOpcode::Call)
            .count();
        assert_eq!(calls, 33);
    }

    #[test]
    fn input_verification_rejects_invalid_module_before_bridge_mutation() {
        let context = Context::create();
        let mut module = linux(&context, BASIC);
        let terminator = module
            .get_function("consumer")
            .unwrap()
            .get_first_basic_block()
            .unwrap()
            .get_last_instruction()
            .unwrap();
        unsafe { LLVMInstructionEraseFromParent(terminator.as_value_ref()) };
        let before = module.print_to_string().to_string();
        let mut report = Report::default();
        let error = transform(&mut module, &maps(&["hidden=anchor"]), 42, &mut report).unwrap_err();
        assert!(error.to_string().contains("input verification failed"));
        assert_eq!(
            (
                report.counts.considered,
                report.counts.transformed,
                report.counts.skipped
            ),
            (1, 0, 1)
        );
        assert_eq!(report.counts.skip_reasons.get("pass_aborted"), Some(&1));
        assert_eq!(module.print_to_string().to_string(), before);
    }

    #[test]
    fn pointer_cache_is_private_atomic_and_needs_no_initializer() {
        let context = Context::create();
        let mut module = linux(&context, BASIC);
        assert_eq!(
            run(&mut module, &maps(&["hidden=anchor"]), 42)
                .counts
                .transformed,
            1
        );
        let globals: Vec<_> = module.get_globals().collect();
        assert_eq!(globals.len(), 1);
        let cache = globals[0];
        assert_eq!(cache.get_linkage(), inkwell::module::Linkage::Private);
        assert!(!cache.is_constant());
        assert_ne!(
            unsafe { LLVMIsNull(cache.get_initializer().unwrap().as_value_ref()) },
            0
        );
        assert!(module.get_global("llvm.global_ctors").is_none());
        let mut reads = 0;
        let mut writes = 0;
        for instruction in resolvers(&module)[0]
            .get_basic_block_iter()
            .flat_map(|block| block.get_instructions())
        {
            let raw = instruction.as_value_ref();
            let (pointer_index, ordering) = match instruction.get_opcode() {
                InstructionOpcode::Load => {
                    (0, llvm_sys::LLVMAtomicOrdering::LLVMAtomicOrderingAcquire)
                }
                InstructionOpcode::Store => {
                    (1, llvm_sys::LLVMAtomicOrdering::LLVMAtomicOrderingRelease)
                }
                _ => continue,
            };
            if unsafe { LLVMGetOperand(raw, pointer_index) } == cache.as_value_ref() {
                assert_eq!(unsafe { LLVMGetOrdering(raw) }, ordering);
                assert_eq!(unsafe { LLVMGetAlignment(raw) }, 8);
                if pointer_index == 0 {
                    reads += 1;
                } else {
                    writes += 1;
                }
            }
        }
        assert_eq!((reads, writes), (1, 1));
    }
}
