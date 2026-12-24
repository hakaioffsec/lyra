// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Decode layout-derived byte offsets in registers, then use an i8 GEP from the
//! original pointer. LLVM computes layout and index-width modulo arithmetic;
//! Rust owns source-order selection and independent cumulative site budgets.

use anyhow::Result;
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::values::{AsValueRef, FunctionValue, InstructionOpcode, InstructionValue, IntValue};
use llvm_sys::core::LLVMSetMetadata;
use llvm_sys::prelude::LLVMValueRef;
use rand::RngExt;

use super::coverage::{self, Counts};
use super::integer_decoder::{self, Decoder, Exclusions};
use super::{seed, util};

const FUNCTION_LIMIT: usize = 8;
const MODULE_LIMIT: usize = 128;
pub(super) const MARKER: &str = "lyra.gep_offset";

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct DynamicGepPlan {
    index_width: u32,
    term_count: u32,
    has_const_offset: u8,
    clear_nuw: u8,
    const_offset: u64,
    term_idx: [LLVMValueRef; 2],
    term_stride: [u64; 2],
}

unsafe extern "C" {
    fn lyra_gep_offset_plan(value: LLVMValueRef, width: *mut u32, bits: *mut u64) -> u32;
    fn lyra_gep_offset_replace(original: LLVMValueRef, decoded: LLVMValueRef) -> LLVMValueRef;
    fn lyra_gep_dynamic_plan(value: LLVMValueRef, out: *mut DynamicGepPlan) -> u32;
    fn lyra_gep_dynamic_replace(
        original: LLVMValueRef,
        byte_offset: LLVMValueRef,
        clear_nuw: u8,
    ) -> LLVMValueRef;
}

enum SiteKind {
    Constant { width: u32, bits: u64 },
    Dynamic(DynamicGepPlan),
}

struct Site<'ctx> {
    instruction: InstructionValue<'ctx>,
    kind: SiteKind,
}

#[derive(Default, Debug, Clone, Copy)]
struct Summary {
    transformed: usize,
    dynamic_sites: usize,
    instructions_added: usize,
}

#[cfg(test)]
fn plan(instruction: InstructionValue<'_>) -> std::result::Result<(u32, u64), &'static str> {
    match plan_site(instruction, false)? {
        SiteKind::Constant { width, bits } => Ok((width, bits)),
        SiteKind::Dynamic(_) => unreachable!("dynamic mode disabled"),
    }
}

fn plan_site(
    instruction: InstructionValue<'_>,
    dynamic: bool,
) -> std::result::Result<SiteKind, &'static str> {
    let mut width = 0;
    let mut bits = 0;
    let reason = unsafe { lyra_gep_offset_plan(instruction.as_value_ref(), &mut width, &mut bits) };
    match reason {
        0 => Ok(SiteKind::Constant { width, bits }),
        1 => Err("unsupported_shape"),
        2 => Err("address_space"),
        3 => Err("unsupported_type"),
        4 if dynamic => {
            let mut dyn_plan = DynamicGepPlan::default();
            let dyn_reason =
                unsafe { lyra_gep_dynamic_plan(instruction.as_value_ref(), &mut dyn_plan) };
            match dyn_reason {
                0 => Ok(SiteKind::Dynamic(dyn_plan)),
                1 => Err("unsupported_shape"),
                2 => Err("address_space"),
                3 => Err("unsupported_type"),
                4 => Err("dynamic_indices"),
                5 => Err("unsupported_width"),
                6 => Err("unsupported_offset"),
                7 => Err("zero_offset"),
                8 => Err("dynamic_term_budget"),
                9 => Err("unit_stride_zero_offset"),
                _ => unreachable!("unknown dynamic GEP planner reason"),
            }
        }
        4 => Err("dynamic_indices"),
        5 => Err("unsupported_width"),
        6 => Err("unsupported_offset"),
        7 => Err("zero_offset"),
        _ => unreachable!("unknown GEP planner reason"),
    }
}
fn retained(function: FunctionValue<'_>, marker: u32) -> usize {
    function
        .get_basic_block_iter()
        .flat_map(|b| b.get_instructions())
        .filter(|i| {
            i.get_opcode() == InstructionOpcode::GetElementPtr && i.get_metadata(marker).is_some()
        })
        .count()
}

#[cfg(test)]
pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    apply_with_options(context, module, false)
}

pub fn apply_with_options<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    dynamic: bool,
) -> Result<()> {
    tracing::debug!(target: "lyra::pass", pass = "gep-offset", dynamic = dynamic, "applying pass");
    let mut rng = seed::for_pass(
        "gep_offset",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::with_function_tracking);
    let result = transform_with_options(context, module, &mut rng, counts.as_mut(), dynamic);
    if let Some(counts) = counts.as_mut() {
        if result.is_err() {
            counts.skip(
                "pass_aborted",
                counts.considered - counts.transformed - counts.skipped,
            );
        }
        let (added, dynamic_sites) = match &result {
            Ok(summary) => (summary.instructions_added, summary.dynamic_sites),
            Err(_) => (counts.transformed * 2, 0),
        };
        counts.emit(
            "gep-offset",
            "gep_instructions",
            module.get_name().to_str().unwrap_or("module"),
            &format!(
                "\"complete\":{},\"dynamic_sites\":{},\"instructions_added\":{},",
                result.is_ok(),
                dynamic_sites,
                added,
            ),
        );
    }
    let summary = result?;
    tracing::info!(
        target: "lyra::pass",
        dynamic = summary.dynamic_sites,
        added = summary.instructions_added,
        "gep-offset: obfuscated {} offset(s)",
        summary.transformed
    );
    Ok(())
}

#[cfg(test)]
fn transform<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
) -> Result<usize> {
    Ok(transform_with_options(context, module, rng, counts, false)?.transformed)
}

fn transform_with_options<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
    dynamic: bool,
) -> Result<Summary> {
    let module_exclusion = if !integer_decoder::supported_target(module) {
        Some("unsupported_target")
    } else if module.get_data_layout().as_str().to_bytes().is_empty() {
        Some("missing_layout")
    } else {
        None
    };
    if module_exclusion.is_some() && counts.is_none() {
        return Ok(Summary::default());
    }
    let marker = context.get_kind_id(MARKER);
    let annotation = context.metadata_node(&[]);
    let mut decoder = Decoder::new(context, marker, c"gep.opaque", "gep.decode");
    let builder = context.create_builder();
    let exclusions = Exclusions::new();
    let hot_callees = if dynamic {
        super::advanced_mba::collect_hot_loop_callees(module)
    } else {
        std::collections::HashSet::new()
    };
    let mut module_used: usize = module.get_functions().map(|f| retained(f, marker)).sum();
    let mut summary = Summary::default();
    for function in module.get_functions() {
        let function_used = retained(function, marker);
        let exclusion = module_exclusion.or_else(|| exclusions.reason_allowing_eh(function));
        let win_entry_blocks = if exclusion.is_none() {
            util::windows_eh_entry_blocks(&function)
        } else {
            None
        };
        let is_hot_callee = dynamic && hot_callees.contains(&(function.as_value_ref() as usize));
        // Skip dynamic GEP expansion inside transitive hot-loop callees (e.g.
        // string-escaping / container-growth helpers called on every iteration),
        // while keeping direct bounded dynamic-index GEPs (FUNCTION_LIMIT = 8)
        // active in functions that index arrays directly.
        let allow_dynamic_fn = dynamic && !is_hot_callee;
        // Only selected sites are stored, never all candidates in a large input.
        let mut sites = Vec::new();
        for block in function.get_basic_block_iter() {
            let block_excluded = win_entry_blocks
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(&(block.as_mut_ptr() as usize)));
            for instruction in block.get_instructions() {
                if instruction.get_opcode() != InstructionOpcode::GetElementPtr
                    || instruction.get_metadata(marker).is_some()
                {
                    continue;
                }
                if let Some(counts) = counts.as_deref_mut() {
                    counts.considered += 1;
                }
                let candidate = if let Some(reason) = exclusion {
                    Err(reason)
                } else if block_excluded {
                    Err("eh_funclet")
                } else {
                    plan_site(instruction, allow_dynamic_fn)
                };
                let kind = match candidate {
                    Ok(kind) => kind,
                    Err(reason) => {
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.skip(reason, 1);
                        }
                        continue;
                    }
                };
                if let Some(counts) = counts.as_deref_mut() {
                    counts.eligible += 1;
                }
                let budget = if module_used + sites.len() >= MODULE_LIMIT {
                    Some("module_budget")
                } else if function_used + sites.len() >= FUNCTION_LIMIT {
                    Some("function_budget")
                } else {
                    None
                };
                if let Some(reason) = budget {
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.skip(reason, 1);
                    }
                } else {
                    if sites.capacity() == 0 {
                        sites.reserve_exact(FUNCTION_LIMIT);
                    }
                    sites.push(Site { instruction, kind });
                }
            }
        }
        for site in sites {
            match site.kind {
                SiteKind::Constant { width, bits } => {
                    let ty = if width == 32 {
                        context.i32_type()
                    } else {
                        context.i64_type()
                    };
                    let decoded = decoder.emit(site.instruction, ty, bits, rng)?;
                    let replacement = unsafe {
                        lyra_gep_offset_replace(
                            site.instruction.as_value_ref(),
                            decoded.as_value_ref(),
                        )
                    };
                    unsafe { LLVMSetMetadata(replacement, marker, annotation.as_value_ref()) };
                    summary.transformed += 1;
                    summary.instructions_added += 2;
                }
                SiteKind::Dynamic(dyn_plan) => {
                    let ty = if dyn_plan.index_width == 32 {
                        context.i32_type()
                    } else {
                        context.i64_type()
                    };
                    let mut acc: Option<IntValue<'ctx>> = None;
                    let mut added = 0usize;
                    for term in 0..(dyn_plan.term_count as usize) {
                        let raw_idx = unsafe { IntValue::new(dyn_plan.term_idx[term]) };
                        let idx_width = raw_idx.get_type().get_bit_width();
                        builder.position_before(&site.instruction);
                        let idx = if idx_width < dyn_plan.index_width {
                            let v = builder.build_int_s_extend(raw_idx, ty, "gep.idx")?;
                            if let Some(inst) = v.as_instruction() {
                                unsafe {
                                    LLVMSetMetadata(
                                        inst.as_value_ref(),
                                        marker,
                                        annotation.as_value_ref(),
                                    )
                                };
                            }
                            added += 1;
                            v
                        } else if idx_width > dyn_plan.index_width {
                            let v = builder.build_int_truncate(raw_idx, ty, "gep.idx")?;
                            if let Some(inst) = v.as_instruction() {
                                unsafe {
                                    LLVMSetMetadata(
                                        inst.as_value_ref(),
                                        marker,
                                        annotation.as_value_ref(),
                                    )
                                };
                            }
                            added += 1;
                            v
                        } else {
                            raw_idx
                        };
                        let decoded_stride =
                            decoder.emit(site.instruction, ty, dyn_plan.term_stride[term], rng)?;
                        added += 2;
                        builder.position_before(&site.instruction);
                        let scaled = builder.build_int_mul(idx, decoded_stride, "gep.scale")?;
                        if let Some(inst) = scaled.as_instruction() {
                            unsafe {
                                LLVMSetMetadata(
                                    inst.as_value_ref(),
                                    marker,
                                    annotation.as_value_ref(),
                                )
                            };
                        }
                        added += 1;
                        acc = Some(match acc {
                            None => scaled,
                            Some(prev) => {
                                let sum = builder.build_int_add(prev, scaled, "gep.sum")?;
                                if let Some(inst) = sum.as_instruction() {
                                    unsafe {
                                        LLVMSetMetadata(
                                            inst.as_value_ref(),
                                            marker,
                                            annotation.as_value_ref(),
                                        )
                                    };
                                }
                                added += 1;
                                sum
                            }
                        });
                    }
                    let mut total = acc.expect("dynamic GEP has at least one variable term");
                    if dyn_plan.has_const_offset != 0 {
                        let decoded_const =
                            decoder.emit(site.instruction, ty, dyn_plan.const_offset, rng)?;
                        added += 2;
                        builder.position_before(&site.instruction);
                        let sum = builder.build_int_add(total, decoded_const, "gep.off")?;
                        if let Some(inst) = sum.as_instruction() {
                            unsafe {
                                LLVMSetMetadata(
                                    inst.as_value_ref(),
                                    marker,
                                    annotation.as_value_ref(),
                                )
                            };
                        }
                        added += 1;
                        total = sum;
                    }
                    let replacement = unsafe {
                        lyra_gep_dynamic_replace(
                            site.instruction.as_value_ref(),
                            total.as_value_ref(),
                            dyn_plan.clear_nuw,
                        )
                    };
                    unsafe { LLVMSetMetadata(replacement, marker, annotation.as_value_ref()) };
                    summary.transformed += 1;
                    summary.dynamic_sites += 1;
                    summary.instructions_added += added;
                }
            }
            module_used += 1;
            if let Some(counts) = counts.as_deref_mut() {
                counts.transformed += 1;
                counts.record_function(&function.get_name().to_string_lossy());
            }
        }
    }
    util::verify_module(module)?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::types::AsTypeRef;
    use inkwell::values::{AnyValue, IntValue};
    use inkwell::OptimizationLevel;
    use llvm_sys::core::*;
    use rand::{rngs::StdRng, SeedableRng};

    const LAYOUT: &str = "e-p:64:64-i64:64-n8:16:32:64";

    fn parse<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                ir.as_bytes(),
                "gep-test",
            ))
            .unwrap();
        module.verify().unwrap();
        module
    }

    fn targeted<'ctx>(context: &'ctx Context, layout: &str, ir: &str) -> Module<'ctx> {
        parse(
            context,
            &format!(
                "target triple = \"x86_64-unknown-linux-gnu\"\ntarget datalayout = \"{layout}\"\n{ir}"
            ),
        )
    }

    fn run<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>, seed: u64) -> Counts {
        let mut counts = Counts::default();
        transform(
            context,
            module,
            &mut StdRng::seed_from_u64(seed),
            Some(&mut counts),
        )
        .unwrap();
        assert_eq!(counts.considered, counts.transformed + counts.skipped);
        counts
    }

    fn geps(function: FunctionValue<'_>) -> Vec<InstructionValue<'_>> {
        function
            .get_basic_block_iter()
            .flat_map(|b| b.get_instructions())
            .filter(|i| i.get_opcode() == InstructionOpcode::GetElementPtr)
            .collect()
    }

    fn instruction_count(module: &Module<'_>) -> usize {
        module
            .get_functions()
            .flat_map(|f| f.get_basic_block_iter())
            .flat_map(|b| b.get_instructions())
            .count()
    }

    // Inspect the actual decoded index used by the replacement, not the plan.
    fn decoded_bits(gep: InstructionValue<'_>) -> (u32, u64) {
        unsafe {
            let decoded = LLVMGetOperand(gep.as_value_ref(), 1);
            let opaque = LLVMGetOperand(decoded, 0);
            let encoded = IntValue::new(LLVMGetOperand(opaque, 0));
            let key = IntValue::new(LLVMGetOperand(decoded, 1));
            let encoded = encoded.get_zero_extended_constant().unwrap();
            let key_bits = key.get_zero_extended_constant().unwrap();
            assert_ne!(encoded, 0);
            assert_ne!(key_bits, 0);
            (key.get_type().get_bit_width(), encoded ^ key_bits)
        }
    }

    #[test]
    fn native_layouts_flags_wide_indices_and_pointer_identity() {
        let cases = [
            ("struct", "inbounds { i8, i64 }, ptr %base, i64 0, i32 1", 8),
            (
                "packed",
                "inbounds <{ i8, i64 }>, ptr %base, i32 0, i32 1",
                1,
            ),
            (
                "nested",
                "inbounds { i8, { i16, i64 }, [3 x i32] }, ptr %base, i64 0, i32 1, i32 1",
                16,
            ),
            ("array", "inbounds [7 x i32], ptr %base, i16 0, i32 3", 12),
            ("negative", "i32, ptr %base, i8 -2", -8),
            (
                "onepast",
                "inbounds [16 x i8], ptr %base, i64 0, i64 16",
                16,
            ),
            ("nusw", "nusw i16, ptr %base, i64 -3", -6),
            ("nuw", "nuw i16, ptr %base, i64 3", 6),
            ("both", "inbounds nuw i64, ptr %base, i64 1", 8),
            ("wide", "i8, ptr %base, i128 18446744073709551621", 5),
            (
                "product_wrap",
                "i64, ptr %base, i128 2305843009213693953",
                8,
            ),
        ];
        let ir = cases
            .iter()
            .map(|(name, gep, _)| format!("define ptr @{name}(ptr %base) memory(none) {{\n%field = getelementptr {gep}\nret ptr %field\n}}\n"))
            .collect::<String>();
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let context = Context::create();
            let mut module = parse(&context, &ir);
            util::set_native_test_target(&module);
            let baseline = module.clone();
            let flags = cases.map(|(name, _, _)| unsafe {
                LLVMGEPGetNoWrapFlags(geps(module.get_function(name).unwrap())[0].as_value_ref())
            });
            let before = instruction_count(&module);
            let counts = run(&context, &mut module, 42);
            assert_eq!(counts.transformed, cases.len());
            assert_eq!(instruction_count(&module), before + 2 * cases.len());
            assert_eq!(module.get_globals().count(), 0);
            assert_eq!(module.get_functions().count(), cases.len());
            for ((name, _, offset), flags) in cases.iter().zip(flags) {
                let function = module.get_function(name).unwrap();
                assert_eq!(function.count_basic_blocks(), 1);
                let gep = geps(function)[0];
                assert_eq!(decoded_bits(gep), (64, *offset as u64));
                assert_eq!(unsafe { LLVMGEPGetNoWrapFlags(gep.as_value_ref()) }, flags);
                for instruction in function
                    .get_basic_block_iter()
                    .flat_map(|b| b.get_instructions())
                {
                    assert!(!matches!(
                        instruction.get_opcode(),
                        InstructionOpcode::PtrToInt
                            | InstructionOpcode::IntToPtr
                            | InstructionOpcode::Alloca
                            | InstructionOpcode::Load
                            | InstructionOpcode::Store
                    ));
                }
            }
            let plain = baseline.create_jit_execution_engine(level).unwrap();
            let rewritten = module.create_jit_execution_engine(level).unwrap();
            let mut allocation = [0u8; 96];
            let base = unsafe { allocation.as_mut_ptr().add(32) };
            for (name, _, offset) in cases {
                type Call = unsafe extern "C" fn(*mut u8) -> *mut u8;
                let expected = base.wrapping_offset(offset as isize);
                unsafe {
                    assert_eq!(
                        plain.get_function::<Call>(name).unwrap().call(base),
                        expected
                    );
                    assert_eq!(
                        rewritten.get_function::<Call>(name).unwrap().call(base),
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn index_width_modulo_truncation_sign_extension_and_layout_padding() {
        let cases = [
            ("i8, ptr %p, i128 4294967303", 7u64),
            ("i8, ptr %p, i128 18446744073709551623", 7),
            ("i8, ptr %p, i64 -4294967295", 1),
            ("i8, ptr %p, i8 -1", u32::MAX as u64),
            ("i64, ptr %p, i64 536870913", 8),
            ("[3 x i32], ptr %p, i64 357913942, i16 1", 12),
            ("{ i8, i64 }, ptr %p, i128 268435456, i32 1", 8),
            ("<{ i8, i64 }>, ptr %p, i64 0, i32 1", 1),
            ("inbounds i64, ptr %p, i64 1", 8),
            ("nuw i8, ptr %p, i128 7", 7),
            ("nusw i8, ptr %p, i64 -1", u32::MAX as u64),
        ];
        let source = cases
            .iter()
            .enumerate()
            .map(|(i, (gep, _))| {
                format!("define ptr @f{i}(ptr %p) {{ %q = getelementptr {gep}\nret ptr %q }}\n")
            })
            .collect::<String>();
        let context = Context::create();
        for (triple, layout) in [
            ("x86_64-unknown-linux-gnu", "e-p:64:64:64:32-i64:64"),
            ("aarch64-unknown-linux-gnu", "e-p:64:64:64:32-i64:64"),
            ("arm64-apple-darwin", "e-p:64:64:64:32-i64:64"),
            ("x86_64-unknown-linux-gnux32", "e-p:32:32-i64:64"),
        ] {
            let mut module = targeted(&context, layout, &source);
            module.set_triple(&inkwell::targets::TargetTriple::create(triple));
            let flags: Vec<_> = (0..cases.len())
                .map(|i| unsafe {
                    LLVMGEPGetNoWrapFlags(
                        geps(module.get_function(&format!("f{i}")).unwrap())[0].as_value_ref(),
                    )
                })
                .collect();
            for (i, (_, expected)) in cases.iter().enumerate() {
                assert_eq!(
                    plan(geps(module.get_function(&format!("f{i}")).unwrap())[0]),
                    Ok((32, *expected))
                );
            }
            assert_eq!(run(&context, &mut module, 9).transformed, cases.len());
            for (i, (_, expected)) in cases.iter().enumerate() {
                let function = module.get_function(&format!("f{i}")).unwrap();
                let gep = geps(function)[0];
                assert_eq!(decoded_bits(gep), (32, *expected));
                assert_eq!(
                    unsafe { LLVMGEPGetNoWrapFlags(gep.as_value_ref()) },
                    flags[i]
                );
                // A byte GEP retains the full original pointer, including the
                // upper 32 bits with a narrower index. Only address arithmetic
                // is modulo 2^32; the pointer is never narrowed to that width.
                assert_eq!(
                    unsafe { LLVMGetOperand(gep.as_value_ref(), 0) },
                    function.get_first_param().unwrap().as_value_ref()
                );
            }
        }
    }

    #[test]
    fn native_memory_uses_keep_atomicity_volatility_alignment_and_equality() {
        let context = Context::create();
        let mut module = parse(
            &context,
            r#"
            define i64 @access(ptr %base, ptr %expected) {
                %field = getelementptr inbounds i64, ptr %base, i32 2
                store atomic volatile i64 73, ptr %field seq_cst, align 8
                %value = load atomic volatile i64, ptr %field seq_cst, align 8
                %same = icmp eq ptr %field, %expected
                %bit = zext i1 %same to i64
                %answer = add i64 %value, %bit
                ret i64 %answer
            }
        "#,
        );
        util::set_native_test_target(&module);
        let baseline = module.clone();
        let uses: Vec<_> = module
            .get_function("access")
            .unwrap()
            .get_basic_block_iter()
            .flat_map(|b| b.get_instructions())
            .filter(|i| {
                matches!(
                    i.get_opcode(),
                    InstructionOpcode::Load | InstructionOpcode::Store
                )
            })
            .collect();
        let properties: Vec<_> = uses
            .iter()
            .map(|i| unsafe {
                (
                    LLVMGetAlignment(i.as_value_ref()),
                    LLVMGetVolatile(i.as_value_ref()),
                    LLVMGetOrdering(i.as_value_ref()),
                )
            })
            .collect();
        assert_eq!(run(&context, &mut module, 42).transformed, 1);
        for (instruction, before) in uses.into_iter().zip(properties) {
            assert_eq!(
                unsafe {
                    (
                        LLVMGetAlignment(instruction.as_value_ref()),
                        LLVMGetVolatile(instruction.as_value_ref()),
                        LLVMGetOrdering(instruction.as_value_ref()),
                    )
                },
                before
            );
        }
        for source in [baseline, module] {
            let engine = source
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            type Call = unsafe extern "C" fn(*mut u64, *mut u64) -> u64;
            unsafe {
                let call = engine.get_function::<Call>("access").unwrap();
                let mut values = [11u64; 4];
                let base = values.as_mut_ptr();
                assert_eq!(call.call(base, base.add(2)), 74);
                assert_eq!(values, [11, 11, 73, 11]);
                assert_eq!(call.call(base, base.add(1)), 73);
            }
        }
    }

    #[test]
    fn metadata_debug_locations_records_and_result_names_survive() {
        let context = Context::create();
        let mut module = targeted(
            &context,
            LAYOUT,
            r#"
            define ptr @candidate(ptr %base) !dbg !4 {
            entry:
                #dbg_value(ptr %base, !9, !DIExpression(), !7)
                %field = getelementptr inbounds { i8, i64 }, ptr %base, i64 0, i32 1, !dbg !7, !custom !8
                #dbg_value(ptr %field, !10, !DIExpression(), !7)
                ret ptr %field, !dbg !7
            }
            !llvm.dbg.cu = !{!0}
            !llvm.module.flags = !{!1}
            !0 = distinct !DICompileUnit(language: DW_LANG_C, file: !2, producer: "lyra-test", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug)
            !1 = !{i32 2, !"Debug Info Version", i32 3}
            !2 = !DIFile(filename: "gep.c", directory: ".")
            !3 = !DISubroutineType(types: !5)
            !4 = distinct !DISubprogram(name: "candidate", scope: !2, file: !2, line: 1, type: !3, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0)
            !5 = !{!6, !6}
            !6 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
            !7 = !DILocation(line: 2, column: 1, scope: !4)
            !8 = !{i32 81}
            !9 = !DILocalVariable(name: "base", arg: 1, scope: !4, file: !2, line: 1, type: !6)
            !10 = !DILocalVariable(name: "field", scope: !4, file: !2, line: 2, type: !6)
        "#,
        );
        let function = module.get_function("candidate").unwrap();
        let original = geps(function)[0];
        let kinds = ["dbg", "custom"].map(|name| context.get_kind_id(name));
        let metadata = kinds.map(|kind| original.get_metadata(kind).unwrap());
        assert_eq!(run(&context, &mut module, 42).transformed, 1);
        let replacement = geps(function)[0];
        for (kind, before) in kinds.into_iter().zip(metadata) {
            assert_eq!(replacement.get_metadata(kind), Some(before));
        }
        let text = function.print_to_string().to_string();
        assert!(text.contains("%field = getelementptr inbounds i8"));
        assert_eq!(text.matches("#dbg_value(").count(), 2);
        assert!(text.contains("#dbg_value(ptr %base,"));
        assert!(text.contains("#dbg_value(ptr %field,"));
        let ret = function
            .get_first_basic_block()
            .unwrap()
            .get_terminator()
            .unwrap();
        assert_eq!(
            unsafe { LLVMGetOperand(ret.as_value_ref(), 0) },
            replacement.as_value_ref()
        );
    }

    #[test]
    fn unsupported_shapes_dynamic_scalable_spaces_and_zero_offsets_stay_unchanged() {
        let context = Context::create();
        let mut module = targeted(
            &context,
            "e-p:64:64-p1:64:64-ni:1",
            r#"
            @array = global [4 x i8] zeroinitializer
            define ptr @dynamic(ptr %p, i64 %index) { %q = getelementptr i8, ptr %p, i64 %index
                ret ptr %q }
            define <2 x ptr> @vector_index(ptr %p) { %q = getelementptr i8, ptr %p, <2 x i64> <i64 1, i64 2>
                ret <2 x ptr> %q }
            define <2 x ptr> @vector_base(<2 x ptr> %p) { %q = getelementptr i8, <2 x ptr> %p, i64 1
                ret <2 x ptr> %q }
            define ptr addrspace(1) @nonintegral(ptr addrspace(1) %p) { %q = getelementptr i8, ptr addrspace(1) %p, i64 1
                ret ptr addrspace(1) %q }
            define ptr @scalable(ptr %p) { %q = getelementptr <vscale x 4 x i32>, ptr %p, i64 1
                ret ptr %q }
            define ptr @zero(ptr %p) { %q = getelementptr i8, ptr %p, i64 0
                ret ptr %q }
            define ptr @cancel(ptr %p) { %q = getelementptr [4 x i8], ptr %p, i64 1, i64 -4
                ret ptr %q }
            define ptr @overflow_zero(ptr %p) { %q = getelementptr i64, ptr %p, i128 2305843009213693952
                ret ptr %q }
            define ptr @expression() { ret ptr getelementptr ([4 x i8], ptr @array, i64 0, i64 1) }
        "#,
        );
        let expression = module
            .get_function("expression")
            .unwrap()
            .get_first_basic_block()
            .unwrap()
            .get_terminator()
            .unwrap();
        let expression = unsafe { LLVMGetOperand(expression.as_value_ref(), 0) };
        let mut width = 0;
        let mut bits = 0;
        assert_eq!(
            unsafe { lyra_gep_offset_plan(expression, &mut width, &mut bits) },
            1
        );
        let before = module.print_to_string();
        let counts = run(&context, &mut module, 0);
        assert_eq!(counts.considered, 8);
        assert_eq!(counts.transformed, 0);
        for (reason, expected) in [
            ("dynamic_indices", 1),
            ("unsupported_shape", 2),
            ("address_space", 1),
            ("unsupported_type", 1),
            ("zero_offset", 3),
        ] {
            assert_eq!(counts.skip_reasons[reason], expected);
        }
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn unsized_source_is_rejected_before_layout_queries() {
        let context = Context::create();
        let module = targeted(&context, LAYOUT, "define ptr @f(ptr %p) { ret ptr %p }\n");
        let function = module.get_function("f").unwrap();
        let builder = context.create_builder();
        builder.position_before(
            &function
                .get_first_basic_block()
                .unwrap()
                .get_terminator()
                .unwrap(),
        );
        // Assembly rejects unsized sources, but the instruction construction
        // API can represent one before verification. Never ask DataLayout to
        // size it, and remove it again after exercising the planner guard.
        let ty = context.opaque_struct_type("Opaque");
        let mut index = context.i32_type().const_int(1, false).as_value_ref();
        let mut width = 0;
        let mut bits = 0;
        unsafe {
            let gep = LLVMBuildGEP2(
                builder.as_mut_ptr(),
                ty.as_type_ref(),
                function.get_first_param().unwrap().as_value_ref(),
                &mut index,
                1,
                c"unsized".as_ptr(),
            );
            assert_eq!(lyra_gep_offset_plan(gep, &mut width, &mut bits), 3);
            LLVMInstructionEraseFromParent(gep);
        }
        module.verify().unwrap();
    }

    #[test]
    fn missing_layout_target_unsupported_width_and_architecture_are_untouched() {
        let context = Context::create();
        let ir = "define ptr @f(ptr %p) { %q = getelementptr i8, ptr %p, i64 1\nret ptr %q }\n";
        for (header, reason) in [
            (String::new(), "unsupported_target"),
            (format!("target datalayout = \"{LAYOUT}\"\n"), "unsupported_target"),
            ("target triple = \"x86_64-unknown-linux-gnu\"\n".to_owned(), "missing_layout"),
            (format!("target triple = \"riscv64-unknown-linux-gnu\"\ntarget datalayout = \"{LAYOUT}\"\n"), "unsupported_target"),
            ("target triple = \"x86_64-unknown-linux-gnu\"\ntarget datalayout = \"e-p:64:64:64:16\"\n".to_owned(), "unsupported_width"),
            ("target triple = \"x86_64-unknown-linux-gnu\"\ntarget datalayout = \"e-p:128:128:128:64\"\n".to_owned(), "unsupported_width"),
        ] {
            let mut module = parse(&context, &(header + ir));
            let before = module.print_to_string();
            let counts = run(&context, &mut module, 1);
            assert_eq!(counts.transformed, 0);
            assert_eq!(counts.skip_reasons[reason], 1);
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn special_function_attributes_helpers_and_musttail_are_untouched() {
        let context = Context::create();
        let mut ir =
            "@bytes = global [2 x i8] zeroinitializer\ndeclare ptr @callee(ptr)\n".to_owned();
        for (i, attribute) in [
            "naked",
            "returns_twice",
            "convergent",
            "noduplicate",
            "presplitcoroutine",
            "noinline optnone",
            "\"thunk\"",
            "\"lyra.vm\"",
            "\"lyra.runtime\"",
        ]
        .into_iter()
        .enumerate()
        {
            let base = if attribute == "naked" { "@bytes" } else { "%p" };
            ir.push_str(&format!("define ptr @excluded{i}(ptr %p) {attribute} {{ %q = getelementptr i8, ptr {base}, i32 1\nret ptr %q }}\n"));
        }
        ir.push_str("define ptr @tail(ptr %p) { %q = getelementptr i8, ptr %p, i64 1\n%v = musttail call ptr @callee(ptr %q)\nret ptr %v }\n");
        let mut module = targeted(&context, LAYOUT, &ir);
        let before = module.print_to_string();
        let counts = run(&context, &mut module, 0);
        assert_eq!(counts.skip_reasons["function_exclusion"], 9);
        assert_eq!(counts.skip_reasons["musttail"], 1);
        assert_eq!(counts.transformed, 0);
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn budgets_seed_determinism_and_reapplication_count_retained_geps_only() {
        let context = Context::create();
        let mut ir = String::new();
        for f in 0..20 {
            ir.push_str(&format!("define ptr @f{f}(ptr %p) {{\n"));
            for i in 0..10 {
                ir.push_str(&format!(
                    "%q{i} = getelementptr i8, ptr %p, i64 {}\n",
                    i + 1
                ));
            }
            ir.push_str("ret ptr %q9\n}\n");
        }
        let mut first = targeted(&context, LAYOUT, &ir);
        let mut second = first.clone();
        let mut different = first.clone();
        let before = instruction_count(&first);
        let counts = run(&context, &mut first, 42);
        assert_eq!(counts.transformed, MODULE_LIMIT);
        assert_eq!(instruction_count(&first), before + 2 * MODULE_LIMIT);
        assert!(counts.skip_reasons["function_budget"] > 0);
        assert!(counts.skip_reasons["module_budget"] > 0);
        run(&context, &mut second, 42);
        run(&context, &mut different, 43);
        assert_eq!(first.print_to_string(), second.print_to_string());
        assert_ne!(first.print_to_string(), different.print_to_string());
        let serialized = first.print_to_string();
        let mut reparsed = parse(&context, serialized.to_str().unwrap());
        assert_eq!(run(&context, &mut reparsed, 99).transformed, 0);
        assert_eq!(reparsed.print_to_string(), serialized);
        for function in reparsed.get_functions() {
            assert!(retained(function, context.get_kind_id(MARKER)) <= FUNCTION_LIMIT);
        }
        let mut partial = targeted(
            &context,
            LAYOUT,
            "define ptr @early(ptr %p) { %q = getelementptr i8, ptr %p, i64 1\nret ptr %q }\n",
        );
        assert_eq!(run(&context, &mut partial, 1).transformed, 1);
        let source = format!("{}\ndefine ptr @later(ptr %p) {{ %q = getelementptr i8, ptr %p, i64 3\nret ptr %q }}\n", partial.print_to_string().to_str().unwrap());
        let mut extended = parse(&context, &source);
        assert_eq!(run(&context, &mut extended, 2).transformed, 1);
        assert_eq!(
            extended
                .get_functions()
                .map(|f| retained(f, context.get_kind_id(MARKER)))
                .sum::<usize>(),
            2
        );
    }

    #[test]
    fn dynamic_gep_modifier_preserves_mixed_struct_negative_narrow_and_2d_offsets() {
        let ir = r#"
            %Rec = type { i8, i32, [3 x i16] }
            define ptr @dyn_i32(ptr %base, i64 %idx) noinline {
              %p = getelementptr inbounds i32, ptr %base, i64 %idx
              ret ptr %p
            }
            define ptr @dyn_struct_field(ptr %base, i32 %idx) noinline {
              %p = getelementptr inbounds %Rec, ptr %base, i32 %idx, i32 2, i64 2
              ret ptr %p
            }
            define ptr @dyn_2d(ptr %base, i16 %row, i8 %col) noinline {
              %p = getelementptr [4 x i32], ptr %base, i16 %row, i8 %col
              ret ptr %p
            }
            define ptr @dyn_unit_i8_skipped(ptr %base, i64 %idx) noinline {
              %p = getelementptr i8, ptr %base, i64 %idx
              ret ptr %p
            }
            define ptr @dyn_three_terms_skipped(ptr %base, i64 %a, i64 %b, i64 %c) noinline {
              %p = getelementptr [4 x [3 x i32]], ptr %base, i64 %a, i64 %b, i64 %c
              ret ptr %p
            }
        "#;
        let context = Context::create();
        // With dynamic=false, all five are skipped as dynamic_indices.
        let mut legacy = targeted(&context, LAYOUT, ir);
        let before = legacy.print_to_string();
        let legacy_counts = run(&context, &mut legacy, 0);
        assert_eq!(legacy_counts.transformed, 0);
        assert_eq!(legacy_counts.skip_reasons.get("dynamic_indices"), Some(&5));
        assert_eq!(legacy.print_to_string(), before);

        // With dynamic=true, the first three transform cleanly and the last two skip.
        for seed in [0_u64, 1, 42] {
            let mut module = targeted(&context, LAYOUT, ir);
            let mut counts = Counts::default();
            let summary = transform_with_options(
                &context,
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                Some(&mut counts),
                true,
            )
            .unwrap();
            assert_eq!(summary.transformed, 3);
            assert_eq!(summary.dynamic_sites, 3);
            assert_eq!(counts.considered, 5);
            assert_eq!(counts.transformed, 3);
            assert_eq!(counts.considered, counts.transformed + counts.skipped);
            assert_eq!(counts.skip_reasons.get("unit_stride_zero_offset"), Some(&1));
            assert_eq!(counts.skip_reasons.get("dynamic_term_budget"), Some(&1));

            // Re-running is idempotent.
            let mut counts2 = Counts::default();
            let summary2 = transform_with_options(
                &context,
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                Some(&mut counts2),
                true,
            )
            .unwrap();
            assert_eq!(summary2.transformed, 0);

            // Verify native JIT pointer arithmetic on positive, zero, and negative indices.
            let mut native = parse(&context, ir);
            super::super::util::set_native_test_target(&native);
            let mut c3 = Counts::default();
            let s3 = transform_with_options(
                &context,
                &mut native,
                &mut StdRng::seed_from_u64(seed),
                Some(&mut c3),
                true,
            )
            .unwrap();
            assert_eq!(s3.dynamic_sites, 3);
            let engine = native
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                let base = 0x10000_usize as *const u8;
                let f_i32 = engine
                    .get_function::<unsafe extern "C" fn(*const u8, i64) -> *const u8>("dyn_i32")
                    .unwrap();
                for idx in [-3_i64, -1, 0, 1, 7] {
                    assert_eq!(
                        f_i32.call(base, idx) as isize - base as isize,
                        (idx * 4) as isize
                    );
                }
                let f_rec = engine
                    .get_function::<unsafe extern "C" fn(*const u8, i32) -> *const u8>(
                        "dyn_struct_field",
                    )
                    .unwrap();
                // %Rec = { i8 (0), pad(3), i32 (4..8), [3 x i16] (8..14), pad(2) } => alloc size 16, field (2,2) at +12.
                for idx in [-2_i32, 0, 1, 5] {
                    assert_eq!(
                        f_rec.call(base, idx) as isize - base as isize,
                        (idx as isize) * 16 + 12
                    );
                }
                let f_2d = engine
                    .get_function::<unsafe extern "C" fn(*const u8, i16, i8) -> *const u8>("dyn_2d")
                    .unwrap();
                for (r, c) in [(-2_i16, -1_i8), (0, 0), (3, 2)] {
                    assert_eq!(
                        f_2d.call(base, r, c) as isize - base as isize,
                        (r as isize) * 16 + (c as isize) * 4
                    );
                }
            }
        }
    }

    #[test]
    fn tier67_eh_aware_gep_offset_supports_itanium_and_msvc_entry_blocks_while_skipping_funclets() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let context = Context::create();
        let itanium_ir = r#"
            %Pair = type { i32, i64 }
            declare i32 @__gxx_personality_v0(...)
            declare void @may_throw(i32)

            define ptr @itanium_eh_gep(ptr %base, i64 %idx) personality ptr @__gxx_personality_v0 {
            entry:
                %field = getelementptr inbounds %Pair, ptr %base, i64 0, i32 1
                invoke void @may_throw(i32 1) to label %ok unwind label %lpad
            ok:
                %elem = getelementptr inbounds i64, ptr %field, i64 %idx
                ret ptr %elem
            lpad:
                %lp = landingpad { ptr, i32 } cleanup
                %cleanup_ptr = getelementptr i8, ptr %base, i64 16
                store i8 1, ptr %cleanup_ptr
                resume { ptr, i32 } %lp
            }
        "#;
        let mut imod = targeted(&context, LAYOUT, itanium_ir);
        let mut icounts = Counts::default();
        let istats = transform_with_options(
            &context,
            &mut imod,
            &mut StdRng::seed_from_u64(42),
            Some(&mut icounts),
            true,
        )
        .unwrap();
        assert_eq!(istats.transformed, 3);
        assert_eq!(istats.dynamic_sites, 1);
        assert_eq!(icounts.skipped, 0);
        imod.verify().unwrap();

        let msvc_ir = r#"
            target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
            target triple = "x86_64-pc-windows-msvc"

            %Pair = type { i32, i64 }
            declare i32 @__CxxFrameHandler3(...)
            declare void @may_throw(i32)

            define ptr @msvc_eh_gep(ptr %base, i64 %idx) personality ptr @__CxxFrameHandler3 {
            entry:
                %field = getelementptr inbounds %Pair, ptr %base, i64 0, i32 1
                invoke void @may_throw(i32 1) to label %ok unwind label %ehcleanup
            ok:
                %elem = getelementptr inbounds i64, ptr %field, i64 %idx
                ret ptr %elem
            ehcleanup:
                %cp = cleanuppad within none []
                %cleanup_ptr = getelementptr i8, ptr %base, i64 16
                store i8 1, ptr %cleanup_ptr
                cleanupret from %cp unwind to caller
            }
        "#;
        let mut mmod = parse(&context, msvc_ir);
        let mut mcounts = Counts::default();
        let mstats = transform_with_options(
            &context,
            &mut mmod,
            &mut StdRng::seed_from_u64(42),
            Some(&mut mcounts),
            true,
        )
        .unwrap();
        // Entry and normal-continuation GEPs transform; cleanuppad funclet GEP is skipped.
        assert_eq!(mstats.transformed, 2);
        assert_eq!(mstats.dynamic_sites, 1);
        assert_eq!(mcounts.skip_reasons.get("eh_funclet"), Some(&1));
        mmod.verify().unwrap();

        super::super::util::init_llvm_test_targets();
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
        let obj = tm.write_to_memory_buffer(&mmod, FileType::Object).unwrap();
        assert!(!obj.as_slice().is_empty());
    }
}
