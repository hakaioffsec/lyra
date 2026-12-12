// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Register-only literal decoding. The empty asm has an initialized, tied
//! input/output register: its result is exactly C xor K. XOR with K therefore
//! recovers C for every bit pattern, independently of signed interpretation.
//! LLVM cannot inspect that identity, but no memory, frame, or observable side
//! effect is introduced. Replacing just the operand preserves flags, metadata,
//! and poison behavior (including exact/nsw/nuw and unknown other operands).

use anyhow::Result;
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::types::{AsTypeRef, FloatType, IntType};
use inkwell::values::{AsValueRef, BasicValue, InstructionOpcode, InstructionValue, IntValue};
use llvm_sys::core::*;
use llvm_sys::LLVMTypeKind;
use rand::RngExt;

use super::coverage::{self, Counts};
use super::integer_decoder::{self, Decoder, Exclusions};
use super::{seed, util};

const FUNCTION_LIMIT: usize = 8;
const MODULE_LIMIT: usize = 128;
const MARKER: &str = "lyra.constant_blind";
const FP_MARKER: &str = "lyra.constant_blind_fp";

#[derive(Clone, Copy)]
struct Site<'ctx> {
    instruction: InstructionValue<'ctx>,
    index: u32,
    literal: IntValue<'ctx>,
    bits: u64,
}

#[derive(Clone, Copy)]
struct FpSite<'ctx> {
    instruction: InstructionValue<'ctx>,
    index: u32,
    int_ty: IntType<'ctx>,
    fp_ty: FloatType<'ctx>,
    bits: u64,
}

fn allowed(opcode: InstructionOpcode, index: u32) -> bool {
    use InstructionOpcode::*;
    match opcode {
        Add | Sub | Mul | UDiv | SDiv | URem | SRem | And | Or | Xor | Shl | LShr | AShr | ICmp => {
            index < 2
        }
        Select => index == 1 || index == 2,
        Trunc | ZExt | SExt | Store | Return => index == 0,
        _ => false,
    }
}

fn allowed_fp(opcode: InstructionOpcode, index: u32) -> bool {
    use InstructionOpcode::*;
    match opcode {
        FAdd | FSub | FMul | FDiv | FRem | FCmp => index < 2,
        Select => index == 1 || index == 2,
        FNeg | FPTrunc | FPExt | FPToUI | FPToSI | BitCast | Store | Return => index == 0,
        _ => false,
    }
}

fn retained(function: inkwell::values::FunctionValue<'_>, marker: u32) -> usize {
    function
        .get_basic_block_iter()
        .flat_map(|b| b.get_instructions())
        .filter(|i| i.get_opcode() == InstructionOpcode::Xor && i.get_metadata(marker).is_some())
        .count()
}

fn retained_fp(function: inkwell::values::FunctionValue<'_>, fp_marker: u32) -> usize {
    function
        .get_basic_block_iter()
        .flat_map(|b| b.get_instructions())
        .filter(|i| {
            i.get_opcode() == InstructionOpcode::BitCast && i.get_metadata(fp_marker).is_some()
        })
        .count()
}

#[allow(dead_code)]
pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    apply_with_options(context, module, false)
}

pub fn apply_with_options<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    fp: bool,
) -> Result<()> {
    println!("[*] Applying Constant Blinding...");
    let mut rng = seed::for_pass(
        "constant_blinding",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::default);
    let result = transform(context, module, &mut rng, counts.as_mut());
    let mut fp_transformed = 0usize;
    let fp_result = if fp && result.is_ok() {
        let mut fp_rng = seed::for_pass(
            "constant_blinding_fp",
            module.get_name().to_str().unwrap_or("module"),
            module.get_source_file_name().to_str().unwrap_or(""),
        );
        let r = transform_fp(context, module, &mut fp_rng, None);
        if let Ok(n) = r {
            fp_transformed = n;
        }
        r
    } else {
        Ok(0)
    };
    let ok = result.is_ok() && fp_result.is_ok();
    if let Some(counts) = counts.as_mut() {
        if !ok {
            counts.skip(
                "pass_aborted",
                counts.considered - counts.transformed - counts.skipped,
            );
        }
        counts.emit(
            "constant-blind",
            "constant_operands",
            module.get_name().to_str().unwrap_or("module"),
            &format!(
                "\"complete\":{},\"instructions_added\":{},\"fp_transformed\":{},\"fp_instructions_added\":{},",
                ok,
                counts.transformed * 2 + fp_transformed * 3,
                fp_transformed,
                fp_transformed * 3
            ),
        );
    }
    let transformed = result?;
    let _ = fp_result?;
    println!("        Blinded {transformed} constant operand(s)");
    if fp {
        println!("        Blinded {fp_transformed} floating-point constant operand(s)");
    }
    Ok(())
}

fn transform<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
) -> Result<usize> {
    let supported = integer_decoder::supported_target(module);
    if !supported && counts.is_none() {
        return Ok(0);
    }
    let mut transformed = 0;
    let marker = context.get_kind_id(MARKER);
    let fp_marker = context.get_kind_id(FP_MARKER);
    let gep_marker = context.get_kind_id(super::gep_offset::MARKER);
    let global_marker = context.get_kind_id(super::indirect_global::MARKER);
    let array_marker = context.get_kind_id(super::array_encoding::MARKER);
    let opaque_coupled_marker = context.get_kind_id(super::opaque_predicates::COUPLED_MARKER);
    let mut decoder = Decoder::new(context, marker, c"blind.opaque", "blind.decode");
    let exclusions = Exclusions::new();
    let mut module_used: usize = module.get_functions().map(|f| retained(f, marker)).sum();
    for function in module.get_functions() {
        let function_used = retained(function, marker);
        let exclusion = exclusions.reason(function);
        // Snapshot source-order operands before insertion, never the new decoder.
        // Capacity and length stay bounded even for enormous input functions.
        let mut sites = Vec::new();
        for block in function.get_basic_block_iter() {
            for instruction in block.get_instructions() {
                if instruction.get_metadata(marker).is_some()
                    || instruction.get_metadata(fp_marker).is_some()
                    || instruction.get_metadata(gep_marker).is_some()
                    || instruction.get_metadata(global_marker).is_some()
                    || instruction.get_metadata(array_marker).is_some()
                    || instruction.get_metadata(opaque_coupled_marker).is_some()
                {
                    continue;
                }
                for index in 0..instruction.get_num_operands() {
                    // Inspect the raw value before wrapping it: calls may carry
                    // metadata operands, which are not LLVM basic values.
                    let operand = unsafe { LLVMGetOperand(instruction.as_value_ref(), index) };
                    if unsafe { LLVMIsAConstantInt(operand).is_null() } {
                        continue;
                    }
                    let literal = unsafe { IntValue::new(operand) };
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.considered += 1;
                    }
                    let width = literal.get_type().get_bit_width();
                    let reason = if !supported {
                        Some("unsupported_target")
                    } else if let Some(reason) = exclusion {
                        Some(reason)
                    } else if !allowed(instruction.get_opcode(), index) {
                        Some("unsupported_context")
                    } else if !matches!(width, 8 | 16 | 32 | 64) {
                        Some("unsupported_width")
                    } else {
                        None
                    };
                    if let Some(reason) = reason {
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.skip(reason, 1);
                        }
                        continue;
                    }
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.eligible += 1;
                    }
                    if module_used + sites.len() >= MODULE_LIMIT {
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.skip("module_budget", 1);
                        }
                    } else if function_used + sites.len() >= FUNCTION_LIMIT {
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.skip("function_budget", 1);
                        }
                    } else {
                        if sites.capacity() == 0 {
                            sites.reserve_exact(FUNCTION_LIMIT);
                        }
                        sites.push(Site {
                            instruction,
                            index,
                            literal,
                            bits: literal
                                .get_zero_extended_constant()
                                .expect("supported ConstantInt width"),
                        });
                    }
                }
            }
        }
        for site in sites {
            let decoded =
                decoder.emit(site.instruction, site.literal.get_type(), site.bits, rng)?;
            assert!(site.instruction.set_operand(site.index, decoded));
            transformed += 1;
            if let Some(counts) = counts.as_deref_mut() {
                counts.transformed += 1;
            }
            module_used += 1;
        }
    }
    util::verify_module(module)?;
    Ok(transformed)
}

fn transform_fp<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
) -> Result<usize> {
    let supported = integer_decoder::supported_target(module);
    if !supported && counts.is_none() {
        return Ok(0);
    }
    let mut transformed = 0;
    let marker = context.get_kind_id(MARKER);
    let fp_marker = context.get_kind_id(FP_MARKER);
    let gep_marker = context.get_kind_id(super::gep_offset::MARKER);
    let global_marker = context.get_kind_id(super::indirect_global::MARKER);
    let array_marker = context.get_kind_id(super::array_encoding::MARKER);
    let mut decoder = Decoder::new(context, fp_marker, c"blind.fp.opaque", "blind.fp.decode");
    let builder = context.create_builder();
    let annotation = context.metadata_node(&[]);
    let exclusions = Exclusions::new();
    let mut module_used: usize = module
        .get_functions()
        .map(|f| retained_fp(f, fp_marker))
        .sum();
    for function in module.get_functions() {
        let function_used = retained_fp(function, fp_marker);
        let exclusion = exclusions.reason(function);
        let mut sites = Vec::new();
        for block in function.get_basic_block_iter() {
            for instruction in block.get_instructions() {
                if instruction.get_metadata(marker).is_some()
                    || instruction.get_metadata(fp_marker).is_some()
                    || instruction.get_metadata(gep_marker).is_some()
                    || instruction.get_metadata(global_marker).is_some()
                    || instruction.get_metadata(array_marker).is_some()
                {
                    continue;
                }
                for index in 0..instruction.get_num_operands() {
                    let operand = unsafe { LLVMGetOperand(instruction.as_value_ref(), index) };
                    if unsafe { LLVMIsAConstantFP(operand).is_null() } {
                        continue;
                    }
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.considered += 1;
                    }
                    let ty_kind = unsafe { LLVMGetTypeKind(LLVMTypeOf(operand)) };
                    let types = match ty_kind {
                        LLVMTypeKind::LLVMFloatTypeKind => {
                            Some((context.i32_type(), context.f32_type()))
                        }
                        LLVMTypeKind::LLVMDoubleTypeKind => {
                            Some((context.i64_type(), context.f64_type()))
                        }
                        _ => None,
                    };
                    let reason = if !supported {
                        Some("unsupported_target")
                    } else if let Some(reason) = exclusion {
                        Some(reason)
                    } else if !allowed_fp(instruction.get_opcode(), index) {
                        Some("unsupported_context")
                    } else if types.is_none() {
                        Some("unsupported_type")
                    } else {
                        None
                    };
                    if let Some(reason) = reason {
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.skip(reason, 1);
                        }
                        continue;
                    }
                    let (int_ty, fp_ty) = types.unwrap();
                    let bitcast = unsafe { LLVMConstBitCast(operand, int_ty.as_type_ref()) };
                    if unsafe { LLVMIsAConstantInt(bitcast).is_null() } {
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.skip("unsupported_constant", 1);
                        }
                        continue;
                    }
                    let bits = unsafe { LLVMConstIntGetZExtValue(bitcast) };
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.eligible += 1;
                    }
                    if module_used + sites.len() >= MODULE_LIMIT {
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.skip("module_budget", 1);
                        }
                    } else if function_used + sites.len() >= FUNCTION_LIMIT {
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.skip("function_budget", 1);
                        }
                    } else {
                        if sites.capacity() == 0 {
                            sites.reserve_exact(FUNCTION_LIMIT);
                        }
                        sites.push(FpSite {
                            instruction,
                            index,
                            int_ty,
                            fp_ty,
                            bits,
                        });
                    }
                }
            }
        }
        for site in sites {
            let decoded_int = decoder.emit(site.instruction, site.int_ty, site.bits, rng)?;
            builder.position_before(&site.instruction);
            let decoded_fp = builder.build_bit_cast(decoded_int, site.fp_ty, "blind.fp.cast")?;
            decoded_fp
                .as_instruction_value()
                .expect("non-constant bitcast")
                .set_metadata(annotation, fp_marker)
                .map_err(|e| anyhow::anyhow!("set constant-blind-fp metadata: {e}"))?;
            assert!(site.instruction.set_operand(site.index, decoded_fp));
            transformed += 1;
            if let Some(counts) = counts.as_deref_mut() {
                counts.transformed += 1;
            }
            module_used += 1;
        }
    }
    util::verify_module(module)?;
    Ok(transformed)
}

#[cfg(test)]
#[test]
fn gep_decoders_are_not_recursively_blinded_and_budgets_are_independent() {
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::values::AnyValue;
    use inkwell::OptimizationLevel;
    use rand::{rngs::StdRng, SeedableRng};

    let context = Context::create();
    let mut ir = "define i64 @composed(ptr %p) {\n".to_owned();
    for i in 0..8 {
        let base = if i == 0 {
            "%p".to_owned()
        } else {
            format!("%q{}", i - 1)
        };
        ir.push_str(&format!(
            "%q{i} = getelementptr inbounds i64, ptr {base}, i64 1\n"
        ));
    }
    ir.push_str("%loaded = load volatile i64, ptr %q7, align 8\n");
    for i in 0..8 {
        let value = if i == 0 {
            "%loaded".to_owned()
        } else {
            format!("%v{}", i - 1)
        };
        ir.push_str(&format!("%v{i} = add i64 {value}, {}\n", i + 1));
    }
    ir.push_str("ret i64 %v7\n}\n");
    let mut module = context
        .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
            ir.as_bytes(),
            "gep-composition",
        ))
        .unwrap();
    util::set_native_test_target(&module);
    super::gep_offset::apply(&context, &mut module).unwrap();
    let gep_marker = context.get_kind_id(super::gep_offset::MARKER);
    super::mba::apply(&context, &mut module).unwrap();
    let function = module.get_function("composed").unwrap();
    let gep_instructions: Vec<_> = function
        .get_basic_block_iter()
        .flat_map(|b| b.get_instructions())
        .filter(|i| i.get_metadata(gep_marker).is_some())
        .map(|i| (i, i.print_to_string()))
        .collect();
    assert_eq!(gep_instructions.len(), 24);
    let mut counts = Counts::default();
    transform(
        &context,
        &mut module,
        &mut StdRng::seed_from_u64(42),
        Some(&mut counts),
    )
    .unwrap();
    assert_eq!(
        (counts.considered, counts.eligible, counts.transformed),
        (8, 8, 8)
    );
    assert_eq!(retained(function, context.get_kind_id(MARKER)), 8);
    for (instruction, before) in gep_instructions {
        assert_eq!(instruction.print_to_string(), before);
    }
    let before = module.print_to_string();
    assert_eq!(
        transform(&context, &mut module, &mut StdRng::seed_from_u64(9), None).unwrap(),
        0
    );
    assert_eq!(module.print_to_string(), before);
    let engine = module
        .create_jit_execution_engine(OptimizationLevel::Aggressive)
        .unwrap();
    unsafe {
        type Call = unsafe extern "C" fn(*const u64) -> u64;
        let call = engine.get_function::<Call>("composed").unwrap();
        for value in [0, 73, u64::MAX] {
            let input = [value; 9];
            assert_eq!(call.call(input.as_ptr()), value.wrapping_add(36));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::values::AnyValue;
    use inkwell::OptimizationLevel;
    use rand::{rngs::StdRng, SeedableRng};

    fn parse<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let mut bytes = ir.as_bytes().to_vec();
        bytes.push(0);
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes,
                "constant-test",
            ))
            .unwrap();
        module.verify().unwrap();
        module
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

    #[test]
    fn native_widths_boundaries_and_pure_contracts() {
        let mut ir = String::new();
        let mut cases = Vec::new();
        for width in [8, 16, 32, 64] {
            let mask = u64::MAX >> (64 - width);
            for bits in [0, 1, mask, mask >> 1, (mask >> 1) + 1] {
                let name = format!("case{}", cases.len());
                let extension = if width == 64 {
                    "ret i64 %v".to_owned()
                } else {
                    format!("%out = zext i{width} %v to i64\nret i64 %out")
                };
                ir.push_str(&format!("define i64 @{name}() memory(none) nounwind willreturn {{\n%v = add i{width} {bits}, 0\n{extension}\n}}\n"));
                cases.push((name, bits));
            }
        }
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let context = Context::create();
            let mut module = parse(&context, &ir);
            util::set_native_test_target(&module);
            let baseline = module.clone();
            let plain = baseline.create_jit_execution_engine(level).unwrap();
            let before_blocks: usize = module
                .get_functions()
                .map(|f| f.count_basic_blocks() as usize)
                .sum();
            let counts = run(&context, &mut module, 42);
            assert_eq!(counts.transformed, 40);
            assert_eq!(module.get_globals().count(), 0);
            assert_eq!(
                module
                    .get_functions()
                    .map(|f| f.count_basic_blocks() as usize)
                    .sum::<usize>(),
                before_blocks
            );
            let text = module.print_to_string().to_string();
            assert!(!text.contains("volatile"));
            assert!(!text.contains("sideeffect"));
            assert!(text.contains("memory(none)"));
            let blinded = module.create_jit_execution_engine(level).unwrap();
            for (name, expected) in &cases {
                type Call = unsafe extern "C" fn() -> u64;
                unsafe {
                    assert_eq!(plain.get_function::<Call>(name).unwrap().call(), *expected);
                    assert_eq!(
                        blinded.get_function::<Call>(name).unwrap().call(),
                        *expected
                    );
                }
            }
        }
    }

    #[test]
    fn native_signed_operations_select_cast_store_and_return() {
        let ir = "define i64 @ops(i64 %x, ptr %out) nounwind {\n\
            %a = sdiv exact i64 %x, 2\n%b = srem i64 %a, 7\n\
            %c = icmp slt i64 %b, 0\n%d = select i1 %c, i64 -1, i64 1\n\
            store i64 93, ptr %out\n%e = add nsw i64 %d, 4, !custom !0\nret i64 %e\n}\n\
            define i64 @casts() memory(none) {\n%a = trunc i64 511 to i8\n%b = sext i8 %a to i64\nret i64 %b\n}\n\
            define i64 @unsigned(i64 %x) memory(none) {\n%a = udiv i64 %x, 4\n%b = urem i64 %a, 17\n\
            %c = shl nuw i64 %b, 2\n%d = lshr exact i64 %c, 1\n%e = ashr i64 %d, 1\nret i64 %e\n}\n\
            define i64 @literal() readonly nounwind willreturn { ret i64 -9223372036854775808 }\n\
            !0 = !{i32 81}\n";
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let baseline = module.clone();
        let plain = baseline
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        run(&context, &mut module, 7);
        let text = module.print_to_string().to_string();
        for preserved in [
            "sdiv exact",
            "add nsw",
            "shl nuw",
            "lshr exact",
            "!custom",
            "memory(read)",
        ] {
            assert!(text.contains(preserved), "missing {preserved}");
        }
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type Ops = unsafe extern "C" fn(i64, *mut u64) -> i64;
            let original = plain.get_function::<Ops>("ops").unwrap();
            let transformed = engine.get_function::<Ops>("ops").unwrap();
            for x in [-100, -14, -2, 0, 2, 14, 100] {
                let mut a = 0;
                let mut b = 0;
                let expected = if (x / 2) % 7 < 0 { 3 } else { 5 };
                assert_eq!(original.call(x, &mut a), expected);
                assert_eq!(transformed.call(x, &mut b), expected);
                assert_eq!((a, b), (93, 93));
            }
            type Unary = unsafe extern "C" fn(u64) -> u64;
            for x in [0, 1, 16, 100, u64::MAX] {
                let expected = (x / 4) % 17;
                assert_eq!(
                    plain.get_function::<Unary>("unsigned").unwrap().call(x),
                    expected
                );
                assert_eq!(
                    engine.get_function::<Unary>("unsigned").unwrap().call(x),
                    expected
                );
            }
            type Nullary = unsafe extern "C" fn() -> u64;
            for (name, expected) in [("casts", u64::MAX), ("literal", 1 << 63)] {
                assert_eq!(
                    plain.get_function::<Nullary>(name).unwrap().call(),
                    expected
                );
                assert_eq!(
                    engine.get_function::<Nullary>(name).unwrap().call(),
                    expected
                );
            }
        }
    }

    #[test]
    fn budgets_determinism_and_reapplication_are_cumulative() {
        let context = Context::create();
        let mut ir = String::new();
        for f in 0..20 {
            ir.push_str(&format!("define i64 @f{f}(i64 %x) {{\n"));
            for n in 0..10 {
                ir.push_str(&format!("%v{n} = add i64 %x, {n}\n"));
            }
            ir.push_str("ret i64 17\n}\n");
        }
        let mut first = parse(&context, &ir);
        util::set_native_test_target(&first);
        let mut second = first.clone();
        let counts = run(&context, &mut first, 42);
        run(&context, &mut second, 42);
        assert_eq!(first.print_to_string(), second.print_to_string());
        assert_eq!(counts.transformed, MODULE_LIMIT);
        assert!(counts.skip_reasons["function_budget"] > 0);
        assert!(counts.skip_reasons["module_budget"] > 0);
        let before = first.print_to_string();
        assert_eq!(run(&context, &mut first, 1).transformed, 0);
        assert_eq!(before, first.print_to_string());
        let marker = context.get_kind_id(MARKER);
        for f in first.get_functions() {
            assert!(retained(f, marker) <= FUNCTION_LIMIT);
        }
    }

    #[test]
    fn target_exclusions_required_immediates_and_harmless_intrinsics() {
        let context = Context::create();
        let ir = "declare i64 @callee(i64)\ndeclare i64 @llvm.abs.i64(i64, i1 immarg)\n\
            define i64 @vm() \"lyra.vm\" { ret i64 12 }\n\
            define i64 @special() noduplicate { ret i64 13 }\n\
            define i64 @tail(i64 %x) { %v = musttail call i64 @callee(i64 %x)\nret i64 %v }\n\
            define i64 @ordinary(i64 %x) {\n%v = call i64 @llvm.abs.i64(i64 %x, i1 false)\n\
            %p = alloca i64, i32 2\n%q = getelementptr i64, ptr %p, i64 1\n\
            %r = add i64 %v, 7\nswitch i64 %x, label %end [i64 3, label %end]\n\
            end:\nret i64 %r\n}\n";
        let mut module = parse(&context, ir);
        let before = module.print_to_string();
        let unsupported = run(&context, &mut module, 0);
        assert_eq!(unsupported.transformed, 0);
        assert_eq!(
            unsupported.skip_reasons["unsupported_target"],
            unsupported.considered
        );
        assert_eq!(before, module.print_to_string());
        util::set_native_test_target(&module);
        let untouched: Vec<_> = ["vm", "special", "tail"]
            .into_iter()
            .map(|name| module.get_function(name).unwrap().print_to_string())
            .collect();
        let required: Vec<_> = module
            .get_function("ordinary")
            .unwrap()
            .get_basic_block_iter()
            .flat_map(|block| block.get_instructions())
            .filter(|instruction| {
                matches!(
                    instruction.get_opcode(),
                    InstructionOpcode::Call
                        | InstructionOpcode::Alloca
                        | InstructionOpcode::GetElementPtr
                        | InstructionOpcode::Switch
                )
            })
            .map(|instruction| {
                let operands = (0..instruction.get_num_operands())
                    .map(|index| unsafe { LLVMGetOperand(instruction.as_value_ref(), index) })
                    .collect::<Vec<_>>();
                (instruction, operands)
            })
            .collect();
        let counts = run(&context, &mut module, 0);
        assert_eq!(counts.transformed, 1);
        for (instruction, before) in required {
            let after = (0..instruction.get_num_operands())
                .map(|index| unsafe { LLVMGetOperand(instruction.as_value_ref(), index) })
                .collect::<Vec<_>>();
            assert_eq!(after, before, "required operands changed");
        }
        for (name, before) in ["vm", "special", "tail"].into_iter().zip(untouched) {
            assert_eq!(before, module.get_function(name).unwrap().print_to_string());
        }
    }

    #[test]
    fn cumulative_annotations_leave_room_for_new_originals() {
        let context = Context::create();
        let mut module = parse(&context, "define i64 @first() { ret i64 123 }\n");
        util::set_native_test_target(&module);
        assert_eq!(run(&context, &mut module, 1).transformed, 1);
        let serialized = format!(
            "{}\ndefine i64 @later() {{ ret i64 456 }}\n",
            module.print_to_string().to_str().unwrap()
        );
        let mut reparsed = parse(&context, &serialized);
        assert_eq!(run(&context, &mut reparsed, 2).transformed, 1);
        let marker = context.get_kind_id(MARKER);
        assert_eq!(
            reparsed
                .get_functions()
                .map(|f| retained(f, marker))
                .sum::<usize>(),
            2
        );
        assert_eq!(run(&context, &mut reparsed, 3).transformed, 0);
    }

    #[test]
    fn special_function_attributes_and_musttail_are_untouched() {
        let context = Context::create();
        let mut ir = "declare i64 @callee(i64)\n".to_owned();
        for (index, attribute) in [
            "naked",
            "returns_twice",
            "convergent",
            "noduplicate",
            "presplitcoroutine",
            "noinline optnone",
            "\"thunk\"",
            "\"lyra.vm\"",
        ]
        .into_iter()
        .enumerate()
        {
            ir.push_str(&format!(
                "define i64 @excluded{index}() {attribute} {{ ret i64 19 }}\n"
            ));
        }
        ir.push_str("define i64 @tail(i64 %x) {\n%a = add i64 %x, 17\n%v = musttail call i64 @callee(i64 %a)\nret i64 %v\n}\n");
        let mut module = parse(&context, &ir);
        util::set_native_test_target(&module);
        let before = module.print_to_string();
        let counts = run(&context, &mut module, 42);
        assert_eq!(counts.transformed, 0);
        assert_eq!(counts.skip_reasons["function_exclusion"], 8);
        assert_eq!(counts.skip_reasons["musttail"], 1);
        assert_eq!(before, module.print_to_string());
        module.set_triple(&inkwell::targets::TargetTriple::create(
            "riscv64-unknown-linux-gnu",
        ));
        let before = module.print_to_string();
        let counts = run(&context, &mut module, 0);
        assert_eq!(counts.skip_reasons["unsupported_target"], 9);
        assert_eq!(before, module.print_to_string());
    }

    #[test]
    fn native_remaining_binary_operations_and_unsigned_comparison() {
        let context = Context::create();
        let mut module = parse(
            &context,
            "define i64 @arithmetic(i64 %x) memory(none) {\n\
            %a = sub i64 71, %x\n%b = mul i64 %a, 3\n%c = and i64 %b, 255\n\
            %d = or i64 %c, 256\n%e = xor i64 %d, 127\nret i64 %e\n}\n\
            define i64 @compare(i64 %x) memory(none) {\n%c = icmp ugt i64 %x, 9223372036854775808\n\
            %z = zext i1 %c to i64\nret i64 %z\n}\n\
            define i64 @extend() memory(none) {\n%v = zext i8 255 to i64\nret i64 %v\n}\n",
        );
        util::set_native_test_target(&module);
        let baseline = module.clone();
        let plain = baseline
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        assert_eq!(run(&context, &mut module, 42).transformed, 7);
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type Call = unsafe extern "C" fn(u64) -> u64;
            for x in [0, 1, 71, 1 << 63, (1 << 63) + 1, u64::MAX] {
                let expected = (((71u64.wrapping_sub(x)).wrapping_mul(3) & 255) | 256) ^ 127;
                for (name, expected) in [
                    ("arithmetic", expected),
                    ("compare", u64::from(x > 1 << 63)),
                ] {
                    assert_eq!(plain.get_function::<Call>(name).unwrap().call(x), expected);
                    assert_eq!(engine.get_function::<Call>(name).unwrap().call(x), expected);
                }
            }
            type Nullary = unsafe extern "C" fn() -> u64;
            assert_eq!(plain.get_function::<Nullary>("extend").unwrap().call(), 255);
            assert_eq!(
                engine.get_function::<Nullary>("extend").unwrap().call(),
                255
            );
        }
    }

    #[test]
    fn native_metadata_operands_are_not_treated_as_basic_values() {
        let context = Context::create();
        let mut module = parse(
            &context,
            r#"
            declare void @llvm.experimental.noalias.scope.decl(metadata)
            define i32 @value(i32 %x) memory(none) {
                call void @llvm.experimental.noalias.scope.decl(metadata !0)
                %result = add i32 %x, 37
                ret i32 %result
            }
            !0 = !{!1}
            !1 = distinct !{!1, !2}
            !2 = distinct !{!2}
        "#,
        );
        util::set_native_test_target(&module);
        assert_eq!(run(&context, &mut module, 42).transformed, 1);
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let call = engine
                .get_function::<unsafe extern "C" fn(i32) -> i32>("value")
                .unwrap();
            for x in [i32::MIN, -37, 0, 1, i32::MAX] {
                assert_eq!(call.call(x), x.wrapping_add(37));
            }
        }
    }

    #[test]
    fn fp_blinding_preserves_exact_ieee754_bits_including_nans_neg_zero_and_subnormals() {
        let context = Context::create();
        let ir = r#"
            define i32 @f32_neg_zero() memory(none) {
                %v = bitcast float -0.0 to i32
                ret i32 %v
            }
            define i32 @f32_qnan() memory(none) {
                %v = bitcast float 0x7FF82468A0000000 to i32
                ret i32 %v
            }
            define i32 @f32_subnormal() memory(none) {
                %v = bitcast float 0x36A0000000000000 to i32
                ret i32 %v
            }
            define i64 @f64_neg_zero() memory(none) {
                %v = bitcast double -0.0 to i64
                ret i64 %v
            }
            define i64 @f64_qnan() memory(none) {
                %v = bitcast double 0x7FF8123456789ABC to i64
                ret i64 %v
            }
            define i64 @f64_subnormal() memory(none) {
                %v = bitcast double 0x0000000000000001 to i64
                ret i64 %v
            }
            define double @f64_arith(double %x) memory(none) {
                %a = fmul double %x, 3.141592653589793
                %b = fadd double %a, -2.718281828459045
                %cmp = fcmp ogt double %b, 1.5
                %res = select i1 %cmp, double %b, double -0.25
                ret double %res
            }
            define float @f32_arith(float %x) memory(none) {
                %a = fadd float %x, 1.25
                %b = fmul float %a, -4.5
                ret float %b
            }
            define half @unsupported_half(half %x) memory(none) {
                %r = fadd half %x, 0xH3C00
                ret half %r
            }
        "#;
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);

        // Integer-only pass must leave all FP constants untouched.
        let before = module.print_to_string();
        assert_eq!(run(&context, &mut module, 42).transformed, 0);
        assert_eq!(module.print_to_string(), before);

        // FP blinding must blind scalar f32/f64 constants and skip half.
        let mut fp_counts = Counts::default();
        let transformed = transform_fp(
            &context,
            &mut module,
            &mut StdRng::seed_from_u64(42),
            Some(&mut fp_counts),
        )
        .unwrap();
        assert_eq!(transformed, 12);
        assert_eq!(fp_counts.eligible, 12);
        assert_eq!(fp_counts.skip_reasons.get("unsupported_type"), Some(&1));

        // Repeated application is idempotent (0 new sites blinded).
        let after = module.print_to_string();
        assert_eq!(
            transform_fp(&context, &mut module, &mut StdRng::seed_from_u64(99), None).unwrap(),
            0
        );
        assert_eq!(module.print_to_string(), after);

        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            assert_eq!(
                engine
                    .get_function::<unsafe extern "C" fn() -> u32>("f32_neg_zero")
                    .unwrap()
                    .call(),
                (-0.0f32).to_bits()
            );
            assert_eq!(
                engine
                    .get_function::<unsafe extern "C" fn() -> u32>("f32_qnan")
                    .unwrap()
                    .call(),
                0x7FC1_2345u32
            );
            assert_eq!(
                engine
                    .get_function::<unsafe extern "C" fn() -> u32>("f32_subnormal")
                    .unwrap()
                    .call(),
                1u32
            );
            assert_eq!(
                engine
                    .get_function::<unsafe extern "C" fn() -> u64>("f64_neg_zero")
                    .unwrap()
                    .call(),
                (-0.0f64).to_bits()
            );
            assert_eq!(
                engine
                    .get_function::<unsafe extern "C" fn() -> u64>("f64_qnan")
                    .unwrap()
                    .call(),
                0x7FF8_1234_5678_9ABCu64
            );
            assert_eq!(
                engine
                    .get_function::<unsafe extern "C" fn() -> u64>("f64_subnormal")
                    .unwrap()
                    .call(),
                1u64
            );
            let f64_arith = engine
                .get_function::<unsafe extern "C" fn(f64) -> f64>("f64_arith")
                .unwrap();
            for x in [-10.0, -0.0, 0.0, 1.0, 2.5, f64::INFINITY, f64::NEG_INFINITY] {
                let b = x * 3.141592653589793f64 + (-2.718281828459045f64);
                let expected = if b > 1.5 { b } else { -0.25 };
                assert_eq!(f64_arith.call(x).to_bits(), expected.to_bits());
            }
            let f32_arith = engine
                .get_function::<unsafe extern "C" fn(f32) -> f32>("f32_arith")
                .unwrap();
            for x in [-3.0f32, -0.0, 0.0, 0.5, 7.25] {
                let expected = (x + 1.25f32) * (-4.5f32);
                assert_eq!(f32_arith.call(x).to_bits(), expected.to_bits());
            }
        }
    }

    #[test]
    fn fp_blinding_respects_function_and_module_budgets_independently_of_int() {
        let context = Context::create();
        let mut ir = String::new();
        for f in 0..17 {
            ir.push_str(&format!("define double @fn_{f}(double %x, i64 %n) {{\n"));
            for i in 0..9 {
                let prev = if i == 0 {
                    "%x".to_owned()
                } else {
                    format!("%d{}", i - 1)
                };
                ir.push_str(&format!("%d{i} = fadd double {prev}, {}.5\n", i + 1));
            }
            for i in 0..9 {
                let prev = if i == 0 {
                    "%n".to_owned()
                } else {
                    format!("%k{}", i - 1)
                };
                ir.push_str(&format!("%k{i} = add i64 {prev}, {}\n", i + 1));
            }
            ir.push_str(
                "%c = sitofp i64 %k8 to double\n%r = fadd double %d8, %c\nret double %r\n}\n",
            );
        }
        let mut module = parse(&context, &ir);
        util::set_native_test_target(&module);
        let int_t = transform(&context, &mut module, &mut StdRng::seed_from_u64(1), None).unwrap();
        let mut fp_counts = Counts::default();
        let fp_t = transform_fp(
            &context,
            &mut module,
            &mut StdRng::seed_from_u64(2),
            Some(&mut fp_counts),
        )
        .unwrap();
        assert_eq!(int_t, 128);
        assert_eq!(fp_t, 128);
        assert_eq!(fp_counts.skip_reasons.get("function_budget"), Some(&15));
        assert_eq!(fp_counts.skip_reasons.get("module_budget"), Some(&10));
    }
}
