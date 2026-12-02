// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Register-only literal decoding. The empty asm has an initialized, tied
//! input/output register: its result is exactly C xor K. XOR with K therefore
//! recovers C for every bit pattern, independently of signed interpretation.
//! LLVM cannot inspect that identity, but no memory, frame, or observable side
//! effect is introduced. Replacing just the operand preserves flags, metadata,
//! and poison behavior (including exact/nsw/nuw and unknown other operands).

use anyhow::Result;
use inkwell::attributes::{Attribute, AttributeLoc};
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::types::AsTypeRef;
use inkwell::values::{AsValueRef, BasicValue, InstructionOpcode, InstructionValue, IntValue};
use llvm_sys::core::*;
use llvm_sys::prelude::{LLVMTypeRef, LLVMValueRef};
use llvm_sys::{LLVMAttributeFunctionIndex, LLVMInlineAsmDialect, LLVMTailCallKind};
use rand::RngExt;

use super::coverage::{self, Counts};
use super::{seed, util};

const FUNCTION_LIMIT: usize = 8;
const MODULE_LIMIT: usize = 128;
const MARKER: &str = "lyra.constant_blind";

#[derive(Clone, Copy)]
struct Site<'ctx> {
    instruction: InstructionValue<'ctx>,
    index: u32,
    literal: IntValue<'ctx>,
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

fn retained(function: inkwell::values::FunctionValue<'_>, marker: u32) -> usize {
    function
        .get_basic_block_iter()
        .flat_map(|b| b.get_instructions())
        .filter(|i| i.get_opcode() == InstructionOpcode::Xor && i.get_metadata(marker).is_some())
        .count()
}

pub fn apply<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>) -> Result<()> {
    println!("[*] Applying Constant Blinding...");
    let mut rng = seed::for_pass(
        "constant_blinding",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::default);
    let result = transform(context, module, &mut rng, counts.as_mut());
    if let Some(counts) = counts.as_mut() {
        if result.is_err() {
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
                "\"complete\":{},\"instructions_added\":{},",
                result.is_ok(),
                counts.transformed * 2
            ),
        );
    }
    let transformed = result?;
    println!("        Blinded {transformed} constant operand(s)");
    Ok(())
}

fn transform<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
) -> Result<usize> {
    let triple = module.get_triple();
    let architecture = triple
        .as_str()
        .to_str()
        .unwrap_or("")
        .split('-')
        .next()
        .unwrap_or("");
    let supported = matches!(architecture, "x86_64" | "aarch64" | "arm64");
    if !supported && counts.is_none() {
        return Ok(0);
    }
    let mut transformed = 0;
    let marker = context.get_kind_id(MARKER);
    let annotation = context.metadata_node(&[]);
    let builder = context.create_builder();
    // Four context-owned asm values and function types, reused across functions.
    let mut cache: [Option<(LLVMTypeRef, LLVMValueRef)>; 4] = [None; 4];
    let attributes = ["memory", "nounwind", "willreturn"]
        .map(|name| context.create_enum_attribute(Attribute::get_named_enum_kind_id(name), 0));
    let exclusions = [
        "naked",
        "returns_twice",
        "convergent",
        "noduplicate",
        "presplitcoroutine",
        "optnone",
    ]
    .map(Attribute::get_named_enum_kind_id);
    let mut module_used: usize = module.get_functions().map(|f| retained(f, marker)).sum();
    for function in module.get_functions() {
        let function_used = retained(function, marker);
        let excluded = util::should_skip_function(&function)
            || exclusions.iter().any(|&kind| {
                function
                    .get_enum_attribute(AttributeLoc::Function, kind)
                    .is_some()
            })
            || function
                .get_string_attribute(AttributeLoc::Function, "thunk")
                .is_some();
        let musttail = function
            .get_basic_block_iter()
            .flat_map(|b| b.get_instructions())
            .any(|i| {
                i.get_opcode() == InstructionOpcode::Call
                    && unsafe {
                        LLVMGetTailCallKind(i.as_value_ref())
                            == LLVMTailCallKind::LLVMTailCallKindMustTail
                    }
            });
        // Snapshot source-order operands before insertion, never the new decoder.
        // Capacity and length stay bounded even for enormous input functions.
        let mut sites = Vec::new();
        for block in function.get_basic_block_iter() {
            for instruction in block.get_instructions() {
                if instruction.get_metadata(marker).is_some() {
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
                    } else if excluded {
                        Some("function_exclusion")
                    } else if musttail {
                        Some("musttail")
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
            let ty = site.literal.get_type();
            let width = ty.get_bit_width();
            let mask = u64::MAX >> (64 - width);
            let mut key = rng.random::<u64>() & mask;
            // Bounded selection, including an adversarial RNG: two forbidden
            // values in a space of at least 256 require at most two increments.
            while key == 0 || key == site.bits {
                key = key.wrapping_add(1) & mask;
            }
            let slot = match width {
                8 => 0,
                16 => 1,
                32 => 2,
                64 => 3,
                _ => unreachable!(),
            };
            let (fn_ty, asm) = *cache[slot].get_or_insert_with(|| {
                let fn_ty = ty.fn_type(&[ty.into()], false).as_type_ref();
                let asm = unsafe {
                    LLVMGetInlineAsm(
                        fn_ty,
                        c"".as_ptr(),
                        0,
                        c"=r,0".as_ptr(),
                        4,
                        0,
                        0,
                        LLVMInlineAsmDialect::LLVMInlineAsmDialectATT,
                        0,
                    )
                };
                (fn_ty, asm)
            });
            builder.position_before(&site.instruction);
            let mut encoded = ty.const_int(site.bits ^ key, false).as_value_ref();
            let raw = unsafe {
                LLVMBuildCall2(
                    builder.as_mut_ptr(),
                    fn_ty,
                    asm,
                    &mut encoded,
                    1,
                    c"blind.opaque".as_ptr(),
                )
            };
            // memory(none) is encoded by zero, not the old readnone attribute.
            // No returned attribute: that would expose the identity to LLVM.
            for attribute in attributes {
                unsafe {
                    LLVMAddCallSiteAttribute(
                        raw,
                        LLVMAttributeFunctionIndex,
                        attribute.as_mut_ptr(),
                    )
                };
            }
            let opaque = unsafe { IntValue::new(raw) };
            let decoded = builder.build_xor(opaque, ty.const_int(key, false), "blind.decode")?;
            unsafe { LLVMSetMetadata(raw, marker, annotation.as_value_ref()) };
            decoded
                .as_instruction_value()
                .unwrap()
                .set_metadata(annotation, marker)?;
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
}
