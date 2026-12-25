// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Immutable typed pointer tables preserve global identity and provenance. Only
//! the selected operand is replaced; the original globals, memory effects and
//! consumer flags/metadata remain intact. The register decoder hides an index,
//! never a pointer. Constant-table reads are permitted even by memory(none).

use anyhow::Result;
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::values::{AsValueRef, FunctionValue, InstructionOpcode, InstructionValue};
use llvm_sys::prelude::{LLVMModuleRef, LLVMValueRef};
use rand::{seq::SliceRandom, RngExt};
use std::ffi::c_void;

use super::coverage::{self, Counts};
use super::integer_decoder::{Decoder, Exclusions, TFunctionU32};
use super::{seed, util};

const FUNCTION_LIMIT: usize = 8;
const MODULE_LIMIT: usize = 128;
pub(super) const MARKER: &str = "lyra.indirect_global";

unsafe extern "C" {
    fn lyra_indirect_global_create(module: LLVMModuleRef) -> *mut c_void;
    fn lyra_indirect_global_destroy(handle: *mut c_void);
    fn lyra_indirect_global_width(handle: *mut c_void) -> u32;
    fn lyra_indirect_global_plan(
        handle: *mut c_void,
        instruction: LLVMValueRef,
        operand: u32,
        extended: bool,
        source: *mut LLVMValueRef,
        depth: *mut u32,
        insert_before: *mut LLVMValueRef,
        flags: *mut u32,
    ) -> u32;
    fn lyra_indirect_global_reserve(handle: *mut c_void, source: LLVMValueRef) -> u32;
    fn lyra_indirect_global_pending(handle: *mut c_void) -> u32;
    fn lyra_indirect_global_table(handle: *mut c_void, order: *const u32);
    fn lyra_indirect_global_slot(handle: *mut c_void, source: LLVMValueRef) -> u64;
    fn lyra_indirect_global_replace(
        handle: *mut c_void,
        instruction: LLVMValueRef,
        operand: u32,
        insert_before: LLVMValueRef,
        decoded: LLVMValueRef,
        extended: bool,
    );
}

struct Policy(*mut c_void);
impl Drop for Policy {
    fn drop(&mut self) {
        unsafe { lyra_indirect_global_destroy(self.0) };
    }
}

struct Site<'ctx> {
    instruction: InstructionValue<'ctx>,
    insert_before: InstructionValue<'ctx>,
    operand: u32,
    source: LLVMValueRef,
    depth: u32,
    flags: u32,
}

#[derive(Default)]
struct Added {
    sites: usize,
    instructions: usize,
    tables: usize,
    entries: usize,
    phi_sites: usize,
    alias_sites: usize,
}
fn reason(code: u32) -> &'static str {
    match code {
        2 => "unsupported_target",
        3 => "unsupported_constant",
        4 => "unsupported_context",
        5 => "startup_dependency",
        6 => "unsupported_global",
        7 => "invalid_table",
        8 => "global_budget",
        9 => "table_budget",
        _ => unreachable!("unknown indirect-global policy reason"),
    }
}

fn retained(function: FunctionValue<'_>, marker: u32) -> usize {
    function
        .get_basic_block_iter()
        .flat_map(|b| b.get_instructions())
        .filter(|i| {
            i.get_opcode() == InstructionOpcode::Load
                && i.get_type().is_pointer_type()
                && i.get_metadata(marker).is_some()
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
    extended: bool,
) -> Result<()> {
    tracing::debug!(
        target: "lyra::pass",
        pass = "indirect-global",
        extended = extended,
        "applying pass"
    );
    let mut rng = seed::for_pass(
        "indirect_global",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::with_function_tracking);
    let result = transform_with_options(context, module, &mut rng, extended, counts.as_mut());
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
            "indirect-global",
            "global_operand_sites",
            module.get_name().to_str().unwrap_or("module"),
            &format!(
                "\"complete\":{},\"instructions_added\":{},\"tables_added\":{},\"pointer_entries_added\":{},\"phi_sites\":{},\"alias_sites\":{},",
                result.is_ok(), added.instructions, added.tables, added.entries, added.phi_sites, added.alias_sites
            ),
        );
    }
    let added = result?;
    tracing::info!(
        target: "lyra::pass",
        tables = added.tables,
        added = added.instructions,
        "indirect-global: obfuscated {} global operand(s)",
        added.sites
    );
    Ok(())
}

#[cfg(test)]
fn transform<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
) -> Result<Added> {
    transform_with_options(context, module, rng, false, counts)
}

fn transform_with_options<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    extended: bool,
    mut counts: Option<&mut Counts>,
) -> Result<Added> {
    let policy = Policy(unsafe { lyra_indirect_global_create(module.as_mut_ptr()) });
    let marker = context.get_kind_id(MARKER);
    let exclusions = Exclusions::new();
    let module_used: usize = module.get_functions().map(|f| retained(f, marker)).sum();
    let mut sites = Vec::new();
    for function in module.get_functions() {
        let function_used = retained(function, marker);
        let start = sites.len();
        let exclusion = exclusions.reason_allowing_eh(function);
        for block in function.get_basic_block_iter() {
            for instruction in block.get_instructions() {
                if instruction.get_metadata(marker).is_some() {
                    continue;
                }
                for operand in 0..instruction.get_num_operands() {
                    let mut source = std::ptr::null_mut();
                    let mut depth = 0;
                    let mut insert_before_raw = std::ptr::null_mut();
                    let mut flags = 0;
                    let code = unsafe {
                        lyra_indirect_global_plan(
                            policy.0,
                            instruction.as_value_ref(),
                            operand,
                            extended,
                            &mut source,
                            &mut depth,
                            &mut insert_before_raw,
                            &mut flags,
                        )
                    };
                    if code == 1 {
                        continue;
                    }
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.considered += 1;
                    }
                    let skip = exclusion.or_else(|| (code != 0).then(|| reason(code)));
                    if let Some(skip) = skip {
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.skip(skip, 1);
                        }
                        continue;
                    }
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.eligible += 1;
                    }
                    let budget = if module_used + sites.len() >= MODULE_LIMIT {
                        Some("module_budget")
                    } else if function_used + sites.len() - start >= FUNCTION_LIMIT {
                        Some("function_budget")
                    } else {
                        let code = unsafe { lyra_indirect_global_reserve(policy.0, source) };
                        (code != 0).then(|| reason(code))
                    };
                    if let Some(budget) = budget {
                        if let Some(counts) = counts.as_deref_mut() {
                            counts.skip(budget, 1);
                        }
                        continue;
                    }
                    if sites.capacity() == 0 {
                        sites.reserve_exact(MODULE_LIMIT);
                    }
                    let insert_before = unsafe { InstructionValue::new(insert_before_raw) };
                    sites.push(Site {
                        instruction,
                        insert_before,
                        operand,
                        source,
                        depth,
                        flags,
                    });
                }
            }
        }
    }
    let mut added = Added::default();
    if sites.is_empty() {
        return Ok(added);
    }
    let pending = unsafe { lyra_indirect_global_pending(policy.0) };
    if pending != 0 {
        let mut order: Vec<_> = (0..=pending).collect();
        order.shuffle(rng);
        unsafe { lyra_indirect_global_table(policy.0, order.as_ptr()) };
        added.tables = 1;
        added.entries = order.len();
    }
    let width = unsafe { lyra_indirect_global_width(policy.0) };
    let ty = if width == 32 {
        context.i32_type()
    } else {
        context.i64_type()
    };
    let mut decoder = Decoder::new(context, marker, c"global.opaque", "global.decode");
    let builder = context.create_builder();
    let i32_ty = context.i32_type();
    let annotation = context.metadata_node(&[]);
    for site in sites {
        let slot = unsafe { lyra_indirect_global_slot(policy.0, site.source) };
        let (decoded, base_insns) = if extended {
            // Tier 85: Nonlinear full-word Klimov-Shamir T-function slot decode
            // under `--indirect-global-extended` (preserving exact 4-insn XOR
            // contract and legacy seed stream when extended == false).
            builder.position_before(&site.insert_before);
            let tf = TFunctionU32::random(rng);
            let enc = tf.encode(slot as u32);
            let dec32 = decoder.emit_tfunc_u32_decode_at(
                &builder,
                i32_ty.const_int(u64::from(enc), false),
                tf,
            )?;
            if width == 64 {
                let z = builder.build_int_z_extend(dec32, ty, "global.decode.z")?;
                if let Some(inst) = z.as_instruction() {
                    inst.set_metadata(annotation, marker)?;
                }
                (z, 7usize)
            } else {
                (dec32, 6usize)
            }
        } else {
            (decoder.emit(site.insert_before, ty, slot, rng)?, 4usize)
        };
        unsafe {
            lyra_indirect_global_replace(
                policy.0,
                site.instruction.as_value_ref(),
                site.operand,
                site.insert_before.as_value_ref(),
                decoded.as_value_ref(),
                extended,
            )
        };
        added.sites += 1;
        added.instructions += base_insns + site.depth as usize;
        if (site.flags & 1) != 0 {
            added.phi_sites += 1;
        }
        if (site.flags & 2) != 0 {
            added.alias_sites += 1;
        }
        if let Some(counts) = counts.as_deref_mut() {
            counts.transformed += 1;
            if let Some(parent_fn) = site.instruction.get_parent().and_then(|bb| bb.get_parent()) {
                counts.record_function(&parent_fn.get_name().to_string_lossy());
            }
        }
    }
    util::verify_module(module)?;
    Ok(added)
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::attributes::{Attribute, AttributeLoc};
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::values::AnyValue;
    use inkwell::OptimizationLevel;
    use llvm_sys::core::*;
    use llvm_sys::LLVMAtomicOrdering;
    use rand::{rngs::StdRng, SeedableRng};

    const LAYOUT: &str = "e-p:64:64-i64:64-n8:16:32:64";

    fn parse<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                ir.as_bytes(),
                "global-test",
            ))
            .unwrap();
        module.verify().unwrap();
        module
    }

    fn targeted<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        parse(
            context,
            &format!(
            "target triple = \"x86_64-unknown-linux-gnu\"\ntarget datalayout = \"{LAYOUT}\"\n{ir}"
        ),
        )
    }

    fn run<'ctx>(context: &'ctx Context, module: &mut Module<'ctx>, seed: u64) -> (Counts, Added) {
        let mut counts = Counts::default();
        let added = transform(
            context,
            module,
            &mut StdRng::seed_from_u64(seed),
            Some(&mut counts),
        )
        .unwrap();
        assert_eq!(counts.considered, counts.transformed + counts.skipped);
        assert_eq!(counts.transformed, added.sites);
        (counts, added)
    }

    fn instructions(function: FunctionValue<'_>) -> Vec<InstructionValue<'_>> {
        function
            .get_basic_block_iter()
            .flat_map(|b| b.get_instructions())
            .collect()
    }

    fn instruction_count(module: &Module<'_>) -> usize {
        module.get_functions().map(|f| instructions(f).len()).sum()
    }

    fn assert_tables(module: &Module<'_>, tables: usize, entries: usize) {
        let mut found_tables = 0;
        let mut found_entries = 0;
        for global in module.get_globals().filter(|g| {
            g.get_name()
                .to_bytes()
                .starts_with(b"lyra.indirect_global.table")
        }) {
            found_tables += 1;
            assert!(global.is_constant());
            assert_eq!(global.get_linkage(), inkwell::module::Linkage::Private);
            let init = global.get_initializer().unwrap().into_array_value();
            let count = init.get_type().len();
            found_entries += count as usize;
            assert!(init.get_type().get_element_type().is_pointer_type());
            let mut nulls = 0;
            for index in 0..count {
                let operand = unsafe { LLVMGetOperand(init.as_value_ref(), index) };
                if unsafe { LLVMIsNull(operand) } != 0 {
                    nulls += 1;
                } else {
                    assert!(!unsafe { LLVMIsAGlobalVariable(operand) }.is_null());
                }
            }
            assert_eq!(nulls, 1);
        }
        assert_eq!((found_tables, found_entries), (tables, entries));
    }

    #[test]
    fn native_identity_aliasing_updates_and_effect_contracts() {
        let ir = r#"
            @cell = internal global i64 7, align 8
            @reference = global ptr @cell, align 8
            define ptr @reference_cell() {
                %p = load ptr, ptr @reference, align 8
                ret ptr %p
            }
            define nonnull ptr @identity() nounwind willreturn memory(none) {
                ret ptr @cell
            }
            define i64 @read_cell() memory(read) {
                %v = load volatile i64, ptr @cell, align 8
                ret i64 %v
            }
            define void @write_cell(i64 %v) {
                store volatile i64 %v, ptr @cell, align 8
                ret void
            }
            define i64 @atomic_cell() {
                %old = atomicrmw add ptr @cell, i64 3 seq_cst, align 8
                ret i64 %old
            }
            define i64 @exchange_cell(i64 %expected, i64 %replacement) {
                %pair = cmpxchg ptr @cell, i64 %expected, i64 %replacement seq_cst acquire, align 8
                %old = extractvalue { i64, i1 } %pair, 0
                ret i64 %old
            }
            define i64 @alias_cell(ptr %p) memory(argmem: readwrite) {
                %same = icmp eq ptr %p, @cell
                %v = zext i1 %same to i64
                ret i64 %v
            }
            define void @store_pointer(ptr %out) memory(argmem: write) {
                store ptr @cell, ptr %out, align 8
                ret void
            }
            define ptr @select_pointer(i64 %v, ptr %other) memory(none) {
                %yes = icmp eq i64 %v, 0
                %p = select i1 %yes, ptr @cell, ptr %other
                ret ptr %p
            }
            define internal i64 @consume(ptr %p) memory(argmem: read) {
                %v = load i64, ptr %p, align 8
                ret i64 %v
            }
            define i64 @call_argument() memory(read) {
                %v = call i64 @consume(ptr @cell)
                ret i64 %v
            }
        "#;
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let context = Context::create();
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let globals: Vec<_> = module
                .get_globals()
                .map(|g| (g, g.print_to_string()))
                .collect();
            let identity = module.get_function("identity").unwrap();
            let nonnull_kind = Attribute::get_named_enum_kind_id("nonnull");
            let nonnull = identity.get_enum_attribute(AttributeLoc::Return, nonnull_kind);
            let contracts: Vec<_> = [
                "identity",
                "read_cell",
                "alias_cell",
                "store_pointer",
                "call_argument",
            ]
            .into_iter()
            .map(|name| {
                let function = module.get_function(name).unwrap();
                (
                    function,
                    function.get_enum_attribute(
                        AttributeLoc::Function,
                        Attribute::get_named_enum_kind_id("memory"),
                    ),
                )
            })
            .collect();
            let volatile: Vec<_> = ["read_cell", "write_cell"]
                .into_iter()
                .map(|name| instructions(module.get_function(name).unwrap())[0])
                .collect();
            let atomic: Vec<_> = ["atomic_cell", "exchange_cell"]
                .into_iter()
                .map(|name| instructions(module.get_function(name).unwrap())[0])
                .collect();
            let before = instruction_count(&module);
            let (counts, added) = run(&context, &mut module, 42);
            assert_eq!(counts.transformed, 9);
            assert_eq!(instruction_count(&module) - before, added.instructions);
            assert_eq!(added.instructions, 4 * added.sites);
            assert_tables(&module, 1, 2);
            for (global, original) in globals {
                assert_eq!(global.print_to_string(), original);
            }
            assert_eq!(
                identity.get_enum_attribute(AttributeLoc::Return, nonnull_kind),
                nonnull
            );
            for (function, memory) in contracts {
                assert_eq!(
                    function.get_enum_attribute(
                        AttributeLoc::Function,
                        Attribute::get_named_enum_kind_id("memory")
                    ),
                    memory
                );
            }
            for instruction in volatile {
                assert_eq!(unsafe { LLVMGetVolatile(instruction.as_value_ref()) }, 1);
                assert_eq!(unsafe { LLVMGetAlignment(instruction.as_value_ref()) }, 8);
            }
            assert_eq!(
                unsafe { LLVMGetOrdering(atomic[0].as_value_ref()) },
                LLVMAtomicOrdering::LLVMAtomicOrderingSequentiallyConsistent
            );
            assert_eq!(
                unsafe { LLVMGetCmpXchgSuccessOrdering(atomic[1].as_value_ref()) },
                LLVMAtomicOrdering::LLVMAtomicOrderingSequentiallyConsistent
            );
            assert_eq!(
                unsafe { LLVMGetCmpXchgFailureOrdering(atomic[1].as_value_ref()) },
                LLVMAtomicOrdering::LLVMAtomicOrderingAcquire
            );
            let marker = context.get_kind_id(MARKER);
            for instruction in module.get_functions().flat_map(instructions) {
                if instruction.get_metadata(marker).is_none() {
                    continue;
                }
                assert!(!matches!(
                    instruction.get_opcode(),
                    InstructionOpcode::PtrToInt
                        | InstructionOpcode::IntToPtr
                        | InstructionOpcode::Alloca
                        | InstructionOpcode::Store
                        | InstructionOpcode::AtomicRMW
                        | InstructionOpcode::AtomicCmpXchg
                        | InstructionOpcode::Freeze
                ));
                if instruction.get_opcode() == InstructionOpcode::Load {
                    assert_eq!(unsafe { LLVMGetVolatile(instruction.as_value_ref()) }, 0);
                    assert_eq!(
                        unsafe { LLVMGetOrdering(instruction.as_value_ref()) },
                        LLVMAtomicOrdering::LLVMAtomicOrderingNotAtomic
                    );
                }
            }
            let engine = module.create_jit_execution_engine(level).unwrap();
            unsafe {
                type Pointer = unsafe extern "C" fn() -> *mut u64;
                type Read = unsafe extern "C" fn() -> u64;
                let original = engine
                    .get_function::<Pointer>("reference_cell")
                    .unwrap()
                    .call();
                let identity = engine.get_function::<Pointer>("identity").unwrap().call();
                assert_eq!(identity, original);
                assert_eq!(engine.get_function::<Read>("read_cell").unwrap().call(), 7);
                engine
                    .get_function::<unsafe extern "C" fn(u64)>("write_cell")
                    .unwrap()
                    .call(19);
                assert_eq!(*identity, 19);
                assert_eq!(
                    engine.get_function::<Read>("atomic_cell").unwrap().call(),
                    19
                );
                assert_eq!(*original, 22);
                let exchange = engine
                    .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("exchange_cell")
                    .unwrap();
                assert_eq!(exchange.call(22, 81), 22);
                assert_eq!(exchange.call(22, 99), 81);
                assert_eq!(*original, 81);
                assert_eq!(
                    engine.get_function::<Read>("call_argument").unwrap().call(),
                    81
                );
                let alias = engine
                    .get_function::<unsafe extern "C" fn(*mut u64) -> u64>("alias_cell")
                    .unwrap();
                assert_eq!(alias.call(original), 1);
                let mut other = 0;
                assert_eq!(alias.call(&mut other), 0);
                let mut stored = std::ptr::null_mut();
                engine
                    .get_function::<unsafe extern "C" fn(*mut *mut u64)>("store_pointer")
                    .unwrap()
                    .call(&mut stored);
                assert_eq!(stored, original);
                let select = engine
                    .get_function::<unsafe extern "C" fn(u64, *mut u64) -> *mut u64>(
                        "select_pointer",
                    )
                    .unwrap();
                assert_eq!(select.call(0, &mut other), original);
                assert_eq!(select.call(1, &mut other), &mut other as *mut u64);
            }
        }
    }

    #[test]
    fn scalar_expressions_keep_shared_constants_gep_flags_and_debug_metadata() {
        let context = Context::create();
        let mut module = parse(
            &context,
            r#"
            @array = internal global [8 x i64] zeroinitializer, align 8
            @reference = global ptr getelementptr inbounds nuw ([8 x i64], ptr @array, i64 0, i64 2)
            define ptr @reference_field() {
                %p = load ptr, ptr @reference
                ret ptr %p
            }
            define ptr @field() memory(none) !dbg !4 {
                ret ptr getelementptr inbounds nuw ([8 x i64], ptr @array, i64 0, i64 2), !dbg !7, !custom !8
            }
            define ptr @nested() memory(none) {
                ret ptr getelementptr (i8, ptr getelementptr ([8 x i64], ptr @array, i64 0, i64 2), i64 -3)
            }
            !llvm.dbg.cu = !{!0}
            !llvm.module.flags = !{!1}
            !0 = distinct !DICompileUnit(language: DW_LANG_C, file: !2, producer: "lyra-test", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug)
            !1 = !{i32 2, !"Debug Info Version", i32 3}
            !2 = !DIFile(filename: "global.c", directory: ".")
            !3 = !DISubroutineType(types: !5)
            !4 = distinct !DISubprogram(name: "field", scope: !2, file: !2, line: 1, type: !3, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0)
            !5 = !{!6}
            !6 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
            !7 = !DILocation(line: 2, column: 1, scope: !4)
            !8 = !{i32 81}
        "#,
        );
        util::set_native_test_target(&module);
        let function = module.get_function("field").unwrap();
        let ret = instructions(function)[0];
        let flags = 0b111; // LLVM's inbounds (including nusw) and nuw bits.
        let custom = ret.get_metadata(context.get_kind_id("custom"));
        let dbg = ret.get_metadata(context.get_kind_id("dbg"));
        let original = module
            .get_global("reference")
            .unwrap()
            .get_initializer()
            .unwrap();
        let before = instruction_count(&module);
        let (counts, added) = run(&context, &mut module, 42);
        assert_eq!(counts.transformed, 2);
        assert_eq!(instruction_count(&module) - before, added.instructions);
        assert!(added.instructions <= 16);
        assert_eq!(
            module.get_global("reference").unwrap().get_initializer(),
            Some(original)
        );
        assert_eq!(ret.get_metadata(context.get_kind_id("custom")), custom);
        assert_eq!(ret.get_metadata(context.get_kind_id("dbg")), dbg);
        assert!(ret.get_metadata(context.get_kind_id(MARKER)).is_none());
        let materialized = instructions(function)
            .into_iter()
            .filter(|i| i.get_opcode() == InstructionOpcode::GetElementPtr)
            .last()
            .unwrap();
        assert_eq!(
            unsafe { LLVMGEPGetNoWrapFlags(materialized.as_value_ref()) },
            flags
        );
        for instruction in instructions(function) {
            assert_eq!(instruction.get_metadata(context.get_kind_id("dbg")), dbg);
        }
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type Pointer = unsafe extern "C" fn() -> *mut u8;
            let expected = engine
                .get_function::<Pointer>("reference_field")
                .unwrap()
                .call();
            assert_eq!(
                engine.get_function::<Pointer>("field").unwrap().call(),
                expected
            );
            assert_eq!(
                engine.get_function::<Pointer>("nested").unwrap().call(),
                expected.wrapping_sub(3)
            );
        }
    }

    #[test]
    fn startup_callbacks_initializers_and_explicit_boundaries_stay_direct() {
        let context = Context::create();
        let mut module = targeted(
            &context,
            r#"
            @ctor_data = internal global i64 0
            @dtor_data = internal global i64 0
            @loader_data = internal global i64 0
            @early_data = internal global i64 0
            @boundary_data = internal global i64 0
            @marked_data = internal global i64 0
            @association = internal global ptr @ctor_data
            @callbacks = internal constant [1 x ptr] [ptr @callback]
            @early_callbacks = internal constant [1 x ptr] [ptr @early_callback], section ".preinit_array"
            @marked_root = internal constant ptr @marked_data, !lyra.no_globals !0
            @llvm.global_ctors = appending global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @ctor, ptr @association }]
            @llvm.global_dtors = appending global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @dtor, ptr null }]
            declare void @register(ptr)
            define internal void @ctor() {
                call void @register(ptr @callbacks)
                ret void
            }
            define internal ptr @callback() { ret ptr @ctor_data }
            define internal void @dtor() {
                store i64 0, ptr @dtor_data
                ret void
            }
            define ptr @DllMain() { ret ptr @loader_data }
            define internal ptr @early_callback() { ret ptr @early_data }
            define ptr @boundary() "lyra.no_globals" { ret ptr @boundary_data }
            define ptr @early_function() section ".text.lyra.preinit" { ret ptr @early_data }
            define ptr @ordinary_ctor_user() { ret ptr @ctor_data }
            define ptr @ordinary_dtor_user() { ret ptr @dtor_data }
            define ptr @ordinary_loader_user() { ret ptr @loader_data }
            define ptr @ordinary_early_user() { ret ptr @early_data }
            define ptr @ordinary_boundary_user() { ret ptr @boundary_data }
            define ptr @ordinary_marked_user() { ret ptr @marked_data }
            !0 = !{}
        "#,
        );
        let before = module.print_to_string();
        let (counts, added) = run(&context, &mut module, 42);
        assert_eq!(counts.transformed, 0);
        assert!(counts.skip_reasons["startup_dependency"] >= 12);
        assert_eq!(added.tables, 0);
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn function_policy_keeps_protected_globals_direct_and_preserves_identity() {
        let context = Context::create();
        let mut module = parse(
            &context,
            r#"
            @protected = internal global i64 23, !lyra.no_obfuscate !0
            @ordinary = internal global i64 17
            define ptr @excluded() "lyra.no_obfuscate" { ret ptr @ordinary }
            define ptr @marked_reader() { ret ptr @protected }
            define ptr @selected() { ret ptr @ordinary }
            !0 = !{!"source opt-out"}
            "#,
        );
        util::set_native_test_target(&module);
        let globals: Vec<_> = module
            .get_globals()
            .map(|global| (global, global.print_to_string()))
            .collect();
        let unchanged: Vec<_> = ["excluded", "marked_reader"]
            .into_iter()
            .map(|name| {
                let function = module.get_function(name).unwrap();
                (function, function.print_to_string())
            })
            .collect();
        let selected = module.get_function("selected").unwrap();
        let before = selected.print_to_string();
        let (_, added) = run(&context, &mut module, 42);
        assert_eq!(added.sites, 1);
        assert_tables(&module, 1, 2);
        for (global, original) in globals {
            assert_eq!(global.print_to_string(), original);
        }
        for (function, original) in unchanged {
            assert_eq!(function.print_to_string(), original);
        }
        assert_ne!(selected.print_to_string(), before);
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type Address = unsafe extern "C" fn() -> *mut u64;
            let direct = engine.get_function::<Address>("excluded").unwrap().call();
            let indirect = engine.get_function::<Address>("selected").unwrap().call();
            let protected = engine
                .get_function::<Address>("marked_reader")
                .unwrap()
                .call();
            assert_eq!(direct, indirect);
            assert_eq!((*direct, *protected), (17, 23));
            *direct = 91;
            assert_eq!(*indirect, 91);
            assert_eq!(*protected, 23);
        }
    }

    #[test]
    fn unsupported_globals_contexts_and_unsafe_functions_have_no_artifacts() {
        let context = Context::create();
        let mut module = targeted(
            &context,
            r#"
            $group = comdat any
            @safe = internal global i64 0
            @tls = internal thread_local global i64 0
            @import = external global i64
            @weak = weak global i64 0
            @coalesced = linkonce_odr global i64 0, comdat($group)
            @initialized = internal externally_initialized global i64 0
            @sectioned = internal global i64 0, section "custom"
            @lyra_runtime = internal global i64 0
            @marked = internal global i64 0, !lyra.runtime !0
            @as1 = internal addrspace(1) global i64 0
            @alias = internal alias i64, ptr @safe
            declare void @llvm.assume(i1)
            declare ptr @tail()
            declare i32 @personality(...)
            declare void @may_throw()
            define ptr @tls_user() { ret ptr @tls }
            define ptr @import_user() { ret ptr @import }
            define ptr @weak_user() { ret ptr @weak }
            define ptr @comdat_user() { ret ptr @coalesced }
            define ptr @initialized_user() { ret ptr @initialized }
            define ptr @section_user() { ret ptr @sectioned }
            define ptr @runtime_user() { ret ptr @lyra_runtime }
            define ptr @marked_user() { ret ptr @marked }
            define ptr @alias_user() { ret ptr @alias }
            define ptr @as_user() { ret ptr addrspacecast (ptr addrspace(1) @as1 to ptr) }
            define ptr @integer_user() {
                ret ptr inttoptr (i64 add (i64 ptrtoint (ptr @safe to i64), i64 1) to ptr)
            }
            define ptr @inrange_user() {
                ret ptr getelementptr inrange(0, 8) (i8, ptr @safe, i64 1)
            }
            define ptr @phi_user(i1 %condition) {
                br i1 %condition, label %left, label %right
            left:
                br label %join
            right:
                br label %join
            join:
                %p = phi ptr [ @safe, %left ], [ @safe, %right ]
                ret ptr %p
            }
            define void @intrinsic_user() {
                call void @llvm.assume(i1 true) [ "nonnull"(ptr @safe) ]
                ret void
            }
            define void @asm_user() {
                call void asm sideeffect "", "r"(ptr @safe)
                ret void
            }
            define void @callee_user() {
                call void @safe()
                ret void
            }
            define ptr @naked_user() naked { ret ptr @safe }
            define ptr @returns_twice_user() returns_twice { ret ptr @safe }
            define ptr @convergent_user() convergent { ret ptr @safe }
            define ptr @noduplicate_user() noduplicate { ret ptr @safe }
            define ptr @optnone_user() noinline optnone { ret ptr @safe }
            define ptr @vm_user() "lyra.vm" { ret ptr @safe }
            define ptr @presplit_user() presplitcoroutine { ret ptr @safe }
            define ptr @thunk_user() "thunk" { ret ptr @safe }
            define ptr @gc_user() gc "shadow-stack" { ret ptr @safe }
            define ptr @freeze_user() {
                %p = freeze ptr @safe
                ret ptr %p
            }
            define i64 @ptrtoint_user() {
                %n = ptrtoint ptr @safe to i64
                ret i64 %n
            }
            define ptr @runtime_function() "lyra.runtime" { ret ptr @safe }
            define ptr @musttail_user() {
                %cmp = icmp eq ptr @safe, null
                %p = musttail call ptr @tail()
                ret ptr %p
            }
            !0 = !{}
        "#,
        );
        let before = module.print_to_string();
        let (counts, _) = run(&context, &mut module, 42);
        assert_eq!(counts.transformed, 0);
        assert!(counts.skip_reasons.contains_key("unsupported_global"));
        assert!(counts.skip_reasons.contains_key("unsupported_context"));
        assert!(counts.skip_reasons.contains_key("unsupported_constant"));
        assert!(counts.skip_reasons.contains_key("musttail"));
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn ordinary_arguments_transform_without_touching_bundle_operands() {
        let context = Context::create();
        let mut module = targeted(
            &context,
            r#"
            @cell = internal global i64 0
            declare void @consume(ptr)
            define void @caller() {
                call void @consume(ptr @cell) [ "deopt"(ptr @cell) ]
                ret void
            }
        "#,
        );
        let call = instructions(module.get_function("caller").unwrap())[0];
        let source = module.get_global("cell").unwrap().as_value_ref();
        assert_eq!(run(&context, &mut module, 42).0.transformed, 1);
        assert_ne!(unsafe { LLVMGetOperand(call.as_value_ref(), 0) }, source);
        assert_eq!(unsafe { LLVMGetOperand(call.as_value_ref(), 1) }, source);
        assert!(call.get_metadata(context.get_kind_id(MARKER)).is_none());
    }

    #[test]
    fn pointer_and_index_widths_are_independent_and_unqualified_targets_skip() {
        for (triple, layout, width) in [
            ("x86_64-unknown-linux-gnu", "e-p:32:32", Some(32)),
            ("x86_64-unknown-linux-gnu", "e-p:64:64:64:32", Some(32)),
            ("aarch64-unknown-linux-gnu", "e-p:64:64", Some(64)),
            ("arm64-apple-darwin", "e-p:64:64", Some(64)),
            ("", "e-p:64:64", None),
            ("x86_64-unknown-linux-gnu", "", None),
            ("riscv64-unknown-linux-gnu", "e-p:64:64", None),
            ("arm64e-apple-darwin", "e-p:64:64", None),
            ("x86_64-unknown-linux-gnu", "e-p:64:32", None),
            ("x86_64-unknown-linux-gnu", "e-p:64:64:64:16", None),
            ("x86_64-unknown-linux-gnu", "e-p:64:64-G1", None),
        ] {
            let context = Context::create();
            let mut module = parse(&context, &format!(
                "target triple = \"{triple}\"\ntarget datalayout = \"{layout}\"\n\
                 @cell = internal addrspace(0) global i64 0\ndefine ptr @getter() {{ ret ptr @cell }}"
            ));
            let before = module.print_to_string();
            let (counts, _) = run(&context, &mut module, 42);
            if let Some(width) = width {
                assert_eq!(counts.transformed, 1, "{triple} {layout}");
                let decoder = instructions(module.get_function("getter").unwrap())
                    .into_iter()
                    .find(|i| i.get_opcode() == InstructionOpcode::Xor)
                    .unwrap();
                assert_eq!(
                    unsafe { LLVMGetIntTypeWidth(LLVMTypeOf(decoder.as_value_ref())) },
                    width
                );
            } else {
                assert_eq!(counts.transformed, 0, "{triple} {layout}");
                assert_eq!(module.print_to_string(), before);
            }
        }
    }

    fn add_getter<'ctx>(context: &'ctx Context, module: &Module<'ctx>, name: &str, global: &str) {
        let source = module.get_global(global).unwrap();
        let function = module.add_function(
            name,
            source.as_pointer_value().get_type().fn_type(&[], false),
            None,
        );
        let builder = context.create_builder();
        builder.position_at_end(context.append_basic_block(function, "entry"));
        builder
            .build_return(Some(&source.as_pointer_value()))
            .unwrap();
    }

    #[test]
    fn tables_are_reused_after_reparse_and_incremental_runs_obey_global_entry_caps() {
        let context = Context::create();
        let mut module = targeted(
            &context,
            "@g0 = internal global i64 0\ndefine ptr @first() { ret ptr @g0 }",
        );
        assert_eq!(run(&context, &mut module, 1).0.transformed, 1);
        let text = module.print_to_string().to_string();
        let mut module = parse(&context, &text);
        add_getter(&context, &module, "same_global", "g0");
        let (_, added) = run(&context, &mut module, 2);
        assert_eq!((added.sites, added.tables, added.entries), (1, 0, 0));
        assert_tables(&module, 1, 2);
        for index in 1..=16 {
            let name = format!("g{index}");
            let global = module.add_global(context.i64_type(), None, &name);
            global.set_linkage(inkwell::module::Linkage::Internal);
            global.set_initializer(&context.i64_type().const_zero());
            add_getter(&context, &module, &format!("get{index}"), &name);
            let (counts, added) = run(&context, &mut module, index);
            if index < 16 {
                assert_eq!((added.sites, added.tables, added.entries), (1, 1, 2));
            } else {
                assert_eq!(added.sites, 0);
                assert_eq!(counts.skip_reasons["global_budget"], 1);
            }
        }
        assert_tables(&module, 16, 32);
        let before = module.print_to_string();
        assert_eq!(run(&context, &mut module, 99).0.transformed, 0);
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn site_budgets_are_cumulative_per_function_and_module_without_empty_tables() {
        let context = Context::create();
        let mut ir = "@cell = internal global i64 0\n".to_owned();
        for function in 0..17 {
            ir.push_str(&format!("define i64 @f{function}() {{\n"));
            for index in 0..9 {
                ir.push_str(&format!("%v{index} = load i64, ptr @cell\n"));
            }
            ir.push_str("ret i64 %v8\n}\n");
        }
        let mut module = targeted(&context, &ir);
        let before = instruction_count(&module);
        let (counts, added) = run(&context, &mut module, 42);
        assert_eq!(counts.transformed, MODULE_LIMIT);
        assert_eq!(instruction_count(&module) - before, added.instructions);
        assert_eq!(added.instructions, MODULE_LIMIT * 4);
        let marker = context.get_kind_id(MARKER);
        for function in module.get_functions() {
            assert!(retained(function, marker) <= FUNCTION_LIMIT);
        }
        assert_tables(&module, 1, 2);
        let text = module.print_to_string().to_string();
        let mut reparsed = parse(&context, &text);
        assert_eq!(run(&context, &mut reparsed, 43).0.transformed, 0);
        assert_eq!(reparsed.print_to_string().to_string(), text);
        assert_tables(&reparsed, 1, 2);
        let mut empty = targeted(&context, "@cell = internal global i64 0\n");
        let before = empty.print_to_string();
        assert_eq!(run(&context, &mut empty, 42).0.transformed, 0);
        assert_eq!(empty.print_to_string(), before);
    }

    #[test]
    fn seeded_output_is_reproducible_and_malformed_marked_tables_fail_closed() {
        let context = Context::create();
        let ir = "@a = internal global i64 0\n@b = internal global i64 1\n\
                  define ptr @a_get() { ret ptr @a }\ndefine ptr @b_get() { ret ptr @b }";
        let mut first = targeted(&context, ir);
        let mut second = targeted(&context, ir);
        let mut different = targeted(&context, ir);
        run(&context, &mut first, 42);
        run(&context, &mut second, 42);
        run(&context, &mut different, 43);
        assert_eq!(first.print_to_string(), second.print_to_string());
        assert_ne!(first.print_to_string(), different.print_to_string());
        assert_tables(&first, 1, 3);
        let mut malformed = targeted(
            &context,
            r#"
            @a = internal global i64 0
            @lyra.indirect_global.table = private constant [1 x ptr] [ptr @a], !lyra.indirect_global !0
            define ptr @getter() { ret ptr @a }
            !0 = !{}
        "#,
        );
        let before = malformed.print_to_string();
        let (counts, _) = run(&context, &mut malformed, 42);
        assert_eq!(counts.transformed, 0);
        assert_eq!(counts.skip_reasons["invalid_table"], 1);
        assert_eq!(malformed.print_to_string(), before);
    }

    #[test]
    fn later_gep_and_literal_passes_preserve_table_decoders_and_transform_original_operands() {
        let context = Context::create();
        let mut module = targeted(
            &context,
            r#"
            @array = internal global [8 x i64] zeroinitializer
            define i64 @composed() {
                %v = load i64, ptr getelementptr ([8 x i64], ptr @array, i64 0, i64 2)
                %answer = add i64 %v, 37
                ret i64 %answer
            }
        "#,
        );
        assert_eq!(run(&context, &mut module, 42).0.transformed, 1);
        let function = module.get_function("composed").unwrap();
        let marker = context.get_kind_id(MARKER);
        let table_decoder: Vec<_> = instructions(function)
            .into_iter()
            .filter(|i| {
                i.get_metadata(marker).is_some()
                    && i.get_opcode() != InstructionOpcode::GetElementPtr
            })
            .map(|i| (i, i.print_to_string()))
            .collect();
        super::super::gep_offset::apply(&context, &mut module).unwrap();
        assert_eq!(
            instructions(function)
                .into_iter()
                .filter(|i| {
                    i.get_opcode() == InstructionOpcode::GetElementPtr
                        && i.get_metadata(context.get_kind_id(super::super::gep_offset::MARKER))
                            .is_some()
                })
                .count(),
            1
        );
        super::super::mba::apply(&context, &mut module).unwrap();
        super::super::constant_blinding::apply(&context, &mut module).unwrap();
        assert!(instructions(function).into_iter().any(|i| {
            i.get_metadata(context.get_kind_id("lyra.constant_blind"))
                .is_some()
        }));
        for (instruction, before) in table_decoder {
            assert_eq!(instruction.print_to_string(), before);
        }
        assert_tables(&module, 1, 2);
        let before = module.print_to_string();
        assert_eq!(run(&context, &mut module, 99).0.transformed, 0);
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn merged_sources_reuse_the_first_retained_slot_without_new_tables() {
        let context = Context::create();
        let mut module = targeted(
            &context,
            r#"
            @source = private unnamed_addr constant i64 7
            @lyra.indirect_global.table = private constant [3 x ptr] [ptr @source, ptr @source, ptr null], align 8, !lyra.indirect_global !0
            @lyra.indirect_global.table.1 = private constant [2 x ptr] [ptr @source, ptr null], align 8, !lyra.indirect_global !0
            define ptr @getter() memory(none) { ret ptr @source }
            !0 = !{}
        "#,
        );
        let table = module.get_global("lyra.indirect_global.table").unwrap();
        let (counts, added) = run(&context, &mut module, 42);
        assert_eq!(counts.transformed, 1);
        assert_eq!((added.tables, added.entries), (0, 0));
        assert_tables(&module, 2, 5);
        let ret = module
            .get_function("getter")
            .unwrap()
            .get_first_basic_block()
            .unwrap()
            .get_terminator()
            .unwrap();
        unsafe {
            let load = LLVMGetOperand(ret.as_value_ref(), 0);
            let address = LLVMGetOperand(load, 0);
            assert_eq!(LLVMGetOperand(address, 0), table.as_value_ref());
            let decoded = LLVMGetOperand(address, 2);
            let opaque = LLVMGetOperand(decoded, 0);
            let encoded = LLVMConstIntGetZExtValue(LLVMGetOperand(opaque, 0));
            let key = LLVMConstIntGetZExtValue(LLVMGetOperand(decoded, 1));
            assert_eq!(encoded ^ key, 0);
        }
        let before = module.print_to_string();
        assert_eq!(run(&context, &mut module, 99).0.transformed, 0);
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn extended_mode_handles_phi_edges_and_local_aliases_with_identity() {
        let context = Context::create();
        let mut module = parse(
            &context,
            r#"
            @target = private global i64 41, align 8
            @arr = private global [4 x i64] [i64 10, i64 20, i64 30, i64 40], align 8
            @local_alias = private alias i64, ptr @target
            @offset_alias = internal alias i64, ptr getelementptr inbounds ([4 x i64], ptr @arr, i64 0, i64 2)
            @ext_alias = external alias i64, ptr @target
            @protected = private global i64 99, align 8, !lyra.no_globals !0
            @protected_alias = private alias i64, ptr @protected

            define i64 @phi_and_alias(i1 %cond) {
            entry:
              br i1 %cond, label %left, label %right
            left:
              br label %merge
            right:
              br label %merge
            merge:
              %p = phi ptr [ @local_alias, %left ], [ @offset_alias, %right ]
              %v = load i64, ptr %p, align 8
              ret i64 %v
            }

            define i64 @identity_check() memory(none) {
              %same_a = icmp eq ptr @local_alias, @target
              %gep_b = getelementptr inbounds [4 x i64], ptr @arr, i64 0, i64 2
              %same_b = icmp eq ptr @offset_alias, %gep_b
              %both = and i1 %same_a, %same_b
              %res = zext i1 %both to i64
              ret i64 %res
            }

            define ptr @protected_user() {
              ret ptr @protected_alias
            }

            !0 = !{}
            "#,
        );
        util::set_native_test_target(&module);
        let mut counts = Counts::default();
        let added = transform_with_options(
            &context,
            &mut module,
            &mut StdRng::seed_from_u64(7),
            true,
            Some(&mut counts),
        )
        .unwrap();
        assert_eq!(added.phi_sites, 2);
        assert_eq!(added.alias_sites, 4);
        assert_eq!(added.sites, 6);
        assert_eq!(counts.skip_reasons.get("startup_dependency"), Some(&1));
        let ext_ir = module.print_to_string().to_string();
        assert!(
            ext_ir.contains("idx_sq") && ext_ir.contains("idx_mix"),
            "extended indirect-global must decode slots via Klimov-Shamir TFunctionU32:\n{ext_ir}"
        );
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let phi_fn = engine
                .get_function::<unsafe extern "C" fn(bool) -> i64>("phi_and_alias")
                .unwrap();
            let id_fn = engine
                .get_function::<unsafe extern "C" fn() -> i64>("identity_check")
                .unwrap();
            assert_eq!(phi_fn.call(true), 41);
            assert_eq!(phi_fn.call(false), 30);
            assert_eq!(id_fn.call(), 1);
        }
    }

    #[test]
    fn tier57_extended_mode_handles_eh_invoke_and_catchret_phis() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let context = Context::create();
        let itanium_ir = r#"
            declare i32 @__gxx_personality_v0(...)
            @g_ok = private global i64 111, align 8
            @g_alt = private global i64 222, align 8
            @g_err = private global i64 333, align 8

            define i64 @noop_callee(i64 %x) noinline {
              %r = add i64 %x, 1
              ret i64 %r
            }

            define i64 @itanium_eh_phi(i1 %cond) personality ptr @__gxx_personality_v0 {
            entry:
              br i1 %cond, label %call_blk, label %alt_blk
            call_blk:
              %v = invoke i64 @noop_callee(i64 5) to label %merge unwind label %lpad
            alt_blk:
              br label %merge
            merge:
              %p = phi ptr [ @g_ok, %call_blk ], [ @g_alt, %alt_blk ]
              %val = load i64, ptr %p, align 8
              ret i64 %val
            lpad:
              %ep = phi ptr [ @g_err, %call_blk ]
              %lp = landingpad { ptr, i32 } cleanup
              %ev = load i64, ptr %ep, align 8
              ret i64 %ev
            }
        "#;
        let mut module = parse(&context, itanium_ir);
        util::set_native_test_target(&module);
        let added = transform_with_options(
            &context,
            &mut module,
            &mut StdRng::seed_from_u64(42),
            true,
            None,
        )
        .unwrap();
        assert_eq!(added.phi_sites, 3);
        assert_eq!(added.sites, 3);
        module.verify().unwrap();
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let f = engine
                .get_function::<unsafe extern "C" fn(bool) -> i64>("itanium_eh_phi")
                .unwrap();
            assert_eq!(f.call(true), 111);
            assert_eq!(f.call(false), 222);
        }

        // Windows MSVC catchret PHI lowering on both x86-64 and ARM64 COFF.
        util::init_llvm_test_targets();
        let msvc_ir = r#"
            declare i32 @__CxxFrameHandler3(...)
            declare i64 @may_throw(i64)
            @g_norm = private global i64 41, align 8
            @g_catch = private global i64 99, align 8

            define i64 @msvc_catchret_phi(i64 %x) personality ptr @__CxxFrameHandler3 {
            entry:
              %v = invoke i64 @may_throw(i64 %x) to label %done unwind label %cs
            cs:
              %sw = catchswitch within none [label %cp] unwind to caller
            cp:
              %pad = catchpad within %sw [ptr null, i32 64, ptr null]
              catchret from %pad to label %done
            done:
              %p = phi ptr [ @g_norm, %entry ], [ @g_catch, %cp ]
              %out = load i64, ptr %p, align 8
              ret i64 %out
            }
        "#;
        for (triple_str, cpu) in [
            ("x86_64-pc-windows-msvc", "x86-64"),
            ("aarch64-pc-windows-msvc", "generic"),
        ] {
            let mut m = parse(&context, msvc_ir);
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
            m.set_triple(&triple);
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st = transform_with_options(
                &context,
                &mut m,
                &mut StdRng::seed_from_u64(13),
                true,
                None,
            )
            .unwrap();
            assert_eq!(st.phi_sites, 2, "triple={triple_str}");
            assert_eq!(st.sites, 2, "triple={triple_str}");
            m.verify().unwrap();
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty());
        }
    }
}
