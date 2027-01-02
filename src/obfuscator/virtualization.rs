// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Bounded instruction-bytecode virtualization. The native bridge retains the
//! original ABI and uses per-invocation, exactly typed registers, including
//! native pointer registers. Unsupported functions remain unchanged.

use anyhow::{ensure, Result};
use inkwell::attributes::AttributeLoc;
use inkwell::context::Context;
use inkwell::module::{Linkage, Module};
use inkwell::values::{AsValueRef, FunctionValue};
use llvm_sys::prelude::{LLVMModuleRef, LLVMValueRef};
use rand::RngExt;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

use super::coverage::{self, Counts};
use super::{seed, util};

pub(crate) const DEFAULT_MAX_FUNCTIONS: usize = 4;
pub(crate) const MAX_VM_FUNCTIONS_LIMIT: usize = 16;
pub(crate) const MAX_SHARED_ENGINE_FUNCTIONS: usize = 16;

/// Counts logical source functions already virtualized in `module`, accounting
/// for shared multi-function engines (`lyra.vm.shared_members`, including
/// erased internal VM callees) without double-counting their thin entry stubs.
pub(crate) fn count_virtualized_functions(module: &Module<'_>) -> usize {
    let mut count = 0usize;
    for f in module.get_functions() {
        if f.get_string_attribute(AttributeLoc::Function, "lyra.vm.entry_stub")
            .is_some()
        {
            continue;
        }
        if let Some(attr) = f.get_string_attribute(AttributeLoc::Function, "lyra.vm.shared_members")
        {
            if let Ok(n) = attr.get_string_value().to_string_lossy().parse::<usize>() {
                count += n;
                continue;
            }
        }
        if f.get_string_attribute(AttributeLoc::Function, "lyra.vm")
            .is_some()
        {
            count += 1;
        }
    }
    count
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct VmConfig {
    pub(crate) superinstructions: bool,
    pub(crate) handler_diversify: bool,
    pub(crate) keyed_bytecode: bool,
    pub(crate) handler_nonlinear: bool,
    pub(crate) opaque_dispatch: bool,
    pub(crate) threaded_dispatch: bool,
    pub(crate) skip_loops: bool,
    pub(crate) outline_loops: bool,
    pub(crate) shared_engine: bool,
    pub(crate) inline_callees: bool,
    pub(crate) outline_islands: bool,
    pub(crate) stack_bytecode: bool,
    pub(crate) max_functions: usize,
}
const MAX_RECORDS: u64 = 512;
const MAX_REGISTERS: u64 = 256;
const MAX_ADDED_INSTRUCTIONS: u64 = 4096;
const MAX_ADDED_INSTRUCTIONS_OPAQUE: u64 = 14336;
const MAX_ADDED_INSTRUCTIONS_THREADED: u64 = 96000;
const REASONS: [&str; 11] = [
    "unsafe_function",
    "block_budget",
    "instruction_budget",
    "unsupported_instruction",
    "unsupported_type",
    "register_budget",
    "bytecode_budget",
    "growth_budget",
    "unreachable_block",
    "switch_case_budget",
    "module_budget",
];

// Fixed-width layout and reason order shared with virtualization.cpp.
#[repr(C)]
#[derive(Debug, Default)]
struct VirtualizationStats {
    reason: u64,
    bytecode_records: u64,
    register_slots: u64,
    handlers: u64,
    instructions_added: u64,
    switches: u64,
    switch_cases: u64,
    superinstructions: u64,
    superinstruction_handlers: u64,
    unfused_bytecode_records: u64,
    bswap_calls: u64,
    bitreverse_calls: u64,
    ctpop_calls: u64,
    diversified_handlers: u64,
    diversified_variants: u64,
    diversified_sites: u64,
    funnel_shift_calls: u64,
    minmax_calls: u64,
    abs_calls: u64,
    bit_scan_calls: u64,
    sat_arith_calls: u64,
    keyed_bytecode_words: u64,
    blinded_vm_constants: u64,
    nonlinear_diversified_handlers: u64,
    opaque_dispatch_functions: u64,
    threaded_dispatch_sites: u64,
    dark_bound_branches: u64,
    table_reencode_sites: u64,
    inlined_vm_callees: u64,
    predicated_superdag_merges: u64,
    rel_handler_tables: u64,
    decoy_records: u64,
    decoy_handlers: u64,
    stack_bytecode_functions: u64,
    masked_table_loads: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct FunctionInspectInfo {
    fn_ref: LLVMValueRef,
    basic_blocks: u64,
    instructions: u64,
    max_bounded_trip_count: u64,
    loop_class: u32,
    loop_count: u32,
    max_loop_depth: u32,
    has_eh: u32,
    vm_hardened_eligible: u32,
    vm_hardened_reason: u64,
}

unsafe extern "C" {
    fn lyra_virtualize_function(
        function: LLVMValueRef,
        seed: u64,
        enable_superinstructions: u32,
        enable_handler_diversify: u32,
        enable_keyed_bytecode: u32,
        enable_handler_nonlinear: u32,
        enable_opaque_dispatch: u32,
        enable_threaded_dispatch: u32,
        enable_inline_callees: u32,
        enable_stack_bytecode: u32,
        max_functions: u32,
        stats: *mut VirtualizationStats,
    ) -> i32;

    fn lyra_collect_loop_hot_functions(
        module: LLVMModuleRef,
        out_fns: *mut LLVMValueRef,
        capacity: usize,
        out_count: *mut usize,
    ) -> i32;

    fn lyra_inspect_module_functions(
        module: LLVMModuleRef,
        out_info: *mut FunctionInspectInfo,
        capacity: usize,
        out_count: *mut usize,
    ) -> i32;

    fn lyra_outline_hot_loops_for_vm(
        function: LLVMValueRef,
        max_loops: u32,
        out_outlined: *mut u32,
    ) -> i32;

    fn lyra_virtualize_shared_cluster(
        module: LLVMModuleRef,
        cand_fns: *mut LLVMValueRef,
        cand_count: usize,
        seed: u64,
        superinstructions: u32,
        handler_diversify: u32,
        keyed_bytecode: u32,
        handler_nonlinear: u32,
        opaque_dispatch: u32,
        threaded_dispatch: u32,
        stack_bytecode: u32,
        max_cluster_fns: u32,
        stats: *mut VirtualizationStats,
        shared_stats: *mut SharedEngineStats,
        out_merged_fns: *mut LLVMValueRef,
        out_merged_count: *mut usize,
    ) -> i32;

    fn lyra_entangle_vm_caller_boundaries(
        module: LLVMModuleRef,
        seed: u64,
        out_entangled_fns: *mut u32,
        out_entangled_calls: *mut u32,
    ) -> i32;

    fn lyra_outline_vm_native_islands(
        function: LLVMValueRef,
        seed: u64,
        allow_fp: u32,
        max_islands: u32,
        out_outlined: *mut u32,
    ) -> i32;
}

#[repr(C)]
#[derive(Debug, Default)]
struct SharedEngineStats {
    shared_engines: u64,
    shared_engine_functions: u64,
    vcall_sites: u64,
    deleted_internal_vm_callees: u64,
}

/// Classification of natural loops in a defined function for `--vm-skip-loops`
/// / `--preset balanced-vm` and `lyra inspect`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LoopKind {
    None,
    BoundedSmall,
    UnboundedOrNested,
    InHotLoopCallee,
}

impl LoopKind {
    pub(crate) fn is_hot(self) -> bool {
        matches!(self, Self::UnboundedOrNested | Self::InHotLoopCallee)
    }
}

/// Read-only per-function inspection record shared by `lyra inspect`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct InspectedFunction {
    pub(crate) name: String,
    pub(crate) linkage: &'static str,
    pub(crate) module_index: usize,
    pub(crate) basic_blocks: u64,
    pub(crate) instructions: u64,
    pub(crate) has_eh: bool,
    pub(crate) has_no_obfuscate: bool,
    pub(crate) loop_kind: LoopKind,
    pub(crate) loop_count: u32,
    pub(crate) max_loop_depth: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) max_bounded_trip_count: Option<u64>,
    pub(crate) vm_priority_score: u64,
    pub(crate) vm_hardened_eligible: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) vm_hardened_skip_reason: Option<String>,
    pub(crate) balanced_vm_eligible: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) balanced_vm_skip_reason: Option<String>,
}

fn linkage_label(linkage: Linkage) -> &'static str {
    match linkage {
        Linkage::External => "external",
        Linkage::AvailableExternally => "available_externally",
        Linkage::LinkOnceAny => "linkonce",
        Linkage::LinkOnceODR => "linkonce_odr",
        Linkage::WeakAny => "weak",
        Linkage::WeakODR => "weak_odr",
        Linkage::Appending => "appending",
        Linkage::Internal => "internal",
        Linkage::Private => "private",
        Linkage::ExternalWeak => "extern_weak",
        Linkage::Common => "common",
        _ => "other",
    }
}

/// Read-only inspection of every defined function in `module`, sharing exact
/// exclusion, loop-hot classification, priority scoring, and opaque-dispatch VM
/// planning rules with `virtualization::apply`.
pub(crate) fn inspect_module_functions(module: &Module<'_>) -> Result<Vec<InspectedFunction>> {
    let defined: Vec<(usize, FunctionValue<'_>)> = module
        .get_functions()
        .enumerate()
        .filter(|(_, f)| f.count_basic_blocks() > 0)
        .collect();
    if defined.is_empty() {
        return Ok(Vec::new());
    }
    let mut raw = vec![FunctionInspectInfo::default(); defined.len()];
    let mut written: usize = 0;
    let rc = unsafe {
        lyra_inspect_module_functions(
            module.as_mut_ptr(),
            raw.as_mut_ptr(),
            raw.len(),
            &mut written,
        )
    };
    ensure!(
        rc == 0 && written == defined.len(),
        "virtualize module inspection failed"
    );
    let mut info_by_ref: HashMap<LLVMValueRef, FunctionInspectInfo> =
        HashMap::with_capacity(written);
    for entry in raw.into_iter().take(written) {
        info_by_ref.insert(entry.fn_ref, entry);
    }

    let ctor_dtor_fns = collect_ctor_dtor_functions(module);
    let mut out = Vec::with_capacity(defined.len());
    for (module_index, function) in defined {
        let info = info_by_ref
            .get(&function.as_value_ref())
            .copied()
            .ok_or_else(|| anyhow::anyhow!("missing inspection record for defined function"))?;
        let name = function.get_name().to_string_lossy().into_owned();
        let has_no_obfuscate = function
            .get_string_attribute(AttributeLoc::Function, "lyra.no_obfuscate")
            .is_some();
        let excluded = util::should_skip_function_allowing_eh(&function)
            || is_excluded_internal_helper(&function, &ctor_dtor_fns);
        let loop_kind = match info.loop_class {
            0 => LoopKind::None,
            1 => LoopKind::BoundedSmall,
            2 => LoopKind::UnboundedOrNested,
            3 => LoopKind::InHotLoopCallee,
            other => anyhow::bail!("invalid loop class from inspection bridge: {other}"),
        };
        let max_bounded_trip_count =
            (loop_kind == LoopKind::BoundedSmall).then_some(info.max_bounded_trip_count);
        let vm_priority_score = if excluded {
            0
        } else {
            function_priority_score(&function, 512)
        };
        let (vm_hardened_eligible, vm_hardened_skip_reason) = if excluded {
            (false, Some("function_exclusion".to_string()))
        } else if info.vm_hardened_eligible != 0 {
            (true, None)
        } else {
            ensure!(
                (1..=REASONS.len() as u64).contains(&info.vm_hardened_reason),
                "invalid virtualize inspection skip reason"
            );
            (
                false,
                Some(REASONS[info.vm_hardened_reason as usize - 1].to_string()),
            )
        };
        let (balanced_vm_eligible, balanced_vm_skip_reason) = if excluded {
            (false, Some("function_exclusion".to_string()))
        } else if loop_kind.is_hot() {
            (false, Some("loop_function".to_string()))
        } else {
            (vm_hardened_eligible, vm_hardened_skip_reason.clone())
        };

        out.push(InspectedFunction {
            name,
            linkage: linkage_label(function.get_linkage()),
            module_index,
            basic_blocks: info.basic_blocks,
            instructions: info.instructions,
            has_eh: info.has_eh != 0,
            has_no_obfuscate,
            loop_kind,
            loop_count: info.loop_count,
            max_loop_depth: info.max_loop_depth,
            max_bounded_trip_count,
            vm_priority_score,
            vm_hardened_eligible,
            vm_hardened_skip_reason,
            balanced_vm_eligible,
            balanced_vm_skip_reason,
        });
    }
    Ok(out)
}

#[derive(Debug, Default)]
struct Stats {
    functions: usize,
    skipped_loop_functions: u64,
    bytecode_records: u64,
    register_slots: u64,
    handlers: u64,
    instructions_added: u64,
    switches: u64,
    switch_cases: u64,
    superinstructions: u64,
    superinstruction_handlers: u64,
    unfused_bytecode_records: u64,
    bswap_calls: u64,
    bitreverse_calls: u64,
    ctpop_calls: u64,
    diversified_handlers: u64,
    diversified_variants: u64,
    diversified_sites: u64,
    funnel_shift_calls: u64,
    minmax_calls: u64,
    abs_calls: u64,
    bit_scan_calls: u64,
    sat_arith_calls: u64,
    keyed_bytecode_words: u64,
    blinded_vm_constants: u64,
    nonlinear_diversified_handlers: u64,
    opaque_dispatch_functions: u64,
    threaded_dispatch_sites: u64,
    dark_bound_branches: u64,
    table_reencode_sites: u64,
    outlined_hot_loops: u64,
    shared_engines: u64,
    shared_engine_functions: u64,
    vcall_sites: u64,
    deleted_internal_vm_callees: u64,
    ctx_entangled_functions: u64,
    ctx_entangled_calls: u64,
    inlined_vm_callees: u64,
    outlined_native_islands: u64,
    predicated_superdag_merges: u64,
    rel_handler_tables: u64,
    decoy_records: u64,
    decoy_handlers: u64,
    stack_bytecode_functions: u64,
    masked_table_loads: u64,
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    superinstructions: bool,
    handler_diversify: bool,
    keyed_bytecode: bool,
    handler_nonlinear: bool,
    opaque_dispatch: bool,
    threaded_dispatch: bool,
    skip_loops: bool,
    max_functions: usize,
) -> Result<()> {
    let _ = apply_with_forced_and_outline(
        context,
        module,
        superinstructions,
        handler_diversify,
        keyed_bytecode,
        handler_nonlinear,
        opaque_dispatch,
        threaded_dispatch,
        skip_loops,
        false,
        max_functions,
        &HashSet::new(),
    )?;
    Ok(())
}

/// Apply VM virtualization, prioritizing any functions in `forced_vm` ahead of
/// auto-selected candidates (and permitting 1–3 instruction forced functions
/// via a temporary `lyra.vm.force` attribute stripped on drop). Returns the
/// per-function outcome (`None` = virtualized, `Some(reason)` = skipped).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_with_forced_and_outline<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    superinstructions: bool,
    handler_diversify: bool,
    keyed_bytecode: bool,
    handler_nonlinear: bool,
    opaque_dispatch: bool,
    threaded_dispatch: bool,
    skip_loops: bool,
    outline_loops: bool,
    max_functions: usize,
    forced_vm: &HashSet<LLVMValueRef>,
) -> Result<HashMap<LLVMValueRef, Option<&'static str>>> {
    apply_configured(
        context,
        module,
        VmConfig {
            superinstructions,
            handler_diversify,
            keyed_bytecode,
            handler_nonlinear,
            opaque_dispatch,
            threaded_dispatch,
            skip_loops,
            outline_loops,
            shared_engine: false,
            inline_callees: false,
            outline_islands: false,
            stack_bytecode: false,
            max_functions,
        },
        forced_vm,
    )
}

pub(crate) fn apply_configured<'ctx>(
    _context: &'ctx Context,
    module: &mut Module<'ctx>,
    config: VmConfig,
    forced_vm: &HashSet<LLVMValueRef>,
) -> Result<HashMap<LLVMValueRef, Option<&'static str>>> {
    let VmConfig {
        superinstructions,
        handler_diversify,
        keyed_bytecode,
        handler_nonlinear: _,
        opaque_dispatch,
        threaded_dispatch: _,
        skip_loops,
        outline_loops: _,
        shared_engine,
        inline_callees: _,
        outline_islands: _,
        stack_bytecode: _,
        max_functions,
    } = config;
    let upper_limit = if shared_engine {
        MAX_SHARED_ENGINE_FUNCTIONS.max(MAX_VM_FUNCTIONS_LIMIT)
    } else {
        MAX_VM_FUNCTIONS_LIMIT
    };
    ensure!(
        (1..=upper_limit).contains(&max_functions),
        "--vm-max-functions must be between 1 and {upper_limit}"
    );
    tracing::debug!(target: "lyra::pass", pass = "virtualize", "applying pass");
    let mut rng = seed::for_pass(
        "virtualization",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::default);
    let mut outcomes = HashMap::new();
    let result = transform_with_config(
        module,
        &mut rng,
        counts.as_mut(),
        config,
        forced_vm,
        Some(&mut outcomes),
    );
    if let Some(counts) = counts.as_mut() {
        if result.is_err() {
            counts.skip(
                "transformation_error",
                counts.considered - counts.transformed - counts.skipped,
            );
        }
        let transformed_names: Vec<String> = module
            .get_functions()
            .filter(|f| outcomes.get(&f.as_value_ref()).is_some_and(Option::is_none))
            .map(|f| f.get_name().to_string_lossy().into_owned())
            .collect();
        let extra = match &result {
            Ok(stats) => format!(
                "\"complete\":true,\"bytecode_records\":{},\"register_slots\":{},\"handlers\":{},\"instructions_added\":{},\"switches\":{},\"switch_cases\":{},\"superinstructions\":{},\"superinstruction_handlers\":{},\"unfused_bytecode_records\":{},\"bswap_calls\":{},\"bitreverse_calls\":{},\"ctpop_calls\":{},\"diversified_handlers\":{},\"diversified_variants\":{},\"diversified_sites\":{},\"funnel_shift_calls\":{},\"minmax_calls\":{},\"abs_calls\":{},\"bit_scan_calls\":{},\"sat_arith_calls\":{},\"keyed_bytecode_words\":{},\"blinded_vm_constants\":{},\"nonlinear_diversified_handlers\":{},\"opaque_dispatch_functions\":{},\"threaded_dispatch_sites\":{},\"dark_bound_branches\":{},\"table_reencode_sites\":{},\"skipped_loop_functions\":{},\"outlined_hot_loops\":{},\"shared_engines\":{},\"shared_engine_functions\":{},\"vcall_sites\":{},\"deleted_internal_vm_callees\":{},\"ctx_entangled_functions\":{},\"ctx_entangled_calls\":{},\"inlined_vm_callees\":{},\"outlined_native_islands\":{},\"predicated_superdag_merges\":{},\"rel_handler_tables\":{},\"decoy_records\":{},\"decoy_handlers\":{},\"stack_bytecode_functions\":{},\"masked_table_loads\":{},\"transformed_functions\":{},",
                stats.bytecode_records, stats.register_slots, stats.handlers, stats.instructions_added,
                stats.switches, stats.switch_cases, stats.superinstructions,
                stats.superinstruction_handlers, stats.unfused_bytecode_records,
                stats.bswap_calls, stats.bitreverse_calls, stats.ctpop_calls,
                stats.diversified_handlers, stats.diversified_variants, stats.diversified_sites,
                stats.funnel_shift_calls, stats.minmax_calls, stats.abs_calls,
                stats.bit_scan_calls, stats.sat_arith_calls,
                stats.keyed_bytecode_words, stats.blinded_vm_constants,
                stats.nonlinear_diversified_handlers, stats.opaque_dispatch_functions,
                stats.threaded_dispatch_sites, stats.dark_bound_branches,
                stats.table_reencode_sites, stats.skipped_loop_functions,
                stats.outlined_hot_loops,
                stats.shared_engines, stats.shared_engine_functions, stats.vcall_sites,
                stats.deleted_internal_vm_callees,
                stats.ctx_entangled_functions, stats.ctx_entangled_calls,
                stats.inlined_vm_callees, stats.outlined_native_islands,
                stats.predicated_superdag_merges,
                stats.rel_handler_tables, stats.decoy_records, stats.decoy_handlers,
                stats.stack_bytecode_functions, stats.masked_table_loads,
                coverage::json_string_array(&transformed_names),
            ),
            Err(_) => "\"complete\":false,".to_owned(),
        };
        counts.emit(
            "virtualize",
            "functions",
            module.get_name().to_str().unwrap_or("module"),
            &extra,
        );
    }
    let stats = result?;
    tracing::info!(
        target: "lyra::pass",
        switches = stats.switches,
        cases = stats.switch_cases,
        records = stats.bytecode_records,
        regs = stats.register_slots,
        handlers = stats.handlers,
        ir_added = stats.instructions_added,
        "virtualize: virtualized {} function(s)",
        stats.functions
    );
    if superinstructions && stats.superinstructions > 0 {
        tracing::debug!(
            target: "lyra::pass",
            fused = stats.superinstructions,
            handlers = stats.superinstruction_handlers,
            unfused_records = stats.unfused_bytecode_records,
            "virtualize: fused super-instructions"
        );
    }
    if handler_diversify && stats.diversified_handlers > 0 {
        tracing::debug!(
            target: "lyra::pass",
            handlers = stats.diversified_handlers,
            variants = stats.diversified_variants,
            nonlinear = stats.nonlinear_diversified_handlers,
            sites = stats.diversified_sites,
            "virtualize: diversified handlers"
        );
    }
    if keyed_bytecode && stats.keyed_bytecode_words > 0 {
        tracing::debug!(
            target: "lyra::pass",
            words = stats.keyed_bytecode_words,
            blinded_constants = stats.blinded_vm_constants,
            "virtualize: keyed bytecode"
        );
    }
    if opaque_dispatch && stats.opaque_dispatch_functions > 0 {
        tracing::debug!(
            target: "lyra::pass",
            functions = stats.opaque_dispatch_functions,
            "virtualize: shuffled opaque dispatch"
        );
    }
    if skip_loops && stats.skipped_loop_functions > 0 {
        tracing::debug!(
            target: "lyra::pass",
            kept_native = stats.skipped_loop_functions,
            "virtualize: kept loop functions native (--vm-skip-loops)"
        );
    }
    Ok(outcomes)
}

#[cfg(test)]
fn transform_with(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
    superinstructions: bool,
    handler_diversify: bool,
) -> Result<Stats> {
    transform_with_options(
        module,
        rng,
        counts,
        superinstructions,
        handler_diversify,
        false,
        false,
        false,
    )
}

/// Collects functions referenced by `@llvm.global_ctors` or `@llvm.global_dtors`
/// so startup/teardown hooks never consume the bounded VM function budget.
fn collect_ctor_dtor_functions(module: &Module<'_>) -> HashSet<LLVMValueRef> {
    use llvm_sys::core::{
        LLVMGetAggregateElement, LLVMGetInitializer, LLVMGetNumOperands, LLVMGetOperand,
        LLVMIsAConstantArray, LLVMIsAConstantExpr, LLVMIsAConstantStruct, LLVMIsAFunction,
    };
    let mut out = HashSet::new();
    for global_name in ["llvm.global_ctors", "llvm.global_dtors"] {
        let Some(global) = module.get_global(global_name) else {
            continue;
        };
        unsafe {
            let init = LLVMGetInitializer(global.as_value_ref());
            if init.is_null() || LLVMIsAConstantArray(init).is_null() {
                continue;
            }
            let n = LLVMGetNumOperands(init);
            for i in 0..n {
                let entry = LLVMGetOperand(init, i as u32);
                if entry.is_null() || LLVMIsAConstantStruct(entry).is_null() {
                    continue;
                }
                let mut cur = LLVMGetAggregateElement(entry, 1);
                for _ in 0..4 {
                    if cur.is_null() {
                        break;
                    }
                    if !LLVMIsAFunction(cur).is_null() {
                        out.insert(cur);
                        break;
                    }
                    if !LLVMIsAConstantExpr(cur).is_null() && LLVMGetNumOperands(cur) > 0 {
                        cur = LLVMGetOperand(cur, 0);
                    } else {
                        break;
                    }
                }
            }
        }
    }
    out
}

fn is_excluded_internal_helper(
    function: &FunctionValue<'_>,
    ctor_dtor_fns: &HashSet<LLVMValueRef>,
) -> bool {
    if ctor_dtor_fns.contains(&function.as_value_ref()) {
        return true;
    }
    if function
        .get_string_attribute(AttributeLoc::Function, "lyra.no_vm")
        .is_some()
        || function
            .get_string_attribute(AttributeLoc::Function, "lyra.hot_loop_outline")
            .is_some()
    {
        return true;
    }
    if let Ok(name) = function.get_name().to_str() {
        if name.starts_with("__lyra_") || name.starts_with("lyra_decrypt_strings_stub_") {
            return true;
        }
    }
    false
}

/// Deterministic structural complexity score used to prioritize functions under
/// the bounded `MAX_FUNCTIONS = 4` VM budget so complex dispatch, validation,
/// and stateful loops are not crowded out by tiny straight-line utility helpers.
/// Ties break strictly by original module order.
fn function_priority_score(function: &FunctionValue<'_>, max_insts: u64) -> u64 {
    use inkwell::values::{BasicValueEnum, InstructionOpcode, Operand};

    let mut bb_count = 0u64;
    let mut inst_count = 0u64;
    let mut switches = 0u64;
    let mut switch_cases = 0u64;
    let mut rich_cmps = 0u64;
    let mut raw_inst_count = 0u64;
    let mut cond_branches = 0u64;
    let mut calls = 0u64;
    let ignore_inline_asm_barriers = max_insts > 128;

    for bb in function.get_basic_blocks() {
        bb_count += 1;
        for inst in bb.get_instructions() {
            raw_inst_count += 1;
            if ignore_inline_asm_barriers
                && inst.get_opcode() == InstructionOpcode::Call
                && unsafe {
                    !llvm_sys::core::LLVMIsAInlineAsm(llvm_sys::core::LLVMGetCalledValue(
                        inst.as_value_ref(),
                    ))
                    .is_null()
                }
            {
                continue;
            }
            inst_count += 1;
            match inst.get_opcode() {
                InstructionOpcode::Switch => {
                    switches += 1;
                    let ops = u64::from(inst.get_num_operands());
                    if ops >= 2 {
                        switch_cases += (ops - 2) / 2;
                    }
                }
                InstructionOpcode::CondBr => {
                    cond_branches += 1;
                }
                InstructionOpcode::ICmp => {
                    if let Some(pred) = inst.get_icmp_predicate() {
                        if matches!(pred, inkwell::IntPredicate::EQ | inkwell::IntPredicate::NE) {
                            let op0 = match inst.get_operand(0) {
                                Some(Operand::Value(v)) => Some(v),
                                _ => None,
                            };
                            let op1 = match inst.get_operand(1) {
                                Some(Operand::Value(v)) => Some(v),
                                _ => None,
                            };
                            let is_nontrivial_const = |v: Option<BasicValueEnum<'_>>| -> bool {
                                if let Some(BasicValueEnum::IntValue(iv)) = v {
                                    if let Some(raw) = iv.get_zero_extended_constant() {
                                        let bw = iv.get_type().get_bit_width();
                                        if bw == 32 || bw == 64 {
                                            let mask = if bw == 64 {
                                                u64::MAX
                                            } else {
                                                u64::from(u32::MAX)
                                            };
                                            let x = raw & mask;
                                            let neg = (!x).wrapping_add(1) & mask;
                                            return x > 255 && neg > 255;
                                        }
                                    }
                                }
                                false
                            };
                            let is_const = |v: Option<BasicValueEnum<'_>>| -> bool {
                                matches!(v, Some(BasicValueEnum::IntValue(iv)) if iv.is_const())
                            };
                            if is_nontrivial_const(op0)
                                || is_nontrivial_const(op1)
                                || (!is_const(op0) && !is_const(op1))
                            {
                                rich_cmps += 1;
                            }
                        }
                    }
                }
                InstructionOpcode::Call => {
                    calls += 1;
                }
                _ => {}
            }
        }
    }

    let min_insts = if function
        .get_string_attribute(AttributeLoc::Function, crate::annotations::FORCE_VM_ATTR)
        .is_some()
    {
        1
    } else {
        4
    };
    if bb_count == 0
        || bb_count > 32
        || !(min_insts..=max_insts).contains(&inst_count)
        || (ignore_inline_asm_barriers && raw_inst_count > max_insts * 2)
    {
        return 0;
    }
    switches * 40
        + switch_cases.min(16) * 10
        + rich_cmps.min(16) * 25
        + cond_branches.min(16) * 15
        + bb_count.min(32) * 8
        + calls.min(8) * 10
        + inst_count
}

fn collect_loop_hot_functions(module: &Module<'_>) -> Result<HashSet<LLVMValueRef>> {
    let fn_count = module.get_functions().count();
    if fn_count == 0 {
        return Ok(HashSet::new());
    }
    let mut buf = vec![std::ptr::null_mut(); fn_count];
    let mut written: usize = 0;
    let rc = unsafe {
        lyra_collect_loop_hot_functions(
            module.as_mut_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut written,
        )
    };
    ensure!(
        rc == 0 && written <= buf.len(),
        "loop-hot function analysis failed"
    );
    Ok(buf.into_iter().take(written).collect())
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn transform_with_options(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
    superinstructions: bool,
    handler_diversify: bool,
    keyed_bytecode: bool,
    handler_nonlinear: bool,
    opaque_dispatch: bool,
) -> Result<Stats> {
    transform_with_all_options(
        module,
        rng,
        counts,
        superinstructions,
        handler_diversify,
        keyed_bytecode,
        handler_nonlinear,
        opaque_dispatch,
        false,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn transform_with_all_options(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
    superinstructions: bool,
    handler_diversify: bool,
    keyed_bytecode: bool,
    handler_nonlinear: bool,
    opaque_dispatch: bool,
    skip_loops: bool,
) -> Result<Stats> {
    transform_with_budget(
        module,
        rng,
        counts,
        superinstructions,
        handler_diversify,
        keyed_bytecode,
        handler_nonlinear,
        opaque_dispatch,
        skip_loops,
        DEFAULT_MAX_FUNCTIONS,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn transform_with_budget(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
    superinstructions: bool,
    handler_diversify: bool,
    keyed_bytecode: bool,
    handler_nonlinear: bool,
    opaque_dispatch: bool,
    skip_loops: bool,
    max_functions: usize,
) -> Result<Stats> {
    transform_with_budget_and_forced(
        module,
        rng,
        counts,
        superinstructions,
        handler_diversify,
        keyed_bytecode,
        handler_nonlinear,
        opaque_dispatch,
        false,
        skip_loops,
        max_functions,
        &HashSet::new(),
        None,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn transform_with_budget_and_forced(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
    superinstructions: bool,
    handler_diversify: bool,
    keyed_bytecode: bool,
    handler_nonlinear: bool,
    opaque_dispatch: bool,
    threaded_dispatch: bool,
    skip_loops: bool,
    max_functions: usize,
    forced_vm: &HashSet<LLVMValueRef>,
    outcomes: Option<&mut HashMap<LLVMValueRef, Option<&'static str>>>,
) -> Result<Stats> {
    transform_with_budget_forced_and_outline(
        module,
        rng,
        counts,
        superinstructions,
        handler_diversify,
        keyed_bytecode,
        handler_nonlinear,
        opaque_dispatch,
        threaded_dispatch,
        skip_loops,
        false,
        max_functions,
        forced_vm,
        outcomes,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn transform_with_budget_forced_and_outline(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
    superinstructions: bool,
    handler_diversify: bool,
    keyed_bytecode: bool,
    handler_nonlinear: bool,
    opaque_dispatch: bool,
    threaded_dispatch: bool,
    skip_loops: bool,
    outline_loops: bool,
    max_functions: usize,
    forced_vm: &HashSet<LLVMValueRef>,
    outcomes: Option<&mut HashMap<LLVMValueRef, Option<&'static str>>>,
) -> Result<Stats> {
    transform_with_config(
        module,
        rng,
        counts,
        VmConfig {
            superinstructions,
            handler_diversify,
            keyed_bytecode,
            handler_nonlinear,
            opaque_dispatch,
            threaded_dispatch,
            skip_loops,
            outline_loops,
            shared_engine: false,
            inline_callees: false,
            outline_islands: false,
            stack_bytecode: false,
            max_functions,
        },
        forced_vm,
        outcomes,
    )
}

fn transform_with_config(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
    config: VmConfig,
    forced_vm: &HashSet<LLVMValueRef>,
    mut outcomes: Option<&mut HashMap<LLVMValueRef, Option<&'static str>>>,
) -> Result<Stats> {
    let VmConfig {
        superinstructions,
        handler_diversify,
        keyed_bytecode,
        handler_nonlinear,
        opaque_dispatch,
        threaded_dispatch,
        skip_loops,
        outline_loops,
        shared_engine,
        inline_callees,
        outline_islands,
        stack_bytecode,
        max_functions,
    } = config;
    let effective_inline = inline_callees || shared_engine;
    let effective_outline_islands = outline_islands || shared_engine;
    let mut total = Stats::default();
    let _force_guard = crate::annotations::ForceVmGuard::apply(module, forced_vm);
    let ctor_dtor_fns = collect_ctor_dtor_functions(module);
    if outline_loops {
        const MAX_MODULE_OUTLINED_LOOPS: u64 = 8;
        const MAX_FN_OUTLINED_LOOPS: u32 = 2;
        let orig_fns: Vec<FunctionValue<'_>> = module
            .get_functions()
            .filter(|f| f.count_basic_blocks() > 0)
            .collect();
        for f in orig_fns {
            if total.outlined_hot_loops >= MAX_MODULE_OUTLINED_LOOPS {
                break;
            }
            if is_excluded_internal_helper(&f, &ctor_dtor_fns) {
                continue;
            }
            let remaining = (MAX_MODULE_OUTLINED_LOOPS - total.outlined_hot_loops)
                .min(u64::from(MAX_FN_OUTLINED_LOOPS)) as u32;
            let mut outlined: u32 = 0;
            let rc = unsafe {
                lyra_outline_hot_loops_for_vm(f.as_value_ref(), remaining, &mut outlined)
            };
            ensure!(rc == 0, "VM hot-loop outlining bridge failed");
            total.outlined_hot_loops += u64::from(outlined);
        }
    }
    if effective_outline_islands {
        const MAX_MODULE_OUTLINED_ISLANDS: u64 = 16;
        const MAX_FN_OUTLINED_ISLANDS: u32 = 4;
        let orig_fns: Vec<FunctionValue<'_>> = module
            .get_functions()
            .filter(|f| f.count_basic_blocks() > 0)
            .collect();
        for f in orig_fns {
            if total.outlined_native_islands >= MAX_MODULE_OUTLINED_ISLANDS {
                break;
            }
            if is_excluded_internal_helper(&f, &ctor_dtor_fns) {
                continue;
            }
            let remaining = (MAX_MODULE_OUTLINED_ISLANDS - total.outlined_native_islands)
                .min(u64::from(MAX_FN_OUTLINED_ISLANDS)) as u32;
            let mut outlined: u32 = 0;
            let rc = unsafe {
                lyra_outline_vm_native_islands(
                    f.as_value_ref(),
                    rng.random(),
                    u32::from(opaque_dispatch),
                    remaining,
                    &mut outlined,
                )
            };
            ensure!(rc == 0, "VM native-island outlining bridge failed");
            total.outlined_native_islands += u64::from(outlined);
        }
    }
    let loop_hot_fns = if skip_loops {
        collect_loop_hot_functions(module)?
    } else {
        HashSet::new()
    };
    // Prioritize eligible defined functions: explicitly forced-VM functions
    // always run ahead of auto-selected candidates, then by deterministic
    // structural complexity (breaking ties by original module order) before
    // applying the bounded per-module cap. Excluded functions are recorded
    // first so exclusion statistics stay independent of priority ordering.
    let mut candidates: Vec<(bool, u64, usize, FunctionValue<'_>)> = Vec::new();
    for (orig_idx, function) in module.get_functions().enumerate() {
        if function.count_basic_blocks() == 0 {
            continue;
        }
        let fn_ref = function.as_value_ref();
        if let Some(counts) = counts.as_deref_mut() {
            counts.considered += 1;
        }
        let skip_fn = if opaque_dispatch {
            util::should_skip_function_allowing_eh(&function)
        } else {
            util::should_skip_function(&function)
        };
        if skip_fn || is_excluded_internal_helper(&function, &ctor_dtor_fns) {
            if let Some(counts) = counts.as_deref_mut() {
                counts.skip("function_exclusion", 1);
            }
            if let Some(out) = outcomes.as_deref_mut() {
                out.insert(fn_ref, Some("function_exclusion"));
            }
            continue;
        }
        if skip_loops && loop_hot_fns.contains(&fn_ref) {
            total.skipped_loop_functions += 1;
            if let Some(counts) = counts.as_deref_mut() {
                counts.skip("loop_function", 1);
            }
            if let Some(out) = outcomes.as_deref_mut() {
                out.insert(fn_ref, Some("loop_function"));
            }
            continue;
        }
        let max_insts = if opaque_dispatch { 512 } else { 128 };
        let is_forced = forced_vm.contains(&fn_ref);
        let score = function_priority_score(&function, max_insts);
        candidates.push((is_forced, score, orig_idx, function));
    }
    if opaque_dispatch || !forced_vm.is_empty() {
        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| {
                    if opaque_dispatch {
                        b.1.cmp(&a.1)
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .then_with(|| a.2.cmp(&b.2))
        });
    }

    let existing_vm = count_virtualized_functions(module);
    let max_blocks = if opaque_dispatch { 64usize } else { 32usize };
    let max_insts = if opaque_dispatch { 512usize } else { 128usize };

    // Upgrade 1: When `--vm-shared-engine` is enabled, merge connected clusters
    // of eligible candidates into shared multi-function interpreter engines
    // (1..=2 engines per module, gracefully halving cluster size if a full
    // 16-function cluster hits any engine budget) with VM-internal masked
    // VCall/VRet, threaded live state, deleted internal VM callees, and thin
    // non-inlined entry stubs before falling back to standalone virtualization.
    // Snapshot real source hot-loop callees before VM engine #1 converts
    // acyclic callers into synthetic `vm.dispatch` interpreter loops so
    // VM engine #2 never loses RSA-512 point functions when called from VM #1.
    let _scoped_hot_guard = crate::obfuscator::advanced_mba::ScopedHotLoopCalleeGuard::mark(module);
    let mut shared_handled: HashSet<LLVMValueRef> = HashSet::new();
    if shared_engine && candidates.len() >= 2 && existing_vm < max_functions {
        for _eng_round in 0..2 {
            let remaining_budget = max_functions.saturating_sub(existing_vm + total.functions);
            if remaining_budget < 2 {
                break;
            }
            let mut cand_refs: Vec<LLVMValueRef> = candidates
                .iter()
                .map(|(_, _, _, f)| f.as_value_ref())
                .filter(|r| !shared_handled.contains(r))
                .collect();
            if cand_refs.len() < 2 {
                break;
            }
            let mut try_cap = remaining_budget
                .min(cand_refs.len())
                .min(MAX_SHARED_ENGINE_FUNCTIONS) as u32;
            let mut built = false;
            while try_cap >= 2 {
                let mut eng_stats = VirtualizationStats::default();
                let mut sh_stats = SharedEngineStats::default();
                let mut merged_stubs = vec![std::ptr::null_mut(); cand_refs.len()];
                let mut merged_count: usize = 0;
                let rc = unsafe {
                    lyra_virtualize_shared_cluster(
                        module.as_mut_ptr(),
                        cand_refs.as_mut_ptr(),
                        cand_refs.len(),
                        rng.random(),
                        u32::from(superinstructions),
                        u32::from(handler_diversify),
                        u32::from(keyed_bytecode),
                        u32::from(handler_nonlinear),
                        u32::from(opaque_dispatch),
                        u32::from(threaded_dispatch),
                        u32::from(stack_bytecode),
                        try_cap,
                        &mut eng_stats,
                        &mut sh_stats,
                        merged_stubs.as_mut_ptr(),
                        &mut merged_count,
                    )
                };
                ensure!(rc >= 0, "shared VM cluster virtualization bridge failed");
                if rc == 1 && sh_stats.shared_engines > 0 {
                    let live_set: HashSet<LLVMValueRef> =
                        module.get_functions().map(|f| f.as_value_ref()).collect();
                    for &r in &merged_stubs[..merged_count] {
                        shared_handled.insert(r);
                        if let Some(out) = outcomes.as_deref_mut() {
                            out.insert(r, None);
                        }
                    }
                    for &r in &cand_refs {
                        if !live_set.contains(&r) {
                            shared_handled.insert(r);
                            if let Some(out) = outcomes.as_deref_mut() {
                                out.insert(r, None);
                            }
                        }
                    }
                    total.functions += sh_stats.shared_engine_functions as usize;
                    total.bytecode_records += eng_stats.bytecode_records;
                    total.register_slots += eng_stats.register_slots;
                    total.handlers += eng_stats.handlers;
                    total.instructions_added += eng_stats.instructions_added;
                    total.switches += eng_stats.switches;
                    total.switch_cases += eng_stats.switch_cases;
                    total.superinstructions += eng_stats.superinstructions;
                    total.superinstruction_handlers += eng_stats.superinstruction_handlers;
                    total.unfused_bytecode_records += eng_stats.unfused_bytecode_records;
                    total.bswap_calls += eng_stats.bswap_calls;
                    total.bitreverse_calls += eng_stats.bitreverse_calls;
                    total.ctpop_calls += eng_stats.ctpop_calls;
                    total.diversified_handlers += eng_stats.diversified_handlers;
                    total.diversified_variants += eng_stats.diversified_variants;
                    total.diversified_sites += eng_stats.diversified_sites;
                    total.funnel_shift_calls += eng_stats.funnel_shift_calls;
                    total.minmax_calls += eng_stats.minmax_calls;
                    total.abs_calls += eng_stats.abs_calls;
                    total.bit_scan_calls += eng_stats.bit_scan_calls;
                    total.sat_arith_calls += eng_stats.sat_arith_calls;
                    total.keyed_bytecode_words += eng_stats.keyed_bytecode_words;
                    total.blinded_vm_constants += eng_stats.blinded_vm_constants;
                    total.nonlinear_diversified_handlers +=
                        eng_stats.nonlinear_diversified_handlers;
                    total.opaque_dispatch_functions += eng_stats.opaque_dispatch_functions;
                    total.threaded_dispatch_sites += eng_stats.threaded_dispatch_sites;
                    total.dark_bound_branches += eng_stats.dark_bound_branches;
                    total.table_reencode_sites += eng_stats.table_reencode_sites;
                    total.shared_engines += sh_stats.shared_engines;
                    total.shared_engine_functions += sh_stats.shared_engine_functions;
                    total.vcall_sites += sh_stats.vcall_sites;
                    total.deleted_internal_vm_callees += sh_stats.deleted_internal_vm_callees;
                    total.inlined_vm_callees += eng_stats.inlined_vm_callees;
                    total.predicated_superdag_merges += eng_stats.predicated_superdag_merges;
                    total.rel_handler_tables += eng_stats.rel_handler_tables;
                    total.decoy_records += eng_stats.decoy_records;
                    total.decoy_handlers += eng_stats.decoy_handlers;
                    total.stack_bytecode_functions += eng_stats.stack_bytecode_functions;
                    total.masked_table_loads += eng_stats.masked_table_loads;
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.eligible += sh_stats.shared_engine_functions as usize;
                        counts.transformed += sh_stats.shared_engine_functions as usize;
                    }
                    built = true;
                    break;
                }
                if try_cap <= 2 {
                    break;
                }
                try_cap = (try_cap / 2).max(2);
            }
            if !built {
                break;
            }
        }
    }

    for (is_forced, _, _, function) in candidates {
        let fn_ref = function.as_value_ref();
        if shared_handled.contains(&fn_ref) {
            continue;
        }
        let skip = if existing_vm + total.functions >= max_functions {
            let bbs = function.count_basic_blocks() as usize;
            let raw_insts: usize = function
                .get_basic_block_iter()
                .map(|bb| bb.get_instructions().count())
                .sum();
            let min_insts = if is_forced { 1usize } else { 4usize };
            if bbs > max_blocks {
                Some("block_budget")
            } else if raw_insts < min_insts
                || raw_insts
                    > if opaque_dispatch {
                        max_insts * 2
                    } else {
                        max_insts
                    }
            {
                Some("instruction_budget")
            } else {
                Some("module_budget")
            }
        } else {
            let mut stats = VirtualizationStats::default();
            let status = unsafe {
                lyra_virtualize_function(
                    function.as_value_ref(),
                    rng.random(),
                    u32::from(superinstructions),
                    u32::from(handler_diversify),
                    u32::from(keyed_bytecode),
                    u32::from(handler_nonlinear),
                    u32::from(opaque_dispatch),
                    u32::from(threaded_dispatch),
                    u32::from(effective_inline),
                    u32::from(stack_bytecode),
                    max_functions as u32,
                    &mut stats,
                )
            };
            ensure!(
                status == 0 || status == 1,
                "virtualize failed in {}",
                function.get_name().to_string_lossy()
            );
            if status == 0 {
                ensure!(
                    (1..=REASONS.len() as u64).contains(&stats.reason),
                    "invalid virtualize skip reason"
                );
                Some(REASONS[stats.reason as usize - 1])
            } else {
                let max_superinstructions = if !superinstructions {
                    0
                } else if opaque_dispatch {
                    160
                } else {
                    16
                };
                let max_superinstruction_handlers = if !superinstructions {
                    0
                } else if opaque_dispatch {
                    64
                } else {
                    8
                };
                let max_diversified_handlers = if !handler_diversify {
                    0
                } else if opaque_dispatch {
                    36
                } else {
                    8
                };
                let intrinsic_record_bound = if opaque_dispatch {
                    stats.unfused_bytecode_records
                } else {
                    stats.bytecode_records
                };
                let max_added_instructions = if threaded_dispatch {
                    MAX_ADDED_INSTRUCTIONS_THREADED
                } else if opaque_dispatch {
                    MAX_ADDED_INSTRUCTIONS_OPAQUE
                } else {
                    MAX_ADDED_INSTRUCTIONS
                };
                ensure!(
                    stats.reason == 0
                        && (1..=MAX_RECORDS).contains(&stats.bytecode_records)
                        && stats.register_slots <= MAX_REGISTERS
                        && (1..=stats.bytecode_records).contains(&stats.handlers)
                        && stats.instructions_added <= max_added_instructions
                        && stats.switches <= 32
                        && stats.switch_cases <= 16 * stats.switches
                        && stats.superinstructions <= max_superinstructions
                        && stats.superinstruction_handlers <= max_superinstruction_handlers
                        && stats.superinstruction_handlers <= stats.superinstructions
                        && (stats.superinstructions == 0) == (stats.superinstruction_handlers == 0)
                        && if opaque_dispatch {
                            stats.unfused_bytecode_records
                                >= stats.bytecode_records + stats.superinstructions
                                && stats.unfused_bytecode_records
                                    <= stats.bytecode_records + stats.superinstructions * 26
                        } else {
                            stats.unfused_bytecode_records
                                == stats.bytecode_records + stats.superinstructions
                        }
                        && stats.bswap_calls <= intrinsic_record_bound
                        && stats.bitreverse_calls <= intrinsic_record_bound
                        && stats.ctpop_calls <= intrinsic_record_bound
                        && stats.funnel_shift_calls <= intrinsic_record_bound
                        && stats.minmax_calls <= intrinsic_record_bound
                        && stats.abs_calls <= intrinsic_record_bound
                        && stats.bit_scan_calls <= intrinsic_record_bound
                        && stats.sat_arith_calls <= intrinsic_record_bound
                        && stats.bswap_calls
                            + stats.bitreverse_calls
                            + stats.ctpop_calls
                            + stats.funnel_shift_calls
                            + stats.minmax_calls
                            + stats.abs_calls
                            + stats.bit_scan_calls
                            + stats.sat_arith_calls
                            <= intrinsic_record_bound
                        && stats.diversified_handlers <= max_diversified_handlers
                        && stats.diversified_handlers <= stats.handlers
                        && if threaded_dispatch {
                            stats.diversified_variants * 3 <= stats.diversified_handlers * 2
                        } else {
                            stats.diversified_variants * 2 <= stats.diversified_handlers
                        }
                        && stats.diversified_sites <= stats.bytecode_records
                        && (stats.diversified_handlers == 0) == (stats.diversified_sites == 0)
                        && stats.keyed_bytecode_words
                            == if keyed_bytecode {
                                stats.bytecode_records * 16
                            } else {
                                0
                            }
                        && stats.blinded_vm_constants
                            <= if keyed_bytecode {
                                if opaque_dispatch {
                                    stats.register_slots
                                        + stats.unfused_bytecode_records
                                        + stats.switch_cases
                                } else {
                                    stats.register_slots
                                }
                            } else {
                                0
                            }
                        && stats.nonlinear_diversified_handlers
                            <= if handler_nonlinear {
                                stats.diversified_handlers * 2
                            } else {
                                0
                            }
                        && stats.opaque_dispatch_functions == u64::from(opaque_dispatch),
                    "virtualize bridge exceeded its bounds: {stats:?}"
                );
                total.functions += 1;
                total.bytecode_records += stats.bytecode_records;
                total.register_slots += stats.register_slots;
                total.handlers += stats.handlers;
                total.instructions_added += stats.instructions_added;
                total.switches += stats.switches;
                total.switch_cases += stats.switch_cases;
                total.superinstructions += stats.superinstructions;
                total.superinstruction_handlers += stats.superinstruction_handlers;
                total.unfused_bytecode_records += stats.unfused_bytecode_records;
                total.bswap_calls += stats.bswap_calls;
                total.bitreverse_calls += stats.bitreverse_calls;
                total.ctpop_calls += stats.ctpop_calls;
                total.diversified_handlers += stats.diversified_handlers;
                total.diversified_variants += stats.diversified_variants;
                total.diversified_sites += stats.diversified_sites;
                total.funnel_shift_calls += stats.funnel_shift_calls;
                total.minmax_calls += stats.minmax_calls;
                total.abs_calls += stats.abs_calls;
                total.bit_scan_calls += stats.bit_scan_calls;
                total.sat_arith_calls += stats.sat_arith_calls;
                total.keyed_bytecode_words += stats.keyed_bytecode_words;
                total.blinded_vm_constants += stats.blinded_vm_constants;
                total.nonlinear_diversified_handlers += stats.nonlinear_diversified_handlers;
                total.opaque_dispatch_functions += stats.opaque_dispatch_functions;
                total.threaded_dispatch_sites += stats.threaded_dispatch_sites;
                total.dark_bound_branches += stats.dark_bound_branches;
                total.table_reencode_sites += stats.table_reencode_sites;
                total.inlined_vm_callees += stats.inlined_vm_callees;
                total.predicated_superdag_merges += stats.predicated_superdag_merges;
                total.rel_handler_tables += stats.rel_handler_tables;
                total.decoy_records += stats.decoy_records;
                total.decoy_handlers += stats.decoy_handlers;
                total.stack_bytecode_functions += stats.stack_bytecode_functions;
                total.masked_table_loads += stats.masked_table_loads;
                if let Some(counts) = counts.as_deref_mut() {
                    counts.eligible += 1;
                    counts.transformed += 1;
                }
                None
            }
        };
        if let Some(out) = outcomes.as_deref_mut() {
            out.insert(fn_ref, skip);
        }
        if let (Some(reason), Some(counts)) = (skip, counts.as_deref_mut()) {
            counts.skip(reason, 1);
        }
    }
    drop(_force_guard);
    // Upgrade 2B: Caller-entangled CtxKey boundary protection for local VM
    // functions and shared-engine entry stubs when `--vm-shared-engine` is on.
    if shared_engine && total.functions > 0 {
        let mut ent_fns: u32 = 0;
        let mut ent_calls: u32 = 0;
        let rc = unsafe {
            lyra_entangle_vm_caller_boundaries(
                module.as_mut_ptr(),
                rng.random(),
                &mut ent_fns,
                &mut ent_calls,
            )
        };
        ensure!(rc == 0, "VM caller-entangled CtxKey bridge failed");
        total.ctx_entangled_functions += u64::from(ent_fns);
        total.ctx_entangled_calls += u64::from(ent_calls);
    }
    module
        .verify()
        .map_err(|error| anyhow::anyhow!("virtualize verification failed: {error}"))?;
    Ok(total)
}

/// Module-level caller-entangled `CtxKey` boundary pass invoked after
/// annotation-layer `SelectionGuard`s have restored temporary `lyra.no_obfuscate`
/// markers on non-annotated callers. Idempotent via `lyra.vm.ctx_entangled`.
pub(crate) fn entangle_caller_boundaries<'ctx>(module: &mut Module<'ctx>) -> Result<(u64, u64)> {
    let mut rng = seed::for_pass(
        "virtualization_ctx_key",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut ent_fns: u32 = 0;
    let mut ent_calls: u32 = 0;
    let rc = unsafe {
        lyra_entangle_vm_caller_boundaries(
            module.as_mut_ptr(),
            rng.random(),
            &mut ent_fns,
            &mut ent_calls,
        )
    };
    ensure!(rc == 0, "VM caller-entangled CtxKey bridge failed");
    if ent_fns > 0 {
        module.verify().map_err(|error| {
            anyhow::anyhow!("VM CtxKey entanglement verification failed: {error}")
        })?;
        tracing::info!(
            target: "lyra::pass",
            functions = ent_fns,
            calls = ent_calls,
            "virtualize: entangled {} VM caller boundary function(s)",
            ent_fns
        );
    }
    Ok((u64::from(ent_fns), u64::from(ent_calls)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::attributes::AttributeLoc;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::values::{AnyValue, InstructionOpcode};
    use inkwell::OptimizationLevel;
    use rand::{rngs::StdRng, SeedableRng};

    const FIXTURE: &str = include_str!("../../tests/vm_virtualization.ir");
    const VM_FUNCTIONS: [&str; 4] = ["vm_cycle", "vm_memory", "vm_width", "vm_calls"];

    fn transform(
        module: &mut Module<'_>,
        rng: &mut impl RngExt,
        counts: Option<&mut Counts>,
        superinstructions: bool,
    ) -> Result<Stats> {
        transform_with(module, rng, counts, superinstructions, false)
    }

    fn bridge_external_decl_for_jit<'ctx>(
        context: &'ctx Context,
        module: &Module<'ctx>,
        name: &str,
    ) -> inkwell::values::FunctionValue<'ctx> {
        // LLVM 23's RuntimeDyldCOFFAArch64 generates 64-bit trampolines for
        // IMAGE_REL_ARM64_BRANCH26 (`bl`) to external symbols, but silently
        // truncates IMAGE_REL_ARM64_PAGEBASE_REL21 (`adrp`) to 21 bits when an
        // external host symbol lives >4 GiB from MCJIT's `.text` page. Giving
        // the already-transformed module's declaration a local `noinline`
        // forwarding body keeps VM `store ptr @name` in-section while routing
        // the cross-4GiB call through `bl @<name>.jit_host`.
        let orig = module.get_function(name).unwrap();
        let host_name = format!("{name}.jit_host");
        let host = module
            .get_function(&host_name)
            .unwrap_or_else(|| module.add_function(&host_name, orig.get_type(), None));
        if orig.count_basic_blocks() == 0 {
            orig.set_linkage(inkwell::module::Linkage::Internal);
            let noinline = context.create_enum_attribute(
                inkwell::attributes::Attribute::get_named_enum_kind_id("noinline"),
                0,
            );
            orig.add_attribute(AttributeLoc::Function, noinline);
            let bb = context.append_basic_block(orig, "entry");
            let builder = context.create_builder();
            builder.position_at_end(bb);
            let args: Vec<inkwell::values::BasicMetadataValueEnum<'ctx>> =
                orig.get_param_iter().map(Into::into).collect();
            let call = builder.build_call(host, &args, "").unwrap();
            match call.try_as_basic_value().basic() {
                Some(ret_val) => {
                    builder.build_return(Some(&ret_val)).unwrap();
                }
                None => {
                    builder.build_return(None).unwrap();
                }
            }
            assert!(module.verify().is_ok());
        }
        host
    }

    fn jit_with_external_function<'ctx>(
        context: &'ctx Context,
        module: &Module<'ctx>,
        opt: OptimizationLevel,
        name: &str,
        addr: usize,
    ) -> inkwell::execution_engine::ExecutionEngine<'ctx> {
        let mapped = if cfg!(all(windows, target_arch = "aarch64")) {
            bridge_external_decl_for_jit(context, module, name)
        } else {
            module.get_function(name).unwrap()
        };
        let engine = module.create_jit_execution_engine(opt).unwrap();
        engine.add_global_mapping(&mapped, addr);
        engine
    }

    #[test]
    fn native_switch_source_widths_and_sparse_high_bits() {
        for width in [1, 7, 8, 16, 31, 32, 33, 63, 64] {
            let mask = u64::MAX >> (64 - width);
            let high = 1u64 << (width - 1);
            let mut cases = vec![0, high, mask, high - 1];
            if width >= 8 {
                cases.extend((1..=12).map(|i| (i * 17) & mask));
            }
            cases.sort_unstable();
            cases.dedup();
            assert!(cases.len() <= 16);
            let entries: String = cases
                .iter()
                .enumerate()
                .map(|(i, value)| format!("i{width} {value}, label %case{i}\n"))
                .collect();
            let destinations: String = cases
                .iter()
                .enumerate()
                .map(|(i, _)| format!("case{i}:\nret i32 {}\n", 100 + i))
                .collect();
            let selector = if width == 64 {
                "%selector = add i64 %x, 0".to_owned()
            } else {
                format!("%selector = trunc i64 %x to i{width}")
            };
            let ir = format!(
                "define i32 @candidate(i64 %x) {{\nentry:\n{selector}\n\
                 switch i{width} %selector, label %default [ {entries} ]\n\
                 default:\nret i32 -7\n{destinations}}}\n"
            );
            for seed in [0, 1, 42] {
                let context = Context::create();
                let mut module = parse(&context, &ir);
                util::set_native_test_target(&module);
                let stats =
                    transform(&mut module, &mut StdRng::seed_from_u64(seed), None, false).unwrap();
                assert_eq!(stats.functions, 1);
                assert_eq!(
                    (stats.switches, stats.switch_cases),
                    (1, cases.len() as u64)
                );
                // One selector operation, one typed comparison/transition and
                // one return handler, regardless of source blocks or cases.
                assert_eq!(stats.handlers, 3);
                assert_eq!(opcode_count(&module, InstructionOpcode::Switch), 1);
                let engine = module
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    let call = engine
                        .get_function::<unsafe extern "C" fn(u64) -> i32>("candidate")
                        .unwrap();
                    for value in
                        cases
                            .iter()
                            .copied()
                            .chain([1, 2, 42, high + 1, u64::MAX, i64::MAX as u64])
                    {
                        let expected = cases
                            .iter()
                            .position(|case| *case == value & mask)
                            .map_or(-7, |i| 100 + i as i32);
                        assert_eq!(call.call(value), expected, "i{width}, {value}, seed {seed}");
                    }
                }
            }
        }
    }

    #[test]
    fn native_switch_empty_constant_duplicate_and_self_loop_phis() {
        let ir = r#"
            define i32 @empty(i32 %x) {
            entry:
                %a = add i32 %x, 7
                switch i32 123, label %exit []
            exit:
                %b = xor i32 %a, 3
                ret i32 %b
            }
            define i32 @constant() {
            entry:
                switch i64 -9223372036854775808, label %miss [
                    i64 -1, label %miss
                    i64 -9223372036854775808, label %hit
                ]
            hit:
                ret i32 51
            miss:
                %unused = add i32 7, 8
                ret i32 %unused
            }
            define ptr @duplicate(i32 %x, ptr %left, ptr %right) {
            entry:
                %test = icmp slt i32 %x, 0
                %selected = select i1 %test, ptr %left, ptr %right
                switch i32 %x, label %join [
                    i32 0, label %join
                    i32 -1, label %join
                ]
            join:
                %p = phi ptr [ %selected, %entry ], [ %selected, %entry ], [ %selected, %entry ]
                ret ptr %p
            }
            define i32 @loop(i32 %n, ptr %left, ptr %right) {
            entry:
                br label %cycle
            cycle:
                %remaining = phi i32 [ %n, %entry ], [ %next, %cycle ], [ %next, %cycle ]
                %a = phi i32 [ 3, %entry ], [ %b, %cycle ], [ %b, %cycle ]
                %b = phi i32 [ 7, %entry ], [ %a, %cycle ], [ %a, %cycle ]
                %p = phi ptr [ %left, %entry ], [ %q, %cycle ], [ %q, %cycle ]
                %q = phi ptr [ %right, %entry ], [ %p, %cycle ], [ %p, %cycle ]
                %next = sub i32 %remaining, 1
                switch i32 %remaining, label %cycle [
                    i32 0, label %exit
                    i32 2, label %cycle
                ]
            exit:
                %value = load i32, ptr %p
                %tens = mul i32 %a, 10
                %digits = add i32 %tens, %b
                %result = add i32 %digits, %value
                ret i32 %result
            }
        "#;
        for (seed, superinstructions) in modes() {
            let context = Context::create();
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let stats = transform(
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                None,
                superinstructions,
            )
            .unwrap();
            assert_eq!(stats.functions, 4);
            assert_eq!((stats.switches, stats.switch_cases), (4, 6));
            assert_eq!(opcode_count(&module, InstructionOpcode::PtrToInt), 0);
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                let empty = engine
                    .get_function::<unsafe extern "C" fn(i32) -> i32>("empty")
                    .unwrap();
                for x in [i32::MIN, -7, 0, 1, i32::MAX] {
                    assert_eq!(empty.call(x), x.wrapping_add(7) ^ 3);
                }
                let constant = engine
                    .get_function::<unsafe extern "C" fn() -> i32>("constant")
                    .unwrap();
                assert_eq!(constant.call(), 51);
                type Duplicate = unsafe extern "C" fn(i32, *const i32, *const i32) -> *const i32;
                let duplicate = engine.get_function::<Duplicate>("duplicate").unwrap();
                let (left, right) = (100, 200);
                for x in [i32::MIN, -2, -1, 0, 1, i32::MAX] {
                    assert_eq!(
                        duplicate.call(x, &left, &right),
                        if x < 0 {
                            &left as *const i32
                        } else {
                            &right as *const i32
                        }
                    );
                }
                type Loop = unsafe extern "C" fn(i32, *const i32, *const i32) -> i32;
                let cycle = engine.get_function::<Loop>("loop").unwrap();
                for n in [0, 1, 2, 3, 8, 17] {
                    assert_eq!(
                        cycle.call(n, &left, &right),
                        if n % 2 == 0 { 137 } else { 273 }
                    );
                }
            }
        }
    }

    #[test]
    fn native_switch_selector_effects_once_and_unreached_hazards() {
        unsafe extern "C" fn selector(counter: *mut i32, source: *mut i32) -> i32 {
            unsafe {
                *counter += 1;
                let value = std::ptr::read_volatile(source);
                std::ptr::write_volatile(source, value.wrapping_add(1));
                value
            }
        }
        let ir = r#"
            declare i32 @selector(ptr, ptr)
            define i32 @candidate(ptr %counter, ptr %source, ptr %hazard) {
            entry:
                %loaded = load volatile i32, ptr %source
                %called = call i32 @selector(ptr %counter, ptr %source)
                switch i32 %loaded, label %safe [
                    i32 0, label %safe
                    i32 17, label %safe
                    i32 99, label %danger
                ]
            safe:
                switch i32 %called, label %other [
                    i32 0, label %zero
                    i32 17, label %seventeen
                ]
            zero:
                ret i32 11
            seventeen:
                ret i32 23
            other:
                ret i32 37
            danger:
                %value = load i32, ptr %hazard
                %quotient = sdiv i32 %value, %called
                ret i32 %quotient
            }
        "#;
        for (seed, superinstructions) in modes() {
            let context = Context::create();
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let stats = transform(
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                None,
                superinstructions,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            assert_eq!((stats.switches, stats.switch_cases), (2, 5));
            let engine = jit_with_external_function(
                &context,
                &module,
                OptimizationLevel::Aggressive,
                "selector",
                selector as *const () as usize,
            );
            unsafe {
                type Call = unsafe extern "C" fn(*mut i32, *mut i32, *const i32) -> i32;
                let call = engine.get_function::<Call>("candidate").unwrap();
                for (x, expected) in [(0, 11), (17, 23), (98, 37), (-1, 37), (i32::MAX, 37)] {
                    let mut counter = 0;
                    let mut source = x;
                    assert_eq!(
                        call.call(&mut counter, &mut source, std::ptr::null()),
                        expected
                    );
                    assert_eq!(counter, 1);
                    assert_eq!(source, x.wrapping_add(1));
                }
                let mut counter = 0;
                let mut source = 99;
                assert_eq!(call.call(&mut counter, &mut source, &297), 3);
                assert_eq!((counter, source), (1, 100));
            }
        }
    }

    fn switch_chain(operations: usize) -> String {
        let blocks: String = (0..31)
            .map(|i| {
                let next = i + 1;
                let cases: String = (0..16)
                    .map(|case| format!("i32 {case}, label %b{next}\n"))
                    .collect();
                format!("b{i}:\nswitch i32 %x, label %b{next} [ {cases} ]\n")
            })
            .collect();
        let mut tail = String::new();
        let mut previous = "%x".to_owned();
        for i in 0..operations {
            tail.push_str(&format!("%v{i} = add i32 {previous}, 1\n"));
            previous = format!("%v{i}");
        }
        format!("define i32 @candidate(i32 %x) {{\n{blocks}b31:\n{tail}ret i32 {previous}\n}}\n")
    }

    #[test]
    fn switch_record_limit_and_shared_handlers_across_sites() {
        let context = Context::create();
        let mut module = parse(&context, &switch_chain(15));
        util::set_native_test_target(&module);
        let stats = transform(&mut module, &mut StdRng::seed_from_u64(42), None, false).unwrap();
        assert_eq!(stats.functions, 1);
        assert_eq!(stats.bytecode_records, MAX_RECORDS);
        assert_eq!((stats.switches, stats.switch_cases), (31, 496));
        assert_eq!(stats.handlers, 3);
        // Case immediates are not register constants: x, 15 results and 1.
        assert_eq!(stats.register_slots, 17);
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let call = engine
                .get_function::<unsafe extern "C" fn(i32) -> i32>("candidate")
                .unwrap();
            for x in [i32::MIN, -1, 0, 7, 15, 16, i32::MAX] {
                assert_eq!(call.call(x), x.wrapping_add(15));
            }
        }
    }

    #[test]
    fn switch_rejections_are_transactional_and_do_not_report_success_counts() {
        let phis: String = (0..15)
            .map(|i| {
                let incoming = std::iter::repeat_n("[ %x, %entry ]", 17)
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("%p{i} = phi i32 {incoming}\n")
            })
            .collect();
        let edges: String = (0..16).map(|i| format!("i32 {i}, label %join\n")).collect();
        let edge_budget = format!(
            "define i32 @candidate(i32 %x) {{\nentry:\n\
             switch i32 %x, label %join [ {edges} ]\njoin:\n{phis}ret i32 %p0\n}}\n"
        );
        let invalid_selector = |ty: &str, value: &str| {
            format!(
                "define i32 @candidate() {{\nentry:\n\
                 %a = add i32 1, 2\nswitch {ty} {value}, label %default \
                 [ {ty} 0, label %zero ]\ndefault:\nret i32 %a\nzero:\nret i32 7\n}}\n"
            )
        };
        for (source, reason) in [
            (switch_chain(16), "bytecode_budget"),
            (edge_budget, "bytecode_budget"),
            (invalid_selector("i128", "0"), "unsupported_type"),
            (invalid_selector("i32", "undef"), "unsupported_instruction"),
            (invalid_selector("i32", "poison"), "unsupported_instruction"),
        ] {
            let context = Context::create();
            let mut module = parse(&context, &source);
            let before = module.print_to_string();
            let mut counts = Counts::default();
            let stats = transform(
                &mut module,
                &mut StdRng::seed_from_u64(42),
                Some(&mut counts),
                false,
            )
            .unwrap();
            assert_eq!(stats.functions, 0);
            assert_eq!((stats.switches, stats.switch_cases), (0, 0));
            assert_eq!(counts.skip_reasons.get(reason), Some(&1));
            assert_eq!(module.print_to_string(), before);
            let mut bridge = VirtualizationStats::default();
            assert_eq!(
                unsafe {
                    lyra_virtualize_function(
                        module.get_function("candidate").unwrap().as_value_ref(),
                        42,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        4,
                        &mut bridge,
                    )
                },
                0
            );
            assert_eq!((bridge.switches, bridge.switch_cases), (0, 0));
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn switch_seed_repeatability_module_cap_and_repeat_application() {
        let source: String = (0..6)
            .map(|i| {
                candidate(&format!("f{i}"), "", "").replace(
                    "ret i32 %c",
                    "switch i32 %c, label %out [ i32 0, label %out ]\nout:\nret i32 %c",
                )
            })
            .collect();
        for seed in [0, 1, 42] {
            let context = Context::create();
            let mut module = parse(&context, &source);
            let mut repeat = parse(&context, &source);
            let mut different = parse(&context, &source);
            let tail = [body(&module, "f4"), body(&module, "f5")];
            let mut counts = Counts::default();
            let stats = transform(
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                Some(&mut counts),
                false,
            )
            .unwrap();
            transform(&mut repeat, &mut StdRng::seed_from_u64(seed), None, false).unwrap();
            transform(
                &mut different,
                &mut StdRng::seed_from_u64(seed + 1),
                None,
                false,
            )
            .unwrap();
            assert_eq!(stats.functions, 4);
            assert_eq!((stats.switches, stats.switch_cases), (4, 4));
            assert_eq!(counts.skip_reasons.get("module_budget"), Some(&2));
            assert_eq!([body(&module, "f4"), body(&module, "f5")], tail);
            assert_eq!(module.print_to_string(), repeat.print_to_string());
            assert_ne!(globals(&module), globals(&different));
            let before = module.print_to_string();
            let repeated =
                transform(&mut module, &mut StdRng::seed_from_u64(seed), None, false).unwrap();
            assert_eq!(repeated.functions, 0);
            assert_eq!((repeated.switches, repeated.switch_cases), (0, 0));
            assert_eq!(module.print_to_string(), before);
        }
    }

    fn parse<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let mut bytes = ir.as_bytes().to_vec();
        bytes.push(0);
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                &bytes,
                "virtualization-test",
            ))
            .unwrap();
        module.verify().unwrap();
        module
    }

    fn opcode_count(module: &Module<'_>, opcode: InstructionOpcode) -> usize {
        module
            .get_functions()
            .flat_map(|function| function.get_basic_block_iter())
            .flat_map(|block| block.get_instructions())
            .filter(|instruction| instruction.get_opcode() == opcode)
            .count()
    }

    fn body(module: &Module<'_>, name: &str) -> String {
        module
            .get_function(name)
            .unwrap()
            .print_to_string()
            .to_string()
    }

    fn globals(module: &Module<'_>) -> Vec<String> {
        module
            .get_globals()
            .map(|global| global.print_to_string().to_string())
            .collect()
    }

    fn modes() -> impl Iterator<Item = (u64, bool)> {
        [0, 1, 42]
            .into_iter()
            .flat_map(|seed| [false, true].map(|enabled| (seed, enabled)))
    }

    fn bytecode_records(module: &Module<'_>) -> u64 {
        module
            .get_globals()
            .filter(|global| {
                global
                    .get_name()
                    .to_string_lossy()
                    .ends_with(".lyra.vm.bytecode")
            })
            .map(|global| u64::from(global.get_value_type().into_array_type().len()))
            .sum()
    }

    #[test]
    fn superinstructions_typed_forwarding_and_compare_branches_execute() {
        for width in [1, 7, 8, 16, 31, 32, 63, 64] {
            let mask = u64::MAX >> (64 - width);
            let input = if width == 64 { "%x" } else { "%narrow" };
            let narrow = if width == 64 {
                String::new()
            } else {
                format!("%narrow = trunc i64 %x to i{width}\n")
            };
            let result = if width == 64 {
                "ret i64 %d".to_owned()
            } else {
                format!("%wide = zext i{width} %d to i64\nret i64 %wide")
            };
            let k = 7 & mask;
            let m = 3 & mask;
            let ir = format!(
                "define i64 @candidate(i64 %x) {{\nentry:\n{narrow}\
                 %a = add i{width} {input}, 1\n%b = xor i{width} %a, {k}\n\
                 %c = mul i{width} %b, {m}\n%d = sub i{width} {k}, %c\n\
                 %test = icmp ult i{width} %d, {m}\n\
                 br i1 %test, label %yes, label %no\n\
                 yes:\nret i64 77\nno:\n{result}\n}}\n"
            );
            for seed in [0, 1, 42] {
                let context = Context::create();
                let plain = parse(&context, &ir);
                util::set_native_test_target(&plain);
                let mut ordinary = plain.clone();
                let mut fused = plain.clone();
                let old = transform(&mut ordinary, &mut StdRng::seed_from_u64(seed), None, false)
                    .unwrap();
                let new =
                    transform(&mut fused, &mut StdRng::seed_from_u64(seed), None, true).unwrap();
                assert_eq!(
                    (new.superinstructions, new.superinstruction_handlers),
                    (3, 3)
                );
                assert_eq!(old.superinstructions, 0);
                assert_eq!(old.superinstruction_handlers, 0);
                assert_eq!(old.unfused_bytecode_records, old.bytecode_records);
                assert_eq!(new.unfused_bytecode_records, old.bytecode_records);
                assert_eq!(old.register_slots - new.register_slots, 3);
                assert_eq!(bytecode_records(&ordinary) - bytecode_records(&fused), 3);
                for module in [&plain, &ordinary, &fused] {
                    let engine = module
                        .create_jit_execution_engine(OptimizationLevel::Aggressive)
                        .unwrap();
                    unsafe {
                        let call = engine
                            .get_function::<unsafe extern "C" fn(u64) -> u64>("candidate")
                            .unwrap();
                        for x in [0u64, 1, 2, 3, 7, 127, 128, u64::MAX, 1 << 63] {
                            let b = (x.wrapping_add(1) & mask) ^ k;
                            let d = k.wrapping_sub(b.wrapping_mul(m)) & mask;
                            let expected = if d < m { 77 } else { d };
                            assert_eq!(call.call(x), expected, "i{width}, seed {seed}, x={x}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn superinstructions_share_exact_shapes_and_respect_both_caps() {
        for distinct in [false, true] {
            let sites = if distinct { 11 } else { 20 };
            let mut operations = String::new();
            let mut previous = "%x".to_owned();
            for site in 0..sites {
                let metadata = if distinct {
                    format!(", !shape !{}", if site == 10 { 0 } else { site })
                } else {
                    String::new()
                };
                operations.push_str(&format!(
                    "%a{site} = add i64 {previous}, 1{metadata}\n\
                     %b{site} = xor i64 %a{site}, 7\n"
                ));
                previous = format!("%b{site}");
            }
            let metadata: String = if distinct {
                (0..10)
                    .map(|i| format!("!{i} = !{{!\"shape{i}\"}}\n"))
                    .collect()
            } else {
                String::new()
            };
            let ir = format!(
                "define i64 @candidate(i64 %x) {{\n{operations}ret i64 {previous}\n}}\n{metadata}"
            );
            for seed in [0, 1, 42] {
                let context = Context::create();
                let mut module = parse(&context, &ir);
                util::set_native_test_target(&module);
                let mut ordinary = module.clone();
                let old = transform(&mut ordinary, &mut StdRng::seed_from_u64(seed), None, false)
                    .unwrap();
                let new =
                    transform(&mut module, &mut StdRng::seed_from_u64(seed), None, true).unwrap();
                let (pairs, shapes) = if distinct { (9, 8) } else { (16, 1) };
                assert_eq!(
                    (new.superinstructions, new.superinstruction_handlers),
                    (pairs, shapes)
                );
                assert_eq!(old.register_slots - new.register_slots, pairs);
                assert_eq!(old.bytecode_records - new.bytecode_records, pairs);
                assert_eq!(
                    bytecode_records(&ordinary) - bytecode_records(&module),
                    pairs
                );
                assert_eq!(new.unfused_bytecode_records, 2 * sites + 1);
                let engine = module
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    let call = engine
                        .get_function::<unsafe extern "C" fn(u64) -> u64>("candidate")
                        .unwrap();
                    for x in [0u64, 1, 17, u64::MAX] {
                        let expected = (0..sites).fold(x, |value, _| value.wrapping_add(1) ^ 7);
                        assert_eq!(call.call(x), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn superinstructions_preserve_flags_and_distinguish_forwarding() {
        // All inputs exercised below satisfy the signed/unsigned overflow and
        // disjoint promises; flags on either half remain part of the shape.
        let variants = [
            ("add", "xor", false),
            ("add nsw", "xor", false),
            ("add nuw", "xor", false),
            ("add nuw nsw", "xor", false),
            ("add", "sub nsw", false),
            ("add", "sub nuw", true),
            ("and", "or disjoint", false),
            ("and", "or", false),
        ];
        for (producer, consumer, right) in variants {
            let (left, right_arg) = if right { ("12", "%a") } else { ("%a", "8") };
            let first_constant = if producer == "and" { 7 } else { 1 };
            let ir = format!(
                "define i64 @candidate(i64 %x) {{\n\
                 %a = {producer} i64 %x, {first_constant}\n\
                 %b = {consumer} i64 {left}, {right_arg}\n\
                 %c = xor i64 %b, 3\nret i64 %c\n}}\n"
            );
            for seed in [0, 1, 42] {
                let context = Context::create();
                let plain = parse(&context, &ir);
                util::set_native_test_target(&plain);
                let mut module = plain.clone();
                let stats =
                    transform(&mut module, &mut StdRng::seed_from_u64(seed), None, true).unwrap();
                assert_eq!(
                    (stats.superinstructions, stats.superinstruction_handlers),
                    (1, 1)
                );
                let expected_ir = body(&module, "candidate");
                assert!(expected_ir.contains(&format!("{producer} i64")));
                assert!(expected_ir.contains(&format!("{consumer} i64")));
                let reference = plain
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                let engine = module
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    type Call = unsafe extern "C" fn(u64) -> u64;
                    let original = reference.get_function::<Call>("candidate").unwrap();
                    let transformed = engine.get_function::<Call>("candidate").unwrap();
                    for x in 0..8 {
                        assert_eq!(
                            transformed.call(x),
                            original.call(x),
                            "{producer}, {consumer}"
                        );
                    }
                }
            }
        }
        // Pair shapes differ by producer flags, consumer flags, and forwarding,
        // not merely by the operation names or source result type.
        let ir = r#"
            define i32 @candidate(i32 %x) {
                %a = add i32 %x, 1
                %b = sub i32 %a, 2
                %c = add nsw i32 %b, 1
                %d = sub i32 %c, 2
                %e = add i32 %d, 1
                %f = sub nsw i32 %e, 2
                %g = add i32 %f, 1
                %h = sub i32 2, %g
                ret i32 %h
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        let stats = transform(&mut module, &mut StdRng::seed_from_u64(42), None, true).unwrap();
        assert_eq!(
            (stats.superinstructions, stats.superinstruction_handlers),
            (4, 4)
        );
    }

    #[test]
    fn superinstructions_do_not_cross_effects_blocks_or_multiple_uses() {
        for source in [
            "%unused = sub i32 %x, 7\n%a = add i32 %x, 1\n%b = xor i32 %a, %a\nret i32 %b",
            "%a = add i32 %x, 1\n%gap = sub i32 %x, 3\n%b = xor i32 %a, 2\nret i32 %b",
            "%a = add i32 %x, 1\n%gap = load volatile i32, ptr %p\n%b = xor i32 %a, 2\nret i32 %b",
            "%a = add i32 %x, 1\nstore volatile i32 %x, ptr %p\n%b = xor i32 %a, 2\nret i32 %b",
            "%a = add i32 %x, 1\n%gap = call i32 @external(i32 %x)\n%b = xor i32 %a, 2\nret i32 %b",
            "%a = add i32 %x, 1\nbr label %next\nnext:\n%b = xor i32 %a, 2\nret i32 %b",
            "%a = add i32 %x, 1\n%b = udiv i32 %a, 2\n%c = xor i32 %b, 3\nret i32 %c",
            "%a = add i32 %x, 1\n%b = srem i32 %a, 2\n%c = xor i32 %b, 3\nret i32 %c",
            "%a = icmp eq ptr %p, null\nbr i1 %a, label %yes, label %no\nyes:\nret i32 1\nno:\nret i32 0",
            "%a = icmp eq i32 %x, 0\n%b = select i1 %a, i32 1, i32 2\nbr i1 %a, label %yes, label %no\nyes:\nret i32 %b\nno:\nret i32 0",
        ] {
            let ir = format!("declare i32 @external(i32)\ndefine i32 @candidate(i32 %x, ptr %p) {{\n{source}\n}}\n");
            let context = Context::create();
            let mut ordinary = parse(&context, &ir);
            let mut fused = ordinary.clone();
            let old = transform(&mut ordinary, &mut StdRng::seed_from_u64(42), None, false).unwrap();
            let new = transform(&mut fused, &mut StdRng::seed_from_u64(42), None, true).unwrap();
            assert_eq!(new.functions, 1, "{source}");
            assert_eq!((new.superinstructions, new.superinstruction_handlers), (0, 0), "{source}");
            assert_eq!(new.register_slots, old.register_slots);
            assert_eq!(fused.print_to_string(), ordinary.print_to_string());
        }
    }

    #[test]
    fn superinstructions_use_actual_record_and_register_budgets() {
        let parameters = (0..240)
            .map(|i| format!("i32 %x{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut operations = String::new();
        let mut previous = "%x0".to_owned();
        for i in 0..20 {
            operations.push_str(&format!("%v{i} = add i32 {previous}, 1\n"));
            previous = format!("%v{i}");
        }
        let registers =
            format!("define i32 @candidate({parameters}) {{\n{operations}ret i32 {previous}\n}}\n");
        for (source, reason, pairs) in [
            (switch_chain(30), "bytecode_budget", 15),
            (registers, "register_budget", 10),
        ] {
            let context = Context::create();
            let arguments = if reason == "bytecode_budget" {
                "i32 11".to_owned()
            } else {
                (0..240)
                    .map(|i| format!("i32 {}", if i == 0 { 11 } else { 0 }))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let source = format!("{source}\ndefine i32 @budget_probe() {{\n%r = call i32 @candidate({arguments})\nret i32 %r\n}}\n");
            let mut ordinary = parse(&context, &source);
            util::set_native_test_target(&ordinary);
            let mut fused = ordinary.clone();
            let before = ordinary.print_to_string();
            let mut counts = Counts::default();
            let old = transform(
                &mut ordinary,
                &mut StdRng::seed_from_u64(42),
                Some(&mut counts),
                false,
            )
            .unwrap();
            assert_eq!(old.functions, 0);
            assert_eq!(counts.skip_reasons.get(reason), Some(&1));
            assert_eq!(ordinary.print_to_string(), before);
            let new = transform(&mut fused, &mut StdRng::seed_from_u64(42), None, true).unwrap();
            assert_eq!(new.functions, 1);
            assert_eq!(new.superinstructions, pairs);
            if reason == "bytecode_budget" {
                assert_eq!(new.bytecode_records, 512);
                assert_eq!(new.unfused_bytecode_records, 527);
            } else {
                assert_eq!(new.register_slots, 251);
            }
            for module in [&ordinary, &fused] {
                let engine = module
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    let call = engine
                        .get_function::<unsafe extern "C" fn() -> i32>("budget_probe")
                        .unwrap();
                    assert_eq!(
                        call.call(),
                        if reason == "bytecode_budget" { 41 } else { 31 }
                    );
                }
            }
        }
    }

    #[test]
    fn superinstructions_branch_metadata_and_duplicate_phi_edges() {
        let ir = r#"
            define i32 @candidate(i32 %x) {
            entry:
                %condition = icmp eq i32 %x, 0, !annotation !0
                br i1 %condition, label %join, label %join, !prof !1
            join:
                %result = phi i32 [ %x, %entry ], [ %x, %entry ]
                ret i32 %result
            }
            !0 = !{!"compare"}
            !1 = !{!"branch_weights", i32 7, i32 11}
        "#;
        for seed in [0, 1, 42] {
            let context = Context::create();
            let mut ordinary = parse(&context, ir);
            util::set_native_test_target(&ordinary);
            let mut fused = ordinary.clone();
            let old =
                transform(&mut ordinary, &mut StdRng::seed_from_u64(seed), None, false).unwrap();
            let new = transform(&mut fused, &mut StdRng::seed_from_u64(seed), None, true).unwrap();
            assert_eq!(
                (new.superinstructions, new.superinstruction_handlers),
                (1, 1)
            );
            assert_eq!(old.bytecode_records - new.bytecode_records, 1);
            assert_eq!(old.register_slots - new.register_slots, 1);
            let ir = fused.print_to_string().to_str().unwrap().to_owned();
            assert!(ir.contains("!annotation"));
            assert!(ir.contains("!prof"));
            assert!(ir.contains("!\"branch_weights\", i32 7, i32 11"));
            let engine = fused
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                let call = engine
                    .get_function::<unsafe extern "C" fn(i32) -> i32>("candidate")
                    .unwrap();
                for x in [i32::MIN, -1, 0, 1, i32::MAX] {
                    assert_eq!(call.call(x), x);
                }
            }
        }
    }

    #[test]
    fn superinstructions_leave_cfg_and_unknown_branch_metadata_unfused() {
        for metadata in [
            "!llvm.loop !0\n}\n!0 = distinct !{!0}",
            "!make.implicit !0\n}\n!0 = !{}",
            "!custom !0\n}\n!0 = !{!\"unknown\"}",
        ] {
            let ir = format!(
                "define i32 @candidate(i32 %x) {{\nentry:\n\
                 %a = add i32 %x, 1\nbr label %loop\nloop:\n\
                 %condition = icmp eq i32 %a, 0\n\
                 br i1 %condition, label %loop, label %exit, {}",
                metadata.replace("\n}", "\nexit:\nret i32 %a\n}")
            );
            let context = Context::create();
            let mut ordinary = parse(&context, &ir);
            let mut fused = ordinary.clone();
            transform(&mut ordinary, &mut StdRng::seed_from_u64(42), None, false).unwrap();
            let stats = transform(&mut fused, &mut StdRng::seed_from_u64(42), None, true).unwrap();
            assert_eq!(stats.functions, 1);
            assert_eq!(
                (stats.superinstructions, stats.superinstruction_handlers),
                (0, 0)
            );
            assert_eq!(fused.print_to_string(), ordinary.print_to_string());
        }
    }

    #[test]
    fn native_optimized_fixture_preserves_typed_registers_effects_and_calls() {
        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            for (seed, superinstructions) in modes() {
                let context = Context::create();
                let mut module = parse(&context, FIXTURE);
                util::set_native_test_target(&module);
                let baseline = module.clone();
                let reference = baseline.create_jit_execution_engine(level).unwrap();
                let mut counts = Counts::default();
                let stats = transform(
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    Some(&mut counts),
                    superinstructions,
                )
                .unwrap();
                assert_eq!(stats.functions, 4);
                assert_eq!(counts.transformed, 4);
                assert_eq!(counts.eligible, 4);
                assert_eq!(counts.considered, counts.transformed + counts.skipped);
                assert!(stats.bytecode_records <= 4 * MAX_RECORDS);
                assert!(stats.register_slots <= 4 * MAX_REGISTERS);
                assert!(stats.instructions_added <= 4 * MAX_ADDED_INSTRUCTIONS);
                assert_eq!(opcode_count(&module, InstructionOpcode::Freeze), 0);
                assert_eq!(opcode_count(&module, InstructionOpcode::PtrToInt), 0);
                assert_eq!(opcode_count(&module, InstructionOpcode::IntToPtr), 0);
                assert_eq!(
                    module.get_functions().count(),
                    baseline.get_functions().count()
                );
                assert_eq!(module.get_globals().count(), 4);
                for global in module.get_globals() {
                    assert!(global.is_constant(), "bytecode must be immutable");
                }
                for name in VM_FUNCTIONS {
                    let function = module.get_function(name).unwrap();
                    assert!(function
                        .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                        .is_some());
                    assert!(util::should_skip_function(&function));
                    let instruction_count = |function: inkwell::values::FunctionValue<'_>| {
                        function
                            .get_basic_block_iter()
                            .map(|block| block.get_instructions().count())
                            .sum::<usize>()
                    };
                    let original = baseline.get_function(name).unwrap();
                    assert!(
                        instruction_count(function).saturating_sub(instruction_count(original))
                            <= MAX_ADDED_INSTRUCTIONS as usize
                    );
                }
                let engine = module.create_jit_execution_engine(level).unwrap();
                unsafe {
                    type Main = unsafe extern "C" fn() -> i32;
                    assert_eq!(reference.get_function::<Main>("main").unwrap().call(), 0);
                    assert_eq!(engine.get_function::<Main>("main").unwrap().call(), 0);
                    type Cycle = unsafe extern "C" fn(i32, i32, i32) -> i32;
                    for execution in [&reference, &engine] {
                        let cycle = execution.get_function::<Cycle>("vm_cycle").unwrap();
                        for n in [-3, 0, 1, 2, 7, 8, 33] {
                            for (a, b) in [(1i32, 3i32), (-17, 99), (i32::MIN, i32::MAX)] {
                                let (x, y) = if n > 0 && n % 2 == 1 { (b, a) } else { (a, b) };
                                assert_eq!(
                                    cycle.call(n, a, b),
                                    x.wrapping_mul(100).wrapping_add(y)
                                );
                            }
                        }
                        type Memory =
                            unsafe extern "C" fn(*mut i32, *mut i32, *mut i32, i32) -> i32;
                        let memory = execution.get_function::<Memory>("vm_memory").unwrap();
                        for choose in [0, 1, -1] {
                            for initial in [10i32, i32::MAX, i32::MIN] {
                                for alias in [false, true] {
                                    let mut left = [4, initial];
                                    let mut right = [6, 20];
                                    let mut counter = i32::MAX;
                                    let left_ptr = left.as_mut_ptr();
                                    let right_ptr =
                                        if alias { left_ptr } else { right.as_mut_ptr() };
                                    let updated = initial.wrapping_add(7);
                                    let observed = if alias || choose == 0 { updated } else { 20 };
                                    assert_eq!(
                                        memory.call(left_ptr, right_ptr, &mut counter, choose),
                                        observed.wrapping_add(i32::MIN)
                                    );
                                    assert_eq!(counter, i32::MIN);
                                    assert_eq!(
                                        left,
                                        [
                                            4,
                                            if alias || choose != 0 {
                                                updated
                                            } else {
                                                initial
                                            }
                                        ]
                                    );
                                    assert_eq!(
                                        right,
                                        [6, if !alias && choose == 0 { updated } else { 20 }]
                                    );
                                }
                            }
                        }
                        type Width = unsafe extern "C" fn(i64, i32, i32) -> i64;
                        let width = execution.get_function::<Width>("vm_width").unwrap();
                        for input in [
                            i64::MIN,
                            -129,
                            -128,
                            -65,
                            -1,
                            0,
                            1,
                            63,
                            64,
                            127,
                            128,
                            255,
                            i64::MAX,
                        ] {
                            for shift in [-1, 0, 1, 7, 8, 31] {
                                for divisor in [i32::MIN, -3, -1, 0, 1, 3, i32::MAX] {
                                    let signed = input as i8 as i64;
                                    let unsigned = input as u16 as i64;
                                    let odd_signed =
                                        ((input as u8 & 127) as i8).wrapping_shl(1) as i64 >> 1;
                                    let amount = shift & 7;
                                    let division = if divisor == 0 {
                                        99
                                    } else {
                                        signed / divisor as i64 + signed % divisor as i64
                                    };
                                    let expected = (signed >> amount)
                                        + (unsigned >> amount)
                                        + ((input & 1) << amount)
                                        + odd_signed
                                        + division;
                                    assert_eq!(width.call(input, shift, divisor), expected);
                                }
                            }
                        }
                        type Calls = unsafe extern "C" fn(i32, usize) -> i32;
                        let calls = execution.get_function::<Calls>("vm_calls").unwrap();
                        let callback = execution.get_function_address("native_callback").unwrap();
                        for n in [-2, 0, 1, 3, 6, 12] {
                            let expected = if n <= 0 {
                                3
                            } else {
                                5 * n * (n + 1) / 2 + 6 * n + 3
                            };
                            assert_eq!(calls.call(n, callback), expected);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn native_external_call_and_unreached_hazards() {
        unsafe extern "C" fn external(value: i32) -> i32 {
            value.wrapping_mul(9).wrapping_sub(4)
        }
        let ir = r#"
            declare i32 @external(i32)
            define i32 @candidate(i32 %x, i32 %take, ptr %p) {
            entry:
                %test = icmp ne i32 %take, 0
                br i1 %test, label %hazard, label %safe
            hazard:
                %loaded = load i32, ptr %p
                %quotient = sdiv i32 %loaded, %x
                ret i32 %quotient
            safe:
                %called = call i32 @external(i32 %x)
                %result = xor i32 %called, 37
                ret i32 %result
            }
        "#;
        for (seed, superinstructions) in modes() {
            let context = Context::create();
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let baseline = module.clone();
            assert_eq!(
                transform(
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    superinstructions
                )
                .unwrap()
                .functions,
                1
            );
            for executable in [&baseline, &module] {
                let engine = jit_with_external_function(
                    &context,
                    executable,
                    OptimizationLevel::Aggressive,
                    "external",
                    external as *const () as usize,
                );
                unsafe {
                    type Call = unsafe extern "C" fn(i32, i32, *const i32) -> i32;
                    let call = engine.get_function::<Call>("candidate").unwrap();
                    for x in [0i32, -3, 17, i32::MAX] {
                        assert_eq!(
                            call.call(x, 0, std::ptr::null()),
                            x.wrapping_mul(9).wrapping_sub(4) ^ 37
                        );
                    }
                    assert_eq!(call.call(3, 1, &99), 33);
                }
            }
        }
    }

    #[test]
    fn native_byval_sret_and_callsite_attributes_preserve_copies() {
        let ir = r#"
            %Pair = type { i64, i64 }
            define void @copy(ptr sret(%Pair) align 8 %out, ptr byval(%Pair) align 8 %in) noinline {
                %a = load i64, ptr %in, align 8
                %p = getelementptr inbounds %Pair, ptr %in, i32 0, i32 1
                %b = load i64, ptr %p, align 8
                store i64 999, ptr %in, align 8
                %sum = add i64 %a, %b
                store i64 %sum, ptr %out, align 8
                %q = getelementptr inbounds %Pair, ptr %out, i32 0, i32 1
                store i64 %a, ptr %q, align 8
                ret void
            }
            define i64 @invoke_copy(i64 %a, i64 %b) noinline {
                %in = alloca %Pair, align 8
                %out = alloca %Pair, align 8
                %p = getelementptr inbounds %Pair, ptr %in, i32 0, i32 1
                store i64 %a, ptr %in, align 8
                store i64 %b, ptr %p, align 8
                call void @copy(ptr sret(%Pair) align 8 %out, ptr byval(%Pair) align 8 %in)
                %original = load i64, ptr %in, align 8
                %sum = load i64, ptr %out, align 8
                %q = getelementptr inbounds %Pair, ptr %out, i32 0, i32 1
                %first = load i64, ptr %q, align 8
                %r0 = add i64 %sum, %original
                %result = add i64 %r0, %first
                ret i64 %result
            }
        "#;
        for (seed, superinstructions) in modes() {
            let context = Context::create();
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let baseline = module.clone();
            assert_eq!(
                transform(
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    superinstructions
                )
                .unwrap()
                .functions,
                2
            );
            for executable in [&baseline, &module] {
                let engine = executable
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    let call = engine
                        .get_function::<unsafe extern "C" fn(i64, i64) -> i64>("invoke_copy")
                        .unwrap();
                    for (a, b) in [(7i64, 11i64), (-99, 42), (i64::MAX, 1), (i64::MIN, -1)] {
                        assert_eq!(call.call(a, b), a.wrapping_mul(3).wrapping_add(b));
                    }
                }
            }
        }
    }

    fn candidate(name: &str, attributes: &str, prefix: &str) -> String {
        format!("define i32 @{name}(i32 %x) {attributes} {{\nentry:\n{prefix}\n%a = add i32 %x, 3\n%b = xor i32 %a, 7\n%c = sub i32 %b, 1\nret i32 %c\n}}\n")
    }

    #[test]
    fn exclusions_and_failed_budget_plans_leave_whole_modules_intact() {
        let plain = candidate("candidate", "", "");
        let mut inputs = vec![
            (candidate("candidate", "noinline optnone", ""), None),
            (candidate("candidate", "returns_twice", ""), None),
            (candidate("candidate", "convergent", ""), None),
            (candidate("candidate", "noduplicate", ""), None),
            (candidate("candidate", "", "%p = alloca i8, i32 %x"), None),
            (
                candidate("candidate", "", "%f = fadd double 1.0, 2.0"),
                Some("unsupported_type"),
            ),
            (
                candidate("candidate", "", "%wide = add i128 1, 2"),
                Some("unsupported_type"),
            ),
            (
                candidate("candidate", "", "%frozen = freeze i32 %x"),
                Some("unsupported_instruction"),
            ),
            (plain.replace("i32 %x)", "i32 %x, ...)"), None),
            (plain.replace("add i32 %x, 3", "add i32 %x, poison"), None),
            (plain.replace("add i32 %x, 3", "add i32 %x, undef"), None),
            (
                plain.replace("ret i32 %c", "ret i32 %c\ndead:\nret i32 1"),
                Some("unreachable_block"),
            ),
            (
                "declare i32 @llvm.smul.fix.i32(i32, i32, i32 immarg)\n".to_owned()
                    + &candidate(
                        "candidate",
                        "",
                        "%fixed = call i32 @llvm.smul.fix.i32(i32 %x, i32 %x, i32 4)",
                    ),
                Some("unsupported_instruction"),
            ),
            (
                "@tls = thread_local global i32 0\n".to_owned()
                    + &candidate("candidate", "", "%tlsvalue = load i32, ptr @tls"),
                None,
            ),
            (
                "declare i32 @callee(i32) returns_twice\n".to_owned()
                    + &candidate("candidate", "", "%called = call i32 @callee(i32 %x)"),
                None,
            ),
            (
                "declare i32 @callee(i32)\n".to_owned()
                    + &candidate(
                        "candidate",
                        "",
                        "%called = call i32 @callee(i32 %x) [ \"deopt\"(i32 %x) ]",
                    ),
                None,
            ),
            (
                candidate("candidate", "", "call void asm sideeffect \"\", \"\"()"),
                None,
            ),
            (
                candidate("candidate", "", "%value = load i32, ptr addrspace(1) null"),
                None,
            ),
            (
                plain.replace(
                    "ret i32 %c",
                    &format!(
                        "switch i32 %c, label %out [ {} ]\nout:\nret i32 %c",
                        (0..17)
                            .map(|i| format!("i32 {i}, label %out"))
                            .collect::<Vec<_>>()
                            .join(" ")
                    ),
                ),
                Some("switch_case_budget"),
            ),
            (
                "declare i32 @callee(i32)\n".to_owned()
                    + &plain.replace(
                        "%c = sub i32 %b, 1",
                        "%c = musttail call i32 @callee(i32 %b)",
                    ),
                None,
            ),
        ];
        let instructions: String = (0..129)
            .map(|i| format!("%v{i} = add i32 %x, {i}\n"))
            .collect();
        inputs.push((
            candidate("candidate", "", &instructions),
            Some("instruction_budget"),
        ));
        let blocks: String = (0..33)
            .map(|i| {
                if i == 32 {
                    format!("b{i}:\nret i32 %x\n")
                } else {
                    format!("b{i}:\nbr label %b{}\n", i + 1)
                }
            })
            .collect();
        inputs.push((
            format!("define i32 @candidate(i32 %x) {{\n{blocks}}}\n"),
            Some("block_budget"),
        ));
        for (ir, reason) in inputs {
            for superinstructions in [false, true] {
                let context = Context::create();
                let mut module = parse(&context, &ir);
                let before = module.print_to_string();
                let mut counts = Counts::default();
                let stats = transform(
                    &mut module,
                    &mut StdRng::seed_from_u64(42),
                    Some(&mut counts),
                    superinstructions,
                )
                .unwrap();
                assert_eq!(stats.functions, 0, "{ir}");
                assert_eq!((stats.switches, stats.switch_cases), (0, 0));
                assert_eq!(counts.considered, counts.skipped);
                assert_eq!(module.print_to_string(), before, "{ir}");
                if let Some(reason) = reason {
                    assert_eq!(counts.skip_reasons.get(reason), Some(&1), "{ir}");
                }
            }
        }
    }

    #[test]
    fn invalid_bridge_argument_is_an_error_not_a_successful_skip() {
        let mut stats = VirtualizationStats::default();
        assert_eq!(
            unsafe {
                lyra_virtualize_function(
                    std::ptr::null_mut(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    4,
                    &mut stats,
                )
            },
            -1
        );
        let context = Context::create();
        let module = parse(&context, &candidate("candidate", "", ""));
        let before = module.print_to_string();
        for (si, hd, kb, nl, od, td, mf) in [
            (2, 0, 0, 0, 0, 0, 4),
            (0, 2, 0, 0, 0, 0, 4),
            (0, 0, 2, 0, 0, 0, 4),
            (0, 0, 0, 1, 0, 0, 4),
            (0, 0, 0, 0, 1, 0, 4),
            (0, 0, 1, 0, 0, 1, 4),
            (0, 0, 1, 0, 1, 2, 4),
            (0, 0, 0, 0, 0, 0, 0),
            (0, 0, 0, 0, 0, 0, 17),
        ] {
            assert_eq!(
                unsafe {
                    lyra_virtualize_function(
                        module.get_function("candidate").unwrap().as_value_ref(),
                        0,
                        si,
                        hd,
                        kb,
                        nl,
                        od,
                        td,
                        0,
                        0,
                        mf,
                        &mut stats,
                    )
                },
                -1
            );
        }
        assert_eq!(module.print_to_string(), before);
    }

    #[test]
    fn seeded_bytecode_module_budget_and_repeat_application() {
        for (seed, superinstructions) in modes() {
            let context = Context::create();
            let source: String = (0..6)
                .map(|i| candidate(&format!("f{i}"), "", ""))
                .collect();
            let mut module = parse(&context, &source);
            let mut repeat = parse(&context, &source);
            let mut different = parse(&context, &source);
            let before_tail = [body(&module, "f4"), body(&module, "f5")];
            let mut counts = Counts::default();
            let stats = transform(
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                Some(&mut counts),
                superinstructions,
            )
            .unwrap();
            transform(
                &mut repeat,
                &mut StdRng::seed_from_u64(seed),
                None,
                superinstructions,
            )
            .unwrap();
            transform(
                &mut different,
                &mut StdRng::seed_from_u64(seed + 1),
                None,
                superinstructions,
            )
            .unwrap();
            assert_eq!(stats.functions, DEFAULT_MAX_FUNCTIONS);
            assert_eq!(counts.skip_reasons.get("module_budget"), Some(&2));
            assert_eq!([body(&module, "f4"), body(&module, "f5")], before_tail);
            assert_eq!(module.print_to_string(), repeat.print_to_string());
            assert_ne!(globals(&module), globals(&different));
            // Generated VM bodies are excluded, and the module-wide cap also
            // prevents a repeated invocation from growing beyond four VMs.
            let mut fixture = parse(&context, FIXTURE);
            transform(
                &mut fixture,
                &mut StdRng::seed_from_u64(seed),
                None,
                superinstructions,
            )
            .unwrap();
            let before = fixture.print_to_string();
            let mut repeated = Counts::default();
            assert_eq!(
                transform(
                    &mut fixture,
                    &mut StdRng::seed_from_u64(seed),
                    Some(&mut repeated),
                    superinstructions,
                )
                .unwrap()
                .functions,
                0
            );
            assert_eq!(repeated.skip_reasons.get("function_exclusion"), Some(&4));
            assert_eq!(fixture.print_to_string(), before);
        }
    }

    #[test]
    fn register_and_bytecode_budgets_are_transactional() {
        let parameters: String = (0..257)
            .map(|i| format!("i32 %x{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let registers = format!(
            "define i32 @candidate({parameters}) {{\n\
             %a = add i32 %x0, 1\n%b = xor i32 %a, 2\n\
             %c = sub i32 %b, 3\nret i32 %c\n}}\n"
        );
        let phis: String = (0..100)
            .map(|i| format!("%p{i} = phi i32 [ 0, %left ], [ 1, %middle ], [ 2, %right ]\n"))
            .collect();
        let records = format!(
            "define i32 @candidate(i32 %x) {{\n\
             entry:\n%c0 = icmp eq i32 %x, 0\nbr i1 %c0, label %left, label %choose\n\
             choose:\n%c1 = icmp eq i32 %x, 1\nbr i1 %c1, label %middle, label %right\n\
             left:\nbr label %join\nmiddle:\nbr label %join\nright:\nbr label %join\n\
             join:\n{phis}ret i32 %p0\n}}\n"
        );
        // Distinct native callees require distinct ABI-correct handlers. This
        // stays below source/register/bytecode caps but exceeds generated IR.
        let arguments = std::iter::repeat_n("i32", 11)
            .collect::<Vec<_>>()
            .join(", ");
        let declarations: String = (0..100)
            .map(|i| format!("declare i32 @native{i}({arguments})\n"))
            .collect();
        let calls: String = (0..100)
            .map(|i| {
                let value = if i == 0 {
                    "%x".to_owned()
                } else {
                    format!("%v{}", i - 1)
                };
                let arguments = std::iter::repeat_n(format!("i32 {value}"), 11)
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("%v{i} = call i32 @native{i}({arguments})\n")
            })
            .collect();
        let growth = format!(
            "{declarations}define i32 @candidate(i32 %x) {{\n\
             %pair_first = add i32 %x, 1\n%pair_second = xor i32 %pair_first, 7\n\
             {calls}ret i32 %v99\n}}\n"
        );
        for (source, reason) in [
            (
                registers.replace(
                    "ret i32 %c",
                    "switch i32 %c, label %out [ i32 0, label %out ]\nout:\nret i32 %c",
                ),
                "register_budget",
            ),
            (
                growth.replace(
                    "ret i32 %v99",
                    "switch i32 %v99, label %out [ i32 0, label %out ]\nout:\nret i32 %v99",
                ),
                "growth_budget",
            ),
            (registers, "register_budget"),
            (records, "bytecode_budget"),
            (growth, "growth_budget"),
        ] {
            for superinstructions in [false, true] {
                let context = Context::create();
                let mut module = parse(&context, &source);
                let before = module.print_to_string();
                let mut counts = Counts::default();
                let stats = transform(
                    &mut module,
                    &mut StdRng::seed_from_u64(42),
                    Some(&mut counts),
                    superinstructions,
                )
                .unwrap();
                assert_eq!(stats.functions, 0);
                assert_eq!((stats.switches, stats.switch_cases), (0, 0));
                assert_eq!(counts.skip_reasons.get(reason), Some(&1));
                assert_eq!(module.print_to_string(), before);
            }
        }
    }

    #[test]
    fn zero_register_control_flow_does_not_abort_other_functions() {
        let ir = "define void @empty() {\nentry:\nbr label %a\na:\nbr label %b\nb:\nbr label %exit\nexit:\nret void\n}\n".to_owned()
            + &candidate("candidate", "", "call void @empty()");
        for (seed, superinstructions) in modes() {
            let context = Context::create();
            let mut module = parse(&context, &ir);
            util::set_native_test_target(&module);
            let stats = transform(
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                None,
                superinstructions,
            )
            .unwrap();
            assert_eq!(stats.functions, 2);
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                let call = engine
                    .get_function::<unsafe extern "C" fn(i32) -> i32>("candidate")
                    .unwrap();
                for value in [i32::MIN, -1, 0, 17, i32::MAX] {
                    assert_eq!(
                        call.call(value),
                        (value.wrapping_add(3) ^ 7).wrapping_sub(1)
                    );
                }
            }
        }
    }

    #[test]
    fn native_duplicate_successors_and_pointer_returns() {
        let ir = r#"
            define ptr @candidate(i32 %choose, ptr %left, ptr %right) {
            entry:
                %condition = icmp ne i32 %choose, 0
                %selected = select i1 %condition, ptr %left, ptr %right
                br i1 %condition, label %join, label %join
            join:
                %result = phi ptr [ %selected, %entry ], [ %selected, %entry ]
                ret ptr %result
            }
        "#;
        for (seed, superinstructions) in modes() {
            let context = Context::create();
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let baseline = module.clone();
            assert_eq!(
                transform(
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    superinstructions
                )
                .unwrap()
                .functions,
                1
            );
            for executable in [&baseline, &module] {
                let engine = executable
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    type Call = unsafe extern "C" fn(i32, *mut i32, *mut i32) -> *mut i32;
                    let call = engine.get_function::<Call>("candidate").unwrap();
                    let (mut left, mut right) = (11, 29);
                    for choose in [0, 1, -1] {
                        let pointer = call.call(choose, &mut left, &mut right);
                        assert_eq!(
                            pointer,
                            if choose == 0 {
                                &mut right as *mut i32
                            } else {
                                &mut left as *mut i32
                            }
                        );
                        *pointer += 1;
                    }
                    assert_eq!((left, right), (13, 30));
                }
            }
        }
    }

    #[test]
    fn later_passes_preserve_vm_bodies_and_bytecode_while_transforming_native_code() {
        use super::super::{
            advanced_mba, block_outline, control_flow_flatten, function_clone, gep_offset,
            indirect_branch, indirect_call, indirect_global, mba, opaque_predicates,
            shuffle_blocks,
        };

        let native = r#"
            define internal i32 @native_leaf(i32 noundef %x) {
                %a = add i32 %x, 3
                %b = xor i32 %a, 7
                %c = sub i32 %b, 1
                ret i32 %c
            }
            define i32 @native_invoke(i32 noundef %x) {
                %a = call i32 @native_leaf(i32 %x)
                %b = call i32 @native_leaf(i32 %x)
                %result = add i32 %a, %b
                ret i32 %result
            }
            define i32 @native_diamond(i32 noundef %x) {
            entry:
                %condition = icmp sgt i32 %x, 0
                br i1 %condition, label %yes, label %no
            yes:
                %a0 = add i32 %x, 1
                %a1 = xor i32 %a0, 2
                %a2 = add i32 %a1, 3
                %a3 = xor i32 %a2, 4
                %a4 = add i32 %a3, 5
                %a5 = xor i32 %a4, 6
                %a6 = add i32 %a5, 7
                %a7 = xor i32 %a6, 8
                br label %join
            no:
                %other = sub i32 %x, 9
                br label %join
            join:
                %result = phi i32 [ %a7, %yes ], [ %other, %no ]
                ret i32 %result
            }
            define ptr @native_gep(ptr %base) {
                %field = getelementptr inbounds i64, ptr %base, i64 1
                ret ptr %field
            }
            @native_global = internal global i64 19
            define ptr @native_global_address() memory(none) {
                ret ptr @native_global
            }
            define i64 @native_global_read() memory(read) {
                %value = load i64, ptr @native_global
                ret i64 %value
            }
        "#;
        for (seed, superinstructions) in modes() {
            let context = Context::create();
            let mut source = parse(&context, &(FIXTURE.to_owned() + native));
            util::set_native_test_target(&source);
            assert_eq!(
                transform(
                    &mut source,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    superinstructions
                )
                .unwrap()
                .functions,
                4
            );
            let protected: Vec<_> = VM_FUNCTIONS
                .iter()
                .map(|name| body(&source, name))
                .collect();
            let bytecode = globals(&source);
            type Pass = for<'ctx> fn(&'ctx Context, &mut Module<'ctx>) -> Result<()>;
            let passes: [(&str, Pass); 11] = [
                ("clone", function_clone::apply),
                ("outline", block_outline::apply),
                ("opaque", opaque_predicates::apply),
                ("flatten", control_flow_flatten::apply),
                ("shuffle", shuffle_blocks::apply),
                ("branch", indirect_branch::apply),
                ("call", indirect_call::apply),
                ("global", indirect_global::apply),
                ("gep", gep_offset::apply),
                ("mba", mba::apply),
                ("advanced", advanced_mba::apply),
            ];
            for (name, pass) in passes {
                let mut module = source.clone();
                let before = module.print_to_string();
                pass(&context, &mut module).unwrap();
                module.verify().unwrap();
                for (function, original) in VM_FUNCTIONS.iter().zip(&protected) {
                    assert_eq!(&body(&module, function), original, "{name}: {function}");
                }
                // Other passes may legitimately add globals; each original
                // bytecode object must retain its initializer and properties.
                let after_globals = globals(&module);
                for original in &bytecode {
                    assert!(after_globals.contains(original), "{name}: changed bytecode");
                }
                // A shuffle's identity permutation is a valid outcome. All
                // instruction-changing passes have eligible native witnesses.
                if name != "shuffle" {
                    assert_ne!(
                        module.print_to_string(),
                        before,
                        "{name}: native witnesses unchanged"
                    );
                }
                let engine = module
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    assert_eq!(
                        engine
                            .get_function::<unsafe extern "C" fn() -> i32>("main")
                            .unwrap()
                            .call(),
                        0,
                        "{name}"
                    );
                    let cells = [3u64, 7, 11];
                    let field = engine
                        .get_function::<unsafe extern "C" fn(*const u64) -> *const u64>(
                            "native_gep",
                        )
                        .unwrap();
                    assert_eq!(field.call(cells.as_ptr()), cells.as_ptr().add(1), "{name}");
                    let global = engine
                        .get_function::<unsafe extern "C" fn() -> *mut u64>("native_global_address")
                        .unwrap();
                    let read_global = engine
                        .get_function::<unsafe extern "C" fn() -> u64>("native_global_read")
                        .unwrap();
                    let address = global.call();
                    assert!(!address.is_null(), "{name}");
                    assert_eq!(*address, 19, "{name}");
                    *address = 23;
                    assert_eq!(read_global.call(), 23, "{name}");
                    assert_eq!(global.call(), address, "{name}");
                    type Native = unsafe extern "C" fn(i32) -> i32;
                    let invoke = engine.get_function::<Native>("native_invoke").unwrap();
                    let diamond = engine.get_function::<Native>("native_diamond").unwrap();
                    for x in [i32::MIN, -1, 0, 1, 17, i32::MAX] {
                        let leaf = (x.wrapping_add(3) ^ 7).wrapping_sub(1);
                        assert_eq!(invoke.call(x), leaf.wrapping_mul(2), "{name}");
                        let expected = if x > 0 {
                            let a = x.wrapping_add(1) ^ 2;
                            let b = a.wrapping_add(3) ^ 4;
                            let c = b.wrapping_add(5) ^ 6;
                            c.wrapping_add(7) ^ 8
                        } else {
                            x.wrapping_sub(9)
                        };
                        assert_eq!(diamond.call(x), expected, "{name}");
                    }
                }
            }
        }
    }

    #[test]
    fn native_narrow_fastcc_calls_preserve_sign_and_zero_extension() {
        let ir = r#"
            define internal fastcc signext i8 @narrow(i8 signext %x, i16 zeroext %y) alwaysinline {
                %small = trunc i16 %y to i8
                %sum = add i8 %x, %small
                %result = ashr i8 %sum, 1
                ret i8 %result
            }
            define i32 @candidate(i32 %x, i32 %y) {
                %a = trunc i32 %x to i8
                %b = trunc i32 %y to i16
                %called = call fastcc signext i8 @narrow(i8 signext %a, i16 zeroext %b)
                %result = sext i8 %called to i32
                ret i32 %result
            }
        "#;
        for (seed, superinstructions) in modes() {
            let context = Context::create();
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let baseline = module.clone();
            assert_eq!(
                transform(
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    superinstructions
                )
                .unwrap()
                .functions,
                2
            );
            let narrow = module.get_function("narrow").unwrap();
            for (attribute, present) in [("alwaysinline", false), ("noinline", true)] {
                let kind = inkwell::attributes::Attribute::get_named_enum_kind_id(attribute);
                assert_eq!(
                    narrow
                        .get_enum_attribute(AttributeLoc::Function, kind)
                        .is_some(),
                    present
                );
            }
            for executable in [&baseline, &module] {
                let engine = executable
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    type Call = unsafe extern "C" fn(i32, i32) -> i32;
                    let call = engine.get_function::<Call>("candidate").unwrap();
                    for x in [i32::MIN, -129, -128, -1, 0, 1, 127, 128, i32::MAX] {
                        for y in [-1, 0, 1, 127, 255, 32768, 65535] {
                            let expected = ((x as i8).wrapping_add(y as i8) >> 1) as i32;
                            assert_eq!(call.call(x, y), expected);
                        }
                    }
                }
            }
        }
    }

    // Independent bit-level expectations, including odd integer widths; do not
    // use the host's corresponding bit intrinsics as the semantic oracle.
    fn bit_expected(operation: &str, width: u32, value: u64) -> u64 {
        match operation {
            "bswap" => (0..width / 8).fold(0, |result, byte| {
                result | (((value >> (8 * byte)) & 255) << (width - 8 * (byte + 1)))
            }),
            "bitreverse" => (0..width).fold(0, |result, bit| {
                result | (((value >> bit) & 1) << (width - bit - 1))
            }),
            "ctpop" => (0..width).map(|bit| (value >> bit) & 1).sum(),
            _ => unreachable!(),
        }
    }

    #[test]
    fn bit_intrinsics_scalar_widths_execute_through_c_abi() {
        for width in [1, 7, 8, 13, 16, 32, 48, 64] {
            let operations: Vec<_> = ["bswap", "bitreverse", "ctpop"]
                .into_iter()
                .filter(|operation| *operation != "bswap" || width % 16 == 0)
                .collect();
            let source: String = operations
                .iter()
                .map(|operation| {
                    let narrow = if width == 64 {
                        String::new()
                    } else {
                        format!("%narrow = trunc i64 %b to i{width}\n")
                    };
                    let input = if width == 64 { "%b" } else { "%narrow" };
                    let result = if width == 64 {
                        "ret i64 %r".to_owned()
                    } else {
                        format!("%wide = zext i{width} %r to i64\nret i64 %wide")
                    };
                    format!(
                        "declare i{width} @llvm.{operation}.i{width}(i{width})\n\
                         define i64 @{operation}(i64 %x) {{\n\
                         %a = add i64 %x, 0\n%b = xor i64 %a, 0\n{narrow}\
                         %r = call i{width} @llvm.{operation}.i{width}(i{width} {input})\n\
                         {result}\n}}\n"
                    )
                })
                .collect();
            for (seed, superinstructions) in modes() {
                let context = Context::create();
                let mut module = parse(&context, &source);
                util::set_native_test_target(&module);
                let stats = transform(
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    superinstructions,
                )
                .unwrap();
                assert_eq!(stats.functions, operations.len());
                assert_eq!(
                    (stats.bswap_calls, stats.bitreverse_calls, stats.ctpop_calls),
                    (u64::from(width % 16 == 0), 1, 1)
                );
                assert_eq!(
                    stats.superinstructions,
                    if superinstructions {
                        operations.len() as u64
                    } else {
                        0
                    }
                );
                assert_eq!(opcode_count(&module, InstructionOpcode::Freeze), 0);
                let mask = u64::MAX >> (64 - width);
                let high = 1u64 << (width - 1);
                let engine = module
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    for operation in &operations {
                        let call = engine
                            .get_function::<unsafe extern "C" fn(u64) -> u64>(operation)
                            .unwrap();
                        for value in [
                            0,
                            1,
                            mask,
                            high,
                            high - 1,
                            0xaaaa_aaaa_aaaa_aaaa,
                            0x5555_5555_5555_5555,
                            0x0123_4567_89ab_cdef,
                            u64::MAX,
                        ]
                        .into_iter()
                        .chain(
                            (0..16).map(|i| (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ high),
                        ) {
                            assert_eq!(
                                call.call(value),
                                bit_expected(operation, width, value),
                                "{operation} i{width}, seed {seed}, input {value}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn bit_intrinsics_share_only_exact_direct_typed_handlers() {
        let mut declarations = String::new();
        let mut instructions =
            "%x16 = trunc i64 %x to i16\n%x32 = trunc i64 %x to i32\n".to_owned();
        let mut expected_callees = Vec::new();
        let mut values = Vec::new();
        for operation in ["bswap", "bitreverse", "ctpop"] {
            for width in [16, 32] {
                let callee = format!("llvm.{operation}.i{width}");
                declarations.push_str(&format!("declare i{width} @{callee}(i{width})\n"));
                expected_callees.push(callee.clone());
                for (site, input) in [format!("%x{width}"), "7".to_owned()]
                    .into_iter()
                    .enumerate()
                {
                    let name = format!("{operation}{width}_{site}");
                    instructions.push_str(&format!(
                        "%{name} = call i{width} @{callee}(i{width} {input})\n\
                         %{name}_wide = zext i{width} %{name} to i64\n"
                    ));
                    values.push(format!("%{name}_wide"));
                }
            }
        }
        // Metadata is part of the operation shape, even for the same intrinsic.
        instructions.push_str(
            "%marked = call i16 @llvm.ctpop.i16(i16 %x16), !annotation !0\n\
             %marked_wide = zext i16 %marked to i64\n",
        );
        expected_callees.push("llvm.ctpop.i16".to_owned());
        let mut sum = "%marked_wide".to_owned();
        for (i, value) in values.iter().enumerate() {
            instructions.push_str(&format!("%sum{i} = add i64 {sum}, {value}\n"));
            sum = format!("%sum{i}");
        }
        let source = format!(
            "{declarations}define i64 @candidate(i64 %x) {{\n{instructions}ret i64 {sum}\n}}\n\
             !0 = !{{!\"bit-call\"}}\n"
        );
        for (seed, superinstructions) in modes() {
            let context = Context::create();
            let mut module = parse(&context, &source);
            util::set_native_test_target(&module);
            let stats = transform(
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                None,
                superinstructions,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            assert_eq!(
                (stats.bswap_calls, stats.bitreverse_calls, stats.ctpop_calls),
                (4, 4, 5)
            );
            let function = module.get_function("candidate").unwrap();
            let mut callees = Vec::new();
            for instruction in function
                .get_basic_block_iter()
                .flat_map(|block| block.get_instructions())
            {
                unsafe {
                    use llvm_sys::core::{
                        LLVMGetAllocatedType, LLVMGetCalledValue, LLVMGetElementType,
                        LLVMGetTypeKind,
                    };
                    use llvm_sys::LLVMTypeKind;
                    if instruction.get_opcode() == InstructionOpcode::Call {
                        let called = LLVMGetCalledValue(instruction.as_value_ref());
                        let name = expected_callees
                            .iter()
                            .find(|name| {
                                module.get_function(name).unwrap().as_value_ref() == called
                            })
                            .expect("intrinsic handler must retain its direct declaration");
                        callees.push(name.clone());
                    } else if instruction.get_opcode() == InstructionOpcode::Alloca {
                        let ty = LLVMGetAllocatedType(instruction.as_value_ref());
                        assert_eq!(LLVMGetTypeKind(ty), LLVMTypeKind::LLVMArrayTypeKind);
                        assert_ne!(
                            LLVMGetTypeKind(LLVMGetElementType(ty)),
                            LLVMTypeKind::LLVMPointerTypeKind,
                            "an intrinsic address must never consume a VM pointer register"
                        );
                    }
                }
            }
            callees.sort();
            let mut expected = expected_callees.clone();
            expected.sort();
            assert_eq!(callees, expected);
            assert!(body(&module, "candidate").contains("!annotation"));
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                let call = engine
                    .get_function::<unsafe extern "C" fn(u64) -> u64>("candidate")
                    .unwrap();
                for value in [0, 1, 0x0123_4567_89ab_cdef, u64::MAX] {
                    let mut expected = bit_expected("ctpop", 16, value);
                    for operation in ["bswap", "bitreverse", "ctpop"] {
                        for width in [16, 32] {
                            expected += bit_expected(operation, width, value)
                                + bit_expected(operation, width, 7);
                        }
                    }
                    assert_eq!(call.call(value), expected);
                }
            }
        }
    }

    #[test]
    fn bit_intrinsics_loops_phis_and_reached_only_effects_execute() {
        unsafe extern "C" fn observe(value: u64, counter: *mut u32) -> u64 {
            unsafe { *counter += 1 };
            value * 3 + 1
        }
        let source = r#"
            declare i64 @llvm.bswap.i64(i64)
            declare i64 @llvm.bitreverse.i64(i64)
            declare i64 @llvm.ctpop.i64(i64)
            declare i64 @observe(i64, ptr)
            define i64 @candidate(i64 %x, i32 %n, ptr %counter, ptr %hazard) {
            entry:
                %run = icmp sgt i32 %n, 0
                br i1 %run, label %loop, label %exit
            loop:
                %remaining = phi i32 [ %n, %entry ], [ %next, %loop ]
                %acc = phi i64 [ %x, %entry ], [ %value, %loop ]
                %a = add i64 %acc, 1
                %b = xor i64 %a, 7
                %swapped = call i64 @llvm.bswap.i64(i64 %b)
                %reversed = call i64 @llvm.bitreverse.i64(i64 %swapped)
                %pop = call i64 @llvm.ctpop.i64(i64 %reversed)
                %observed = call i64 @observe(i64 %pop, ptr %counter)
                %value = xor i64 %reversed, %observed
                %next = sub i32 %remaining, 1
                %again = icmp sgt i32 %next, 0
                br i1 %again, label %loop, label %exit
            exit:
                %result = phi i64 [ %x, %entry ], [ %value, %loop ]
                %danger = icmp eq i32 %n, -1
                br i1 %danger, label %hazardous, label %safe
            hazardous:
                %loaded = load i64, ptr %hazard
                %divided = udiv i64 %loaded, %x
                ret i64 %divided
            safe:
                ret i64 %result
            }
        "#;
        for (seed, superinstructions) in modes() {
            let context = Context::create();
            let mut module = parse(&context, source);
            util::set_native_test_target(&module);
            let stats = transform(
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                None,
                superinstructions,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            assert_eq!(
                (stats.bswap_calls, stats.bitreverse_calls, stats.ctpop_calls),
                (1, 1, 1)
            );
            assert_eq!(
                stats.superinstructions,
                if superinstructions { 4 } else { 0 }
            );
            let engine = jit_with_external_function(
                &context,
                &module,
                OptimizationLevel::Aggressive,
                "observe",
                observe as *const () as usize,
            );
            unsafe {
                type Call = unsafe extern "C" fn(u64, i32, *mut u32, *const u64) -> u64;
                let call = engine.get_function::<Call>("candidate").unwrap();
                for x in [0u64, 1, 0xaaaa_aaaa_aaaa_aaaa, u64::MAX] {
                    for n in [0, 1, 2, 7] {
                        let mut expected = x;
                        for _ in 0..n {
                            let swapped = bit_expected("bswap", 64, expected.wrapping_add(1) ^ 7);
                            let reversed = bit_expected("bitreverse", 64, swapped);
                            expected = reversed ^ (bit_expected("ctpop", 64, reversed) * 3 + 1);
                        }
                        let mut counter = 0;
                        assert_eq!(call.call(x, n, &mut counter, std::ptr::null()), expected);
                        assert_eq!(counter, n as u32);
                    }
                }
                let mut counter = 0;
                assert_eq!(call.call(3, -1, &mut counter, &99), 33);
                assert_eq!(counter, 0);
            }
        }
    }

    #[test]
    fn bit_intrinsics_reject_unsafe_data_calls_and_other_operations_transactionally() {
        let mut sources = Vec::new();
        for operation in ["bswap", "bitreverse", "ctpop"] {
            let declaration = format!("declare i32 @llvm.{operation}.i32(i32)\n");
            for value in ["undef", "poison"] {
                sources.push((
                    declaration.clone()
                        + &candidate(
                            "candidate",
                            "",
                            &format!("%bit = call i32 @llvm.{operation}.i32(i32 {value})"),
                        ),
                    "unsupported_instruction",
                ));
                sources.push((
                    declaration.clone()
                        + &candidate(
                            "candidate",
                            "",
                            &format!("%bit = call i32 @llvm.{operation}.i32(i32 %x), !custom !0"),
                        )
                        + &format!("!0 = !{{i32 {value}}}\n"),
                    "unsupported_instruction",
                ));
            }
            for suffix in [
                "convergent",
                "noduplicate",
                "returns_twice",
                "[ \"deopt\"(i32 %x) ]",
            ] {
                sources.push((
                    declaration.clone()
                        + &candidate(
                            "candidate",
                            "",
                            &format!("%bit = call i32 @llvm.{operation}.i32(i32 %x) {suffix}"),
                        ),
                    "unsupported_instruction",
                ));
            }
            for (ty, overload, value) in [
                ("i128", "i128", "1"),
                ("<2 x i32>", "v2i32", "<i32 1, i32 2>"),
            ] {
                sources.push((
                    format!("declare {ty} @llvm.{operation}.{overload}({ty})\n")
                        + &candidate(
                            "candidate",
                            "",
                            &format!("%bit = call {ty} @llvm.{operation}.{overload}({ty} {value})"),
                        ),
                    "unsupported_type",
                ));
            }
        }
        for (declaration, call, reason) in [
            (
                "declare i32 @llvm.smul.fix.i32(i32, i32, i32 immarg)",
                "%v = call i32 @llvm.smul.fix.i32(i32 %x, i32 %x, i32 4)",
                "unsupported_instruction",
            ),
            (
                "declare i32 @llvm.umul.fix.i32(i32, i32, i32 immarg)",
                "%v = call i32 @llvm.umul.fix.i32(i32 %x, i32 %x, i32 4)",
                "unsupported_instruction",
            ),
            (
                "declare i32 @llvm.sdiv.fix.i32(i32, i32, i32 immarg)",
                "%v = call i32 @llvm.sdiv.fix.i32(i32 %x, i32 7, i32 2)",
                "unsupported_instruction",
            ),
            (
                "declare {i32, i1} @llvm.uadd.with.overflow.i32(i32, i32)",
                "%v = call {i32, i1} @llvm.uadd.with.overflow.i32(i32 %x, i32 1)",
                "unsupported_type",
            ),
            (
                "declare double @llvm.sqrt.f64(double)",
                "%v = call double @llvm.sqrt.f64(double 1.0)",
                "unsupported_type",
            ),
            (
                "declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1 immarg)",
                "call void @llvm.memcpy.p0.p0.i64(ptr null, ptr null, i64 0, i1 false)",
                "unsupported_instruction",
            ),
        ] {
            sources.push((
                format!("{declaration}\n") + &candidate("candidate", "", call),
                reason,
            ));
        }
        for (source, reason) in sources {
            for (seed, superinstructions) in modes() {
                let context = Context::create();
                let mut module = parse(&context, &source);
                let before = module.print_to_string();
                let mut counts = Counts::default();
                let stats = transform(
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    Some(&mut counts),
                    superinstructions,
                )
                .unwrap();
                assert_eq!(stats.functions, 0, "{source}");
                assert_eq!(
                    (stats.bswap_calls, stats.bitreverse_calls, stats.ctpop_calls),
                    (0, 0, 0)
                );
                assert_eq!(counts.skip_reasons.get(reason), Some(&1), "{source}");
                assert_eq!(module.print_to_string(), before, "{source}");
            }
        }
    }

    fn bit_chain(name: &str, parameters: &str) -> String {
        format!(
            "define i32 @{name}({parameters}) {{\n\
             %a = call i32 @llvm.bswap.i32(i32 %x)\n\
             %b = call i32 @llvm.bitreverse.i32(i32 %a)\n\
             %c = call i32 @llvm.ctpop.i32(i32 %b)\nret i32 %c\n}}\n"
        )
    }

    const BIT_DECLARATIONS: &str = "declare i32 @llvm.bswap.i32(i32)\n\
        declare i32 @llvm.bitreverse.i32(i32)\n\
        declare i32 @llvm.ctpop.i32(i32)\n";

    #[test]
    fn bit_intrinsics_source_counts_repeatability_and_module_cap() {
        let source = BIT_DECLARATIONS.to_owned()
            + &(0..6)
                .map(|i| bit_chain(&format!("f{i}"), "i32 %x"))
                .collect::<String>();
        for (seed, superinstructions) in modes() {
            let context = Context::create();
            let mut module = parse(&context, &source);
            let mut repeat = module.clone();
            let mut different = module.clone();
            let tail = [body(&module, "f4"), body(&module, "f5")];
            let mut counts = Counts::default();
            let stats = transform(
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                Some(&mut counts),
                superinstructions,
            )
            .unwrap();
            transform(
                &mut repeat,
                &mut StdRng::seed_from_u64(seed),
                None,
                superinstructions,
            )
            .unwrap();
            transform(
                &mut different,
                &mut StdRng::seed_from_u64(seed + 1),
                None,
                superinstructions,
            )
            .unwrap();
            assert_eq!(stats.functions, 4);
            assert_eq!(
                (stats.bswap_calls, stats.bitreverse_calls, stats.ctpop_calls),
                (4, 4, 4)
            );
            assert_eq!(stats.bytecode_records, 16);
            assert_eq!(stats.register_slots, 16);
            assert_eq!(stats.superinstructions, 0);
            assert_eq!(counts.skip_reasons.get("module_budget"), Some(&2));
            assert_eq!([body(&module, "f4"), body(&module, "f5")], tail);
            assert_eq!(module.print_to_string(), repeat.print_to_string());
            assert_ne!(globals(&module), globals(&different));
            let before = module.print_to_string();
            let repeated = transform(
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                None,
                superinstructions,
            )
            .unwrap();
            assert_eq!(repeated.functions, 0);
            assert_eq!(
                (
                    repeated.bswap_calls,
                    repeated.bitreverse_calls,
                    repeated.ctpop_calls
                ),
                (0, 0, 0)
            );
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn bit_intrinsics_register_record_limits_and_late_cleanup() {
        let parameters = |count| {
            std::iter::once("i32 %x".to_owned())
                .chain((1..count).map(|i| format!("i32 %x{i}")))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let records = |operations| {
            let mut source = switch_chain(operations);
            for i in 0..operations {
                let previous = if i == 0 {
                    "%x".to_owned()
                } else {
                    format!("%v{}", i - 1)
                };
                source = source.replace(
                    &format!("%v{i} = add i32 {previous}, 1"),
                    &format!("%v{i} = call i32 @llvm.ctpop.i32(i32 {previous})"),
                );
            }
            source
        };
        let mut growth = String::new();
        let mut calls = String::new();
        let types = std::iter::repeat_n("i32", 11)
            .collect::<Vec<_>>()
            .join(", ");
        for i in 0..100 {
            growth.push_str(&format!("declare i32 @native{i}({types})\n"));
            let previous = if i == 0 {
                "%c".to_owned()
            } else {
                format!("%v{}", i - 1)
            };
            let args = std::iter::repeat_n(format!("i32 {previous}"), 11)
                .collect::<Vec<_>>()
                .join(", ");
            calls.push_str(&format!("%v{i} = call i32 @native{i}({args})\n"));
        }
        growth.push_str(
            &bit_chain("candidate", "i32 %x").replace("ret i32 %c", &(calls + "ret i32 %v99")),
        );
        let scenarios = [
            (bit_chain("candidate", &parameters(253)), None, (1, 1, 1)),
            (
                bit_chain("candidate", &parameters(254)),
                Some("register_budget"),
                (0, 0, 0),
            ),
            (records(15), None, (0, 0, 15)),
            (records(16), Some("bytecode_budget"), (0, 0, 0)),
            (growth, Some("growth_budget"), (0, 0, 0)),
        ];
        for (source, reason, expected) in scenarios {
            for (seed, superinstructions) in modes() {
                let context = Context::create();
                let source = BIT_DECLARATIONS.to_owned() + &source;
                let module = parse(&context, &source);
                let before = module.print_to_string();
                let mut bridge = VirtualizationStats::default();
                let status = unsafe {
                    lyra_virtualize_function(
                        module.get_function("candidate").unwrap().as_value_ref(),
                        seed,
                        u32::from(superinstructions),
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        4,
                        &mut bridge,
                    )
                };
                assert_eq!(
                    (
                        bridge.bswap_calls,
                        bridge.bitreverse_calls,
                        bridge.ctpop_calls
                    ),
                    expected
                );
                if let Some(reason) = reason {
                    assert_eq!(status, 0);
                    assert_eq!(REASONS[bridge.reason as usize - 1], reason);
                    assert_eq!(module.print_to_string(), before);
                    assert_eq!(module.get_globals().count(), 0);
                } else {
                    assert_eq!(status, 1);
                    if expected.0 == 1 {
                        assert_eq!(bridge.register_slots, MAX_REGISTERS);
                    } else {
                        assert_eq!(bridge.bytecode_records, MAX_RECORDS);
                    }
                    module.verify().unwrap();
                }
            }
        }
    }

    #[test]
    fn bit_intrinsics_preserve_legacy_gep_fixed_index_registers() {
        let source = r#"
            define i64 @candidate(ptr %base, i64 %index) {
                %field = getelementptr {i8, i64}, ptr %base, i64 %index, i32 1
                %loaded = load i64, ptr %field
                %result = add i64 %loaded, 7
                ret i64 %result
            }
        "#;
        #[repr(C)]
        struct Pair {
            tag: u8,
            value: u64,
        }
        for (seed, superinstructions) in modes() {
            let context = Context::create();
            let mut module = parse(&context, source);
            util::set_native_test_target(&module);
            let mut declared = parse(&context, &(BIT_DECLARATIONS.to_owned() + source));
            util::set_native_test_target(&declared);
            let stats = transform(
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                None,
                superinstructions,
            )
            .unwrap();
            transform(
                &mut declared,
                &mut StdRng::seed_from_u64(seed),
                None,
                superinstructions,
            )
            .unwrap();
            // Two arguments, three results, dynamic constant 7, and the legacy
            // fixed i32 struct index 1: it still consumes its original slot.
            assert_eq!(stats.register_slots, 7);
            assert_eq!(stats.bytecode_records, 4);
            assert_eq!(
                (stats.bswap_calls, stats.bitreverse_calls, stats.ctpop_calls),
                (0, 0, 0)
            );
            // Attribute-group numbers are module-local printer identifiers.
            // Compare the instructions and retained bytecode, not those IDs.
            let plain_body = body(&module, "candidate");
            let declared_body = body(&declared, "candidate");
            assert_eq!(
                plain_body.split_once('{').unwrap().1,
                declared_body.split_once('{').unwrap().1
            );
            assert_eq!(globals(&module), globals(&declared));
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                let call = engine
                    .get_function::<unsafe extern "C" fn(*const Pair, u64) -> u64>("candidate")
                    .unwrap();
                let pairs = [
                    Pair { tag: 3, value: 19 },
                    Pair {
                        tag: 5,
                        value: u64::MAX,
                    },
                ];
                for (index, pair) in pairs.iter().enumerate() {
                    assert_eq!(
                        call.call(pairs.as_ptr(), index as u64),
                        pair.value.wrapping_add(7)
                    );
                }
            }
        }
    }

    #[test]
    fn bit_intrinsics_survive_composed_pass_profiles() {
        use super::super::Obfuscator;
        // Public pass entry points read LYRA_SEED. Isolate each seed rather
        // than mutating the process environment while other tests run.
        let Ok(raw_seed) = std::env::var("LYRA_TEST_VM_BITS_SEED") else {
            for seed in [0, 1, 42] {
                let result = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "obfuscator::virtualization::tests::bit_intrinsics_survive_composed_pass_profiles",
                        "--nocapture",
                    ])
                    .env("LYRA_TEST_VM_BITS_SEED", seed.to_string())
                    .env("LYRA_SEED", seed.to_string())
                    .output()
                    .unwrap();
                assert!(
                    result.status.success()
                        && String::from_utf8_lossy(&result.stdout)
                            .contains("test result: ok. 1 passed; 0 failed;"),
                    "composition seed {seed}: {}\n{}",
                    String::from_utf8_lossy(&result.stdout),
                    String::from_utf8_lossy(&result.stderr)
                );
            }
            return;
        };
        let seed = raw_seed.parse::<u64>().unwrap();

        let native = r#"
            define internal i32 @native_leaf(i32 noundef %x) {
                %result = add i32 %x, 3
                ret i32 %result
            }
            define i32 @native(i32 noundef %x) {
            entry:
                %called = call i32 @native_leaf(i32 %x)
                %condition = icmp ult i32 %x, 100
                br i1 %condition, label %yes, label %no
            yes:
                %a = add i32 %called, 7
                %b = xor i32 %a, 13
                %c = mul i32 %b, 3
                %d = sub i32 %c, 9
                br label %join
            no:
                %other = sub i32 %called, 5
                br label %join
            join:
                %result = phi i32 [ %d, %yes ], [ %other, %no ]
                ret i32 %result
            }
        "#;
        let source = BIT_DECLARATIONS.to_owned()
            + &(0..4)
                .map(|i| bit_chain(&format!("f{i}"), "i32 %x"))
                .collect::<String>()
            + native;
        for profile in [
            "branch-call",
            "mba",
            "advanced",
            "constants",
            "all",
            "all-advanced",
        ] {
            let all = profile.starts_with("all");
            // The leaf's noundef parameter proves its arithmetic inputs. The
            // caller's result from that leaf has no such return contract.
            let native_witness = if matches!(profile, "mba" | "advanced") {
                "native_leaf"
            } else {
                "native"
            };
            for superinstructions in [false, true] {
                let context = Context::create();
                let module = parse(&context, &source);
                util::set_native_test_target(&module);
                let mut obfuscator = Obfuscator {
                    context: &context,
                    module,
                };
                if all {
                    obfuscator.apply_array_encoding(false).unwrap();
                    obfuscator
                        .apply_string_encryption(&[], false, false)
                        .unwrap();
                }
                let stats = transform(
                    &mut obfuscator.module,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    superinstructions,
                )
                .unwrap();
                assert_eq!(stats.functions, 4);
                assert_eq!(
                    (stats.bswap_calls, stats.bitreverse_calls, stats.ctpop_calls),
                    (4, 4, 4)
                );
                let protected: Vec<_> = (0..4)
                    .map(|i| body(&obfuscator.module, &format!("f{i}")))
                    .collect();
                let code = globals(&obfuscator.module);
                let original_native = body(&obfuscator.module, native_witness);
                if matches!(profile, "mba" | "advanced") {
                    let leaf = obfuscator.module.get_function(native_witness).unwrap();
                    assert_eq!(
                        super::super::mba::collect_targets(&context, &leaf, None).len(),
                        1,
                        "the native leaf must remain a genuinely eligible MBA witness"
                    );
                }
                if all {
                    obfuscator.apply_function_clone().unwrap();
                    obfuscator.apply_block_outline().unwrap();
                    obfuscator.apply_opaque_predicates(false).unwrap();
                    obfuscator.apply_control_flow_flatten(false, false).unwrap();
                    obfuscator.apply_shuffle_blocks(false).unwrap();
                }
                if all || profile == "branch-call" {
                    obfuscator.apply_indirect_branch().unwrap();
                    if all {
                        obfuscator.apply_indirect_global(false).unwrap();
                    }
                    obfuscator.apply_indirect_call().unwrap();
                }
                if all {
                    obfuscator.apply_gep_offset(false).unwrap();
                }
                if profile == "advanced" || profile == "all-advanced" {
                    obfuscator.apply_advanced_mba().unwrap();
                } else if all || profile == "mba" {
                    obfuscator.apply_mba().unwrap();
                }
                if all || profile == "constants" {
                    obfuscator.apply_constant_blinding(false, false).unwrap();
                }
                let module = obfuscator.module;
                module.verify().unwrap();
                for (i, original) in protected.iter().enumerate() {
                    assert_eq!(&body(&module, &format!("f{i}")), original, "{profile}");
                }
                let after = globals(&module);
                for original in code {
                    assert!(after.contains(&original), "{profile}: changed bytecode");
                }
                // Legacy MBA's per-round random gate may skip this candidate.
                // A no-op is valid, not transformed coverage; semantics and VM
                // body/bytecode preservation are still checked for every seed.
                if profile != "mba" {
                    assert_ne!(body(&module, native_witness), original_native, "{profile}");
                }
                let engine = module
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    type Call = unsafe extern "C" fn(u32) -> u32;
                    for value in [0u32, 1, 99, 100, 0xaaaa_aaaa, u32::MAX] {
                        let swapped = bit_expected("bswap", 32, u64::from(value));
                        let reversed = bit_expected("bitreverse", 32, swapped);
                        let expected = bit_expected("ctpop", 32, reversed) as u32;
                        for i in 0..4 {
                            let call = engine.get_function::<Call>(&format!("f{i}")).unwrap();
                            assert_eq!(call.call(value), expected, "{profile}");
                        }
                        let call = engine.get_function::<Call>("native").unwrap();
                        let called = value.wrapping_add(3);
                        let expected = if value < 100 {
                            (called.wrapping_add(7) ^ 13)
                                .wrapping_mul(3)
                                .wrapping_sub(9)
                        } else {
                            called.wrapping_sub(5)
                        };
                        assert_eq!(call.call(value), expected, "{profile}");
                    }
                }
            }
        }
    }

    #[test]
    fn bit_intrinsics_do_not_relax_callee_address_spaces() {
        for operation in ["bswap", "bitreverse", "ctpop"] {
            let source = format!("declare i32 @llvm.{operation}.i32(i32) addrspace(1)\n")
                + &candidate(
                    "candidate",
                    "",
                    &format!("%bit = call addrspace(1) i32 @llvm.{operation}.i32(i32 %x)"),
                );
            for (seed, superinstructions) in modes() {
                let context = Context::create();
                let mut module = parse(&context, &source);
                let before = module.print_to_string();
                let mut counts = Counts::default();
                let stats = transform(
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    Some(&mut counts),
                    superinstructions,
                )
                .unwrap();
                assert_eq!(stats.functions, 0);
                assert_eq!(
                    (stats.bswap_calls, stats.bitreverse_calls, stats.ctpop_calls),
                    (0, 0, 0)
                );
                assert_eq!(counts.skip_reasons.get("unsupported_instruction"), Some(&1));
                assert_eq!(module.print_to_string(), before);
            }
        }
    }

    #[test]
    fn handler_diversify_all_ops_and_widths_execute_identically() {
        let ops: [(&str, fn(u64, u64, u64) -> u64); 5] = [
            ("add", |a, b, m| a.wrapping_add(b) & m),
            ("sub", |a, b, m| a.wrapping_sub(b) & m),
            ("xor", |a, b, m| (a ^ b) & m),
            ("and", |a, b, m| (a & b) & m),
            ("or", |a, b, m| (a | b) & m),
        ];
        for width in [2u32, 3, 7, 8, 16, 31, 32, 33, 63, 64] {
            let mask = if width == 64 {
                u64::MAX
            } else {
                (1u64 << width) - 1
            };
            let high = 1u64 << (width - 1);
            let samples: Vec<(u64, u64)> = if width <= 3 {
                (0..=mask)
                    .flat_map(|a| (0..=mask).map(move |b| (a, b)))
                    .collect()
            } else {
                vec![
                    (0, 0),
                    (0, 1),
                    (1, 0),
                    (1, 1),
                    (0, mask),
                    (mask, 0),
                    (mask, mask),
                    (high, high),
                    (high, high - 1),
                    (high - 1, 1),
                    (0x5555_5555_5555_5555 & mask, 0xaaaa_aaaa_aaaa_aaaa & mask),
                    (0x1234_5678_9abc_def0 & mask, 0xfedc_ba98_7654_3210 & mask),
                ]
            };
            for (op_name, oracle) in ops {
                let trunc_a = if width == 64 {
                    "%a = add i64 %x, 0".to_owned()
                } else {
                    format!("%a = trunc i64 %x to i{width}")
                };
                let trunc_b = if width == 64 {
                    "%b = add i64 %y, 0".to_owned()
                } else {
                    format!("%b = trunc i64 %y to i{width}")
                };
                let zext_r = if width == 64 {
                    "%out = add i64 %res, 0".to_owned()
                } else {
                    format!("%out = zext i{width} %res to i64")
                };
                let ir = format!(
                    "define i64 @candidate(i64 noundef %x, i64 noundef %y) {{\nentry:\n\
                     {trunc_a}\n{trunc_b}\n%res = {op_name} i{width} %a, %b\n\
                     {zext_r}\nret i64 %out\n}}\n"
                );
                for seed in [0u64, 1, 42] {
                    let context = Context::create();
                    let mut module = parse(&context, &ir);
                    util::set_native_test_target(&module);
                    let stats = transform_with(
                        &mut module,
                        &mut StdRng::seed_from_u64(seed),
                        None,
                        false,
                        true,
                    )
                    .unwrap();
                    assert_eq!(stats.functions, 1);
                    assert!(stats.diversified_handlers >= 1, "{op_name} i{width}");
                    assert!(stats.diversified_sites >= 1, "{op_name} i{width}");
                    let printed = module.print_to_string().to_string();
                    assert!(printed.contains("vm.handler.div"), "{op_name} i{width}");
                    assert!(!printed.contains("freeze"), "{op_name} i{width}");
                    let engine = module
                        .create_jit_execution_engine(OptimizationLevel::Aggressive)
                        .unwrap();
                    unsafe {
                        let f = engine
                            .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("candidate")
                            .unwrap();
                        for &(a, b) in &samples {
                            assert_eq!(
                                f.call(a, b),
                                oracle(a, b, mask),
                                "{op_name} i{width} seed={seed} ({a:#x}, {b:#x})"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn handler_diversify_splits_repeated_shapes_into_distinct_variants() {
        let ir = "\
            define i32 @candidate(i32 noundef %x, i32 noundef %y) {\n\
            entry:\n\
              %s1 = add i32 %x, %y\n\
              %s2 = add i32 %s1, 11\n\
              %s3 = add i32 %s2, %x\n\
              %s4 = add i32 %s3, %y\n\
              ret i32 %s4\n\
            }\n";
        for seed in [0u64, 1, 42] {
            let context = Context::create();
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let stats = transform_with(
                &mut module,
                &mut StdRng::seed_from_u64(seed),
                None,
                false,
                true,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            assert_eq!(stats.diversified_handlers, 2);
            assert_eq!(stats.diversified_variants, 1);
            assert_eq!(stats.diversified_sites, 4);
            let func = module.get_function("candidate").unwrap();
            let div_blocks: Vec<String> = func
                .get_basic_blocks()
                .into_iter()
                .filter(|b| {
                    b.get_name()
                        .to_str()
                        .unwrap_or("")
                        .starts_with("vm.handler.div")
                })
                .map(|b| {
                    b.get_instructions()
                        .map(|i| format!("{:?}", i.get_opcode()))
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .collect();
            assert_eq!(div_blocks.len(), 2);
            let engine = module
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                let f = engine
                    .get_function::<unsafe extern "C" fn(u32, u32) -> u32>("candidate")
                    .unwrap();
                for (x, y) in [
                    (0u32, 0u32),
                    (1, 2),
                    (u32::MAX, 1),
                    (0x8000_0000, 0x7fff_ffff),
                ] {
                    let expected = x
                        .wrapping_add(y)
                        .wrapping_add(11)
                        .wrapping_add(x)
                        .wrapping_add(y);
                    assert_eq!(f.call(x, y), expected);
                }
            }
        }
    }

    #[test]
    fn handler_diversify_isolates_unproven_operands_and_i1() {
        let ir = "\
            define i32 @candidate(i32 noundef %x, i32 %unproven, ptr %p) {\n\
            entry:\n\
              %def_add = add i32 %x, 5\n\
              %raw_load = load i32, ptr %p, align 4\n\
              %unproven_add1 = add i32 %raw_load, %x\n\
              %unproven_add2 = add i32 %unproven, %def_add\n\
              %nd_load = load i32, ptr %p, align 4, !noundef !0\n\
              %def_xor = xor i32 %nd_load, %x\n\
              %cmp = icmp eq i32 %x, 0\n\
              %bit = xor i1 %cmp, true\n\
              %bit32 = zext i1 %bit to i32\n\
              %mix1 = add i32 %unproven_add1, %unproven_add2\n\
              %mix2 = xor i32 %mix1, %def_xor\n\
              %out = add i32 %mix2, %bit32\n\
              ret i32 %out\n\
            }\n\
            !0 = !{}\n";
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let stats = transform_with(
            &mut module,
            &mut StdRng::seed_from_u64(42),
            None,
            false,
            true,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        // Only %def_add and %def_xor have conservatively proven-defined operands (and width > 1).
        assert_eq!(stats.diversified_handlers, 2);
        assert_eq!(stats.diversified_variants, 0);
        assert_eq!(stats.diversified_sites, 2);
        let func = module.get_function("candidate").unwrap();
        let ordinary_add_handlers = func
            .get_basic_blocks()
            .into_iter()
            .filter(|b| {
                let name = b.get_name().to_str().unwrap_or("");
                name.starts_with("vm.handler")
                    && !name.starts_with("vm.handler.div")
                    && b.get_instructions()
                        .filter(|i| i.get_opcode() == InstructionOpcode::Add)
                        .count()
                        == 2 // source add + vm.next add
            })
            .count();
        assert_eq!(
            ordinary_add_handlers, 1,
            "unproven add sites must remain on an undiversified handler"
        );
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let f = engine
                .get_function::<unsafe extern "C" fn(u32, u32, *const u32) -> u32>("candidate")
                .unwrap();
            for (x, u, mem) in [(0u32, 7u32, 13u32), (9, u32::MAX, 0x1234_5678)] {
                let def_add = x.wrapping_add(5);
                let u1 = mem.wrapping_add(x);
                let u2 = u.wrapping_add(def_add);
                let def_xor = mem ^ x;
                let bit32 = u32::from(x != 0);
                let expected = (u1.wrapping_add(u2) ^ def_xor).wrapping_add(bit32);
                assert_eq!(f.call(x, u, &mem), expected);
            }
        }
    }

    #[test]
    fn handler_diversify_respects_budget_and_composes_with_superinstructions() {
        // 10 distinct proven-defined shapes: 5 ops on i32 + 5 ops on i64 => cap at 8 diversified ops.
        let capped_ir = "\
            define i64 @candidate(i64 noundef %x, i64 noundef %y) {\n\
            entry:\n\
              %a1 = add i64 %x, %y\n\
              %a2 = sub i64 %a1, %y\n\
              %a3 = xor i64 %a2, %x\n\
              %a4 = and i64 %a3, %y\n\
              %a5 = or i64 %a4, %x\n\
              %t1 = trunc i64 %a5 to i32\n\
              %t2 = trunc i64 %y to i32\n\
              %b1 = add i32 %t1, %t2\n\
              %b2 = sub i32 %b1, %t2\n\
              %b3 = xor i32 %b2, %t1\n\
              %b4 = and i32 %b3, %t2\n\
              %b5 = or i32 %b4, %t1\n\
              %z = zext i32 %b5 to i64\n\
              %out = add i64 %a5, %z\n\
              ret i64 %out\n\
            }\n";
        for superinstructions in [false, true] {
            for seed in [0u64, 1, 42] {
                let context = Context::create();
                let mut module = parse(&context, capped_ir);
                util::set_native_test_target(&module);
                let stats = transform_with(
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    superinstructions,
                    true,
                )
                .unwrap();
                assert_eq!(stats.functions, 1);
                assert!(stats.diversified_handlers <= 8);
                assert!(stats.diversified_handlers > 0);
                assert!(stats.diversified_sites > 0);
                if superinstructions {
                    assert!(stats.superinstructions > 0);
                }
                let engine = module
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    let f = engine
                        .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("candidate")
                        .unwrap();
                    for (x, y) in [
                        (0u64, 0u64),
                        (17, 42),
                        (u64::MAX, 1),
                        (0x8000_0000_0000_0001, 0x1234_5678_9abc_def0),
                    ] {
                        let a1 = x.wrapping_add(y);
                        let a2 = a1.wrapping_sub(y);
                        let a3 = a2 ^ x;
                        let a4 = a3 & y;
                        let a5 = a4 | x;
                        let t1 = a5 as u32;
                        let t2 = y as u32;
                        let b1 = t1.wrapping_add(t2);
                        let b2 = b1.wrapping_sub(t2);
                        let b3 = b2 ^ t1;
                        let b4 = b3 & t2;
                        let b5 = b4 | t1;
                        let expected = a5.wrapping_add(u64::from(b5));
                        assert_eq!(
                            f.call(x, y),
                            expected,
                            "super={superinstructions} seed={seed}"
                        );
                    }
                }
            }
        }
        // Non-commutative Forward=1 superinstruction: Second = sub(y, First)
        let fwd1_ir = "\
            define i32 @candidate(i32 noundef %x, i32 noundef %y) {\n\
            entry:\n\
              %p1 = add i32 %x, 9\n\
              %p2 = sub i32 %y, %p1\n\
              %p3 = xor i32 %p2, %x\n\
              %p4 = sub i32 100, %p3\n\
              ret i32 %p4\n\
            }\n";
        let context = Context::create();
        let mut module = parse(&context, fwd1_ir);
        util::set_native_test_target(&module);
        let stats = transform_with(
            &mut module,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
        )
        .unwrap();
        assert_eq!(stats.superinstructions, 2);
        assert_eq!(stats.diversified_handlers, 2);
        assert_eq!(stats.diversified_sites, 2);
        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let f = engine
                .get_function::<unsafe extern "C" fn(u32, u32) -> u32>("candidate")
                .unwrap();
            for (x, y) in [
                (0u32, 0u32),
                (5, 20),
                (u32::MAX, 3),
                (0x7fff_ffff, 0x8000_0000),
            ] {
                let p1 = x.wrapping_add(9);
                let p2 = y.wrapping_sub(p1);
                let p3 = p2 ^ x;
                let expected = 100u32.wrapping_sub(p3);
                assert_eq!(f.call(x, y), expected);
            }
        }
    }

    #[test]
    fn handler_diversify_is_deterministic_and_preserves_legacy_output_when_off() {
        let ir = "\
            define i32 @candidate(i32 noundef %x, i32 noundef %y) {\n\
            entry:\n\
              %a = add i32 %x, %y\n\
              %b = xor i32 %a, %x\n\
              %c = sub i32 %b, %y\n\
              %d = add i32 %c, 7\n\
              ret i32 %d\n\
            }\n";
        let mut outputs = Vec::new();
        for seed in [0u64, 1, 42] {
            let context = Context::create();
            let mut first = parse(&context, ir);
            let mut second = parse(&context, ir);
            let s1 = transform_with(
                &mut first,
                &mut StdRng::seed_from_u64(seed),
                None,
                false,
                true,
            )
            .unwrap();
            let s2 = transform_with(
                &mut second,
                &mut StdRng::seed_from_u64(seed),
                None,
                false,
                true,
            )
            .unwrap();
            assert_eq!(first.print_to_string(), second.print_to_string());
            assert_eq!(s1.diversified_handlers, s2.diversified_handlers);
            assert_eq!(s1.diversified_variants, s2.diversified_variants);
            assert_eq!(s1.diversified_sites, s2.diversified_sites);
            outputs.push(first.print_to_string().to_string());
        }
        assert_ne!(outputs[0], outputs[1]);
        assert_ne!(outputs[1], outputs[2]);
    }

    #[test]
    fn funnel_shift_minmax_and_abs_execute_across_scalar_widths_and_modifiers() {
        let ir = "\
            declare i1 @llvm.fshl.i1(i1, i1, i1)\n\
            declare i7 @llvm.fshr.i7(i7, i7, i7)\n\
            declare i32 @llvm.fshl.i32(i32, i32, i32)\n\
            declare i64 @llvm.fshr.i64(i64, i64, i64)\n\
            declare i8 @llvm.smin.i8(i8, i8)\n\
            declare i8 @llvm.smax.i8(i8, i8)\n\
            declare i16 @llvm.umin.i16(i16, i16)\n\
            declare i16 @llvm.umax.i16(i16, i16)\n\
            declare i32 @llvm.abs.i32(i32, i1 immarg)\n\
            declare i64 @llvm.abs.i64(i64, i1 immarg)\n\
            define i64 @candidate(i64 noundef %a, i64 noundef %b, i64 noundef %s) {\n\
            entry:\n\
              %a1 = trunc i64 %a to i1\n\
              %b1 = trunc i64 %b to i1\n\
              %s1 = trunc i64 %s to i1\n\
              %f1 = call i1 @llvm.fshl.i1(i1 %a1, i1 %b1, i1 %s1)\n\
              %a7 = trunc i64 %a to i7\n\
              %b7 = trunc i64 %b to i7\n\
              %s7 = trunc i64 %s to i7\n\
              %f7 = call i7 @llvm.fshr.i7(i7 %a7, i7 %b7, i7 %s7)\n\
              %a32 = trunc i64 %a to i32\n\
              %b32 = trunc i64 %b to i32\n\
              %s32 = trunc i64 %s to i32\n\
              %f32 = call i32 @llvm.fshl.i32(i32 %a32, i32 %b32, i32 %s32)\n\
              %f64 = call i64 @llvm.fshr.i64(i64 %a, i64 %b, i64 %s)\n\
              %a8 = trunc i64 %a to i8\n\
              %b8 = trunc i64 %b to i8\n\
              %lo8 = call i8 @llvm.smin.i8(i8 %a8, i8 %b8)\n\
              %hi8 = call i8 @llvm.smax.i8(i8 %a8, i8 %b8)\n\
              %a16 = trunc i64 %a to i16\n\
              %b16 = trunc i64 %b to i16\n\
              %lo16 = call i16 @llvm.umin.i16(i16 %a16, i16 %b16)\n\
              %hi16 = call i16 @llvm.umax.i16(i16 %a16, i16 %b16)\n\
              %abs_wrap = call i32 @llvm.abs.i32(i32 %a32, i1 false)\n\
              %is_min = icmp eq i32 %a32, -2147483648\n\
              br i1 %is_min, label %skip_poison, label %take_poison\n\
            take_poison:\n\
              %abs_strict = call i32 @llvm.abs.i32(i32 %a32, i1 true)\n\
              br label %merge\n\
            skip_poison:\n\
              br label %merge\n\
            merge:\n\
              %abs_pick = phi i32 [ %abs_strict, %take_poison ], [ %abs_wrap, %skip_poison ]\n\
              %abs64 = call i64 @llvm.abs.i64(i64 %b, i1 false)\n\
              %z1 = zext i1 %f1 to i64\n\
              %z7 = zext i7 %f7 to i64\n\
              %z32 = zext i32 %f32 to i64\n\
              %z8a = zext i8 %lo8 to i64\n\
              %z8b = zext i8 %hi8 to i64\n\
              %z16a = zext i16 %lo16 to i64\n\
              %z16b = zext i16 %hi16 to i64\n\
              %za = zext i32 %abs_wrap to i64\n\
              %zp = zext i32 %abs_pick to i64\n\
              %m1 = add i64 %f64, %z32\n\
              %m2 = xor i64 %m1, %z7\n\
              %m3 = add i64 %m2, %z1\n\
              %m4 = xor i64 %m3, %z8a\n\
              %m5 = add i64 %m4, %z8b\n\
              %m6 = xor i64 %m5, %z16a\n\
              %m7 = add i64 %m6, %z16b\n\
              %m8 = xor i64 %m7, %za\n\
              %m9 = add i64 %m8, %zp\n\
              %out = xor i64 %m9, %abs64\n\
              ret i64 %out\n\
            }\n";
        for superinstructions in [false, true] {
            for handler_diversify in [false, true] {
                let context = Context::create();
                let mut module = parse(&context, ir);
                util::set_native_test_target(&module);
                let stats = transform_with(
                    &mut module,
                    &mut StdRng::seed_from_u64(42),
                    None,
                    superinstructions,
                    handler_diversify,
                )
                .unwrap();
                assert_eq!(stats.functions, 1);
                assert_eq!(stats.funnel_shift_calls, 4);
                assert_eq!(stats.minmax_calls, 4);
                assert_eq!(stats.abs_calls, 3);
                let printed = module.print_to_string().to_string();
                // llvm.abs.i32(..., false) and llvm.abs.i32(..., true) must keep distinct handlers.
                let abs_false = printed
                    .lines()
                    .any(|l| l.contains("@llvm.abs.i32(i32 %vm.value") && l.contains("false)"));
                let abs_true = printed
                    .lines()
                    .any(|l| l.contains("@llvm.abs.i32(i32 %vm.value") && l.contains("true)"));
                assert!(
                    abs_false && abs_true,
                    "missing distinct abs handlers:\n{printed}"
                );
                let engine = module
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    let f = engine
                        .get_function::<unsafe extern "C" fn(u64, u64, u64) -> u64>("candidate")
                        .unwrap();
                    for (a, b, s) in [
                        (0u64, 0u64, 0u64),
                        (0x8000_0000u64, i64::MIN as u64, 7u64),
                        (u64::MAX, 1u64, 65u64),
                        (0x1234_5678_9abc_def1u64, 0xfedc_ba98_7654_3210u64, 19u64),
                        (0x7fff_ffffu64, 0x8000_0000_0000_0001u64, 32u64),
                    ] {
                        let f1 = a & 1;
                        let k7 = (s & 127) % 7;
                        let combined7 = ((a & 127) << 7) | (b & 127);
                        let f7 = (combined7 >> k7) & 127;
                        let k32 = (s as u32) % 32;
                        let f32 = if k32 == 0 {
                            a as u32
                        } else {
                            ((a as u32) << k32) | ((b as u32) >> (32 - k32))
                        };
                        let k64 = (s as u32) % 64;
                        let f64_v = if k64 == 0 {
                            b
                        } else {
                            (b >> k64) | (a << (64 - k64))
                        };
                        let lo8 = (a as i8).min(b as i8) as u8;
                        let hi8 = (a as i8).max(b as i8) as u8;
                        let lo16 = (a as u16).min(b as u16);
                        let hi16 = (a as u16).max(b as u16);
                        let abs_wrap = (a as i32).wrapping_abs() as u32;
                        let abs64 = (b as i64).wrapping_abs() as u64;
                        let m1 = f64_v.wrapping_add(u64::from(f32));
                        let m2 = m1 ^ f7;
                        let m3 = m2.wrapping_add(f1);
                        let m4 = m3 ^ u64::from(lo8);
                        let m5 = m4.wrapping_add(u64::from(hi8));
                        let m6 = m5 ^ u64::from(lo16);
                        let m7 = m6.wrapping_add(u64::from(hi16));
                        let m8 = m7 ^ u64::from(abs_wrap);
                        let m9 = m8.wrapping_add(u64::from(abs_wrap));
                        let expected = m9 ^ abs64;
                        assert_eq!(
                            f.call(a, b, s),
                            expected,
                            "super={superinstructions} div={handler_diversify} ({a:#x},{b:#x},{s})"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn invalid_scalar_intrinsics_reject_transactionally() {
        let cases = [
            (
                "declare i32 @llvm.smul.fix.i32(i32, i32, i32 immarg)\n\
                 define i32 @candidate(i32 %x) {\n\
                 entry:\n\
                   %a = add i32 %x, 1\n\
                   %b = xor i32 %a, 3\n\
                   %c = call i32 @llvm.smul.fix.i32(i32 %b, i32 %x, i32 4)\n\
                   ret i32 %c\n\
                 }\n",
                "unsupported_instruction",
            ),
            (
                "declare i128 @llvm.fshl.i128(i128, i128, i128)\n\
                 define i64 @candidate(i64 %x) {\n\
                 entry:\n\
                   %w = zext i64 %x to i128\n\
                   %r = call i128 @llvm.fshl.i128(i128 %w, i128 %w, i128 7)\n\
                   %t = trunc i128 %r to i64\n\
                   ret i64 %t\n\
                 }\n",
                "unsupported_type",
            ),
            (
                "declare <2 x i32> @llvm.smin.v2i32(<2 x i32>, <2 x i32>)\n\
                 define <2 x i32> @candidate(<2 x i32> %a, <2 x i32> %b) {\n\
                 entry:\n\
                   %r = call <2 x i32> @llvm.smin.v2i32(<2 x i32> %a, <2 x i32> %b)\n\
                   %s = add <2 x i32> %r, %a\n\
                   %t = xor <2 x i32> %s, %b\n\
                   ret <2 x i32> %t\n\
                 }\n",
                "unsupported_type",
            ),
        ];
        for (ir, reason) in cases {
            let context = Context::create();
            let mut module = parse(&context, ir);
            let before = module.print_to_string();
            let mut counts = Counts::default();
            let stats = transform_with(
                &mut module,
                &mut StdRng::seed_from_u64(42),
                Some(&mut counts),
                false,
                false,
            )
            .unwrap();
            assert_eq!(stats.functions, 0);
            assert_eq!(
                (
                    stats.funnel_shift_calls,
                    stats.minmax_calls,
                    stats.abs_calls,
                    stats.bit_scan_calls,
                    stats.sat_arith_calls
                ),
                (0, 0, 0, 0, 0)
            );
            assert_eq!(counts.skip_reasons.get(reason), Some(&1));
            assert_eq!(module.print_to_string(), before);
        }
    }

    #[test]
    fn native_bit_scan_saturating_and_broader_superinstructions_execute() {
        let ir = r#"
            declare i32 @llvm.ctlz.i32(i32, i1 immarg)
            declare i32 @llvm.cttz.i32(i32, i1 immarg)
            declare i64 @llvm.ctlz.i64(i64, i1 immarg)
            declare i32 @llvm.sadd.sat.i32(i32, i32)
            declare i32 @llvm.ssub.sat.i32(i32, i32)
            declare i32 @llvm.uadd.sat.i32(i32, i32)
            declare i32 @llvm.usub.sat.i32(i32, i32)

            define i32 @bit_and_sat_vm(i32 noundef %a, i32 noundef %b) {
            entry:
                %lz = call i32 @llvm.ctlz.i32(i32 %a, i1 false)
                %tz = call i32 @llvm.cttz.i32(i32 %b, i1 false)
                %sa = call i32 @llvm.sadd.sat.i32(i32 %a, i32 %b)
                %ss = call i32 @llvm.ssub.sat.i32(i32 %a, i32 %b)
                %ua = call i32 @llvm.uadd.sat.i32(i32 %a, i32 %b)
                %us = call i32 @llvm.usub.sat.i32(i32 %a, i32 %b)
                %a64 = zext i32 %a to i64
                %lz64 = call i64 @llvm.ctlz.i64(i64 %a64, i1 false)
                %lz64_32 = trunc i64 %lz64 to i32
                %m1 = add i32 %lz, %tz
                %m2 = xor i32 %m1, %sa
                %m3 = add i32 %m2, %ss
                %m4 = xor i32 %m3, %ua
                %m5 = add i32 %m4, %us
                %res = xor i32 %m5, %lz64_32
                ret i32 %res
            }

            define i32 @shift_and_select_super(i32 noundef %a, i32 noundef %b, ptr %p1, ptr %p2) {
            entry:
                %s1 = shl i32 %a, 3
                %x1 = xor i32 %s1, %b
                %s2 = lshr i32 %x1, 2
                %a1 = add i32 %s2, %a
                %s3 = ashr i32 %a1, 1
                %o1 = or i32 %s3, 5
                %cmp_int = icmp slt i32 %a, %b
                %sel_int = select i1 %cmp_int, i32 %o1, i32 %x1
                %cmp_ptr = icmp eq i32 %a, %b
                %sel_ptr = select i1 %cmp_ptr, ptr %p1, ptr %p2
                %loaded = load i32, ptr %sel_ptr, align 4
                %out = add i32 %sel_int, %loaded
                ret i32 %out
            }
        "#;
        for (superinstructions, handler_diversify) in [(false, false), (true, false), (true, true)]
        {
            for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
                let context = Context::create();
                let mut module = parse(&context, ir);
                util::set_native_test_target(&module);
                let baseline = module.clone();
                let reference = baseline.create_jit_execution_engine(level).unwrap();
                let stats = transform_with(
                    &mut module,
                    &mut StdRng::seed_from_u64(42),
                    None,
                    superinstructions,
                    handler_diversify,
                )
                .unwrap();
                assert_eq!(stats.functions, 2);
                assert_eq!(stats.bit_scan_calls, 3);
                assert_eq!(stats.sat_arith_calls, 4);
                if superinstructions {
                    assert!(
                        stats.superinstructions >= 5,
                        "expected shift + icmp/select superinstructions, got {}",
                        stats.superinstructions
                    );
                    let printed = module.print_to_string().to_string();
                    assert!(printed.contains("vm.super.select"));
                    assert!(printed.contains("vm.super.binary"));
                } else {
                    assert_eq!(stats.superinstructions, 0);
                }
                let engine = module.create_jit_execution_engine(level).unwrap();
                unsafe {
                    type BitFn = unsafe extern "C" fn(i32, i32) -> i32;
                    let ref_bit = reference.get_function::<BitFn>("bit_and_sat_vm").unwrap();
                    let obf_bit = engine.get_function::<BitFn>("bit_and_sat_vm").unwrap();
                    for (a, b) in [
                        (0, 0),
                        (0, 1),
                        (1, 0),
                        (i32::MAX, i32::MAX),
                        (i32::MIN, i32::MIN),
                        (i32::MIN, 1),
                        (-1, 1),
                        (0x12345678, -0x01020304),
                    ] {
                        assert_eq!(obf_bit.call(a, b), ref_bit.call(a, b));
                    }
                    type SupFn = unsafe extern "C" fn(i32, i32, *const i32, *const i32) -> i32;
                    let ref_sup = reference
                        .get_function::<SupFn>("shift_and_select_super")
                        .unwrap();
                    let obf_sup = engine
                        .get_function::<SupFn>("shift_and_select_super")
                        .unwrap();
                    let v1 = 111i32;
                    let v2 = 222i32;
                    for (a, b) in [
                        (0, 0),
                        (-5, 10),
                        (10, -5),
                        (42, 42),
                        (i32::MIN, i32::MAX),
                        (i32::MAX, i32::MIN),
                    ] {
                        assert_eq!(obf_sup.call(a, b, &v1, &v2), ref_sup.call(a, b, &v1, &v2));
                    }
                }
            }
        }
    }

    #[test]
    fn keyed_bytecode_encodes_records_blinds_constants_and_preserves_semantics() {
        let context = Context::create();
        let ir = r#"
            define i64 @keyed_mix(i64 noundef %x, i64 noundef %y) memory(none) {
            entry:
                %a = xor i64 %x, 11400714819323198485
                %b = add i64 %a, %y
                %c = mul i64 %b, 2654435761
                %cmp = icmp ugt i64 %c, 3735928559
                br i1 %cmp, label %hi, label %lo
            hi:
                %r1 = xor i64 %c, 305419896
                br label %done
            lo:
                %r2 = add i64 %c, 2271560481
                br label %done
            done:
                %res = phi i64 [ %r1, %hi ], [ %r2, %lo ]
                ret i64 %res
            }
        "#;
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut base_mod = parse(&context, ir);
        util::set_native_test_target(&base_mod);
        let base_stats = transform_with_options(
            &mut base_mod,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(base_stats.keyed_bytecode_words, 0);
        assert_eq!(base_stats.blinded_vm_constants, 0);
        let base_ir = base_mod.print_to_string().to_string();
        assert!(base_ir.contains("2654435761"));

        for seed in [0u64, 1, 42] {
            for (sup, div) in [(false, false), (true, true)] {
                let mut keyed_mod = parse(&context, ir);
                util::set_native_test_target(&keyed_mod);
                let stats = transform_with_options(
                    &mut keyed_mod,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    sup,
                    div,
                    true,
                    false,
                    false,
                )
                .unwrap();
                assert_eq!(stats.functions, 1);
                assert_eq!(stats.keyed_bytecode_words, stats.bytecode_records * 16);
                assert!(stats.blinded_vm_constants >= 4);
                let f = keyed_mod.get_function("keyed_mix").unwrap();
                assert!(f
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm.keyed_bytecode")
                    .is_some());
                let keyed_ir = keyed_mod.print_to_string().to_string();
                assert!(!keyed_ir.contains("2654435761"));
                assert!(!keyed_ir.contains("3735928559"));
                assert!(!keyed_ir.contains("305419896"));
                assert!(!keyed_ir.contains("2271560481"));
                assert!(keyed_ir.contains("vm.key.pc"));
                assert!(keyed_ir.contains("vm.word.dec"));

                let engine = keyed_mod
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    type FnTy = unsafe extern "C" fn(u64, u64) -> u64;
                    let ref_fn = plain_engine.get_function::<FnTy>("keyed_mix").unwrap();
                    let obf_fn = engine.get_function::<FnTy>("keyed_mix").unwrap();
                    for (x, y) in [
                        (0, 0),
                        (1, 2),
                        (u64::MAX, 1),
                        (0x1234_5678_9ABC_DEF0, 0x0FED_CBA9_8765_4321),
                        (0xDEAD_BEEF, 0xCAFE_BABE),
                    ] {
                        assert_eq!(obf_fn.call(x, y), ref_fn.call(x, y));
                    }
                }
            }
        }
    }

    #[test]
    fn nonlinear_vm_handlers_preserve_all_widths_and_compose_with_fusion_and_keyed() {
        let ir = r#"
define i64 @nl_mix(i64 noundef %a, i64 noundef %b) {
entry:
  %a8 = trunc i64 %a to i8
  %b8 = trunc i64 %b to i8
  %s8 = add i8 %a8, %b8
  %x8 = xor i8 %s8, %b8
  %a16 = trunc i64 %a to i16
  %b16 = trunc i64 %b to i16
  %d16 = sub i16 %a16, %b16
  %o16 = or i16 %d16, %b16
  %a32 = trunc i64 %a to i32
  %b32 = trunc i64 %b to i32
  %n32 = and i32 %a32, %b32
  %p32 = add i32 %n32, %b32
  %e8 = zext i8 %x8 to i64
  %e16 = zext i16 %o16 to i64
  %e32 = zext i32 %p32 to i64
  %m0 = xor i64 %a, %e32
  %m1 = add i64 %m0, %e16
  %m2 = sub i64 %m1, %e8
  ret i64 %m2
}
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut linear_mod = parse(&context, ir);
        util::set_native_test_target(&linear_mod);
        let lin_stats = transform_with_options(
            &mut linear_mod,
            &mut StdRng::seed_from_u64(42),
            None,
            false,
            true,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(lin_stats.nonlinear_diversified_handlers, 0);

        for seed in [0u64, 1, 42] {
            for (sup, keyed) in [(false, false), (true, true)] {
                let mut nl_mod = parse(&context, ir);
                util::set_native_test_target(&nl_mod);
                let stats = transform_with_options(
                    &mut nl_mod,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    sup,
                    true,
                    keyed,
                    true,
                    keyed,
                )
                .unwrap();
                assert_eq!(stats.functions, 1);
                assert!(stats.diversified_handlers > 0);
                assert!(stats.nonlinear_diversified_handlers > 0);
                let f = nl_mod.get_function("nl_mix").unwrap();
                assert!(f
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm.nonlinear_handlers")
                    .is_some());
                if !sup && !keyed && seed == 42 {
                    assert!(
                        stats.instructions_added > lin_stats.instructions_added,
                        "nonlinear VM handlers must add polynomial encode/decode instructions"
                    );
                }
                let engine = nl_mod
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    type FnTy = unsafe extern "C" fn(u64, u64) -> u64;
                    let ref_fn = plain_engine.get_function::<FnTy>("nl_mix").unwrap();
                    let obf_fn = engine.get_function::<FnTy>("nl_mix").unwrap();
                    for (x, y) in [
                        (0, 0),
                        (1, 2),
                        (0xFF, 0x01),
                        (0xFFFF, 0x8000),
                        (u64::MAX, 1),
                        (0x1234_5678_9ABC_DEF0, 0x0FED_CBA9_8765_4321),
                        (0xDEAD_BEEF_CAFE_BABE, 0x5555_AAAA_3333_CCCC),
                    ] {
                        assert_eq!(
                            obf_fn.call(x, y),
                            ref_fn.call(x, y),
                            "mismatch seed={seed} sup={sup} keyed={keyed} x={x:#x} y={y:#x}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn opaque_dispatch_shuffles_bytecode_encodes_pcs_and_opcodes_across_loops_and_switches() {
        let ir = r#"
define i32 @opaque_vm_cfg(i32 noundef %n, i32 noundef %mode) {
entry:
  br label %header
header:
  %i = phi i32 [ 0, %entry ], [ %next_i, %latch ]
  %acc = phi i32 [ 17, %entry ], [ %next_acc, %latch ]
  %done = icmp uge i32 %i, %n
  br i1 %done, label %exit, label %dispatch
dispatch:
  %sel = and i32 %mode, 3
  switch i32 %sel, label %c_def [
    i32 0, label %c0
    i32 1, label %c1
    i32 2, label %c2
  ]
c0:
  %v0 = add i32 %acc, %i
  br label %latch
c1:
  %v1 = xor i32 %acc, %i
  %v1b = add i32 %v1, 5
  br label %latch
c2:
  %v2 = sub i32 %acc, %i
  br label %latch
c_def:
  %vd = mul i32 %acc, 3
  %vdb = xor i32 %vd, %i
  br label %latch
latch:
  %next_acc = phi i32 [ %v0, %c0 ], [ %v1b, %c1 ], [ %v2, %c2 ], [ %vdb, %c_def ]
  %next_i = add i32 %i, 1
  br label %header
exit:
  ret i32 %acc
}
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        for seed in [0u64, 1, 42] {
            for (sup, div, nl) in [(false, false, false), (true, true, true)] {
                let mut obf = parse(&context, ir);
                util::set_native_test_target(&obf);
                let stats = transform_with_options(
                    &mut obf,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    sup,
                    div,
                    true,
                    nl,
                    true,
                )
                .unwrap();
                assert_eq!(stats.functions, 1);
                assert_eq!(stats.opaque_dispatch_functions, 1);
                let f = obf.get_function("opaque_vm_cfg").unwrap();
                assert!(f
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm.opaque_dispatch")
                    .is_some());
                let text = obf.print_to_string().to_string();
                assert!(text.contains(".lyra.vm.next"), "missing next table: {text}");
                assert!(
                    text.contains(".lyra.vm.handlers"),
                    "missing indirect handler table: {text}"
                );
                assert!(
                    text.contains("indirectbr ptr"),
                    "missing computed indirectbr dispatch: {text}"
                );
                assert!(
                    !text.contains("switch i32"),
                    "opaque dispatch on supported targets should replace switch with indirectbr: {text}"
                );
                assert!(text.contains("vm.pc.phys"), "missing PC decode: {text}");
                assert!(text.contains("vm.op.disp"), "missing opcode decode: {text}");
                assert!(
                    text.contains("vm.br.mask"),
                    "missing branchless VM PC blend: {text}"
                );
                assert!(
                    !text.contains("add i32 %vm.pc, 1"),
                    "opaque dispatch must not emit sequential PC+1: {text}"
                );
                if nl {
                    // Verify cubic permutation icmp works cleanly when nonlinear handlers are enabled.
                    assert!(text.contains("vm.hdl.addr"));
                }
                let engine = obf
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                unsafe {
                    type FnTy = unsafe extern "C" fn(u32, u32) -> u32;
                    let ref_fn = plain_engine.get_function::<FnTy>("opaque_vm_cfg").unwrap();
                    let obf_fn = engine.get_function::<FnTy>("opaque_vm_cfg").unwrap();
                    for n in [0u32, 1, 2, 5, 19] {
                        for mode in [0u32, 1, 2, 3, 7] {
                            assert_eq!(
                                obf_fn.call(n, mode),
                                ref_fn.call(n, mode),
                                "mismatch seed={seed} sup={sup} n={n} mode={mode}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn skips_lyra_string_helpers_and_global_ctors_without_consuming_vm_budget() {
        let ir = r#"
@llvm.global_ctors = appending global [1 x { i32, ptr, ptr }] [
  { i32, ptr, ptr } { i32 0, ptr @startup_init, ptr null }
]

define internal void @startup_init() {
entry:
  %a = add i32 1, 2
  %b = xor i32 %a, 3
  %c = add i32 %b, 4
  %d = xor i32 %c, 5
  ret void
}

define internal void @__lyra_dec_strings_deadbeef__(ptr %p, i32 %len, i32 %k, i32 %s) {
entry:
  %a = add i32 %len, %k
  %b = xor i32 %a, %s
  %c = add i32 %b, 1
  ret void
}

define internal void @lyra_decrypt_strings_stub_deadbeef() {
entry:
  %a = add i32 7, 8
  %b = xor i32 %a, 9
  %c = add i32 %b, 10
  ret void
}

define i32 @user_f1(i32 noundef %x) {
entry:
  %a = add i32 %x, 11
  %b = xor i32 %a, 22
  %c = mul i32 %b, 3
  ret i32 %c
}

define i32 @user_f2(i32 noundef %x) {
entry:
  %a = add i32 %x, 13
  %b = xor i32 %a, 24
  %c = mul i32 %b, 5
  ret i32 %c
}

define i32 @user_f3(i32 noundef %x) {
entry:
  %a = add i32 %x, 17
  %b = xor i32 %a, 28
  %c = mul i32 %b, 7
  ret i32 %c
}

define i32 @user_f4(i32 noundef %x) {
entry:
  %a = add i32 %x, 19
  %b = xor i32 %a, 30
  %c = mul i32 %b, 9
  ret i32 %c
}
"#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let stats = transform_with_options(
            &mut module,
            &mut StdRng::seed_from_u64(42),
            None,
            false,
            false,
            true,
            false,
            true,
        )
        .unwrap();
        assert_eq!(stats.functions, 4);
        for skipped in [
            "startup_init",
            "__lyra_dec_strings_deadbeef__",
            "lyra_decrypt_strings_stub_deadbeef",
        ] {
            let f = module.get_function(skipped).unwrap();
            assert!(
                f.get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_none(),
                "{skipped} should not consume a VM slot"
            );
        }
        for user in ["user_f1", "user_f2", "user_f3", "user_f4"] {
            let f = module.get_function(user).unwrap();
            assert!(
                f.get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "{user} should be virtualized"
            );
        }
    }

    #[test]
    fn opaque_dispatch_composes_with_array_encode_pure_barriers() {
        let ir = r#"
@tbl = private constant [8 x i32] [i32 101, i32 202, i32 303, i32 404, i32 505, i32 606, i32 707, i32 808], align 4

define i32 @array_and_vm(i32 noundef %x) {
entry:
  %idx = and i32 %x, 7
  %ext = zext i32 %idx to i64
  %ptr = getelementptr inbounds [8 x i32], ptr @tbl, i64 0, i64 %ext
  %v = load i32, ptr %ptr, align 4
  %mix = xor i32 %v, %x
  %out = add i32 %mix, 37
  ret i32 %out
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        crate::obfuscator::array_encoding::apply_with_options(&context, &mut obf, true).unwrap();

        // Legacy VM (without opaque_dispatch) leaves pure-barrier array readers alone.
        let mut legacy = parse(&context, &obf.print_to_string().to_string());
        util::set_native_test_target(&legacy);
        let legacy_stats = transform_with_options(
            &mut legacy,
            &mut StdRng::seed_from_u64(42),
            None,
            false,
            false,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(legacy_stats.functions, 0);

        // Opaque-dispatch VM composes directly with array-encode pure barriers.
        let stats = transform_with_options(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        assert_eq!(stats.opaque_dispatch_functions, 1);
        let f = obf.get_function("array_and_vm").unwrap();
        assert!(f
            .get_string_attribute(AttributeLoc::Function, "lyra.vm.opaque_dispatch")
            .is_some());
        let text = obf.print_to_string().to_string();
        assert!(
            text.contains("asm \"\", \"=r,0\""),
            "pure barrier should survive inside VM handler: {text}"
        );

        let obf_engine = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type FnTy = unsafe extern "C" fn(u32) -> u32;
            let ref_fn = plain_engine.get_function::<FnTy>("array_and_vm").unwrap();
            let obf_fn = obf_engine.get_function::<FnTy>("array_and_vm").unwrap();
            for x in [0u32, 1, 2, 7, 13, 42, 0x12345678, u32::MAX] {
                assert_eq!(obf_fn.call(x), ref_fn.call(x), "mismatch at x={x}");
            }
        }
    }

    #[test]
    fn nonlinear_vm_handlers_encode_equality_icmp_with_cubic_permutation() {
        let ir = r#"
define i32 @vm_eq_check(i32 noundef %x, i64 noundef %y) {
entry:
  %a = xor i32 %x, 1234567
  %small = icmp eq i32 %x, 42
  br i1 %small, label %small_hit, label %check_large
small_hit:
  ret i32 13
check_large:
  %eq32 = icmp eq i32 %a, 987654321
  br i1 %eq32, label %hit, label %miss
hit:
  %ne64 = icmp ne i64 %y, 424242424242
  %sel = select i1 %ne64, i32 7, i32 99
  ret i32 %sel
miss:
  ret i32 0
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        for sup in [false, true] {
            let mut obf = parse(&context, ir);
            util::set_native_test_target(&obf);
            let stats = transform_with_options(
                &mut obf,
                &mut StdRng::seed_from_u64(42),
                None,
                sup,
                true,
                true,
                true,
                true,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            let text = obf.print_to_string().to_string();
            assert!(
                text.contains("vm.icmp.cubic"),
                "expected Rivest cubic permutation icmp for small constant in VM handler (sup={sup}): {text}"
            );
            assert!(
                text.contains("@__lyra_pf_check"),
                "expected RSA-512 point-function helper for non-trivial constants (sup={sup}): {text}"
            );
            assert!(
                text.contains("indirectbr ptr"),
                "expected indirectbr handler dispatch: {text}"
            );
            let engine = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(u32, u64) -> u32;
                let ref_fn = plain_engine.get_function::<FnTy>("vm_eq_check").unwrap();
                let obf_fn = engine.get_function::<FnTy>("vm_eq_check").unwrap();
                let hit_x = 987654321u32 ^ 1234567u32;
                for x in [0u32, 1, 42, hit_x ^ 1, hit_x, u32::MAX] {
                    for y in [0u64, 424242424241, 424242424242, 424242424243, u64::MAX] {
                        assert_eq!(
                            obf_fn.call(x, y),
                            ref_fn.call(x, y),
                            "mismatch sup={sup} x={x} y={y}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn opaque_dispatch_masks_register_file_and_respects_memory_effects() {
        let ir = r#"
define i64 @pure_mix(i64 noundef %a, i32 noundef %b, i16 noundef %c, i8 noundef %d) memory(none) {
entry:
  %c32 = zext i16 %c to i32
  %d32 = zext i8 %d to i32
  %m1 = xor i32 %b, 1658059217
  %m2 = add i32 %m1, %c32
  %m3 = mul i32 %m2, 2654435761
  %m4 = xor i32 %m3, %d32
  %ext = zext i32 %m4 to i64
  %acc = xor i64 %a, %ext
  %cmp = icmp eq i32 %m4, 0
  %out = select i1 %cmp, i64 42, i64 %acc
  ret i64 %out
}

define i32 @mutating_mix(ptr %slot, i32 noundef %x) {
entry:
  %old = load i32, ptr %slot, align 4
  %sum = add i32 %old, %x
  %mix = xor i32 %sum, 305419896
  store i32 %mix, ptr %slot, align 4
  ret i32 %mix
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_options(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
        )
        .unwrap();
        assert_eq!(stats.functions, 2);
        assert!(obf.verify().is_ok());

        let pure_ir = obf
            .get_function("pure_mix")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            pure_ir.contains("vm.rm.salt"),
            "missing dynamic reg salt: {pure_ir}"
        );
        assert!(
            pure_ir.contains("vm.rm.arg.frz"),
            "missing frozen arg salt mix: {pure_ir}"
        );
        assert!(
            pure_ir.contains("vm.reg.enc"),
            "missing register encode: {pure_ir}"
        );
        assert!(
            pure_ir.contains("vm.rm.rdec") || pure_ir.contains("vm.reg.dec"),
            "missing masked register decode: {pure_ir}"
        );
        assert!(
            !pure_ir.contains("llvm.memset"),
            "memory(none) function must not emit volatile memset scrubbing: {pure_ir}"
        );

        let mut_ir = obf
            .get_function("mutating_mix")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            mut_ir.contains("vm.reg.enc"),
            "missing register encode: {mut_ir}"
        );
        assert!(
            mut_ir.contains("llvm.memset.inline"),
            "unrestricted-memory function should inline-scrub integer VM register banks on return without a libcall: {mut_ir}"
        );

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_run = parse(&context, ir);
            util::set_native_test_target(&obf_run);
            transform_with_options(
                &mut obf_run,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
            )
            .unwrap();
            let engine = obf_run.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type PureFn = unsafe extern "C" fn(u64, u32, u16, u8) -> u64;
                type MutFn = unsafe extern "C" fn(*mut u32, u32) -> u32;
                let ref_pure = plain_engine.get_function::<PureFn>("pure_mix").unwrap();
                let obf_pure = engine.get_function::<PureFn>("pure_mix").unwrap();
                for (a, b, c, d) in [
                    (0u64, 0u32, 0u16, 0u8),
                    (0x1122334455667788, 0xdeadbeef, 0x1234, 0xab),
                    (u64::MAX, u32::MAX, u16::MAX, u8::MAX),
                ] {
                    assert_eq!(obf_pure.call(a, b, c, d), ref_pure.call(a, b, c, d));
                }

                let ref_mut = plain_engine.get_function::<MutFn>("mutating_mix").unwrap();
                let obf_mut = engine.get_function::<MutFn>("mutating_mix").unwrap();
                for (init, x) in [(0u32, 1u32), (0x55aa1234, 0x99887766), (u32::MAX, 42)] {
                    let mut r_slot = init;
                    let mut o_slot = init;
                    assert_eq!(obf_mut.call(&mut o_slot, x), ref_mut.call(&mut r_slot, x));
                    assert_eq!(o_slot, r_slot);
                }
            }
        }
    }

    #[test]
    fn homomorphic_affine_domain_and_load_derived_cubic_mba_execute() {
        let ir = r#"
define i32 @homomorphic_loop(ptr %p, i32 %n) {
entry:
  %v0 = load i32, ptr %p, align 4
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %i.next, %latch ]
  %acc = phi i32 [ %v0, %entry ], [ %acc.next, %latch ]
  %t3 = trunc i32 %acc to i3
  %t3m = add i3 %t3, 3
  %t3e = zext i3 %t3m to i32
  %t7 = trunc i32 %acc to i7
  %t7m = mul i7 %t7, 19
  %t7e = zext i7 %t7m to i32
  %mix = xor i32 %t3e, %t7e
  %sel = and i32 %acc, 3
  switch i32 %sel, label %def [
    i32 0, label %c0
    i32 1, label %c1
  ]

c0:
  %a0 = add i32 %acc, %mix
  %m0 = mul i32 %a0, 668265261
  br label %latch

c1:
  %a1 = sub i32 %acc, %mix
  br label %latch

def:
  %a2 = xor i32 %acc, %mix
  br label %latch

latch:
  %acc.next = phi i32 [ %m0, %c0 ], [ %a1, %c1 ], [ %a2, %def ]
  %i.next = add i32 %i, 1
  %done = icmp eq i32 %i.next, %n
  br i1 %done, label %exit, label %loop

exit:
  %hit = icmp eq i32 %acc.next, 2083629541
  %out = select i1 %hit, i32 777, i32 %acc.next
  ret i32 %out
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_options(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        assert!(
            stats.nonlinear_diversified_handlers > 0,
            "opaque-dispatch freeze should diversify load-derived ops"
        );
        assert!(obf.verify().is_ok());

        let func_ir = obf
            .get_function("homomorphic_loop")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            func_ir.contains("vm.aff.a"),
            "missing affine multiplier: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.aff.b"),
            "missing per-write affine offset: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.nonces"),
            "missing rolling nonce storage: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.rm.step"),
            "missing rolling step cell: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.aff.const"),
            "missing pre-multiplied affine constants: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.aff.add.fix"),
            "missing homomorphic add: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.aff.sub.fix"),
            "missing homomorphic sub: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.aff.mul.fix"),
            "missing homomorphic mul: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.aff.sw.imm"),
            "missing homomorphic switch immediate: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.aff.sel"),
            "missing homomorphic select: {func_ir}"
        );
        assert!(
            func_ir.matches("llvm.memset.inline").count() >= 3,
            "expected inline scrubbing of data, nonce, and step allocas: {func_ir}"
        );
        assert!(
            !func_ir.contains("2083629541") && !func_ir.contains("668265261"),
            "affine-domain constants must not appear in plaintext IR: {func_ir}"
        );
        assert!(
            func_ir.matches("vm.icmp.cubic").count() >= 2,
            "expected cubic icmp for both load-derived icmp and switch cases: {func_ir}"
        );

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_run = parse(&context, ir);
            util::set_native_test_target(&obf_run);
            transform_with_options(
                &mut obf_run,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
            )
            .unwrap();
            let engine = obf_run.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type LoopFn = unsafe extern "C" fn(*const u32, u32) -> u32;
                let ref_fn = plain_engine
                    .get_function::<LoopFn>("homomorphic_loop")
                    .unwrap();
                let obf_fn = engine.get_function::<LoopFn>("homomorphic_loop").unwrap();
                for init in [0u32, 1, 7, 0x12345678, 0x7c31a9e5, u32::MAX] {
                    for n in [1u32, 2, 5, 11] {
                        assert_eq!(obf_fn.call(&init, n), ref_fn.call(&init, n));
                    }
                }
            }
        }
    }

    #[test]
    fn superdag_fusion_and_feistel_coupled_dynamic_nonces_execute() {
        let ir = r#"
declare i32 @llvm.fshl.i32(i32, i32, i32)

define i32 @superdag_diamond(i64 noundef %key, i32 noundef %salt) memory(none) {
entry:
  %lo = trunc i64 %key to i32
  %hi64 = lshr i64 %key, 32
  %hi = trunc i64 %hi64 to i32
  %x0 = xor i32 %lo, 608135816
  %r0 = call i32 @llvm.fshl.i32(i32 %x0, i32 %x0, i32 11)
  %s0 = lshr i32 %lo, 7
  %t0 = xor i32 %r0, %s0
  %bar = call i32 asm "", "=r,0"(i32 %t0) #0
  %d1 = mul i32 %bar, 668265261
  %d2 = lshr i32 %d1, 5
  %d3 = xor i32 %d1, %d2
  %d4 = lshr i32 %d1, 13
  %d5 = xor i32 %d3, %d4
  %mix = add i32 %d5, %hi
  %p0 = add i32 %salt, 17
  %p1 = mul i32 %p0, 31
  %p2 = sub i32 %p1, %salt
  %comb = xor i32 %mix, %p2
  %eq = icmp eq i32 %comb, 2083629541
  %out = select i1 %eq, i32 1, i32 %comb
  ret i32 %out
}

attributes #0 = { nounwind memory(none) willreturn }
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_options(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        assert!(
            stats.superinstructions > 0,
            "expected multi-op SuperDag fusion"
        );
        assert!(
            stats.unfused_bytecode_records > stats.bytecode_records + stats.superinstructions,
            "expected >2-op SuperDag compression (records={}, super={}, unfused={})",
            stats.bytecode_records,
            stats.superinstructions,
            stats.unfused_bytecode_records
        );
        assert!(obf.verify().is_ok());

        let func_ir = obf
            .get_function("superdag_diamond")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            func_ir.contains("vm.super.dag"),
            "missing SuperDag handler block: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.rm.fh"),
            "missing Feistel nonce coupling hash: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.nperm"),
            "missing invocation-dynamic nonce address permutation: {func_ir}"
        );
        assert!(
            func_ir.contains("@__lyra_pf_check"),
            "missing RSA-512 point-function check inside fused handler: {func_ir}"
        );
        assert!(
            !func_ir.contains("llvm.memset"),
            "memory(none) function must not emit volatile memset scrubbing: {func_ir}"
        );
        assert!(
            !func_ir.contains("2083629541") && !func_ir.contains("668265261"),
            "affine constants must not appear in plaintext IR: {func_ir}"
        );

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_run = parse(&context, ir);
            util::set_native_test_target(&obf_run);
            transform_with_options(
                &mut obf_run,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
            )
            .unwrap();
            let engine = obf_run.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type DagFn = unsafe extern "C" fn(u64, u32) -> u32;
                let ref_fn = plain_engine
                    .get_function::<DagFn>("superdag_diamond")
                    .unwrap();
                let obf_fn = engine.get_function::<DagFn>("superdag_diamond").unwrap();
                for key in [0u64, 1, 0x123456789abcdef0, 0xdeadbeefcafebabe, u64::MAX] {
                    for salt in [0u32, 1, 42, 0x7fffffff, u32::MAX] {
                        assert_eq!(obf_fn.call(key, salt), ref_fn.call(key, salt));
                    }
                }
            }
        }
    }

    #[test]
    fn dual_share_masked_superdag_klimov_shamir_icmp_and_dispatch_tag_execute() {
        let ir = r#"
declare i32 @llvm.fshl.i32(i32, i32, i32)
declare i32 @llvm.fshr.i32(i32, i32, i32)

define i32 @tier7_masked_ks(i64 %key, i32 %salt) #0 {
entry:
  %lo = trunc i64 %key to i32
  %hi64 = lshr i64 %key, 32
  %hi = trunc i64 %hi64 to i32
  %b8 = trunc i32 %lo to i8
  %b16 = trunc i32 %hi to i16
  %a0 = add i32 %lo, 305419896
  %x0 = xor i32 %a0, 19088743
  %r0 = call i32 @llvm.fshl.i32(i32 %x0, i32 %x0, i32 7)
  %r1 = call i32 @llvm.fshr.i32(i32 %hi, i32 %hi, i32 5)
  %m0 = mul i32 %r0, 1664525
  %m1 = sub i32 %m0, %r1
  %o0 = or i32 %m1, 13
  %n0 = and i32 %o0, %salt
  %s0 = shl i32 %n0, 3
  %s1 = lshr i32 %m1, 9
  %comb32 = xor i32 %s0, %s1
  %eq8 = icmp eq i8 %b8, 90
  %eq16 = icmp eq i16 %b16, 48879
  %eq32 = icmp eq i32 %comb32, 2083629541
  %k_mix = xor i64 %key, 11400714819323198485
  %eq64 = icmp eq i64 %k_mix, -7255825062564145649
  %z8 = zext i1 %eq8 to i32
  %z16 = zext i1 %eq16 to i32
  %z32 = zext i1 %eq32 to i32
  %z64 = zext i1 %eq64 to i32
  %t1 = shl i32 %z16, 1
  %t2 = shl i32 %z32, 2
  %t3 = shl i32 %z64, 3
  %flags0 = or i32 %z8, %t1
  %flags1 = or i32 %t2, %t3
  %flags = or i32 %flags0, %flags1
  %out = xor i32 %comb32, %flags
  ret i32 %out
}

attributes #0 = { nounwind memory(none) willreturn }
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_options(
            &mut obf,
            &mut StdRng::seed_from_u64(77),
            None,
            true,
            true,
            true,
            true,
            true,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        assert!(obf.verify().is_ok());

        let mod_ir = obf.print_to_string().to_string();
        let func_ir = obf
            .get_function("tier7_masked_ks")
            .unwrap()
            .print_to_string()
            .to_string();

        // Dual-share masked SuperDag + multiplicative-affine Boolean storage.
        assert!(
            func_ir.contains("vm.b2a.u"),
            "missing Boolean->Additive conversion"
        );
        assert!(
            mod_ir.contains("vm.a2b.c") && mod_ir.contains("vm.a2b.gn"),
            "missing Kogge-Stone Additive->Boolean conversion"
        );
        assert!(
            func_ir.contains("vm.rm.mul"),
            "missing multiplicative storage encode"
        );
        assert!(
            func_ir.contains("vm.rm.unmul"),
            "missing multiplicative storage decode"
        );
        assert!(
            func_ir.contains("vm.disp.pm32")
                && func_ir.contains("vm.disp.pm64")
                && func_ir.contains("vm.rm.ss")
                && func_ir.contains("vm.msk.pc"),
            "missing per-PC and per-slot dynamic write-mask coupling"
        );
        // Keyed per-pool constant-init loops (outlined into shared runtime helper).
        assert!(
            func_ir.contains("@__lyra_vm_cinit_") && mod_ir.contains("vm.cinit.loop"),
            "missing keyed constant-init helper call/loop"
        );
        assert!(
            mod_ir.contains(".lyra.vm.cidx.") && mod_ir.contains(".lyra.vm.cval."),
            "missing private keyed constant-init tables"
        );
        // 7-step Klimov-Shamir quadratic + xorshift bijection for constant ICmps.
        assert!(
            func_ir.contains("vm.bij.ks1"),
            "missing Klimov-Shamir stage 1"
        );
        assert!(
            func_ir.contains("vm.bij.ks2"),
            "missing Klimov-Shamir stage 2"
        );
        assert!(
            func_ir.contains("vm.bij.tgt"),
            "missing blinded bijective target"
        );
        // Dispatch-entangled periodic keyed additive TagCell.
        assert!(
            func_ir.contains("vm.disp.cnt"),
            "missing dispatch counter PHI"
        );
        assert!(
            func_ir.contains("vm.tag.chk"),
            "missing periodic dispatch tag check"
        );
        assert!(
            func_ir.contains("vm.tag.loop"),
            "missing tag verification loop"
        );
        assert!(
            func_ir.contains("vm.disp.tag"),
            "missing dispatch key tag mixing"
        );
        assert!(
            func_ir.contains("@__lyra_vm_zinit_") && mod_ir.contains("vm.zinit.loop"),
            "missing pure nonce zero-init helper call/loop"
        );
        assert!(
            func_ir.contains("vm.tag.ps"),
            "missing blinded per-pool tag salt"
        );
        // Memory-effect contract: zero llvm.memset in memory(none) functions.
        assert!(
            !func_ir.contains("llvm.memset"),
            "memory(none) function must not emit llvm.memset"
        );
        // Plaintext compare constants must not leak in module IR.
        for leaked in ["2083629541", "-7255825062564145649", "48879", "305419896"] {
            assert!(
                !mod_ir.contains(leaked),
                "constant {leaked} leaked in plaintext IR"
            );
        }

        // Exact matching key for %eq64 = icmp eq i64 (%key ^ 0x9e3779b97f4a7c15), 0x9b4e21c75a83d60f.
        let match64 = 0x9b4e21c75a83d60fu64 ^ 0x9e3779b97f4a7c15u64;
        let match8_16 = (0xbeefu64 << 32) | 0x5au64;
        let keys = [
            0u64,
            1,
            u64::MAX,
            match64,
            match64 ^ 1,
            match64.wrapping_add(1),
            match64.wrapping_sub(1),
            match64 ^ (1u64 << 63),
            match8_16,
            match8_16 ^ 1,
            match8_16 ^ (1u64 << 32),
            0x123456789abcdef0,
        ];
        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_run = parse(&context, ir);
            util::set_native_test_target(&obf_run);
            transform_with_options(
                &mut obf_run,
                &mut StdRng::seed_from_u64(77),
                None,
                true,
                true,
                true,
                true,
                true,
            )
            .unwrap();
            let engine = obf_run.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type TestFn = unsafe extern "C" fn(u64, u32) -> u32;
                let ref_fn = plain_engine
                    .get_function::<TestFn>("tier7_masked_ks")
                    .unwrap();
                let obf_fn = engine.get_function::<TestFn>("tier7_masked_ks").unwrap();
                for key in keys {
                    for salt in [0u32, 1, 42, 0x7fffffff, 0x80000000, u32::MAX] {
                        assert_eq!(obf_fn.call(key, salt), ref_fn.call(key, salt));
                    }
                }
            }
        }
    }

    #[test]
    fn dispatch_tag_cell_and_nonce_storage_scrubbed_on_effectful_return() {
        let ir = r#"
define i32 @effectful_vm(i32 %x, i32 %y) {
entry:
  %a = add i32 %x, 101
  %b = xor i32 %a, %y
  %c = mul i32 %b, 2654435761
  %eq = icmp eq i32 %c, 1266864399
  %res = select i1 %eq, i32 1, i32 %c
  ret i32 %res
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_options(
            &mut obf,
            &mut StdRng::seed_from_u64(19),
            None,
            true,
            true,
            true,
            true,
            true,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        assert!(obf.verify().is_ok());

        let func_ir = obf
            .get_function("effectful_vm")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            func_ir.contains("llvm.memset.inline") && func_ir.contains("vm.tag.acc"),
            "effectful VM return must volatile-scrub register/nonce/step/tag allocas"
        );
        assert!(
            !func_ir.contains("1266864399"),
            "folded compare constant must not appear in plaintext IR"
        );
        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_run = parse(&context, ir);
            util::set_native_test_target(&obf_run);
            transform_with_options(
                &mut obf_run,
                &mut StdRng::seed_from_u64(19),
                None,
                true,
                true,
                true,
                true,
                true,
            )
            .unwrap();
            let engine = obf_run.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type EffFn = unsafe extern "C" fn(u32, u32) -> u32;
                let ref_fn = plain_engine.get_function::<EffFn>("effectful_vm").unwrap();
                let obf_fn = engine.get_function::<EffFn>("effectful_vm").unwrap();
                for x in [0u32, 1, 42, 0x7fffffff, u32::MAX] {
                    for y in [0u32, 7, 0x12345678, u32::MAX] {
                        assert_eq!(obf_fn.call(x, y), ref_fn.call(x, y));
                    }
                }
            }
        }
    }

    #[test]
    fn opaque_dispatch_rsa_point_function_exactness_determinism_and_diversity() {
        let ir = r#"
define i32 @pf_multi_check(i32 noundef %a, i64 noundef %b, i32 noundef %c) memory(none) {
entry:
  %sm0 = icmp eq i32 %c, 0
  br i1 %sm0, label %ret_sm, label %chk_neg
chk_neg:
  %sm1 = icmp eq i32 %c, -1
  br i1 %sm1, label %ret_neg, label %chk_a
chk_a:
  %a1 = add i32 %a, 19
  %eq32 = icmp eq i32 %a1, 2083629541
  br i1 %eq32, label %chk_b, label %chk_alt
chk_alt:
  %ne32 = icmp ne i32 %a1, 1266864399
  %alt_res = select i1 %ne32, i32 3, i32 77
  ret i32 %alt_res
chk_b:
  %b1 = xor i64 %b, 11400714819323198485
  %eq64 = icmp eq i64 %b1, -7255824250732358129
  br i1 %eq64, label %hit64, label %chk_b_ne
chk_b_ne:
  %ne64 = icmp ne i64 %b, -2401053088876216594
  %res = select i1 %ne64, i32 11, i32 55
  ret i32 %res
hit64:
  ret i32 999
ret_sm:
  ret i32 1
ret_neg:
  ret i32 2
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        // Determinism and seed diversity.
        let run_seed = |s: u64| -> String {
            let mut m = parse(&context, ir);
            util::set_native_test_target(&m);
            let st = transform_with_options(
                &mut m,
                &mut StdRng::seed_from_u64(s),
                None,
                true,
                true,
                true,
                true,
                true,
            )
            .unwrap();
            assert_eq!(st.functions, 1);
            assert!(m.verify().is_ok());
            m.print_to_string().to_string()
        };
        let ir42a = run_seed(42);
        let ir42b = run_seed(42);
        let ir7 = run_seed(7);
        assert_eq!(
            ir42a, ir42b,
            "RSA point-function generation must be deterministic"
        );
        assert_ne!(
            ir42a, ir7,
            "distinct seeds must generate distinct RSA moduli"
        );

        // Exactly 4 non-trivial constants -> 4 distinct [33 x i64] tables; small 0/-1 use Klimov-Shamir.
        for idx in 0..4 {
            assert!(
                ir42a.contains(&format!("pf_multi_check.lyra.pf.{idx}")),
                "missing table {idx}"
            );
        }
        assert!(
            !ir42a.contains("pf_multi_check.lyra.pf.4"),
            "small constants 0 and -1 must not allocate RSA point-function tables"
        );
        assert!(
            ir42a.contains("vm.bij.ks1"),
            "small constants must retain fast Klimov-Shamir folding"
        );
        assert!(
            ir42a.contains("define internal { i64, i64 } @__lyra_pf_check("),
            "missing shared internal RSA point-function helper"
        );
        for leaked in [
            "2083629541",
            "1266864399",
            "-7255824250732358129",
            "-2401053088876216594",
        ] {
            assert!(
                !ir42a.contains(leaked),
                "target constant {leaked} must not appear in plaintext IR"
            );
        }
        // Check all 4 parameter tables in the same function are pairwise distinct
        // and use polymorphic padded lengths (34..=40 words, never legacy 33).
        let tables: Vec<&str> = ir42a
            .lines()
            .filter(|l| l.contains(".lyra.pf.") && l.contains(" x i64]"))
            .collect();
        assert_eq!(tables.len(), 4);
        for t in &tables {
            assert!(
                !t.contains("[33 x i64]"),
                "polymorphic PF table must not use fixed legacy [33 x i64]: {t}"
            );
        }
        let uniq: std::collections::HashSet<&str> = tables
            .iter()
            .map(|l| l.split(" x i64]").nth(1).unwrap())
            .collect();
        assert_eq!(
            uniq.len(),
            4,
            "each site must have an independent RSA modulus"
        );

        // Verify opaque_symbols renames __lyra_pf_check and all .lyra.pf.* tables cleanly.
        {
            let mut m = parse(&context, ir);
            util::set_native_test_target(&m);
            transform_with_options(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
            )
            .unwrap();
            crate::obfuscator::opaque_symbols::apply(&context, &mut m).unwrap();
            assert!(m.verify().is_ok());
            let renamed = m.print_to_string().to_string();
            assert!(!renamed.contains("__lyra_pf_check"));
            assert!(!renamed.contains(".lyra.pf."));
        }

        // Execute JIT at -O0 and -O3 across exact hits, every single-bit flip, and extremes.
        let hit_a = 2083629541u32.wrapping_sub(19);
        let alt_a = 1266864399u32.wrapping_sub(19);
        let hit_b = 0x9b4e21c75a83d60fu64 ^ 0x9e3779b97f4a7c15u64;
        let ne_b = 0xdeadbeefcafebabeu64;
        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf = parse(&context, ir);
            util::set_native_test_target(&obf);
            transform_with_options(
                &mut obf,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
            )
            .unwrap();
            let engine = obf.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type CheckFn = unsafe extern "C" fn(u32, u64, u32) -> u32;
                let ref_fn = plain_engine
                    .get_function::<CheckFn>("pf_multi_check")
                    .unwrap();
                let obf_fn = engine.get_function::<CheckFn>("pf_multi_check").unwrap();
                // Exact hits and small-constant branches
                for (a, b, c) in [
                    (0, 0, 0),
                    (0, 0, u32::MAX),
                    (hit_a, hit_b, 5),
                    (hit_a, ne_b, 5),
                    (hit_a, 0, 5),
                    (alt_a, 0, 5),
                    (u32::MAX, u64::MAX, 5),
                ] {
                    assert_eq!(obf_fn.call(a, b, c), ref_fn.call(a, b, c));
                }
                // Exhaustive single-bit flips around hit_a (32 bits) and hit_b (64 bits)
                for bit in 0..32u32 {
                    let a_flip = hit_a ^ (1u32 << bit);
                    assert_eq!(obf_fn.call(a_flip, hit_b, 5), ref_fn.call(a_flip, hit_b, 5));
                    let alt_flip = alt_a ^ (1u32 << bit);
                    assert_eq!(obf_fn.call(alt_flip, 0, 5), ref_fn.call(alt_flip, 0, 5));
                }
                for bit in 0..64u32 {
                    let b_flip = hit_b ^ (1u64 << bit);
                    assert_eq!(obf_fn.call(hit_a, b_flip, 5), ref_fn.call(hit_a, b_flip, 5));
                    let ne_flip = ne_b ^ (1u64 << bit);
                    assert_eq!(
                        obf_fn.call(hit_a, ne_flip, 5),
                        ref_fn.call(hit_a, ne_flip, 5)
                    );
                }
            }
        }
    }

    #[test]
    fn opaque_dispatch_shared_commit_blocks_and_nonlinear_storage_nonce_tag_execute() {
        let ir = r#"
define i64 @shared_commit_tag_loop(i64 %x, i32 %n) memory(none) {
entry:
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %next_i, %loop ]
  %acc = phi i64 [ %x, %entry ], [ %next_acc, %loop ]
  %i64 = zext i32 %i to i64
  %s1 = add i64 %acc, %i64
  %s2 = xor i64 %s1, 305419896
  %s3 = mul i64 %s2, 2654435761
  %s4 = sub i64 %s3, %acc
  %is_odd = and i32 %i, 1
  %cmp = icmp ne i32 %is_odd, 0
  %sel = select i1 %cmp, i64 %s4, i64 %s3
  %hi = lshr i64 %sel, 17
  %next_acc = xor i64 %sel, %hi
  %next_i = add i32 %i, 1
  %done = icmp uge i32 %next_i, %n
  br i1 %done, label %exit, label %loop

exit:
  ret i64 %next_acc
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::None)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_options(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        assert!(obf.verify().is_ok());

        let func_ir = obf
            .get_function("shared_commit_tag_loop")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            func_ir.contains("vm.commit."),
            "missing shared boolean commit block: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.commit.add."),
            "missing shared additive-to-boolean commit block: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.tag.nsalt") && func_ir.contains("vm.tag.ssalt"),
            "missing invocation-dynamic storage/nonce tag salts: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.tag.term")
                && func_ir.contains("vm.tag.np")
                && func_ir.contains("vm.tag.sp"),
            "missing nonlinear Storage+Nonce TagCell verification: {func_ir}"
        );
        let mod_ir = obf.print_to_string().to_string();
        assert!(
            func_ir.contains("@__lyra_vm_zinit_")
                && mod_ir.contains("vm.zinit.np")
                && mod_ir.contains("vm.zinit.sp"),
            "missing unified Storage+Nonce zero-init helper: {func_ir}"
        );
        assert!(
            func_ir.contains("vm.rm.it"),
            "missing TagCell chaining into rolling StepCell: {func_ir}"
        );
        assert!(
            !func_ir.contains("llvm.memset") && !func_ir.contains("llvm.memcpy"),
            "memory(none) function must stay free of memset/memcpy intrinsics: {func_ir}"
        );

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut run_mod = parse(&context, ir);
            util::set_native_test_target(&run_mod);
            transform_with_options(
                &mut run_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
            )
            .unwrap();
            let engine = run_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type LoopFn = unsafe extern "C" fn(u64, u32) -> u64;
                let ref_fn = plain_engine
                    .get_function::<LoopFn>("shared_commit_tag_loop")
                    .unwrap();
                let obf_fn = engine
                    .get_function::<LoopFn>("shared_commit_tag_loop")
                    .unwrap();
                for &(x, n) in &[
                    (0u64, 1u32),
                    (1, 5),
                    (0x1234_5678_9abc_def0, 16),
                    (u64::MAX, 32),
                    (0xdead_beef_cafe_babe, 64),
                ] {
                    assert_eq!(obf_fn.call(x, n), ref_fn.call(x, n));
                }
            }
        }
    }

    #[test]
    fn vm_opaque_dispatch_folds_nontrivial_switch_cases_into_rsa512_point_functions() {
        let ir = r#"
            define i32 @vm_switch_pf(i64 noundef %cmd, i32 noundef %sub) #0 {
            entry:
                switch i64 %cmd, label %def_outer [
                    i64 -8014060559394316584, label %arm_target
                    i64 881034410676174282, label %arm_alt
                    i64 3, label %arm_small
                ]
            arm_target:
                switch i32 %sub, label %def_inner [
                    i32 341197656, label %hit
                    i32 1688341424, label %inner_alt
                    i32 7, label %inner_small
                ]
            hit:
                ret i32 777
            inner_alt:
                %a = xor i32 %sub, 19
                ret i32 %a
            inner_small:
                %b = add i32 %sub, 100
                ret i32 %b
            def_inner:
                ret i32 -1
            arm_alt:
                %c = add i32 %sub, 42
                ret i32 %c
            arm_small:
                %d = xor i32 %sub, 55
                ret i32 %d
            def_outer:
                %t = trunc i64 %cmd to i32
                %e = xor i32 %t, %sub
                ret i32 %e
            }
            attributes #0 = { nounwind memory(none) }
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::None)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_options(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        assert_eq!((stats.switches, stats.switch_cases), (2, 6));
        let full_ir = obf.print_to_string().to_string();
        assert!(full_ir.contains("@__lyra_pf_check"));
        assert!(full_ir.contains(".lyra.pf.swtbl"));
        assert!(full_ir.contains(".lyra.pf.swp0"));
        // Non-trivial switch case targets must vanish from IR/bytecode.
        assert!(!full_ir.contains("-8014060559394316584"));
        assert!(!full_ir.contains("881034410676174282"));
        assert!(!full_ir.contains("341197656"));
        assert!(!full_ir.contains("1688341424"));
        let fn_ir = body(&obf, "vm_switch_pf");
        assert!(fn_ir.contains("vm.pf.sw.eq"));
        assert!(
            !fn_ir.contains("llvm.memset") && !fn_ir.contains("llvm.memcpy"),
            "memory(none) purity violated: {fn_ir}"
        );

        // Verify opaque_symbols renames __lyra_pf_check and .lyra.pf.sw* globals cleanly.
        {
            let mut renamed_mod = obf.clone();
            super::super::opaque_symbols::apply(&context, &mut renamed_mod).unwrap();
            renamed_mod.verify().unwrap();
            let renamed = renamed_mod.print_to_string().to_string();
            assert!(!renamed.contains("__lyra_pf_check"));
            assert!(!renamed.contains(".lyra.pf.swtbl"));
            assert!(!renamed.contains(".lyra.pf.swp0"));
        }

        const CMD_HIT: u64 = 0x90c8_57eb_575b_5ed8;
        const CMD_ALT: u64 = 0x0c3a_0fca_b68e_3dca;
        const SUB_HIT: u32 = 0x1456_4358;
        const SUB_ALT: u32 = 0x64a2_0bb0;
        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut run_mod = parse(&context, ir);
            util::set_native_test_target(&run_mod);
            transform_with_options(
                &mut run_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
            )
            .unwrap();
            let engine = run_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type SwFn = unsafe extern "C" fn(u64, u32) -> i32;
                let ref_fn = plain_engine.get_function::<SwFn>("vm_switch_pf").unwrap();
                let obf_fn = engine.get_function::<SwFn>("vm_switch_pf").unwrap();
                for &(cmd, sub) in &[
                    (CMD_HIT, SUB_HIT),
                    (CMD_HIT, SUB_ALT),
                    (CMD_HIT, 7),
                    (CMD_HIT, 99),
                    (CMD_ALT, SUB_HIT),
                    (3, 123),
                    (0, 0),
                    (u64::MAX, u32::MAX),
                ] {
                    assert_eq!(obf_fn.call(cmd, sub), ref_fn.call(cmd, sub));
                }
                for bit in 0..64u32 {
                    let flipped = CMD_HIT ^ (1u64 << bit);
                    assert_eq!(obf_fn.call(flipped, SUB_HIT), ref_fn.call(flipped, SUB_HIT));
                }
                for bit in 0..32u32 {
                    let flipped = SUB_HIT ^ (1u32 << bit);
                    assert_eq!(obf_fn.call(CMD_HIT, flipped), ref_fn.call(CMD_HIT, flipped));
                }
            }
        }
    }

    #[test]
    fn vm_opaque_dispatch_prioritizes_complex_functions_over_noise_helpers() {
        let ir = r#"
            define i32 @noise_a(i32 noundef %x) {
            entry:
                %a = xor i32 %x, 999
                %b = add i32 %a, 7
                %c = xor i32 %b, 13
                ret i32 %c
            }
            define i32 @noise_b(i32 noundef %x) {
            entry:
                %a = mul i32 %x, 31
                %b = add i32 %a, 11
                %c = xor i32 %b, 29
                ret i32 %c
            }
            define i32 @core_switch(i32 noundef %x) {
            entry:
                switch i32 %x, label %def [
                    i32 100001, label %a
                    i32 200002, label %b
                ]
            a:
                ret i32 1
            b:
                ret i32 2
            def:
                ret i32 0
            }
            define i32 @core_branch_1(i32 noundef %x, i32 noundef %y) {
            entry:
                %c = icmp eq i32 %x, %y
                br i1 %c, label %t, label %f
            t:
                %r1 = add i32 %x, 5
                ret i32 %r1
            f:
                %r2 = xor i32 %y, 9
                ret i32 %r2
            }
            define i32 @core_branch_2(i32 noundef %x, i32 noundef %y) {
            entry:
                %c = icmp ne i32 %x, 1234567
                br i1 %c, label %t, label %f
            t:
                %r1 = mul i32 %x, 3
                ret i32 %r1
            f:
                %r2 = sub i32 %y, 1
                ret i32 %r2
            }
            define i32 @core_branch_3(i32 noundef %x, i32 noundef %y) {
            entry:
                %c = icmp eq i32 %x, 7654321
                br i1 %c, label %t, label %f
            t:
                %r1 = xor i32 %x, %y
                ret i32 %r1
            f:
                %r2 = add i32 %x, %y
                ret i32 %r2
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let mut counts = Counts::default();
        let stats = transform_with_options(
            &mut module,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts),
            true,
            true,
            true,
            true,
            true,
        )
        .unwrap();
        assert_eq!(stats.functions, DEFAULT_MAX_FUNCTIONS);
        assert_eq!(counts.skip_reasons.get("module_budget"), Some(&2));
        for name in [
            "core_switch",
            "core_branch_1",
            "core_branch_2",
            "core_branch_3",
        ] {
            assert!(
                module
                    .get_function(name)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "{name} should be prioritized over tiny noise helpers"
            );
        }
        for name in ["noise_a", "noise_b"] {
            assert!(
                module
                    .get_function(name)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_none(),
                "{name} should be skipped in favor of complex functions"
            );
        }
    }

    #[test]
    fn vm_opaque_dispatch_copy_jump_and_register_coloring_preserve_cyclic_phis() {
        // Contains BOTH a cyclic PHI swap (%a, %b = %b, %a) AND non-conflicting
        // multi-temporary chains so register coloring and CopyJump are both exercised.
        let ir = r#"
            define i32 @cyclic_phi_loop(i32 noundef %a0, i32 noundef %b0, i32 noundef %n) {
            entry:
                %z = icmp eq i32 %n, 0
                br i1 %z, label %done, label %loop
            loop:
                %a = phi i32 [ %a0, %entry ], [ %b, %body ]
                %b = phi i32 [ %b0, %entry ], [ %next_b, %body ]
                %i = phi i32 [ 0, %entry ], [ %i1, %body ]
                br label %body
            body:
                %t0 = xor i32 %a, 12345
                %t1 = add i32 %t0, %b
                %t2 = mul i32 %t1, 17
                %t3 = xor i32 %t2, %i
                %next_b = add i32 %t3, %a
                %i1 = add i32 %i, 1
                %cont = icmp ult i32 %i1, %n
                br i1 %cont, label %loop, label %done
            done:
                %res = phi i32 [ %a0, %entry ], [ %next_b, %body ]
                ret i32 %res
            }
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::None)
            .unwrap();
        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut run_mod = parse(&context, ir);
            util::set_native_test_target(&run_mod);
            let stats = transform_with_options(
                &mut run_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            let engine = run_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type LoopFn = unsafe extern "C" fn(u32, u32, u32) -> u32;
                let ref_fn = plain_engine
                    .get_function::<LoopFn>("cyclic_phi_loop")
                    .unwrap();
                let obf_fn = engine.get_function::<LoopFn>("cyclic_phi_loop").unwrap();
                for &(a, b, n) in &[
                    (0u32, 0u32, 0u32),
                    (1, 2, 1),
                    (1, 2, 2),
                    (0x1357_9bdf, 0x2468_ace0, 7),
                    (u32::MAX, 0x5555_aaaa, 19),
                ] {
                    assert_eq!(obf_fn.call(a, b, n), ref_fn.call(a, b, n));
                }
            }
        }
    }

    #[test]
    fn vm_opaque_dispatch_supports_freeze_and_expanded_post_array_budget() {
        // Build a ~170-instruction function (>128 legacy cap, <=320 opaque cap)
        // that includes freeze instructions (as emitted by Goubin B2A / select
        // array decoding) and verify it virtualizes cleanly under
        // --vm-opaque-dispatch while legacy --virtualize still rejects it.
        let mut body = String::from("  %f0 = freeze i32 %x\n  %s0 = xor i32 %f0, %y\n");
        let mut prev = "%s0".to_string();
        for i in 1..=55u32 {
            let a = format!("%a{i}");
            let b = format!("%b{i}");
            let c = format!("%c{i}");
            let k1 = i.wrapping_mul(0x9e37_79b9) | 1;
            let k2 = i.wrapping_mul(0x85eb_ca6b) ^ 0x1234_5678;
            body.push_str(&format!(
                "  {a} = add i32 {prev}, {k1}\n  {b} = xor i32 {a}, {k2}\n  {c} = mul i32 {b}, 2654435761\n"
            ));
            prev = c;
        }
        let ir = format!(
            "define i32 @post_array_big(i32 %x, i32 %y) nounwind {{\nentry:\n{body}  ret i32 {prev}\n}}\n"
        );

        let context = Context::create();
        let plain_mod = parse(&context, &ir);
        util::set_native_test_target(&plain_mod);

        // Legacy non-opaque VM must reject (>128 instructions).
        let mut legacy_mod = plain_mod.clone();
        let mut legacy_counts = Counts::default();
        let legacy_stats = transform_with_options(
            &mut legacy_mod,
            &mut StdRng::seed_from_u64(42),
            Some(&mut legacy_counts),
            false,
            false,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(legacy_stats.functions, 0);
        assert_eq!(
            legacy_counts.skip_reasons.get("instruction_budget"),
            Some(&1)
        );

        // Opaque-dispatch VM virtualizes it, compacts pre-color slots <= MAX_REGISTERS,
        // and preserves exact semantics at -O0 and -O3.
        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let plain_run = plain_mod.clone();
            let plain_engine = plain_run.create_jit_execution_engine(opt).unwrap();
            let mut obf_mod = plain_mod.clone();
            let stats = transform_with_options(
                &mut obf_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            assert!(
                stats.register_slots <= MAX_REGISTERS,
                "compacted slots {} must stay <= {}",
                stats.register_slots,
                MAX_REGISTERS
            );
            let obf_engine = obf_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type Fn2 = unsafe extern "C" fn(u32, u32) -> u32;
                let ref_fn = plain_engine.get_function::<Fn2>("post_array_big").unwrap();
                let obf_fn = obf_engine.get_function::<Fn2>("post_array_big").unwrap();
                for &(x, y) in &[
                    (0u32, 0u32),
                    (1, 2),
                    (0x1357_9bdf, 0x2468_ace0),
                    (u32::MAX, 0xdead_beef),
                ] {
                    assert_eq!(obf_fn.call(x, y), ref_fn.call(x, y));
                }
            }
        }
    }

    #[test]
    fn vm_opaque_dispatch_superdag_folds_distinct_constant_shift_counts_safely() {
        let ir = r#"
            define i64 @distinct_shifts(i64 %x, i64 %y) nounwind {
            entry:
                %s1 = shl i64 %x, 1
                %t1 = xor i64 %s1, %y
                %s7 = lshr i64 %t1, 7
                %t2 = add i64 %t1, %s7
                %s15 = lshr i64 %t2, 15
                %t3 = xor i64 %t2, %s15
                %sa = ashr i64 %t3, 3
                %t4 = sub i64 %t3, %sa
                %s2 = shl i64 %t4, 5
                %out = xor i64 %t4, %s2
                ret i64 %out
            }
        "#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let plain_run = plain_mod.clone();
            let plain_engine = plain_run.create_jit_execution_engine(opt).unwrap();
            let mut obf_mod = plain_mod.clone();
            let stats = transform_with_options(
                &mut obf_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            assert!(stats.superinstructions >= 1);
            let obf_engine = obf_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type Fn64 = unsafe extern "C" fn(u64, u64) -> u64;
                let ref_fn = plain_engine
                    .get_function::<Fn64>("distinct_shifts")
                    .unwrap();
                let obf_fn = obf_engine.get_function::<Fn64>("distinct_shifts").unwrap();
                for &(x, y) in &[
                    (0u64, 0u64),
                    (1, 2),
                    (0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210),
                    (u64::MAX, 0x8000_0000_0000_0001),
                ] {
                    assert_eq!(obf_fn.call(x, y), ref_fn.call(x, y));
                }
            }
        }
    }

    #[test]
    fn vm_opaque_dispatch_blinds_commits_and_masks_dynamic_eq() {
        let ir = r#"
            define i32 @dyn_eq_all_widths(i64 %a, i64 %b) nounwind {
            entry:
                %a32 = trunc i64 %a to i32
                %b32 = trunc i64 %b to i32
                %a16 = trunc i64 %a to i16
                %b16 = trunc i64 %b to i16
                %a8 = trunc i64 %a to i8
                %b8 = trunc i64 %b to i8
                %eq64 = icmp eq i64 %a, %b
                %ne32 = icmp ne i32 %a32, %b32
                %eq16 = icmp eq i16 %a16, %b16
                %eq8 = icmp eq i8 %a8, %b8
                %r0 = select i1 %eq64, i32 1, i32 0
                %r1 = select i1 %ne32, i32 2, i32 0
                %r2 = select i1 %eq16, i32 4, i32 0
                %r3 = select i1 %eq8, i32 8, i32 0
                %s0 = add i32 %r0, %r1
                %s1 = add i32 %s0, %r2
                %out = add i32 %s1, %r3
                ret i32 %out
            }

            define i32 @commit_probe(i32 %x, i32 %n) nounwind {
            entry:
                br label %loop
            loop:
                %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
                %acc = phi i32 [ %x, %entry ], [ %nacc, %loop ]
                %nacc = xor i32 %acc, %i
                %ni = add i32 %i, 1
                %done = icmp uge i32 %ni, %n
                br i1 %done, label %exit, label %loop
            exit:
                ret i32 %nacc
            }
        "#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        for nonlinear in [false, true] {
            for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
                let plain_run = plain_mod.clone();
                let plain_engine = plain_run.create_jit_execution_engine(opt).unwrap();
                let mut obf_mod = plain_mod.clone();
                let stats = transform_with_options(
                    &mut obf_mod,
                    &mut StdRng::seed_from_u64(42),
                    None,
                    true,
                    true,
                    true,
                    nonlinear,
                    true,
                )
                .unwrap();
                assert_eq!(stats.functions, 2);
                let text = obf_mod.print_to_string().to_string();
                assert!(
                    text.contains("vm.cb.a"),
                    "expected blinded bool commit:\n{text}"
                );
                assert!(
                    text.contains("vm.cm.bwadj"),
                    "expected commit unblind:\n{text}"
                );
                assert!(
                    text.contains("vm.eq.u"),
                    "expected masked multi-limb dynamic eq:\n{text}"
                );
                assert!(
                    text.contains("vm.eq.rot"),
                    "expected dynamic odd bit-rotation in dynamic eq:\n{text}"
                );
                assert!(
                    text.contains("vm.eq.dbar"),
                    "expected branchless zero-reduction barrier in dynamic eq:\n{text}"
                );
                assert!(
                    text.contains("vm.eq.k"),
                    "expected dynamic odd multiplier:\n{text}"
                );
                assert!(
                    text.contains("vm.rm.unadd") && text.contains("vm.rm.add"),
                    "expected nonlinear mixed Boolean+Additive VM register encoding:\n{text}"
                );
                assert!(
                    !text.contains("vm.aff.cmpl"),
                    "legacy plaintext-XOR dynamic eq must not remain on 8..64-bit widths:\n{text}"
                );
                let fn_ir = obf_mod
                    .get_function("dyn_eq_all_widths")
                    .unwrap()
                    .print_to_string()
                    .to_string();
                assert!(
                    !fn_ir.contains("icmp eq i64") && !fn_ir.contains("icmp ne i64"),
                    "branchless dynamic eq must not emit 64-bit icmp eq/ne in VM dispatcher:\n{fn_ir}"
                );
                let obf_engine = obf_mod.create_jit_execution_engine(opt).unwrap();
                unsafe {
                    type FnEq = unsafe extern "C" fn(u64, u64) -> u32;
                    let ref_fn = plain_engine
                        .get_function::<FnEq>("dyn_eq_all_widths")
                        .unwrap();
                    let obf_fn = obf_engine
                        .get_function::<FnEq>("dyn_eq_all_widths")
                        .unwrap();
                    for &(a, b) in &[
                        (0u64, 0u64),
                        (0, 1),
                        (0x1122_3344_5566_7788, 0x1122_3344_5566_7788),
                        (0x1122_3344_5566_7788, 0x99aa_bbcc_5566_7788),
                        (0x1122_3344_5566_7788, 0x1122_3344_0000_7788),
                        (0x1122_3344_5566_7788, 0x1122_3344_5566_0088),
                        (u64::MAX, u64::MAX),
                        (u64::MAX, u64::MAX - 1),
                        (0x8000_0000_0000_0000, 0),
                    ] {
                        assert_eq!(obf_fn.call(a, b), ref_fn.call(a, b));
                    }
                }
            }
        }
    }

    #[test]
    fn vm_opaque_dispatch_in_memory_constants_lower_on_x86_64() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        use inkwell::values::BasicValueEnum;

        util::init_llvm_test_targets();
        let ir = r#"
define i32 @homomorphic_loop(ptr %p, i32 %n) {
entry:
  %v0 = load i32, ptr %p, align 4
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %i.next, %latch ]
  %acc = phi i32 [ %v0, %entry ], [ %acc.next, %latch ]
  %t3 = trunc i32 %acc to i3
  %t3m = add i3 %t3, 3
  %t3e = zext i3 %t3m to i32
  %t7 = trunc i32 %acc to i7
  %t7m = mul i7 %t7, 19
  %t7e = zext i7 %t7m to i32
  %mix = xor i32 %t3e, %t7e
  %sel = and i32 %acc, 3
  switch i32 %sel, label %def [
    i32 0, label %c0
    i32 1, label %c1
  ]

c0:
  %a0 = add i32 %acc, %mix
  %m0 = mul i32 %a0, 668265261
  br label %latch

c1:
  %a1 = sub i32 %acc, %mix
  br label %latch

def:
  %a2 = xor i32 %acc, %mix
  br label %latch

latch:
  %acc.next = phi i32 [ %m0, %c0 ], [ %a1, %c1 ], [ %a2, %def ]
  %i.next = add i32 %i, 1
  %done = icmp eq i32 %i.next, %n
  br i1 %done, label %exit, label %loop

exit:
  %hit = icmp eq i32 %acc.next, 2083629541
  %out = select i1 %hit, i32 777, i32 %acc.next
  ret i32 %out
}

define i32 @dyn_eq_narrow(i64 %a, i64 %b) {
entry:
  %a32 = trunc i64 %a to i32
  %b32 = trunc i64 %b to i32
  %a16 = trunc i64 %a to i16
  %b16 = trunc i64 %b to i16
  %a8 = trunc i64 %a to i8
  %b8 = trunc i64 %b to i8
  %e32 = icmp eq i32 %a32, %b32
  %e16 = icmp ne i16 %a16, %b16
  %e8 = icmp eq i8 %a8, %b8
  %s0 = select i1 %e32, i32 1, i32 0
  %s1 = select i1 %e16, i32 2, i32 0
  %s2 = select i1 %e8, i32 4, i32 0
  %t0 = add i32 %s0, %s1
  %out = add i32 %t0, %s2
  ret i32 %out
}
"#;
        for triple_name in ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"] {
            let triple = TargetTriple::create(triple_name);
            let target = Target::from_triple(&triple).unwrap();
            let machine = target
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::Static,
                    CodeModel::Large,
                )
                .unwrap();
            let layout = machine.get_target_data().get_data_layout();

            for seed in [0u64, 1, 42] {
                let context = Context::create();
                let mut module = parse(&context, ir);
                module.set_triple(&triple);
                module.set_data_layout(&layout);
                let stats = transform_with_options(
                    &mut module,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    true,
                    true,
                    true,
                    true,
                    true,
                )
                .unwrap();
                assert_eq!(stats.functions, 2);
                assert!(module.verify().is_ok());

                // Every in-memory narrow ConstantInt operand must have zeroed
                // upper APInt bits so SelectionDAG InstrEmitter never emits
                // MO_CImmediate for <= 64-bit immediates.
                for func in module.get_functions() {
                    for bb in func.get_basic_blocks() {
                        for inst in bb.get_instructions() {
                            for op in inst.get_operands().flatten() {
                                if let inkwell::values::Operand::Value(BasicValueEnum::IntValue(
                                    iv,
                                )) = op
                                {
                                    if let Some(raw) = iv.get_zero_extended_constant() {
                                        let bw = iv.get_type().get_bit_width();
                                        if bw < 64 {
                                            let max_val = (1u64 << bw) - 1;
                                            assert!(
                                                raw <= max_val,
                                                "{triple_name} seed {seed}: narrow i{bw} constant has dirty upper APInt bits: {raw:#x} in {inst}"
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Direct in-memory x86-64 object emission (without textual IR
                // round-trip) must succeed at -O3 static/large (MCJIT config).
                let obj = machine
                    .write_to_memory_buffer(&module, FileType::Object)
                    .unwrap();
                assert!(!obj.as_slice().is_empty());
            }
        }
    }

    #[test]
    fn vm_opaque_dispatch_superdag_and_pair_handler_caps_never_overflow_bounds() {
        // Build a ~360-instruction function (>320 prior opaque cap, <=512 Tier 17 cap)
        // mixing many distinct SuperDag shapes and adjacent pair-superinstruction
        // shapes so selectSuperinstructions() must subtract SuperDagHandlerCount
        // from SuperinstructionHandlers and stay within the 24-handler combined cap.
        let mut body = String::from("  %acc0 = xor i32 %x, %y\n");
        let mut prev = "%acc0".to_string();
        let ops = ["add", "sub", "xor", "and", "or", "mul"];
        // Emit 18 distinct 5-op sub-chains separated by memory/volatile-free selects
        // plus 12 distinct adjacent icmp+select pair patterns (~340 insts total).
        for i in 0..18u32 {
            let op1 = ops[(i as usize) % ops.len()];
            let op2 = ops[((i as usize) + 1 + (i as usize) / 6) % ops.len()];
            let op3 = ops[((i as usize) + 2) % ops.len()];
            let k1 = i.wrapping_mul(0x9e37_79b9) | 1;
            let k2 = i.wrapping_mul(0x85eb_ca6b) ^ 0x1357_9bdf;
            let sh = (i % 7) + 1;
            let t1 = format!("%d{i}_1");
            let t2 = format!("%d{i}_2");
            let t3 = format!("%d{i}_3");
            let t4 = format!("%d{i}_4");
            let cmp = format!("%c{i}");
            let sel = format!("%s{i}");
            let pred = match i % 6 {
                0 => "eq",
                1 => "ne",
                2 => "ult",
                3 => "ugt",
                4 => "slt",
                _ => "sgt",
            };
            body.push_str(&format!(
                "  {t1} = {op1} i32 {prev}, {k1}\n\
                 \x20 {t2} = lshr i32 {t1}, {sh}\n\
                 \x20 {t3} = {op2} i32 {t1}, {t2}\n\
                 \x20 {t4} = {op3} i32 {t3}, {k2}\n\
                 \x20 {cmp} = icmp {pred} i32 {t4}, {k1}\n\
                 \x20 {sel} = select i1 {cmp}, i32 {t4}, i32 {t3}\n"
            ));
            prev = sel;
        }
        // Additional distinct binary pairs across i64 to exercise mixed pools and
        // push total source instructions past 320 while keeping <= 512.
        body.push_str(&format!("  %w0 = zext i32 {prev} to i64\n"));
        let mut prev64 = "%w0".to_string();
        for i in 0..24u32 {
            let op1 = ops[(i as usize) % ops.len()];
            let op2 = ops[((i as usize) + 3) % ops.len()];
            let k1 = (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let k2 = (i as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ 0x55aa_55aa_1234_5678;
            let a = format!("%q{i}_a");
            let b = format!("%q{i}_b");
            let c = format!("%q{i}_c");
            let cmp = format!("%qc{i}");
            let sel = format!("%qs{i}");
            let pred = if i % 2 == 0 { "ule" } else { "sge" };
            body.push_str(&format!(
                "  {a} = {op1} i64 {prev64}, {k1}\n\
                 \x20 {b} = {op2} i64 {a}, {k2}\n\
                 \x20 {c} = add i64 {b}, {prev64}\n\
                 \x20 {cmp} = icmp {pred} i64 {c}, {k2}\n\
                 \x20 {sel} = select i1 {cmp}, i64 {c}, i64 {b}\n"
            ));
            prev64 = sel;
        }
        body.push_str(&format!(
            "  %out = trunc i64 {prev64} to i32\n  ret i32 %out\n"
        ));
        let ir = format!("define i32 @many_shapes(i32 %x, i32 %y) nounwind {{\nentry:\n{body}}}\n");

        let context = Context::create();
        let plain_mod = parse(&context, &ir);
        util::set_native_test_target(&plain_mod);

        let plain_run = plain_mod.clone();
        let plain_engine = plain_run
            .create_jit_execution_engine(OptimizationLevel::None)
            .unwrap();
        let mut obf_mod = plain_mod.clone();
        let stats = transform_with_options(
            &mut obf_mod,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        assert!(stats.superinstruction_handlers <= 24);
        assert!(stats.instructions_added <= MAX_ADDED_INSTRUCTIONS_OPAQUE);
        assert!(obf_mod.verify().is_ok());

        let obf_engine = obf_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let orig: inkwell::execution_engine::JitFunction<
                unsafe extern "C" fn(u32, u32) -> u32,
            > = plain_engine.get_function("many_shapes").unwrap();
            let obf: inkwell::execution_engine::JitFunction<unsafe extern "C" fn(u32, u32) -> u32> =
                obf_engine.get_function("many_shapes").unwrap();
            for (x, y) in [(0, 0), (1, 2), (0xdead_beef, 0xcafe_babe), (u32::MAX, 42)] {
                assert_eq!(obf.call(x, y), orig.call(x, y), "mismatch for ({x}, {y})");
            }
        }
    }

    #[test]
    fn vm_skip_loops_excludes_loops_and_transitive_in_loop_callees_while_keeping_cold_paths() {
        let ir = r#"
define internal i32 @deep_in_loop(i32 %x) noinline {
entry:
  %a = xor i32 %x, 1650317971
  %b = add i32 %a, 2971215073
  %c = mul i32 %b, 2654435761
  %d = xor i32 %c, %x
  ret i32 %d
}

define internal i32 @in_loop_helper(i32 %x) noinline {
entry:
  %a = add i32 %x, 101
  %b = call i32 @deep_in_loop(i32 %a)
  %c = xor i32 %b, 305419896
  %d = add i32 %c, %x
  ret i32 %d
}

define internal i32 @cold_pre_loop(i32 %x) noinline {
entry:
  %a = xor i32 %x, 2246822519
  %b = mul i32 %a, 3266489917
  %c = lshr i32 %b, 13
  %d = xor i32 %b, %c
  %e = add i32 %d, 668265263
  ret i32 %e
}

define i32 @hot_loop_driver(i32 %seed, i32 %n) {
entry:
  %init = call i32 @cold_pre_loop(i32 %seed)
  %zero = icmp eq i32 %n, 0
  br i1 %zero, label %done, label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %next_i, %loop ]
  %acc = phi i32 [ %init, %entry ], [ %next_acc, %loop ]
  %step = call i32 @in_loop_helper(i32 %acc)
  %next_acc = xor i32 %step, %i
  %next_i = add i32 %i, 1
  %cont = icmp ult i32 %next_i, %n
  br i1 %cont, label %loop, label %done

done:
  %out = phi i32 [ %init, %entry ], [ %next_acc, %loop ]
  ret i32 %out
}

define i32 @cold_auth_gate(i64 %k) {
entry:
  %a = xor i64 %k, 11400714819323198485
  %b = mul i64 %a, 7046029254386353131
  %eq = icmp eq i64 %b, 11190917226401535503
  %res = select i1 %eq, i32 1, i32 0
  ret i32 %res
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_all_options(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            true,
        )
        .unwrap();
        assert_eq!(stats.skipped_loop_functions, 3);
        assert_eq!(stats.functions, 2);
        assert!(obf.verify().is_ok());

        // Loop driver, direct in-loop helper, and transitive in-loop callee stay native.
        for native_name in ["hot_loop_driver", "in_loop_helper", "deep_in_loop"] {
            let f = obf.get_function(native_name).unwrap();
            assert!(
                !f.get_string_attribute(inkwell::attributes::AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "{native_name} must remain native under --vm-skip-loops"
            );
        }
        // Cold pre-loop callee and loop-free auth gate both get virtualized.
        for vm_name in ["cold_pre_loop", "cold_auth_gate"] {
            let f = obf.get_function(vm_name).unwrap();
            assert!(
                f.get_string_attribute(inkwell::attributes::AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "{vm_name} should be virtualized under --vm-skip-loops"
            );
        }

        let obf_engine = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type DriverFn = unsafe extern "C" fn(u32, u32) -> u32;
            type GateFn = unsafe extern "C" fn(u64) -> u32;
            let ref_driver = plain_engine
                .get_function::<DriverFn>("hot_loop_driver")
                .unwrap();
            let obf_driver = obf_engine
                .get_function::<DriverFn>("hot_loop_driver")
                .unwrap();
            for (s, n) in [(0, 0), (1, 1), (0x1234_5678, 12), (u32::MAX, 5)] {
                assert_eq!(obf_driver.call(s, n), ref_driver.call(s, n));
            }
            let ref_gate = plain_engine
                .get_function::<GateFn>("cold_auth_gate")
                .unwrap();
            let obf_gate = obf_engine.get_function::<GateFn>("cold_auth_gate").unwrap();
            for k in [0u64, 1, 42, u64::MAX] {
                assert_eq!(obf_gate.call(k), ref_gate.call(k));
            }
        }
    }

    #[test]
    fn vm_virtualizes_unused_personality_but_skips_actual_eh_functions() {
        let ir = r#"
declare i32 @dummy_personality(...)
declare i32 @may_throw(i32)

define i32 @rust_style_no_eh(i32 %x, i32 %y) personality ptr @dummy_personality {
entry:
  %a = xor i32 %x, 1650317971
  %b = add i32 %a, %y
  %c = mul i32 %b, 2654435761
  %d = xor i32 %c, 305419896
  ret i32 %d
}

define i32 @real_eh_function(i32 %x) personality ptr @dummy_personality {
entry:
  %v = invoke i32 @may_throw(i32 %x)
       to label %ok unwind label %lpad
ok:
  %r = add i32 %v, 1
  ret i32 %r
lpad:
  %lp = landingpad { ptr, i32 } cleanup
  resume { ptr, i32 } %lp
}
"#;
        let unsupported_eh_ir = r#"
target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-windows-msvc"
declare i32 @__CxxFrameHandler3(...)
declare i32 @may_throw(i32)

define i32 @unsupported_nested_msvc_eh(i32 %x) personality ptr @__CxxFrameHandler3 {
entry:
  %v = invoke i32 @may_throw(i32 %x)
       to label %ok unwind label %catch.dispatch
ok:
  %r = add i32 %v, 1
  ret i32 %r
catch.dispatch:
  %cs = catchswitch within none [label %catch] unwind to caller
catch:
  %cp = catchpad within %cs [ptr null, i32 64, ptr null]
  %v2 = invoke i32 @may_throw(i32 %x) [ "funclet"(token %cp) ]
        to label %c1 unwind label %nested.cleanup
c1:
  catchret from %cp to label %caught
nested.cleanup:
  %ncl = cleanuppad within %cp []
  cleanupret from %ncl unwind to caller
caught:
  ret i32 -1
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        // Legacy non-opaque mode continues to virtualize unused-personality
        // functions while skipping actual EH functions.
        let mut legacy = parse(&context, ir);
        util::set_native_test_target(&legacy);
        let legacy_stats = transform_with_all_options(
            &mut legacy,
            &mut StdRng::seed_from_u64(42),
            None,
            false,
            false,
            false,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(legacy_stats.functions, 1);
        assert!(legacy
            .get_function("rust_style_no_eh")
            .unwrap()
            .get_string_attribute(inkwell::attributes::AttributeLoc::Function, "lyra.vm")
            .is_some());
        assert!(legacy
            .get_function("real_eh_function")
            .unwrap()
            .get_string_attribute(inkwell::attributes::AttributeLoc::Function, "lyra.vm")
            .is_none());

        // Tier 45 opaque-dispatch mode virtualizes clean Itanium EH while
        // failing closed on unsupported catchswitch EH.
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_all_options(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
        )
        .unwrap();
        assert_eq!(stats.functions, 2);
        assert!(obf.verify().is_ok());

        let no_eh = obf.get_function("rust_style_no_eh").unwrap();
        assert!(no_eh
            .get_string_attribute(inkwell::attributes::AttributeLoc::Function, "lyra.vm")
            .is_some());
        let with_eh = obf.get_function("real_eh_function").unwrap();
        assert!(with_eh
            .get_string_attribute(inkwell::attributes::AttributeLoc::Function, "lyra.vm")
            .is_some());

        let mut bad_mod = parse(&context, unsupported_eh_ir);
        let bad_stats = transform_with_all_options(
            &mut bad_mod,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
        )
        .unwrap();
        assert_eq!(bad_stats.functions, 0);
        let bad_eh = bad_mod.get_function("unsupported_nested_msvc_eh").unwrap();
        assert!(bad_eh
            .get_string_attribute(inkwell::attributes::AttributeLoc::Function, "lyra.vm")
            .is_none());

        let obf_engine = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type FnTy = unsafe extern "C" fn(u32, u32) -> u32;
            let ref_fn = plain_engine
                .get_function::<FnTy>("rust_style_no_eh")
                .unwrap();
            let obf_fn = obf_engine.get_function::<FnTy>("rust_style_no_eh").unwrap();
            for (x, y) in [(0, 0), (1, 2), (0x1234_5678, 0x9abc_def0), (u32::MAX, 7)] {
                assert_eq!(obf_fn.call(x, y), ref_fn.call(x, y));
            }
        }
    }

    #[test]
    fn vm_tier19_prioritizes_dynamic_icmp_superdag_and_lowers_branchless_x86_64() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        util::init_llvm_test_targets();
        // Build >18 distinct early basic-block DAGs before a final dynamic 64-bit
        // equality + zext epilogue so forward-only SuperDag selection would exhaust
        // MaxSuperDagHandlers (16) before reaching the final comparison block.
        let mut ir = String::from(
            "declare i32 @llvm.fshl.i32(i32, i32, i32)\n\
             define i32 @late_dyn_eq(i64 %nonce, i64 %resp) nounwind {\n\
             entry:\n\
               %a0 = trunc i64 %nonce to i32\n\
               %hi = lshr i64 %nonce, 32\n\
               %b0 = trunc i64 %hi to i32\n\
               br label %blk0\n",
        );
        let ops = ["add", "sub", "xor", "and", "or", "mul"];
        let mut prev_a = "%a0".to_string();
        let mut prev_b = "%b0".to_string();
        for i in 0..18u32 {
            let op1 = ops[(i as usize) % ops.len()];
            let op2 = ops[((i as usize) + 2) % ops.len()];
            let k1 = i.wrapping_mul(0x9e37_79b9) | 1;
            let sh = (i % 7) + 1;
            let next_lbl = if i + 1 < 18 {
                format!("blk{}", i + 1)
            } else {
                "final".to_string()
            };
            ir.push_str(&format!(
                "blk{i}:\n\
                   %t{i}_1 = {op1} i32 {prev_a}, {k1}\n\
                   %t{i}_2 = lshr i32 %t{i}_1, {sh}\n\
                   %t{i}_3 = {op2} i32 %t{i}_1, %t{i}_2\n\
                   %t{i}_4 = add i32 %t{i}_3, {prev_b}\n\
                   br label %{next_lbl}\n"
            ));
            prev_a = format!("%t{i}_3");
            prev_b = format!("%t{i}_4");
        }
        ir.push_str(&format!(
            "final:\n\
               %r0 = call i32 @llvm.fshl.i32(i32 {prev_a}, i32 {prev_a}, i32 13)\n\
               %lo = xor i32 %r0, {prev_b}\n\
               %hi32 = add i32 {prev_b}, 305419896\n\
               %z_hi = zext i32 %hi32 to i64\n\
               %s_hi = shl nuw i64 %z_hi, 32\n\
               %z_lo = zext i32 %lo to i64\n\
               %expected = or disjoint i64 %s_hi, %z_lo\n\
               %eq = icmp eq i64 %resp, %expected\n\
               %out = zext i1 %eq to i32\n\
               ret i32 %out\n\
             }}\n"
        ));

        let context = Context::create();
        let plain = parse(&context, &ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, &ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_all_options(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        assert!(obf.verify().is_ok());

        let func_ir = obf
            .get_function("late_dyn_eq")
            .unwrap()
            .print_to_string()
            .to_string();
        let spn_ir = obf
            .get_function("__lyra_pf_dyneq_spn")
            .expect("expected shared __lyra_pf_dyneq_spn helper")
            .print_to_string()
            .to_string();
        assert!(
            func_ir.contains("@__lyra_pf_dyneq_spn")
                && spn_ir.contains("spn.rot")
                && spn_ir.contains("spn.aab")
                && spn_ir.contains("@__lyra_pf_dyneq"),
            "expected Tier 28/57 shared homomorphic 2-share 512-bit dynamic eq:\n{func_ir}\n{spn_ir}"
        );
        assert!(
            !func_ir.contains("icmp eq i64") && !func_ir.contains("icmp ne i64"),
            "dynamic 64-bit eq must be completely branchless:\n{func_ir}"
        );
        // Because the final block fused into a priority SuperDag, the 64-bit
        // register pool only holds the 2 function arguments (`%nonce`, `%resp`)
        // and never spills `%expected`.
        assert!(
            func_ir.contains("alloca [2 x i64]"),
            "expected final dynamic eq SuperDag to prevent 64-bit expected spill:\n{func_ir}"
        );

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_run = parse(&context, &ir);
            util::set_native_test_target(&obf_run);
            transform_with_all_options(
                &mut obf_run,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
            )
            .unwrap();
            let engine = obf_run.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(u64, u64) -> u32;
                let ref_fn = plain_engine.get_function::<FnTy>("late_dyn_eq").unwrap();
                let obf_fn = engine.get_function::<FnTy>("late_dyn_eq").unwrap();
                for nonce in [0u64, 1, 0x7a4e_19c3_b82d_6051, u64::MAX] {
                    // Recover expected from plain_engine? Compute directly via ref_fn probing
                    // isn't needed; test mismatches plus exact match derived from running IR:
                    let a0 = nonce as u32;
                    let b0 = (nonce >> 32) as u32;
                    let mut pa = a0;
                    let mut pb = b0;
                    for i in 0..18u32 {
                        let k1 = i.wrapping_mul(0x9e37_79b9) | 1;
                        let sh = (i % 7) + 1;
                        let t1 = match i % 6 {
                            0 => pa.wrapping_add(k1),
                            1 => pa.wrapping_sub(k1),
                            2 => pa ^ k1,
                            3 => pa & k1,
                            4 => pa | k1,
                            _ => pa.wrapping_mul(k1),
                        };
                        let t2 = t1 >> sh;
                        let t3 = match (i + 2) % 6 {
                            0 => t1.wrapping_add(t2),
                            1 => t1.wrapping_sub(t2),
                            2 => t1 ^ t2,
                            3 => t1 & t2,
                            4 => t1 | t2,
                            _ => t1.wrapping_mul(t2),
                        };
                        let t4 = t3.wrapping_add(pb);
                        pa = t3;
                        pb = t4;
                    }
                    let lo = pa.rotate_left(13) ^ pb;
                    let hi = pb.wrapping_add(305419896);
                    let expected = ((hi as u64) << 32) | (lo as u64);
                    assert_eq!(ref_fn.call(nonce, expected), 1);
                    for resp in [
                        expected,
                        0,
                        1,
                        expected ^ 1,
                        expected ^ (1u64 << 31),
                        expected ^ (1u64 << 32),
                        expected ^ (1u64 << 63),
                        !expected,
                    ] {
                        assert_eq!(
                            obf_fn.call(nonce, resp),
                            ref_fn.call(nonce, resp),
                            "mismatch for nonce={nonce:#x} resp={resp:#x} (expected={expected:#x})"
                        );
                    }
                }
            }
        }

        // Verify clean lowering to an x86-64 ELF object without backend errors.
        let mut x64_mod = parse(&context, &ir);
        let triple = TargetTriple::create("x86_64-unknown-linux-gnu");
        x64_mod.set_triple(&triple);
        let target = Target::from_triple(&triple).unwrap();
        let tm = target
            .create_target_machine(
                &triple,
                "generic",
                "",
                OptimizationLevel::Aggressive,
                RelocMode::PIC,
                CodeModel::Default,
            )
            .unwrap();
        x64_mod.set_data_layout(&tm.get_target_data().get_data_layout());
        transform_with_all_options(
            &mut x64_mod,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
        )
        .unwrap();
        assert!(x64_mod.verify().is_ok());
        let obj = tm
            .write_to_memory_buffer(&x64_mod, FileType::Object)
            .unwrap();
        assert!(!obj.as_slice().is_empty());
    }

    #[test]
    fn vm_tier20_ifconverts_pure_diamonds_fuses_round_and_enforces_tag_integrity() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        util::init_llvm_test_targets();
        let ir = "\
declare i32 @llvm.fshl.i32(i32, i32, i32)

define i32 @diamond_handshake(i64 %nonce, i64 %resp) nounwind {
entry:
  %a0 = trunc i64 %nonce to i32
  %hi = lshr i64 %nonce, 32
  %b0 = trunc i64 %hi to i32
  %x0 = xor i32 %a0, 2878888871
  %r0 = tail call noundef i32 @llvm.fshl.i32(i32 %x0, i32 %x0, i32 9)
  %m0 = mul i32 %b0, 531190675
  %mix = add i32 %r0, %m0
  %bit = and i32 %mix, 1
  %is_zero = icmp eq i32 %bit, 0
  br i1 %is_zero, label %else_arm, label %then_arm

then_arm:
  %t0 = xor i32 %mix, %b0
  %t1 = xor i32 %a0, -1866031775
  %t2 = add nuw nsw i32 %t0, %t1
  br label %merge

else_arm:
  %e0 = add nuw i32 %mix, %b0
  %e1 = add nsw i32 %a0, -1618955117
  %e2 = xor i32 %e0, %e1
  br label %merge

merge:
  %b_sel = phi i32 [ %t2, %then_arm ], [ %e2, %else_arm ]
  %shr = lshr i32 %mix, 11
  %a1 = xor i32 %b_sel, %shr
  %rk = tail call noundef i32 @llvm.fshl.i32(i32 %b0, i32 %b0, i32 13)
  %b1 = add i32 %rk, %a0
  %zb = zext i32 %b1 to i64
  %sb = shl nuw i64 %zb, 32
  %za = zext i32 %a1 to i64
  %expected = or disjoint i64 %sb, %za
  %eq = icmp eq i64 %resp, %expected
  %out = zext i1 %eq to i32
  ret i32 %out
}

define i32 @unsafe_div_diamond(i32 %x, i32 %d) nounwind {
entry:
  %nz = icmp ne i32 %d, 0
  br i1 %nz, label %do_div, label %zero_arm

do_div:
  %q = udiv i32 %x, %d
  %q1 = xor i32 %q, 3735928559
  br label %join

zero_arm:
  %z1 = add i32 %x, 19
  br label %join

join:
  %res = phi i32 [ %q1, %do_div ], [ %z1, %zero_arm ]
  ret i32 %res
}
";

        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_all_options(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
        )
        .unwrap();
        assert_eq!(stats.functions, 2);
        assert!(obf.verify().is_ok());

        let hs_ir = obf
            .get_function("diamond_handshake")
            .unwrap()
            .print_to_string()
            .to_string();
        let spn_ir = obf
            .get_function("__lyra_pf_dyneq_spn")
            .expect("expected shared __lyra_pf_dyneq_spn helper")
            .print_to_string()
            .to_string();
        assert!(
            hs_ir.contains("vm.sperm")
                && hs_ir.contains("vm.rm.rdec")
                && hs_ir.contains("vm.rm.renc")
                && hs_ir.contains("vm.rm.xm3")
                && hs_ir.contains("vm.deq.tag")
                && hs_ir.contains("@__lyra_pf_dyneq_spn")
                && spn_ir.contains("spn.tda")
                && spn_ir.contains("@__lyra_pf_dyneq")
                && hs_ir.contains("vm.ret.tag"),
            "expected bijective storage, decoupled rotated register encoding, homomorphic 512-bit eq, and TagCell integrity:\n{hs_ir}\n{spn_ir}"
        );
        assert!(
            !hs_ir.contains("icmp eq i64")
                && !hs_ir.contains("icmp ne i64")
                && !hs_ir.contains("vm.super.branch")
                && !hs_ir.contains("vm.br.mask"),
            "pure diamond must if-convert cleanly without branch handlers or raw 64-bit eq:\n{hs_ir}"
        );
        // The entire pure-diamond round + expected + eq + zext fused into a
        // SuperDag so `alloca [2 x i64]` holds only the two i64 arguments.
        assert!(
            hs_ir.contains("alloca [2 x i64]"),
            "expected if-converted diamond handshake to avoid spilling 64-bit expected:\n{hs_ir}"
        );

        let div_ir = obf
            .get_function("unsafe_div_diamond")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            div_ir.contains("vm.br.mask"),
            "unsafe udiv diamond must NOT be speculatively if-converted:\n{div_ir}"
        );

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_run = parse(&context, ir);
            util::set_native_test_target(&obf_run);
            transform_with_all_options(
                &mut obf_run,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
            )
            .unwrap();
            let engine = obf_run.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type HsFn = unsafe extern "C" fn(u64, u64) -> u32;
                type DivFn = unsafe extern "C" fn(u32, u32) -> u32;
                let ref_hs = plain_engine
                    .get_function::<HsFn>("diamond_handshake")
                    .unwrap();
                let obf_hs = engine.get_function::<HsFn>("diamond_handshake").unwrap();
                for nonce in [
                    0u64,
                    1,
                    2,
                    0x7a4e_19c3_b82d_6051,
                    0x1122_3344_5566_7788,
                    u64::MAX,
                ] {
                    let a0 = nonce as u32;
                    let b0 = (nonce >> 32) as u32;
                    let mix = (a0 ^ 2878888871u32)
                        .rotate_left(9)
                        .wrapping_add(b0.wrapping_mul(531190675u32));
                    let b_sel = if (mix & 1) != 0 {
                        (mix ^ b0).wrapping_add(a0 ^ (-1866031775i32 as u32))
                    } else {
                        mix.wrapping_add(b0) ^ a0.wrapping_add(-1618955117i32 as u32)
                    };
                    let a1 = b_sel ^ (mix >> 11);
                    let b1 = b0.rotate_left(13).wrapping_add(a0);
                    let expected = ((b1 as u64) << 32) | (a1 as u64);
                    assert_eq!(ref_hs.call(nonce, expected), 1);
                    for resp in [
                        expected,
                        0,
                        expected ^ 1,
                        expected ^ (1u64 << 31),
                        expected ^ (1u64 << 32),
                        expected ^ (1u64 << 63),
                        !expected,
                    ] {
                        assert_eq!(obf_hs.call(nonce, resp), ref_hs.call(nonce, resp));
                    }
                }
                let ref_div = plain_engine
                    .get_function::<DivFn>("unsafe_div_diamond")
                    .unwrap();
                let obf_div = engine.get_function::<DivFn>("unsafe_div_diamond").unwrap();
                for (x, d) in [(0u32, 0u32), (100, 0), (100, 7), (u32::MAX, 13), (42, 1)] {
                    assert_eq!(obf_div.call(x, d), ref_div.call(x, d));
                }
            }
        }

        let mut x64_mod = parse(&context, ir);
        let triple = TargetTriple::create("x86_64-unknown-linux-gnu");
        x64_mod.set_triple(&triple);
        let target = Target::from_triple(&triple).unwrap();
        let tm = target
            .create_target_machine(
                &triple,
                "generic",
                "",
                OptimizationLevel::Aggressive,
                RelocMode::PIC,
                CodeModel::Default,
            )
            .unwrap();
        x64_mod.set_data_layout(&tm.get_target_data().get_data_layout());
        transform_with_all_options(
            &mut x64_mod,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
        )
        .unwrap();
        assert!(x64_mod.verify().is_ok());
        let obj = tm
            .write_to_memory_buffer(&x64_mod, FileType::Object)
            .unwrap();
        assert!(!obj.as_slice().is_empty());
    }

    #[test]
    fn vm_tier20_loop_dynamic_eq_skips_inline_tag_scan_and_return_handles_i48() {
        util::init_llvm_test_targets();
        let ir = "\
define i32 @loop_dyn_eq(i32 %n, i32 %target) nounwind {
entry:
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %next_i, %loop ]
  %hits = phi i32 [ 0, %entry ], [ %next_hits, %loop ]
  %val = mul i32 %i, 3
  %eq = icmp eq i32 %val, %target
  %inc = zext i1 %eq to i32
  %next_hits = add i32 %hits, %inc
  %next_i = add i32 %i, 1
  %cont = icmp ult i32 %next_i, %n
  br i1 %cont, label %loop, label %exit

exit:
  ret i32 %next_hits
}

define i48 @ret_i48_helper(i48 %a, i48 %b) nounwind {
entry:
  %x = xor i48 %a, %b
  %y = add i48 %x, 123456789
  %z = mul i48 %y, 3
  ret i48 %z
}
";
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_all_options(
            &mut obf,
            &mut StdRng::seed_from_u64(7),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
        )
        .unwrap();
        assert_eq!(stats.functions, 2);
        assert!(obf.verify().is_ok());

        let loop_ir = obf
            .get_function("loop_dyn_eq")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            loop_ir.contains("vm.eq.tag") && loop_ir.contains("vm.ret.tag"),
            "expected TagCell entropy in loop eq and TagCell verification in return:\n{loop_ir}"
        );
        assert!(
            !loop_ir.contains("vm.eq.td"),
            "in-loop dynamic eq must NOT run full inline EmitTagDelta scan:\n{loop_ir}"
        );
        let i48_ir = obf
            .get_function("ret_i48_helper")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            i48_ir.contains("vm.ret.tag"),
            "expected i48 return to emit valid FoldDelta TagCell check:\n{i48_ir}"
        );

        let engine = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type LoopFn = unsafe extern "C" fn(u32, u32) -> u32;
            let ref_loop = plain_engine.get_function::<LoopFn>("loop_dyn_eq").unwrap();
            let obf_loop = engine.get_function::<LoopFn>("loop_dyn_eq").unwrap();
            for (n, target) in [(10u32, 9u32), (10, 10), (1, 0), (32, 27)] {
                assert_eq!(obf_loop.call(n, target), ref_loop.call(n, target));
            }
        }
    }

    #[test]
    fn superdag_hoists_tag_loop_and_compares_packed_i64_in_32bit_halves() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        util::init_llvm_test_targets();
        let ir = r#"
define i32 @vm_packed_handshake(i32 noundef %a0, i32 noundef %a1, i32 noundef %b0, i32 noundef %b1, i64 noundef %resp) {
entry:
  %lo = xor i32 %a0, %a1
  %hi = add i32 %b0, %b1
  %lo64 = zext i32 %lo to i64
  %hi64 = zext i32 %hi to i64
  %shl = shl nuw i64 %hi64, 32
  %exp = or disjoint i64 %shl, %lo64
  %ok = icmp eq i64 %resp, %exp
  %out = zext i1 %ok to i32
  ret i32 %out
}
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_mod = parse(&context, ir);
            util::set_native_test_target(&obf_mod);
            let stats = transform_with_all_options(
                &mut obf_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                false,
                true,
                true,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            assert!(obf_mod.verify().is_ok());

            let fn_ir = obf_mod
                .get_function("vm_packed_handshake")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                !fn_ir.contains("vm.mor.dv") && !fn_ir.contains("vm.mor.dm"),
                "packed i64 dynamic eq inside SuperDag must not emit 64-bit share pair:\n{fn_ir}"
            );
            let spn_ir = obf_mod
                .get_function("__lyra_pf_dyneq_spn")
                .expect("expected shared __lyra_pf_dyneq_spn helper")
                .print_to_string()
                .to_string();
            assert!(
                fn_ir.contains("@__lyra_pf_dyneq_spn")
                    && spn_ir.contains("@__lyra_pf_dyneq")
                    && spn_ir.contains("spn.tda")
                    && spn_ir.contains("spn.tdeq"),
                "expected homomorphic 512-bit dynamic eq with TagCell enforcement:\n{fn_ir}\n{spn_ir}"
            );
            // Verify the SuperDag's vm.tag.loop appears before its @__lyra_pf_dyneq_spn comparison.
            let eq_pos = fn_ir.find("@__lyra_pf_dyneq_spn").unwrap();
            let tag_pos = fn_ir[..eq_pos].rfind("vm.tag.loop");
            assert!(
                tag_pos.is_some(),
                "expected hoisted vm.tag.loop before SuperDag homomorphic 512-bit equality:\n{fn_ir}"
            );

            let obf_engine = obf_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type HsFn = unsafe extern "C" fn(u32, u32, u32, u32, u64) -> i32;
                let ref_fn = plain_engine
                    .get_function::<HsFn>("vm_packed_handshake")
                    .unwrap();
                let obf_fn = obf_engine
                    .get_function::<HsFn>("vm_packed_handshake")
                    .unwrap();
                for &(a0, a1, b0, b1) in &[
                    (0u32, 0u32, 0u32, 0u32),
                    (0x1357_9bdf, 0x2468_ace0, 0x8000_0000, 0x8000_0000),
                    (0xdead_beef, 0xcafe_babe, 0x9e37_79b9, 0x7f4a_7c15),
                ] {
                    let expected = ((b0.wrapping_add(b1) as u64) << 32) | ((a0 ^ a1) as u64);
                    assert_eq!(
                        obf_fn.call(a0, a1, b0, b1, expected),
                        ref_fn.call(a0, a1, b0, b1, expected)
                    );
                    assert_eq!(obf_fn.call(a0, a1, b0, b1, expected), 1);
                    for bit in 0..64u32 {
                        let wrong = expected ^ (1u64 << bit);
                        assert_eq!(
                            obf_fn.call(a0, a1, b0, b1, wrong),
                            ref_fn.call(a0, a1, b0, b1, wrong)
                        );
                        assert_eq!(obf_fn.call(a0, a1, b0, b1, wrong), 0);
                    }
                }
            }
        }

        // Verify clean x86-64 ELF lowering.
        let mut x64_mod = parse(&context, ir);
        let triple = TargetTriple::create("x86_64-unknown-linux-gnu");
        let target = Target::from_triple(&triple).unwrap();
        let tm = target
            .create_target_machine(
                &triple,
                "x86-64",
                "",
                OptimizationLevel::Default,
                RelocMode::Default,
                CodeModel::Default,
            )
            .unwrap();
        x64_mod.set_triple(&triple);
        x64_mod.set_data_layout(&tm.get_target_data().get_data_layout());
        let st = transform_with_all_options(
            &mut x64_mod,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            false,
            true,
            true,
        )
        .unwrap();
        assert_eq!(st.functions, 1);
        assert!(x64_mod.verify().is_ok());
        let obj = tm
            .write_to_memory_buffer(&x64_mod, FileType::Object)
            .unwrap();
        assert!(!obj.as_slice().is_empty());
    }

    #[test]
    fn vm_tier22_superload_branches_respect_memory_ordering_and_execute() {
        let ir = r#"
define i32 @byte_match_loop(ptr %a, ptr %b, i32 %n, i8 %sentinel) nounwind {
entry:
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %next, %step2 ]
  %idx = zext i32 %i to i64
  %pa0 = getelementptr inbounds i8, ptr %a, i64 %idx
  %pb0 = getelementptr inbounds i8, ptr %b, i64 %idx
  %va0 = load i8, ptr %pa0, align 1
  %eq0 = icmp eq i8 %va0, %sentinel
  br i1 %eq0, label %exit, label %step1

step1:
  %pa1 = getelementptr inbounds i8, ptr %pa0, i64 1
  %va1 = load i8, ptr %pa1, align 1
  %pb1 = getelementptr inbounds i8, ptr %pb0, i64 1
  %vb1 = load i8, ptr %pb1, align 1
  %eq1 = icmp eq i8 %va1, %vb1
  br i1 %eq1, label %step2, label %exit

step2:
  %next = add i32 %i, 1
  %cont = icmp ult i32 %next, %n
  br i1 %cont, label %loop, label %exit

exit:
  %res = phi i32 [ %i, %loop ], [ %i, %step1 ], [ %next, %step2 ]
  ret i32 %res
}

define i32 @store_between_load_and_branch(ptr %p, i8 %new_v) nounwind {
entry:
  %old = load i8, ptr %p, align 1
  store i8 %new_v, ptr %p, align 1
  %cur = load i8, ptr %p, align 1
  %eq = icmp eq i8 %old, %cur
  br i1 %eq, label %same, label %diff

same:
  ret i32 1

diff:
  ret i32 0
}
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_mod = parse(&context, ir);
            util::set_native_test_target(&obf_mod);
            let stats = transform_with_all_options(
                &mut obf_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
            )
            .unwrap();
            assert_eq!(stats.functions, 2);
            assert!(obf_mod.verify().is_ok());

            let loop_ir = obf_mod
                .get_function("byte_match_loop")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                loop_ir.contains("vm.super.lbr:") && loop_ir.contains("vm.super.l2br:"),
                "expected SuperLoadBranch and SuperLoad2Branch in byte_match_loop:\n{loop_ir}"
            );
            assert!(
                loop_ir.contains("vm.eq.pa") && loop_ir.contains("vm.eq.dbar"),
                "SuperLoadBranch/SuperLoad2Branch must keep masked nonlinear equality:\n{loop_ir}"
            );

            let neg_ir = obf_mod
                .get_function("store_between_load_and_branch")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                !neg_ir.contains("vm.super.l2br:"),
                "intervening store must prevent fusing loads across store:\n{neg_ir}"
            );

            let obf_engine = obf_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type MatchFn = unsafe extern "C" fn(*const u8, *const u8, u32, u8) -> i32;
                type StoreFn = unsafe extern "C" fn(*mut u8, u8) -> i32;
                let ref_m = plain_engine
                    .get_function::<MatchFn>("byte_match_loop")
                    .unwrap();
                let obf_m = obf_engine
                    .get_function::<MatchFn>("byte_match_loop")
                    .unwrap();
                let a = *b"abcdefg!";
                let b = *b"abcdXfg!";
                for (n, sent) in [(6u32, b'!'), (6, b'c'), (6, b'a'), (2, b'!')] {
                    assert_eq!(
                        obf_m.call(a.as_ptr(), b.as_ptr(), n, sent),
                        ref_m.call(a.as_ptr(), b.as_ptr(), n, sent)
                    );
                }

                let ref_s = plain_engine
                    .get_function::<StoreFn>("store_between_load_and_branch")
                    .unwrap();
                let obf_s = obf_engine
                    .get_function::<StoreFn>("store_between_load_and_branch")
                    .unwrap();
                for (init_v, new_v) in [(10u8, 10u8), (10, 20), (0, 255), (42, 42)] {
                    let mut cell_ref = init_v;
                    let mut cell_obf = init_v;
                    assert_eq!(
                        obf_s.call(&mut cell_obf, new_v),
                        ref_s.call(&mut cell_ref, new_v)
                    );
                    assert_eq!(cell_obf, cell_ref);
                    assert_eq!(cell_obf, new_v);
                }
            }
        }
    }

    #[test]
    fn vm_tier22_copy_coalescing_cyclic_phi_swaps_and_dense_switch_execute() {
        let ir = r#"
define i64 @cyclic_phi_rotate3(i64 %a0, i64 %b0, i64 %c0, i64 %sel, i32 %n) memory(none) nounwind {
entry:
  br label %loop

loop:
  %a = phi i64 [ %a0, %entry ], [ %b, %latch ]
  %b = phi i64 [ %b0, %entry ], [ %c, %latch ]
  %c = phi i64 [ %c0, %entry ], [ %a, %latch ]
  %i = phi i32 [ 0, %entry ], [ %next_i, %latch ]
  %mix = xor i64 %a, %sel
  switch i64 %sel, label %def [
    i64 0, label %case0
    i64 1, label %case1
    i64 2, label %case2
    i64 3, label %case3
  ]

case0:
  %v0 = add i64 %mix, 11
  br label %latch

case1:
  %v1 = add i64 %mix, 23
  br label %latch

case2:
  %v2 = add i64 %mix, 37
  br label %latch

case3:
  %v3 = add i64 %mix, 53
  br label %latch

def:
  %vd = add i64 %mix, 99
  br label %latch

latch:
  %acc = phi i64 [ %v0, %case0 ], [ %v1, %case1 ], [ %v2, %case2 ], [ %v3, %case3 ], [ %vd, %def ]
  %next_i = add i32 %i, 1
  %done = icmp eq i32 %next_i, %n
  br i1 %done, label %exit, label %loop, !llvm.loop !0

exit:
  %out = add i64 %acc, %b
  ret i64 %out
}

define i32 @outside_loop_handshake(i32 %a, i32 %b, i32 %n) memory(none) nounwind {
entry:
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %next_i, %loop ]
  %acc = phi i32 [ %a, %entry ], [ %next_acc, %loop ]
  %next_acc = xor i32 %acc, %i
  %next_i = add i32 %i, 1
  %done = icmp eq i32 %next_i, %n
  br i1 %done, label %exit, label %loop, !llvm.loop !0

exit:
  %ok = icmp eq i32 %next_acc, %b
  %r = zext i1 %ok to i32
  ret i32 %r
}

!0 = distinct !{!0}
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_mod = parse(&context, ir);
            util::set_native_test_target(&obf_mod);
            let stats = transform_with_all_options(
                &mut obf_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
            )
            .unwrap();
            assert_eq!(stats.functions, 2);
            assert!(obf_mod.verify().is_ok());

            let rot_ir = obf_mod
                .get_function("cyclic_phi_rotate3")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                rot_ir.contains("vm.sw.dense:"),
                "expected SwitchDense for 4-case i64 dense switch:\n{rot_ir}"
            );
            assert!(
                rot_ir.contains("vm.super.dagbr:") && rot_ir.contains("vm.cm.upc"),
                "expected SuperDagBranch on !llvm.loop latch sharing commit block:\n{rot_ir}"
            );
            assert!(
                !rot_ir.contains("llvm.memset"),
                "memory(none) function must not emit llvm.memset:\n{rot_ir}"
            );
            assert!(
                rot_ir.contains("%vm.rm.step = phi i64")
                    && rot_ir.contains("%vm.tag.acc = phi i64"),
                "expected register-resident StepPhi and TagPhi in vm.dispatch:\n{rot_ir}"
            );

            let hs_ir = obf_mod
                .get_function("outside_loop_handshake")
                .unwrap()
                .print_to_string()
                .to_string();
            // Outside-loop dynamic equality must use 512-bit homomorphic trapdoor + TagCell check.
            let spn_ir = obf_mod
                .get_function("__lyra_pf_dyneq_spn")
                .expect("expected shared __lyra_pf_dyneq_spn helper")
                .print_to_string()
                .to_string();
            assert!(
                hs_ir.contains("@__lyra_pf_dyneq_spn")
                    && spn_ir.contains("@__lyra_pf_dyneq")
                    && spn_ir.contains("spn.tda")
                    && spn_ir.contains("spn.tdeq"),
                "outside-loop dynamic equality must use homomorphic 512-bit trapdoor + integrity check:\n{hs_ir}\n{spn_ir}"
            );

            let obf_engine = obf_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type RotFn = unsafe extern "C" fn(u64, u64, u64, u64, u32) -> u64;
                type HsFn = unsafe extern "C" fn(u32, u32, u32) -> i32;
                let ref_rot = plain_engine
                    .get_function::<RotFn>("cyclic_phi_rotate3")
                    .unwrap();
                let obf_rot = obf_engine
                    .get_function::<RotFn>("cyclic_phi_rotate3")
                    .unwrap();
                // Include high-bit i64 values whose low 32 bits match cases 0..3 to verify
                // SwitchDense rejects upper-32-bit-nonzero selectors into default.
                for &sel in &[
                    0u64,
                    1,
                    2,
                    3,
                    4,
                    0x1_0000_0000,
                    0x1_0000_0001,
                    0x1_0000_0002,
                    0x1_0000_0003,
                ] {
                    for &n in &[1u32, 2, 3, 4, 7] {
                        assert_eq!(
                            obf_rot.call(0x1111_2222, 0x3333_4444, 0x5555_6666, sel, n),
                            ref_rot.call(0x1111_2222, 0x3333_4444, 0x5555_6666, sel, n)
                        );
                    }
                }

                let ref_hs = plain_engine
                    .get_function::<HsFn>("outside_loop_handshake")
                    .unwrap();
                let obf_hs = obf_engine
                    .get_function::<HsFn>("outside_loop_handshake")
                    .unwrap();
                for (a, n) in [(0x1234_5678u32, 5u32), (0, 8), (0xdead_beef, 1)] {
                    let mut exp = a;
                    for k in 0..n {
                        exp ^= k;
                    }
                    assert_eq!(obf_hs.call(a, exp, n), ref_hs.call(a, exp, n));
                    assert_eq!(obf_hs.call(a, exp, n), 1);
                    assert_eq!(obf_hs.call(a, exp ^ 1, n), 0);
                }
            }
        }
    }

    #[test]
    fn vm_tier22_multi_output_superdag_and_x86_64_lowering() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        util::init_llvm_test_targets();
        let ir = r#"
define i32 @multi_out_loop_and_mem(ptr %buf, i32 %n, i32 %seed) nounwind {
entry:
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %next_i, %loop ]
  %acc = phi i32 [ %seed, %entry ], [ %next_acc, %loop ]
  %mix = xor i32 %acc, %i
  %slot = and i32 %mix, 7
  %slot64 = zext i32 %slot to i64
  %p = getelementptr inbounds i32, ptr %buf, i64 %slot64
  %v = load i32, ptr %p, align 4
  %p_prev = getelementptr inbounds i32, ptr %buf, i64 1
  %v1 = load i32, ptr %p_prev, align 4
  %p_out = getelementptr inbounds i32, ptr %buf, i64 2
  %sum = add i32 %v, %v1
  store i32 %sum, ptr %p_out, align 4
  %next_acc = add i32 %mix, %sum
  %next_i = add i32 %i, 1
  %done = icmp eq i32 %next_i, %n
  br i1 %done, label %exit, label %loop, !llvm.loop !0

exit:
  ret i32 %next_acc
}

!0 = distinct !{!0}
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_mod = parse(&context, ir);
            util::set_native_test_target(&obf_mod);
            let stats = transform_with_all_options(
                &mut obf_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            assert!(obf_mod.verify().is_ok());

            let fn_ir = obf_mod
                .get_function("multi_out_loop_and_mem")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                fn_ir.contains("vm.super.loadi:") && fn_ir.contains("vm.super.storei:"),
                "expected SuperLoadImm and SuperStoreImm in multi_out_loop_and_mem:\n{fn_ir}"
            );
            assert!(
                fn_ir.contains("vm.dag.m1") || fn_ir.contains("vm.super.dagbr:"),
                "expected multi-output SuperDag / SuperDagBranch:\n{fn_ir}"
            );

            let obf_engine = obf_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(*mut i32, i32, i32) -> i32;
                let ref_fn = plain_engine
                    .get_function::<FnTy>("multi_out_loop_and_mem")
                    .unwrap();
                let obf_fn = obf_engine
                    .get_function::<FnTy>("multi_out_loop_and_mem")
                    .unwrap();
                for &(n, seed) in &[(1i32, 0x1234i32), (8, 0x55aa), (16, -777)] {
                    let mut buf_ref = [3i32, 7, 11, 13, 17, 19, 23, 29];
                    let mut buf_obf = buf_ref;
                    assert_eq!(
                        obf_fn.call(buf_obf.as_mut_ptr(), n, seed),
                        ref_fn.call(buf_ref.as_mut_ptr(), n, seed)
                    );
                    assert_eq!(buf_obf, buf_ref);
                }
            }
        }

        // Verify clean x86-64 ELF lowering.
        let mut x64_mod = parse(&context, ir);
        let triple = TargetTriple::create("x86_64-unknown-linux-gnu");
        let target = Target::from_triple(&triple).unwrap();
        let tm = target
            .create_target_machine(
                &triple,
                "x86-64",
                "",
                OptimizationLevel::Default,
                RelocMode::Default,
                CodeModel::Default,
            )
            .unwrap();
        x64_mod.set_triple(&triple);
        x64_mod.set_data_layout(&tm.get_target_data().get_data_layout());
        let st = transform_with_all_options(
            &mut x64_mod,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
        )
        .unwrap();
        assert_eq!(st.functions, 1);
        assert!(x64_mod.verify().is_ok());
        let obj = tm
            .write_to_memory_buffer(&x64_mod, FileType::Object)
            .unwrap();
        assert!(!obj.as_slice().is_empty());
    }

    #[test]
    fn tier23_vm_beacon_free_eq_and_barrier_transparent_instruction_budget() {
        // Build a function with ~460 real instructions + 80 pure scalar barriers
        // (raw=540 > 512, non-barrier=460 <= 512) ending in a packed 64-bit dynamic eq.
        let mut ir = String::from("define i32 @barrier_heavy_eq(i64 %a, i64 %resp) {\n");
        ir.push_str("  %lo0 = trunc i64 %a to i32\n");
        ir.push_str("  %hi0 = trunc i64 %a to i32\n");
        let mut prev_lo = String::from("%lo0");
        let mut prev_hi = String::from("%hi0");
        for i in 0..80 {
            ir.push_str(&format!("  %x{i} = xor i32 {prev_lo}, {}\n", i * 37 + 11));
            ir.push_str(&format!(
                "  %bx{i} = call i32 asm \"\", \"=r,0\"(i32 %x{i}) #0\n"
            ));
            ir.push_str(&format!("  %y{i} = add i32 %bx{i}, {prev_hi}\n"));
            ir.push_str(&format!("  %z{i} = xor i32 {prev_hi}, {}\n", i * 19 + 5));
            ir.push_str(&format!("  %w{i} = add i32 %z{i}, %y{i}\n"));
            prev_lo = format!("%y{i}");
            prev_hi = format!("%w{i}");
        }
        ir.push_str(&format!("  %zlo = zext i32 {prev_lo} to i64\n"));
        ir.push_str(&format!("  %zhi = zext i32 {prev_hi} to i64\n"));
        ir.push_str("  %shi = shl nuw i64 %zhi, 32\n");
        ir.push_str("  %pack = or disjoint i64 %shi, %zlo\n");
        ir.push_str("  %eq = icmp eq i64 %resp, %pack\n");
        ir.push_str("  %res = zext i1 %eq to i32\n");
        ir.push_str("  ret i32 %res\n}\nattributes #0 = { nounwind willreturn memory(none) }\n");

        let context = Context::create();
        let plain_mod = parse(&context, &ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf_mod = parse(&context, &ir);
        util::set_native_test_target(&obf_mod);
        let st = transform_with_all_options(
            &mut obf_mod,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
        )
        .unwrap();
        assert_eq!(
            st.functions, 1,
            "pure scalar barriers must not push function over opaque instruction cap"
        );
        assert!(obf_mod.verify().is_ok());

        let fn_ir = obf_mod
            .get_function("barrier_heavy_eq")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !fn_ir.contains("vm.eq.frm") && !fn_ir.contains("vm.eq.rm"),
            "VM equality must not emit and #0x1e / and #(W-1) beacons:\n{fn_ir}"
        );
        let spn_ir = obf_mod
            .get_function("__lyra_pf_dyneq_spn")
            .expect("expected shared __lyra_pf_dyneq_spn helper")
            .print_to_string()
            .to_string();
        assert!(
            fn_ir.contains("@__lyra_pf_dyneq_spn")
                && spn_ir.contains("@__lyra_pf_dyneq")
                && spn_ir.contains("spn.oab")
                && spn_ir.contains("spn.obb"),
            "VM loop-free 64-bit dynamic equality must use barriered homomorphic 512-bit trapdoor:\n{fn_ir}\n{spn_ir}"
        );

        let obf_engine = obf_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type FnTy = unsafe extern "C" fn(u64, u64) -> i32;
            let ref_fn = plain_engine
                .get_function::<FnTy>("barrier_heavy_eq")
                .unwrap();
            let obf_fn = obf_engine.get_function::<FnTy>("barrier_heavy_eq").unwrap();
            for &a in &[0u64, 1, 0x1234_5678_9abc_def0] {
                // Compute reference pack directly to check both equal and near-miss.
                let mut lo = a as u32;
                let mut hi = a as u32;
                for i in 0..80u32 {
                    let x = lo ^ (i * 37 + 11);
                    let y = x.wrapping_add(hi);
                    let z = hi ^ (i * 19 + 5);
                    let w = z.wrapping_add(y);
                    lo = y;
                    hi = w;
                }
                let expected = ((hi as u64) << 32) | (lo as u64);
                assert_eq!(obf_fn.call(a, expected), ref_fn.call(a, expected));
                assert_eq!(obf_fn.call(a, expected), 1);
                assert_eq!(obf_fn.call(a, expected ^ 1), 0);
                assert_eq!(obf_fn.call(a, expected ^ (1u64 << 32)), 0);
            }
        }
    }

    #[test]
    fn vm_tier24_superdagret_and_zero_const_lean_eq_execute() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        util::init_llvm_test_targets();
        let ir = r#"
define i64 @leaf_step_pure(i64 noundef %state, i64 noundef %input) nounwind memory(none) {
entry:
  %sum = add i64 %input, %state
  %rot = call i64 @llvm.fshl.i64(i64 %input, i64 %input, i64 17)
  %mix = xor i64 %sum, %rot
  %bit = and i64 %mix, 1
  %is0 = icmp eq i64 %bit, 0
  br i1 %is0, label %even, label %odd

even:
  %e0 = mul i64 %mix, -7046029288634856825
  %e1 = call i64 @llvm.fshl.i64(i64 %state, i64 %state, i64 23)
  %e2 = xor i64 %e0, %e1
  br label %join

odd:
  %o0 = add i64 %mix, 3335678366873096957
  %o1 = call i64 @llvm.fshl.i64(i64 %state, i64 %state, i64 53)
  %o2 = xor i64 %o0, %o1
  br label %join

join:
  %sel = phi i64 [ %e2, %even ], [ %o2, %odd ]
  %tail = xor i64 %input, -6884282663029611473
  %out = add i64 %sel, %tail
  ret i64 %out
}

declare i64 @llvm.fshl.i64(i64, i64, i64)
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_mod = parse(&context, ir);
            util::set_native_test_target(&obf_mod);
            let st = transform_with_all_options(
                &mut obf_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
            )
            .unwrap();
            assert_eq!(st.functions, 1);
            assert_eq!(
                st.bytecode_records, 1,
                "single-block leaf after if-conversion should fuse into 1 SuperDagRet record"
            );
            assert!(obf_mod.verify().is_ok());

            let fn_ir = obf_mod
                .get_function("leaf_step_pure")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                fn_ir.contains("vm.super.dagret:") && fn_ir.contains("vm.ret.tag"),
                "expected SuperDagRet with TagCell return enforcement:\n{fn_ir}"
            );
            assert!(
                fn_ir.contains("vm.bij.pa")
                    && fn_ir.contains("vm.bij.dbar")
                    && fn_ir.contains("vm.bij.tgt"),
                "expected lean blinded zero check inside SuperDagRet:\n{fn_ir}"
            );
            assert!(
                !fn_ir.contains("vm.commit.") && !fn_ir.contains("llvm.memset"),
                "SuperDagRet on memory(none) leaf must skip commit blocks and memset:\n{fn_ir}"
            );

            let obf_engine = obf_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type StepFn = unsafe extern "C" fn(u64, u64) -> u64;
                let ref_fn = plain_engine
                    .get_function::<StepFn>("leaf_step_pure")
                    .unwrap();
                let obf_fn = obf_engine.get_function::<StepFn>("leaf_step_pure").unwrap();
                let mut s = 0x1234_5678_9abc_def0u64;
                for i in 0..64u64 {
                    let inp = i.wrapping_mul(0x9e37_79b9_7f4a_7c15);
                    let want = ref_fn.call(s, inp);
                    let got = obf_fn.call(s, inp);
                    assert_eq!(got, want, "mismatch at iter {i}");
                    s = want;
                }
            }
        }

        // Verify x86-64 backend lowering of SuperDagRet + lean zero check.
        let mut x64_mod = parse(&context, ir);
        let triple = TargetTriple::create("x86_64-unknown-linux-gnu");
        x64_mod.set_triple(&triple);
        let target = Target::from_triple(&triple).unwrap();
        let tm = target
            .create_target_machine(
                &triple,
                "generic",
                "",
                OptimizationLevel::Aggressive,
                RelocMode::PIC,
                CodeModel::Default,
            )
            .unwrap();
        x64_mod.set_data_layout(&tm.get_target_data().get_data_layout());
        transform_with_all_options(
            &mut x64_mod,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
        )
        .unwrap();
        assert!(x64_mod.verify().is_ok());
        let obj = tm
            .write_to_memory_buffer(&x64_mod, FileType::Object)
            .unwrap();
        assert!(!obj.as_slice().is_empty());
    }

    #[test]
    fn vm_tier24_superload_prebinop_casts_gepcast_and_rmw_execute() {
        let ir = r#"
define i32 @table_and_rmw(ptr %tab, ptr %bytes, ptr %out, ptr %pos_ptr, i32 %idx, i32 %mask) nounwind {
entry:
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %cur = phi i32 [ %idx, %entry ], [ %next_cur, %loop ]
  %acc = phi i32 [ 0, %entry ], [ %nacc, %loop ]
  %ext_cur = zext i32 %cur to i64
  %p0 = getelementptr inbounds i8, ptr %bytes, i64 %ext_cur
  %b0 = load i8, ptr %p0, align 1
  %p1 = getelementptr inbounds i8, ptr %p0, i64 1
  %b1 = load i8, ptr %p1, align 1
  %b1_32 = zext i8 %b1 to i32
  %masked = and i32 %cur, %mask
  %ext_m = zext i32 %masked to i64
  %tptr = getelementptr inbounds i16, ptr %tab, i64 %ext_m
  %tval = load i16, ptr %tptr, align 2
  %next_cur = zext i16 %tval to i32
  %idx1 = add i32 %i, 1
  %ext_i1 = zext i32 %idx1 to i64
  %bp = getelementptr inbounds i8, ptr %bytes, i64 %ext_i1
  %bv = load i8, ptr %bp, align 1
  %bv32 = zext i8 %bv to i32
  %old_pos = load i64, ptr %pos_ptr, align 8
  %new_pos = add i64 %old_pos, 1
  store i64 %new_pos, ptr %pos_ptr, align 8
  %out_p = getelementptr inbounds i8, ptr %out, i64 %old_pos
  store i8 %b0, ptr %out_p, align 1
  %s0 = add i32 %acc, %b1_32
  %s1 = add i32 %s0, %bv32
  %nacc = xor i32 %s1, %next_cur
  %ni = add i32 %i, 1
  %done = icmp eq i32 %ni, 6
  br i1 %done, label %exit, label %loop

exit:
  ret i32 %nacc
}

define i64 @rmw_blocked_by_store(ptr %a, ptr %b) nounwind {
entry:
  %v0 = load i64, ptr %a, align 8
  store i64 99, ptr %b, align 8
  %v1 = add i64 %v0, 1
  store i64 %v1, ptr %a, align 8
  ret i64 %v0
}
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_mod = parse(&context, ir);
            util::set_native_test_target(&obf_mod);
            let st = transform_with_all_options(
                &mut obf_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
            )
            .unwrap();
            assert_eq!(st.functions, 2);
            assert!(obf_mod.verify().is_ok());

            let fn_ir = obf_mod
                .get_function("table_and_rmw")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                fn_ir.contains("vm.super.gepc:")
                    && fn_ir.contains("vm.super.rmw:")
                    && fn_ir.contains("vm.super.load:")
                    && fn_ir.contains("vm.super.loadi:"),
                "expected SuperGepCast, SuperMemPostInc, SuperLoad, and SuperLoadImm:\n{fn_ir}"
            );
            assert!(
                fn_ir.contains("vm.bij.pa") && fn_ir.contains("vm.bij.dbar"),
                "expected lean in-loop small-const equality on loop exit:\n{fn_ir}"
            );

            let neg_ir = obf_mod
                .get_function("rmw_blocked_by_store")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                !neg_ir.contains("vm.super.rmw:"),
                "intervening store must prevent SuperMemPostInc:\n{neg_ir}"
            );

            let obf_engine = obf_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type TabFn =
                    unsafe extern "C" fn(*const u16, *const u8, *mut u8, *mut u64, u32, u32) -> u32;
                type AliasFn = unsafe extern "C" fn(*mut u64, *mut u64) -> u64;
                let ref_tab = plain_engine.get_function::<TabFn>("table_and_rmw").unwrap();
                let obf_tab = obf_engine.get_function::<TabFn>("table_and_rmw").unwrap();
                let tab: [u16; 8] = [3, 5, 7, 1, 6, 2, 0, 4];
                let bytes: [u8; 16] = [
                    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                    0xee, 0xff, 0x10,
                ];
                let mut out_ref = [0u8; 8];
                let mut out_obf = [0u8; 8];
                let mut pos_ref = 0u64;
                let mut pos_obf = 0u64;
                let want = ref_tab.call(
                    tab.as_ptr(),
                    bytes.as_ptr(),
                    out_ref.as_mut_ptr(),
                    &mut pos_ref,
                    2,
                    7,
                );
                let got = obf_tab.call(
                    tab.as_ptr(),
                    bytes.as_ptr(),
                    out_obf.as_mut_ptr(),
                    &mut pos_obf,
                    2,
                    7,
                );
                assert_eq!(got, want);
                assert_eq!(pos_obf, pos_ref);
                assert_eq!(out_obf, out_ref);

                // Aliasing pointers test: store 99 to *b aliases *a, so %v0 must stay old value
                // and *a must become old+1 (not 100).
                let ref_alias = plain_engine
                    .get_function::<AliasFn>("rmw_blocked_by_store")
                    .unwrap();
                let obf_alias = obf_engine
                    .get_function::<AliasFn>("rmw_blocked_by_store")
                    .unwrap();
                let mut a_ref = 10u64;
                let mut a_obf = 10u64;
                assert_eq!(
                    obf_alias.call(&mut a_obf, &mut a_obf),
                    ref_alias.call(&mut a_ref, &mut a_ref)
                );
                assert_eq!(a_obf, a_ref);
            }
        }
    }

    #[test]
    fn vm_tier24_loop_priority_copy_coalescing_eliminates_hot_loop_copies() {
        let ir = r#"
define i32 @hot_chain_vs_cold_update(ptr %buf, i32 %n, i32 %init_best) nounwind {
entry:
  br label %head

head:
  %best = phi i32 [ %init_best, %entry ], [ %best_next, %tail ]
  %i = phi i32 [ 0, %entry ], [ %i_next, %tail ]
  %tag = phi i8 [ 7, %entry ], [ %tag_next, %tail ]
  %ie = zext i32 %i to i64
  %p = getelementptr inbounds i8, ptr %buf, i64 %ie
  %b = load i8, ptr %p, align 1
  %m0 = icmp eq i8 %b, %tag
  br i1 %m0, label %check_cand, label %tail

check_cand:
  %cand = add i32 %i, 3
  %better = icmp sgt i32 %cand, %best
  br i1 %better, label %update, label %tail

update:
  %new_tag = xor i8 %tag, 5
  br label %tail

tail:
  %best_next = phi i32 [ %best, %head ], [ %best, %check_cand ], [ %cand, %update ]
  %tag_next = phi i8 [ %tag, %head ], [ %tag, %check_cand ], [ %new_tag, %update ]
  %i_next = add i32 %i, 1
  %done = icmp uge i32 %i_next, %n
  br i1 %done, label %exit, label %head

exit:
  ret i32 %best_next
}
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_mod = parse(&context, ir);
            util::set_native_test_target(&obf_mod);
            let st = transform_with_all_options(
                &mut obf_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
            )
            .unwrap();
            assert_eq!(st.functions, 1);
            assert!(obf_mod.verify().is_ok());

            let obf_engine = obf_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type ChainFn = unsafe extern "C" fn(*const u8, u32, i32) -> i32;
                let ref_fn = plain_engine
                    .get_function::<ChainFn>("hot_chain_vs_cold_update")
                    .unwrap();
                let obf_fn = obf_engine
                    .get_function::<ChainFn>("hot_chain_vs_cold_update")
                    .unwrap();
                let buf: [u8; 16] = [1, 2, 7, 4, 2, 6, 7, 8, 2, 7, 10, 11, 2, 13, 7, 15];
                for &(n, init) in &[(1u32, 0i32), (8, 0), (16, 0), (16, 10), (16, 100)] {
                    assert_eq!(
                        obf_fn.call(buf.as_ptr(), n, init),
                        ref_fn.call(buf.as_ptr(), n, init),
                        "mismatch for n={n}, init={init}"
                    );
                }
            }
        }
    }

    #[test]
    fn vm_tier24_superbinary_never_double_claims_superload_prebinop_or_rmw() {
        // Regression test: when `lshr` immediately precedes `and -> zext -> gep -> load`
        // (where `and` is claimed by `SuperLoad` as `PreBinOp`) or a binary op precedes
        // `load -> add -> store` (`SuperMemPostInc`), `selectSuperinstructions` must not
        // double-claim the already-fused second instruction into a `SuperBinary`.
        let ir = r#"
@TBL = private constant [16 x i32] [i32 11, i32 22, i32 33, i32 44, i32 55, i32 66, i32 77, i32 88, i32 99, i32 110, i32 121, i32 132, i32 143, i32 154, i32 165, i32 176], align 4

define i32 @shift_into_superload_prebinop(i64 %nonce, ptr %ctr) nounwind {
entry:
  %lo = trunc i64 %nonce to i32
  %a = xor i32 %lo, 305419896
  %hi64 = lshr i64 %nonce, 32
  %hi = trunc i64 %hi64 to i32
  %b = xor i32 %hi, -1985229329
  %a_idx32 = and i32 %a, 15
  %a_idx = zext nneg i32 %a_idx32 to i64
  %a_ptr = getelementptr inbounds [4 x i8], ptr @TBL, i64 %a_idx
  %k0 = load i32, ptr %a_ptr, align 4
  %b_shr = lshr i32 %b, 4
  %b_idx32 = and i32 %b_shr, 15
  %b_idx = zext nneg i32 %b_idx32 to i64
  %b_ptr = getelementptr inbounds [4 x i8], ptr @TBL, i64 %b_idx
  %k1 = load i32, ptr %b_ptr, align 4
  %c0 = load i32, ptr %ctr, align 4
  %c1 = add i32 %c0, 3
  store i32 %c1, ptr %ctr, align 4
  %sum = add i32 %k0, %k1
  %out = xor i32 %sum, %c0
  ret i32 %out
}
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut obf_mod = parse(&context, ir);
            util::set_native_test_target(&obf_mod);
            let st = transform_with_all_options(
                &mut obf_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
            )
            .unwrap();
            assert_eq!(st.functions, 1);
            assert!(obf_mod.verify().is_ok());

            let obf_engine = obf_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type ShiftFn = unsafe extern "C" fn(u64, *mut i32) -> i32;
                let ref_fn = plain_engine
                    .get_function::<ShiftFn>("shift_into_superload_prebinop")
                    .unwrap();
                let obf_fn = obf_engine
                    .get_function::<ShiftFn>("shift_into_superload_prebinop")
                    .unwrap();
                for &nonce in &[
                    0u64,
                    0x62f1_8a4d_9c35_e70b,
                    0xdead_beef_cafe_babe,
                    0xffff_ffff_ffff_ffff,
                ] {
                    let mut c_ref = 17i32;
                    let mut c_obf = 17i32;
                    assert_eq!(
                        obf_fn.call(nonce, &mut c_obf),
                        ref_fn.call(nonce, &mut c_ref),
                        "mismatch for nonce={nonce:#x}"
                    );
                    assert_eq!(c_obf, c_ref);
                }
            }
        }
    }

    #[test]
    fn tier28_vm_decoupled_xorm_and_loop_free_homomorphic_dyneq_msvc_x64() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        let ir = r#"
define i32 @vm_t28_loop_vs_handshake(i64 %nonce, i64 %resp, i32 %n) nounwind {
entry:
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i64 [ %nonce, %entry ], [ %nacc, %loop ]
  %step = xor i64 %acc, 11400714819323198485
  %nacc = add i64 %step, 2654435761
  %ni = add i32 %i, 1
  %in_loop_eq = icmp eq i32 %ni, %n
  br i1 %in_loop_eq, label %exit, label %loop, !llvm.loop !0

exit:
  %ok = icmp eq i64 %nacc, %resp
  %out = zext i1 %ok to i32
  ret i32 %out
}

!0 = distinct !{!0}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let st = transform_with_all_options(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
        )
        .unwrap();
        assert_eq!(st.functions, 1);
        assert!(obf.verify().is_ok());

        let fn_ir = obf
            .get_function("vm_t28_loop_vs_handshake")
            .unwrap()
            .print_to_string()
            .to_string();
        // Decoupled XorM Feistel + precomputed badd/rk before vm.cm.m1b.
        assert!(
            fn_ir.contains("vm.rm.xm0")
                && fn_ir.contains("vm.rm.xm1")
                && fn_ir.contains("vm.rm.xm3"),
            "expected decoupled nonlinear XorM derivation:\n{fn_ir}"
        );
        let commit_block = fn_ir.split("vm.commit.0:").nth(1).unwrap();
        let badd_pos = commit_block.find("vm.rm.badd").unwrap();
        let m1b_pos = commit_block.find("vm.cm.m1b").unwrap();
        let renc_pos = commit_block.find("vm.rm.renc").unwrap();
        assert!(
            badd_pos < m1b_pos && m1b_pos < renc_pos,
            "BNT must be consumed into BiasedBNT/Rot before MaskBarrier and FinishWriteX:\n{commit_block}"
        );
        // Exactly 1 @__lyra_pf_dyneq_spn call (for the exit handshake; in-loop cmp stays fast).
        assert_eq!(
            fn_ir.matches("@__lyra_pf_dyneq_spn(").count(),
            1,
            "expected exactly one homomorphic 512-bit dyneq SPN call (loop-free exit only):\n{fn_ir}"
        );
        let spn_ir = obf
            .get_function("__lyra_pf_dyneq_spn")
            .expect("expected shared __lyra_pf_dyneq_spn helper")
            .print_to_string()
            .to_string();
        assert!(
            spn_ir.contains("@__lyra_pf_dyneq("),
            "expected shared SPN helper to call @__lyra_pf_dyneq:\n{spn_ir}"
        );

        let obf_engine = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type FnTy = unsafe extern "C" fn(u64, u64, u32) -> i32;
            let ref_fn = plain_engine
                .get_function::<FnTy>("vm_t28_loop_vs_handshake")
                .unwrap();
            let obf_fn = obf_engine
                .get_function::<FnTy>("vm_t28_loop_vs_handshake")
                .unwrap();
            for &(nonce, n) in &[(0u64, 1u32), (0x7a4e_19c3_b82d_6051, 5), (u64::MAX, 3)] {
                let mut acc = nonce;
                for _ in 0..n {
                    acc = (acc ^ 11400714819323198485u64).wrapping_add(2654435761u64);
                }
                assert_eq!(obf_fn.call(nonce, acc, n), ref_fn.call(nonce, acc, n));
                assert_eq!(obf_fn.call(nonce, acc, n), 1);
                assert_eq!(obf_fn.call(nonce, acc ^ 1, n), 0);
                assert_eq!(obf_fn.call(nonce, acc ^ (1u64 << 63), n), 0);
            }
        }

        util::init_llvm_test_targets();
        for triple_str in ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"] {
            let mut m = parse(&context, ir);
            let triple = TargetTriple::create(triple_str);
            let target = Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "x86-64",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::Default,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_triple(&triple);
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st_t = transform_with_all_options(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
            )
            .unwrap();
            assert_eq!(st_t.functions, 1);
            assert!(m.verify().is_ok());
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty());
        }
    }

    #[test]
    fn vm_tier30_hints_expect_and_memory_transfer_intrinsics_execute_exactly() {
        let ir = r#"
declare void @llvm.lifetime.start.p0(ptr nocapture)
declare void @llvm.lifetime.end.p0(ptr nocapture)
declare void @llvm.assume(i1)
declare void @llvm.experimental.noalias.scope.decl(metadata)
declare i32 @llvm.expect.i32(i32, i32)
declare i32 @llvm.expect.with.probability.i32(i32, i32, double immarg)
declare void @llvm.memcpy.p0.p0.i64(ptr noalias writeonly, ptr noalias readonly, i64, i1 immarg)
declare void @llvm.memmove.p0.p0.i64(ptr writeonly, ptr readonly, i64, i1 immarg)
declare void @llvm.memset.p0.i64(ptr writeonly, i8, i64, i1 immarg)

define i32 @hints_and_mem(ptr noundef %src, i8 noundef %fill, i32 noundef %k) nounwind {
entry:
  %buf = alloca [16 x i8], align 8
  call void @llvm.lifetime.start.p0(ptr nonnull %buf)
  call void @llvm.experimental.noalias.scope.decl(metadata !0)
  %nz = icmp ne ptr %src, null
  call void @llvm.assume(i1 %nz)
  call void @llvm.assume(i1 true) [ "align"(ptr %src, i64 1) ]
  call void @llvm.memset.p0.i64(ptr noundef writeonly align 1 %buf, i8 noundef %fill, i64 noundef 16, i1 noundef false)
  call void @llvm.memcpy.p0.p0.i64(ptr noundef align 1 %buf, ptr noundef align 1 %src, i64 noundef 8, i1 noundef false)
  %dst_ov = getelementptr inbounds i8, ptr %buf, i64 4
  call void @llvm.memmove.p0.p0.i64(ptr noundef align 1 %dst_ov, ptr noundef align 1 %buf, i64 noundef 8, i1 noundef false)
  %p11 = getelementptr inbounds i8, ptr %buf, i64 11
  %b0 = load i8, ptr %buf, align 1
  %b11 = load i8, ptr %p11, align 1
  %p15 = getelementptr inbounds i8, ptr %buf, i64 15
  %b15 = load i8, ptr %p15, align 1
  call void @llvm.lifetime.end.p0(ptr nonnull %buf)
  %e1 = call i32 @llvm.expect.i32(i32 %k, i32 7)
  %e2 = call i32 @llvm.expect.with.probability.i32(i32 %e1, i32 7, double 0.9)
  %z0 = zext i8 %b0 to i32
  %z11 = zext i8 %b11 to i32
  %z15 = zext i8 %b15 to i32
  %s1 = add i32 %z0, %z11
  %s2 = xor i32 %s1, %z15
  %out = add i32 %s2, %e2
  ret i32 %out
}

!0 = !{!1}
!1 = distinct !{!1, !2}
!2 = distinct !{!2}
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for (sup, div, keyed, nl, opq) in [
            (false, false, true, false, true),
            (true, true, true, true, true),
        ] {
            let mut obf_mod = parse(&context, ir);
            util::set_native_test_target(&obf_mod);
            let st = transform_with_all_options(
                &mut obf_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                sup,
                div,
                keyed,
                nl,
                opq,
                false,
            )
            .unwrap();
            assert_eq!(st.functions, 1);
            assert!(obf_mod.verify().is_ok());

            let obf_engine = obf_mod
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(*const u8, u8, i32) -> i32;
                let ref_fn = plain_engine.get_function::<FnTy>("hints_and_mem").unwrap();
                let obf_fn = obf_engine.get_function::<FnTy>("hints_and_mem").unwrap();
                let src: [u8; 8] = [10, 20, 30, 40, 50, 60, 70, 80];
                for &(fill, k) in &[(0u8, 0i32), (0xaa, 7), (0xff, -12345)] {
                    assert_eq!(
                        obf_fn.call(src.as_ptr(), fill, k),
                        ref_fn.call(src.as_ptr(), fill, k)
                    );
                }
            }
        }
    }

    #[test]
    fn vm_tier30_overflow_intrinsics_all_six_exact_boundaries() {
        let ir = r#"
declare {i64, i1} @llvm.uadd.with.overflow.i64(i64, i64)
declare {i64, i1} @llvm.usub.with.overflow.i64(i64, i64)
declare {i64, i1} @llvm.sadd.with.overflow.i64(i64, i64)
declare {i64, i1} @llvm.ssub.with.overflow.i64(i64, i64)
declare {i64, i1} @llvm.umul.with.overflow.i64(i64, i64)
declare {i64, i1} @llvm.smul.with.overflow.i64(i64, i64)
declare {i32, i1} @llvm.umul.with.overflow.i32(i32, i32)
declare {i32, i1} @llvm.smul.with.overflow.i32(i32, i32)

define i64 @check_overflows(i64 %a, i64 %b, ptr %flags_out) nounwind {
entry:
  %ua = call {i64, i1} @llvm.uadd.with.overflow.i64(i64 %a, i64 %b)
  %ua_v = extractvalue {i64, i1} %ua, 0
  %ua_f = extractvalue {i64, i1} %ua, 1
  %us = call {i64, i1} @llvm.usub.with.overflow.i64(i64 %a, i64 %b)
  %us_v = extractvalue {i64, i1} %us, 0
  %us_f = extractvalue {i64, i1} %us, 1
  %sa = call {i64, i1} @llvm.sadd.with.overflow.i64(i64 %a, i64 %b)
  %sa_v = extractvalue {i64, i1} %sa, 0
  %sa_f = extractvalue {i64, i1} %sa, 1
  %ss = call {i64, i1} @llvm.ssub.with.overflow.i64(i64 %a, i64 %b)
  %ss_v = extractvalue {i64, i1} %ss, 0
  %ss_f = extractvalue {i64, i1} %ss, 1
  %um = call {i64, i1} @llvm.umul.with.overflow.i64(i64 %a, i64 %b)
  %um_v = extractvalue {i64, i1} %um, 0
  %um_f = extractvalue {i64, i1} %um, 1
  %sm = call {i64, i1} @llvm.smul.with.overflow.i64(i64 %a, i64 %b)
  %sm_v = extractvalue {i64, i1} %sm, 0
  %sm_f = extractvalue {i64, i1} %sm, 1
  %a32 = trunc i64 %a to i32
  %b32 = trunc i64 %b to i32
  %um32 = call {i32, i1} @llvm.umul.with.overflow.i32(i32 %a32, i32 %b32)
  %um32_f = extractvalue {i32, i1} %um32, 1
  %sm32 = call {i32, i1} @llvm.smul.with.overflow.i32(i32 %a32, i32 %b32)
  %sm32_f = extractvalue {i32, i1} %sm32, 1

  %f0 = zext i1 %ua_f to i32
  %f1 = shl i32 (zext i1 %us_f to i32), 1
  %f2 = shl i32 (zext i1 %sa_f to i32), 2
  %f3 = shl i32 (zext i1 %ss_f to i32), 3
  %f4 = shl i32 (zext i1 %um_f to i32), 4
  %f5 = shl i32 (zext i1 %sm_f to i32), 5
  %f6 = shl i32 (zext i1 %um32_f to i32), 6
  %f7 = shl i32 (zext i1 %sm32_f to i32), 7
  %m01 = or i32 %f0, %f1
  %m23 = or i32 %f2, %f3
  %m45 = or i32 %f4, %f5
  %m67 = or i32 %f6, %f7
  %m03 = or i32 %m01, %m23
  %m47 = or i32 %m45, %m67
  %mask = or i32 %m03, %m47
  store i32 %mask, ptr %flags_out, align 4

  %x1 = xor i64 %ua_v, %us_v
  %x2 = xor i64 %sa_v, %ss_v
  %x3 = xor i64 %um_v, %sm_v
  %out = xor i64 (xor i64 %x1, %x2), %x3
  ret i64 %out
}
"#;
        // Rewrite nested constant-expr-like shorthand cleanly in valid LLVM IR:
        let ir = ir
            .replace(
                "%f1 = shl i32 (zext i1 %us_f to i32), 1",
                "%z1 = zext i1 %us_f to i32\n  %f1 = shl i32 %z1, 1",
            )
            .replace(
                "%f2 = shl i32 (zext i1 %sa_f to i32), 2",
                "%z2 = zext i1 %sa_f to i32\n  %f2 = shl i32 %z2, 2",
            )
            .replace(
                "%f3 = shl i32 (zext i1 %ss_f to i32), 3",
                "%z3 = zext i1 %ss_f to i32\n  %f3 = shl i32 %z3, 3",
            )
            .replace(
                "%f4 = shl i32 (zext i1 %um_f to i32), 4",
                "%z4 = zext i1 %um_f to i32\n  %f4 = shl i32 %z4, 4",
            )
            .replace(
                "%f5 = shl i32 (zext i1 %sm_f to i32), 5",
                "%z5 = zext i1 %sm_f to i32\n  %f5 = shl i32 %z5, 5",
            )
            .replace(
                "%f6 = shl i32 (zext i1 %um32_f to i32), 6",
                "%z6 = zext i1 %um32_f to i32\n  %f6 = shl i32 %z6, 6",
            )
            .replace(
                "%f7 = shl i32 (zext i1 %sm32_f to i32), 7",
                "%z7 = zext i1 %sm32_f to i32\n  %f7 = shl i32 %z7, 7",
            )
            .replace(
                "%out = xor i64 (xor i64 %x1, %x2), %x3",
                "%x12 = xor i64 %x1, %x2\n  %out = xor i64 %x12, %x3",
            );

        let context = Context::create();
        let plain_mod = parse(&context, &ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let cases: &[(u64, u64)] = &[
            (0, 0),
            (0, 1),
            (1, 0),
            (0, u64::MAX),
            (u64::MAX, 0),
            (0, i64::MIN as u64),
            (i64::MIN as u64, 0),
            (i64::MIN as u64, 1),
            (i64::MIN as u64, u64::MAX), // INT64_MIN * -1 overflows signed!
            (i64::MIN as u64, 2),
            (i64::MIN as u64, i64::MIN as u64),
            (i64::MAX as u64, 1),
            (i64::MAX as u64, u64::MAX),
            (i64::MAX as u64, 2),
            (u64::MAX, 1),
            (u64::MAX, u64::MAX),
            (0xFFFF_FFFF, 0xFFFF_FFFF),
            (1u64 << 32, 1u64 << 32),
            (1u64 << 31, 1u64 << 32),
            ((-(1i64 << 31)) as u64, 1u64 << 32), // -2^31 * 2^32 == INT64_MIN (no signed ov!)
            ((-(1i64 << 31)) as u64, (-(1i64 << 32)) as u64), // +2^63 (signed ov!)
            (0x1_0000_0001, 0xFFFF_FFFF),
            (10, 1_844_674_407_370_955_161),
            (10, 1_844_674_407_370_955_162),
        ];

        for (sup, div, keyed, nl, opq) in [
            (false, false, true, false, true),
            (true, true, true, true, true),
        ] {
            let mut obf_mod = parse(&context, &ir);
            util::set_native_test_target(&obf_mod);
            let st = transform_with_all_options(
                &mut obf_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                sup,
                div,
                keyed,
                nl,
                opq,
                false,
            )
            .unwrap();
            assert_eq!(st.functions, 1);
            assert!(obf_mod.verify().is_ok());

            let obf_engine = obf_mod
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(u64, u64, *mut u32) -> u64;
                let ref_fn = plain_engine
                    .get_function::<FnTy>("check_overflows")
                    .unwrap();
                let obf_fn = obf_engine.get_function::<FnTy>("check_overflows").unwrap();
                for &(a, b) in cases {
                    let mut rf = 0u32;
                    let mut of = 0u32;
                    let rv = ref_fn.call(a, b, &mut rf);
                    let ov = obf_fn.call(a, b, &mut of);
                    assert_eq!((ov, of), (rv, rf), "mismatch for a={a:#x} b={b:#x}");
                }
            }
        }
    }

    #[test]
    fn vm_tier30_flat_scalar_aggregates_args_ret_phi_select_aggcall_and_lowering() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        util::init_llvm_test_targets();

        let ir = r#"
define internal [2 x i64] @helper_pair([2 x i64] %in, i64 %k) noinline nounwind "lyra.no_obfuscate" {
entry:
  %a = extractvalue [2 x i64] %in, 0
  %b = extractvalue [2 x i64] %in, 1
  %na = xor i64 %a, %k
  %nb = add i64 %b, %na
  %r0 = insertvalue [2 x i64] poison, i64 %na, 0
  %r1 = insertvalue [2 x i64] %r0, i64 %nb, 1
  ret [2 x i64] %r1
}

define [2 x i64] @agg_pipeline([2 x i64] %seed, i32 %n) nounwind {
entry:
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %cur = phi [2 x i64] [ %seed, %entry ], [ %next_agg, %loop ]
  %done = icmp uge i32 %i, %n
  br i1 %done, label %exit, label %body

body:
  %iz = zext i32 %i to i64
  %step = call [2 x i64] @helper_pair([2 x i64] %cur, i64 %iz)
  %s0 = extractvalue [2 x i64] %step, 0
  %s1 = extractvalue [2 x i64] %step, 1
  %odd = trunc i32 %i to i1
  %alt0 = insertvalue [2 x i64] [i64 17, i64 29], i64 %s1, 0
  %alt1 = insertvalue [2 x i64] %alt0, i64 %s0, 1
  %next_agg = select i1 %odd, [2 x i64] %alt1, [2 x i64] %step
  %ni = add i32 %i, 1
  br label %loop

exit:
  ret [2 x i64] %cur
}

; Wrapper so C ABI call is simple across platforms for JIT verification.
define i64 @call_agg_pipeline(i64 %a, i64 %b, i32 %n, ptr %out_hi) nounwind "lyra.no_obfuscate" {
entry:
  %s0 = insertvalue [2 x i64] poison, i64 %a, 0
  %s1 = insertvalue [2 x i64] %s0, i64 %b, 1
  %res = call [2 x i64] @agg_pipeline([2 x i64] %s1, i32 %n)
  %r0 = extractvalue [2 x i64] %res, 0
  %r1 = extractvalue [2 x i64] %res, 1
  store i64 %r1, ptr %out_hi, align 8
  ret i64 %r0
}
"#;
        // Fix loop backedge predecessor label (%body, not %loop):
        let ir = ir
            .replace("[ %ni, %loop ]", "[ %ni, %body ]")
            .replace("[ %next_agg, %loop ]", "[ %next_agg, %body ]");

        let context = Context::create();
        let plain_mod = parse(&context, &ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for (sup, div, keyed, nl, opq) in [
            (false, false, true, false, true),
            (true, true, true, true, true),
        ] {
            let mut obf_mod = parse(&context, &ir);
            util::set_native_test_target(&obf_mod);
            let st = transform_with_all_options(
                &mut obf_mod,
                &mut StdRng::seed_from_u64(42),
                None,
                sup,
                div,
                keyed,
                nl,
                opq,
                false,
            )
            .unwrap();
            assert_eq!(st.functions, 1);
            assert!(obf_mod.verify().is_ok());

            let obf_engine = obf_mod
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(u64, u64, u32, *mut u64) -> u64;
                let ref_fn = plain_engine
                    .get_function::<FnTy>("call_agg_pipeline")
                    .unwrap();
                let obf_fn = obf_engine
                    .get_function::<FnTy>("call_agg_pipeline")
                    .unwrap();
                for &(a, b, n) in &[
                    (0u64, 0u64, 0u32),
                    (1, 2, 1),
                    (0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210, 5),
                    (u64::MAX, 42, 8),
                ] {
                    let mut rhi = 0u64;
                    let mut ohi = 0u64;
                    let rlo = ref_fn.call(a, b, n, &mut rhi);
                    let olo = obf_fn.call(a, b, n, &mut ohi);
                    assert_eq!((olo, ohi), (rlo, rhi), "a={a:#x} b={b:#x} n={n}");
                }
            }
        }

        // Cross-target object lowering verification (Linux x86-64 + Windows MSVC x86-64).
        for (triple_str, dl) in [
            (
                "x86_64-unknown-linux-gnu",
                "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
            ),
            (
                "x86_64-pc-windows-msvc",
                "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
            ),
        ] {
            let targeted_ir =
                format!("target triple = \"{triple_str}\"\ntarget datalayout = \"{dl}\"\n{ir}");
            let mut m = parse(&context, &targeted_ir);
            let st = transform_with_all_options(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
            )
            .unwrap();
            assert_eq!(st.functions, 1, "{triple_str}");
            let triple = TargetTriple::create(triple_str);
            let tm = Target::from_triple(&triple)
                .unwrap()
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "{triple_str}");
        }
    }

    #[test]
    fn vm_tier30_unsupported_aggregates_and_non_as0_memcpy_stay_untouched() {
        let cases = [
            // Nested struct aggregate (>1 level)
            r#"define i32 @nested({ { i32, i32 }, i32 } %a) {
                %inner = extractvalue { { i32, i32 }, i32 } %a, 0
                %v = extractvalue { i32, i32 } %inner, 0
                %x = add i32 %v, 1
                %y = xor i32 %x, 3
                ret i32 %y
            }"#,
            // >16 fields (over Upgrade 3's 16-field flat aggregate ceiling)
            r#"define i32 @seventeen([17 x i32] %a) {
                %v = extractvalue [17 x i32] %a, 0
                %x = add i32 %v, 1
                %y = xor i32 %x, 3
                ret i32 %y
            }"#,
            // Unsupported 128-bit floating-point aggregate element
            r#"define i64 @fp_agg({ fp128, i64 } %a) {
                %v = extractvalue { fp128, i64 } %a, 1
                %x = add i64 %v, 1
                %y = xor i64 %x, 3
                ret i64 %y
            }"#,
            // Aggregate load (not flat SSA scalarization)
            r#"define i64 @agg_load(ptr %p) {
                %a = load [2 x i64], ptr %p, align 8
                %v = extractvalue [2 x i64] %a, 0
                %x = add i64 %v, 1
                %y = xor i64 %x, 3
                ret i64 %y
            }"#,
            // Non-AS0 memcpy
            r#"declare void @llvm.memcpy.p1.p0.i64(ptr addrspace(1), ptr, i64, i1 immarg)
            define i32 @as1_memcpy(ptr addrspace(1) %d, ptr %s, i32 %x) {
                call void @llvm.memcpy.p1.p0.i64(ptr addrspace(1) %d, ptr %s, i64 4, i1 false)
                %a = add i32 %x, 1
                %b = xor i32 %a, 2
                ret i32 %b
            }"#,
        ];
        let context = Context::create();
        for src in cases {
            let mut m = parse(&context, src);
            util::set_native_test_target(&m);
            let before = m.print_to_string();
            let st = transform_with_all_options(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
            )
            .unwrap();
            assert_eq!(st.functions, 0, "{src}");
            assert_eq!(m.print_to_string(), before, "{src}");
        }
    }

    #[test]
    fn tier32_vm_quadratic_spn_dyneq_and_raw_slot_read() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let ir = r#"
define i32 @vm_t32_dyneq64(i64 %nonce, i64 %resp) nounwind {
entry:
  %a0 = trunc i64 %nonce to i32
  %b0_64 = lshr i64 %nonce, 32
  %b0 = trunc i64 %b0_64 to i32
  %m0 = xor i32 %a0, 1833642405
  %m1 = mul i32 %m0, 666066193
  %m2 = add i32 %b0, %m1
  %m3 = xor i32 %m2, 2085165877
  %hi = zext i32 %m3 to i64
  %hi_sh = shl i64 %hi, 32
  %lo = zext i32 %m1 to i64
  %exp = or i64 %hi_sh, %lo
  %eq = icmp eq i64 %resp, %exp
  %r = zext i1 %eq to i32
  ret i32 %r
}

define i32 @vm_t32_dyneq32_ne(i32 %x, i32 %y) nounwind {
entry:
  %t0 = xor i32 %x, 1368227403
  %t1 = mul i32 %t0, 666066193
  %t2 = add i32 %t1, 305419896
  %ne = icmp ne i32 %y, %t2
  %r = zext i1 %ne to i32
  ret i32 %r
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let st = transform_with_all_options(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
        )
        .unwrap();
        assert_eq!(st.functions, 2);
        assert!(obf.verify().is_ok());

        let spn_ir = obf
            .get_function("__lyra_pf_dyneq_spn")
            .expect("expected shared __lyra_pf_dyneq_spn helper")
            .print_to_string()
            .to_string();
        assert!(
            spn_ir.contains("@__lyra_pf_dyneq(")
                && spn_ir.contains("spn.q2")
                && spn_ir.contains("spn.q32l2")
                && spn_ir.contains("spn.qsum"),
            "shared SPN helper must emit 2-round quadratic SPN dyneq:\n{spn_ir}"
        );
        for name in ["vm_t32_dyneq64", "vm_t32_dyneq32_ne"] {
            let fn_ir = obf
                .get_function(name)
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                fn_ir.contains("@__lyra_pf_dyneq_spn(") && !fn_ir.contains("vm.deq.ba"),
                "{name} must emit shared 2-round quadratic SPN dyneq without Goubin B2A:\n{fn_ir}"
            );
        }

        let obf_engine = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type Fn64 = unsafe extern "C" fn(u64, u64) -> i32;
            type Fn32 = unsafe extern "C" fn(u32, u32) -> i32;
            let ref64 = plain_engine.get_function::<Fn64>("vm_t32_dyneq64").unwrap();
            let obf64 = obf_engine.get_function::<Fn64>("vm_t32_dyneq64").unwrap();
            let ref32 = plain_engine
                .get_function::<Fn32>("vm_t32_dyneq32_ne")
                .unwrap();
            let obf32 = obf_engine
                .get_function::<Fn32>("vm_t32_dyneq32_ne")
                .unwrap();

            for &nonce in &[
                0u64,
                1,
                0xffff_ffff,
                1u64 << 32,
                0x53a7_c189_d4e2_0f6b,
                u64::MAX,
            ] {
                let a0 = nonce as u32;
                let b0 = (nonce >> 32) as u32;
                let m1 = (a0 ^ 1833642405u32).wrapping_mul(666066193u32);
                let m3 = b0.wrapping_add(m1) ^ 2085165877u32;
                let exp = ((m3 as u64) << 32) | (m1 as u64);
                for &resp in &[0u64, exp, exp ^ 1, exp ^ (1u64 << 32), exp ^ (1u64 << 63)] {
                    assert_eq!(obf64.call(nonce, resp), ref64.call(nonce, resp));
                }
                assert_eq!(obf64.call(nonce, exp), 1);
            }
            for &x in &[0u32, 1, 0x7fff_ffff, 0x8000_0000, 0xdead_beef, u32::MAX] {
                let exp = (x ^ 1368227403u32)
                    .wrapping_mul(666066193u32)
                    .wrapping_add(305419896u32);
                for &y in &[0u32, exp, exp ^ 1, exp ^ 0x8000_0000] {
                    assert_eq!(obf32.call(x, y), ref32.call(x, y));
                }
                assert_eq!(obf32.call(x, exp), 0);
            }
        }

        util::init_llvm_test_targets();
        for triple_str in ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"] {
            let mut m = parse(&context, ir);
            let triple = TargetTriple::create(triple_str);
            let target = Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "x86-64",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::Default,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_triple(&triple);
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st_t = transform_with_all_options(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
            )
            .unwrap();
            assert_eq!(st_t.functions, 2);
            assert!(m.verify().is_ok());
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty());
        }
    }

    #[test]
    fn tier33_bounded_small_loops_stay_eligible_while_hot_nested_and_overbudget_loops_skip() {
        let ir = r#"
define internal i32 @called_from_small_loop(i32 %x) noinline {
entry:
  %a = xor i32 %x, 1650317971
  %b = mul i32 %a, 666066193
  %c = add i32 %b, 305419896
  ret i32 %c
}

define i32 @small_countup_4(i32 %seed) nounwind {
entry:
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i32 [ %seed, %entry ], [ %nacc, %loop ]
  %t = call i32 @called_from_small_loop(i32 %acc)
  %nacc = xor i32 %t, %i
  %ni = add nuw nsw i32 %i, 1
  %c = icmp ult i32 %ni, 4
  br i1 %c, label %loop, label %done
done:
  ret i32 %nacc
}

define i32 @small_countdown_16(i32 %seed) nounwind {
entry:
  br label %loop
loop:
  %i = phi i32 [ 16, %entry ], [ %ni, %loop ]
  %acc = phi i32 [ %seed, %entry ], [ %nacc, %loop ]
  %t0 = mul i32 %acc, 666066193
  %nacc = xor i32 %t0, %i
  %ni = add nsw i32 %i, -1
  %c = icmp ne i32 %ni, 0
  br i1 %c, label %loop, label %done
done:
  ret i32 %nacc
}

define i32 @small_unrotated_8(i32 %seed) nounwind {
entry:
  br label %hdr
hdr:
  %i = phi i32 [ 0, %entry ], [ %ni, %body ]
  %acc = phi i32 [ %seed, %entry ], [ %nacc, %body ]
  %c = icmp ult i32 %i, 8
  br i1 %c, label %body, label %done
body:
  %t0 = xor i32 %acc, 1833642405
  %nacc = add i32 %t0, %i
  %ni = add nuw nsw i32 %i, 1
  br label %hdr
done:
  ret i32 %acc
}

define i32 @too_large_17(i32 %seed) nounwind {
entry:
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i32 [ %seed, %entry ], [ %nacc, %loop ]
  %t0 = mul i32 %acc, 666066193
  %nacc = xor i32 %t0, %i
  %ni = add nuw nsw i32 %i, 1
  %c = icmp ult i32 %ni, 17
  br i1 %c, label %loop, label %done
done:
  ret i32 %nacc
}

define i32 @nested_4x4(i32 %seed) nounwind {
entry:
  br label %outer
outer:
  %i = phi i32 [ 0, %entry ], [ %ni, %outer_latch ]
  %acc0 = phi i32 [ %seed, %entry ], [ %inner_acc, %outer_latch ]
  br label %inner
inner:
  %j = phi i32 [ 0, %outer ], [ %nj, %inner ]
  %inner_acc = phi i32 [ %acc0, %outer ], [ %next_inner, %inner ]
  %next_inner = xor i32 %inner_acc, %j
  %nj = add nuw nsw i32 %j, 1
  %cj = icmp ult i32 %nj, 4
  br i1 %cj, label %inner, label %outer_latch
outer_latch:
  %ni = add nuw nsw i32 %i, 1
  %ci = icmp ult i32 %ni, 4
  br i1 %ci, label %outer, label %done
done:
  ret i32 %inner_acc
}

define internal i32 @small_loop_called_from_hot(i32 %x) noinline {
entry:
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i32 [ %x, %entry ], [ %nacc, %loop ]
  %nacc = add i32 %acc, %i
  %ni = add nuw nsw i32 %i, 1
  %c = icmp ult i32 %ni, 4
  br i1 %c, label %loop, label %done
done:
  ret i32 %nacc
}

define i32 @unbounded_caller(i32 %x, i32 %n) nounwind {
entry:
  %z = icmp eq i32 %n, 0
  br i1 %z, label %done, label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i32 [ %x, %entry ], [ %nacc, %loop ]
  %nacc = call i32 @small_loop_called_from_hot(i32 %acc)
  %ni = add nuw nsw i32 %i, 1
  %c = icmp ult i32 %ni, %n
  br i1 %c, label %loop, label %done
done:
  %out = phi i32 [ %x, %entry ], [ %nacc, %loop ]
  ret i32 %out
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);

        // Read-only inspect must classify every function accurately without mutating IR.
        let before_ir = plain.print_to_string().to_string();
        let inspected = inspect_module_functions(&plain).unwrap();
        assert_eq!(plain.print_to_string().to_string(), before_ir);
        let by_name: HashMap<&str, &InspectedFunction> =
            inspected.iter().map(|f| (f.name.as_str(), f)).collect();
        assert_eq!(by_name["small_countup_4"].loop_kind, LoopKind::BoundedSmall);
        assert_eq!(by_name["small_countup_4"].max_bounded_trip_count, Some(4));
        assert!(by_name["small_countup_4"].balanced_vm_eligible);
        assert_eq!(by_name["called_from_small_loop"].loop_kind, LoopKind::None);
        assert!(by_name["called_from_small_loop"].balanced_vm_eligible);
        assert_eq!(
            by_name["small_countdown_16"].loop_kind,
            LoopKind::BoundedSmall
        );
        assert_eq!(
            by_name["small_countdown_16"].max_bounded_trip_count,
            Some(16)
        );
        assert!(by_name["small_countdown_16"].balanced_vm_eligible);
        assert_eq!(
            by_name["small_unrotated_8"].loop_kind,
            LoopKind::BoundedSmall
        );
        assert_eq!(by_name["small_unrotated_8"].max_bounded_trip_count, Some(8));
        assert!(by_name["small_unrotated_8"].balanced_vm_eligible);
        assert_eq!(
            by_name["too_large_17"].loop_kind,
            LoopKind::UnboundedOrNested
        );
        assert!(!by_name["too_large_17"].balanced_vm_eligible);
        assert_eq!(
            by_name["too_large_17"].balanced_vm_skip_reason.as_deref(),
            Some("loop_function")
        );
        assert_eq!(by_name["nested_4x4"].loop_kind, LoopKind::UnboundedOrNested);
        assert_eq!(by_name["nested_4x4"].max_loop_depth, 2);
        assert!(!by_name["nested_4x4"].balanced_vm_eligible);
        assert_eq!(
            by_name["small_loop_called_from_hot"].loop_kind,
            LoopKind::InHotLoopCallee
        );
        assert!(!by_name["small_loop_called_from_hot"].balanced_vm_eligible);
        assert_eq!(
            by_name["unbounded_caller"].loop_kind,
            LoopKind::UnboundedOrNested
        );
        assert!(!by_name["unbounded_caller"].balanced_vm_eligible);

        // Now run actual transform with skip_loops=true and max_functions=8.
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let st = transform_with_budget(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            true,
            8,
        )
        .unwrap();
        assert_eq!(st.skipped_loop_functions, 4);
        assert_eq!(st.functions, 4);
        assert!(obf.verify().is_ok());

        for vm_name in [
            "small_countup_4",
            "small_countdown_16",
            "small_unrotated_8",
            "called_from_small_loop",
        ] {
            assert!(
                obf.get_function(vm_name)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "{vm_name} should be virtualized under bounded-loop --vm-skip-loops"
            );
        }
        for native_name in [
            "too_large_17",
            "nested_4x4",
            "small_loop_called_from_hot",
            "unbounded_caller",
        ] {
            assert!(
                obf.get_function(native_name)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_none(),
                "{native_name} must remain native under --vm-skip-loops"
            );
        }

        let obf_engine = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type Fn1 = unsafe extern "C" fn(u32) -> u32;
            for name in ["small_countup_4", "small_countdown_16", "small_unrotated_8"] {
                let rf = plain_engine.get_function::<Fn1>(name).unwrap();
                let of = obf_engine.get_function::<Fn1>(name).unwrap();
                for s in [0u32, 1, 42, 0xdead_beef, u32::MAX] {
                    assert_eq!(of.call(s), rf.call(s), "mismatch in {name}({s:#x})");
                }
            }
        }
    }

    #[test]
    fn tier35_small_fixed_vector_slp_scalarization_and_fail_closed() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let ir = r#"
define void @slp_const_store_2xi32(ptr %dst, i32 %flag) nounwind {
entry:
  %c = icmp ne i32 %flag, 0
  br i1 %c, label %t, label %f
t:
  store <2 x i32> <i32 16180, i32 -1>, ptr %dst, align 4
  br label %done
f:
  store <2 x i32> zeroinitializer, ptr %dst, align 4
  br label %done
done:
  ret void
}

define void @slp_overlap_copy_2xi64(ptr %src, ptr %dst) nounwind {
entry:
  %v = load <2 x i64>, ptr %src, align 8
  %a = add <2 x i64> %v, <i64 11, i64 29>
  %s = shufflevector <2 x i64> %a, <2 x i64> poison, <2 x i32> <i32 1, i32 0>
  store <2 x i64> %s, ptr %dst, align 8
  ret void
}

define i32 @slp_insert_select_extract_4xi32(i32 %a, i32 %b, i32 %flag) nounwind {
entry:
  %v0 = insertelement <4 x i32> <i32 10, i32 20, i32 30, i32 40>, i32 %a, i64 0
  %v1 = insertelement <4 x i32> %v0, i32 %b, i64 2
  %v2 = xor <4 x i32> %v1, <i32 3, i32 5, i32 7, i32 9>
  %c = icmp ne i32 %flag, 0
  %sel = select i1 %c, <4 x i32> %v2, <4 x i32> %v1
  %e0 = extractelement <4 x i32> %sel, i64 0
  %e1 = extractelement <4 x i32> %sel, i64 1
  %e2 = extractelement <4 x i32> %sel, i64 2
  %e3 = extractelement <4 x i32> %sel, i64 3
  %s0 = add i32 %e0, %e1
  %s1 = add i32 %e2, %e3
  %sum = xor i32 %s0, %s1
  ret i32 %sum
}

define void @reject_wide_8xi32(ptr %dst) nounwind {
entry:
  store <8 x i32> zeroinitializer, ptr %dst, align 4
  ret void
}

define void @reject_fp_2xfloat(ptr %dst) nounwind {
entry:
  store <2 x float> zeroinitializer, ptr %dst, align 4
  ret void
}

define void @reject_volatile_2xi32(ptr %dst) nounwind {
entry:
  store volatile <2 x i32> zeroinitializer, ptr %dst, align 4
  ret void
}

define <2 x i32> @reject_abi_vec(<2 x i32> %x) nounwind {
entry:
  %r = add <2 x i32> %x, <i32 1, i32 2>
  ret <2 x i32> %r
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);

        // Legacy non-opaque --virtualize must keep vector functions unchanged.
        let mut legacy = parse(&context, ir);
        util::set_native_test_target(&legacy);
        let legacy_st = transform_with_budget(
            &mut legacy,
            &mut StdRng::seed_from_u64(42),
            None,
            false,
            false,
            false,
            false,
            false,
            false,
            8,
        )
        .unwrap();
        assert_eq!(legacy_st.functions, 0);

        // Opaque-dispatch VM virtualizes the 3 valid SLP vector functions and
        // fails closed on wide/FP/volatile/ABI vector functions.
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let st = transform_with_budget(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            8,
        )
        .unwrap();
        assert_eq!(st.functions, 3);
        assert!(obf.verify().is_ok());

        for name in [
            "slp_const_store_2xi32",
            "slp_overlap_copy_2xi64",
            "slp_insert_select_extract_4xi32",
        ] {
            assert!(
                obf.get_function(name)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "{name} should be virtualized via small-vector SLP scalarization"
            );
        }
        for name in [
            "reject_wide_8xi32",
            "reject_fp_2xfloat",
            "reject_volatile_2xi32",
            "reject_abi_vec",
        ] {
            assert!(
                obf.get_function(name)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_none(),
                "{name} must fail closed and stay native"
            );
        }

        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_engine = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type StoreFn = unsafe extern "C" fn(*mut u32, i32);
            type CopyFn = unsafe extern "C" fn(*const u64, *mut u64);
            type MixFn = unsafe extern "C" fn(i32, i32, i32) -> i32;

            let r_st = plain_engine
                .get_function::<StoreFn>("slp_const_store_2xi32")
                .unwrap();
            let o_st = obf_engine
                .get_function::<StoreFn>("slp_const_store_2xi32")
                .unwrap();
            for flag in [0, 1] {
                let mut ref_buf = [0xaaaa_aaaau32; 2];
                let mut obf_buf = [0xaaaa_aaaau32; 2];
                r_st.call(ref_buf.as_mut_ptr(), flag);
                o_st.call(obf_buf.as_mut_ptr(), flag);
                assert_eq!(obf_buf, ref_buf);
            }

            // Overlapping src/dst: dst = src + 1 (8 bytes overlap!)
            let r_cp = plain_engine
                .get_function::<CopyFn>("slp_overlap_copy_2xi64")
                .unwrap();
            let o_cp = obf_engine
                .get_function::<CopyFn>("slp_overlap_copy_2xi64")
                .unwrap();
            let mut ref_ov = [0x1111_2222_3333_4444u64, 0x5555_6666_7777_8888, 0x9999];
            let mut obf_ov = ref_ov;
            r_cp.call(ref_ov.as_ptr(), ref_ov.as_mut_ptr().add(1));
            o_cp.call(obf_ov.as_ptr(), obf_ov.as_mut_ptr().add(1));
            assert_eq!(obf_ov, ref_ov);

            let r_mx = plain_engine
                .get_function::<MixFn>("slp_insert_select_extract_4xi32")
                .unwrap();
            let o_mx = obf_engine
                .get_function::<MixFn>("slp_insert_select_extract_4xi32")
                .unwrap();
            for (a, b, flag) in [(1, 2, 0), (1, 2, 1), (-7, 0x1234_5678, 1), (0, -1, 0)] {
                assert_eq!(o_mx.call(a, b, flag), r_mx.call(a, b, flag));
            }
        }

        util::init_llvm_test_targets();
        for triple_str in ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"] {
            let mut m = parse(&context, ir);
            let triple = TargetTriple::create(triple_str);
            let target = Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "x86-64",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::Default,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_triple(&triple);
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st_t = transform_with_budget(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                8,
            )
            .unwrap();
            assert_eq!(st_t.functions, 3);
            assert!(m.verify().is_ok());
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty());
        }
    }

    #[test]
    fn tier36_asymmetric_conjugated_spn_and_additive_cross_pair_dyneq() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        // Exercises both 64-bit and 32-bit dynamic equalities inside opaque-dispatch
        // VM (loop-free -> homomorphic 512-bit RSA dynamic equality with Tier 36
        // per-side conjugated quadratic polynomials Q32_L != Q32_R, Q64_L != Q64_R,
        // 4-way cross-pairing, and additive cross-paired B2A bypass).
        let ir = r#"
define i32 @vm_dyneq64(i64 noundef %nonce, i64 noundef %resp) nounwind {
entry:
  %a = xor i64 %nonce, 829937481122334455
  %b = mul i64 %a, 6364136223846793005
  %c = add i64 %b, 1442695040888963407
  %eq = icmp eq i64 %resp, %c
  %out = zext i1 %eq to i32
  ret i32 %out
}

define i32 @vm_dynne32(i32 noundef %x, i32 noundef %y) nounwind {
entry:
  %a = add i32 %x, 1992598505
  %b = xor i32 %a, 1285425747
  %ne = icmp ne i32 %y, %b
  %out = zext i1 %ne to i32
  ret i32 %out
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for seed in [0u64, 1, 42] {
            let mut obf = parse(&context, ir);
            util::set_native_test_target(&obf);
            let st = transform_with_budget(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
            )
            .unwrap();
            assert_eq!(st.functions, 2, "seed={seed}");
            assert!(obf.verify().is_ok());
            let text = obf.print_to_string().to_string();
            assert!(
                text.contains("__lyra_pf_dyneq"),
                "expected homomorphic dynamic equality helper call"
            );
            assert!(
                text.contains("__lyra_pf_dyneq_spn")
                    && text.contains("spn.inv2")
                    && text.contains("spn.c2c"),
                "expected Tier 36/57 runtime modular-inverse quadratic conjugation in shared SPN helper"
            );

            let obf_engine = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type Fn64 = unsafe extern "C" fn(u64, u64) -> u32;
                type Fn32 = unsafe extern "C" fn(u32, u32) -> u32;
                let r64 = plain_engine.get_function::<Fn64>("vm_dyneq64").unwrap();
                let o64 = obf_engine.get_function::<Fn64>("vm_dyneq64").unwrap();
                let r32 = plain_engine.get_function::<Fn32>("vm_dynne32").unwrap();
                let o32 = obf_engine.get_function::<Fn32>("vm_dynne32").unwrap();

                for nonce in [0u64, 1, u64::MAX, 0x7e29_b4c1_8a63_f05d] {
                    let expected = (nonce ^ 829937481122334455u64)
                        .wrapping_mul(6364136223846793005u64)
                        .wrapping_add(1442695040888963407u64);
                    for resp in [
                        expected,
                        0u64,
                        expected ^ 1,
                        expected ^ (1u64 << 32),
                        expected ^ (1u64 << 63),
                        expected.wrapping_add(1),
                        expected.wrapping_sub(1),
                    ] {
                        assert_eq!(
                            o64.call(nonce, resp),
                            r64.call(nonce, resp),
                            "seed={seed} nonce={nonce:#x} resp={resp:#x}"
                        );
                    }
                }
                for x in [0u32, 1, u32::MAX, 0xdead_beef] {
                    let expected = x.wrapping_add(1992598505u32) ^ 1285425747u32;
                    for y in [expected, 0u32, expected ^ 1, expected ^ 0x8000_0000] {
                        assert_eq!(
                            o32.call(x, y),
                            r32.call(x, y),
                            "seed={seed} x={x:#x} y={y:#x}"
                        );
                    }
                }
            }
        }

        util::init_llvm_test_targets();
        for triple_str in ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"] {
            let mut m = parse(&context, ir);
            let triple = TargetTriple::create(triple_str);
            let target = Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "x86-64",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::Default,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_triple(&triple);
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st_t = transform_with_budget(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
            )
            .unwrap();
            assert_eq!(st_t.functions, 2);
            assert!(m.verify().is_ok());
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty());
        }
    }

    #[test]
    fn tier38_internal_i128_split_lowering_and_fail_closed() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let ir = r#"
declare i128 @llvm.abs.i128(i128, i1 immarg)

define i64 @i128_ops(ptr nocapture readonly %pa, ptr nocapture readonly %pb, ptr nocapture writeonly %pout, i32 %iters) nounwind {
entry:
  %a0 = load i128, ptr %pa, align 8
  %b0 = load i128, ptr %pb, align 8
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i128 [ %a0, %entry ], [ %acc4, %loop ]
  %sum = add i128 %acc, %b0
  %dif = sub i128 %sum, %a0
  %sh1 = shl i128 %dif, 17
  %sh2 = lshr i128 %sum, 64
  %sh3 = ashr i128 %dif, 71
  %mix = xor i128 %sh1, %sh2
  %acc2 = or i128 %mix, %sh3
  %ab = call i128 @llvm.abs.i128(i128 %acc2, i1 false)
  %lt = icmp slt i128 %acc2, %b0
  %acc3 = select i1 %lt, i128 %ab, i128 %acc2
  %acc4 = add i128 %acc3, 1
  %ni = add i32 %i, 1
  %more = icmp ult i32 %ni, %iters
  br i1 %more, label %loop, label %done
done:
  store i128 %acc4, ptr %pout, align 8
  %c_eq = icmp eq i128 %a0, %b0
  %c_ne = icmp ne i128 %a0, %b0
  %c_ult = icmp ult i128 %a0, %b0
  %c_ule = icmp ule i128 %a0, %b0
  %c_ugt = icmp ugt i128 %a0, %b0
  %c_uge = icmp uge i128 %a0, %b0
  %c_slt = icmp slt i128 %a0, %b0
  %c_sle = icmp sle i128 %a0, %b0
  %c_sgt = icmp sgt i128 %a0, %b0
  %c_sge = icmp sge i128 %a0, %b0
  %m0 = zext i1 %c_eq to i64
  %m1 = shl i64 (zext i1 %c_ne to i64), 1
  %m2 = shl i64 (zext i1 %c_ult to i64), 2
  %m3 = shl i64 (zext i1 %c_ule to i64), 3
  %m4 = shl i64 (zext i1 %c_ugt to i64), 4
  %m5 = shl i64 (zext i1 %c_uge to i64), 5
  %m6 = shl i64 (zext i1 %c_slt to i64), 6
  %m7 = shl i64 (zext i1 %c_sle to i64), 7
  %m8 = shl i64 (zext i1 %c_sgt to i64), 8
  %m9 = shl i64 (zext i1 %c_sge to i64), 9
  %o1 = or i64 %m0, %m1
  %o2 = or i64 %o1, %m2
  %o3 = or i64 %o2, %m3
  %o4 = or i64 %o3, %m4
  %o5 = or i64 %o4, %m5
  %o6 = or i64 %o5, %m6
  %o7 = or i64 %o6, %m7
  %o8 = or i64 %o7, %m8
  %o9 = or i64 %o8, %m9
  %lo = trunc i128 %acc4 to i64
  %hi128 = lshr i128 %acc4, 64
  %hi = trunc i128 %hi128 to i64
  %out0 = xor i64 %lo, %hi
  %out = xor i64 %out0, %o9
  ret i64 %out
}

define i128 @reject_i128_abi(i128 %x) nounwind {
entry:
  %a = add i128 %x, 1
  %b = xor i128 %a, 7
  %c = sub i128 %b, 3
  %d = or i128 %c, 5
  ret i128 %d
}

define i64 @reject_i128_mul(ptr %p) nounwind {
entry:
  %a = load i128, ptr %p, align 8
  %b = mul i128 %a, 3
  %c = add i128 %b, 1
  %d = trunc i128 %c to i64
  ret i64 %d
}

define i64 @reject_i128_var_shift(ptr %p, i64 %sh) nounwind {
entry:
  %a = load i128, ptr %p, align 8
  %s = zext i64 %sh to i128
  %b = shl i128 %a, %s
  %c = trunc i128 %b to i64
  ret i64 %c
}

define i64 @reject_i128_volatile(ptr %p) nounwind {
entry:
  %a = load volatile i128, ptr %p, align 8
  %b = add i128 %a, 1
  %c = xor i128 %b, 9
  %d = trunc i128 %c to i64
  ret i64 %d
}
"#;
        // NOTE: LLVM textual IR doesn't permit inline `shl i64 (zext i1 ... to i64), 1`;
        // expand the zext temps cleanly below.
        let ir = ir
            .replace(
                "%m1 = shl i64 (zext i1 %c_ne to i64), 1",
                "%z1 = zext i1 %c_ne to i64\n  %m1 = shl i64 %z1, 1",
            )
            .replace(
                "%m2 = shl i64 (zext i1 %c_ult to i64), 2",
                "%z2 = zext i1 %c_ult to i64\n  %m2 = shl i64 %z2, 2",
            )
            .replace(
                "%m3 = shl i64 (zext i1 %c_ule to i64), 3",
                "%z3 = zext i1 %c_ule to i64\n  %m3 = shl i64 %z3, 3",
            )
            .replace(
                "%m4 = shl i64 (zext i1 %c_ugt to i64), 4",
                "%z4 = zext i1 %c_ugt to i64\n  %m4 = shl i64 %z4, 4",
            )
            .replace(
                "%m5 = shl i64 (zext i1 %c_uge to i64), 5",
                "%z5 = zext i1 %c_uge to i64\n  %m5 = shl i64 %z5, 5",
            )
            .replace(
                "%m6 = shl i64 (zext i1 %c_slt to i64), 6",
                "%z6 = zext i1 %c_slt to i64\n  %m6 = shl i64 %z6, 6",
            )
            .replace(
                "%m7 = shl i64 (zext i1 %c_sle to i64), 7",
                "%z7 = zext i1 %c_sle to i64\n  %m7 = shl i64 %z7, 7",
            )
            .replace(
                "%m8 = shl i64 (zext i1 %c_sgt to i64), 8",
                "%z8 = zext i1 %c_sgt to i64\n  %m8 = shl i64 %z8, 8",
            )
            .replace(
                "%m9 = shl i64 (zext i1 %c_sge to i64), 9",
                "%z9 = zext i1 %c_sge to i64\n  %m9 = shl i64 %z9, 9",
            );

        let context = Context::create();
        let plain = parse(&context, &ir);
        util::set_native_test_target(&plain);

        // Legacy non-opaque --virtualize must keep i128 untouched.
        let mut legacy = parse(&context, &ir);
        util::set_native_test_target(&legacy);
        let legacy_st = transform_with_budget(
            &mut legacy,
            &mut StdRng::seed_from_u64(42),
            None,
            false,
            false,
            false,
            false,
            false,
            false,
            8,
        )
        .unwrap();
        assert_eq!(legacy_st.functions, 0);

        let mut obf = parse(&context, &ir);
        util::set_native_test_target(&obf);
        let st = transform_with_budget(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            8,
        )
        .unwrap();
        assert_eq!(st.functions, 3);
        assert!(obf.verify().is_ok());
        for supported in ["i128_ops", "reject_i128_abi", "reject_i128_mul"] {
            assert!(
                obf.get_function(supported)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "{supported} should be virtualized"
            );
        }
        for rejected in ["reject_i128_var_shift", "reject_i128_volatile"] {
            assert!(
                obf.get_function(rejected)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_none(),
                "{rejected} must fail closed"
            );
        }

        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type I128Fn =
                unsafe extern "C" fn(*const [u64; 2], *const [u64; 2], *mut [u64; 2], u32) -> u64;
            let rf = plain_eng.get_function::<I128Fn>("i128_ops").unwrap();
            let of = obf_eng.get_function::<I128Fn>("i128_ops").unwrap();
            let cases: [([u64; 2], [u64; 2], u32); 7] = [
                ([0, 0], [0, 0], 1),
                ([u64::MAX, 0], [1, 0], 2), // carry bit 63 -> 64
                ([0, 1], [1, 0], 3),        // borrow bit 64 -> 63
                ([0, 0x8000_0000_0000_0000], [1, 0], 2), // i128::MIN
                ([u64::MAX, 0x7fff_ffff_ffff_ffff], [u64::MAX, u64::MAX], 3), // i128::MAX vs -1
                (
                    [0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210],
                    [0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef],
                    4,
                ),
                ([42, 7], [42, 7], 2), // exact equality
            ];
            for (a, b, iters) in cases {
                let mut ref_out = [0u64; 2];
                let mut obf_out = [0u64; 2];
                let r_ret = rf.call(&a, &b, &mut ref_out, iters);
                let o_ret = of.call(&a, &b, &mut obf_out, iters);
                assert_eq!(o_ret, r_ret, "ret mismatch for a={a:?} b={b:?}");
                assert_eq!(obf_out, ref_out, "store mismatch for a={a:?} b={b:?}");
            }
        }

        util::init_llvm_test_targets();
        for triple_str in ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"] {
            let mut m = parse(&context, &ir);
            let triple = TargetTriple::create(triple_str);
            let target = Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "x86-64",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::Default,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_triple(&triple);
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st_t = transform_with_budget(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                8,
            )
            .unwrap();
            assert_eq!(st_t.functions, 3);
            assert!(m.verify().is_ok());
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty());
        }
    }

    #[test]
    fn tier38_small_vector_intrinsics_reductions_and_scalar_vararg_calls() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let ir = r#"
declare <4 x i32> @llvm.fshl.v4i32(<4 x i32>, <4 x i32>, <4 x i32>)
declare i32 @llvm.vector.reduce.add.v4i32(<4 x i32>)
declare i32 @llvm.vector.reduce.xor.v4i32(<4 x i32>)
declare i32 @ext_vararg(i32, ...)

define i32 @vec4_xxhash_style(ptr nocapture readonly %p) nounwind {
entry:
  %v = load <4 x i32>, ptr %p, align 4
  %rot = call <4 x i32> @llvm.fshl.v4i32(<4 x i32> %v, <4 x i32> %v, <4 x i32> <i32 1, i32 7, i32 12, i32 18>)
  %s = call i32 @llvm.vector.reduce.add.v4i32(<4 x i32> %rot)
  %x = call i32 @llvm.vector.reduce.xor.v4i32(<4 x i32> %rot)
  %out = xor i32 %s, %x
  ret i32 %out
}

define i32 @call_scalar_varargs(i32 %a, i32 %b, i32 %c) nounwind {
entry:
  %r1 = call i32 (i32, ...) @ext_vararg(i32 2, i32 %a, i32 %b)
  %r2 = call i32 (i32, ...) @ext_vararg(i32 3, i32 %a, i32 %b, i32 %c)
  %sum = add i32 %r1, %r2
  %out = xor i32 %sum, 305419896
  ret i32 %out
}

define i32 @reject_vararg_def(i32 %x, ...) nounwind {
entry:
  %a = add i32 %x, 1
  %b = xor i32 %a, 7
  %c = mul i32 %b, 3
  %d = sub i32 %c, 5
  ret i32 %d
}

define i32 @reject_vararg_fp_call(i32 %x, double %d) nounwind {
entry:
  %r = call i32 (i32, ...) @ext_vararg(i32 %x, double %d)
  %a = add i32 %r, 1
  %b = xor i32 %a, 7
  ret i32 %b
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);

        // Legacy non-opaque --virtualize must keep both functions native.
        let mut legacy = parse(&context, ir);
        util::set_native_test_target(&legacy);
        let legacy_st = transform_with_budget(
            &mut legacy,
            &mut StdRng::seed_from_u64(42),
            None,
            false,
            false,
            false,
            false,
            false,
            false,
            8,
        )
        .unwrap();
        assert_eq!(legacy_st.functions, 0);

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let st = transform_with_budget(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            8,
        )
        .unwrap();
        assert_eq!(st.functions, 2);
        assert!(obf.verify().is_ok());
        for ok_name in ["vec4_xxhash_style", "call_scalar_varargs"] {
            assert!(
                obf.get_function(ok_name)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "{ok_name} should be virtualized under --vm-opaque-dispatch"
            );
        }
        for bad_name in ["reject_vararg_def", "reject_vararg_fp_call"] {
            assert!(
                obf.get_function(bad_name)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_none(),
                "{bad_name} must remain native"
            );
        }

        // JIT-verify vec4_xxhash_style natively (ext_vararg is external; cross-target
        // object lowering + native sqlite3/fmt/zlib corpus verify vararg ABI execution).
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type VecFn = unsafe extern "C" fn(*const [u32; 4]) -> u32;
            let rv = plain_eng
                .get_function::<VecFn>("vec4_xxhash_style")
                .unwrap();
            let ov = obf_eng.get_function::<VecFn>("vec4_xxhash_style").unwrap();
            for data in [
                [0u32, 0, 0, 0],
                [1, 2, 3, 4],
                [0x1234_5678, 0x9abc_def0, 0xdead_beef, 0xcafe_babe],
                [u32::MAX, 0x8000_0000, 0x7fff_ffff, 42],
            ] {
                assert_eq!(ov.call(&data), rv.call(&data), "data={data:?}");
            }
        }

        // Native Unix JIT check for real libc variadic `snprintf` calls across two
        // distinct argument arities (verifies ARM64 stack-vararg and x86-64 SysV ABI).
        #[cfg(unix)]
        {
            let vararg_jit_ir = r#"
@fmt2 = private unnamed_addr constant [9 x i8] c"%d:%u\00\00\00\00", align 1
@fmt3 = private unnamed_addr constant [12 x i8] c"%d:%u:%lld\00\00", align 1
declare i32 @snprintf(ptr, i64, ptr, ...)

define i32 @fmt_pair_and_triple(ptr %b1, ptr %b2, i32 %a, i32 %b, i64 %c) nounwind {
entry:
  %n1 = call i32 (ptr, i64, ptr, ...) @snprintf(ptr %b1, i64 64, ptr @fmt2, i32 %a, i32 %b)
  %n2 = call i32 (ptr, i64, ptr, ...) @snprintf(ptr %b2, i64 64, ptr @fmt3, i32 %a, i32 %b, i64 %c)
  %sum = add i32 %n1, %n2
  %out = xor i32 %sum, 17
  ret i32 %out
}
"#;
            let v_plain = parse(&context, vararg_jit_ir);
            util::set_native_test_target(&v_plain);
            let mut v_obf = parse(&context, vararg_jit_ir);
            util::set_native_test_target(&v_obf);
            let v_st = transform_with_budget(
                &mut v_obf,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
            )
            .unwrap();
            assert_eq!(v_st.functions, 1);
            assert!(v_obf.verify().is_ok());
            let vp_eng = v_plain
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let vo_eng = v_obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type FmtFn = unsafe extern "C" fn(*mut u8, *mut u8, i32, u32, i64) -> i32;
                let rf = vp_eng.get_function::<FmtFn>("fmt_pair_and_triple").unwrap();
                let of = vo_eng.get_function::<FmtFn>("fmt_pair_and_triple").unwrap();
                for (a, b, c) in [(-42i32, 99u32, 1_234_567_890_123i64), (0, u32::MAX, -1)] {
                    let (mut rb1, mut rb2) = ([0u8; 64], [0u8; 64]);
                    let (mut ob1, mut ob2) = ([0u8; 64], [0u8; 64]);
                    let rr = rf.call(rb1.as_mut_ptr(), rb2.as_mut_ptr(), a, b, c);
                    let or = of.call(ob1.as_mut_ptr(), ob2.as_mut_ptr(), a, b, c);
                    assert_eq!(or, rr);
                    assert_eq!(ob1, rb1);
                    assert_eq!(ob2, rb2);
                }
            }
        }

        util::init_llvm_test_targets();
        for triple_str in ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"] {
            let mut m = parse(&context, ir);
            let triple = TargetTriple::create(triple_str);
            let target = Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "x86-64",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::Default,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_triple(&triple);
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st_t = transform_with_budget(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                8,
            )
            .unwrap();
            assert_eq!(st_t.functions, 2);
            assert!(m.verify().is_ok());
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty());
        }
    }

    #[test]
    fn tier41_ieee754_fp_vm_bit_exact_and_fail_closed() {
        let ir = r#"
declare double @llvm.fabs.f64(double) nounwind readnone
declare double @llvm.copysign.f64(double, double) nounwind readnone
declare double @llvm.minnum.f64(double, double) nounwind readnone
declare double @llvm.sqrt.f64(double) nounwind readnone
declare float @llvm.fabs.f32(float) nounwind readnone

define double @fp_arith_and_cmp(double %a, double %b, i32 %mode) nounwind {
entry:
  %prod = fmul double %a, 1.375000e+00
  %sum = fadd double %prod, %b
  %neg = fneg double %sum
  %diff = fsub double %sum, %neg
  %abs_b = call double @llvm.fabs.f64(double %b)
  %den = fadd double %abs_b, 2.500000e+00
  %quot = fdiv double %diff, %den
  %ord = fcmp ord double %a, %b
  %lt = fcmp olt double %a, %b
  %sel0 = select i1 %lt, double %quot, double %sum
  %cs = call double @llvm.copysign.f64(double %sel0, double %a)
  %is_z = icmp eq i32 %mode, 0
  %out0 = select i1 %is_z, double %cs, double %neg
  %minv = call double @llvm.minnum.f64(double %out0, double 1.000000e+03)
  %final = select i1 %ord, double %minv, double %a
  ret double %final
}

define float @fp32_casts_and_bitcast(float %x, i32 %n) nounwind {
entry:
  %fn = sitofp i32 %n to float
  %d = fpext float %x to double
  %dn = fpext float %fn to double
  %mix = fadd double %d, %dn
  %t = fptrunc double %mix to float
  %bits = bitcast float %t to i32
  %tweaked = xor i32 %bits, 0
  %back = bitcast i32 %tweaked to float
  %abs_x = call float @llvm.fabs.f32(float %x)
  %is_un = fcmp uno float %x, %fn
  %res = select i1 %is_un, float %x, float %back
  %nz = icmp eq i32 %n, 0
  %retv = select i1 %nz, float %abs_x, float %res
  ret float %retv
}

define double @fp_loop_and_sqrt(ptr %arr, i32 %len) nounwind {
entry:
  %empty = icmp sle i32 %len, 0
  br i1 %empty, label %done, label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi double [ 0.000000e+00, %entry ], [ %nacc, %loop ]
  %idx = zext i32 %i to i64
  %p = getelementptr inbounds double, ptr %arr, i64 %idx
  %v = load double, ptr %p, align 8
  %av = call double @llvm.fabs.f64(double %v)
  %sq = call double @llvm.sqrt.f64(double %av)
  %nacc = fadd double %acc, %sq
  %ni = add nuw nsw i32 %i, 1
  %more = icmp slt i32 %ni, %len
  br i1 %more, label %loop, label %done
done:
  %res = phi double [ 0.000000e+00, %entry ], [ %nacc, %loop ]
  ret double %res
}

define { double, i64 } @fp_flat_agg({ double, i64 } %in) nounwind {
entry:
  %d = extractvalue { double, i64 } %in, 0
  %k = extractvalue { double, i64 } %in, 1
  %d2 = fmul double %d, 2.250000e+00
  %k2 = add i64 %k, 7
  %r0 = insertvalue { double, i64 } poison, double %d2, 0
  %r1 = insertvalue { double, i64 } %r0, i64 %k2, 1
  ret { double, i64 } %r1
}

define i64 @call_fp_flat_agg(double %d, i64 %k, ptr %out_d) nounwind "lyra.no_obfuscate" {
entry:
  %s0 = insertvalue { double, i64 } poison, double %d, 0
  %s1 = insertvalue { double, i64 } %s0, i64 %k, 1
  %r = call { double, i64 } @fp_flat_agg({ double, i64 } %s1)
  %rd = extractvalue { double, i64 } %r, 0
  %rk = extractvalue { double, i64 } %r, 1
  store double %rd, ptr %out_d, align 8
  ret i64 %rk
}

define half @reject_half_fp(half %x, half %y) nounwind {
entry:
  %a = fadd half %x, %y
  %b = fmul half %a, %x
  %c = fsub half %b, %y
  ret half %c
}

define fp128 @reject_fp128(fp128 %x, fp128 %y) nounwind {
entry:
  %a = fadd fp128 %x, %y
  %b = fmul fp128 %a, %x
  %c = fsub fp128 %b, %y
  ret fp128 %c
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);

        // Legacy non-opaque --virtualize must keep all FP functions untouched.
        let mut legacy = parse(&context, ir);
        util::set_native_test_target(&legacy);
        let legacy_st = transform_with_budget(
            &mut legacy,
            &mut StdRng::seed_from_u64(42),
            None,
            false,
            false,
            false,
            false,
            false,
            false,
            8,
        )
        .unwrap();
        assert_eq!(legacy_st.functions, 0);

        // Opaque-dispatch VM virtualizes all 4 IEEE-754 f32/f64 functions
        // (including flat FP aggregate) and fails closed on half/fp128.
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let st = transform_with_budget(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            8,
        )
        .unwrap();
        assert_eq!(st.functions, 4);
        assert!(st.blinded_vm_constants > 0);
        assert!(obf.verify().is_ok());
        for ok_name in [
            "fp_arith_and_cmp",
            "fp32_casts_and_bitcast",
            "fp_loop_and_sqrt",
            "fp_flat_agg",
        ] {
            assert!(
                obf.get_function(ok_name)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "{ok_name} should be virtualized"
            );
        }
        for bad_name in ["reject_half_fp", "reject_fp128"] {
            assert!(
                obf.get_function(bad_name)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_none(),
                "{bad_name} must fail closed"
            );
        }

        // Verify ConstantFP blinding hid the literal `1.375` / `2.25` constants
        // in IR and stored FP registers directly in masked integer storage.
        let obf_ir = obf.print_to_string().to_string();
        assert!(
            !obf_ir.contains("1.375000e+00") && !obf_ir.contains("2.250000e+00"),
            "FP constants should be blinded via bitcast-int path in keyed VM"
        );
        assert!(obf_ir.contains("vm.fconst.opaque") && obf_ir.contains("vm.fconst.dec"));
        assert!(
            !obf_ir.contains("x double]") && !obf_ir.contains("x float]"),
            "masked FP pools should allocate integer storage rather than plaintext FP arrays"
        );

        // Verify `lyra inspect` reports exact matching eligibility.
        let insp_mod = parse(&context, ir);
        util::set_native_test_target(&insp_mod);
        let inspected = inspect_module_functions(&insp_mod).unwrap();
        let by_name: std::collections::HashMap<_, _> = inspected
            .iter()
            .map(|r| (r.name.as_str(), r.vm_hardened_eligible))
            .collect();
        assert_eq!(by_name.get("fp_arith_and_cmp"), Some(&true));
        assert_eq!(by_name.get("fp32_casts_and_bitcast"), Some(&true));
        assert_eq!(by_name.get("fp_loop_and_sqrt"), Some(&true));
        assert_eq!(by_name.get("fp_flat_agg"), Some(&true));
        assert_eq!(by_name.get("reject_half_fp"), Some(&false));
        assert_eq!(by_name.get("reject_fp128"), Some(&false));

        // MCJIT bit-exact parity across edge values: -0.0, +0.0, subnormals, inf, NaN payloads.
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type Fp64Fn = unsafe extern "C" fn(f64, f64, i32) -> f64;
            let ref_f = plain_eng
                .get_function::<Fp64Fn>("fp_arith_and_cmp")
                .unwrap();
            let obf_f = obf_eng.get_function::<Fp64Fn>("fp_arith_and_cmp").unwrap();
            let edge_f64s = [
                0.0_f64,
                -0.0_f64,
                1.0_f64,
                -3.25_f64,
                f64::from_bits(1), // smallest positive subnormal
                f64::from_bits(0x8000_0000_0000_0001), // smallest negative subnormal
                f64::INFINITY,
                f64::NEG_INFINITY,
                f64::from_bits(0x7ff8_0000_0000_1234), // quiet NaN with payload
            ];
            for &a in &edge_f64s {
                for &b in &[
                    0.0_f64,
                    -0.0_f64,
                    2.5_f64,
                    -7.0_f64,
                    f64::from_bits(0x7ff8_0000_0000_00ab),
                ] {
                    for mode in [0i32, 1i32] {
                        let r = ref_f.call(a, b, mode);
                        let o = obf_f.call(a, b, mode);
                        if r.is_nan() {
                            assert!(o.is_nan(), "NaN mismatch for ({a:?}, {b:?}, {mode})");
                        } else {
                            assert_eq!(
                                o.to_bits(),
                                r.to_bits(),
                                "bit-exact mismatch for ({a:?}, {b:?}, {mode}): got {o:?} ({:#x}) vs {r:?} ({:#x})",
                                o.to_bits(),
                                r.to_bits()
                            );
                        }
                    }
                }
            }

            type Fp32Fn = unsafe extern "C" fn(f32, i32) -> f32;
            let ref_f32 = plain_eng
                .get_function::<Fp32Fn>("fp32_casts_and_bitcast")
                .unwrap();
            let obf_f32 = obf_eng
                .get_function::<Fp32Fn>("fp32_casts_and_bitcast")
                .unwrap();
            for x in [
                0.0_f32,
                -0.0_f32,
                -42.5_f32,
                f32::from_bits(1),
                f32::INFINITY,
                f32::from_bits(0x7fc0_0421),
            ] {
                for n in [-13i32, 0, 17] {
                    let r = ref_f32.call(x, n);
                    let o = obf_f32.call(x, n);
                    assert_eq!(
                        o.to_bits(),
                        r.to_bits(),
                        "f32 bit-exact mismatch for ({x:?}, {n})"
                    );
                }
            }

            type LoopFn = unsafe extern "C" fn(*const f64, i32) -> f64;
            let ref_loop = plain_eng
                .get_function::<LoopFn>("fp_loop_and_sqrt")
                .unwrap();
            let obf_loop = obf_eng.get_function::<LoopFn>("fp_loop_and_sqrt").unwrap();
            let vals = [4.0_f64, -9.0, 16.0, -0.25, 0.0];
            assert_eq!(
                obf_loop.call(vals.as_ptr(), vals.len() as i32).to_bits(),
                ref_loop.call(vals.as_ptr(), vals.len() as i32).to_bits()
            );
            assert_eq!(
                obf_loop.call(vals.as_ptr(), 0).to_bits(),
                ref_loop.call(vals.as_ptr(), 0).to_bits()
            );

            type AggFn = unsafe extern "C" fn(f64, i64, *mut f64) -> i64;
            let ref_agg = plain_eng.get_function::<AggFn>("call_fp_flat_agg").unwrap();
            let obf_agg = obf_eng.get_function::<AggFn>("call_fp_flat_agg").unwrap();
            for (d, k) in [(-0.0_f64, 10i64), (3.5, -5), (f64::from_bits(1), 99)] {
                let (mut rd, mut od) = (0.0_f64, 0.0_f64);
                let rk = ref_agg.call(d, k, &mut rd);
                let ok = obf_agg.call(d, k, &mut od);
                assert_eq!(ok, rk);
                assert_eq!(od.to_bits(), rd.to_bits());
            }
        }

        // Cross-target object lowering across Linux x86_64, Linux ARM64, and Windows MSVC.
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        util::init_llvm_test_targets();
        for (triple_str, cpu) in [
            ("x86_64-unknown-linux-gnu", "x86-64"),
            ("aarch64-unknown-linux-gnu", "generic"),
            ("x86_64-pc-windows-msvc", "x86-64"),
        ] {
            let mut m = parse(&context, ir);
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
            let st_t = transform_with_budget(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                8,
            )
            .unwrap();
            assert_eq!(st_t.functions, 4, "{triple_str}");
            assert!(m.verify().is_ok(), "{triple_str}");
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "{triple_str}");
        }
    }

    #[test]
    fn tier41_i128_mul_and_abi_params_returns_vm_parity() {
        let ir = r#"
declare i128 @ext_i128(i128) nounwind

define i128 @vm_mul128_abi(i128 %a, i128 %b) nounwind {
entry:
  %prod = mul i128 %a, %b
  %sum = add i128 %prod, %a
  %rot = xor i128 %sum, 12345678901234567890123456789
  ret i128 %rot
}

define i128 @vm_widen_mul_loop(i64 %x, i64 %y, i32 %n) nounwind {
entry:
  %ax = zext i64 %x to i128
  %by = zext i64 %y to i128
  %init = mul i128 %ax, %by
  %empty = icmp sle i32 %n, 0
  br i1 %empty, label %done, label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i128 [ %init, %entry ], [ %next, %loop ]
  %step = mul i128 %acc, 6364136223846793005
  %next = add i128 %step, 1442695040888963407
  %ni = add nuw nsw i32 %i, 1
  %more = icmp slt i32 %ni, %n
  br i1 %more, label %loop, label %done
done:
  %res = phi i128 [ %init, %entry ], [ %next, %loop ]
  ret i128 %res
}

define i64 @call_mul128(i64 %alo, i64 %ahi, i64 %blo, i64 %bhi, ptr %out_hi) nounwind "lyra.no_obfuscate" {
entry:
  %az0 = zext i64 %alo to i128
  %az1 = zext i64 %ahi to i128
  %as1 = shl i128 %az1, 64
  %a = or i128 %az0, %as1
  %bz0 = zext i64 %blo to i128
  %bz1 = zext i64 %bhi to i128
  %bs1 = shl i128 %bz1, 64
  %b = or i128 %bz0, %bs1
  %r = call i128 @vm_mul128_abi(i128 %a, i128 %b)
  %rlo = trunc i128 %r to i64
  %rsh = lshr i128 %r, 64
  %rhi = trunc i128 %rsh to i64
  store i64 %rhi, ptr %out_hi, align 8
  ret i64 %rlo
}

define i64 @call_widen_loop(i64 %x, i64 %y, i32 %n, ptr %out_hi) nounwind "lyra.no_obfuscate" {
entry:
  %r = call i128 @vm_widen_mul_loop(i64 %x, i64 %y, i32 %n)
  %rlo = trunc i128 %r to i64
  %rsh = lshr i128 %r, 64
  %rhi = trunc i128 %rsh to i64
  store i64 %rhi, ptr %out_hi, align 8
  ret i64 %rlo
}

define i128 @reject_i128_div(i128 %a, i128 %b) nounwind {
entry:
  %nz = or i128 %b, 1
  %q = udiv i128 %a, %nz
  %r = add i128 %q, %a
  ret i128 %r
}

define i128 @reject_i128_call(i128 %a) nounwind {
entry:
  %r = call i128 @ext_i128(i128 %a)
  %s = add i128 %r, 1
  %t = xor i128 %s, 7
  ret i128 %t
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);

        // Legacy non-opaque --virtualize must keep i128 functions untouched.
        let mut legacy = parse(&context, ir);
        util::set_native_test_target(&legacy);
        let legacy_st = transform_with_budget(
            &mut legacy,
            &mut StdRng::seed_from_u64(42),
            None,
            false,
            false,
            false,
            false,
            false,
            false,
            8,
        )
        .unwrap();
        assert_eq!(legacy_st.functions, 0);

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let st = transform_with_budget(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            8,
        )
        .unwrap();
        assert_eq!(st.functions, 3);
        assert!(obf.verify().is_ok());
        for ok_name in ["vm_mul128_abi", "vm_widen_mul_loop", "reject_i128_div"] {
            assert!(
                obf.get_function(ok_name)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "{ok_name} should be virtualized"
            );
        }
        assert!(
            obf.get_function("reject_i128_call")
                .unwrap()
                .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                .is_none(),
            "reject_i128_call must fail closed"
        );

        // Verify `lyra inspect` mirrors i128 mul/div + ABI eligibility.
        let insp_mod = parse(&context, ir);
        util::set_native_test_target(&insp_mod);
        let inspected = inspect_module_functions(&insp_mod).unwrap();
        let by_name: std::collections::HashMap<_, _> = inspected
            .iter()
            .map(|r| (r.name.as_str(), r.vm_hardened_eligible))
            .collect();
        assert_eq!(by_name.get("vm_mul128_abi"), Some(&true));
        assert_eq!(by_name.get("vm_widen_mul_loop"), Some(&true));
        assert_eq!(by_name.get("reject_i128_div"), Some(&true));
        assert_eq!(by_name.get("reject_i128_call"), Some(&false));

        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type Mul128Fn = unsafe extern "C" fn(u64, u64, u64, u64, *mut u64) -> u64;
            let ref_m = plain_eng.get_function::<Mul128Fn>("call_mul128").unwrap();
            let obf_m = obf_eng.get_function::<Mul128Fn>("call_mul128").unwrap();
            let cases: [(u128, u128); 8] = [
                (0, 0),
                (1, u128::MAX),
                (u128::MAX, u128::MAX),
                (0xffff_ffff_ffff_ffffu128, 0xffff_ffff_ffff_ffffu128),
                (1u128 << 64, 1u128 << 63),
                (
                    0x1234_5678_9abc_def0_fedc_ba98_7654_3210u128,
                    0x0f0e_0d0c_0b0a_0908_0706_0504_0302_0101u128,
                ),
                ((-1i128) as u128, (-42i128) as u128),
                (
                    0x8000_0000_0000_0000_8000_0000_0000_0001u128,
                    0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_ffffu128,
                ),
            ];
            for (a, b) in cases {
                let (mut rhi, mut ohi) = (0u64, 0u64);
                let rlo = ref_m.call(
                    a as u64,
                    (a >> 64) as u64,
                    b as u64,
                    (b >> 64) as u64,
                    &mut rhi,
                );
                let olo = obf_m.call(
                    a as u64,
                    (a >> 64) as u64,
                    b as u64,
                    (b >> 64) as u64,
                    &mut ohi,
                );
                let expected =
                    a.wrapping_mul(b).wrapping_add(a) ^ 12345678901234567890123456789u128;
                let got = (u128::from(ohi) << 64) | u128::from(olo);
                let ref_got = (u128::from(rhi) << 64) | u128::from(rlo);
                assert_eq!(ref_got, expected);
                assert_eq!(got, expected, "i128 mul ABI mismatch for ({a:#x}, {b:#x})");
            }

            type WidenFn = unsafe extern "C" fn(u64, u64, i32, *mut u64) -> u64;
            let ref_w = plain_eng
                .get_function::<WidenFn>("call_widen_loop")
                .unwrap();
            let obf_w = obf_eng.get_function::<WidenFn>("call_widen_loop").unwrap();
            for (x, y, n) in [
                (u64::MAX, u64::MAX, 0i32),
                (u64::MAX, u64::MAX, 4),
                (0x9e37_79b9_7f4a_7c15, 0xbf58_476d_1ce4_e5b9, 7),
            ] {
                let (mut rhi, mut ohi) = (0u64, 0u64);
                let rlo = ref_w.call(x, y, n, &mut rhi);
                let olo = obf_w.call(x, y, n, &mut ohi);
                assert_eq!(
                    (olo, ohi),
                    (rlo, rhi),
                    "i128 widen loop mismatch for ({x:#x}, {y:#x}, {n})"
                );
            }
        }

        // Cross-target object lowering across Linux x86_64, Linux ARM64, and Windows MSVC.
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        util::init_llvm_test_targets();
        for (triple_str, cpu) in [
            ("x86_64-unknown-linux-gnu", "x86-64"),
            ("aarch64-unknown-linux-gnu", "generic"),
            ("x86_64-pc-windows-msvc", "x86-64"),
        ] {
            let mut m = parse(&context, ir);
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
            let st_t = transform_with_budget(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                8,
            )
            .unwrap();
            assert_eq!(st_t.functions, 3, "{triple_str}");
            assert!(m.verify().is_ok(), "{triple_str}");
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "{triple_str}");
        }
    }

    #[test]
    fn tier42_vm_code_size_shared_epilogue_and_additive_shl_select_parity() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let ir = r#"
define i64 @multi_ret_add_shl_sel(i64 %a, i64 %b, i32 %n) nounwind {
entry:
  %sum = add i64 %a, %b
  %sh1 = shl i64 %sum, 5
  %sh2 = add i64 %sh1, %a
  %cond = icmp sgt i32 %n, 0
  %sel = select i1 %cond, i64 %sh2, i64 %sum
  %mix = xor i64 %sel, %b
  %fast = icmp eq i32 %n, 0
  br i1 %fast, label %ret_fast, label %loop.pre

ret_fast:
  %r0 = add i64 %mix, 1234567
  ret i64 %r0

loop.pre:
  %lim = and i32 %n, 15
  %zero = icmp eq i32 %lim, 0
  br i1 %zero, label %ret_alt, label %loop

ret_alt:
  %r1 = xor i64 %mix, 987654321
  ret i64 %r1

loop:
  %i = phi i32 [ 0, %loop.pre ], [ %ni, %loop ]
  %acc = phi i64 [ %mix, %loop.pre ], [ %nacc, %loop ]
  %p0 = add i64 %acc, %a
  %p1 = shl i64 %p0, 3
  %p2 = add i64 %p1, %b
  %bit = and i64 %p2, 1
  %is_odd = icmp ne i64 %bit, 0
  %alt = xor i64 %p2, 7331
  %nacc = select i1 %is_odd, i64 %p2, i64 %alt
  %ni = add i32 %i, 1
  %done = icmp eq i32 %ni, %lim
  br i1 %done, label %ret_loop, label %loop

ret_loop:
  %r2 = sub i64 %nacc, %a
  ret i64 %r2
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for seed in [0u64, 1, 42] {
            let mut obf = parse(&context, ir);
            util::set_native_test_target(&obf);
            let stats = transform_with_budget(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            obf.verify().unwrap();

            let fn_ir = obf
                .get_function("multi_ret_add_shl_sel")
                .unwrap()
                .print_to_string()
                .to_string();
            // Shared return epilogue deduplicates tag verification and pool wipe across 3 returns.
            assert!(
                fn_ir.contains("vm.ret.epilogue:"),
                "expected shared vm.ret.epilogue block:\n{fn_ir}"
            );
            assert_eq!(
                fn_ir.matches("%vm.ret.tag = xor ").count(),
                1,
                "expected exactly one shared vm.ret.tag fold across multiple returns:\n{fn_ir}"
            );
            // Hoisted DispatchCommitMask64 is computed once in vm.dispatch instead of per handler.
            assert_eq!(
                fn_ir.matches("%vm.disp.cb64 = xor ").count(),
                1,
                "expected single hoisted vm.disp.cb64 in vm.dispatch:\n{fn_ir}"
            );
            // Additive select preserves additive shares (vm.aff.sel + vm.aff.sel.b).
            assert!(
                fn_ir.contains("vm.aff.sel") && fn_ir.contains("vm.aff.sel.b"),
                "expected additive-domain select shares:\n{fn_ir}"
            );
            // 64-bit A2B routes through shared fastcc `@__lyra_vm_a2b_64` (never duplicated inline).
            let mod_ir = obf.print_to_string().to_string();
            assert!(
                fn_ir.contains("@__lyra_vm_a2b_64(")
                    && mod_ir.contains("define internal fastcc i64 @__lyra_vm_a2b_64(")
                    && fn_ir.contains("@__lyra_vm_read_"),
                "expected shared fastcc @__lyra_vm_a2b_64 and @__lyra_vm_read_* helpers:\n{fn_ir}"
            );

            let obf_eng = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(i64, i64, i32) -> i64;
                let rf = plain_eng
                    .get_function::<FnTy>("multi_ret_add_shl_sel")
                    .unwrap();
                let of = obf_eng
                    .get_function::<FnTy>("multi_ret_add_shl_sel")
                    .unwrap();
                for (a, b, n) in [
                    (0, 0, 0),
                    (1, 2, 0),
                    (1, 2, 16),
                    (-1, 0x1234_5678_9abc_def0, 1),
                    (0x7fff_ffff_ffff_ffff, -42, 7),
                    (i64::MIN, i64::MAX, -5),
                    (0x55aa_55aa_55aa_55aa, 0x0f0f_0f0f_0f0f_0f0f, 15),
                ] {
                    assert_eq!(
                        of.call(a, b, n),
                        rf.call(a, b, n),
                        "seed={seed} a={a:#x} b={b:#x} n={n}"
                    );
                }
            }
        }

        // Cross-target object lowering across Linux x86-64, Linux ARM64, and Windows MSVC.
        util::init_llvm_test_targets();
        for (triple_str, cpu) in [
            ("x86_64-unknown-linux-gnu", "x86-64"),
            ("aarch64-unknown-linux-gnu", "generic"),
            ("x86_64-pc-windows-msvc", "x86-64"),
        ] {
            let mut m = parse(&context, ir);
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
            let st_t = transform_with_budget(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
            )
            .unwrap();
            assert_eq!(st_t.functions, 1, "{triple_str}");
            assert!(m.verify().is_ok(), "{triple_str}");
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "{triple_str}");
        }
    }

    #[test]
    fn tier44_vm_direct_local_callee_unlocks_arg_encode_and_indirect_call() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let ir = r#"
define internal i32 @local_mix(i32 noundef %a, i32 noundef %b) noinline nounwind {
entry:
  %t0 = xor i32 %a, 1536418327
  %t1 = mul i32 %b, 1316629653
  %t2 = add i32 %t0, %t1
  %r = xor i32 %t2, %b
  ret i32 %r
}

define internal { i32, i32 } @local_pair(i32 noundef %x, i32 noundef %y) noinline nounwind {
entry:
  %s0 = add i32 %x, %y
  %s1 = xor i32 %x, %y
  %p0 = insertvalue { i32, i32 } poison, i32 %s0, 0
  %p1 = insertvalue { i32, i32 } %p0, i32 %s1, 1
  ret { i32, i32 } %p1
}

define i32 @vm_caller(i32 noundef %x, i32 noundef %y) nounwind {
entry:
  %a = xor i32 %x, 305419896
  %m = call i32 @local_mix(i32 noundef %a, i32 noundef %y)
  %pair = call { i32, i32 } @local_pair(i32 noundef %m, i32 noundef %x)
  %p0 = extractvalue { i32, i32 } %pair, 0
  %p1 = extractvalue { i32, i32 } %pair, 1
  %sum = add i32 %p0, %p1
  %out = xor i32 %sum, %y
  ret i32 %out
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        // Only virtualize @vm_caller so @local_mix and @local_pair stay native local helpers.
        let mark_skip = |m: &Module<'_>| {
            for name in ["local_mix", "local_pair"] {
                let f = m.get_function(name).unwrap();
                let attr = context.create_string_attribute("lyra.no_obfuscate", "");
                f.add_attribute(AttributeLoc::Function, attr);
            }
        };
        let clear_skip = |m: &Module<'_>| {
            for name in ["local_mix", "local_pair"] {
                let f = m.get_function(name).unwrap();
                f.remove_string_attribute(AttributeLoc::Function, "lyra.no_obfuscate");
            }
        };
        mark_skip(&obf);
        let st = transform_with_budget(
            &mut obf,
            &mut StdRng::seed_from_u64(44),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            4,
        )
        .unwrap();
        assert_eq!(st.functions, 1);
        clear_skip(&obf);

        // Before arg_encode/indirect_call, @vm_caller must keep direct calls to local helpers.
        let vm_only_ir = obf
            .get_function("vm_caller")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            vm_only_ir.contains("call i32 @local_mix(")
                && vm_only_ir.contains("call { i32, i32 } @local_pair("),
            "expected direct local callees inside opaque-dispatch VM:\n{vm_only_ir}"
        );

        // Compose with arg_encode (with pack=true) and indirect_call.
        crate::obfuscator::arg_encode::apply_with_options(&context, &mut obf, true).unwrap();
        crate::obfuscator::indirect_call::apply(&context, &mut obf).unwrap();
        assert!(obf.verify().is_ok());

        let mix_fn = obf.get_function("local_mix").unwrap();
        assert!(
            mix_fn
                .get_string_attribute(AttributeLoc::Function, "lyra.arg_encode")
                .is_some(),
            "VM-called local helper should receive arg_encode + arg_pack"
        );
        let mix_ir = mix_fn.print_to_string().to_string();
        assert!(
            mix_ir.contains("lyra.arg.packed") && mix_ir.contains("lyra.ret.enc"),
            "expected packed i64 arg + return encoding on @local_mix:\n{mix_ir}"
        );
        let caller_ir = obf
            .get_function("vm_caller")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            caller_ir.contains("lyra.pack.km.op") && caller_ir.contains("load volatile i64"),
            "expected VM-aware blinded arg-pack keys and indirect_call dispatch inside @vm_caller:\n{caller_ir}"
        );
        assert!(
            !caller_ir.contains("@local_mix(") && !caller_ir.contains("@local_pair("),
            "expected indirect_call to eliminate direct local call symbols in @vm_caller:\n{caller_ir}"
        );

        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type FnTy = unsafe extern "C" fn(i32, i32) -> i32;
            let rf = plain_eng.get_function::<FnTy>("vm_caller").unwrap();
            let of = obf_eng.get_function::<FnTy>("vm_caller").unwrap();
            for (x, y) in [
                (0, 0),
                (1, 2),
                (-1, 0x1234_5678),
                (i32::MIN, i32::MAX),
                (0x55aa_55aa, -98765),
            ] {
                assert_eq!(of.call(x, y), rf.call(x, y), "x={x:#x} y={y:#x}");
            }
        }

        // Cross-target object lowering.
        util::init_llvm_test_targets();
        for (triple_str, cpu) in [
            ("x86_64-unknown-linux-gnu", "x86-64"),
            ("aarch64-unknown-linux-gnu", "generic"),
            ("x86_64-pc-windows-msvc", "x86-64"),
        ] {
            let mut m = parse(&context, ir);
            let triple = TargetTriple::create(triple_str);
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
            m.set_triple(&triple);
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            mark_skip(&m);
            let st_t = transform_with_budget(
                &mut m,
                &mut StdRng::seed_from_u64(44),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
            )
            .unwrap();
            assert_eq!(st_t.functions, 1, "{triple_str}");
            clear_skip(&m);
            crate::obfuscator::arg_encode::apply_with_options(&context, &mut m, true).unwrap();
            crate::obfuscator::indirect_call::apply(&context, &mut m).unwrap();
            assert!(m.verify().is_ok(), "{triple_str}");
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "{triple_str}");
        }
    }

    #[test]
    fn tier44_vm_masked_fp_register_pools_copy_select_tag_and_wipe() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let ir = r#"
define double @fp64_masked_select_loop(double %a, double %b, i32 %n) nounwind {
entry:
  %c0 = icmp sgt i32 %n, 0
  %init = select i1 %c0, double %a, double %b
  %lim = and i32 %n, 7
  %skip = icmp eq i32 %lim, 0
  br i1 %skip, label %done, label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi double [ %init, %entry ], [ %nacc, %loop ]
  %mul = fmul double %acc, 1.5
  %add = fadd double %mul, %b
  %odd = and i32 %i, 1
  %take = icmp ne i32 %odd, 0
  %nacc = select i1 %take, double %add, double %acc
  %ni = add i32 %i, 1
  %end = icmp eq i32 %ni, %lim
  br i1 %end, label %done, label %loop

done:
  %res = phi double [ %init, %entry ], [ %nacc, %loop ]
  ret double %res
}

define float @fp32_masked_copy_select(float %x, float %y, i32 %sel) nounwind {
entry:
  %c = icmp eq i32 %sel, 0
  %pick = select i1 %c, float %x, float %y
  %c2 = icmp eq i32 %sel, 1
  br i1 %c2, label %b1, label %b2

b1:
  %v1 = fadd float %pick, 2.25
  br label %join

b2:
  %v2 = fsub float %pick, 0.5
  br label %join

join:
  %out = phi float [ %v1, %b1 ], [ %v2, %b2 ]
  ret float %out
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for seed in [0u64, 1, 42] {
            let mut obf = parse(&context, ir);
            util::set_native_test_target(&obf);
            let st = transform_with_budget(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
            )
            .unwrap();
            assert_eq!(st.functions, 2);
            assert!(obf.verify().is_ok());

            for name in ["fp64_masked_select_loop", "fp32_masked_copy_select"] {
                let fn_ir = obf
                    .get_function(name)
                    .unwrap()
                    .print_to_string()
                    .to_string();
                assert!(
                    !fn_ir.contains("x double]") && !fn_ir.contains("x float]"),
                    "{name} must store FP slots in masked integer pools:\n{fn_ir}"
                );
                assert!(
                    fn_ir.contains("vm.freg.dec")
                        && fn_ir.contains("vm.freg.bits")
                        && fn_ir.contains("vm.ret.fbits")
                        && fn_ir.contains("vm.ret.tag")
                        && fn_ir.contains("llvm.memset.inline"),
                    "{name} must mask FP pools, fold return tag, and volatile-wipe on exit:\n{fn_ir}"
                );
            }

            let obf_eng = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type F64Fn = unsafe extern "C" fn(f64, f64, i32) -> f64;
                type F32Fn = unsafe extern "C" fn(f32, f32, i32) -> f32;
                let rf64 = plain_eng
                    .get_function::<F64Fn>("fp64_masked_select_loop")
                    .unwrap();
                let of64 = obf_eng
                    .get_function::<F64Fn>("fp64_masked_select_loop")
                    .unwrap();
                let qnan64 = f64::from_bits(0x7ff8_0000_0000_1234);
                let sub64 = f64::from_bits(1);
                for (a, b, n) in [
                    (-0.0_f64, 0.0_f64, 0),
                    (-0.0_f64, 0.0_f64, 1),
                    (sub64, -sub64, 0),
                    (qnan64, 1.0_f64, 0),
                    (1.5_f64, -2.25_f64, 5),
                    (f64::INFINITY, 1.0_f64, 0),
                ] {
                    assert_eq!(
                        of64.call(a, b, n).to_bits(),
                        rf64.call(a, b, n).to_bits(),
                        "f64 bit mismatch seed={seed} a={:#x} b={:#x} n={n}",
                        a.to_bits(),
                        b.to_bits()
                    );
                }

                let rf32 = plain_eng
                    .get_function::<F32Fn>("fp32_masked_copy_select")
                    .unwrap();
                let of32 = obf_eng
                    .get_function::<F32Fn>("fp32_masked_copy_select")
                    .unwrap();
                let qnan32 = f32::from_bits(0x7fc0_1234);
                let sub32 = f32::from_bits(1);
                for (x, y, sel) in [
                    (-0.0_f32, 0.0_f32, 0),
                    (-0.0_f32, 0.0_f32, 1),
                    (sub32, -sub32, 2),
                    (qnan32, 3.0_f32, 0),
                    (-1.25_f32, 4.5_f32, 1),
                ] {
                    assert_eq!(
                        of32.call(x, y, sel).to_bits(),
                        rf32.call(x, y, sel).to_bits(),
                        "f32 bit mismatch seed={seed} x={:#x} y={:#x} sel={sel}",
                        x.to_bits(),
                        y.to_bits()
                    );
                }
            }
        }

        util::init_llvm_test_targets();
        for (triple_str, cpu) in [
            ("x86_64-unknown-linux-gnu", "x86-64"),
            ("aarch64-unknown-linux-gnu", "generic"),
            ("x86_64-pc-windows-msvc", "x86-64"),
        ] {
            let mut m = parse(&context, ir);
            let triple = TargetTriple::create(triple_str);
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
            m.set_triple(&triple);
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st_t = transform_with_budget(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
            )
            .unwrap();
            assert_eq!(st_t.functions, 2, "{triple_str}");
            assert!(m.verify().is_ok(), "{triple_str}");
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "{triple_str}");
        }
    }

    #[test]
    fn tier44_vm_direct_local_callee_preserves_debug_info_verification() {
        let context = Context::create();
        let dbg_ir = r#"
define internal i32 @dbg_local_mix(i32 noundef %a, i32 noundef %b) noinline nounwind !dbg !4 {
entry:
  %t0 = xor i32 %a, 1536418327, !dbg !7
  %t1 = add i32 %t0, %b, !dbg !7
  ret i32 %t1, !dbg !7
}

define i32 @dbg_vm_caller(i32 noundef %x, i32 noundef %y) nounwind !dbg !8 {
entry:
  %a = xor i32 %x, 305419896, !dbg !9
  %m = call i32 @dbg_local_mix(i32 noundef %a, i32 noundef %y), !dbg !9
  %out = add i32 %m, %y, !dbg !9
  ret i32 %out, !dbg !9
}

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2, !3}
!0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !1, producer: "clang", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "dbg_vm.c", directory: ".")
!2 = !{i32 7, !"Dwarf Version", i32 4}
!3 = !{i32 2, !"Debug Info Version", i32 3}
!4 = distinct !DISubprogram(name: "dbg_local_mix", scope: !1, file: !1, line: 1, type: !5, scopeLine: 1, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!5 = !DISubroutineType(types: !6)
!6 = !{null}
!7 = !DILocation(line: 2, column: 3, scope: !4)
!8 = distinct !DISubprogram(name: "dbg_vm_caller", scope: !1, file: !1, line: 6, type: !5, scopeLine: 6, spFlags: DISPFlagDefinition, unit: !0)
!9 = !DILocation(line: 7, column: 3, scope: !8)
"#;
        let mut dbg_mod = parse(&context, dbg_ir);
        util::set_native_test_target(&dbg_mod);
        let skip_attr = context.create_string_attribute("lyra.no_obfuscate", "");
        dbg_mod
            .get_function("dbg_local_mix")
            .unwrap()
            .add_attribute(AttributeLoc::Function, skip_attr);
        let dbg_st = transform_with_budget(
            &mut dbg_mod,
            &mut StdRng::seed_from_u64(44),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            4,
        )
        .unwrap();
        assert_eq!(dbg_st.functions, 1);
        dbg_mod
            .get_function("dbg_local_mix")
            .unwrap()
            .remove_string_attribute(AttributeLoc::Function, "lyra.no_obfuscate");
        assert!(dbg_mod.verify().is_ok(), "debug-info VM caller must verify");
        crate::obfuscator::arg_encode::apply_with_options(&context, &mut dbg_mod, true).unwrap();
        crate::obfuscator::indirect_call::apply(&context, &mut dbg_mod).unwrap();
        assert!(
            dbg_mod.verify().is_ok(),
            "debug-info VM caller must verify after arg_encode + indirect_call"
        );
    }

    #[test]
    fn tier45_eh_vm_itanium_catch_cleanup_and_msvc_terminal_raii_lowering() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let context = Context::create();
        let itanium_ir = r#"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

@_ZTIi = external constant ptr
declare i32 @__gxx_personality_v0(...)
declare i32 @llvm.eh.typeid.for.p0(ptr) nounwind readnone
declare ptr @__cxa_begin_catch(ptr) nounwind
declare void @__cxa_end_catch()
declare { i64, i32 } @may_throw_pair({ i64, i32 })

define internal { i64, i32 } @local_no_throw_pair({ i64, i32 } %p) noinline {
entry:
  %a = extractvalue { i64, i32 } %p, 0
  %b = extractvalue { i64, i32 } %p, 1
  %na = xor i64 %a, 11400714819323198485
  %nb = add i32 %b, 19
  %s0 = insertvalue { i64, i32 } poison, i64 %na, 0
  %s1 = insertvalue { i64, i32 } %s0, i32 %nb, 1
  ret { i64, i32 } %s1
}

define i64 @ita_catch_and_cleanup(i64 %x, i32 %y, i1 %use_ext) personality ptr @__gxx_personality_v0 {
entry:
  %in0 = insertvalue { i64, i32 } poison, i64 %x, 0
  %in1 = insertvalue { i64, i32 } %in0, i32 %y, 1
  br i1 %use_ext, label %do_ext, label %do_loc
do_ext:
  %r_ext = invoke { i64, i32 } @may_throw_pair({ i64, i32 } %in1)
           to label %ok_ext unwind label %lpad
ok_ext:
  %ea = extractvalue { i64, i32 } %r_ext, 0
  %eb = extractvalue { i64, i32 } %r_ext, 1
  %es = add i64 %ea, 7
  br label %join
do_loc:
  %r_loc = invoke { i64, i32 } @local_no_throw_pair({ i64, i32 } %in1)
           to label %ok_loc unwind label %lpad
ok_loc:
  %la = extractvalue { i64, i32 } %r_loc, 0
  %lb = extractvalue { i64, i32 } %r_loc, 1
  %ls = xor i64 %la, 3
  br label %join
join:
  %ja = phi i64 [ %es, %ok_ext ], [ %ls, %ok_loc ]
  %jb = phi i32 [ %eb, %ok_ext ], [ %lb, %ok_loc ]
  %jb64 = sext i32 %jb to i64
  %out = add i64 %ja, %jb64
  ret i64 %out
lpad:
  %tag = phi i64 [ 100, %do_ext ], [ 200, %do_loc ]
  %lp = landingpad { ptr, i32 }
          cleanup
          catch ptr @_ZTIi
  %exn = extractvalue { ptr, i32 } %lp, 0
  %sel = extractvalue { ptr, i32 } %lp, 1
  %tid = call i32 @llvm.eh.typeid.for.p0(ptr @_ZTIi)
  %is_int = icmp eq i32 %sel, %tid
  br i1 %is_int, label %caught, label %rethrow
caught:
  %cptr = call ptr @__cxa_begin_catch(ptr %exn)
  %cval = load i32, ptr %cptr, align 4
  call void @__cxa_end_catch()
  %c64 = sext i32 %cval to i64
  %cres = add i64 %c64, %tag
  ret i64 %cres
rethrow:
  resume { ptr, i32 } %lp
}
"#;
        let mut ita = parse(&context, itanium_ir);
        let skip_attr = context.create_string_attribute("lyra.no_obfuscate", "");
        ita.get_function("local_no_throw_pair")
            .unwrap()
            .add_attribute(AttributeLoc::Function, skip_attr);
        let st = transform_with_budget(
            &mut ita,
            &mut StdRng::seed_from_u64(45),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            4,
        )
        .unwrap();
        assert_eq!(st.functions, 1);
        assert!(ita.verify().is_ok());
        let ita_fn = ita.get_function("ita_catch_and_cleanup").unwrap();
        assert!(ita_fn
            .get_string_attribute(AttributeLoc::Function, "lyra.vm")
            .is_some());
        let ita_text = ita_fn.print_to_string().to_string();
        assert!(ita_text.contains("vm.invoke"));
        assert!(ita_text.contains("vm.inv.lpad"));
        assert!(ita_text.contains("vm.resume"));
        assert!(
            ita_text.contains("llvm.eh.typeid.for.p0(ptr @_ZTIi)"),
            "eh.typeid.for must retain direct GlobalValue RTTI operand:\n{ita_text}"
        );
        assert!(
            ita_text.contains("invoke { i64, i32 } @local_no_throw_pair("),
            "direct local invoke target should remain direct:\n{ita_text}"
        );

        // Verify lowering to native x86_64 ELF object code!
        util::init_llvm_test_targets();
        for triple in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
            let mut cross = parse(&context, itanium_ir);
            let tt = TargetTriple::create(triple);
            let target = Target::from_triple(&tt).unwrap();
            let tm = target
                .create_target_machine(
                    &tt,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            cross.set_triple(&tt);
            cross.set_data_layout(&tm.get_target_data().get_data_layout());
            let sa = context.create_string_attribute("lyra.no_obfuscate", "");
            cross
                .get_function("local_no_throw_pair")
                .unwrap()
                .add_attribute(AttributeLoc::Function, sa);
            let cst = transform_with_budget(
                &mut cross,
                &mut StdRng::seed_from_u64(45),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
            )
            .unwrap();
            assert_eq!(cst.functions, 1, "expected virtualization on {triple}");
            assert!(cross.verify().is_ok());
            let obj = tm.write_to_memory_buffer(&cross, FileType::Object).unwrap();
            assert!(
                !obj.as_slice().is_empty(),
                "{triple} object must be non-empty"
            );
        }

        // Verify native MCJIT execution on the non-throwing local-invoke path!
        let jit_ir = r#"
declare i32 @dummy_personality(...)
define internal { i64, i32 } @local_pair({ i64, i32 } %p) noinline {
entry:
  %a = extractvalue { i64, i32 } %p, 0
  %b = extractvalue { i64, i32 } %p, 1
  %na = xor i64 %a, 11400714819323198485
  %nb = add i32 %b, 19
  %s0 = insertvalue { i64, i32 } poison, i64 %na, 0
  %s1 = insertvalue { i64, i32 } %s0, i32 %nb, 1
  ret { i64, i32 } %s1
}

define i64 @eh_normal_path(i64 %x, i32 %y) personality ptr @dummy_personality {
entry:
  %in0 = insertvalue { i64, i32 } poison, i64 %x, 0
  %in1 = insertvalue { i64, i32 } %in0, i32 %y, 1
  %r = invoke { i64, i32 } @local_pair({ i64, i32 } %in1)
       to label %ok unwind label %lpad
ok:
  %a = extractvalue { i64, i32 } %r, 0
  %b = extractvalue { i64, i32 } %r, 1
  %b64 = sext i32 %b to i64
  %out = add i64 %a, %b64
  ret i64 %out
lpad:
  %lp = landingpad { ptr, i32 } cleanup
  resume { ptr, i32 } %lp
}
"#;
        let plain_jit = parse(&context, jit_ir);
        util::set_native_test_target(&plain_jit);
        let mut obf_jit = parse(&context, jit_ir);
        util::set_native_test_target(&obf_jit);
        let sa = context.create_string_attribute("lyra.no_obfuscate", "");
        obf_jit
            .get_function("local_pair")
            .unwrap()
            .add_attribute(AttributeLoc::Function, sa);
        let jst = transform_with_budget(
            &mut obf_jit,
            &mut StdRng::seed_from_u64(45),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            4,
        )
        .unwrap();
        assert_eq!(jst.functions, 1);
        assert!(obf_jit.verify().is_ok());
        let plain_eng = plain_jit
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_eng = obf_jit
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type EhFn = unsafe extern "C" fn(i64, i32) -> i64;
            let ref_f = plain_eng.get_function::<EhFn>("eh_normal_path").unwrap();
            let obf_f = obf_eng.get_function::<EhFn>("eh_normal_path").unwrap();
            for (x, y) in [(0, 0), (42, -7), (i64::MAX, i32::MIN), (-1, 12345)] {
                assert_eq!(obf_f.call(x, y), ref_f.call(x, y));
            }
        }

        // Windows x86_64 MSVC SEH: terminal RAII cleanuppad, single-block
        // catchswitch/catchpad/catchret (including typed catch, escaping catch
        // defs, destination PHIs, and catchswitch unwinding to terminal cleanup)
        // virtualize and lower cleanly to COFF x86-64 object code, while
        // non-terminal cleanupret / non-alloca SSA capture fail closed.
        let msvc_ir = r#"
target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-windows-msvc"

declare i32 @__CxxFrameHandler3(...)
declare i32 @may_throw_win(i32)
declare void @guard_init(ptr, i32)
declare void @guard_drop(ptr)
@rtti_int = external global i8

define i32 @msvc_raii_cleanup(i32 %x, i32 %y) personality ptr @__CxxFrameHandler3 {
entry:
  %guard = alloca i64, align 8
  call void @guard_init(ptr %guard, i32 %x)
  %r = invoke i32 @may_throw_win(i32 %y)
       to label %ok unwind label %ehcleanup
ok:
  %mix = xor i32 %r, %x
  %out = add i32 %mix, 31
  call void @guard_drop(ptr %guard)
  ret i32 %out
ehcleanup:
  %cp = cleanuppad within none []
  call void @guard_drop(ptr %guard) [ "funclet"(token %cp) ]
  cleanupret from %cp unwind to caller
}

define i32 @msvc_catchswitch_catch_all(i32 %x) personality ptr @__CxxFrameHandler3 {
entry:
  %r = invoke i32 @may_throw_win(i32 %x)
       to label %ok unwind label %catch.dispatch
ok:
  %out = add i32 %r, 1
  ret i32 %out
catch.dispatch:
  %cs = catchswitch within none [label %catch] unwind to caller
catch:
  %cp = catchpad within %cs [ptr null, i32 64, ptr null]
  catchret from %cp to label %caught
caught:
  ret i32 -1
}

define i32 @msvc_typed_catch_phi_and_escape(i32 %x, i32 %y) personality ptr @__CxxFrameHandler3 {
entry:
  %code_slot = alloca i32, align 4
  store i32 0, ptr %code_slot, align 4
  %r = invoke i32 @may_throw_win(i32 %x)
       to label %ok unwind label %catch.dispatch
ok:
  %ok_v = xor i32 %r, %y
  br label %exit
catch.dispatch:
  %cs = catchswitch within none [label %catch_int] unwind to caller
catch_int:
  %cp = catchpad within %cs [ptr @rtti_int, i32 0, ptr %code_slot]
  %code = load i32, ptr %code_slot, align 4
  %tag = add i32 %code, 1000
  catchret from %cp to label %caught_cont
caught_cont:
  %adj = xor i32 %tag, %y
  br label %exit
exit:
  %ans = phi i32 [ %ok_v, %ok ], [ %adj, %caught_cont ]
  %fin = add i32 %ans, 7
  ret i32 %fin
}

define i32 @msvc_catchswitch_with_raii_cleanup(i32 %x) personality ptr @__CxxFrameHandler3 {
entry:
  %guard = alloca i64, align 8
  call void @guard_init(ptr %guard, i32 %x)
  %r = invoke i32 @may_throw_win(i32 %x)
       to label %ok unwind label %catch.dispatch
ok:
  call void @guard_drop(ptr %guard)
  br label %exit
catch.dispatch:
  %cs = catchswitch within none [label %catch] unwind label %ehcleanup
catch:
  %cp = catchpad within %cs [ptr @rtti_int, i32 0, ptr null]
  call void @guard_drop(ptr %guard) [ "funclet"(token %cp) ]
  catchret from %cp to label %exit
ehcleanup:
  %cl = cleanuppad within none []
  call void @guard_drop(ptr %guard) [ "funclet"(token %cl) ]
  cleanupret from %cl unwind to caller
exit:
  %ans = phi i32 [ %r, %ok ], [ 777, %catch ]
  ret i32 %ans
}

define i32 @msvc_chained_cleanup(i32 %x) personality ptr @__CxxFrameHandler3 {
entry:
  %guard1 = alloca i64, align 8
  %guard2 = alloca i64, align 8
  call void @guard_init(ptr %guard1, i32 %x)
  call void @guard_init(ptr %guard2, i32 %x)
  %r = invoke i32 @may_throw_win(i32 %x)
       to label %ok unwind label %eh1
ok:
  call void @guard_drop(ptr %guard2)
  call void @guard_drop(ptr %guard1)
  %out = add i32 %r, 1
  ret i32 %out
eh1:
  %cp1 = cleanuppad within none []
  call void @guard_drop(ptr %guard2) [ "funclet"(token %cp1) ]
  cleanupret from %cp1 unwind label %eh2
eh2:
  %cp2 = cleanuppad within none []
  call void @guard_drop(ptr %guard1) [ "funclet"(token %cp2) ]
  cleanupret from %cp2 unwind to caller
}

define i32 @msvc_multiblock_catch_and_chained_cleanup_to_catch(i32 %x, i32 %y) personality ptr @__CxxFrameHandler3 {
entry:
  %guard = alloca i64, align 8
  %code_slot = alloca i32, align 4
  store i32 0, ptr %code_slot, align 4
  call void @guard_init(ptr %guard, i32 %x)
  %r = invoke i32 @may_throw_win(i32 %x)
       to label %ok unwind label %ehcleanup
ok:
  call void @guard_drop(ptr %guard)
  %okv = xor i32 %r, %y
  br label %exit
ehcleanup:
  %cl = cleanuppad within none []
  call void @guard_drop(ptr %guard) [ "funclet"(token %cl) ]
  cleanupret from %cl unwind label %catch.dispatch
catch.dispatch:
  %cs = catchswitch within none [label %catch] unwind to caller
catch:
  %cp = catchpad within %cs [ptr @rtti_int, i32 0, ptr %code_slot]
  %code = load i32, ptr %code_slot, align 4
  %is_odd = and i32 %code, 1
  %cmp = icmp ne i32 %is_odd, 0
  br i1 %cmp, label %catch_odd, label %catch_even
catch_odd:
  %odd_v = add i32 %code, 111
  catchret from %cp to label %exit
catch_even:
  %even_v = xor i32 %code, 222
  catchret from %cp to label %caught_even
caught_even:
  %adj = add i32 %even_v, %y
  br label %exit
exit:
  %ans = phi i32 [ %okv, %ok ], [ %odd_v, %catch_odd ], [ %adj, %caught_even ]
  %fin = add i32 %ans, 9
  ret i32 %fin
}

define i32 @reject_msvc_nested_funclet(i32 %x) personality ptr @__CxxFrameHandler3 {
entry:
  %r = invoke i32 @may_throw_win(i32 %x)
       to label %ok unwind label %catch.dispatch
ok:
  %out = add i32 %r, 1
  ret i32 %out
catch.dispatch:
  %cs = catchswitch within none [label %catch] unwind to caller
catch:
  %cp = catchpad within %cs [ptr null, i32 64, ptr null]
  %r2 = invoke i32 @may_throw_win(i32 %x) [ "funclet"(token %cp) ]
        to label %c_ok unwind label %nested_cl
c_ok:
  catchret from %cp to label %exit
nested_cl:
  %ncl = cleanuppad within %cp []
  cleanupret from %ncl unwind to caller
exit:
  ret i32 -1
}

define i32 @msvc_ssa_capture_demote(i32 %x) personality ptr @__CxxFrameHandler3 {
entry:
  %p = inttoptr i32 %x to ptr
  %r = invoke i32 @may_throw_win(i32 %x)
       to label %ok unwind label %ehcleanup
ok:
  %out = add i32 %r, 1
  ret i32 %out
ehcleanup:
  %cp = cleanuppad within none []
  call void @guard_drop(ptr %p) [ "funclet"(token %cp) ]
  cleanupret from %cp unwind to caller
}

define i32 @reject_msvc_unsupported_i128_capture(i32 %x) personality ptr @__CxxFrameHandler3 {
entry:
  %big = zext i32 %x to i128
  %r = invoke i32 @may_throw_win(i32 %x)
       to label %ok unwind label %ehcleanup
ok:
  %out = add i32 %r, 1
  ret i32 %out
ehcleanup:
  %cp = cleanuppad within none []
  %tr = trunc i128 %big to i32
  %p = inttoptr i32 %tr to ptr
  call void @guard_drop(ptr %p) [ "funclet"(token %cp) ]
  cleanupret from %cp unwind to caller
}
"#;
        let mut msvc = parse(&context, msvc_ir);
        let mst = transform_with_budget(
            &mut msvc,
            &mut StdRng::seed_from_u64(45),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            8,
        )
        .unwrap();
        assert_eq!(mst.functions, 7);
        assert!(msvc.verify().is_ok());
        for raii_name in [
            "msvc_raii_cleanup",
            "msvc_chained_cleanup",
            "msvc_ssa_capture_demote",
        ] {
            let raii_fn = msvc.get_function(raii_name).unwrap();
            assert!(
                raii_fn
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "{raii_name} must virtualize under MsvcEH"
            );
            let raii_text = raii_fn.print_to_string().to_string();
            assert!(raii_text.contains("vm.invoke"));
            assert!(raii_text.contains("vm.inv.cpad"));
            assert!(raii_text.contains("cleanuppad within none []"));
            assert!(raii_text.contains("cleanupret from"));
        }
        for good in [
            "msvc_catchswitch_catch_all",
            "msvc_typed_catch_phi_and_escape",
            "msvc_catchswitch_with_raii_cleanup",
            "msvc_multiblock_catch_and_chained_cleanup_to_catch",
        ] {
            let f = msvc.get_function(good).unwrap();
            assert!(
                f.get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "{good} must virtualize under MsvcEH"
            );
            let txt = f.print_to_string().to_string();
            assert!(
                txt.contains("vm.inv.csw") && txt.contains("vm.inv.cret"),
                "{good} missing cloned catchswitch/catchret bridge:\n{txt}"
            );
        }
        let mb_txt = msvc
            .get_function("msvc_multiblock_catch_and_chained_cleanup_to_catch")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            mb_txt.contains("vm.inv.cblk") && mb_txt.contains("cleanupret from"),
            "multi-block catchpad + chained cleanupret missing cloned blocks:\n{mb_txt}"
        );
        for bad in [
            "reject_msvc_nested_funclet",
            "reject_msvc_unsupported_i128_capture",
        ] {
            assert!(
                msvc.get_function(bad)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_none(),
                "{bad} must fail closed"
            );
        }
        let msvc_tt = TargetTriple::create("x86_64-pc-windows-msvc");
        let msvc_target = Target::from_triple(&msvc_tt).unwrap();
        let msvc_tm = msvc_target
            .create_target_machine(
                &msvc_tt,
                "generic",
                "",
                OptimizationLevel::Aggressive,
                RelocMode::PIC,
                CodeModel::Default,
            )
            .unwrap();
        let msvc_obj = msvc_tm
            .write_to_memory_buffer(&msvc, FileType::Object)
            .unwrap();
        assert!(!msvc_obj.as_slice().is_empty());
    }

    #[test]
    fn tier45_fp_and_wide_i8_i16_slp_vectors_vm_bit_exact_parity() {
        let ir = r#"
declare <4 x float> @llvm.fma.v4f32(<4 x float>, <4 x float>, <4 x float>) nounwind readnone
declare <4 x float> @llvm.sqrt.v4f32(<4 x float>) nounwind readnone
declare <2 x double> @llvm.copysign.v2f64(<2 x double>, <2 x double>) nounwind readnone
declare i8 @llvm.vector.reduce.add.v8i8(<8 x i8>) nounwind readnone
declare i16 @llvm.vector.reduce.xor.v8i16(<8 x i16>) nounwind readnone

define void @vm_vec4_f32_math(ptr %a_ptr, ptr %b_ptr, ptr %out_ptr) nounwind {
entry:
  %va = load <4 x float>, ptr %a_ptr, align 4
  %vb = load <4 x float>, ptr %b_ptr, align 4
  %neg = fneg <4 x float> %vb
  %sum = fadd <4 x float> %va, %neg
  %fma = call <4 x float> @llvm.fma.v4f32(<4 x float> %sum, <4 x float> %va, <4 x float> %vb)
  %abs_ish = fmul <4 x float> %fma, %fma
  %sq = call <4 x float> @llvm.sqrt.v4f32(<4 x float> %abs_ish)
  %shuf = shufflevector <4 x float> %sq, <4 x float> %fma, <4 x i32> <i32 3, i32 2, i32 5, i32 4>
  %bits = bitcast <4 x float> %shuf to <4 x i32>
  %mixed = xor <4 x i32> %bits, <i32 1, i32 0, i32 2, i32 0>
  %res = bitcast <4 x i32> %mixed to <4 x float>
  store <4 x float> %res, ptr %out_ptr, align 4
  ret void
}

define double @vm_vec2_f64_cast_copysign(ptr %in_i32, ptr %d_ptr) nounwind {
entry:
  %vi = load <2 x i32>, ptr %in_i32, align 4
  %vd = load <2 x double>, ptr %d_ptr, align 8
  %fp = sitofp <2 x i32> %vi to <2 x double>
  %diff = fsub <2 x double> %vd, %fp
  %cs = call <2 x double> @llvm.copysign.v2f64(<2 x double> %diff, <2 x double> %fp)
  %e0 = extractelement <2 x double> %cs, i32 0
  %e1 = extractelement <2 x double> %cs, i32 1
  %r = fadd double %e0, %e1
  ret double %r
}

define i32 @vm_vec8_i8_i16_reduce(ptr %b_ptr, ptr %s_ptr) nounwind {
entry:
  %v8 = load <8 x i8>, ptr %b_ptr, align 1
  %v8x = xor <8 x i8> %v8, <i8 1, i8 3, i8 5, i8 7, i8 9, i8 11, i8 13, i8 15>
  %v8s = shufflevector <8 x i8> %v8x, <8 x i8> poison, <8 x i32> <i32 7, i32 6, i32 5, i32 4, i32 3, i32 2, i32 1, i32 0>
  %b_sum = call i8 @llvm.vector.reduce.add.v8i8(<8 x i8> %v8s)
  %v16 = load <8 x i16>, ptr %s_ptr, align 2
  %v16m = mul <8 x i16> %v16, <i16 3, i16 5, i16 7, i16 9, i16 11, i16 13, i16 15, i16 17>
  %s_xor = call i16 @llvm.vector.reduce.xor.v8i16(<8 x i16> %v16m)
  %b32 = zext i8 %b_sum to i32
  %s32 = zext i16 %s_xor to i32
  %sh = shl i32 %s32, 8
  %out = or i32 %sh, %b32
  ret i32 %out
}

define void @reject_vec8_f32(ptr %p) nounwind {
entry:
  %v = load <8 x float>, ptr %p, align 4
  %w = fadd <8 x float> %v, %v
  store <8 x float> %w, ptr %p, align 4
  ret void
}

define void @reject_vec32_i8(ptr %p) nounwind {
entry:
  %v = load <32 x i8>, ptr %p, align 1
  %w = add <32 x i8> %v, %v
  store <32 x i8> %w, ptr %p, align 1
  ret void
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let st = transform_with_budget(
            &mut obf,
            &mut StdRng::seed_from_u64(45),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            8,
        )
        .unwrap();
        assert_eq!(st.functions, 3);
        assert!(obf.verify().is_ok());
        for ok in [
            "vm_vec4_f32_math",
            "vm_vec2_f64_cast_copysign",
            "vm_vec8_i8_i16_reduce",
        ] {
            assert!(
                obf.get_function(ok)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_some(),
                "{ok} should be virtualized"
            );
        }
        for bad in ["reject_vec8_f32", "reject_vec32_i8"] {
            assert!(
                obf.get_function(bad)
                    .unwrap()
                    .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                    .is_none(),
                "{bad} must fail closed"
            );
        }

        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type V4Fn = unsafe extern "C" fn(*const f32, *const f32, *mut f32);
            let ref_v4 = plain_eng.get_function::<V4Fn>("vm_vec4_f32_math").unwrap();
            let obf_v4 = obf_eng.get_function::<V4Fn>("vm_vec4_f32_math").unwrap();
            for (a, b) in [
                ([1.5f32, -2.25, 0.0, -0.0], [0.5f32, 3.75, -1.0, 2.0]),
                (
                    [f32::MIN_POSITIVE, -1e-20, 123.45, -99.5],
                    [1e-10, 4.0, -0.25, 0.125],
                ),
            ] {
                let mut rout = [0.0f32; 4];
                let mut oout = [0.0f32; 4];
                ref_v4.call(a.as_ptr(), b.as_ptr(), rout.as_mut_ptr());
                obf_v4.call(a.as_ptr(), b.as_ptr(), oout.as_mut_ptr());
                for k in 0..4 {
                    assert_eq!(oout[k].to_bits(), rout[k].to_bits(), "v4f32 lane {k}");
                }
            }

            type V2Fn = unsafe extern "C" fn(*const i32, *const f64) -> f64;
            let ref_v2 = plain_eng
                .get_function::<V2Fn>("vm_vec2_f64_cast_copysign")
                .unwrap();
            let obf_v2 = obf_eng
                .get_function::<V2Fn>("vm_vec2_f64_cast_copysign")
                .unwrap();
            for (vi, vd) in [
                ([-5i32, 12], [3.5f64, -7.25]),
                ([0, -1], [-0.0, 0.0]),
                ([i32::MIN, i32::MAX], [1e9, -1e9]),
            ] {
                assert_eq!(
                    obf_v2.call(vi.as_ptr(), vd.as_ptr()).to_bits(),
                    ref_v2.call(vi.as_ptr(), vd.as_ptr()).to_bits()
                );
            }

            type V8Fn = unsafe extern "C" fn(*const u8, *const u16) -> u32;
            let ref_v8 = plain_eng
                .get_function::<V8Fn>("vm_vec8_i8_i16_reduce")
                .unwrap();
            let obf_v8 = obf_eng
                .get_function::<V8Fn>("vm_vec8_i8_i16_reduce")
                .unwrap();
            let b0 = [0u8, 1, 2, 3, 250, 251, 252, 255];
            let s0 = [1u16, 2, 300, 4000, 50000, 65535, 0, 777];
            assert_eq!(
                obf_v8.call(b0.as_ptr(), s0.as_ptr()),
                ref_v8.call(b0.as_ptr(), s0.as_ptr())
            );
        }
    }

    #[test]
    fn tier45_i128_divrem_zero_libcall_vm_parity_and_cross_target_lowering() {
        let ir = r#"
define i128 @vm_i128_divrem(i128 %a, i128 %b, i32 %mode) nounwind {
entry:
  switch i32 %mode, label %do_srem [
    i32 0, label %do_udiv
    i32 1, label %do_urem
    i32 2, label %do_sdiv
  ]
do_udiv:
  %q0 = udiv i128 %a, %b
  ret i128 %q0
do_urem:
  %q1 = urem i128 %a, %b
  ret i128 %q1
do_sdiv:
  %q2 = sdiv i128 %a, %b
  ret i128 %q2
do_srem:
  %q3 = srem i128 %a, %b
  ret i128 %q3
}

define i64 @call_divrem(i64 %alo, i64 %ahi, i64 %blo, i64 %bhi, i32 %mode, ptr %out_hi) nounwind "lyra.no_obfuscate" {
entry:
  %az = zext i64 %alo to i128
  %ah = zext i64 %ahi to i128
  %as = shl i128 %ah, 64
  %a = or i128 %az, %as
  %bz = zext i64 %blo to i128
  %bh = zext i64 %bhi to i128
  %bs = shl i128 %bh, 64
  %b = or i128 %bz, %bs
  %r = call i128 @vm_i128_divrem(i128 %a, i128 %b, i32 %mode)
  %rlo = trunc i128 %r to i64
  %rsh = lshr i128 %r, 64
  %rhi = trunc i128 %rsh to i64
  store i64 %rhi, ptr %out_hi, align 8
  ret i64 %rlo
}
"#;
        let context = Context::create();
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let st = transform_with_budget(
            &mut obf,
            &mut StdRng::seed_from_u64(45),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            4,
        )
        .unwrap();
        assert_eq!(st.functions, 1);
        assert!(obf.verify().is_ok());
        let obf_text = obf.print_to_string().to_string();
        assert!(obf_text.contains("__lyra_vm_divrem128"));
        for forbidden in ["__udivti3", "__divti3", "__umodti3", "__modti3"] {
            assert!(
                !obf_text.contains(forbidden),
                "zero-libcall i128 divrem must not reference {forbidden}"
            );
        }

        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type DivFn = unsafe extern "C" fn(u64, u64, u64, u64, i32, *mut u64) -> u64;
            let f = obf_eng.get_function::<DivFn>("call_divrem").unwrap();
            let call_u128 = |a: u128, b: u128, mode: i32| -> u128 {
                let mut hi = 0u64;
                let lo = f.call(
                    a as u64,
                    (a >> 64) as u64,
                    b as u64,
                    (b >> 64) as u64,
                    mode,
                    &mut hi,
                );
                u128::from(lo) | (u128::from(hi) << 64)
            };
            let ucases: [(u128, u128); 10] = [
                (0, 1),
                (0, u128::MAX),
                (1, 1),
                (42, 99),
                (u128::MAX, 1),
                (u128::MAX, 2),
                (u128::MAX, u128::MAX),
                ((1u128 << 64) + 7, 3),
                (
                    0xfedc_ba98_7654_3210_1234_5678_9abc_def0u128,
                    0x0000_0001_0000_0000_0000_0000_0000_0007u128,
                ),
                (
                    0x8000_0000_0000_0000_0000_0000_0000_0001u128,
                    0x0000_0000_0000_0000_ffff_ffff_ffff_ffffu128,
                ),
            ];
            for (a, b) in ucases {
                assert_eq!(call_u128(a, b, 0), a / b, "udiv {a:#x} / {b:#x}");
                assert_eq!(call_u128(a, b, 1), a % b, "urem {a:#x} % {b:#x}");
            }
            let scases: [(i128, i128); 10] = [
                (0, -1),
                (100, -7),
                (-100, 7),
                (-100, -7),
                (i128::MAX, 3),
                (i128::MAX, -3),
                (i128::MIN, 2),
                (i128::MIN, -2),
                (i128::MIN, 3),
                (i128::MIN, i128::MAX),
            ];
            for (a, b) in scases {
                assert_eq!(
                    call_u128(a as u128, b as u128, 2) as i128,
                    a / b,
                    "sdiv {a} / {b}"
                );
                assert_eq!(
                    call_u128(a as u128, b as u128, 3) as i128,
                    a % b,
                    "srem {a} % {b}"
                );
            }
        }

        // Verify zero-libcall COFF/ELF object emission across all 3 target ABIs
        // (especially Windows MSVC where no __udivti3 runtime exists).
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        util::init_llvm_test_targets();
        let pure_ir = r#"
define i128 @vm_i128_divrem(i128 %a, i128 %b, i32 %mode) nounwind {
entry:
  switch i32 %mode, label %do_srem [
    i32 0, label %do_udiv
    i32 1, label %do_urem
    i32 2, label %do_sdiv
  ]
do_udiv:
  %q0 = udiv i128 %a, %b
  ret i128 %q0
do_urem:
  %q1 = urem i128 %a, %b
  ret i128 %q1
do_sdiv:
  %q2 = sdiv i128 %a, %b
  ret i128 %q2
do_srem:
  %q3 = srem i128 %a, %b
  ret i128 %q3
}
"#;
        for triple in [
            "x86_64-pc-windows-msvc",
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
        ] {
            let mut m = parse(&context, pure_ir);
            let tt = TargetTriple::create(triple);
            let target = Target::from_triple(&tt).unwrap();
            let tm = target
                .create_target_machine(
                    &tt,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_triple(&tt);
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let mst = transform_with_budget(
                &mut m,
                &mut StdRng::seed_from_u64(45),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
            )
            .unwrap();
            assert_eq!(mst.functions, 1, "expected virtualization on {triple}");
            assert!(m.verify().is_ok());
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(
                !obj.as_slice().is_empty(),
                "{triple} object must be non-empty"
            );
        }
    }

    #[test]
    fn tier49_ctlz_divrem128_edge_cases_and_shared_vm_helpers_with_opaque_symbols() {
        let ir = r#"
define i128 @vm_divrem_edge(i128 %a, i128 %b, i32 %mode) nounwind {
entry:
  switch i32 %mode, label %srem_bb [
    i32 0, label %udiv_bb
    i32 1, label %urem_bb
    i32 2, label %sdiv_bb
  ]
udiv_bb:
  %q0 = udiv i128 %a, %b
  ret i128 %q0
urem_bb:
  %r0 = urem i128 %a, %b
  ret i128 %r0
sdiv_bb:
  %q1 = sdiv i128 %a, %b
  ret i128 %q1
srem_bb:
  %r1 = srem i128 %a, %b
  ret i128 %r1
}

define i64 @call_divrem_edge(i64 %alo, i64 %ahi, i64 %blo, i64 %bhi, i32 %mode, ptr %out_hi) nounwind "lyra.no_obfuscate" {
entry:
  %az = zext i64 %alo to i128
  %ah = zext i64 %ahi to i128
  %as = shl i128 %ah, 64
  %a = or i128 %az, %as
  %bz = zext i64 %blo to i128
  %bh = zext i64 %bhi to i128
  %bs = shl i128 %bh, 64
  %b = or i128 %bz, %bs
  %r = call i128 @vm_divrem_edge(i128 %a, i128 %b, i32 %mode)
  %rlo = trunc i128 %r to i64
  %rsh = lshr i128 %r, 64
  %rhi = trunc i128 %rsh to i64
  store i64 %rhi, ptr %out_hi, align 8
  ret i64 %rlo
}

define i64 @vm_shared_a(i64 %x, i64 %y) nounwind {
entry:
  %a = add i64 %x, %y
  %b = xor i64 %a, 305419896
  %c = mul i64 %b, 2654435761
  %d = add i64 %c, %x
  %e = xor i64 %d, %y
  ret i64 %e
}

define i64 @vm_shared_b(i64 %x, i64 %y) nounwind {
entry:
  %a = sub i64 %x, %y
  %b = xor i64 %a, 19088743
  %c = add i64 %b, %y
  %d = mul i64 %c, 2246822519
  %e = xor i64 %d, %x
  ret i64 %e
}
"#;
        let context = Context::create();
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let st = transform_with_budget(
            &mut obf,
            &mut StdRng::seed_from_u64(49),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            4,
        )
        .unwrap();
        assert_eq!(st.functions, 3);
        obf.verify().unwrap();
        let text = obf.print_to_string().to_string();
        assert!(
            text.contains("@llvm.ctlz.i64("),
            "divrem128 must use hardware ctlz:\n{text}"
        );
        assert!(
            !text.contains("__udivti3") && !text.contains("__divti3"),
            "must emit zero libcalls"
        );
        // Shared helpers defined once per module and called across multiple VM functions.
        assert_eq!(
            text.matches("define internal fastcc { i64, i64 } @__lyra_vm_read_64(")
                .count(),
            1
        );
        assert_eq!(
            text.matches("define internal fastcc i64 @__lyra_vm_a2b_64(")
                .count(),
            1
        );
        assert!(
            text.matches("define internal fastcc { i64, i64 } @__lyra_vm_write_64(")
                .count()
                == 1
                || text
                    .matches("define internal fastcc { i64, i64 } @__lyra_vm_write_32(")
                    .count()
                    == 1,
            "expected unified shared cold @__lyra_vm_write_* helper"
        );
        assert!(
            text.contains("define internal fastcc i64 @__lyra_vm_tag_64(")
                || text.contains("define internal fastcc i64 @__lyra_vm_tag_32("),
            "expected shared @__lyra_vm_tag_* helper"
        );

        // Execute exhaustive i128 division/remainder edge cases via MCJIT.
        let eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type DivTrampoline = unsafe extern "C" fn(u64, u64, u64, u64, i32, *mut u64) -> u64;
            let f = eng
                .get_function::<DivTrampoline>("call_divrem_edge")
                .unwrap();
            let run_u = |a: u128, b: u128, mode: i32| -> u128 {
                let mut hi = 0u64;
                let lo = f.call(
                    a as u64,
                    (a >> 64) as u64,
                    b as u64,
                    (b >> 64) as u64,
                    mode,
                    &mut hi,
                );
                (u128::from(hi) << 64) | u128::from(lo)
            };
            let u_cases: &[(u128, u128)] = &[
                (0, 1),
                (0, u128::MAX),
                (1, 1),
                (42, 7),
                (u64::MAX as u128, 3),
                (u64::MAX as u128, u64::MAX as u128),
                (1u128 << 64, 1),
                (1u128 << 64, 1u128 << 64),
                ((1u128 << 64) + 1, 3),
                ((1u128 << 100) + 12345, (1u128 << 40) + 7),
                (u128::MAX, 1),
                (u128::MAX, 2),
                (u128::MAX, u64::MAX as u128),
                (u128::MAX, u128::MAX),
                (u128::MAX - 1, u128::MAX),
                (
                    0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128,
                    0x1_0000_0000_0000_0007u128,
                ),
            ];
            for &(a, b) in u_cases {
                assert_eq!(run_u(a, b, 0), a / b, "udiv({a:#x}, {b:#x})");
                assert_eq!(run_u(a, b, 1), a % b, "urem({a:#x}, {b:#x})");
            }
            let s_cases: &[(i128, i128)] = &[
                (0, -1),
                (1, -1),
                (-1, 1),
                (-1, -1),
                (i128::MIN, 1),
                (i128::MIN, 2),
                (i128::MIN, -3),
                (i128::MAX, -7),
                (i128::MIN, i128::MAX),
                (i128::MAX, i128::MIN),
                (-(1i128 << 90) - 99, (1i128 << 35) + 13),
            ];
            for &(a, b) in s_cases {
                assert_eq!(
                    run_u(a as u128, b as u128, 2) as i128,
                    a / b,
                    "sdiv({a:#x}, {b:#x})"
                );
                assert_eq!(
                    run_u(a as u128, b as u128, 3) as i128,
                    a % b,
                    "srem({a:#x}, {b:#x})"
                );
            }
        }

        // Verify --opaque-symbols renames all newly shared VM runtime helpers cleanly.
        super::super::opaque_symbols::apply(&context, &mut obf).unwrap();
        obf.verify().unwrap();
        let renamed = obf.print_to_string().to_string();
        assert!(
            !renamed.contains("__lyra_vm_read_")
                && !renamed.contains("__lyra_vm_a2b_")
                && !renamed.contains("__lyra_vm_write_")
                && !renamed.contains("__lyra_vm_tag_")
                && !renamed.contains("__lyra_vm_divrem128")
                && !renamed.contains("__lyra_vm_zinit_")
                && !renamed.contains("__lyra_vm_cinit_")
                && !renamed.contains("__lyra_vm_eq_")
                && !renamed.contains("__lyra_pf_dyneq_spn"),
            "opaque-symbols must rename shared VM helpers"
        );
    }

    #[test]
    fn tier61_small_bounded_loop_outlines_via_pool_ctx_and_read_field_while_hot_loop_stays_inline()
    {
        let ir = r#"
            define i32 @small_loop_dag(i32 noundef %x, i32 noundef %y) "lyra.vm.force" {
            entry:
              br label %loop
            loop:
              %i = phi i32 [ 0, %entry ], [ %next, %loop ]
              %a = phi i32 [ %x, %entry ], [ %a3, %loop ]
              %b = phi i32 [ %y, %entry ], [ %b2, %loop ]
              %a1 = add i32 %a, %b
              %a2 = xor i32 %a1, 1662111840
              %a3 = mul i32 %a2, 2654435761
              %b1 = sub i32 %b, %a3
              %b2 = xor i32 %b1, %i
              %next = add i32 %i, 1
              %done = icmp eq i32 %next, 4
              br i1 %done, label %exit, label %loop
            exit:
              %res = xor i32 %a3, %b2
              ret i32 %res
            }

            define i32 @hot_loop_dag(i32 noundef %n, i32 noundef %x, i32 noundef %y) "lyra.vm.force" {
            entry:
              %z = icmp eq i32 %n, 0
              br i1 %z, label %exit, label %loop
            loop:
              %i = phi i32 [ 0, %entry ], [ %next, %loop ]
              %a = phi i32 [ %x, %entry ], [ %a3, %loop ]
              %b = phi i32 [ %y, %entry ], [ %b2, %loop ]
              %a1 = add i32 %a, %b
              %a2 = xor i32 %a1, 1662111840
              %a3 = mul i32 %a2, 2654435761
              %b1 = sub i32 %b, %a3
              %b2 = xor i32 %b1, %i
              %next = add i32 %i, 1
              %done = icmp eq i32 %next, %n
              br i1 %done, label %exit, label %loop
            exit:
              %res = phi i32 [ %x, %entry ], [ %a3, %loop ]
              ret i32 %res
            }
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let st = transform_with_budget(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            4,
        )
        .unwrap();
        assert_eq!(st.functions, 2);
        obf.verify().unwrap();

        let mod_ir = obf.print_to_string().to_string();
        assert!(
            mod_ir.contains("define internal fastcc { i32, i32 } @__lyra_vm_read_f_32(")
                && mod_ir.contains("define internal fastcc { i32, i32 } @__lyra_vm_read_32(")
                && mod_ir.contains("tail call fastcc { i32, i32 } @__lyra_vm_read_32("),
            "expected fused @__lyra_vm_read_f_32 tail-calling @__lyra_vm_read_32:\n{mod_ir}"
        );
        let small_ir = obf
            .get_function("small_loop_dag")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            small_ir.contains("@__lyra_vm_read_f_32")
                && small_ir.contains("@__lyra_vm_a2b_32")
                && small_ir.contains("@__lyra_vm_write_32")
                && small_ir.contains("%vm.pctx = alloca ")
                && small_ir.contains("call void @llvm.memset.inline.p0.i64(ptr align 8 %vm.pctx"),
            "small bounded loop must outline via PoolCtx + @__lyra_vm_read_f_32 + @__lyra_vm_a2b_32 + @__lyra_vm_write_32 and volatile-wipe vm.pctx:\n{small_ir}"
        );
        let hot_ir = obf
            .get_function("hot_loop_dag")
            .unwrap()
            .print_to_string()
            .to_string();
        let hot_dag_count = hot_ir.matches("vm.rm.rdec").count();
        assert!(
            hot_dag_count >= 2,
            "hot unbounded loop must keep loop-body reads inline:\n{hot_ir}"
        );

        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type F2 = unsafe extern "C" fn(u32, u32) -> u32;
            type F3 = unsafe extern "C" fn(u32, u32, u32) -> u32;
            let rs = plain_eng.get_function::<F2>("small_loop_dag").unwrap();
            let os = obf_eng.get_function::<F2>("small_loop_dag").unwrap();
            for (x, y) in [
                (0u32, 0u32),
                (1, 2),
                (0xdead_beef, 0xcafe_babe),
                (u32::MAX, 7),
            ] {
                assert_eq!(
                    os.call(x, y),
                    rs.call(x, y),
                    "small_loop_dag({x:#x}, {y:#x})"
                );
            }
            let rh = plain_eng.get_function::<F3>("hot_loop_dag").unwrap();
            let oh = obf_eng.get_function::<F3>("hot_loop_dag").unwrap();
            for (n, x, y) in [
                (0u32, 5u32, 9u32),
                (1, 11, 22),
                (7, 0xdead_beef, 0x1234_5678),
            ] {
                assert_eq!(
                    oh.call(n, x, y),
                    rh.call(n, x, y),
                    "hot_loop_dag({n}, {x:#x}, {y:#x})"
                );
            }
        }

        super::super::opaque_symbols::apply(&context, &mut obf).unwrap();
        obf.verify().unwrap();
        let renamed = obf.print_to_string().to_string();
        assert!(
            !renamed.contains("__lyra_vm_read_f_") && !renamed.contains("__lyra_vm_read_"),
            "opaque-symbols must rename @__lyra_vm_read_f_* and @__lyra_vm_read_*"
        );
    }

    #[test]
    fn tier62_balanced_switch_splitting_24_and_40_cases_with_phis_and_65_reject() {
        let mut cases_24 = String::new();
        for i in 0..24i32 {
            // Mix negative, small, and large keys with shared PHI destination arms.
            let key = if i < 4 { i - 10 } else { i * 7 + 3 };
            let arm = format!("%arm{}", i % 6);
            cases_24.push_str(&format!("    i32 {key}, label {arm}\n"));
        }
        let mut cases_40 = String::new();
        let mut blocks_40 = String::new();
        let mut phi_40 = String::from("[ %seed, %entry ]");
        for i in 0..40u32 {
            let key = i * 3 + 1;
            cases_40.push_str(&format!("    i32 {key}, label %c{i}\n"));
            blocks_40.push_str(&format!(
                "c{i}:\n  %v{i} = xor i32 %seed, {}\n  br label %done\n",
                (i + 1) * 17
            ));
            phi_40.push_str(&format!(", [ %v{i}, %c{i} ]"));
        }
        let mut cases_65 = String::new();
        for i in 0..65u32 {
            cases_65.push_str(&format!("    i32 {i}, label %hit\n"));
        }
        let ir = format!(
            r#"
define i32 @sw24_shared_phi(i32 %k, i32 %seed) nounwind "lyra.vm.force" {{
entry:
  %base = add i32 %seed, 11
  switch i32 %k, label %def [
{cases_24}  ]
arm0:
  %a0 = add i32 %base, 101
  br label %merge
arm1:
  %a1 = xor i32 %base, 202
  br label %merge
arm2:
  %a2 = mul i32 %base, 3
  br label %merge
arm3:
  %a3 = sub i32 %base, 404
  br label %merge
arm4:
  %a4 = xor i32 %base, 505
  br label %merge
arm5:
  %a5 = add i32 %base, 606
  br label %merge
def:
  %d = xor i32 %base, -1
  br label %merge
merge:
  %res = phi i32 [ %a0, %arm0 ], [ %a1, %arm1 ], [ %a2, %arm2 ], [ %a3, %arm3 ], [ %a4, %arm4 ], [ %a5, %arm5 ], [ %d, %def ]
  %tag = phi i32 [ 1, %arm0 ], [ 2, %arm1 ], [ 3, %arm2 ], [ 4, %arm3 ], [ 5, %arm4 ], [ 6, %arm5 ], [ 0, %def ]
  %out = add i32 %res, %tag
  ret i32 %out
}}

define i32 @sw40_distinct_blocks(i32 %k, i32 %seed) nounwind "lyra.vm.force" {{
entry:
  switch i32 %k, label %done [
{cases_40}  ]
{blocks_40}done:
  %res = phi i32 {phi_40}
  %out = add i32 %res, %k
  ret i32 %out
}}

define i32 @sw65_over_budget(i32 %k, i32 %seed) nounwind "lyra.vm.force" {{
entry:
  %a = add i32 %seed, 1
  %b = xor i32 %a, %k
  switch i32 %k, label %def [
{cases_65}  ]
hit:
  %h = add i32 %b, 9
  ret i32 %h
def:
  ret i32 %b
}}
"#
        );
        let context = Context::create();
        let plain = parse(&context, &ir);
        util::set_native_test_target(&plain);
        let mut obf = parse(&context, &ir);
        util::set_native_test_target(&obf);
        let mut counts = Counts::default();
        let st = transform_with_budget(
            &mut obf,
            &mut StdRng::seed_from_u64(62),
            Some(&mut counts),
            true,
            true,
            true,
            true,
            true,
            false,
            8,
        )
        .unwrap();
        assert_eq!(st.functions, 2);
        assert!(
            st.switches >= 5,
            "expected split sub-switches, got {}",
            st.switches
        );
        assert_eq!(
            st.switch_cases, 64,
            "24 + 40 cases preserved across split leaves"
        );
        assert_eq!(counts.skip_reasons.get("switch_case_budget"), Some(&1));
        assert!(obf.verify().is_ok());
        assert!(obf
            .get_function("sw24_shared_phi")
            .unwrap()
            .get_string_attribute(AttributeLoc::Function, "lyra.vm")
            .is_some());
        assert!(obf
            .get_function("sw40_distinct_blocks")
            .unwrap()
            .get_string_attribute(AttributeLoc::Function, "lyra.vm")
            .is_some());
        assert!(obf
            .get_function("sw65_over_budget")
            .unwrap()
            .get_string_attribute(AttributeLoc::Function, "lyra.vm")
            .is_none());

        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type SwFn = unsafe extern "C" fn(i32, i32) -> i32;
            let r24 = plain_eng.get_function::<SwFn>("sw24_shared_phi").unwrap();
            let o24 = obf_eng.get_function::<SwFn>("sw24_shared_phi").unwrap();
            for k in [
                -15,
                -10,
                -9,
                -8,
                -7,
                -6,
                0,
                3,
                31,
                38,
                80,
                164,
                165,
                i32::MIN,
                i32::MAX,
            ] {
                assert_eq!(o24.call(k, 0x12345), r24.call(k, 0x12345), "sw24({k})");
            }
            let r40 = plain_eng
                .get_function::<SwFn>("sw40_distinct_blocks")
                .unwrap();
            let o40 = obf_eng
                .get_function::<SwFn>("sw40_distinct_blocks")
                .unwrap();
            for k in [-1, 0, 1, 4, 22, 58, 61, 115, 118, 121, 999] {
                assert_eq!(o40.call(k, 0x55aa33), r40.call(k, 0x55aa33), "sw40({k})");
            }
        }
    }

    #[test]
    fn tier62_vec16_i8_closed_slp_vm_bit_exact_parity() {
        let ir = r#"
declare i8 @llvm.vector.reduce.xor.v16i8(<16 x i8>) nounwind readnone

define i32 @vm_vec16_i8_cipher(ptr %in_ptr, ptr %out_ptr, i8 %tweak) nounwind "lyra.vm.force" {
entry:
  %v = load <16 x i8>, ptr %in_ptr, align 1
  %t0 = insertelement <16 x i8> poison, i8 %tweak, i32 0
  %tv = shufflevector <16 x i8> %t0, <16 x i8> poison, <16 x i32> zeroinitializer
  %x = xor <16 x i8> %v, %tv
  %a = add <16 x i8> %x, <i8 1, i8 2, i8 3, i8 5, i8 7, i8 11, i8 13, i8 17, i8 19, i8 23, i8 29, i8 31, i8 37, i8 41, i8 43, i8 47>
  %rev = shufflevector <16 x i8> %a, <16 x i8> poison, <16 x i32> <i32 15, i32 14, i32 13, i32 12, i32 11, i32 10, i32 9, i32 8, i32 7, i32 6, i32 5, i32 4, i32 3, i32 2, i32 1, i32 0>
  store <16 x i8> %rev, ptr %out_ptr, align 1
  %chk = call i8 @llvm.vector.reduce.xor.v16i8(<16 x i8> %rev)
  %ext = zext i8 %chk to i32
  ret i32 %ext
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let st = transform_with_budget(
            &mut obf,
            &mut StdRng::seed_from_u64(62),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            4,
        )
        .unwrap();
        assert_eq!(st.functions, 1);
        assert!(obf.verify().is_ok());
        assert!(obf
            .get_function("vm_vec16_i8_cipher")
            .unwrap()
            .get_string_attribute(AttributeLoc::Function, "lyra.vm")
            .is_some());

        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type V16Fn = unsafe extern "C" fn(*const u8, *mut u8, u8) -> i32;
            let rf = plain_eng
                .get_function::<V16Fn>("vm_vec16_i8_cipher")
                .unwrap();
            let of = obf_eng.get_function::<V16Fn>("vm_vec16_i8_cipher").unwrap();
            for (input, tweak) in [
                (
                    [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
                    0x5au8,
                ),
                (
                    [
                        0xffu8, 0x80, 0x7f, 0x00, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe,
                        0x13, 0x37, 0x42, 0x99,
                    ],
                    0xa5u8,
                ),
            ] {
                let mut ref_out = [0u8; 16];
                let mut obf_out = [0u8; 16];
                let r = rf.call(input.as_ptr(), ref_out.as_mut_ptr(), tweak);
                let o = of.call(input.as_ptr(), obf_out.as_mut_ptr(), tweak);
                assert_eq!(o, r);
                assert_eq!(obf_out, ref_out);
            }
        }
    }

    #[test]
    fn tier62_msvc_funclet_ssa_capture_demotion_x86_64_and_aarch64_coff() {
        use inkwell::targets::{
            CodeModel, FileType, InitializationConfig, RelocMode, Target, TargetTriple,
        };
        Target::initialize_all(&InitializationConfig::default());
        let msvc_ir = r#"
declare i32 @__CxxFrameHandler3(...)
declare i32 @may_throw_win(i32)
declare void @guard_drop_val(ptr, i32)
@rtti_int = external global i8

define i32 @msvc_catch_and_cleanup_ssa_captures(i32 %x, i32 %y, ptr %ctx) personality ptr @__CxxFrameHandler3 {
entry:
  %sum = add i32 %x, %y
  %tag = xor i32 %sum, 1662111840
  %p1 = getelementptr inbounds i8, ptr %ctx, i64 8
  %r1 = invoke i32 @may_throw_win(i32 %sum)
        to label %after1 unwind label %catch.dispatch
after1:
  %mid = mul i32 %r1, 3
  %r2 = invoke i32 @may_throw_win(i32 %mid)
        to label %ok unwind label %ehcleanup
ok:
  %fin = add i32 %r2, %mid
  br label %exit
catch.dispatch:
  %cs = catchswitch within none [label %catch] unwind label %ehcleanup
catch:
  %cp = catchpad within %cs [ptr @rtti_int, i32 0, ptr null]
  call void @guard_drop_val(ptr %p1, i32 %tag) [ "funclet"(token %cp) ]
  catchret from %cp to label %exit
ehcleanup:
  %cl = cleanuppad within none []
  call void @guard_drop_val(ptr %p1, i32 %sum) [ "funclet"(token %cl) ]
  cleanupret from %cl unwind to caller
exit:
  %out = phi i32 [ %fin, %ok ], [ %tag, %catch ]
  ret i32 %out
}
"#;
        for (triple, cpu) in [
            ("x86_64-pc-windows-msvc", "x86-64"),
            ("aarch64-pc-windows-msvc", "generic"),
        ] {
            let context = Context::create();
            let full_ir = format!("target triple = \"{triple}\"\n{msvc_ir}");
            let mut module = parse(&context, &full_ir);
            let inspect = inspect_module_functions(&module).unwrap();
            assert_eq!(inspect.len(), 1);
            assert!(
                inspect[0].vm_hardened_eligible,
                "lyra inspect must agree that MSVC SSA-capture function is eligible on {triple}: {:?}",
                inspect[0]
            );

            let st = transform_with_budget(
                &mut module,
                &mut StdRng::seed_from_u64(62),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
            )
            .unwrap();
            assert_eq!(st.functions, 1, "expected virtualization on {triple}");
            module.verify().unwrap();
            let txt = module
                .get_function("msvc_catch_and_cleanup_ssa_captures")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                txt.contains("vm.eh.spill") && txt.contains("vm.eh.reload"),
                "expected demoted spill/reload on {triple}:\n{txt}"
            );

            let tt = TargetTriple::create(triple);
            let target = Target::from_triple(&tt).unwrap();
            let tm = target
                .create_target_machine(
                    &tt,
                    cpu,
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            let obj = tm
                .write_to_memory_buffer(&module, FileType::Object)
                .unwrap();
            assert!(
                !obj.as_slice().is_empty(),
                "expected non-empty COFF object on {triple}"
            );
        }
    }

    #[test]
    fn option_u32_undef_and_poison_phi_virtualizes_with_jit_parity() {
        let ir = r#"
define i64 @total_cents_option_u32_undef(i32 %units) nounwind "lyra.vm.force" {
entry:
  %zero = icmp eq i32 %units, 0
  %hi = icmp ugt i32 %units, 10000
  %bad = or i1 %zero, %hi
  br i1 %bad, label %none, label %some

some:
  %lt10 = icmp ult i32 %units, 10
  %lt100 = icmp ult i32 %units, 100
  %p1 = select i1 %lt100, i32 1125, i32 1000
  %price = select i1 %lt10, i32 1250, i32 %p1
  %total = mul i32 %units, %price
  br label %join

none:
  br label %join

join:
  %tag = phi i32 [ 1, %some ], [ 0, %none ]
  %payload = phi i32 [ %total, %some ], [ undef, %none ]
  %a0 = insertvalue { i32, i32 } poison, i32 %tag, 0
  %a1 = insertvalue { i32, i32 } %a0, i32 %payload, 1
  %t = extractvalue { i32, i32 } %a1, 0
  %v = extractvalue { i32, i32 } %a1, 1
  %t64 = zext i32 %t to i64
  %v64 = zext i32 %v to i64
  %hi_bits = shl i64 %t64, 32
  %packed = or i64 %hi_bits, %v64
  ret i64 %packed
}

define i64 @total_cents_option_u32_poison(i32 %units) nounwind "lyra.vm.force" {
entry:
  %zero = icmp eq i32 %units, 0
  br i1 %zero, label %none, label %some

some:
  %total = mul i32 %units, 1250
  br label %join

none:
  br label %join

join:
  %tag = phi i32 [ 1, %some ], [ 0, %none ]
  %payload = phi i32 [ %total, %some ], [ poison, %none ]
  %t64 = zext i32 %tag to i64
  %v64 = zext i32 %payload to i64
  %hi_bits = shl i64 %t64, 32
  %packed = or i64 %hi_bits, %v64
  ret i64 %packed
}
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let inspected = inspect_module_functions(&plain_mod).unwrap();
        assert_eq!(inspected.len(), 2);
        for item in &inspected {
            assert!(
                item.vm_hardened_eligible,
                "Option<u32> undef/poison PHI function must be VM-eligible: {item:?}"
            );
        }

        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut module = parse(&context, ir);
            util::set_native_test_target(&module);
            let st = transform_with_budget(
                &mut module,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
            )
            .unwrap();
            assert_eq!(
                st.functions, 2,
                "expected both Option<u32> functions virtualized"
            );
            module.verify().unwrap();

            let eng = module.create_jit_execution_engine(level).unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(u32) -> u64;
                let f_undef = eng
                    .get_function::<FnTy>("total_cents_option_u32_undef")
                    .unwrap();
                let f_poison = eng
                    .get_function::<FnTy>("total_cents_option_u32_poison")
                    .unwrap();
                for units in [0u32, 1, 9, 10, 99, 100, 10000, 10001, u32::MAX] {
                    let got_u = f_undef.call(units);
                    let got_tag = (got_u >> 32) as u32;
                    let got_val = got_u as u32;
                    if units == 0 || units > 10000 {
                        assert_eq!(got_tag, 0, "expected None tag for units={units}");
                    } else {
                        let expected_price = if units < 10 {
                            1250
                        } else if units < 100 {
                            1125
                        } else {
                            1000
                        };
                        assert_eq!(got_tag, 1);
                        assert_eq!(got_val, units.wrapping_mul(expected_price));
                    }

                    let got_p = f_poison.call(units);
                    let p_tag = (got_p >> 32) as u32;
                    let p_val = got_p as u32;
                    if units == 0 {
                        assert_eq!(p_tag, 0);
                    } else {
                        assert_eq!(p_tag, 1);
                        assert_eq!(p_val, units.wrapping_mul(1250));
                    }
                }
            }
        }
    }

    #[test]
    fn layered_vm_respects_existing_vm_count_and_distinguishes_block_vs_module_budget() {
        let mut ir = String::from(
            r#"
            define i32 @already_vm(i32 noundef %x) "lyra.vm" noinline {
            entry:
              %a = add i32 %x, 1
              %b = xor i32 %a, 2
              %c = mul i32 %b, 3
              ret i32 %c
            }

            define i32 @elig_a(i32 noundef %x) noinline {
            entry:
              %a = add i32 %x, 11
              %b = xor i32 %a, 22
              %c = mul i32 %b, 33
              ret i32 %c
            }

            define i32 @elig_b(i32 noundef %x) noinline {
            entry:
              %a = add i32 %x, 44
              %b = xor i32 %a, 55
              %c = mul i32 %b, 66
              ret i32 %c
            }

            define i32 @elig_c(i32 noundef %x) noinline {
            entry:
              %a = add i32 %x, 77
              %b = xor i32 %a, 88
              %c = mul i32 %b, 99
              ret i32 %c
            }

            define i32 @too_many_blocks(i32 noundef %x) noinline {
            entry:
              br label %b0
            "#,
        );
        for i in 0..70 {
            let next = if i + 1 < 70 {
                format!("%b{}", i + 1)
            } else {
                "%done".to_owned()
            };
            ir.push_str(&format!("b{i}:\n  br label {next}\n"));
        }
        ir.push_str("done:\n  ret i32 %x\n}\n");

        let context = Context::create();
        let mut module = parse(&context, &ir);
        util::set_native_test_target(&module);

        let mut counts = Counts::default();
        let stats = transform_with_budget_and_forced(
            &mut module,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts),
            true,
            true,
            true,
            true,
            true,
            false,
            false,
            2,
            &HashSet::new(),
            None,
        )
        .unwrap();
        module.verify().unwrap();

        // 1 already virtualized + cap 2 => exactly 1 new function virtualized.
        assert_eq!(stats.functions, 1);
        assert_eq!(counts.transformed, 1);
        // Must report module_budget for the 2 skipped eligible functions and
        // block_budget for @too_many_blocks — NEVER growth_budget.
        assert_eq!(counts.skip_reasons.get("growth_budget"), None);
        assert_eq!(counts.skip_reasons.get("module_budget"), Some(&2));
        assert_eq!(counts.skip_reasons.get("block_budget"), Some(&1));
    }

    #[test]
    fn tier69_threaded_dispatch_eliminates_central_hub_and_shared_vreg_helpers() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let ir = r#"
            define i64 @threaded_mix(i64 noundef %a, i64 noundef %b) {
            entry:
                %c = icmp eq i64 %b, 0
                br i1 %c, label %zero, label %loop
            zero:
                %z = xor i64 %a, 305419896
                ret i64 %z
            loop:
                %i = phi i64 [ 0, %entry ], [ %inext, %loop ]
                %acc = phi i64 [ %a, %entry ], [ %acc_next, %loop ]
                %m = mul i64 %acc, 65537
                %x = xor i64 %m, %b
                %acc_next = add i64 %x, %i
                %inext = add i64 %i, 1
                %done = icmp eq i64 %inext, %b
                br i1 %done, label %exit, label %loop
            exit:
                ret i64 %acc_next
            }
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_budget_and_forced(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            true,
            false,
            4,
            &HashSet::new(),
            None,
        )
        .unwrap();
        obf.verify().unwrap();
        assert_eq!(stats.functions, 1);
        assert!(
            stats.threaded_dispatch_sites >= 2,
            "expected multiple direct-threaded indirectbr sites, got {}",
            stats.threaded_dispatch_sites
        );
        let fn_ir = obf
            .get_function("threaded_mix")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            fn_ir.matches("indirectbr ptr ").count() >= 3,
            "expected entry + threaded handler indirectbrs:\n{fn_ir}"
        );
        // Small/medium threaded VM functions must inline VReg read/write/a2b
        // rather than calling shared trace-landmark helpers.
        assert!(
            !fn_ir.contains("@__lyra_vm_read_")
                && !fn_ir.contains("@__lyra_vm_write_")
                && !fn_ir.contains("@__lyra_vm_a2b_"),
            "unexpected shared VReg helper call in threaded VM function:\n{fn_ir}"
        );
        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type FnTy = unsafe extern "C" fn(i64, i64) -> i64;
            let p = plain_eng.get_function::<FnTy>("threaded_mix").unwrap();
            let o = obf_eng.get_function::<FnTy>("threaded_mix").unwrap();
            for &(a, b) in &[(0, 0), (7, 0), (1, 1), (42, 5), (-99, 12), (0x12345678, 3)] {
                assert_eq!(o.call(a, b), p.call(a, b), "a={a} b={b}");
            }
        }

        // Cross-target object lowering across Linux x86-64, AArch64, and Windows MSVC.
        util::init_llvm_test_targets();
        for (triple_str, cpu) in [
            ("x86_64-unknown-linux-gnu", "x86-64"),
            ("aarch64-unknown-linux-gnu", "generic"),
            ("x86_64-pc-windows-msvc", "x86-64"),
        ] {
            let mut m = parse(&context, ir);
            let triple = TargetTriple::create(triple_str);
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
            m.set_triple(&triple);
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st = transform_with_budget_and_forced(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(st.functions, 1, "{triple_str}");
            assert!(st.threaded_dispatch_sites >= 2, "{triple_str}");
            m.verify().unwrap();
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "{triple_str}");
        }
    }

    #[test]
    fn tier70_cross_share_mul_and_mixed_domain_xor_preserve_semantics_and_hide_constants() {
        let ir = r#"
            define i64 @cipher_round(i64 noundef %x, i64 noundef %y) {
            entry:
                %a = xor i64 %x, -7046029254386353131
                %b = add i64 %y, -4658895280553007687
                %m = mul i64 %a, -7723592293110705685
                %c = xor i64 %m, %b
                %d = xor i64 %c, 2685821657736338717
                %e = mul i64 %d, -4658895280553007687
                %out = xor i64 %e, %a
                ret i64 %out
            }
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_budget_and_forced(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            true,
            false,
            4,
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        obf.verify().unwrap();
        let fn_ir = obf
            .get_function("cipher_round")
            .unwrap()
            .print_to_string()
            .to_string();
        let mod_ir = obf.print_to_string().to_string();
        assert!(
            fn_ir.contains("vm.mxa.u")
                && fn_ir.contains("vm.msk.nl")
                && mod_ir.contains(".lyra.vm.split")
                && !mod_ir.contains(".lyra.vm.splita"),
            "expected mixed-domain masked xor, nonlinear MaskState, and unified interleaved split table:\n{fn_ir}"
        );
        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type FnTy = unsafe extern "C" fn(i64, i64) -> i64;
            let p = plain_eng.get_function::<FnTy>("cipher_round").unwrap();
            let o = obf_eng.get_function::<FnTy>("cipher_round").unwrap();
            for &(x, y) in &[
                (0, 0),
                (1, -1),
                (0x1234_5678_9abc_def0_u64 as i64, 0x0fed_cba9_8765_4321),
                (i64::MIN, i64::MAX),
                (-42, 1337),
            ] {
                assert_eq!(o.call(x, y), p.call(x, y), "x={x:#x} y={y:#x}");
            }
        }
    }

    #[test]
    fn tier71_dark_branch_key_binding_and_invalid_slot_trap_preserve_semantics() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let ir = r#"
define i64 @auth_diamond(i64 noundef %tok, i64 noundef %nonce) noinline {
entry:
  %h0 = xor i64 %tok, 4794697086780616226
  %h1 = mul i64 %h0, -7046029254386353131
  %eq = icmp eq i64 %h1, 5733577826762452501
  br i1 %eq, label %grant, label %deny

grant:
  %g0 = xor i64 %tok, %nonce
  %g1 = or i64 %g0, 1152921504606846976
  br label %join

deny:
  %d0 = xor i64 %h1, %nonce
  %d1 = or i64 %d0, -4985484787499139072
  br label %join

join:
  %res = phi i64 [ %g1, %grant ], [ %d1, %deny ]
  ret i64 %res
}

define i64 @auth_and_sw(i64 noundef %tok, i64 noundef %code) noinline {
entry:
  %h0 = xor i64 %tok, 4794697086780616226
  %h1 = mul i64 %h0, -7046029254386353131
  %eq = icmp eq i64 %h1, 5733577826762452501
  br i1 %eq, label %grant, label %deny

grant:
  %g0 = xor i64 %tok, 7046029254386353131
  %g1 = or i64 %g0, 1152921504606846976
  ret i64 %g1

deny:
  switch i64 %code, label %fallback [
    i64 1518082531, label %sw1
    i64 2118234633, label %sw2
  ]

sw1:
  %s1 = add i64 %tok, 1250
  ret i64 %s1

sw2:
  %s2 = xor i64 %tok, 9901
  ret i64 %s2

fallback:
  %lt = icmp ult i64 %tok, 10000
  br i1 %lt, label %small, label %big

small:
  %sm = mul i64 %tok, 1125
  ret i64 %sm

big:
  %bg = add i64 %tok, 990
  ret i64 %bg
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        let mut obf = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        util::set_native_test_target(&obf);
        let mut rng = StdRng::seed_from_u64(42);
        let stats = transform_with_budget_and_forced(
            &mut obf,
            &mut rng,
            None,
            true,
            true,
            true,
            true,
            true,
            true,
            false,
            DEFAULT_MAX_FUNCTIONS,
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.functions, 2);
        assert!(
            stats.dark_bound_branches >= 3,
            "expected dark-bound PF select + PF branch + switch/general branches, got {}",
            stats.dark_bound_branches
        );
        let fn_ir = obf
            .get_function("auth_and_sw")
            .unwrap()
            .print_to_string()
            .to_string();
        let dia_ir = obf
            .get_function("auth_diamond")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            fn_ir.contains("vm.dk.out")
                && fn_ir.contains("vm.th.pcok")
                && fn_ir.contains("vm.th.sslot")
                && dia_ir.contains("vm.dk.sel.tv"),
            "expected dark-branch & dark-select one-way key binding and InvalidSlot clamping:\n{fn_ir}\n{dia_ir}"
        );
        obf.verify().unwrap();
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let plain_fn = unsafe {
            plain_eng
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("auth_and_sw")
                .unwrap()
        };
        let obf_fn = unsafe {
            obf_eng
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("auth_and_sw")
                .unwrap()
        };
        // Exact preimage for `(tok ^ 0x428a2f98d728ae22) * -7046029254386353131 == 5733577826762452501`
        let mut inv = 1u64;
        let m = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m.wrapping_mul(inv)));
        }
        let valid_tok = 5733577826762452501u64.wrapping_mul(inv) ^ 4794697086780616226u64;
        assert_eq!(
            (valid_tok ^ 4794697086780616226u64).wrapping_mul(m),
            5733577826762452501u64
        );
        for &(tok, code) in &[
            (valid_tok, 0u64),
            (valid_tok, 1518082531u64),
            (0u64, 1518082531u64),
            (42u64, 2118234633u64),
            (500u64, 999u64),
            (50_000u64, 999u64),
            (u64::MAX, 0u64),
        ] {
            let p = unsafe { plain_fn.call(tok, code) };
            let o = unsafe { obf_fn.call(tok, code) };
            assert_eq!(o, p, "auth_and_sw({tok:#x}, {code:#x}) mismatch");
        }
        let plain_dia = unsafe {
            plain_eng
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("auth_diamond")
                .unwrap()
        };
        let obf_dia = unsafe {
            obf_eng
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("auth_diamond")
                .unwrap()
        };
        for &(tok, nonce) in &[
            (valid_tok, 0x1122_3344_5566_7788u64),
            (valid_tok, 0u64),
            (0u64, 0x1122_3344_5566_7788u64),
            (valid_tok ^ 1, 0xdead_beefu64),
            (u64::MAX, 42u64),
        ] {
            let p = unsafe { plain_dia.call(tok, nonce) };
            let o = unsafe { obf_dia.call(tok, nonce) };
            assert_eq!(o, p, "auth_diamond({tok:#x}, {nonce:#x}) mismatch");
        }
        // Cross-target lowering verification (x86_64 ELF, AArch64 ELF, Windows MSVC COFF)
        util::init_llvm_test_targets();
        for (triple_str, cpu) in [
            ("x86_64-unknown-linux-gnu", "x86-64"),
            ("aarch64-unknown-linux-gnu", "generic"),
            ("x86_64-pc-windows-msvc", "x86-64"),
        ] {
            let mut m2 = parse(&ctx, ir);
            let triple = TargetTriple::create(triple_str);
            m2.set_triple(&triple);
            let target = Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    cpu,
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m2.set_data_layout(&tm.get_target_data().get_data_layout());
            let mut rng2 = StdRng::seed_from_u64(42);
            let st2 = transform_with_budget_and_forced(
                &mut m2,
                &mut rng2,
                None,
                true,
                true,
                true,
                true,
                true,
                true,
                false,
                DEFAULT_MAX_FUNCTIONS,
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(st2.functions, 2);
            assert!(st2.dark_bound_branches >= 3);
            assert!(st2.table_reencode_sites >= 1);
            m2.verify().unwrap();
            let obj = tm.write_to_memory_buffer(&m2, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty());
        }
    }

    #[test]
    fn tier73_mid_exec_split_table_reencode_and_branchless_select_dual_check_preserve_semantics() {
        let ir = r#"
            define i64 @crc_and_select(i64 noundef %seed, i64 noundef %steps) noinline nounwind {
            entry:
              br label %loop
            loop:
              %i = phi i64 [ 0, %entry ], [ %ni, %loop ]
              %acc = phi i64 [ %seed, %entry ], [ %nacc, %loop ]
              %bit = and i64 %acc, 1
              %is_odd = icmp ne i64 %bit, 0
              %shr = lshr i64 %acc, 1
              %xored = xor i64 %shr, 1442695040888963407
              %nacc = select i1 %is_odd, i64 %xored, i64 %shr
              %ni = add i64 %i, 1
              %cont = icmp ult i64 %ni, %steps
              br i1 %cont, label %loop, label %done
            done:
              %final = xor i64 %nacc, 6364136223846793005
              ret i64 %final
            }
        "#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        let plain_eng = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let mut obf_mod = parse(&context, ir);
        util::set_native_test_target(&obf_mod);
        let mut rng = StdRng::seed_from_u64(42);
        let st = transform_with_budget_and_forced(
            &mut obf_mod,
            &mut rng,
            None,
            true,
            true,
            true,
            true,
            true,
            true,
            false,
            DEFAULT_MAX_FUNCTIONS,
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(st.functions, 1);
        assert!(
            st.table_reencode_sites >= 1,
            "expected mid-execution split-table re-encoding, got {}",
            st.table_reencode_sites
        );
        assert!(
            st.dark_bound_branches >= 2,
            "expected dual-check select + loop branch guards, got {}",
            st.dark_bound_branches
        );
        let text = obf_mod.print_to_string().to_string();
        assert!(
            text.contains("vm.rtbl.xa"),
            "missing mid-exec table re-encoding:\n{text}"
        );
        assert!(
            text.contains("vm.bsel.r"),
            "missing branchless bitmask select:\n{text}"
        );
        assert!(
            text.contains("vm.csel.pen"),
            "missing select dual-check guard:\n{text}"
        );
        obf_mod.verify().unwrap();

        let obf_eng = obf_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let p_fn = plain_eng
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("crc_and_select")
                .unwrap();
            let o_fn = obf_eng
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("crc_and_select")
                .unwrap();
            for &(seed, steps) in &[
                (0u64, 1u64),
                (1u64, 4u64),
                (0xCAFE_BABE_1337_4242, 3),
                (0xFFFF_FFFF_FFFF_FFFF, 8),
                (0x1234_5678_9ABC_DEF0, 12),
            ] {
                assert_eq!(
                    o_fn.call(seed, steps),
                    p_fn.call(seed, steps),
                    "seed={seed:#x} steps={steps}"
                );
            }
        }
    }

    #[test]
    fn v111_threaded_dispatch_switch_dense_uses_current_row_and_pckey() {
        // Minimal standalone reproduction of the v1.1.0 SIGILL regression:
        // direct-threaded VM dispatch (`<= 32` handlers) executing `Kind::SwitchDense`
        // after a preceding instruction so `CurPhysSlot != PhysSlot` (vm.dispatch's
        // stale PC-0 SSA value). Covers:
        // 1. `drop_enum_tag`: 6-variant enum tag load + dense `i8` switch (`0..=5`)
        //    calling per-variant side-effect helpers (exact analog of
        //    `core::ptr::drop_glue<serde_json::value::Value>`).
        // 2. `loop_dense_i32`: dense `i32` switch (`MinV=1, Span=6`) executed across
        //    multiple loop iterations hitting every case and default.
        // 3. `dense_i64_nonpc0`: dense `i64` switch (`MinV=0, Span=5`) preceded by
        //    arithmetic (not at PC 0), verifying high-bit-nonzero rejection to default.
        let ir = r#"
            %EnumBox = type { i8, [7 x i8], i64 }

            define internal i64 @arm_helper(i64 %acc, i64 %tag, i64 %payload) noinline {
            entry:
              %s = mul i64 %tag, 131
              %x = xor i64 %payload, %s
              %r = add i64 %acc, %x
              ret i64 %r
            }

            define i64 @drop_enum_tag(ptr %box, i64 %init) noinline {
            entry:
              %tag = load i8, ptr %box, align 8
              %pptr = getelementptr inbounds %EnumBox, ptr %box, i32 0, i32 2
              %pay = load i64, ptr %pptr, align 8
              switch i8 %tag, label %sw.def [
                i8 0, label %sw.0
                i8 1, label %sw.1
                i8 2, label %sw.2
                i8 3, label %sw.3
                i8 4, label %sw.4
                i8 5, label %sw.5
              ]
            sw.0:
              %r0 = call i64 @arm_helper(i64 %init, i64 10, i64 %pay)
              ret i64 %r0
            sw.1:
              %r1 = call i64 @arm_helper(i64 %init, i64 20, i64 %pay)
              ret i64 %r1
            sw.2:
              %r2 = call i64 @arm_helper(i64 %init, i64 30, i64 %pay)
              ret i64 %r2
            sw.3:
              %r3 = call i64 @arm_helper(i64 %init, i64 40, i64 %pay)
              ret i64 %r3
            sw.4:
              %r4 = call i64 @arm_helper(i64 %init, i64 50, i64 %pay)
              ret i64 %r4
            sw.5:
              %r5 = call i64 @arm_helper(i64 %init, i64 60, i64 %pay)
              ret i64 %r5
            sw.def:
              %rd = xor i64 %init, %pay
              ret i64 %rd
            }

            define i32 @loop_dense_i32(i32 %start, i32 %n) noinline {
            entry:
              br label %loop
            loop:
              %i = phi i32 [ 0, %entry ], [ %ni, %latch ]
              %acc = phi i32 [ %start, %entry ], [ %nacc, %latch ]
              %sel = add i32 %i, 1
              switch i32 %sel, label %def [
                i32 1, label %c1
                i32 2, label %c2
                i32 3, label %c3
                i32 4, label %c4
                i32 5, label %c5
                i32 6, label %c6
              ]
            c1:
              %v1 = add i32 %acc, 11
              br label %latch
            c2:
              %v2 = add i32 %acc, 23
              br label %latch
            c3:
              %v3 = xor i32 %acc, 37
              br label %latch
            c4:
              %v4 = sub i32 %acc, 19
              br label %latch
            c5:
              %v5 = mul i32 %acc, 3
              br label %latch
            c6:
              %v6 = add i32 %acc, 71
              br label %latch
            def:
              %vd = xor i32 %acc, 101
              br label %latch
            latch:
              %nacc = phi i32 [ %v1, %c1 ], [ %v2, %c2 ], [ %v3, %c3 ], [ %v4, %c4 ], [ %v5, %c5 ], [ %v6, %c6 ], [ %vd, %def ]
              %ni = add i32 %i, 1
              %cont = icmp slt i32 %ni, %n
              br i1 %cont, label %loop, label %exit
            exit:
              ret i32 %nacc
            }

            define i64 @dense_i64_nonpc0(i64 %x, i64 %y) noinline {
            entry:
              %adj = xor i64 %x, 1
              %sel = xor i64 %adj, 1
              switch i64 %sel, label %def [
                i64 0, label %c0
                i64 1, label %c1
                i64 2, label %c2
                i64 3, label %c3
                i64 4, label %c4
              ]
            c0:
              %r0 = add i64 %y, 100
              ret i64 %r0
            c1:
              %r1 = add i64 %y, 200
              ret i64 %r1
            c2:
              %r2 = add i64 %y, 300
              ret i64 %r2
            c3:
              %r3 = add i64 %y, 400
              ret i64 %r3
            c4:
              %r4 = add i64 %y, 500
              ret i64 %r4
            def:
              %rd = xor i64 %y, 999
              ret i64 %rd
            }
        "#;

        #[repr(C)]
        struct EnumBox {
            tag: u8,
            _pad: [u8; 7],
            payload: u64,
        }

        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_eng = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        for seed in [0u64, 1, 42] {
            let mut obf_mod = parse(&context, ir);
            util::set_native_test_target(&obf_mod);
            let mut forced = HashSet::new();
            for name in ["drop_enum_tag", "loop_dense_i32", "dense_i64_nonpc0"] {
                forced.insert(obf_mod.get_function(name).unwrap().as_value_ref());
            }
            let mut rng = StdRng::seed_from_u64(seed);
            let st = transform_with_budget_and_forced(
                &mut obf_mod,
                &mut rng,
                None,
                true,  // superinstructions
                true,  // handler_diversify
                true,  // keyed_bytecode
                true,  // handler_nonlinear
                true,  // opaque_dispatch
                true,  // threaded_dispatch
                false, // skip_loops
                3,
                &forced,
                None,
            )
            .unwrap();
            assert_eq!(st.functions, 3, "seed={seed}");
            assert!(st.threaded_dispatch_sites >= 3, "seed={seed}");
            obf_mod.verify().unwrap();

            for name in ["drop_enum_tag", "loop_dense_i32", "dense_i64_nonpc0"] {
                let fn_ir = obf_mod
                    .get_function(name)
                    .unwrap()
                    .print_to_string()
                    .to_string();
                assert!(
                    fn_ir.contains("vm.sw.dense:"),
                    "expected SwitchDense in {name} (seed={seed}):\n{fn_ir}"
                );
                assert!(
                    fn_ir.contains("vm.th.phys.ld"),
                    "expected direct-threaded dispatch in {name} (seed={seed}):\n{fn_ir}"
                );
                let sw_block = fn_ir
                    .split("vm.sw.dense:")
                    .nth(1)
                    .unwrap()
                    .split("\n\n")
                    .next()
                    .unwrap();
                assert!(
                    !sw_block.contains("%vm.pc.safe") && !sw_block.contains("%vm.key.pc"),
                    "SwitchDense in {name} must not use stale vm.dispatch SSA values (seed={seed}):\n{sw_block}"
                );
                assert!(
                    sw_block.contains("vm.swd.chk") && !sw_block.contains("select i1 %vm.swd.ok"),
                    "SwitchDense in {name} must use branchless bitmask selection + dual-check guard (seed={seed}):\n{sw_block}"
                );
            }

            let obf_eng = obf_mod
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            unsafe {
                type DropFn = unsafe extern "C" fn(*const EnumBox, u64) -> u64;
                type LoopFn = unsafe extern "C" fn(i32, i32) -> i32;
                type I64Fn = unsafe extern "C" fn(u64, u64) -> u64;

                let p_drop = plain_eng.get_function::<DropFn>("drop_enum_tag").unwrap();
                let o_drop = obf_eng.get_function::<DropFn>("drop_enum_tag").unwrap();
                for tag in [0u8, 1, 2, 3, 4, 5, 6, 42, 255] {
                    let b = EnumBox {
                        tag,
                        _pad: [0; 7],
                        payload: 0xDEAD_BEEF_1234_0000 ^ u64::from(tag),
                    };
                    assert_eq!(
                        o_drop.call(&b, 0x1122_3344_5566_7788),
                        p_drop.call(&b, 0x1122_3344_5566_7788),
                        "drop_enum_tag seed={seed} tag={tag}"
                    );
                }

                let p_loop = plain_eng.get_function::<LoopFn>("loop_dense_i32").unwrap();
                let o_loop = obf_eng.get_function::<LoopFn>("loop_dense_i32").unwrap();
                for &(start, n) in &[(0, 1), (7, 6), (42, 10), (-123, 15)] {
                    assert_eq!(
                        o_loop.call(start, n),
                        p_loop.call(start, n),
                        "loop_dense_i32 seed={seed} start={start} n={n}"
                    );
                }

                let p_i64 = plain_eng.get_function::<I64Fn>("dense_i64_nonpc0").unwrap();
                let o_i64 = obf_eng.get_function::<I64Fn>("dense_i64_nonpc0").unwrap();
                for &x in &[0u64, 1, 2, 3, 4, 5, 0x1_0000_0000, 0x1_0000_0002, u64::MAX] {
                    assert_eq!(
                        o_i64.call(x, 0x55AA_1234),
                        p_i64.call(x, 0x55AA_1234),
                        "dense_i64_nonpc0 seed={seed} x={x:#x}"
                    );
                }
            }
        }

        // Cross-target lowering sanity (Linux x86_64, macOS ARM64, Windows x64/ARM64 MSVC)
        use inkwell::targets::{
            CodeModel, FileType, InitializationConfig, RelocMode, Target, TargetTriple,
        };
        Target::initialize_all(&InitializationConfig::default());
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut obf_mod = parse(&context, ir);
            obf_mod.set_triple(&TargetTriple::create(triple));
            let target = Target::from_triple(&TargetTriple::create(triple)).unwrap();
            let tm = target
                .create_target_machine(
                    &TargetTriple::create(triple),
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            obf_mod.set_data_layout(&tm.get_target_data().get_data_layout());
            let mut forced = HashSet::new();
            for name in ["drop_enum_tag", "loop_dense_i32", "dense_i64_nonpc0"] {
                forced.insert(obf_mod.get_function(name).unwrap().as_value_ref());
            }
            let mut rng = StdRng::seed_from_u64(42);
            let st = transform_with_budget_and_forced(
                &mut obf_mod,
                &mut rng,
                None,
                true,
                true,
                true,
                true,
                true,
                true,
                false,
                3,
                &forced,
                None,
            )
            .unwrap();
            assert_eq!(st.functions, 3, "triple={triple}");
            obf_mod.verify().unwrap();
            let obj = tm
                .write_to_memory_buffer(&obf_mod, FileType::Object)
                .unwrap();
            assert!(!obj.as_slice().is_empty(), "empty object for {triple}");
        }
    }

    #[test]
    fn tier78_vm_zero_plaintext_ordered_icmp_and_blinded_dual_check_preserve_semantics() {
        let ir = r#"
define i32 @ord_all_i8(i8 noundef %a, i8 noundef %b) noinline {
entry:
  %c0 = icmp ult i8 %a, %b
  %c1 = icmp ule i8 %a, %b
  %c2 = icmp ugt i8 %a, %b
  %c3 = icmp uge i8 %a, %b
  %c4 = icmp slt i8 %a, %b
  %c5 = icmp sle i8 %a, %b
  %c6 = icmp sgt i8 %a, %b
  %c7 = icmp sge i8 %a, %b
  %z0 = zext i1 %c0 to i32
  %z1 = zext i1 %c1 to i32
  %z2 = zext i1 %c2 to i32
  %z3 = zext i1 %c3 to i32
  %z4 = zext i1 %c4 to i32
  %z5 = zext i1 %c5 to i32
  %z6 = zext i1 %c6 to i32
  %z7 = zext i1 %c7 to i32
  %s1 = shl i32 %z1, 1
  %s2 = shl i32 %z2, 2
  %s3 = shl i32 %z3, 3
  %s4 = shl i32 %z4, 4
  %s5 = shl i32 %z5, 5
  %s6 = shl i32 %z6, 6
  %s7 = shl i32 %z7, 7
  %r0 = or i32 %z0, %s1
  %r1 = or i32 %r0, %s2
  %r2 = or i32 %r1, %s3
  %r3 = or i32 %r2, %s4
  %r4 = or i32 %r3, %s5
  %r5 = or i32 %r4, %s6
  %r6 = or i32 %r5, %s7
  ret i32 %r6
}

define i64 @ord_branch_and_sparse_switch(i64 noundef %x, i64 noundef %lim) noinline {
entry:
  %lt = icmp ult i64 %x, %lim
  br i1 %lt, label %low, label %high
low:
  %sg = icmp sge i64 %x, -1000
  %sel = select i1 %sg, i64 111111, i64 222222
  %r1 = add i64 %sel, %x
  ret i64 %r1
high:
  switch i64 %x, label %def [
    i64 1000, label %c1
    i64 5000000, label %c2
    i64 9000000000, label %c3
  ]
c1:
  %a1 = xor i64 %x, 305419896
  ret i64 %a1
c2:
  %a2 = add i64 %x, 1234567
  ret i64 %a2
c3:
  %a3 = sub i64 %x, 7654321
  ret i64 %a3
def:
  %ad = xor i64 %x, %lim
  ret i64 %ad
}

define i64 @many_eq_past_pf_budget(i64 noundef %x) noinline {
entry:
  %e0 = icmp eq i64 %x, 305419896
  br i1 %e0, label %h0, label %n0
h0:
  ret i64 100
n0:
  %e1 = icmp eq i64 %x, 305419897
  br i1 %e1, label %h1, label %n1
h1:
  ret i64 101
n1:
  %e2 = icmp eq i64 %x, 305419898
  br i1 %e2, label %h2, label %n2
h2:
  ret i64 102
n2:
  %e3 = icmp eq i64 %x, 305419899
  br i1 %e3, label %h3, label %n3
h3:
  ret i64 103
n3:
  %e4 = icmp eq i64 %x, 305419900
  br i1 %e4, label %h4, label %n4
h4:
  ret i64 104
n4:
  %e5 = icmp eq i64 %x, 305419901
  br i1 %e5, label %h5, label %n5
h5:
  ret i64 105
n5:
  %e6 = icmp eq i64 %x, 305419902
  br i1 %e6, label %h6, label %n6
h6:
  ret i64 106
n6:
  %e7 = icmp eq i64 %x, 305419903
  br i1 %e7, label %h7, label %n7
h7:
  ret i64 107
n7:
  %e8 = icmp eq i64 %x, 3735928559
  br i1 %e8, label %h8, label %n8
h8:
  ret i64 108
n8:
  %e9 = icmp eq i64 %x, 3405691582
  br i1 %e9, label %h9, label %n9
h9:
  ret i64 109
n9:
  ret i64 %x
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let mut obf = parse(&context, ir);
        super::super::util::set_native_test_target(&obf);
        let mut forced = HashSet::new();
        for name in [
            "ord_all_i8",
            "ord_branch_and_sparse_switch",
            "many_eq_past_pf_budget",
        ] {
            forced.insert(obf.get_function(name).unwrap().as_value_ref());
        }
        let mut rng = StdRng::seed_from_u64(42);
        let stats = transform_with_budget_and_forced(
            &mut obf, &mut rng, None, true, true, true, true, true, true, false, 3, &forced, None,
        )
        .unwrap();
        assert_eq!(stats.functions, 3);
        obf.verify().unwrap();
        let ir_out = obf.print_to_string().to_string();
        // Zero-plaintext split-share ordered ICmp emits vm.mord.* borrow logic
        assert!(
            ir_out.contains("vm.mord.bit"),
            "expected split-share ordered ICmp borrow-MBA in threaded VM IR"
        );
        // Past-PF-budget equality checks (e8 = 0xdeadbeef = 3735928559,
        // e9 = 0xcafebabe = 3405691582) must NOT leak raw plaintext in dual-check IR
        assert!(
            !ir_out.contains("3735928559") && !ir_out.contains("3405691582"),
            "dual-check must blind folded equality constants past PF budget:\n{ir_out}"
        );

        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type OrdI8Fn = unsafe extern "C" fn(u8, u8) -> u32;
            let p_i8 = plain_eng.get_function::<OrdI8Fn>("ord_all_i8").unwrap();
            let o_i8 = obf_eng.get_function::<OrdI8Fn>("ord_all_i8").unwrap();
            for &a in &[0u8, 1, 2, 126, 127, 128, 129, 254, 255] {
                for &b in &[0u8, 1, 2, 126, 127, 128, 129, 254, 255] {
                    assert_eq!(o_i8.call(a, b), p_i8.call(a, b), "i8 ({a}, {b})");
                }
            }

            type OrdSwFn = unsafe extern "C" fn(i64, i64) -> i64;
            let p_sw = plain_eng
                .get_function::<OrdSwFn>("ord_branch_and_sparse_switch")
                .unwrap();
            let o_sw = obf_eng
                .get_function::<OrdSwFn>("ord_branch_and_sparse_switch")
                .unwrap();
            for &(x, lim) in &[
                (-2000i64, 500i64),
                (-1000, 500),
                (-1, -1),
                (0, 1000),
                (999, 1000),
                (1000, 1000),
                (5_000_000, 1000),
                (9_000_000_000, 1000),
                (i64::MIN, i64::MAX),
                (i64::MAX, i64::MIN),
            ] {
                assert_eq!(o_sw.call(x, lim), p_sw.call(x, lim), "sw ({x}, {lim})");
            }

            type ManyEqFn = unsafe extern "C" fn(u64) -> u64;
            let p_eq = plain_eng
                .get_function::<ManyEqFn>("many_eq_past_pf_budget")
                .unwrap();
            let o_eq = obf_eng
                .get_function::<ManyEqFn>("many_eq_past_pf_budget")
                .unwrap();
            for &x in &[
                0u64,
                305419896,
                305419903,
                3735928559,
                3405691582,
                3405691583,
                u64::MAX,
            ] {
                assert_eq!(o_eq.call(x), p_eq.call(x), "eq ({x})");
            }
        }

        // Cross-target ELF/Mach-O/MSVC COFF lowering sanity
        use inkwell::targets::{
            CodeModel, FileType, InitializationConfig, RelocMode, Target, TargetTriple,
        };
        Target::initialize_all(&InitializationConfig::default());
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&context, ir);
            m.set_triple(&TargetTriple::create(triple));
            let target = Target::from_triple(&TargetTriple::create(triple)).unwrap();
            let tm = target
                .create_target_machine(
                    &TargetTriple::create(triple),
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let mut forced = HashSet::new();
            for name in [
                "ord_all_i8",
                "ord_branch_and_sparse_switch",
                "many_eq_past_pf_budget",
            ] {
                forced.insert(m.get_function(name).unwrap().as_value_ref());
            }
            let mut rng = StdRng::seed_from_u64(42);
            let st = transform_with_budget_and_forced(
                &mut m, &mut rng, None, true, true, true, true, true, true, false, 3, &forced, None,
            )
            .unwrap();
            assert_eq!(st.functions, 3, "triple={triple}");
            m.verify().unwrap();
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "empty object for {triple}");
        }
    }

    #[test]
    fn tier79_zero_plaintext_dualcheck_and_masked_minmax_abs_preserve_semantics() {
        let context = Context::create();
        let ir = r#"
declare i32 @llvm.smin.i32(i32, i32)
declare i32 @llvm.smax.i32(i32, i32)
declare i32 @llvm.umin.i32(i32, i32)
declare i32 @llvm.umax.i32(i32, i32)
declare i32 @llvm.abs.i32(i32, i1)
declare i64 @llvm.smin.i64(i64, i64)
declare i64 @llvm.umax.i64(i64, i64)
declare i64 @llvm.abs.i64(i64, i1)

define i32 @masked_minmax_abs_i32(i32 noundef %a, i32 noundef %b) noinline {
entry:
  %mn = call i32 @llvm.smin.i32(i32 %a, i32 %b)
  %mx = call i32 @llvm.smax.i32(i32 %a, i32 %b)
  %umn = call i32 @llvm.umin.i32(i32 %a, i32 %b)
  %umx = call i32 @llvm.umax.i32(i32 %a, i32 %b)
  %ab = call i32 @llvm.abs.i32(i32 %a, i1 false)
  %t0 = xor i32 %mn, %mx
  %t1 = add i32 %t0, %umn
  %t2 = xor i32 %t1, %umx
  %t3 = add i32 %t2, %ab
  ret i32 %t3
}

define i64 @masked_minmax_abs_and_load2_ord(ptr noundef %p, i64 noundef %x, i64 noundef %y) noinline {
entry:
  %p1 = getelementptr inbounds i64, ptr %p, i64 1
  %v0 = load i64, ptr %p, align 8
  %v1 = load i64, ptr %p1, align 8
  %c0 = icmp slt i64 %v0, %v1
  br i1 %c0, label %lo, label %hi
lo:
  %sm = call i64 @llvm.smin.i64(i64 %x, i64 %y)
  %ab = call i64 @llvm.abs.i64(i64 %sm, i1 false)
  %r0 = xor i64 %ab, %v0
  ret i64 %r0
hi:
  %um = call i64 @llvm.umax.i64(i64 %x, i64 %y)
  %ab2 = call i64 @llvm.abs.i64(i64 %y, i1 false)
  %r1 = add i64 %um, %ab2
  %r2 = xor i64 %r1, %v1
  ret i64 %r2
}
"#;
        for seed in [0u64, 1, 42] {
            let plain = parse(&context, ir);
            let mut obf = parse(&context, ir);
            super::super::util::set_native_test_target(&plain);
            super::super::util::set_native_test_target(&obf);
            let mut forced = HashSet::new();
            forced.insert(
                obf.get_function("masked_minmax_abs_i32")
                    .unwrap()
                    .as_value_ref(),
            );
            forced.insert(
                obf.get_function("masked_minmax_abs_and_load2_ord")
                    .unwrap()
                    .as_value_ref(),
            );
            let mut rng = StdRng::seed_from_u64(seed);
            let stats = transform_with_budget_and_forced(
                &mut obf, &mut rng, None, true, true, true, true, true, true, false, 4, &forced,
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 2, "seed={seed}");
            obf.verify().unwrap();
            let text = obf.print_to_string().to_string();
            // Zero-plaintext masked smin/smax/umin/umax/abs must use split-share
            // borrow-MBA + branchless selection, NOT fall through to plain calls.
            assert!(
                !text.contains("call i32 @llvm.smin.i32")
                    && !text.contains("call i32 @llvm.smax.i32")
                    && !text.contains("call i32 @llvm.umin.i32")
                    && !text.contains("call i32 @llvm.umax.i32")
                    && !text.contains("call i32 @llvm.abs.i32")
                    && !text.contains("call i64 @llvm.smin.i64")
                    && !text.contains("call i64 @llvm.umax.i64")
                    && !text.contains("call i64 @llvm.abs.i64"),
                "expected zero-plaintext masked smin/smax/umin/umax/abs (seed={seed}):\n{text}"
            );
            assert!(
                text.contains("vm.mmm.") && text.contains("vm.mabs."),
                "missing masked minmax/abs markers (seed={seed})"
            );

            let pe = plain
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let oe = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            type Fn32 = unsafe extern "C" fn(i32, i32) -> i32;
            type Fn64 = unsafe extern "C" fn(*const i64, i64, i64) -> i64;
            let p32 = unsafe { pe.get_function::<Fn32>("masked_minmax_abs_i32").unwrap() };
            let o32 = unsafe { oe.get_function::<Fn32>("masked_minmax_abs_i32").unwrap() };
            let p64 = unsafe {
                pe.get_function::<Fn64>("masked_minmax_abs_and_load2_ord")
                    .unwrap()
            };
            let o64 = unsafe {
                oe.get_function::<Fn64>("masked_minmax_abs_and_load2_ord")
                    .unwrap()
            };

            let vals32 = [
                0i32,
                1,
                -1,
                42,
                -42,
                i32::MAX,
                i32::MIN + 1,
                i32::MIN,
                0x7fff_0000,
                -0x1234_5678,
            ];
            for &a in &vals32 {
                for &b in &vals32 {
                    unsafe {
                        assert_eq!(o32.call(a, b), p32.call(a, b), "seed={seed} i32 ({a}, {b})");
                    }
                }
            }
            let pairs = [
                [-100i64, 50],
                [50, -100],
                [0, 0],
                [i64::MIN, i64::MAX],
                [i64::MAX, i64::MIN],
            ];
            let vals64 = [
                0i64,
                1,
                -1,
                -999_999_999_999,
                i64::MAX,
                i64::MIN + 1,
                i64::MIN,
            ];
            for pair in &pairs {
                for &x in &vals64 {
                    for &y in &vals64 {
                        unsafe {
                            assert_eq!(
                                o64.call(pair.as_ptr(), x, y),
                                p64.call(pair.as_ptr(), x, y),
                                "seed={seed} i64 ({pair:?}, {x}, {y})"
                            );
                        }
                    }
                }
            }
        }

        // Cross-target ELF/Mach-O/MSVC COFF lowering sanity
        use inkwell::targets::{
            CodeModel, FileType, InitializationConfig, RelocMode, Target, TargetTriple,
        };
        Target::initialize_all(&InitializationConfig::default());
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&context, ir);
            m.set_triple(&TargetTriple::create(triple));
            let target = Target::from_triple(&TargetTriple::create(triple)).unwrap();
            let tm = target
                .create_target_machine(
                    &TargetTriple::create(triple),
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let mut forced = HashSet::new();
            forced.insert(
                m.get_function("masked_minmax_abs_i32")
                    .unwrap()
                    .as_value_ref(),
            );
            forced.insert(
                m.get_function("masked_minmax_abs_and_load2_ord")
                    .unwrap()
                    .as_value_ref(),
            );
            let mut rng = StdRng::seed_from_u64(42);
            let st = transform_with_budget_and_forced(
                &mut m, &mut rng, None, true, true, true, true, true, true, false, 4, &forced, None,
            )
            .unwrap();
            assert_eq!(st.functions, 2, "triple={triple}");
            m.verify().unwrap();
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "empty object for {triple}");
        }
    }

    #[test]
    fn tier80_standalone_branch_dualcheck_preserves_multiuse_cond_semantics() {
        let context = Context::create();
        // Condition `%c` is used by TWO branches (preventing SuperBranch fusion),
        // exercising standalone `Kind::Branch` dual-check + CurTagVal coupling.
        let ir = r#"
define i64 @multiuse_cond_branch(i64 noundef %a, i64 noundef %b) noinline {
entry:
  %c = icmp ult i64 %a, %b
  %x = xor i64 %a, %b
  br i1 %c, label %left, label %right
left:
  %y = add i64 %x, 17
  br i1 %c, label %l1, label %l2
l1:
  %r1 = mul i64 %y, 3
  ret i64 %r1
l2:
  %r2 = xor i64 %y, 99
  ret i64 %r2
right:
  %z = sub i64 %x, 5
  br i1 %c, label %r_a, label %r_b
r_a:
  %ra = add i64 %z, 77
  ret i64 %ra
r_b:
  %rb = mul i64 %z, 5
  ret i64 %rb
}
"#;
        for seed in [0u64, 1, 42] {
            let plain = parse(&context, ir);
            let mut obf = parse(&context, ir);
            super::super::util::set_native_test_target(&plain);
            super::super::util::set_native_test_target(&obf);
            let mut forced = HashSet::new();
            forced.insert(
                obf.get_function("multiuse_cond_branch")
                    .unwrap()
                    .as_value_ref(),
            );
            let mut rng = StdRng::seed_from_u64(seed);
            let st = transform_with_budget_and_forced(
                &mut obf, &mut rng, None, true, true, true, true, true, true, false, 4, &forced,
                None,
            )
            .unwrap();
            assert_eq!(st.functions, 1, "seed={seed}");
            obf.verify().unwrap();
            let text = obf.print_to_string().to_string();
            assert!(
                text.contains("vm.br.c2")
                    && text.contains("vm.br.next")
                    && text.contains("vm.th.pc.nl")
                    && text.contains("vm.th.op.nl"),
                "expected standalone Kind::Branch dual-check + Tier 82 nonlinear dispatch markers (seed={seed}):\n{text}"
            );
            let pe = plain
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let oe = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            type Fn64 = unsafe extern "C" fn(u64, u64) -> u64;
            let pf = unsafe { pe.get_function::<Fn64>("multiuse_cond_branch").unwrap() };
            let of = unsafe { oe.get_function::<Fn64>("multiuse_cond_branch").unwrap() };
            for &(a, b) in &[
                (0u64, 0u64),
                (0, 1),
                (1, 0),
                (42, 42),
                (100, 99),
                (99, 100),
                (u64::MAX, 0),
                (0, u64::MAX),
                (1 << 63, (1 << 63) - 1),
            ] {
                unsafe {
                    assert_eq!(of.call(a, b), pf.call(a, b), "seed={seed} ({a}, {b})");
                }
            }
        }
    }

    #[test]
    fn tier84_masked_select_barrel_shifts_sat_and_ctpop_preserve_exact_semantics() {
        let context = Context::create();
        let ir = r#"
declare i32 @llvm.fshl.i32(i32, i32, i32)
declare i32 @llvm.fshr.i32(i32, i32, i32)
declare i32 @llvm.uadd.sat.i32(i32, i32)
declare i32 @llvm.usub.sat.i32(i32, i32)
declare i32 @llvm.sadd.sat.i32(i32, i32)
declare i32 @llvm.ssub.sat.i32(i32, i32)
declare i32 @llvm.ctpop.i32(i32)

define i32 @masked_ops_kernel(i32 noundef %a, i32 noundef %b, i32 noundef %amt_raw) noinline {
entry:
  %amt = and i32 %amt_raw, 31
  %s1 = shl i32 %a, %amt
  %s2 = lshr i32 %b, %amt
  %s3 = ashr i32 %a, %amt
  %rot = call i32 @llvm.fshl.i32(i32 %a, i32 %a, i32 %amt_raw)
  %fl = call i32 @llvm.fshl.i32(i32 %a, i32 %b, i32 %amt_raw)
  %fr = call i32 @llvm.fshr.i32(i32 %a, i32 %b, i32 %amt_raw)
  %ua = call i32 @llvm.uadd.sat.i32(i32 %a, i32 %b)
  %us = call i32 @llvm.usub.sat.i32(i32 %a, i32 %b)
  %sa = call i32 @llvm.sadd.sat.i32(i32 %a, i32 %b)
  %ss = call i32 @llvm.ssub.sat.i32(i32 %a, i32 %b)
  %pc = call i32 @llvm.ctpop.i32(i32 %a)
  %c = icmp ult i32 %a, %b
  %sel = select i1 %c, i32 %ua, i32 %sa
  %m0 = xor i32 %s1, %s2
  %m1 = xor i32 %m0, %s3
  %m2 = xor i32 %m1, %rot
  %m3 = xor i32 %m2, %fl
  %m4 = xor i32 %m3, %fr
  %m5 = add i32 %m4, %us
  %m6 = xor i32 %m5, %ss
  %m7 = add i32 %m6, %pc
  %out = xor i32 %m7, %sel
  ret i32 %out
}
"#;
        for seed in [0u64, 1, 42] {
            let plain = parse(&context, ir);
            let mut obf = parse(&context, ir);
            super::super::util::set_native_test_target(&plain);
            super::super::util::set_native_test_target(&obf);
            let mut forced = HashSet::new();
            forced.insert(
                obf.get_function("masked_ops_kernel")
                    .unwrap()
                    .as_value_ref(),
            );
            let mut rng = StdRng::seed_from_u64(seed);
            let stats = transform_with_budget_and_forced(
                &mut obf, &mut rng, None, true, true, true, true, true, true, false, 4, &forced,
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 1, "seed={seed}");
            obf.verify().unwrap();
            let text = obf.print_to_string().to_string();
            assert!(
                text.contains("vm.bsh.bar")
                    && text.contains("vm.brsh.bar")
                    && text.contains("vm.bfsh.bar")
                    && text.contains("vm.bsel.sbar")
                    && text.contains("vm.mctp.ba")
                    && text.contains("vm.msat.")
                    && text.contains("vm.mssat."),
                "expected Tier 84 zero-plaintext masked barrel shifts, select, ctpop, and sat markers (seed={seed}):\n{text}"
            );
            let pe = plain
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let oe = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            type Fn32 = unsafe extern "C" fn(u32, u32, u32) -> u32;
            let pf = unsafe { pe.get_function::<Fn32>("masked_ops_kernel").unwrap() };
            let of = unsafe { oe.get_function::<Fn32>("masked_ops_kernel").unwrap() };
            for &(a, b, amt) in &[
                (0u32, 0u32, 0u32),
                (0, 1, 1),
                (1, 0, 31),
                (u32::MAX, 1, 5),
                (0x7fff_ffff, 1, 17),
                (0x8000_0000, u32::MAX, 32),
                (0xdead_beef, 0xcafe_babe, 13),
                (0x1234_5678, 0x9abc_def0, 63),
                (0x8000_0000, 0x8000_0000, 7),
                (0x7fff_ffff, 0x8000_0000, 24),
            ] {
                unsafe {
                    assert_eq!(
                        of.call(a, b, amt),
                        pf.call(a, b, amt),
                        "seed={seed} ({a:#x}, {b:#x}, {amt})"
                    );
                }
            }
        }
    }

    #[test]
    fn tier90_polymorphic_vm_geometry_rsa_layout_and_4target_coff_elf_macho() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let ir = r#"
            define i64 @poly_vm_gate(i64 noundef %x, i64 noundef %y) noinline {
            entry:
              %mix = xor i64 %x, 51966
              %sum = add i64 %mix, %y
              %eq = icmp eq i64 %x, 3735928559
              br i1 %eq, label %hit, label %miss
            hit:
              %h1 = mul i64 %sum, 2654435761
              %h2 = xor i64 %h1, 2246822519
              ret i64 %h2
            miss:
              %m1 = sub i64 %sum, %x
              %m2 = xor i64 %m1, 3266489917
              ret i64 %m2
            }
        "#;
        let context = Context::create();
        let mut strides = std::collections::HashSet::new();
        let mut pf_lens = std::collections::HashSet::new();
        for seed in [0u64, 1, 7, 42] {
            let plain = parse(&context, ir);
            let mut obf = parse(&context, ir);
            super::super::util::set_native_test_target(&plain);
            super::super::util::set_native_test_target(&obf);
            let stats = transform_with_budget_and_forced(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                true,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            obf.verify().unwrap();
            let text = obf.print_to_string().to_string();
            // Never emit legacy [16 x i32] bytecode stride or [33 x i64] PF table or adjacent splita/splitb.
            assert!(
                !text.contains("[16 x i32]"),
                "seed={seed} emitted legacy 16-word stride"
            );
            assert!(
                !text.contains("[33 x i64]"),
                "seed={seed} emitted legacy 33-word PF table"
            );
            assert!(text.contains(".lyra.vm.split") && !text.contains(".lyra.vm.splita"));
            // Target J: SoA split bytecode banks emit heterogeneous narrow
            // bank row widths (`[3|4|5|6 x i32]`) across `.lyra.vm.bytecode`
            // and `.lyra.vm.bc.b1..b3`, never a monolithic fixed AoS stride.
            assert!(
                text.contains(".lyra.vm.bc.b1") && text.contains(".lyra.vm.bc.b2"),
                "seed={seed} missing split SoA bytecode banks"
            );
            if let Some(bc_line) = text.lines().find(|l| l.contains(".lyra.vm.bytecode =")) {
                for w in 3usize..=6 {
                    if bc_line.contains(&format!("x [{w} x i32]]")) {
                        strides.insert(w);
                    }
                }
            }
            for n in 34usize..=40 {
                if text.contains(&format!("[{n} x i64]")) {
                    pf_lens.insert(n);
                }
            }
            let pe = plain
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let oe = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            type Fn64 = unsafe extern "C" fn(u64, u64) -> u64;
            let pf = unsafe { pe.get_function::<Fn64>("poly_vm_gate").unwrap() };
            let of = unsafe { oe.get_function::<Fn64>("poly_vm_gate").unwrap() };
            for &(x, y) in &[
                (0xdead_beefu64, 0u64),
                (0xdead_beef, 0x1234_5678_9abc_def0),
                (0xdead_beee, 7),
                (0, 0),
                (u64::MAX, 1),
            ] {
                unsafe {
                    assert_eq!(of.call(x, y), pf.call(x, y), "seed={seed} ({x:#x}, {y:#x})");
                }
            }
            // Verify opaque-symbols cleans lyra.pf.cfg metadata and renames cleanly.
            super::super::opaque_symbols::apply(&context, &mut obf).unwrap();
            obf.verify().unwrap();
            let clean = obf.print_to_string().to_string();
            assert!(!clean.contains("lyra.pf.cfg") && !clean.contains("__lyra_"));
        }
        assert!(
            strides.len() >= 2,
            "expected polymorphic VM strides across seeds: {strides:?}"
        );
        assert!(
            pf_lens.len() >= 2,
            "expected polymorphic PF table sizes across seeds: {pf_lens:?}"
        );

        // Cross-target object lowering across Linux x86-64, macOS ARM64, Windows x64 & ARM64 MSVC.
        super::super::util::init_llvm_test_targets();
        for triple_str in [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&context, ir);
            let triple = TargetTriple::create(triple_str);
            m.set_triple(&triple);
            let target = Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            transform_with_budget_and_forced(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                true,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
                &HashSet::new(),
                None,
            )
            .unwrap();
            super::super::opaque_symbols::apply(&context, &mut m).unwrap();
            m.verify().unwrap();
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "{triple_str}");
        }
    }

    #[test]
    fn tier91_92_silent_integrity_rodata_checksum_and_dynamic_path_vpc() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let ir = r#"
define i64 @t91_loop_and_switch(i64 noundef %a, i64 noundef %b, i64 noundef %cmd) noinline {
entry:
  %h0 = xor i64 %a, 4794697086780616226
  %h1 = mul i64 %h0, -7046029254386353131
  %eq = icmp eq i64 %h1, 5733577826762452501
  br i1 %eq, label %fast, label %loop.pre

fast:
  %f0 = xor i64 %a, %b
  %f1 = add i64 %f0, 9901
  ret i64 %f1

loop.pre:
  br label %loop

loop:
  %i = phi i64 [ 0, %loop.pre ], [ %ni, %loop ]
  %acc = phi i64 [ %b, %loop.pre ], [ %nacc, %loop ]
  %m = mul i64 %acc, 6364136223846793005
  %nacc = xor i64 %m, %a
  %ni = add i64 %i, 1
  %done = icmp eq i64 %ni, 4
  br i1 %done, label %sw, label %loop

sw:
  switch i64 %cmd, label %def [
    i64 0, label %c0
    i64 1, label %c1
    i64 2, label %c2
  ]

c0:
  %r0 = add i64 %nacc, 1125
  ret i64 %r0

c1:
  %r1 = sub i64 %nacc, 1250
  ret i64 %r1

c2:
  %r2 = xor i64 %nacc, 4096
  ret i64 %r2

def:
  ret i64 %nacc
}

define double @t91_fp_silent(double noundef %x, i64 noundef %k) noinline {
entry:
  %s = add i64 %k, 7
  %cond = icmp ugt i64 %s, 10
  br i1 %cond, label %hi, label %lo

hi:
  %a = fadd double %x, 2.5
  ret double %a

lo:
  %b = fsub double %x, 1.25
  ret double %b
}

define void @t91_void_silent(ptr noundef %out, i64 noundef %x) noinline {
entry:
  %v0 = xor i64 %x, 131071
  %v1 = mul i64 %v0, 2654435761
  %v2 = add i64 %v1, 42
  store i64 %v2, ptr %out, align 8
  ret void
}

define ptr @t91_ptr_failclosed(ptr noundef %base, i64 noundef %idx) noinline {
entry:
  %k = and i64 %idx, 7
  %off = shl i64 %k, 3
  %p = getelementptr i8, ptr %base, i64 %off
  ret ptr %p
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&plain);
        util::set_native_test_target(&obf);
        let stats = transform_with_budget_and_forced(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            true,
            false,
            4,
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.functions, 4);
        obf.verify().unwrap();

        // Scalar / fp / void returns must emit Tier 91 silent integrity (ZERO @llvm.trap),
        // Tier 91 .rodata checksum folding, and Tier 92 invocation-dynamic path-entangled VPC.
        for name in ["t91_loop_and_switch", "t91_fp_silent", "t91_void_silent"] {
            let fn_ir = obf
                .get_function(name)
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                !fn_ir.contains("@llvm.trap"),
                "{name} must not emit crash-oracle @llvm.trap under silent integrity:\n{fn_ir}"
            );
            assert!(
                fn_ir.contains("vm.rchk.delta") && fn_ir.contains("vm.rm.salt.chk"),
                "{name} missing Tier 91 .rodata checksum folding:\n{fn_ir}"
            );
            assert!(
                fn_ir.contains("vm.si.v"),
                "{name} missing Tier 91 silent integrity exit:\n{fn_ir}"
            );
            assert!(
                fn_ir.contains("vm.th.path.slot")
                    && fn_ir.contains("vm.vpc.dk")
                    && fn_ir.contains("vm.th.pc.path"),
                "{name} missing Tier 92 invocation-dynamic path-entangled VPC:\n{fn_ir}"
            );
        }
        // Pointer-returning functions stay fail-closed (never fabricate pointers).
        let ptr_ir = obf
            .get_function("t91_ptr_failclosed")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            ptr_ir.contains("@llvm.trap"),
            "pointer-returning VM function must remain fail-closed:\n{ptr_ir}"
        );

        // Exact MCJIT semantic parity across loops, switches, FP, void, and ptr.
        let p_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let o_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let p_sw = unsafe {
            p_eng
                .get_function::<unsafe extern "C" fn(u64, u64, u64) -> u64>("t91_loop_and_switch")
                .unwrap()
        };
        let o_sw = unsafe {
            o_eng
                .get_function::<unsafe extern "C" fn(u64, u64, u64) -> u64>("t91_loop_and_switch")
                .unwrap()
        };
        for a in [0u64, 1, 42, 0xdead_beef_cafe_babe, u64::MAX] {
            for b in [0u64, 17, 0x1234_5678_9abc_def0] {
                for cmd in [0u64, 1, 2, 3, 99] {
                    assert_eq!(unsafe { o_sw.call(a, b, cmd) }, unsafe {
                        p_sw.call(a, b, cmd)
                    });
                }
            }
        }
        let p_fp = unsafe {
            p_eng
                .get_function::<unsafe extern "C" fn(f64, u64) -> f64>("t91_fp_silent")
                .unwrap()
        };
        let o_fp = unsafe {
            o_eng
                .get_function::<unsafe extern "C" fn(f64, u64) -> f64>("t91_fp_silent")
                .unwrap()
        };
        for (x, k) in [(0.0f64, 0u64), (-3.5, 4), (12.25, 10), (1e9, 100)] {
            assert_eq!(
                unsafe { o_fp.call(x, k) }.to_bits(),
                unsafe { p_fp.call(x, k) }.to_bits()
            );
        }
        let p_void = unsafe {
            p_eng
                .get_function::<unsafe extern "C" fn(*mut u64, u64)>("t91_void_silent")
                .unwrap()
        };
        let o_void = unsafe {
            o_eng
                .get_function::<unsafe extern "C" fn(*mut u64, u64)>("t91_void_silent")
                .unwrap()
        };
        for x in [0u64, 1, 0xfeed_face, u64::MAX] {
            let (mut pv, mut ov) = (0u64, 0u64);
            unsafe {
                p_void.call(&mut pv, x);
                o_void.call(&mut ov, x);
            }
            assert_eq!(ov, pv);
        }

        // Cross-target object lowering across Linux x64, macOS ARM64, Windows x64 & ARM64 MSVC.
        super::super::util::init_llvm_test_targets();
        for triple_str in [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&context, ir);
            let triple = TargetTriple::create(triple_str);
            m.set_triple(&triple);
            let target = Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            transform_with_budget_and_forced(
                &mut m,
                &mut StdRng::seed_from_u64(7),
                None,
                true,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
                &HashSet::new(),
                None,
            )
            .unwrap();
            m.verify().unwrap();
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "{triple_str}");
        }
    }

    #[test]
    fn tier93_94_mixed_width_superdag_one_to_many_and_implicit_flow_entry() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let ir = r#"
define i64 @t93_mixed_width_dag(i64 noundef %x, i32 noundef %y, i16 noundef %z) noinline {
entry:
  %t1 = trunc i64 %x to i32
  %m1 = add i32 %t1, %y
  %x1 = xor i32 %m1, 2654435761
  %s1 = sext i16 %z to i32
  %m2 = sub i32 %x1, %s1
  %e1 = zext i32 %m2 to i64
  %h0 = xor i64 %e1, %x
  %h1 = mul i64 %h0, 6364136223846793005
  %t2 = trunc i64 %h1 to i16
  %e2 = sext i16 %t2 to i64
  %out = add i64 %h1, %e2
  ret i64 %out
}

define i64 @t93_repeated_dag_one_to_many(ptr noundef %slot, i64 noundef %a, i64 noundef %b, i64 noundef %c) noinline {
entry:
  %l0 = add i64 %a, %b
  %l1 = xor i64 %l0, %c
  %l2 = add i64 %l1, %a
  store i64 %l2, ptr %slot, align 8
  %ld = load i64, ptr %slot, align 8
  %r0 = add i64 %ld, %c
  %r1 = xor i64 %r0, %b
  %r2 = add i64 %r1, %ld
  store i64 %r2, ptr %slot, align 8
  %out = load i64, ptr %slot, align 8
  ret i64 %out
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&plain);
        util::set_native_test_target(&obf);
        let stats = transform_with_budget_and_forced(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            true,
            false,
            4,
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.functions, 2);
        assert!(
            stats.diversified_variants >= 1,
            "expected Tier 93 one-to-many polymorphic SuperDag variant split, got {}",
            stats.diversified_variants
        );
        obf.verify().unwrap();

        let mix_ir = obf
            .get_function("t93_mixed_width_dag")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            mix_ir.contains("vm.mtrunc.bar")
                && mix_ir.contains("vm.mzext.bar")
                && mix_ir.contains("vm.msext.bar"),
            "expected Tier 93 mixed-width masked re-masking across trunc/zext/sext:\n{mix_ir}"
        );
        assert!(
            mix_ir.contains("vm.if.nib") && mix_ir.contains("vm.if.phi"),
            "expected Tier 94 cold-entry implicit-flow nibble propagation:\n{mix_ir}"
        );
        assert!(
            !mix_ir.contains("@llvm.trap"),
            "silent integrity must stay trap-free:\n{mix_ir}"
        );

        let p_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let o_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let pm = unsafe {
            p_eng
                .get_function::<unsafe extern "C" fn(u64, u32, i16) -> u64>("t93_mixed_width_dag")
                .unwrap()
        };
        let om = unsafe {
            o_eng
                .get_function::<unsafe extern "C" fn(u64, u32, i16) -> u64>("t93_mixed_width_dag")
                .unwrap()
        };
        for x in [0u64, 1, 0x0f, 0x15, 0xdead_beef_cafe_bab7, u64::MAX] {
            for y in [0u32, 42, 0x8000_0001, u32::MAX] {
                for z in [0i16, -1, i16::MIN, i16::MAX, 1234] {
                    assert_eq!(
                        unsafe { om.call(x, y, z) },
                        unsafe { pm.call(x, y, z) },
                        "mixed-width mismatch x={x:#x} y={y:#x} z={z}"
                    );
                }
            }
        }
        let pr = unsafe {
            p_eng
                .get_function::<unsafe extern "C" fn(*mut u64, u64, u64, u64) -> u64>(
                    "t93_repeated_dag_one_to_many",
                )
                .unwrap()
        };
        let or = unsafe {
            o_eng
                .get_function::<unsafe extern "C" fn(*mut u64, u64, u64, u64) -> u64>(
                    "t93_repeated_dag_one_to_many",
                )
                .unwrap()
        };
        for (a, b, c) in [
            (0u64, 0u64, 0u64),
            (1, 2, 10),
            (1, 2, 11),
            (0xdead_beef, 0xcafe_babe, 99),
            (u64::MAX, 7, 3),
        ] {
            let (mut ps, mut os) = (0u64, 0u64);
            assert_eq!(unsafe { or.call(&mut os, a, b, c) }, unsafe {
                pr.call(&mut ps, a, b, c)
            });
            assert_eq!(os, ps);
        }

        // Cross-target ELF / Mach-O / Windows x64 & ARM64 MSVC COFF lowering.
        super::super::util::init_llvm_test_targets();
        for triple_str in [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&context, ir);
            let triple = TargetTriple::create(triple_str);
            m.set_triple(&triple);
            let target = Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            transform_with_budget_and_forced(
                &mut m,
                &mut StdRng::seed_from_u64(13),
                None,
                true,
                true,
                true,
                true,
                true,
                true,
                false,
                4,
                &HashSet::new(),
                None,
            )
            .unwrap();
            m.verify().unwrap();
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "{triple_str}");
        }
    }

    #[test]
    fn switch_i64_with_zero_and_neg_one_does_not_overflow_dense_span() {
        // Regression for rust-analyzer `syntax` crate: `switch i64` containing
        // both `0` and `-1` (`UINT64_MAX`) must not wrap `MaxV - MinV + 1` to 0.
        let ir = r#"
target triple = "aarch64-unknown-linux-gnu"
target datalayout = "e-m:e-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128"

define i64 @switch_wrap(i64 noundef %x) {
entry:
  %tag = xor i64 %x, 3
  switch i64 %tag, label %def [
    i64 0, label %c0
    i64 4, label %c4
    i64 -1, label %cn1
  ]
c0:
  %r0 = add i64 %x, 11
  ret i64 %r0
c4:
  %r4 = add i64 %x, 22
  ret i64 %r4
cn1:
  %rn = add i64 %x, 33
  ret i64 %rn
def:
  %rd = add i64 %x, 44
  ret i64 %rd
}
"#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let st = transform_with_budget_forced_and_outline(
            &mut module,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            false,
            true,
            false,
            4,
            &HashSet::new(),
            None,
        )
        .expect("virtualize switch with 0 and -1 without wraparound crash");
        assert_eq!(st.functions, 1);
        assert!(module.print_to_string().to_string().contains("\"lyra.vm\""));
    }

    #[test]
    fn tier98_vm_outline_loops_virtualizes_cold_outer_policy_while_keeping_hot_inner_loop_native() {
        let ir = r#"
            define i64 @mixed_policy_and_loop(i64 noundef %auth, ptr noundef %buf, i64 noundef %n) nounwind {
            entry:
              %gate = xor i64 %auth, 5871781006564002453
              %ok = icmp eq i64 %gate, 305419896
              br i1 %ok, label %loop.pre, label %deny
            loop.pre:
              %has = icmp sgt i64 %n, 0
              br i1 %has, label %loop.body, label %exit
            loop.body:
              %i = phi i64 [ 0, %loop.pre ], [ %ni, %loop.body ]
              %acc = phi i64 [ 11400714819323198485, %loop.pre ], [ %nacc, %loop.body ]
              %p = getelementptr inbounds i8, ptr %buf, i64 %i
              %b = load i8, ptr %p, align 1
              %bz = zext i8 %b to i64
              %m = mul i64 %acc, 1099511628211
              %nacc = xor i64 %m, %bz
              %ni = add nuw nsw i64 %i, 1
              %cont = icmp slt i64 %ni, %n
              br i1 %cont, label %loop.body, label %exit
            exit:
              %fin = phi i64 [ 11400714819323198485, %loop.pre ], [ %nacc, %loop.body ]
              %res = xor i64 %fin, %auth
              ret i64 %res
            deny:
              %d = add i64 %auth, 7
              ret i64 %d
            }
        "#;
        let context = Context::create();

        // 1. Without --vm-outline-loops, --vm-skip-loops skips the whole function.
        let mut m_skip = parse(&context, ir);
        util::set_native_test_target(&m_skip);
        let st_skip = transform_with_budget_forced_and_outline(
            &mut m_skip,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            true,
            true,
            false,
            4,
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(st_skip.functions, 0);
        assert_eq!(st_skip.outlined_hot_loops, 0);

        // 2. With --vm-outline-loops + --vm-skip-loops, the hot O(N) inner loop
        //    is outlined into a native noinline lyra.no_vm helper while the cold
        //    outer auth/policy logic is virtualized into the hardened threaded VM!
        let mut m_out = parse(&context, ir);
        util::set_native_test_target(&m_out);
        let st_out = transform_with_budget_forced_and_outline(
            &mut m_out,
            &mut StdRng::seed_from_u64(42),
            None,
            true,
            true,
            true,
            true,
            true,
            true,
            true,
            true,
            4,
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(st_out.outlined_hot_loops, 1);
        assert_eq!(st_out.functions, 1);
        let main_fn = m_out.get_function("mixed_policy_and_loop").unwrap();
        assert!(main_fn
            .get_string_attribute(AttributeLoc::Function, "lyra.vm")
            .is_some());
        let helper = m_out
            .get_functions()
            .find(|f| {
                f.get_string_attribute(AttributeLoc::Function, "lyra.hot_loop_outline")
                    .is_some()
            })
            .expect("missing outlined native hot-loop helper");
        assert!(helper
            .get_string_attribute(AttributeLoc::Function, "lyra.no_vm")
            .is_some());
        assert!(helper
            .get_string_attribute(AttributeLoc::Function, "lyra.vm")
            .is_none());
        m_out.verify().unwrap();

        let engine = m_out
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let f = unsafe {
            engine
                .get_function::<unsafe extern "C" fn(u64, *const u8, i64) -> u64>(
                    "mixed_policy_and_loop",
                )
                .unwrap()
        };
        let buf: Vec<u8> = (0..4096usize)
            .map(|i| ((i * 37 + 13) & 0xff) as u8)
            .collect();
        let valid_auth = 5871781006564002453u64 ^ 305419896u64;
        for &(auth, n) in &[
            (valid_auth, 0i64),
            (valid_auth, 1),
            (valid_auth, 17),
            (valid_auth, 4096),
            (valid_auth ^ 1, 4096),
            (0u64, 100),
        ] {
            let expected = if (auth ^ 5871781006564002453u64) == 305419896u64 {
                let mut acc = 11400714819323198485u64;
                for &b in &buf[..(n.max(0) as usize)] {
                    acc = acc.wrapping_mul(1099511628211u64) ^ u64::from(b);
                }
                acc ^ auth
            } else {
                auth.wrapping_add(7)
            };
            assert_eq!(
                unsafe { f.call(auth, buf.as_ptr(), n) },
                expected,
                "auth={auth:#x} n={n}"
            );
        }
    }

    #[test]
    fn upgrade1_shared_vm_engine_merges_cluster_with_vcall_vret_and_deletes_internal_callees() {
        let context = Context::create();
        let ir = r#"
define internal i64 @inner_mix(i64 noundef %x, i64 noundef %y) noinline {
entry:
  %t0 = mul i64 %x, 2654435761
  %t1 = xor i64 %t0, %y
  %t2 = lshr i64 %t1, 7
  %t3 = add i64 %t1, %t2
  %t4 = xor i64 %t3, 3735928559
  ret i64 %t4
}

define internal i64 @mid_gate(i64 noundef %a, i64 noundef %b) noinline {
entry:
  %m0 = call i64 @inner_mix(i64 %a, i64 %b)
  %cmp = icmp ugt i64 %a, %b
  br i1 %cmp, label %hi, label %lo
hi:
  %m1 = call i64 @inner_mix(i64 %m0, i64 %a)
  %r1 = add i64 %m1, %b
  ret i64 %r1
lo:
  %m2 = call i64 @inner_mix(i64 %m0, i64 %b)
  %r2 = xor i64 %m2, %a
  ret i64 %r2
}

define i64 @entry_alpha(i64 noundef %x, i64 noundef %y) {
entry:
  %g0 = call i64 @mid_gate(i64 %x, i64 %y)
  %g1 = call i64 @inner_mix(i64 %g0, i64 %x)
  %res = add i64 %g0, %g1
  ret i64 %res
}

define i64 @entry_beta(i64 noundef %x, i64 noundef %y) {
entry:
  %g0 = call i64 @mid_gate(i64 %y, i64 %x)
  %res = xor i64 %g0, 918273645
  ret i64 %res
}
"#;
        let orig = parse(&context, ir);
        util::set_native_test_target(&orig);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let mut rng = StdRng::seed_from_u64(42);
        let stats = transform_with_config(
            &mut obf,
            &mut rng,
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: true,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: false,
                max_functions: 16,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();

        assert_eq!(
            stats.shared_engines, 1,
            "expected 1 shared engine: {stats:?}"
        );
        assert_eq!(
            stats.shared_engine_functions, 4,
            "expected all 4 fns in shared engine: {stats:?}"
        );
        assert!(
            stats.vcall_sites >= 5,
            "expected VM->VM VCall sites: {stats:?}"
        );
        assert_eq!(
            stats.deleted_internal_vm_callees, 2,
            "expected both internal VM callees deleted: {stats:?}"
        );
        assert!(
            obf.get_function("inner_mix").is_none(),
            "inner_mix must be erased"
        );
        assert!(
            obf.get_function("mid_gate").is_none(),
            "mid_gate must be erased"
        );
        let engines: Vec<_> = obf
            .get_functions()
            .filter(|f| {
                f.get_string_attribute(AttributeLoc::Function, "lyra.vm.shared_engine")
                    .is_some()
            })
            .collect();
        assert_eq!(engines.len(), 1, "expected exactly ONE shared VM engine");
        assert!(
            obf.get_function("entry_alpha")
                .unwrap()
                .get_string_attribute(AttributeLoc::Function, "lyra.vm.entry_stub")
                .is_some(),
            "entry_alpha must be a thin entry stub"
        );
        assert!(
            !obf.print_to_string().to_string().contains("@llvm.trap"),
            "zero trap landmarks allowed in shared VM engine"
        );

        // MCJIT exact bit-for-bit oracle parity across multi-level VCall/VRet.
        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let oa = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("entry_alpha")
                .unwrap()
        };
        let pa = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("entry_alpha")
                .unwrap()
        };
        let ob = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("entry_beta")
                .unwrap()
        };
        let pb = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("entry_beta")
                .unwrap()
        };
        for &(x, y) in &[
            (0u64, 0u64),
            (1, 2),
            (999, 42),
            (0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210),
            (u64::MAX, 1),
            (7, u64::MAX),
        ] {
            assert_eq!(
                unsafe { oa.call(x, y) },
                unsafe { pa.call(x, y) },
                "alpha({x},{y})"
            );
            assert_eq!(
                unsafe { ob.call(x, y) },
                unsafe { pb.call(x, y) },
                "beta({x},{y})"
            );
        }

        // 5-target native object lowering (ELF x64/ARM64, Mach-O ARM64, COFF x64/ARM64).
        super::super::util::init_llvm_test_targets();
        for triple_str in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&context, ir);
            let triple = inkwell::targets::TargetTriple::create(triple_str);
            m.set_triple(&triple);
            let target = inkwell::targets::Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    inkwell::targets::RelocMode::PIC,
                    inkwell::targets::CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let s = transform_with_config(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: true,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: false,
                    max_functions: 16,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(s.shared_engines, 1, "triple={triple_str}");
            let obj = tm
                .write_to_memory_buffer(&m, inkwell::targets::FileType::Object)
                .unwrap_or_else(|e| panic!("lowering failed on {triple_str}: {e}"));
            assert!(!obj.as_slice().is_empty(), "empty obj on {triple_str}");
        }
    }

    #[test]
    fn upgrade2_caller_entangled_ctxkey_corrupts_out_of_context_silently_without_traps() {
        let context = Context::create();
        let ir = r#"
define internal i64 @secret_gate_a(i64 noundef %x, i64 noundef %y) noinline {
entry:
  %t0 = mul i64 %x, 11400714819323198485
  %t1 = xor i64 %t0, %y
  %t2 = add i64 %t1, 1337
  %c = icmp ugt i64 %x, %y
  %r = select i1 %c, i64 %t2, i64 %t1
  ret i64 %r
}

define internal i64 @secret_gate_b(i64 noundef %x, i64 noundef %y) noinline {
entry:
  %t0 = xor i64 %x, 559038737
  %t1 = mul i64 %t0, 2654435761
  %t2 = sub i64 %t1, %y
  %t3 = xor i64 %t2, 991122
  ret i64 %t3
}

; External caller excluded from VM so secret_gate_a & secret_gate_b become
; local shared-engine entry stubs entangled with @authorized_driver's CtxKey.
define i64 @authorized_driver(i64 noundef %a, i64 noundef %b) "lyra.no_vm" {
entry:
  %r0 = call i64 @secret_gate_a(i64 %a, i64 %b)
  %r1 = call i64 @secret_gate_b(i64 %r0, i64 %a)
  %out = xor i64 %r0, %r1
  ret i64 %out
}
"#;
        let orig = parse(&context, ir);
        util::set_native_test_target(&orig);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(77),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: true,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: false,
                max_functions: 16,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();

        assert_eq!(stats.shared_engines, 1, "stats={stats:?}");
        assert!(
            stats.ctx_entangled_functions >= 2 && stats.ctx_entangled_calls >= 2,
            "expected local VM entry stubs to be CtxKey-entangled: {stats:?}"
        );
        let gate_a = obf.get_function("secret_gate_a").unwrap();
        assert_eq!(
            gate_a.count_params(),
            3,
            "secret_gate_a must carry hidden trailing i64 %lyra.ctx_key"
        );
        assert!(
            !obf.print_to_string().to_string().contains("@llvm.trap"),
            "zero trap landmarks permitted in CtxKey entanglement"
        );

        // Authorized caller path produces bit-exact oracle results.
        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let od = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("authorized_driver")
                .unwrap()
        };
        let pd = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("authorized_driver")
                .unwrap()
        };
        for &(a, b) in &[(0u64, 0u64), (10, 20), (100, 3), (0xdead_beef, 0xcafe_babe)] {
            assert_eq!(unsafe { od.call(a, b) }, unsafe { pd.call(a, b) });
        }

        // Direct out-of-context invocation with forged CtxKey corrupts silently (no crash!).
        // Promote secret_gate_a to external linkage in a separate module to call it directly.
        let forged_mod = parse(&context, &obf.print_to_string().to_string());
        forged_mod
            .get_function("secret_gate_a")
            .unwrap()
            .set_linkage(inkwell::module::Linkage::External);
        let ee_forged = forged_mod
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let direct_a = unsafe {
            ee_forged
                .get_function::<unsafe extern "C" fn(u64, u64, u64) -> u64>("secret_gate_a")
                .unwrap()
        };
        let plain_a_mod = parse(&context, ir);
        util::set_native_test_target(&plain_a_mod);
        plain_a_mod
            .get_function("secret_gate_a")
            .unwrap()
            .set_linkage(inkwell::module::Linkage::External);
        let ee_plain_a = plain_a_mod
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let plain_a = unsafe {
            ee_plain_a
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("secret_gate_a")
                .unwrap()
        };
        let mut corrupted_count = 0usize;
        for &(a, b, bad_key) in &[
            (10u64, 20u64, 0u64),
            (100, 3, 1),
            (0xdead_beef, 0xcafe_babe, 0x1111_2222_3333_4444),
        ] {
            let expected = unsafe { plain_a.call(a, b) };
            let got = unsafe { direct_a.call(a, b, bad_key) };
            if got != expected {
                corrupted_count += 1;
            }
        }
        assert_eq!(
            corrupted_count, 3,
            "all out-of-context calls with wrong CtxKey must silently produce corrupted results"
        );
    }

    #[test]
    fn upgrade3_orchestrator_inlines_callees_outlines_native_islands_and_virtualizes_wide_flat_aggregates(
    ) {
        let context = Context::create();
        let ir = r#"
; Wide 10-field flat struct (e.g. Rust Option/Result/config struct >4 fields)
%WideCfg = type { i64, i64, i32, i32, i32, i32, i16, i16, i8, i8 }

define internal i64 @small_score_helper(i64 noundef %a, i64 noundef %b) {
entry:
  %t0 = mul i64 %a, 2654435761
  %t1 = xor i64 %t0, %b
  %t2 = add i64 %t1, 777
  ret i64 %t2
}

; External unsupported native sink (takes a wide 256-bit <4 x i64> vector,
; which is outside VM's small-vector subset and forces native-island outlining).
define i64 @ext_wide_vec_sink(<4 x i64> %v) noinline "lyra.no_vm" {
entry:
  %e0 = extractelement <4 x i64> %v, i32 0
  %e1 = extractelement <4 x i64> %v, i32 1
  %e2 = extractelement <4 x i64> %v, i32 2
  %e3 = extractelement <4 x i64> %v, i32 3
  %s0 = add i64 %e0, %e1
  %s1 = xor i64 %e2, %e3
  %out = add i64 %s0, %s1
  ret i64 %out
}

define i64 @orchestrator_with_island(%WideCfg %cfg, i64 noundef %tag) {
entry:
  %f0 = extractvalue %WideCfg %cfg, 0
  %f1 = extractvalue %WideCfg %cfg, 1
  %f2 = extractvalue %WideCfg %cfg, 2
  %f5 = extractvalue %WideCfg %cfg, 5
  %f9 = extractvalue %WideCfg %cfg, 9
  %z2 = zext i32 %f2 to i64
  %z5 = zext i32 %f5 to i64
  %z9 = zext i8 %f9 to i64
  %sc = call i64 @small_score_helper(i64 %f0, i64 %f1)
  %mix = add i64 %sc, %z2
  %mix2 = xor i64 %mix, %z5
  %need_island = icmp ugt i64 %tag, 10
  br i1 %need_island, label %island, label %fast
island:
  %v0 = insertelement <4 x i64> zeroinitializer, i64 %mix2, i32 0
  %v1 = insertelement <4 x i64> %v0, i64 %tag, i32 1
  %v2 = insertelement <4 x i64> %v1, i64 %z9, i32 2
  %v3 = insertelement <4 x i64> %v2, i64 42, i32 3
  %sink = call i64 @ext_wide_vec_sink(<4 x i64> %v3)
  br label %done
fast:
  %fval = xor i64 %mix2, %z9
  br label %done
done:
  %res = phi i64 [ %sink, %island ], [ %fval, %fast ]
  %fin = add i64 %res, %tag
  ret i64 %fin
}

; Test direct wrapper taking pointer to %WideCfg for easy C-ABI MCJIT testing.
define i64 @call_orch(ptr noundef %cfg_ptr, i64 noundef %tag) "lyra.no_vm" {
entry:
  %cfg = load %WideCfg, ptr %cfg_ptr, align 8
  %r = call i64 @orchestrator_with_island(%WideCfg %cfg, i64 %tag)
  ret i64 %r
}
"#;
        let orig = parse(&context, ir);
        util::set_native_test_target(&orig);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);

        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: false,
                inline_callees: true,
                outline_islands: true,
                stack_bytecode: false,
                max_functions: 4,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();

        assert!(
            stats.outlined_native_islands >= 1,
            "expected native island outlined: {stats:?}"
        );
        assert!(
            stats.inlined_vm_callees >= 1,
            "expected small_score_helper inlined into VM orchestrator: {stats:?}"
        );
        assert!(
            obf.get_function("orchestrator_with_island")
                .unwrap()
                .get_string_attribute(AttributeLoc::Function, "lyra.vm")
                .is_some(),
            "orchestrator with 10-field flat struct & native island must virtualize!"
        );
        assert!(
            obf.get_functions().any(|f| {
                f.get_string_attribute(AttributeLoc::Function, "lyra.vm.native_island")
                    .is_some()
                    && !f.get_name().to_string_lossy().contains("lyra")
            }),
            "outlined native island must have fingerprint-free symbol name"
        );

        #[repr(C)]
        struct WideCfg {
            f0: u64,
            f1: u64,
            f2: u32,
            f3: u32,
            f4: u32,
            f5: u32,
            f6: u16,
            f7: u16,
            f8: u8,
            f9: u8,
        }
        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let oc = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(*const WideCfg, u64) -> u64>("call_orch")
                .unwrap()
        };
        let pc = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(*const WideCfg, u64) -> u64>("call_orch")
                .unwrap()
        };
        let cfg = WideCfg {
            f0: 0x1122_3344_5566_7788,
            f1: 0x99aa_bbcc_ddee_ff00,
            f2: 12345,
            f3: 67890,
            f4: 111,
            f5: 99999,
            f6: 500,
            f7: 600,
            f8: 7,
            f9: 213,
        };
        for &tag in &[0u64, 5, 10, 11, 42, 999_999] {
            assert_eq!(
                unsafe { oc.call(&cfg, tag) },
                unsafe { pc.call(&cfg, tag) },
                "tag={tag}"
            );
        }

        // 5-target native lowering check.
        super::super::util::init_llvm_test_targets();
        for triple_str in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&context, ir);
            let triple = inkwell::targets::TargetTriple::create(triple_str);
            m.set_triple(&triple);
            let target = inkwell::targets::Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    inkwell::targets::RelocMode::PIC,
                    inkwell::targets::CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let s = transform_with_config(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: false,
                    inline_callees: true,
                    outline_islands: true,
                    stack_bytecode: false,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert!(
                s.outlined_native_islands >= 1 && s.inlined_vm_callees >= 1,
                "triple={triple_str}"
            );
            let obj = tm
                .write_to_memory_buffer(&m, inkwell::targets::FileType::Object)
                .unwrap_or_else(|e| panic!("lowering failed on {triple_str}: {e}"));
            assert!(!obj.as_slice().is_empty(), "empty obj on {triple_str}");
        }
    }

    #[test]
    fn upgrade4_multiblock_predicated_superdag_collapses_elseif_chain_and_triangle_branchlessly() {
        let context = Context::create();
        // 4-branch cascading if / else-if / else-if / else (7 blocks!) followed
        // by an asymmetric triangle guard (`if (r & 1) { r = r ^ 0x55aa; }`):
        // ALL 9 blocks must collapse into ONE branchless 2-share masked SuperDag!
        let ir = r#"
define i64 @classify_policy_chain(i64 noundef %x, i64 noundef %y) {
entry:
  %c1 = icmp ult i64 %x, 10
  br i1 %c1, label %arm1, label %chk2
arm1:
  %v1 = mul i64 %x, 3
  %r1 = add i64 %v1, %y
  br label %merge
chk2:
  %c2 = icmp ult i64 %x, 50
  br i1 %c2, label %arm2, label %chk3
arm2:
  %v2 = xor i64 %x, %y
  %r2 = add i64 %v2, 101
  br label %merge
chk3:
  %c3 = icmp ult i64 %x, 200
  br i1 %c3, label %arm3, label %arm4
arm3:
  %v3 = sub i64 %x, %y
  %r3 = xor i64 %v3, 777
  br label %merge
arm4:
  %v4 = add i64 %x, %y
  %r4 = mul i64 %v4, 5
  br label %merge
merge:
  %m = phi i64 [ %r1, %arm1 ], [ %r2, %arm2 ], [ %r3, %arm3 ], [ %r4, %arm4 ]
  %odd_bit = and i64 %m, 1
  %is_odd = icmp ne i64 %odd_bit, 0
  br i1 %is_odd, label %tri_arm, label %exit
tri_arm:
  %tweaked = xor i64 %m, 21930
  %tweaked2 = add i64 %tweaked, 13
  br label %exit
exit:
  %fin = phi i64 [ %tweaked2, %tri_arm ], [ %m, %merge ]
  ret i64 %fin
}
"#;
        let orig = parse(&context, ir);
        util::set_native_test_target(&orig);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);

        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: false,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: false,
                max_functions: 4,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();

        assert_eq!(stats.functions, 1, "stats={stats:?}");
        assert!(
            stats.predicated_superdag_merges >= 4,
            "expected all 4 multi-block merges (3 else-if + 1 triangle): {stats:?}"
        );
        // Zero conditional VM branch records remain — entire 9-block policy collapsed!
        assert!(
            stats.bytecode_records <= 4,
            "expected entire 9-block chain collapsed into <=4 branchless SuperDag records: {stats:?}"
        );
        assert!(
            stats.superinstructions >= 1,
            "expected branchless predicated SuperDag fusion: {stats:?}"
        );

        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let oc = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("classify_policy_chain")
                .unwrap()
        };
        let pc = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(u64, u64) -> u64>("classify_policy_chain")
                .unwrap()
        };
        for &(x, y) in &[
            (0u64, 0u64),
            (5, 7),
            (9, 2),
            (10, 3),
            (49, 100),
            (50, 17),
            (199, 55),
            (200, 9),
            (9999, 1234),
            (u64::MAX, 42),
        ] {
            assert_eq!(
                unsafe { oc.call(x, y) },
                unsafe { pc.call(x, y) },
                "x={x} y={y}"
            );
        }

        // 5-target native lowering check.
        super::super::util::init_llvm_test_targets();
        for triple_str in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&context, ir);
            let triple = inkwell::targets::TargetTriple::create(triple_str);
            m.set_triple(&triple);
            let target = inkwell::targets::Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    inkwell::targets::RelocMode::PIC,
                    inkwell::targets::CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let s = transform_with_config(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: false,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: false,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert!(s.predicated_superdag_merges >= 4, "triple={triple_str}");
            let obj = tm
                .write_to_memory_buffer(&m, inkwell::targets::FileType::Object)
                .unwrap_or_else(|e| panic!("lowering failed on {triple_str}: {e}"));
            assert!(!obj.as_slice().is_empty(), "empty obj on {triple_str}");
        }
    }

    #[test]
    fn upgrade5_pcr_handler_table_decoys_and_stack_bytecode_window_execute_across_all_5_targets() {
        let context = Context::create();
        let ir = r#"
define i64 @keyed_policy_eval(i64 noundef %a, i64 noundef %b, i64 noundef %n) {
entry:
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i64 [ %a, %entry ], [ %nacc, %loop ]
  %t0 = mul i64 %acc, 1664525
  %t1 = xor i64 %t0, %b
  %t2 = add i64 %t1, %i
  %nacc = xor i64 %t2, 3735928559
  %ni = add i64 %i, 1
  %cont = icmp ult i64 %ni, %n
  br i1 %cont, label %loop, label %done
done:
  ret i64 %nacc
}
"#;
        let orig = parse(&context, ir);
        util::set_native_test_target(&orig);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);

        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: false,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: true,
                max_functions: 4,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();

        assert_eq!(stats.functions, 1, "stats={stats:?}");
        assert_eq!(
            stats.stack_bytecode_functions, 1,
            "expected stack bytecode window: {stats:?}"
        );
        assert!(
            stats.decoy_records >= 2 && stats.decoy_records <= 6,
            "stats={stats:?}"
        );
        assert!(
            stats.decoy_handlers >= 1 && stats.decoy_handlers <= 3,
            "stats={stats:?}"
        );
        let obf_text = obf.print_to_string().to_string();
        assert!(
            obf_text.contains("llvm.memset.inline"),
            "stack bytecode window must emit volatile llvm.memset.inline zeroization on exit"
        );
        #[cfg(not(target_os = "windows"))]
        {
            assert_eq!(
                stats.rel_handler_tables, 1,
                "ELF/Mach-O must emit PC-relative 32-bit encoded handler offset table"
            );
            assert!(
                obf_text.contains("vm.hdl.off") && obf_text.contains("vm.rel.bias"),
                "expected PC-relative 32-bit handler offset decode IR"
            );
        }

        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let oe = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u64, u64, u64) -> u64>("keyed_policy_eval")
                .unwrap()
        };
        let pe = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(u64, u64, u64) -> u64>("keyed_policy_eval")
                .unwrap()
        };
        for &(a, b, n) in &[
            (0u64, 0u64, 1u64),
            (1, 2, 5),
            (0x1234, 0x5678, 16),
            (u64::MAX, 7, 3),
        ] {
            assert_eq!(unsafe { oe.call(a, b, n) }, unsafe { pe.call(a, b, n) });
        }

        // 5-target native object lowering (ELF x64/ARM64 + Mach-O ARM64 use PCR 32-bit
        // offset tables with zero pointer relocations; Windows x64/ARM64 COFF use safe fallback).
        super::super::util::init_llvm_test_targets();
        for (triple_str, expect_rel) in [
            ("x86_64-unknown-linux-gnu", 1u64),
            ("aarch64-unknown-linux-gnu", 1u64),
            ("aarch64-apple-darwin", 1u64),
            ("x86_64-pc-windows-msvc", 0u64),
            ("aarch64-pc-windows-msvc", 0u64),
        ] {
            let mut m = parse(&context, ir);
            let triple = inkwell::targets::TargetTriple::create(triple_str);
            m.set_triple(&triple);
            let target = inkwell::targets::Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    inkwell::targets::RelocMode::PIC,
                    inkwell::targets::CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let s = transform_with_config(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: false,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(s.rel_handler_tables, expect_rel, "triple={triple_str}");
            assert_eq!(s.stack_bytecode_functions, 1, "triple={triple_str}");
            assert!(
                s.decoy_records >= 2 && s.decoy_handlers >= 1,
                "triple={triple_str}"
            );
            let obj = tm
                .write_to_memory_buffer(&m, inkwell::targets::FileType::Object)
                .unwrap_or_else(|e| panic!("lowering failed on {triple_str}: {e}"));
            assert!(!obj.as_slice().is_empty(), "empty obj on {triple_str}");
        }
    }

    #[test]
    fn upgrade6a_vload_masked_table_decodes_sbox_directly_into_2share_masked_vm_registers() {
        let context = Context::create();
        let ir = r#"
@secret_sbox = private unnamed_addr constant [16 x i32] [
  i32 305419896, i32 2271560481, i32 559038737, i32 3405691582,
  i32 3735928559, i32 3203399405, i32 19088743, i32 1146447479,
  i32 287454020, i32 1432778632, i32 2576980377, i32 3141592653,
  i32 2718281828, i32 1618033988, i32 987654321, i32 135792468
], align 4

define i32 @sbox_lookup_chain(i32 noundef %x, i32 noundef %y) {
entry:
  %idx0 = and i32 %x, 15
  %p0 = getelementptr inbounds [16 x i32], ptr @secret_sbox, i32 0, i32 %idx0
  %v0 = load i32, ptr %p0, align 4
  %mix = xor i32 %v0, %y
  %idx1 = and i32 %mix, 15
  %p1 = getelementptr inbounds [16 x i32], ptr @secret_sbox, i32 0, i32 %idx1
  %v1 = load i32, ptr %p1, align 4
  %out = add i32 %v0, %v1
  ret i32 %out
}
"#;
        let orig = parse(&context, ir);
        util::set_native_test_target(&orig);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);

        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: false,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: false,
                max_functions: 4,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();

        assert_eq!(stats.functions, 1, "stats={stats:?}");
        assert_eq!(
            stats.masked_table_loads, 2,
            "expected both @secret_sbox loads lowered via VLoadMaskedTable: {stats:?}"
        );
        // Verify original plaintext @secret_sbox has zero remaining uses in @sbox_lookup_chain!
        let fn_ir = obf
            .get_function("sbox_lookup_chain")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !fn_ir.contains("@secret_sbox"),
            "virtualized function must not reference plaintext @secret_sbox:\n{fn_ir}"
        );
        assert!(
            fn_ir.contains("vm.mt.sa") && fn_ir.contains("vm.mt.sb"),
            "expected direct 2-share masked register commit in VLoadMaskedTable"
        );

        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Default)
            .unwrap();
        let os = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u32, u32) -> u32>("sbox_lookup_chain")
                .unwrap()
        };
        let ps = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(u32, u32) -> u32>("sbox_lookup_chain")
                .unwrap()
        };
        for x in 0u32..32u32 {
            for &y in &[0u32, 7, 13, 0xdead_beef] {
                assert_eq!(
                    unsafe { os.call(x, y) },
                    unsafe { ps.call(x, y) },
                    "x={x} y={y}"
                );
            }
        }

        // 5-target native object lowering check.
        super::super::util::init_llvm_test_targets();
        for triple_str in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&context, ir);
            let triple = inkwell::targets::TargetTriple::create(triple_str);
            m.set_triple(&triple);
            let target = inkwell::targets::Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    inkwell::targets::RelocMode::PIC,
                    inkwell::targets::CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let s = transform_with_config(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: false,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: false,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(s.masked_table_loads, 2, "triple={triple_str}");
            let obj = tm
                .write_to_memory_buffer(&m, inkwell::targets::FileType::Object)
                .unwrap_or_else(|e| panic!("lowering failed on {triple_str}: {e}"));
            assert!(!obj.as_slice().is_empty(), "empty obj on {triple_str}");
        }
    }

    #[test]
    fn tideway_scale_16fn_shared_engine_colors_registers_and_strips_range_on_ctxkey() {
        let context = Context::create();
        let mut ir = String::new();
        // 4 purely internal VM callees + 12 externally-called local rule functions
        // (with Rust-style `noundef range(i32 1, 4)` param & `range(i32 0, 401)` ret attrs).
        ir.push_str(r#"
define internal fastcc noundef i32 @rule_in0(i32 noundef range(i32 1, 4) %v, i32 noundef %x) noinline {
entry:
  %t0 = mul i32 %x, 42
  %t1 = add i32 %t0, %v
  %t2 = xor i32 %t1, 185
  %t3 = urem i32 %t2, 300
  ret i32 %t3
}
define internal fastcc noundef i32 @rule_in1(i32 noundef range(i32 1, 4) %v, i32 noundef %x) noinline {
entry:
  %r0 = call fastcc noundef i32 @rule_in0(i32 noundef %v, i32 noundef %x)
  %t1 = mul i32 %r0, 3
  %t2 = add i32 %t1, 17
  %t3 = urem i32 %t2, 350
  ret i32 %t3
}
define internal fastcc noundef i32 @rule_in2(i32 noundef %a, i32 noundef %b) noinline {
entry:
  %t0 = add i32 %a, %b
  %t1 = mul i32 %t0, 7
  %t2 = xor i32 %t1, 91
  %t3 = urem i32 %t2, 250
  ret i32 %t3
}
define internal fastcc noundef zeroext i1 @rule_in3(i32 noundef %a, i32 noundef %b) noinline {
entry:
  %t0 = add i32 %a, %b
  %t1 = urem i32 %t0, 720
  %c0 = icmp uge i32 %t1, 50
  %c1 = icmp ult i32 %t1, 670
  %ok = and i1 %c0, %c1
  ret i1 %ok
}
"#);
        for k in 0..12u32 {
            let call_line = match k {
                0 => "  %sub = call fastcc noundef i32 @rule_in1(i32 noundef %v, i32 noundef %x)\n",
                1 => "  %sub0 = call fastcc noundef i32 @rule_in2(i32 noundef %x, i32 noundef %y)\n  %ok = call fastcc noundef zeroext i1 @rule_in3(i32 noundef %sub0, i32 noundef %v)\n  %sub = select i1 %ok, i32 %sub0, i32 400\n",
                _ => "  %sub = mul i32 %x, 5\n",
            };
            ir.push_str(&format!(
                "define internal fastcc noundef range(i32 0, 401) i32 @rule_ext_{k}(i32 noundef range(i32 1, 4) %v, i32 noundef %x, i32 noundef %y) noinline {{\nentry:\n{call_line}  %a0 = add i32 %sub, %y\n  %a1 = xor i32 %a0, {salt}\n  %a2 = add i32 %a1, %v\n  %res = urem i32 %a2, 401\n  ret i32 %res\n}}\n",
                salt = 100 + k * 37
            ));
        }
        ir.push_str("define i32 @router_driver(i32 noundef %v_raw, i32 noundef %x, i32 noundef %y) \"lyra.no_vm\" {\nentry:\n  %vm = urem i32 %v_raw, 3\n  %v = add i32 %vm, 1\n");
        let mut prev = String::from("0");
        for k in 0..12u32 {
            ir.push_str(&format!(
                "  %r{k} = call fastcc noundef i32 @rule_ext_{k}(i32 noundef %v, i32 noundef %x, i32 noundef %y)\n  %acc{k} = add i32 {prev}, %r{k}\n"
            ));
            prev = format!("%acc{k}");
        }
        ir.push_str(&format!("  ret i32 {prev}\n}}\n"));

        let orig = parse(&context, &ir);
        util::set_native_test_target(&orig);
        let mut obf = parse(&context, &ir);
        util::set_native_test_target(&obf);

        // Pass all 16 rule functions in `forced_vm` (mirroring #[lyra::vm] on
        // tideway::rules) to verify ForceVmGuard never dereferences erased
        // internal VM callees on Drop.
        let forced_vm: HashSet<LLVMValueRef> = obf
            .get_functions()
            .filter(|f| f.get_name().to_string_lossy().starts_with("rule_"))
            .map(|f| f.as_value_ref())
            .collect();
        assert_eq!(forced_vm.len(), 16);

        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: true,
                inline_callees: true,
                outline_islands: true,
                stack_bytecode: true,
                max_functions: 16,
            },
            &forced_vm,
            None,
        )
        .unwrap();

        assert!(
            stats.shared_engines >= 1,
            "expected shared engine on 16-fn cluster: {stats:?}"
        );
        assert_eq!(
            stats.shared_engine_functions, 16,
            "expected all 16 fns in shared engine(s): {stats:?}"
        );
        assert!(
            stats.vcall_sites >= 4,
            "expected VM->VM VCall sites: {stats:?}"
        );
        assert_eq!(
            stats.deleted_internal_vm_callees, 4,
            "expected all 4 internal callees erased: {stats:?}"
        );
        assert_eq!(
            stats.ctx_entangled_functions, 12,
            "expected all 12 external stubs CtxKey-entangled: {stats:?}"
        );
        assert_eq!(
            count_virtualized_functions(&obf),
            16,
            "shared engine + erased internal callees must count as all 16 logical VM functions"
        );

        // Verify `range(...)` was stripped from CtxKey-encoded scalar args/returns!
        for k in 0..12u32 {
            let fn_ir = obf
                .get_function(&format!("rule_ext_{k}"))
                .unwrap()
                .print_to_string()
                .to_string();
            let header = fn_ir.lines().next().unwrap_or("");
            assert!(
                !header.contains("range("),
                "CtxKey-encoded rule_ext_{k} must strip range() attr from encoded args/ret:\n{header}"
            );
        }

        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let od = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u32, u32, u32) -> u32>("router_driver")
                .unwrap()
        };
        let pd = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(u32, u32, u32) -> u32>("router_driver")
                .unwrap()
        };
        for &(v, x, y) in &[
            (0u32, 0u32, 0u32),
            (1, 10, 20),
            (2, 777, 999),
            (5, 12345, 67890),
        ] {
            assert_eq!(unsafe { od.call(v, x, y) }, unsafe { pd.call(v, x, y) });
        }
    }

    #[test]
    fn shared_engine_gates_rsa512_dyneq_when_member_called_from_hot_loop_or_recursion() {
        let context = Context::create();
        let ir = r#"
define internal fastcc i32 @rule_cmp_a(i32 noundef %a, i32 noundef %b) noinline {
entry:
  %m0 = mul i32 %a, 2654435761
  %m1 = xor i32 %m0, %b
  %eq = icmp eq i32 %m1, %b
  %c = icmp eq i32 %m0, 305419896
  %sel0 = select i1 %eq, i32 11, i32 23
  %sel1 = select i1 %c, i32 99, i32 %sel0
  %out = add i32 %sel1, %a
  ret i32 %out
}

define internal fastcc i32 @rule_cmp_b(i32 noundef %x, i32 noundef %y) noinline {
entry:
  %r = call fastcc i32 @rule_cmp_a(i32 noundef %x, i32 noundef %y)
  %m = xor i32 %r, 131071
  %eq = icmp eq i32 %m, %y
  %sel = select i1 %eq, i32 %r, i32 %m
  ret i32 %sel
}

; Recursive DFS caller (call-graph cycle) invoking @rule_cmp_b.
define i32 @dfs_driver(i32 noundef %depth, i32 noundef %x, i32 noundef %y) "lyra.no_vm" {
entry:
  %v = call fastcc i32 @rule_cmp_b(i32 noundef %x, i32 noundef %y)
  %stop = icmp ule i32 %depth, 0
  br i1 %stop, label %done, label %rec
rec:
  %d1 = sub i32 %depth, 1
  %sub = call i32 @dfs_driver(i32 noundef %d1, i32 noundef %v, i32 noundef %y)
  %sum = add i32 %v, %sub
  ret i32 %sum
done:
  ret i32 %v
}
"#;
        let orig = parse(&context, ir);
        util::set_native_test_target(&orig);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);

        let forced_vm: HashSet<LLVMValueRef> = obf
            .get_functions()
            .filter(|f| f.get_name().to_string_lossy().starts_with("rule_"))
            .map(|f| f.as_value_ref())
            .collect();

        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: true,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: true,
                max_functions: 8,
            },
            &forced_vm,
            None,
        )
        .unwrap();

        assert_eq!(stats.shared_engines, 1);
        assert_eq!(stats.shared_engine_functions, 2);
        let out_ir = obf.print_to_string().to_string();
        assert!(
            !out_ir.contains("@__lyra_pf_dyneq_spn")
                && !out_ir.contains("@__lyra_pf_dyneq")
                && !out_ir.contains("@__lyra_pf_check"),
            "shared VM engine reached from recursive DFS must not invoke RSA-512 point functions:\n{out_ir}"
        );
        assert!(
            !out_ir.contains("lyra.pf.hot_callee"),
            "temporary lyra.pf.hot_callee attribute must never leak into output IR"
        );

        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let od = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u32, u32, u32) -> u32>("dfs_driver")
                .unwrap()
        };
        let pd = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(u32, u32, u32) -> u32>("dfs_driver")
                .unwrap()
        };
        for &(d, x, y) in &[(0u32, 1u32, 2u32), (3, 7, 19), (5, 1234, 5678)] {
            assert_eq!(unsafe { od.call(d, x, y) }, unsafe { pd.call(d, x, y) });
        }
    }

    #[test]
    fn keyed_polymorphic_vm_read_helpers_and_hop_gate_eliminate_plain_xor_and_caller_id() {
        let context = Context::create();
        let mut ir = String::new();
        for k in 0..6u32 {
            ir.push_str(&format!(
                "define internal fastcc i32 @stub_rule_{k}(i32 noundef %a, i32 noundef %b, i32 noundef %c) noinline {{\n\
                 entry:\n\
                   %t0 = mul i32 %a, {m}\n\
                   %t1 = add i32 %t0, %b\n\
                   %t2 = xor i32 %t1, %c\n\
                   %t3 = sub i32 %t2, {s}\n\
                   %t4 = and i32 %t3, 65535\n\
                   %t5 = add i32 %t4, %a\n\
                   %t6 = xor i32 %t5, %b\n\
                   ret i32 %t6\n\
                 }}\n",
                m = 3 + k * 2,
                s = 17 + k * 13
            ));
        }
        ir.push_str("define i32 @entry_driver(i32 noundef %a, i32 noundef %b, i32 noundef %c) \"lyra.no_vm\" {\nentry:\n");
        let mut prev = String::from("0");
        for k in 0..6u32 {
            ir.push_str(&format!(
                "  %r{k} = call fastcc i32 @stub_rule_{k}(i32 noundef %a, i32 noundef %b, i32 noundef %c)\n\
                   %acc{k} = add i32 {prev}, %r{k}\n"
            ));
            prev = format!("%acc{k}");
        }
        ir.push_str(&format!("  ret i32 {prev}\n}}\n"));

        let orig = parse(&context, &ir);
        util::set_native_test_target(&orig);
        let mut obf = parse(&context, &ir);
        util::set_native_test_target(&obf);

        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: true,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: true,
                max_functions: 8,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.shared_engines, 1);
        assert_eq!(stats.shared_engine_functions, 6);

        let out_ir = obf.print_to_string().to_string();
        // Verify polymorphic keyed read helpers exist and twist outputs with TKey.
        let read_variants: Vec<String> = obf
            .get_functions()
            .map(|f| f.get_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("__lyra_vm_read_32"))
            .collect();
        assert!(
            read_variants.len() >= 2,
            "expected polymorphic keyed __lyra_vm_read_32 variants, got {read_variants:?}"
        );
        let read0_ir = obf
            .get_function("__lyra_vm_read_32")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            read0_ir.contains("vm.tk.o0") && read0_ir.contains("vm.tk.o1"),
            "read helper must twist returned shares with live transport key:\n{read0_ir}"
        );
        // Verify single shared __rt_hop_* non-tail trampoline fronts __rt_disp_*.
        let hop_fns: Vec<String> = obf
            .get_functions()
            .map(|f| f.get_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("__rt_hop_"))
            .collect();
        assert_eq!(
            hop_fns.len(),
            1,
            "expected 1 __rt_hop_* gate, got {hop_fns:?}"
        );
        let hop_ir = obf
            .get_function(&hop_fns[0])
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            hop_ir.contains("notail call fastcc i64 @__rt_disp_"),
            "__rt_hop_* must non-tail call __rt_disp_* to normalize [rsp]:\n{hop_ir}"
        );
        // Every thin stub must call __rt_hop_* rather than __rt_disp_* directly.
        for k in 0..6u32 {
            let stub_ir = obf
                .get_function(&format!("stub_rule_{k}"))
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                stub_ir.contains(&format!("@{}", hop_fns[0])) && !stub_ir.contains("@__rt_disp_"),
                "stub_rule_{k} must call __rt_hop_* rather than __rt_disp_* directly:\n{stub_ir}"
            );
        }
        assert!(out_ir.contains("lyra.vm.entry_stub"));

        // Verify all 6 stubs merge into ONE 6-member group in function_merge!
        crate::obfuscator::function_merge::apply(&context, &mut obf).unwrap();
        let merged_count = obf
            .get_functions()
            .filter(|f| {
                f.get_string_attribute(AttributeLoc::Function, "lyra.merge")
                    .is_some()
            })
            .count();
        assert_eq!(
            merged_count, 1,
            "all 6 lyra.vm.entry_stub wrappers should collapse into 1 merged dispatcher"
        );

        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let od = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u32, u32, u32) -> u32>("entry_driver")
                .unwrap()
        };
        let pd = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(u32, u32, u32) -> u32>("entry_driver")
                .unwrap()
        };
        for &(a, b, c) in &[(0u32, 0u32, 0u32), (7, 13, 29), (12345, 67890, 54321)] {
            assert_eq!(unsafe { od.call(a, b, c) }, unsafe { pd.call(a, b, c) });
        }
    }

    #[test]
    fn masked_scaled_vm_div_rem_switchdense_and_narrow_int_entry_stub_merge_execute_exactly() {
        let context = Context::create();
        let ir = r#"
define internal fastcc noundef zeroext i1 @rule_bool_a(i32 noundef %t, i8 noundef %sea) noinline {
entry:
  %mod720 = urem i32 %t, 720
  %ok0 = icmp uge i32 %mod720, 50
  %ok1 = icmp ult i32 %mod720, 670
  %ok = and i1 %ok0, %ok1
  %s32 = zext i8 %sea to i32
  switch i32 %s32, label %sw_def [
    i32 0, label %sw_0
    i32 1, label %sw_1
    i32 2, label %sw_2
  ]
sw_0:
  ret i1 %ok
sw_1:
  %q = udiv i32 %t, 100
  %c = icmp ugt i32 %q, 3
  %r1 = and i1 %ok, %c
  ret i1 %r1
sw_2:
  ret i1 false
sw_def:
  ret i1 %ok
}

define internal fastcc noundef i32 @rule_div_b(i32 noundef %fare, i32 noundef %signed_adj, i1 noundef zeroext %flag) noinline {
entry:
  %q = udiv i32 %fare, 100
  %r = urem i32 %fare, 1440
  %sq = sdiv i32 %signed_adj, 7
  %sr = srem i32 %signed_adj, 7
  %s0 = add i32 %q, %r
  %s1 = add i32 %sq, %sr
  %sum = add i32 %s0, %s1
  %res = select i1 %flag, i32 %sum, i32 %s0
  ret i32 %res
}

define internal fastcc noundef i8 @rule_enum_c(i32 noundef %x, i16 noundef %y) noinline {
entry:
  %y32 = zext i16 %y to i32
  %m = add i32 %x, %y32
  %d = urem i32 %m, 10
  %b = trunc i32 %d to i8
  ret i8 %b
}

define i32 @driver_narrow(i32 noundef %t, i32 noundef %s, i32 noundef %sea_raw) "lyra.no_vm" {
entry:
  %sea = trunc i32 %sea_raw to i8
  %ok = call fastcc noundef zeroext i1 @rule_bool_a(i32 noundef %t, i8 noundef %sea)
  %f = call fastcc noundef i32 @rule_div_b(i32 noundef %t, i32 noundef %s, i1 noundef zeroext %ok)
  %y16 = trunc i32 %f to i16
  %e = call fastcc noundef i8 @rule_enum_c(i32 noundef %f, i16 noundef %y16)
  %ez = zext i8 %e to i32
  %out = add i32 %f, %ez
  ret i32 %out
}
"#;
        let orig = parse(&context, ir);
        util::set_native_test_target(&orig);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);

        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: true,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: true,
                max_functions: 8,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.shared_engines, 1);
        assert_eq!(stats.shared_engine_functions, 3);

        // Verify scaled i64 division/remainder and zero-plaintext masked SwitchDense!
        let disp_fn = obf
            .get_functions()
            .find(|f| f.get_name().to_string_lossy().starts_with("__rt_disp_"))
            .expect("expected shared VM engine");
        let disp_ir = disp_fn.print_to_string().to_string();
        assert!(
            disp_ir.contains("vm.div.dsb") && disp_ir.contains("udiv i64"),
            "expected masked scaled i64 udiv inside shared VM engine:\n{disp_ir}"
        );
        assert!(
            disp_ir.contains("sdiv i64")
                && !disp_ir.contains("udiv i32")
                && !disp_ir.contains("urem i32"),
            "32-bit udiv/urem must be promoted to live-scaled i64 division:\n{disp_ir}"
        );
        assert!(
            disp_ir.contains("vm.swd.rm16") && !disp_ir.contains("%vm.swd.ok = icmp ult i32"),
            "SwitchDense bounds check must use masked EmitMaskedValOrdCmp:\n{disp_ir}"
        );

        // Verify all 3 narrow-integer CtxKey-entangled VM entry stubs merge into 1 dispatcher!
        crate::obfuscator::function_merge::apply_with_options(&context, &mut obf, true).unwrap();
        let merged_count = obf
            .get_functions()
            .filter(|f| {
                f.get_string_attribute(AttributeLoc::Function, "lyra.merge")
                    .is_some()
            })
            .count();
        assert_eq!(
            merged_count, 1,
            "all 3 narrow-int (i1/i8/i16) VM entry stubs must collapse into 1 heterogeneous merged dispatcher"
        );
        obf.verify().unwrap();

        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let od = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u32, i32, u32) -> u32>("driver_narrow")
                .unwrap()
        };
        let pd = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(u32, i32, u32) -> u32>("driver_narrow")
                .unwrap()
        };
        for &(t, s, sea) in &[
            (0u32, 0i32, 0u32),
            (33625, -12345, 1),
            (600, -7, 0),
            (1440, 77777, 2),
            (u32::MAX, i32::MIN + 1, 3),
            (719, -1, 1),
        ] {
            assert_eq!(
                unsafe { od.call(t, s, sea) },
                unsafe { pd.call(t, s, sea) },
                "mismatch at ({t}, {s}, {sea})"
            );
        }
    }

    #[test]
    fn per_member_caller_keyed_shared_vm_i128_memeq_pf_and_entangled_6arg_stub_merge_execute_exactly(
    ) {
        let context = Context::create();
        // Exercises all three Round-4 hardening upgrades in one native MCJIT oracle:
        // 1) Shared VM engine with internal VCalls (`rule_a` -> `rule_helper`, `rule_b` -> `rule_helper`)
        //    under per-member caller-keyed bytecode (`Kind::BcKeyJump` push/pop + 4-arg `__rt_disp_*`).
        // 2) 6-arg + narrow-int entangled `lyra.vm.entry_stub` wrappers collapsing into 1 merged dispatcher.
        // 3) `-O2`-folded 16-byte `load i128` + `icmp ne i128` receiving an RSA-512 `@__lyra_pf_memeq`
        //    point function (raw 128-bit secret completely removed).
        let ir = r#"
define internal fastcc i32 @rule_helper(i32 noundef %x, i32 noundef %y) noinline "lyra.vm.force" {
entry:
  %a = mul i32 %x, 11
  %b = xor i32 %a, %y
  %c = urem i32 %b, 97
  %d = add i32 %c, %y
  ret i32 %d
}

define internal fastcc i32 @rule_a(i32 noundef %a, i32 noundef %b, i32 noundef %c, i32 noundef %d, i32 noundef %e, i32 noundef %f) noinline "lyra.vm.force" {
entry:
  %s1 = add i32 %a, %b
  %s2 = xor i32 %c, %d
  %h = call fastcc i32 @rule_helper(i32 noundef %s1, i32 noundef %s2)
  %sel = and i32 %e, 3
  switch i32 %sel, label %sw_def [
    i32 0, label %sw_0
    i32 1, label %sw_1
    i32 2, label %sw_2
  ]
sw_0:
  %r0 = add i32 %h, %e
  br label %sw_done
sw_1:
  %r1 = sub i32 %h, %f
  br label %sw_done
sw_2:
  %r2 = xor i32 %h, %e
  br label %sw_done
sw_def:
  %rd = add i32 %h, 19
  br label %sw_done
sw_done:
  %t = phi i32 [ %r0, %sw_0 ], [ %r1, %sw_1 ], [ %r2, %sw_2 ], [ %rd, %sw_def ]
  %u = sub i32 %t, %f
  ret i32 %u
}

define internal fastcc zeroext i1 @rule_b(i32 noundef %x, i32 noundef %y, i32 noundef %z) noinline "lyra.vm.force" {
entry:
  %h = call fastcc i32 @rule_helper(i32 noundef %x, i32 noundef %y)
  %is_zero = icmp eq i32 %y, 0
  br i1 %is_zero, label %join, label %mid
mid:
  %odd = and i32 %z, 1
  %is_odd = icmp ne i32 %odd, 0
  br i1 %is_odd, label %join, label %arm
arm:
  %a1 = add i32 %h, %z
  %aok = icmp ugt i32 %a1, 50
  br label %join
join:
  %ok = phi i1 [ true, %entry ], [ false, %mid ], [ %aok, %arm ]
  ret i1 %ok
}

define i32 @check_secret16(ptr noundef readonly %p) noinline "lyra.no_vm" {
entry:
  %v = load i128, ptr %p, align 1
  %ne = icmp ne i128 %v, 44260544431220257738599735447312484182
  %z = zext i1 %ne to i32
  %eq = icmp eq i32 %z, 0
  %res = zext i1 %eq to i32
  ret i32 %res
}

define i32 @driver_r4(i32 %a, i32 %b, i32 %c, i32 %d, i32 %e, i32 %f) "lyra.no_vm" {
entry:
  %r1 = call fastcc i32 @rule_a(i32 noundef %a, i32 noundef %b, i32 noundef %c, i32 noundef %d, i32 noundef %e, i32 noundef %f)
  %r2 = call fastcc zeroext i1 @rule_b(i32 noundef %a, i32 noundef %c, i32 noundef %e)
  %r2z = zext i1 %r2 to i32
  %out = xor i32 %r1, %r2z
  ret i32 %out
}
"#;

        let orig = parse(&context, ir);
        util::set_native_test_target(&orig);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);

        // Step 1: pre-pass RSA-512 memeq point function on 16-byte `load i128`.
        let pf_stats = crate::obfuscator::constant_blinding::apply_memeq(&mut obf).unwrap();
        assert_eq!(
            pf_stats.sites_transformed, 1,
            "16-byte load i128 + icmp ne i128 must receive an RSA-512 point function"
        );
        let post_pf_ir = obf.print_to_string().to_string();
        assert!(
            !post_pf_ir.contains("44260544431220257738599735447312484182"),
            "raw 128-bit secret constant must be eliminated by RSA-512 point function"
        );

        // Step 2: Shared VM engine (per-member caller-keyed bytecode + internal VCalls + caller boundary entanglement).
        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: true,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: true,
                max_functions: 3,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.shared_engines, 1);
        assert_eq!(stats.shared_engine_functions, 3);
        assert_eq!(stats.vcall_sites, 2);

        let disp_fn = obf
            .get_functions()
            .find(|f| f.get_name().to_string_lossy().starts_with("__rt_disp_"))
            .expect("missing shared VM dispatcher");
        assert_eq!(
            disp_fn.count_params(),
            4,
            "shared VM engine must take 4th `%entry_bckey` argument when keyed_bytecode is enabled"
        );
        let disp_ir = disp_fn.print_to_string().to_string();
        assert!(
            disp_ir.contains("vm.bck.jmp")
                && disp_ir.contains("vm.bck.push")
                && disp_ir.contains("vm.bck.pop"),
            "expected per-member BcKeyJump handler with push/pop in shared VM engine:\n{disp_ir}"
        );

        // Step 3: Entangled 6-arg + narrow-int VM entry stubs must collapse into 1 heterogeneous merged dispatcher.
        crate::obfuscator::function_merge::apply_with_options(&context, &mut obf, true).unwrap();
        let merged_count = obf
            .get_functions()
            .filter(|f| {
                f.get_string_attribute(AttributeLoc::Function, "lyra.merge")
                    .is_some()
            })
            .count();
        assert_eq!(
            merged_count, 1,
            "6-arg entangled stub + narrow-int i1 entangled stub must collapse into 1 merged dispatcher"
        );
        obf.verify().unwrap();

        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let od = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u32, u32, u32, u32, u32, u32) -> u32>(
                    "driver_r4",
                )
                .unwrap()
        };
        let pd = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(u32, u32, u32, u32, u32, u32) -> u32>(
                    "driver_r4",
                )
                .unwrap()
        };
        for &(a, b, c, d, e, f) in &[
            (0u32, 0, 0, 0, 0, 0),
            (1, 2, 3, 4, 5, 6),
            (100, 200, 300, 400, 500, 600),
            (u32::MAX, 42, 77777, 13, 99999, 7),
        ] {
            assert_eq!(
                unsafe { od.call(a, b, c, d, e, f) },
                unsafe { pd.call(a, b, c, d, e, f) },
                "driver_r4 mismatch at ({a},{b},{c},{d},{e},{f})"
            );
        }

        let oc = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(*const u8) -> u32>("check_secret16")
                .unwrap()
        };
        let pc = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(*const u8) -> u32>("check_secret16")
                .unwrap()
        };
        let good = b"VG-9472-KESTREL!";
        let bad1 = b"VG-9472-KESTREL?";
        let bad2 = b"0000000000000000";
        assert_eq!(unsafe { oc.call(good.as_ptr()) }, 1);
        assert_eq!(unsafe { pc.call(good.as_ptr()) }, 1);
        assert_eq!(unsafe { pc.call(bad1.as_ptr()) }, 0);
        assert_eq!(unsafe { pc.call(bad2.as_ptr()) }, 0);
    }

    #[test]
    fn in_loop_mixed_add_bool_share_eq_under_threaded_dispatch_does_not_crash() {
        let context = Context::create();
        // Regression for NextDynMask null MaskState crash: in-loop i16/i32 equality comparing
        // an additive-share producer (`add`) with a Boolean-share operand (`xor`) under
        // threaded dispatch + superinstructions triggers Tier 24 lean loop equality -> ToAdd ->
        // NextDynMask. Must not crash and must execute identically under MCJIT.
        let ir = r#"
define i32 @loop_mixed_eq(i32 noundef %n, i16 noundef %seed, i16 noundef %target) noinline "lyra.vm.force" {
entry:
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %i.next, %latch ]
  %acc = phi i32 [ 0, %entry ], [ %acc.next, %latch ]
  %i16 = trunc i32 %i to i16
  %sum = add i16 %seed, %i16
  %x = xor i16 %target, %i16
  %hit16 = icmp eq i16 %sum, %x
  %acc1 = select i1 %hit16, i32 7, i32 1
  %sum32 = add i32 %acc, %acc1
  %hit32 = icmp eq i32 %sum32, 13
  br i1 %hit32, label %bonus, label %latch

bonus:
  %b = add i32 %sum32, 100
  br label %latch

latch:
  %acc.next = phi i32 [ %sum32, %loop ], [ %b, %bonus ]
  %i.next = add i32 %i, 1
  %done = icmp eq i32 %i.next, %n
  br i1 %done, label %exit, label %loop

exit:
  ret i32 %acc.next
}
"#;

        let orig = parse(&context, ir);
        util::set_native_test_target(&orig);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);

        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: true,
                inline_callees: true,
                outline_islands: false,
                stack_bytecode: true,
                max_functions: 4,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        obf.verify().unwrap();

        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let of = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u32, u16, u16) -> u32>("loop_mixed_eq")
                .unwrap()
        };
        let pf = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(u32, u16, u16) -> u32>("loop_mixed_eq")
                .unwrap()
        };
        for &(n, seed, target) in &[
            (1u32, 0u16, 0u16),
            (8, 3, 3),
            (20, 5, 19),
            (32, 0x1234, 0x1234),
            (25, 0xffff, 1),
        ] {
            assert_eq!(
                unsafe { of.call(n, seed, target) },
                unsafe { pf.call(n, seed, target) },
                "mismatch at ({n}, {seed}, {target})"
            );
        }
    }

    #[test]
    fn keyed_polymorphic_vm_read_write_and_a2b_helpers_eliminate_coexistence_and_execute_exactly() {
        let context = Context::create();
        let ir = r#"
define i32 @rw_a2b_oracle(i32 noundef %a, i32 noundef %b, i32 noundef %c, i32 noundef %d) noinline "lyra.vm.force" {
entry:
  %s1 = add i32 %a, %b
  %x1 = xor i32 %s1, %c
  %bit = and i32 %d, 1
  %cond = icmp ne i32 %bit, 0
  br i1 %cond, label %left, label %right
left:
  %l1 = mul i32 %x1, 73
  %l2 = add i32 %l1, %d
  %l3 = xor i32 %l2, %a
  %l4 = sub i32 %l3, %b
  %l5 = add i32 %l4, %c
  %l6 = or i32 %l5, %d
  br label %join
right:
  %r1 = mul i32 %x1, 19
  %r2 = sub i32 %r1, %d
  %r3 = xor i32 %r2, %b
  %r4 = add i32 %r3, %a
  %r5 = and i32 %r4, 2147483647
  %r6 = add i32 %r5, %c
  br label %join
join:
  %jv = phi i32 [ %l6, %left ], [ %r6, %right ]
  %j1 = mul i32 %jv, 31
  %j2 = add i32 %j1, %s1
  %out = xor i32 %j2, %x1
  ret i32 %out
}
"#;

        let orig = parse(&context, ir);
        util::set_native_test_target(&orig);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);

        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: false,
                skip_loops: false,
                outline_loops: false,
                shared_engine: false,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: true,
                max_functions: 4,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        obf.verify().unwrap();

        let ir_out = obf.print_to_string().to_string();
        assert!(
            ir_out.contains("define internal fastcc { i32, i32 } @__lyra_vm_read_32(")
                && ir_out.contains("vm.rm.bnt.ord"),
            "expected zero-coexistence scheduling fence in @__lyra_vm_read_32"
        );
        assert!(
            ir_out.contains("define internal fastcc { i64, i64 } @__lyra_vm_write_32(")
                && ir_out.contains("vm.ww.ord")
                && ir_out.contains("vm.ww.r1b"),
            "expected keyed split-rotation write helper @__lyra_vm_write_32"
        );
        assert!(
            ir_out.contains("define internal fastcc i32 @__lyra_vm_a2b_32(i32 ")
                && ir_out.contains("vm.a2b.ks"),
            "expected keyed 3-arg split-prefix A2B helper @__lyra_vm_a2b_32"
        );

        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let of = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u32, u32, u32, u32) -> u32>("rw_a2b_oracle")
                .unwrap()
        };
        let pf = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(u32, u32, u32, u32) -> u32>("rw_a2b_oracle")
                .unwrap()
        };
        for &(a, b, c, d) in &[
            (0u32, 0, 0, 0),
            (1, 2, 3, 4),
            (0x12345678, 0x9abcdef0, 0xdeadbeef, 0xcafebabe),
            (u32::MAX, 1, u32::MAX, 0x80000000),
        ] {
            assert_eq!(
                unsafe { of.call(a, b, c, d) },
                unsafe { pf.call(a, b, c, d) },
                "mismatch at ({a:#x}, {b:#x}, {c:#x}, {d:#x})"
            );
        }

        // Cross-seed check: distinct module seeds must emit distinct helper
        // multipliers/adds/rotations across read, write, and a2b helpers while
        // preserving exact MCJIT execution and helper-seed synchronization.
        let mut obf_seed99 = parse(&context, ir);
        util::set_native_test_target(&obf_seed99);
        let stats99 = transform_with_config(
            &mut obf_seed99,
            &mut StdRng::seed_from_u64(99),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: false,
                skip_loops: false,
                outline_loops: false,
                shared_engine: false,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: true,
                max_functions: 4,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats99.functions, 1);
        obf_seed99.verify().unwrap();
        let ir99 = obf_seed99.print_to_string().to_string();
        assert!(ir_out.contains("vm.rk.e") && ir99.contains("vm.rk.e"));
        assert!(ir_out.contains("!lyra.vm.helper_seed") && ir99.contains("!lyra.vm.helper_seed"));
        let extract_fn = |src: &str, name: &str| -> String {
            let pat = format!(" @{name}(");
            let mut off = 0;
            while let Some(pos) = src[off..].find(&pat) {
                let abs = off + pos;
                let line_start = src[..abs].rfind('\n').map(|i| i + 1).unwrap_or(0);
                if src[line_start..abs].starts_with("define ") {
                    let end = src[line_start..]
                        .find("\n}\n")
                        .expect("expected helper end")
                        + line_start;
                    return src[line_start..end].to_string();
                }
                off = abs + pat.len();
            }
            panic!("expected VM helper definition for @{name}");
        };
        assert_ne!(
            extract_fn(&ir_out, "__lyra_vm_read_32"),
            extract_fn(&ir99, "__lyra_vm_read_32"),
            "different module seeds must emit distinct @__lyra_vm_read_32 constants"
        );
        assert_ne!(
            extract_fn(&ir_out, "__lyra_vm_write_32"),
            extract_fn(&ir99, "__lyra_vm_write_32"),
            "different module seeds must emit distinct @__lyra_vm_write_32 constants"
        );
        assert_ne!(
            extract_fn(&ir_out, "__lyra_vm_a2b_32"),
            extract_fn(&ir99, "__lyra_vm_a2b_32"),
            "different module seeds must emit distinct @__lyra_vm_a2b_32 constants"
        );
        let ee99 = obf_seed99
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let pf99 = unsafe {
            ee99.get_function::<unsafe extern "C" fn(u32, u32, u32, u32) -> u32>("rw_a2b_oracle")
                .unwrap()
        };
        for &(a, b, c, d) in &[
            (1u32, 2u32, 3u32, 4u32),
            (0x12345678, 0x9abcdef0, 0xdeadbeef, 0xcafebabe),
        ] {
            assert_eq!(unsafe { of.call(a, b, c, d) }, unsafe {
                pf99.call(a, b, c, d)
            });
        }
    }

    #[test]
    fn caller_boundary_entanglement_marks_synthetic_ctx_constants_so_constant_blind_protects_user_literals(
    ) {
        let context = Context::create();
        let ir = r#"
define internal i32 @vm_leaf(i32 noundef %x, i32 noundef %k) noinline "lyra.vm.force" {
entry:
  %a = xor i32 %x, 123456789
  %b = mul i32 %k, 987654321
  %c = add i32 %a, %b
  %d = xor i32 %c, %k
  ret i32 %d
}

define i32 @caller_with_secret(i32 noundef %a, i32 noundef %b) noinline "lyra.no_vm" {
entry:
  %s0 = xor i32 %a, 1992598505
  %s1 = xor i32 %b, -1251805129
  %r0 = call i32 @vm_leaf(i32 %s0, i32 %s1)
  %r1 = call i32 @vm_leaf(i32 %r0, i32 %s0)
  %r2 = call i32 @vm_leaf(i32 %r1, i32 %s1)
  %r3 = call i32 @vm_leaf(i32 %r2, i32 %r0)
  %r4 = call i32 @vm_leaf(i32 %r3, i32 %r1)
  ret i32 %r4
}
"#;
        let orig = parse(&context, ir);
        util::set_native_test_target(&orig);
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);

        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: false,
                skip_loops: false,
                outline_loops: false,
                shared_engine: false,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: true,
                max_functions: 4,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);

        crate::obfuscator::constant_blinding::apply(&context, &mut obf).unwrap();
        obf.verify().unwrap();

        let ir_out = obf.print_to_string().to_string();
        assert!(
            !ir_out.contains("1992598505") && !ir_out.contains("-1251805129"),
            "user crypto constants must be blinded instead of starved by synthetic ctx.* constants:\n{ir_out}"
        );

        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let of = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u32, u32) -> u32>("caller_with_secret")
                .unwrap()
        };
        let pf = unsafe {
            ee_obf
                .get_function::<unsafe extern "C" fn(u32, u32) -> u32>("caller_with_secret")
                .unwrap()
        };
        for &(a, b) in &[(0u32, 0u32), (1, 2), (0xdead_beef, 0x1234_5678)] {
            assert_eq!(unsafe { of.call(a, b) }, unsafe { pf.call(a, b) });
        }
    }

    #[test]
    fn polymorphic_multi_lane_commit_blocks_and_seeded_commit_mask_execute_exactly() {
        let context = Context::create();
        let ir = r#"
define i64 @poly_commit_oracle(i32 noundef %a, i32 noundef %b, i64 noundef %c, i32 noundef %n) noinline "lyra.vm.force" {
entry:
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %i.next, %latch ]
  %x = phi i32 [ %a, %entry ], [ %x.next, %latch ]
  %y = phi i32 [ %b, %entry ], [ %y.next, %latch ]
  %acc = phi i64 [ %c, %entry ], [ %acc.next, %latch ]
  %t1 = add i32 %x, %y
  %t2 = xor i32 %t1, %i
  %t3 = mul i32 %t2, 37
  %t4 = sub i32 %t3, %x
  %t5 = or i32 %t4, 5
  %t6 = and i32 %t5, 2147483647
  %t7 = shl i32 %t6, 3
  %t8 = lshr i32 %t4, 2
  %t9 = xor i32 %t7, %t8
  %t10 = add i32 %t9, %y
  %t11 = mul i32 %t10, 19
  %z1 = zext i32 %t11 to i64
  %z2 = add i64 %acc, %z1
  %z3 = xor i64 %z2, %c
  %z4 = mul i64 %z3, 6364136223846793005
  %z5 = sub i64 %z4, %z1
  %bit = and i32 %t11, 1
  %cond = icmp ne i32 %bit, 0
  br i1 %cond, label %odd, label %even

odd:
  %xo = add i32 %t11, 13
  %ao = xor i64 %z5, 1311768467463790320
  br label %latch

even:
  %xe = sub i32 %t11, 7
  %ae = add i64 %z5, 81985529216486895
  br label %latch

latch:
  %x.next = phi i32 [ %xo, %odd ], [ %xe, %even ]
  %acc.next = phi i64 [ %ao, %odd ], [ %ae, %even ]
  %y.next = add i32 %y, %t3
  %i.next = add i32 %i, 1
  %done = icmp eq i32 %i.next, %n
  br i1 %done, label %exit, label %loop

exit:
  %fin = zext i32 %x.next to i64
  %out = xor i64 %acc.next, %fin
  ret i64 %out
}
"#;
        let orig = parse(&context, ir);
        util::set_native_test_target(&orig);
        let run_seed = |seed: u64| -> (Module<'_>, String) {
            let mut m = parse(&context, ir);
            util::set_native_test_target(&m);
            let stats = transform_with_config(
                &mut m,
                &mut StdRng::seed_from_u64(seed),
                None,
                VmConfig {
                    superinstructions: false,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: false,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            m.verify().unwrap();
            let txt = m.print_to_string().to_string();
            (m, txt)
        };

        let (obf42, ir42) = run_seed(42);
        let (obf99, ir99) = run_seed(99);

        for lane in 1..=4 {
            assert!(
                ir42.contains(&format!(".v{lane}:")),
                "expected polymorphic commit lane .v{lane} in IR"
            );
        }
        assert!(
            ir42.contains("vm.cm.ord") && ir42.contains("vm.cm.r1b"),
            "expected split-rotation zero-coexistence fence in inline commit blocks"
        );
        let csalt42 = ir42
            .lines()
            .find(|l| l.contains(".csalt = xor "))
            .expect("expected seeded csalt");
        let csalt99 = ir99
            .lines()
            .find(|l| l.contains(".csalt = xor "))
            .expect("expected seeded csalt");
        assert_ne!(
            csalt42, csalt99,
            "CommitMaskSalt64 must vary across module seeds"
        );

        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee42 = obf42
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee99 = obf99
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let f_orig = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u32, u32, u64, u32) -> u64>(
                    "poly_commit_oracle",
                )
                .unwrap()
        };
        let f42 = unsafe {
            ee42.get_function::<unsafe extern "C" fn(u32, u32, u64, u32) -> u64>(
                "poly_commit_oracle",
            )
            .unwrap()
        };
        let f99 = unsafe {
            ee99.get_function::<unsafe extern "C" fn(u32, u32, u64, u32) -> u64>(
                "poly_commit_oracle",
            )
            .unwrap()
        };
        for &(a, b, c, n) in &[
            (1u32, 2u32, 3u64, 1u32),
            (0x1234_5678, 0x9abc_def0, 0xfeed_face_cafe_babe, 7),
            (0xffff_ffff, 0, 0x0102_0304_0506_0708, 12),
            (42, 99, 0, 5),
        ] {
            let exp = unsafe { f_orig.call(a, b, c, n) };
            assert_eq!(unsafe { f42.call(a, b, c, n) }, exp, "seed 42 mismatch");
            assert_eq!(unsafe { f99.call(a, b, c, n) }, exp, "seed 99 mismatch");
        }
    }

    #[test]
    fn encrypted_permuted_stack_ctx_and_seeded_two_round_feistel_vary_across_seeds_and_execute_exactly(
    ) {
        let context = Context::create();
        // Exercises inline + outlined reads/writes, TagCell integrity helper,
        // and constant-pool init across two independent module seeds, verifying:
        // 1. vm.rctx32/64, vm.wctx, and scalar vm.pctx fields are affine-XOR
        //    encrypted before stack store (no raw key stores).
        // 2. 2-round Feistel/XorM shifts & multipliers vary across module seeds
        //    (no hardcoded cross-binary `(13, 29)` / `(15, 27)` shifts).
        // 3. Bit-exact MCJIT execution for both 32-bit and 64-bit register pools.
        let ir = r#"
define i64 @ctx_feistel_oracle(i32 noundef %a, i32 noundef %b, i64 noundef %c) noinline "lyra.vm.force" {
entry:
  %x1 = add i32 %a, 305419896
  %x2 = xor i32 %x1, %b
  %x3 = mul i32 %x2, 73
  %bit = and i32 %x3, 1
  %cond = icmp ne i32 %bit, 0
  br i1 %cond, label %t, label %f
t:
  %t1 = add i32 %x3, %a
  %t2 = xor i32 %t1, -559038737
  %tz = zext i32 %t2 to i64
  %t3 = add i64 %c, %tz
  %t4 = mul i64 %t3, 6364136223846793005
  br label %join
f:
  %f1 = sub i32 %x3, %b
  %f2 = mul i32 %f1, 29
  %fz = zext i32 %f2 to i64
  %f3 = xor i64 %c, %fz
  %f4 = add i64 %f3, 1311768467463790320
  br label %join
join:
  %jv = phi i64 [ %t4, %t ], [ %f4, %f ]
  %j2 = xor i64 %jv, %c
  %j3 = add i64 %j2, 42
  ret i64 %j3
}
"#;
        let orig = parse(&context, ir);
        util::set_native_test_target(&orig);
        let run_seed = |seed: u64| -> (Module<'_>, String) {
            let mut m = parse(&context, ir);
            util::set_native_test_target(&m);
            let stats = transform_with_config(
                &mut m,
                &mut StdRng::seed_from_u64(seed),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: false,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: false,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            m.verify().unwrap();
            let txt = m.print_to_string().to_string();
            (m, txt)
        };

        let (obf42, ir42) = run_seed(42);
        let (obf77, ir77) = run_seed(77);

        // Encrypted stack context stores + 2nd-round Feistel/XorM must be present.
        assert!(
            ir42.contains("vm.rc32.e")
                && ir42.contains("vm.wc.e")
                && ir42.contains("vm.pc.ai.e")
                && ir42.contains("vm.rm.fxs")
                && ir42.contains("vm.rm.xm2"),
            "expected encrypted rctx/wctx/pctx stores and seeded Feistel/XorM"
        );
        // Seeded Feistel salt & shifts must differ across module seeds.
        let fxs_42 = ir42
            .lines()
            .find(|l| l.contains(".fxs = xor "))
            .expect("expected seeded Feistel salt");
        let fxs_77 = ir77
            .lines()
            .find(|l| l.contains(".fxs = xor "))
            .expect("expected seeded Feistel salt");
        assert_ne!(
            fxs_42, fxs_77,
            "seeded Feistel parameters must vary across module seeds"
        );

        let ee_orig = orig
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee42 = obf42
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee77 = obf77
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let f_orig = unsafe {
            ee_orig
                .get_function::<unsafe extern "C" fn(u32, u32, u64) -> u64>("ctx_feistel_oracle")
                .unwrap()
        };
        let f42 = unsafe {
            ee42.get_function::<unsafe extern "C" fn(u32, u32, u64) -> u64>("ctx_feistel_oracle")
                .unwrap()
        };
        let f77 = unsafe {
            ee77.get_function::<unsafe extern "C" fn(u32, u32, u64) -> u64>("ctx_feistel_oracle")
                .unwrap()
        };
        for &(a, b, c) in &[
            (0u32, 0u32, 0u64),
            (1, 2, 3),
            (0x1234_5678, 0x9abc_def0, 0xfeed_face_cafe_babe),
            (0xffff_ffff, 0x8000_0000, 0x0102_0304_0506_0708),
        ] {
            let exp = unsafe { f_orig.call(a, b, c) };
            assert_eq!(unsafe { f42.call(a, b, c) }, exp, "seed 42 mismatch");
            assert_eq!(unsafe { f77.call(a, b, c) }, exp, "seed 77 mismatch");
        }
    }

    #[test]
    fn six_variant_permuted_arg_vm_read_helpers_basekey_effkey_and_ret_scrubber_execute_exactly() {
        let ir = r#"
define i64 @read_6v_oracle(i32 noundef %a, i32 noundef %b, i32 noundef %c, i64 noundef %d) noinline "lyra.vm.force" {
entry:
  %t0 = add i32 %a, %b
  %t1 = xor i32 %t0, %c
  %t2 = mul i32 %t1, 73
  %t3 = sub i32 %t2, %a
  %t4 = or i32 %t3, 17
  %t5 = add i32 %t4, %b
  %t6 = xor i32 %t5, %t0
  %t7 = mul i32 %t6, 31
  %t8 = sub i32 %t7, %c
  %t9 = add i32 %t8, %t2
  %ta = xor i32 %t9, %t4
  %tb = mul i32 %ta, 19
  %tc = add i32 %tb, %t6
  %td = xor i32 %tc, %t8
  %te = sub i32 %td, %t1
  %tf = add i32 %te, %t3
  %cmp = icmp ne i32 %a, %b
  br i1 %cmp, label %hi, label %lo
hi:
  %h0 = mul i32 %tf, 13
  %h1 = xor i32 %h0, %t5
  %h2 = add i32 %h1, %t7
  %h3 = sub i32 %h2, %t9
  %h4 = xor i32 %h3, %tb
  %h5 = add i32 %h4, %td
  %hz = zext i32 %h5 to i64
  %h6 = xor i64 %hz, %d
  %h7 = mul i64 %h6, 97
  %h8 = add i64 %h7, %d
  br label %done
lo:
  %l0 = mul i32 %tf, 29
  %l1 = add i32 %l0, %t6
  %l2 = xor i32 %l1, %t8
  %l3 = sub i32 %l2, %ta
  %l4 = add i32 %l3, %tc
  %l5 = xor i32 %l4, %te
  %lz = zext i32 %l5 to i64
  %l6 = add i64 %lz, %d
  %l7 = xor i64 %l6, 123456789012345
  %l8 = mul i64 %l7, 41
  br label %done
done:
  %res = phi i64 [ %h8, %hi ], [ %l8, %lo ]
  ret i64 %res
}
"#;
        let ctx = Context::create();
        let ref_mod = parse(&ctx, ir);
        util::set_native_test_target(&ref_mod);
        let mut obf = parse(&ctx, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: false,
                skip_loops: false,
                outline_loops: false,
                shared_engine: false,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: true,
                max_functions: 4,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.functions, 1);
        obf.verify().unwrap();

        let ir_out = obf.print_to_string().to_string();
        let read_variants = (0..6)
            .filter(|&v| {
                let sym = if v == 0 {
                    "@__lyra_vm_read_32(".to_string()
                } else {
                    format!("@__lyra_vm_read_32_v{v}(")
                };
                ir_out.contains(&sym)
            })
            .count();
        assert!(
            read_variants >= 5,
            "expected >=5 polymorphic 32-bit reader variants (>4 x86-64 DRs), got {read_variants}"
        );
        assert!(
            ir_out.contains("vm.rd.scrub") && ir_out.contains("vm.rk.bkm"),
            "expected scratch-register ret scrubber (vm.rd.scrub) and PoolCtx[6] BaseKey EffKey mixing (vm.rk.bkm)"
        );
        if ir_out.contains("define internal fastcc { i32, i32 } @__lyra_vm_read_32_v1(") {
            assert!(
                ir_out.contains("define internal fastcc { i32, i32 } @__lyra_vm_read_32_v1(i32 "),
                "v1 reader must permute its arguments so ptr %pctx is not arg 0"
            );
        }

        type OracleFn = unsafe extern "C" fn(u32, u32, u32, u64) -> u64;
        let ee_ref = ref_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let ee_obf = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let f_ref = unsafe { ee_ref.get_function::<OracleFn>("read_6v_oracle") }.unwrap();
        let f_obf = unsafe { ee_obf.get_function::<OracleFn>("read_6v_oracle") }.unwrap();
        for &(a, b, c, d) in &[
            (1u32, 2u32, 3u32, 0x0123_4567_89ab_cdef_u64),
            (7u32, 7u32, 0xffff_ffff_u32, 0xdead_beef_cafe_babe_u64),
            (0x8000_0001_u32, 0x7fff_fffe_u32, 0x1234_5678_u32, 0u64),
            (0u32, 0u32, 0u32, u64::MAX),
        ] {
            assert_eq!(
                unsafe { f_obf.call(a, b, c, d) },
                unsafe { f_ref.call(a, b, c, d) },
                "parity mismatch for ({a:#x}, {b:#x}, {c:#x}, {d:#x})"
            );
        }
    }

    #[test]
    fn six_variant_a2b_and_write_helpers_scrub_ret_and_eliminate_plaintext_key_spills() {
        let ir = r#"
define internal i32 @a2b_write_6v_sub(i32 noundef %x, i32 noundef %y, i32 noundef %z) noinline "lyra.vm.force" {
entry:
  %m0 = mul i32 %x, 37
  %a0 = add i32 %m0, %y
  %s0 = ashr i32 %a0, 3
  %x0 = xor i32 %s0, %z
  %b0 = sub i32 %x0, %x
  %k0 = and i32 %b0, 1073741823
  %m1 = mul i32 %k0, 19
  %a1 = add i32 %m1, %z
  %s1 = shl i32 %a1, 2
  %o1 = or i32 %s1, %y
  %r1 = sub i32 %o1, %m0
  ret i32 %r1
}

define internal i32 @a2b_write_6v_sub2(i32 noundef %x, i32 noundef %y, i32 noundef %z) noinline "lyra.vm.force" {
entry:
  %p0 = add i32 %x, %z
  %q0 = lshr i32 %p0, 4
  %r0 = mul i32 %q0, 29
  %s0 = sub i32 %r0, %y
  %t0 = and i32 %s0, 536870911
  %u0 = add i32 %t0, %x
  %v0 = shl i32 %u0, 1
  %w0 = xor i32 %v0, %z
  %z0 = sub i32 %w0, %p0
  ret i32 %z0
}

define i32 @a2b_write_6v_oracle(i32 noundef %a, i32 noundef %b, i32 noundef %c, i32 noundef %d) noinline "lyra.vm.force" {
entry:
  %t0 = add i32 %a, %b
  %t1 = and i32 %t0, %c
  %t2 = add i32 %t1, %d
  %t3 = lshr i32 %t2, 3
  %t4 = sub i32 %t3, %a
  %t5 = or i32 %t4, %b
  %h1 = call i32 @a2b_write_6v_sub(i32 %t5, i32 %c, i32 %d)
  %h2 = call i32 @a2b_write_6v_sub2(i32 %h1, i32 %a, i32 %b)
  %s0 = and i32 %h2, 3
  switch i32 %s0, label %c3 [
    i32 0, label %c0
    i32 1, label %c1
    i32 2, label %c2
  ]
c0:
  %a0 = add i32 %h2, %b
  %a1 = lshr i32 %a0, 4
  %a2 = add i32 %a1, %c
  %a3 = and i32 %a2, 2147483647
  %a4 = sub i32 %a3, %d
  %a5 = or i32 %a4, %t0
  br label %join
c1:
  %b0 = sub i32 %h2, %c
  %b1 = lshr i32 %b0, 5
  %b2 = add i32 %b1, %a
  %b3 = and i32 %b2, 1073741823
  %b4 = add i32 %b3, %d
  %b5 = or i32 %b4, %t1
  br label %join
c2:
  %d0 = add i32 %h2, %d
  %d1 = lshr i32 %d0, 2
  %d2 = sub i32 %d1, %b
  %d3 = and i32 %d2, 536870911
  %d4 = add i32 %d3, %c
  %d5 = or i32 %d4, %t2
  br label %join
c3:
  %e0 = sub i32 %h2, %a
  %e1 = lshr i32 %e0, 6
  %e2 = add i32 %e1, %b
  %e3 = and i32 %e2, 268435455
  %e4 = sub i32 %e3, %c
  %e5 = or i32 %e4, %t3
  br label %join
join:
  %j = phi i32 [ %a5, %c0 ], [ %b5, %c1 ], [ %d5, %c2 ], [ %e5, %c3 ]
  %f0 = add i32 %j, %t4
  %f1 = lshr i32 %f0, 1
  %f2 = add i32 %f1, %d
  %f3 = and i32 %f2, 134217727
  %f4 = sub i32 %f3, %b
  ret i32 %f4
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let mut obf = parse(&ctx, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(42),
            None,
            VmConfig {
                superinstructions: false,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: true,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: true,
                max_functions: 4,
            },
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.functions, 3);
        obf.verify().unwrap();

        let ir_out = obf.print_to_string().to_string();
        assert!(
            ir_out.contains("@__lyra_vm_a2b_32(")
                && ir_out.contains("vm.a2b.g.ord")
                && ir_out.contains("vm.a2b.scrub"),
            "expected zero-coexistence fence and ret scratch scrubber in @__lyra_vm_a2b_32"
        );
        assert!(
            ir_out.contains("@__lyra_vm_write_32(") && ir_out.contains("vm.rd.scrub"),
            "expected ret scratch scrubber in @__lyra_vm_write_32"
        );
        assert!(
            ir_out.contains("vm.sperm.sm") && ir_out.contains("vm.aff.a.ld"),
            "expected on-demand encrypted-stack key reload in threaded VM body"
        );

        let a2b_variants = ["", "_v1", "_v2", "_v3", "_v4", "_v5"]
            .iter()
            .filter(|sfx| ir_out.contains(&format!("@__lyra_vm_a2b_32{sfx}(")))
            .count();
        let write_variants = ["", "_v1", "_v2", "_v3", "_v4", "_v5"]
            .iter()
            .filter(|sfx| ir_out.contains(&format!("@__lyra_vm_write_32{sfx}(")))
            .count();
        assert!(
            a2b_variants >= 3 && write_variants >= 3,
            "expected multiple polymorphic A2B ({a2b_variants}) and write ({write_variants}) helper variants"
        );

        type OracleFn = unsafe extern "C" fn(i32, i32, i32, i32) -> i32;
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_ee = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let fp = unsafe { plain_ee.get_function::<OracleFn>("a2b_write_6v_oracle") }.unwrap();
        let fo = unsafe { obf_ee.get_function::<OracleFn>("a2b_write_6v_oracle") }.unwrap();
        for &(a, b, c, d) in &[
            (0, 0, 0, 0),
            (1, 2, 3, 4),
            (-12345, 67890, 0x1357_2468_u32 as i32, -999_999),
            (i32::MAX, i32::MIN, 0x55aa_55aa_u32 as i32, 42),
            (0x76c4_a3e9_u32 as i32, 0xb562_f837_u32 as i32, 17, 251),
        ] {
            assert_eq!(
                unsafe { fo.call(a, b, c, d) },
                unsafe { fp.call(a, b, c, d) },
                "6-variant A2B/write + encrypted-reload mismatch on ({a},{b},{c},{d})"
            );
        }
    }

    #[test]
    fn encrypted_dctx_encoded_thphys_and_seeded_effkey_shifts_execute_and_vary_across_seeds() {
        let ir = r#"
define internal i32 @dctx_sub1(i32 noundef %x, i32 noundef %y, i32 noundef %z) noinline "lyra.vm.force" {
entry:
  %a = add i32 %x, %y
  %b = xor i32 %a, %z
  %c = mul i32 %b, 37
  %d = lshr i32 %c, 3
  %e = sub i32 %d, %x
  %f = or i32 %e, %y
  %g = add i32 %f, %z
  ret i32 %g
}

define internal i32 @dctx_sub2(i32 noundef %x, i32 noundef %y, i32 noundef %z) noinline "lyra.vm.force" {
entry:
  %a = sub i32 %x, %z
  %b = mul i32 %a, 29
  %c = and i32 %b, 1073741823
  %d = add i32 %c, %y
  %e = shl i32 %d, 2
  %f = xor i32 %e, %x
  ret i32 %f
}

define i32 @dctx_oracle(i32 noundef %a, i32 noundef %b, i32 noundef %c, i32 noundef %d) noinline "lyra.vm.force" {
entry:
  %h1 = call i32 @dctx_sub1(i32 %a, i32 %b, i32 %c)
  %h2 = call i32 @dctx_sub2(i32 %h1, i32 %d, i32 %a)
  %sel = and i32 %h2, 3
  switch i32 %sel, label %s3 [
    i32 0, label %s0
    i32 1, label %s1
    i32 2, label %s2
  ]
s0:
  %x0 = add i32 %h2, %b
  %x1 = xor i32 %x0, %c
  br label %done
s1:
  %y0 = sub i32 %h2, %c
  %y1 = add i32 %y0, %d
  br label %done
s2:
  %z0 = mul i32 %h2, 13
  %z1 = xor i32 %z0, %a
  br label %done
s3:
  %w0 = lshr i32 %h2, 4
  %w1 = add i32 %w0, %b
  br label %done
done:
  %r = phi i32 [ %x1, %s0 ], [ %y1, %s1 ], [ %z1, %s2 ], [ %w1, %s3 ]
  %out = xor i32 %r, %h1
  ret i32 %out
}
"#;
        let run_seed = |seed: u64| -> String {
            let ctx = Context::create();
            let plain = parse(&ctx, ir);
            util::set_native_test_target(&plain);
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let stats = transform_with_config(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                VmConfig {
                    superinstructions: false,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: true,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 3);
            obf.verify().unwrap();
            let ir_out = obf.print_to_string().to_string();
            assert!(
                ir_out.contains("%vm.dctx = alloca [12 x i32]")
                    && ir_out.contains("vm.thp.enc")
                    && ir_out.contains("vm.thp.dec")
                    && ir_out.contains("vm.thk.enc")
                    && ir_out.contains("vm.dc.oc"),
                "expected encrypted vm.dctx and encoded ThPhysSlot/ThPcKeySlot"
            );
            assert!(
                !ir_out.contains("%vm.rk.sh = lshr i32 %vm.rk.a, 15"),
                "hardcoded lshr i32 15 fingerprint must not appear in emitVmReadEffectiveKey"
            );
            assert!(
                !ir_out.contains("%vm.msk.sh = lshr i64 %vm.msk.st, 17"),
                "hardcoded lshr i64 17 fingerprint must not appear in NextDynMask"
            );

            type OracleFn = unsafe extern "C" fn(i32, i32, i32, i32) -> i32;
            let plain_ee = plain
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fp = unsafe { plain_ee.get_function::<OracleFn>("dctx_oracle") }.unwrap();
            let fo = unsafe { obf_ee.get_function::<OracleFn>("dctx_oracle") }.unwrap();
            for &(a, b, c, d) in &[
                (0, 0, 0, 0),
                (1, 2, 3, 4),
                (-42, 999, 0x1234_5678, -0x0102_0304),
                (i32::MAX, i32::MIN, 0x55aa_33cc, 77),
            ] {
                assert_eq!(
                    unsafe { fo.call(a, b, c, d) },
                    unsafe { fp.call(a, b, c, d) },
                    "dctx/thphys/seeded-shift parity mismatch at seed {seed} for ({a},{b},{c},{d})"
                );
            }
            ir_out
        };
        let ir1 = run_seed(11);
        let ir2 = run_seed(97);
        assert_ne!(
            ir1, ir2,
            "vm.dctx and seeded shift schedules must vary across seeds"
        );
    }

    #[test]
    fn split_xorm_zero_materialization_commits_execute_exactly() {
        let ir = r#"
define internal i32 @split_xorm_sub(i32 noundef %x, i32 noundef %y, i32 noundef %c) noinline "lyra.vm.force" {
entry:
  %a = mul i32 %x, 37
  %b = xor i32 %a, %y
  %d = add i32 %b, %c
  %e = lshr i32 %d, 5
  %f = sub i32 %d, %e
  %g = or i32 %f, 1
  ret i32 %g
}

define i64 @split_xorm_oracle(i32 noundef %a, i32 noundef %b, i32 noundef %c) noinline "lyra.vm.force" {
entry:
  %h = call i32 @split_xorm_sub(i32 %a, i32 %b, i32 %c)
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %i.next, %latch ]
  %x = phi i32 [ %h, %entry ], [ %x.next, %latch ]
  %y = phi i32 [ %b, %entry ], [ %y.next, %latch ]
  %acc = phi i64 [ 0, %entry ], [ %acc.next, %latch ]
  %t0 = mul i32 %x, 31
  %t1 = xor i32 %t0, %y
  %t2 = add i32 %t1, %c
  %t3 = sub i32 %t2, %i
  %t4 = and i32 %t3, 1
  %cond = icmp ne i32 %t4, 0
  br i1 %cond, label %odd, label %even

odd:
  %xo = xor i32 %t3, 19937
  %xoz = zext i32 %xo to i64
  %ao = add i64 %acc, %xoz
  br label %latch

even:
  %xe = add i32 %t3, 65537
  %xez = zext i32 %xe to i64
  %ae = xor i64 %acc, %xez
  br label %latch

latch:
  %x.next = phi i32 [ %xo, %odd ], [ %xe, %even ]
  %acc.next = phi i64 [ %ao, %odd ], [ %ae, %even ]
  %y.next = add i32 %y, %t3
  %i.next = add i32 %i, 1
  %done = icmp eq i32 %i.next, 14
  br i1 %done, label %exit, label %loop

exit:
  %xz = zext i32 %x.next to i64
  %yz = zext i32 %y.next to i64
  %r0 = xor i64 %acc.next, %xz
  %r1 = add i64 %r0, %yz
  ret i64 %r1
}
"#;
        type OracleFn = unsafe extern "C" fn(i32, i32, i32) -> i64;
        for &seed in &[7u64, 42u64] {
            let ctx = Context::create();
            let plain = parse(&ctx, ir);
            util::set_native_test_target(&plain);
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let stats = transform_with_config(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                VmConfig {
                    superinstructions: false,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: true,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 2);
            obf.verify().unwrap();
            let ir_out = obf.print_to_string().to_string();
            assert!(
                ir_out.contains("vm.cm.pa")
                    && ir_out.contains("vm.cm.sk.ord")
                    && ir_out.contains("vm.cm.pb"),
                "inline vm.commit must split XorM across =r,0,r fences without materializing XorM"
            );
            assert!(
                ir_out.contains("vm.ww.pa")
                    && ir_out.contains("vm.ww.sk.ord")
                    && ir_out.contains("vm.ww.pb"),
                "@__lyra_vm_write_* must split XorM across =r,0,r fences without materializing XorM"
            );
            let plain_ee = plain
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fp = unsafe { plain_ee.get_function::<OracleFn>("split_xorm_oracle") }.unwrap();
            let fo = unsafe { obf_ee.get_function::<OracleFn>("split_xorm_oracle") }.unwrap();
            for &(a, b, c) in &[
                (0, 0, 0),
                (1, 2, 3),
                (-12345, 67890, 0x55aa_1234),
                (i32::MAX, i32::MIN, -1),
            ] {
                assert_eq!(
                    unsafe { fo.call(a, b, c) },
                    unsafe { fp.call(a, b, c) },
                    "split-XorM commit parity mismatch at seed {seed} for ({a},{b},{c})"
                );
            }
        }
    }

    #[test]
    fn permuted_ioframe_cross_blinded_mul_ops_and_clang_one_index_tbaa_array_upgrade_execute_exactly(
    ) {
        type OracleFn = unsafe extern "C" fn(u32, u32, u32) -> u32;
        let ir = r#"
@LEGACY_LUT = internal unnamed_addr constant [16 x i32] [
  i32 -1707254159, i32 797229497, i32 -417635283, i32 1285425747,
  i32 -1251805129, i32 491235781, i32 -2082073989, i32 1621708175,
  i32 -730057195, i32 998369703, i32 -249197493, i32 1992598505,
  i32 240745315, i32 -1460460335, i32 1387696359, i32 -921811037
], align 16

define i32 @lut_mix_entry(i32 %x, i32 %y, i32 %z) noinline {
entry:
  %a0 = xor i32 %x, 1992598505
  %b0 = add i32 %y, 1285425747
  %c0 = mul i32 %z, 1547338215
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %inext, %loop ]
  %a = phi i32 [ %a0, %entry ], [ %anext, %loop ]
  %b = phi i32 [ %b0, %entry ], [ %bnext, %loop ]
  %c = phi i32 [ %c0, %entry ], [ %cnext, %loop ]
  %k0 = xor i32 %a, %i
  %idx0 = and i32 %k0, 15
  %idx0_64 = zext nneg i32 %idx0 to i64
  %gep0 = getelementptr inbounds nuw [4 x i8], ptr @LEGACY_LUT, i64 %idx0_64
  %u = load i32, ptr %gep0, align 4, !tbaa !0
  %k1 = add i32 %b, %i
  %idx1 = and i32 %k1, 15
  %idx1_64 = zext nneg i32 %idx1 to i64
  %gep1 = getelementptr inbounds nuw [4 x i8], ptr @LEGACY_LUT, i64 %idx1_64
  %v = load i32, ptr %gep1, align 4, !tbaa !0
  %p = mul i32 %a, %u
  %q = sub i32 %c, %v
  %anext = xor i32 %p, %q
  %bnext = add i32 %b, %anext
  %cnext = xor i32 %c, %bnext
  %inext = add nuw nsw i32 %i, 1
  %done = icmp eq i32 %inext, 6
  br i1 %done, label %exit, label %loop

exit:
  %r0 = xor i32 %anext, %bnext
  %r1 = add i32 %r0, %cnext
  ret i32 %r1
}

define i32 @lut_mix_peer(i32 %x, i32 %y, i32 %z) noinline {
entry:
  %t0 = call i32 @lut_mix_entry(i32 %x, i32 %y, i32 %z)
  %t1 = mul i32 %t0, 666066193
  %t2 = xor i32 %t1, %x
  %t3 = sub i32 %t2, %y
  %t4 = add i32 %t3, %z
  ret i32 %t4
}

!0 = !{!1, !1, i64 0}
!1 = !{!"int", !2, i64 0}
!2 = !{!"omnipotent char", !3, i64 0}
!3 = !{!"Simple C/C++ TBAA"}
"#;
        let cfg = VmConfig {
            superinstructions: true,
            handler_diversify: true,
            keyed_bytecode: true,
            handler_nonlinear: true,
            opaque_dispatch: true,
            threaded_dispatch: true,
            skip_loops: false,
            outline_loops: false,
            shared_engine: true,
            inline_callees: true,
            outline_islands: false,
            stack_bytecode: true,
            max_functions: 8,
        };
        for &seed in &[7u64, 42u64] {
            let ctx = Context::create();
            let plain = parse(&ctx, ir);
            util::set_native_test_target(&plain);
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            // Run non-indexed array-encode first (simulating legacy single-byte
            // XOR fallback), then verify `virtualize` upgrades the 1-index TBAA
            // loads into `VLoadMaskedTable` (`__rt_mt_*`) and erases `@LEGACY_LUT`.
            crate::obfuscator::array_encoding::apply(&ctx, &mut obf).unwrap();
            let stats = transform_with_config(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                cfg,
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 2);
            assert!(
                stats.masked_table_loads >= 2,
                "1-index [4 x i8] TBAA legacy array-encoded loads must upgrade into VLoadMaskedTable"
            );
            obf.verify().unwrap();
            let ir_out = obf.print_to_string().to_string();
            assert!(
                !ir_out.contains("@LEGACY_LUT"),
                "superseded single-byte-XOR @LEGACY_LUT must be erased once VLoadMaskedTable replaces all uses"
            );
            assert!(
                ir_out.contains("@__rt_mt_"),
                "upgraded VLoadMaskedTable must emit per-row Feistel __rt_mt_* table"
            );
            assert!(
                ir_out.contains("vs.ea") && ir_out.contains("vs.eb") && ir_out.contains("vs.era"),
                "shared engine IoFrame must affine-key both shares of inputs and returns"
            );
            assert!(
                ir_out.contains("vm.mop.ord") || ir_out.contains("vm.ms.ord"),
                "masked Mul must apply live dynamic odd (S, S^-1) re-blinding across =r,0,r fence"
            );
            let plain_ee = plain
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fp = unsafe { plain_ee.get_function::<OracleFn>("lut_mix_peer") }.unwrap();
            let fo = unsafe { obf_ee.get_function::<OracleFn>("lut_mix_peer") }.unwrap();
            for &(x, y, z) in &[
                (0, 0, 0),
                (1, 2, 3),
                (0x00ab_cdef, 0x1234_5678, 0x9abc_def0),
                (u32::MAX, 0x8000_0001, 0x5555_aaaa),
            ] {
                assert_eq!(
                    unsafe { fo.call(x, y, z) },
                    unsafe { fp.call(x, y, z) },
                    "PR #224 parity mismatch at seed {seed} for ({x:#x},{y:#x},{z:#x})"
                );
            }
        }
    }

    #[test]
    fn per_member_hot_block_switch_pf_eliminated_row_slot_and_fisher_yates_poly_vload_execute_exactly(
    ) {
        type DispatchFn = unsafe extern "C" fn(u64, u32) -> u32;
        type LoopFn = unsafe extern "C" fn(u32, u32) -> u32;
        let ir = r#"
@SECRET_LUT = internal unnamed_addr constant [16 x i32] [
  i32 -1707254159, i32 797229497, i32 -417635283, i32 1285425747,
  i32 -1251805129, i32 491235781, i32 -2082074053, i32 1621708175,
  i32 -730057195, i32 998369703, i32 -249197493, i32 1992598505,
  i32 240745315, i32 -1460460335, i32 1387696359, i32 -921811037
], align 16

define internal fastcc i32 @hot_lut_leaf(i32 noundef %a, i32 noundef %b) noinline {
entry:
  %i0 = and i32 %a, 15
  %i1 = and i32 %b, 15
  %z0 = zext nneg i32 %i0 to i64
  %z1 = zext nneg i32 %i1 to i64
  %p0 = getelementptr inbounds nuw [4 x i8], ptr @SECRET_LUT, i64 %z0
  %p1 = getelementptr inbounds nuw [4 x i8], ptr @SECRET_LUT, i64 %z1
  %v0 = load i32, ptr %p0, align 4
  %v1 = load i32, ptr %p1, align 4
  %m = mul i32 %v0, 666066193
  %x = xor i32 %m, %v1
  %r = add i32 %x, %a
  ret i32 %r
}

define i32 @loop_caller(i32 noundef %x, i32 noundef %y) noinline {
entry:
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i32 [ %x, %entry ], [ %nacc, %loop ]
  %t = xor i32 %acc, %i
  %step = call fastcc i32 @hot_lut_leaf(i32 noundef %t, i32 noundef %y)
  %nacc = add i32 %step, %acc
  %ni = add nuw nsw i32 %i, 1
  %done = icmp eq i32 %ni, 4
  br i1 %done, label %exit, label %loop
exit:
  ret i32 %nacc
}

define i32 @cold_key_dispatch(i64 noundef %k, i32 noundef %sub) noinline {
entry:
  %lo = trunc i64 %k to i32
  %hs = lshr i64 %k, 32
  %hi = trunc i64 %hs to i32
  switch i64 %k, label %def [
    i64 -7187999375440681141, label %s0
    i64 3061765929672859737, label %s1
    i64 -1938680365920208095, label %s2
  ]
s0:
  switch i32 %sub, label %s0d [
    i32 1797096675, label %s0a
    i32 1118396183, label %s0b
  ]
s0a:
  ret i32 -414409949
s0b:
  %r0b = call fastcc i32 @hot_lut_leaf(i32 noundef %lo, i32 noundef %sub)
  ret i32 %r0b
s0d:
  %x0d = xor i32 %lo, %sub
  ret i32 %x0d
s1:
  %r1 = call fastcc i32 @hot_lut_leaf(i32 noundef %hi, i32 noundef %lo)
  ret i32 %r1
s2:
  %a2 = add i32 %lo, %hi
  %x2 = xor i32 %a2, %sub
  ret i32 %x2
def:
  %xd = xor i32 %lo, %hi
  %rd = add i32 %xd, %sub
  ret i32 %rd
}
"#;
        let cfg = VmConfig {
            superinstructions: true,
            handler_diversify: true,
            keyed_bytecode: true,
            handler_nonlinear: true,
            opaque_dispatch: true,
            threaded_dispatch: true,
            skip_loops: false,
            outline_loops: false,
            shared_engine: true,
            inline_callees: true,
            outline_islands: false,
            stack_bytecode: true,
            max_functions: 8,
        };
        // Exercise 4 distinct seeds to cover all 4 VLoadMaskedTable cipher families.
        for &seed in &[0_u64, 1, 42, 99] {
            let ctx = Context::create();
            let plain = parse(&ctx, ir);
            util::set_native_test_target(&plain);
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);

            let stats = transform_with_config(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                cfg,
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert!(
                stats.shared_engines >= 1 && stats.shared_engine_functions >= 3,
                "expected unified shared engine across cold dispatch + hot loop cluster (seed {seed})"
            );
            obf.verify().unwrap();
            let ir_out = obf.print_to_string().to_string();
            assert!(
                ir_out.contains("vm.pf.swp") && ir_out.contains("vm.pf.sw.eq"),
                "cold shared-engine member switches must emit RSA-512 SwitchCasePf despite hot sibling member (seed {seed})"
            );
            assert!(
                ir_out.contains("vm.dk.sw.pc"),
                "SwitchCasePf must bind MatchPC via Tier 71 dark-branch one-way hash (seed {seed})"
            );
            assert!(
                !ir_out.contains("vm.th.row.slot"),
                "raw bytecode record pointer stack slot vm.th.row.slot must be eliminated (seed {seed})"
            );
            assert!(
                ir_out.contains("vm.thpt.enc") && ir_out.contains("vm.dc.dynx"),
                "ThPathSlot and DCtx slots 0..5 must be encrypted with live ThPhysMask (seed {seed})"
            );
            assert!(
                ir_out.contains("@__rt_mp_") && ir_out.contains("@__rt_mt_"),
                "VLoadMaskedTable must emit masked Fisher-Yates permutation table __rt_mp_* and __rt_mt_* (seed {seed})"
            );

            let plain_ee = plain
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let dp = unsafe { plain_ee.get_function::<DispatchFn>("cold_key_dispatch") }.unwrap();
            let do_ = unsafe { obf_ee.get_function::<DispatchFn>("cold_key_dispatch") }.unwrap();
            let lp = unsafe { plain_ee.get_function::<LoopFn>("loop_caller") }.unwrap();
            let lo = unsafe { obf_ee.get_function::<LoopFn>("loop_caller") }.unwrap();

            for &(k, sub) in &[
                (0x9c3f_18a6_d520_e74b_u64, 0x6b1d_84e3_u32),
                (0x9c3f_18a6_d520_e74b_u64, 0x42a9_5f17_u32),
                (0x9c3f_18a6_d520_e74b_u64, 0x1111_2222_u32),
                (0x2a7d_93e4_1f8b_6059_u64, 0x0000_0042_u32),
                (0xe518_6c7a_904d_3b21_u64, 0xdead_beef_u32),
                (0x1234_5678_9abc_def0_u64, 0x0000_0007_u32),
            ] {
                assert_eq!(
                    unsafe { do_.call(k, sub) },
                    unsafe { dp.call(k, sub) },
                    "cold_key_dispatch parity mismatch at seed {seed} for ({k:#x},{sub:#x})"
                );
            }
            for &(x, y) in &[(0_u32, 0_u32), (0x1234_5678, 0x9abc_def0), (u32::MAX, 13)] {
                assert_eq!(
                    unsafe { lo.call(x, y) },
                    unsafe { lp.call(x, y) },
                    "loop_caller parity mismatch at seed {seed} for ({x:#x},{y:#x})"
                );
            }
        }
    }

    #[test]
    fn masked_vcall_demoted_allocas_read_split_xorm_encoded_th_slots_and_live_rctx_execute_exactly()
    {
        type LoopFn = unsafe extern "C" fn(u32, u32) -> u32;
        let ir = r#"
define internal fastcc i32 @step_leaf(i32 noundef %a, i32 noundef %b) noinline {
entry:
  %m = mul i32 %a, 1547338215
  %x = xor i32 %m, %b
  %s = add i32 %x, 1285425747
  ret i32 %s
}

define i32 @vcall_loop_acc(i32 noundef %x, i32 noundef %y) noinline {
entry:
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %a = phi i32 [ %x, %entry ], [ %na, %loop ]
  %b = phi i32 [ %y, %entry ], [ %nb, %loop ]
  %k = xor i32 %a, %i
  %t = call fastcc i32 @step_leaf(i32 noundef %k, i32 noundef %b)
  %na = add i32 %t, %a
  %nb = xor i32 %b, %na
  %ni = add nuw nsw i32 %i, 1
  %done = icmp eq i32 %ni, 5
  br i1 %done, label %exit, label %loop
exit:
  %r = xor i32 %na, %nb
  ret i32 %r
}
"#;
        let cfg = VmConfig {
            superinstructions: true,
            handler_diversify: true,
            keyed_bytecode: true,
            handler_nonlinear: true,
            opaque_dispatch: true,
            threaded_dispatch: true,
            skip_loops: false,
            outline_loops: false,
            shared_engine: true,
            inline_callees: true,
            outline_islands: false,
            stack_bytecode: true,
            max_functions: 8,
        };
        for &seed in &[7u64, 42u64] {
            let ctx = Context::create();
            let plain = parse(&ctx, ir);
            util::set_native_test_target(&plain);
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let stats = transform_with_config(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                cfg,
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert!(stats.shared_engines >= 1 && stats.vcall_sites >= 1);
            obf.verify().unwrap();
            let ir_out = obf.print_to_string().to_string();
            assert!(
                ir_out.contains("vm.rm.pa") && ir_out.contains("vm.rm.pb"),
                "read helpers must split XorM across Stage 1/Stage 2 without materializing XorM (seed {seed})"
            );
            assert!(
                ir_out.contains("vm.thdc.enc")
                    && ir_out.contains("vm.thst.enc")
                    && ir_out.contains("vm.thtg.enc"),
                "ThDispSlot, ThStepSlot, and ThTagSlot must be encoded with live ThPhysMask (seed {seed})"
            );
            assert!(
                ir_out.contains("vm.rc32.dx") && ir_out.contains("vm.rc.dm"),
                "vm.rctx non-salt slots must be live-coupled to RegSalt (seed {seed})"
            );

            let plain_ee = plain
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fp = unsafe { plain_ee.get_function::<LoopFn>("vcall_loop_acc") }.unwrap();
            let fo = unsafe { obf_ee.get_function::<LoopFn>("vcall_loop_acc") }.unwrap();
            for &(x, y) in &[
                (0_u32, 0_u32),
                (1, 2),
                (0x1234_5678, 0x9abc_def0),
                (u32::MAX, 0x55aa_aa55),
            ] {
                assert_eq!(
                    unsafe { fo.call(x, y) },
                    unsafe { fp.call(x, y) },
                    "PR #226 parity mismatch at seed {seed} for ({x:#x},{y:#x})"
                );
            }
        }
    }

    #[test]
    fn virtualize_folded_const_icmp_never_merges_with_two_var_icmp() {
        // Regression for held-out Rust `core::str::trim_start_matches("0x")`
        // miscompilation: a 2-variable `icmp eq i64 %a, %b` planned before a
        // 1-constant `icmp eq i64 %x, -1` previously passed asymmetric
        // `sameOperation` / `sameSuperDagOp` and silently dropped the folded
        // `-1` operand (leaving Words[3] == 0 -> slot 0 = `%a`!).
        let ir = r#"
define i64 @mixed_icmp_probe(i64 %a, i64 %b, i64 %x, i64 %y) {
entry:
  %v1 = icmp eq i64 %a, %b
  %c1 = icmp eq i64 %x, -1
  %c2 = icmp eq i64 %y, 0
  %m1 = select i1 %v1, i64 100, i64 0
  %m2 = select i1 %c1, i64 20, i64 0
  %m3 = select i1 %c2, i64 3, i64 0
  %s1 = add i64 %m1, %m2
  %s2 = add i64 %s1, %m3
  br i1 %c1, label %t, label %f
t:
  %r1 = add i64 %s2, 7
  ret i64 %r1
f:
  %r2 = xor i64 %s2, %a
  ret i64 %r2
}
"#;
        type ProbeFn = unsafe extern "C" fn(i64, i64, i64, i64) -> i64;
        for &super_on in &[false, true] {
            let cfg = VmConfig {
                superinstructions: super_on,
                handler_diversify: super_on,
                keyed_bytecode: true,
                handler_nonlinear: super_on,
                opaque_dispatch: true,
                threaded_dispatch: super_on,
                skip_loops: false,
                outline_loops: false,
                shared_engine: false,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: false,
                max_functions: 4,
            };
            for &seed in &[0u64, 1u64, 77u64] {
                let ctx = Context::create();
                let plain = parse(&ctx, ir);
                util::set_native_test_target(&plain);
                let mut obf = parse(&ctx, ir);
                util::set_native_test_target(&obf);
                let stats = transform_with_config(
                    &mut obf,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    cfg,
                    &HashSet::new(),
                    None,
                )
                .unwrap();
                assert_eq!(stats.functions, 1);
                obf.verify().unwrap();
                let plain_ee = plain
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                let obf_ee = obf
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                let fp = unsafe { plain_ee.get_function::<ProbeFn>("mixed_icmp_probe") }.unwrap();
                let fo = unsafe { obf_ee.get_function::<ProbeFn>("mixed_icmp_probe") }.unwrap();
                for &(a, b, x, y) in &[
                    (2_i64, 3, -1, 0),
                    (2, 2, -1, 1),
                    (0, 0, 0, 0),
                    (5, 5, 5, -1),
                    (-1, 2, 2, 0),
                    (-1, -1, -1, 0),
                ] {
                    assert_eq!(
                        unsafe { fo.call(a, b, x, y) },
                        unsafe { fp.call(a, b, x, y) },
                        "folded-const icmp mismatch (super={super_on}, seed={seed}) for ({a},{b},{x},{y})"
                    );
                }
            }
        }
    }

    #[test]
    fn virtualize_unused_record_words_randomized_and_inline_dctx_enabled() {
        // 1. Standalone small threaded function (`Handlers <= 24`, `Records <= 40`,
        //    so `InlineAllVRegAccess == true`): must STILL emit encrypted `vm.dctx`
        //    (preventing plaintext stack spills of OpCombinedXor/OpAdd/OpMulInv).
        // 2. Shared 2-member VM engine: unused trailing bytecode record words must
        //    carry uniform seeded noise before SlotMask XOR so static mode
        //    analysis across fields 1..15 cannot recover `BaseKey ^ MemberBcKey`.
        let ir = r#"
define i32 @small_standalone(i32 %a, i32 %b) {
entry:
  %x = add i32 %a, %b
  %y = xor i32 %x, 12345
  %c = icmp eq i32 %y, 999
  br i1 %c, label %hit, label %miss
hit:
  %r1 = mul i32 %x, 3
  ret i32 %r1
miss:
  %r2 = sub i32 %y, %a
  ret i32 %r2
}
"#;
        type SmallFn = unsafe extern "C" fn(i32, i32) -> i32;
        let standalone_cfg = VmConfig {
            superinstructions: true,
            handler_diversify: true,
            keyed_bytecode: true,
            handler_nonlinear: true,
            opaque_dispatch: true,
            threaded_dispatch: true,
            skip_loops: false,
            outline_loops: false,
            shared_engine: false,
            inline_callees: false,
            outline_islands: false,
            stack_bytecode: false,
            max_functions: 4,
        };
        {
            let ctx = Context::create();
            let plain = parse(&ctx, ir);
            util::set_native_test_target(&plain);
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let stats = transform_with_config(
                &mut obf,
                &mut StdRng::seed_from_u64(133),
                None,
                standalone_cfg,
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            obf.verify().unwrap();
            let ir_out = obf.print_to_string().to_string();
            assert!(
                ir_out.contains("%vm.dctx = alloca [12 x i32]") && ir_out.contains("vm.dc.dynx"),
                "small InlineAllVRegAccess threaded VM function must emit encrypted vm.dctx"
            );
            let plain_ee = plain
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fp = unsafe { plain_ee.get_function::<SmallFn>("small_standalone") }.unwrap();
            let fo = unsafe { obf_ee.get_function::<SmallFn>("small_standalone") }.unwrap();
            for &(a, b) in &[(0, 0), (10, 20), (12345 ^ 999, 0), (-7, 42)] {
                assert_eq!(unsafe { fo.call(a, b) }, unsafe { fp.call(a, b) });
            }
        }

        let shared_ir = r#"
define i32 @shared_m0(i32 %a, i32 %b) {
entry:
  %s = add i32 %a, %b
  %t = xor i32 %s, 77
  %c = icmp ugt i32 %t, 10
  br i1 %c, label %hi, label %lo
hi:
  %r1 = mul i32 %t, 5
  ret i32 %r1
lo:
  %r2 = sub i32 %t, %b
  ret i32 %r2
}

define i32 @shared_m1(i32 %a, i32 %b) {
entry:
  %p = sub i32 %a, %b
  %q = xor i32 %p, 333
  %c = icmp eq i32 %q, 42
  br i1 %c, label %hi, label %lo
hi:
  %r1 = add i32 %q, 99
  ret i32 %r1
lo:
  %r2 = mul i32 %q, 7
  ret i32 %r2
}
"#;
        let shared_cfg = VmConfig {
            superinstructions: true,
            handler_diversify: true,
            keyed_bytecode: true,
            handler_nonlinear: true,
            opaque_dispatch: true,
            threaded_dispatch: true,
            skip_loops: false,
            outline_loops: false,
            shared_engine: true,
            inline_callees: false,
            outline_islands: false,
            stack_bytecode: false,
            max_functions: 8,
        };
        let ctx = Context::create();
        let plain = parse(&ctx, shared_ir);
        util::set_native_test_target(&plain);
        let mut obf = parse(&ctx, shared_ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(133),
            None,
            shared_cfg,
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.shared_engines, 1);
        obf.verify().unwrap();
        let ir_out = obf.print_to_string().to_string();
        // Extract exact `PcStride` (blinded in `vm.entry`) and `FieldStride`
        // (from `Field(1)`'s `vm.key.slot` add) and run the exact Keyguard
        // Step 69 attack: `Counter(W[base+k] ^ (phys*PcStride + k*FieldStride))`
        // across fields 1..15 of every row. Zero-padded unused words previously
        // yielded frequency 9..14 per row; randomized unused words must stay <= 3.
        let lines: Vec<&str> = ir_out.lines().collect();
        let pc_stride_a: u32 = lines
            .iter()
            .find_map(|l| {
                if !l.contains("%vm.pc.stride.opaque = call i32 asm") {
                    return None;
                }
                let start = l.rfind("(i32 ")? + 5;
                let end = l[start..].find(')')? + start;
                l[start..end].trim().parse::<i32>().ok().map(|v| v as u32)
            })
            .expect("expected blinded vm.pc.stride.opaque in shared VM IR");
        let pc_stride_b: u32 = lines
            .iter()
            .find_map(|l| {
                let marker = "%vm.pc.stride = xor i32 %vm.pc.stride.opaque, ";
                let pos = l.find(marker)?;
                l[pos + marker.len()..]
                    .trim()
                    .parse::<i32>()
                    .ok()
                    .map(|v| v as u32)
            })
            .expect("expected blinded vm.pc.stride xor in shared VM IR");
        let pc_stride = pc_stride_a ^ pc_stride_b;
        let field_stride: u32 = lines
            .windows(4)
            .find_map(|w| {
                if !w[0].contains("getelementptr inbounds i32, ptr ")
                    || !w[0].trim_end().ends_with(", i32 1")
                {
                    return None;
                }
                let add_line = w
                    .iter()
                    .find(|l| l.contains("vm.key.slot") && l.contains(" = add i32 "))?;
                let pos = add_line.rfind(", ")? + 2;
                add_line[pos..].trim().parse::<i32>().ok().map(|v| v as u32)
            })
            .expect("expected Field(1) keyed field stride in shared VM IR");
        let bc_lines: Vec<&str> = lines
            .iter()
            .copied()
            .filter(|l| {
                l.contains(".lyra.vm.bytecode =")
                    || (l.contains(".lyra.vm.bc.b") && l.contains(" = private "))
            })
            .collect();
        assert!(
            bc_lines.len() >= 3,
            "expected split SoA VM bytecode bank globals, got {}",
            bc_lines.len()
        );
        let mut total_rows = 0usize;
        let mut worst_freq = 0usize;
        let mut worst_top22_freq = 0usize;
        for bc_line in &bc_lines {
            let mut rows: Vec<Vec<u32>> = Vec::new();
            for seg in bc_line.split(" x i32] [").skip(1) {
                if let Some(end) = seg.find(']') {
                    let vals: Vec<u32> = seg[..end]
                        .split(',')
                        .filter_map(|tok| tok.trim().strip_prefix("i32 ")?.parse::<i32>().ok())
                        .map(|v| v as u32)
                        .collect();
                    if vals.len() >= 3 {
                        rows.push(vals);
                    }
                }
            }
            assert!(rows.len() >= 8, "expected shared VM bytecode bank rows");
            total_rows += rows.len();
            for (phys, row) in rows.iter().enumerate() {
                let kpc = (phys as u32).wrapping_mul(pc_stride);
                let mut counts = std::collections::HashMap::<u32, usize>::new();
                let mut top22 = std::collections::HashMap::<u32, usize>::new();
                for (col, &w) in row.iter().enumerate() {
                    let v = w ^ kpc.wrapping_add((col as u32).wrapping_mul(field_stride));
                    *counts.entry(v).or_insert(0) += 1;
                    *top22.entry(v & !0x3ffu32).or_insert(0) += 1;
                }
                if let Some(&mx) = counts.values().max() {
                    worst_freq = worst_freq.max(mx);
                }
                if let Some(&mx) = top22.values().max() {
                    worst_top22_freq = worst_top22_freq.max(mx);
                }
            }
        }
        assert!(total_rows >= 24, "expected split SoA bank rows");
        assert!(
            worst_freq <= 2 && worst_top22_freq <= 2,
            "VM bytecode words leaked BaseKey^MemberBcKey (full freq={worst_freq}, top22 freq={worst_top22_freq})"
        );

        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_ee = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        for name in ["shared_m0", "shared_m1"] {
            let fp = unsafe { plain_ee.get_function::<SmallFn>(name) }.unwrap();
            let fo = unsafe { obf_ee.get_function::<SmallFn>(name) }.unwrap();
            for &(a, b) in &[(0, 0), (15, 3), (42 ^ 333, 0), (-10, 25)] {
                assert_eq!(unsafe { fo.call(a, b) }, unsafe { fp.call(a, b) });
            }
        }

        // 3. Windows MSVC EH catchret bridge (`vm.inv.cret`) under encrypted
        //    `vm.dctx` must decode `ThPathSlot` via `LoadThPath` (`vm.thpt.dec`),
        //    never a raw unmasked load that corrupts path-entangled VPC on catch.
        let msvc_eh_ir = r#"
target triple = "x86_64-pc-windows-msvc"
target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"

declare i32 @__CxxFrameHandler3(...)
declare i32 @maybe_throw(i32)

define i32 @msvc_eh_dctx(i32 %x) personality ptr @__CxxFrameHandler3 {
entry:
  %r = invoke i32 @maybe_throw(i32 %x)
          to label %ok unwind label %cs
ok:
  %a = xor i32 %r, 4951
  br label %done
cs:
  %sw = catchswitch within none [label %cp] unwind to caller
cp:
  %pad = catchpad within %sw [ptr null, i32 64, ptr null]
  %cval = add i32 %x, 978
  catchret from %pad to label %done
done:
  %out = phi i32 [ %a, %ok ], [ %cval, %cp ]
  %res = add i32 %out, 1
  ret i32 %res
}
"#;
        let eh_ctx = Context::create();
        let mut eh_mod = parse(&eh_ctx, msvc_eh_ir);
        let eh_stats = transform_with_config(
            &mut eh_mod,
            &mut StdRng::seed_from_u64(46),
            None,
            standalone_cfg,
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(eh_stats.functions, 1);
        eh_mod.verify().unwrap();
        let eh_out = eh_mod.print_to_string().to_string();
        assert!(
            eh_out.contains("%vm.dctx = alloca [12 x i32]"),
            "MSVC EH threaded VM function must emit encrypted vm.dctx"
        );
        let cret_block = eh_out
            .split("vm.inv.cret:")
            .nth(1)
            .and_then(|s| s.split("\n\n").next())
            .expect("expected vm.inv.cret bridge block in MSVC EH VM IR");
        assert!(
            cret_block.contains("vm.thpt.dec"),
            "vm.inv.cret must decode ThPathSlot through LoadThPath (vm.thpt.dec):\n{cret_block}"
        );
    }

    #[test]
    fn shared_engine_strips_diassignid_and_leaves_no_private_bckey_decl() {
        // Regression for LLVM 23 debug-info IR (`-g`) containing `!DIAssignID`
        // + `#dbg_assign` records: cloning member bodies into a shared VM engine
        // must strip `!DIAssignID` so `verifyModule` never fails with
        // `DVRAssign not in same function as inst`, and temporary
        // `@__lyra_vm_bckey_op` must use ExternalLinkage and be erased cleanly.
        let ir = r#"
define i32 @dbg_m0(i32 %a, i32 %b) !dbg !7 {
entry:
  %slot = alloca i32, align 4, !DIAssignID !11
  #dbg_assign(i32 %a, !10, !DIExpression(), !11, ptr %slot, !DIExpression(), !12)
  store i32 %a, ptr %slot, align 4, !DIAssignID !13
  %v = load i32, ptr %slot, align 4
  %s = add i32 %v, %b
  %x = xor i32 %s, 77
  %c = icmp ugt i32 %x, 10
  br i1 %c, label %hi, label %lo
hi:
  %r1 = mul i32 %x, 3
  ret i32 %r1
lo:
  %r2 = sub i32 %x, %b
  ret i32 %r2
}

define i32 @dbg_m1(i32 %a, i32 %b) !dbg !14 {
entry:
  %slot = alloca i32, align 4, !DIAssignID !16
  #dbg_assign(i32 %b, !15, !DIExpression(), !16, ptr %slot, !DIExpression(), !17)
  store i32 %b, ptr %slot, align 4, !DIAssignID !18
  %v = load i32, ptr %slot, align 4
  %d = sub i32 %a, %v
  %x = xor i32 %d, 199
  %c = icmp eq i32 %x, 42
  br i1 %c, label %hi, label %lo
hi:
  %r1 = add i32 %x, 55
  ret i32 %r1
lo:
  %r2 = mul i32 %x, 5
  ret i32 %r2
}

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!3, !4}
!0 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !1, producer: "test", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "dbg.cpp", directory: "/tmp")
!3 = !{i32 7, !"Dwarf Version", i32 5}
!4 = !{i32 2, !"Debug Info Version", i32 3}
!7 = distinct !DISubprogram(name: "dbg_m0", scope: !1, file: !1, line: 1, type: !8, spFlags: DISPFlagDefinition, unit: !0)
!8 = !DISubroutineType(types: !9)
!9 = !{null}
!10 = !DILocalVariable(name: "slot", scope: !7, file: !1, line: 2, type: !19)
!11 = distinct !DIAssignID()
!12 = !DILocation(line: 2, column: 1, scope: !7)
!13 = distinct !DIAssignID()
!14 = distinct !DISubprogram(name: "dbg_m1", scope: !1, file: !1, line: 10, type: !8, spFlags: DISPFlagDefinition, unit: !0)
!15 = !DILocalVariable(name: "slot", scope: !14, file: !1, line: 11, type: !19)
!16 = distinct !DIAssignID()
!17 = !DILocation(line: 11, column: 1, scope: !14)
!18 = distinct !DIAssignID()
!19 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
"#;
        let cfg = VmConfig {
            superinstructions: true,
            handler_diversify: true,
            keyed_bytecode: true,
            handler_nonlinear: true,
            opaque_dispatch: true,
            threaded_dispatch: true,
            skip_loops: false,
            outline_loops: false,
            shared_engine: true,
            inline_callees: false,
            outline_islands: false,
            stack_bytecode: false,
            max_functions: 8,
        };
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let mut obf = parse(&ctx, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(211),
            None,
            cfg,
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.shared_engines, 1);
        obf.verify().unwrap();
        let ir_out = obf.print_to_string().to_string();
        assert!(
            !ir_out.contains("__lyra_vm_bckey_op"),
            "temporary __lyra_vm_bckey_op declaration must not survive shared-engine build"
        );
        type FnTy = unsafe extern "C" fn(i32, i32) -> i32;
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_ee = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        for name in ["dbg_m0", "dbg_m1"] {
            let fp = unsafe { plain_ee.get_function::<FnTy>(name) }.unwrap();
            let fo = unsafe { obf_ee.get_function::<FnTy>(name) }.unwrap();
            for &(a, b) in &[(0, 0), (15, 3), (42 ^ 199, 0), (-7, 25)] {
                assert_eq!(unsafe { fo.call(a, b) }, unsafe { fp.call(a, b) });
            }
        }
    }

    #[test]
    fn shared_engine_propagates_member_bckey_across_inlined_multiblock_callee_and_split_switch() {
        // Regression for shared-engine SIGSEGV when a member calls:
        //  (1) a multi-block local callee with i128 comparison inlined via
        //      `inlineSmallVmCallees` (previously lost `lyra.vm.member` -> bck=0),
        //  (2) an 18-case switch split via `splitLargeSwitches` (previously
        //      created `vm.sw.lo`/`vm.sw.hi` blocks without `lyra.vm.member`).
        let ir = r#"
define internal i32 @leaf_i128(ptr readonly %p, i64 %len) noinline {
entry:
  %ok = icmp eq i64 %len, 16
  br i1 %ok, label %check, label %done
check:
  %v = load i128, ptr %p, align 1
  %ne = icmp ne i128 %v, 76002131432466281519247681186868650608
  %z = zext i1 %ne to i32
  %eq = icmp eq i32 %z, 0
  %sel = select i1 %eq, i32 -933293145, i32 7
  br label %done
done:
  %r = phi i32 [ 0, %entry ], [ %sel, %check ]
  ret i32 %r
}

define internal i32 @member_inner(ptr readonly %p, i64 %len, i32 %sel) noinline "lyra.vm.force" {
entry:
  %leaf = call i32 @leaf_i128(ptr %p, i64 %len)
  %m0 = xor i32 %leaf, 305419896
  %m1 = add i32 %m0, %sel
  %m2 = mul i32 %m1, 2246822519
  %m3 = lshr i32 %m2, 13
  %m4 = xor i32 %m2, %m3
  %m5 = add i32 %m4, %leaf
  %m6 = mul i32 %m5, 3266489917
  %m7 = lshr i32 %m6, 16
  %m8 = xor i32 %m6, %m7
  ret i32 %m8
}

define i32 @entry_outer(ptr readonly %p, i64 %len, i32 %sel) "lyra.vm.force" {
entry:
  %a = call i32 @member_inner(ptr %p, i64 %len, i32 %sel)
  switch i32 %sel, label %def [
    i32 0, label %c0
    i32 1, label %c1
    i32 2, label %c2
    i32 3, label %c3
    i32 4, label %c4
    i32 5, label %c5
    i32 6, label %c6
    i32 7, label %c7
    i32 8, label %c8
    i32 9, label %c9
    i32 10, label %c10
    i32 11, label %c11
    i32 12, label %c12
    i32 13, label %c13
    i32 14, label %c14
    i32 15, label %c15
    i32 16, label %c16
    i32 17, label %c17
  ]
c0:  br label %join
c1:  br label %join
c2:  br label %join
c3:  br label %join
c4:  br label %join
c5:  br label %join
c6:  br label %join
c7:  br label %join
c8:  br label %join
c9:  br label %join
c10: br label %join
c11: br label %join
c12: br label %join
c13: br label %join
c14: br label %join
c15: br label %join
c16: br label %join
c17: br label %join
def: br label %join
join:
  %tag = phi i32 [ 10, %c0 ], [ 20, %c1 ], [ 30, %c2 ], [ 40, %c3 ],
                 [ 50, %c4 ], [ 60, %c5 ], [ 70, %c6 ], [ 80, %c7 ],
                 [ 90, %c8 ], [ 100, %c9 ], [ 110, %c10 ], [ 120, %c11 ],
                 [ 130, %c12 ], [ 140, %c13 ], [ 150, %c14 ], [ 160, %c15 ],
                 [ 170, %c16 ], [ 180, %c17 ], [ 999, %def ]
  %out = xor i32 %a, %tag
  ret i32 %out
}
"#;
        let cfg = VmConfig {
            superinstructions: true,
            handler_diversify: true,
            handler_nonlinear: true,
            keyed_bytecode: true,
            opaque_dispatch: true,
            threaded_dispatch: true,
            skip_loops: false,
            outline_loops: false,
            shared_engine: true,
            inline_callees: true,
            outline_islands: false,
            stack_bytecode: true,
            max_functions: 2,
        };
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let mut obf = parse(&ctx, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(607),
            None,
            cfg,
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(stats.shared_engines, 1);
        assert!(
            stats.inlined_vm_callees >= 1,
            "expected leaf_i128 to be inlined into shared engine"
        );
        obf.verify().unwrap();
        type EntryFn = unsafe extern "C" fn(*const u8, u64, i32) -> i32;
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_ee = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let fp = unsafe { plain_ee.get_function::<EntryFn>("entry_outer") }.unwrap();
        let fo = unsafe { obf_ee.get_function::<EntryFn>("entry_outer") }.unwrap();
        let hit = *b"pb64-2w8m-k5cz-9";
        let miss = *b"wrong-admin-0000";
        for sel in [0, 1, 8, 9, 16, 17, 42] {
            assert_eq!(
                unsafe { fo.call(hit.as_ptr(), 16, sel) },
                unsafe { fp.call(hit.as_ptr(), 16, sel) },
                "hit mismatch at sel={sel}"
            );
            assert_eq!(
                unsafe { fo.call(miss.as_ptr(), 16, sel) },
                unsafe { fp.call(miss.as_ptr(), 16, sel) },
                "miss mismatch at sel={sel}"
            );
            assert_eq!(
                unsafe { fo.call(hit.as_ptr(), 8, sel) },
                unsafe { fp.call(hit.as_ptr(), 8, sel) },
                "short-len mismatch at sel={sel}"
            );
        }
    }

    #[test]
    fn second_shared_engine_retains_rsa512_pf_when_called_from_acyclic_first_shared_engine() {
        // Regression: when acyclic VM engine #1 (e.g. dispatch_a + dispatch_b)
        // calls VM engine #2 (e.g. auth_gate + commit_gate), VM engine #1's
        // synthetic `vm.dispatch` interpreter loop must NOT falsely taint VM #2
        // as a hot-loop callee and disable RSA-512 `@__lyra_pf_check` on VM #2's
        // secret constant comparisons.
        let ir = r#"
define internal i32 @auth_gate(i64 %cred, i32 %pin) noinline {
entry:
  %c0 = icmp eq i64 %cred, -8485031844329749066
  %c1 = icmp eq i32 %pin, -1849366741
  %both = and i1 %c0, %c1
  br i1 %both, label %ok, label %no
ok:
  ret i32 1534066883
no:
  %lo = trunc i64 %cred to i32
  %x = xor i32 %lo, %pin
  %y = add i32 %x, 19
  ret i32 %y
}

define internal i32 @commit_gate(i32 %acc, i32 %tag) noinline {
entry:
  %hit = icmp eq i32 %tag, 2118916515
  br i1 %hit, label %ok, label %no
ok:
  %r = xor i32 %acc, -92143375
  ret i32 %r
no:
  %x = add i32 %acc, %tag
  %y = xor i32 %x, 305419896
  ret i32 %y
}

define internal i32 @helper_a(i32 %a, i32 %b) noinline {
entry:
  %m0 = xor i32 %a, 1431655765
  %m1 = add i32 %m0, %b
  %m2 = mul i32 %m1, 2246822519
  %m3 = lshr i32 %m2, 13
  %m4 = xor i32 %m2, %m3
  ret i32 %m4
}

define internal i32 @helper_b(i32 %a, i32 %b) noinline {
entry:
  %h = call i32 @helper_a(i32 %a, i32 %b)
  %x = add i32 %h, %a
  %y = xor i32 %x, 73244475
  ret i32 %y
}

define internal i32 @dispatch_inner(i32 %mode, i64 %cred, i32 %pin, i32 %tag) noinline {
entry:
  %is_a = icmp eq i32 %mode, 0
  br i1 %is_a, label %do_a, label %do_b
do_a:
  %ra = call i32 @auth_gate(i64 %cred, i32 %pin)
  %ha = call i32 @helper_b(i32 %ra, i32 %tag)
  ret i32 %ha
do_b:
  %hb = call i32 @helper_b(i32 %pin, i32 %tag)
  %rc = call i32 @commit_gate(i32 %hb, i32 %tag)
  ret i32 %rc
}

define i32 @dispatch_outer(i32 %mode, i64 %cred, i32 %pin, i32 %tag) {
entry:
  %r = call i32 @dispatch_inner(i32 %mode, i64 %cred, i32 %pin, i32 %tag)
  %s = xor i32 %r, 1140071481
  ret i32 %s
}
"#;
        let cfg = VmConfig {
            superinstructions: true,
            handler_diversify: true,
            handler_nonlinear: true,
            keyed_bytecode: true,
            opaque_dispatch: true,
            threaded_dispatch: true,
            skip_loops: false,
            outline_loops: false,
            shared_engine: true,
            inline_callees: false,
            outline_islands: false,
            stack_bytecode: true,
            max_functions: 6,
        };
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let mut obf = parse(&ctx, ir);
        util::set_native_test_target(&obf);
        let stats = transform_with_config(
            &mut obf,
            &mut StdRng::seed_from_u64(607),
            None,
            cfg,
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert!(
            stats.shared_engines >= 1,
            "expected shared engine virtualization"
        );
        obf.verify().unwrap();
        let ir_out = obf.print_to_string().to_string();
        assert!(
            !ir_out.contains("lyra.pf.hot_callee") && !ir_out.contains("lyra.hot_loop_callee"),
            "temporary hot-loop attributes must never leak into output IR"
        );
        // Every non-trivial secret comparison (cred, pin, tag) must go through
        // RSA-512 `@__lyra_pf_check` (never falling back to plaintext/dyneq!).
        let pf_calls = ir_out.matches("@__lyra_pf_check(").count();
        assert!(
            pf_calls >= 3,
            "expected >=3 RSA-512 @__lyra_pf_check calls across auth_gate & commit_gate, got {pf_calls}"
        );
        for lit in ["-8485031844329749066", "-1849366741", "2118916515"] {
            assert!(
                !ir_out.contains(lit),
                "secret constant {lit} must not appear in plaintext IR"
            );
        }

        type DispatchFn = unsafe extern "C" fn(i32, i64, i32, i32) -> i32;
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_ee = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let fp = unsafe { plain_ee.get_function::<DispatchFn>("dispatch_outer") }.unwrap();
        let fo = unsafe { obf_ee.get_function::<DispatchFn>("dispatch_outer") }.unwrap();
        for &(m, c, p, t) in &[
            (
                0,
                0x8a3f_1c7e_42d9_05b6_u64 as i64,
                0x91c4_e72b_u32 as i32,
                17,
            ),
            (0, 0x8a3f_1c7e_42d9_05b6_u64 as i64, 123, 17),
            (0, 0, 0, 0),
            (1, 0, 5, 0x7e4c_19a3_u32 as i32),
            (1, 0, 5, 99),
        ] {
            assert_eq!(
                unsafe { fo.call(m, c, p, t) },
                unsafe { fp.call(m, c, p, t) },
                "mismatch at ({m}, {c:#x}, {p:#x}, {t:#x})"
            );
        }
    }

    #[test]
    fn vm_gated_cval_constants_are_otp_encrypted_under_preimage_across_branch_nested_phi_and_select(
    ) {
        // Weakness #2 regression: constants used inside RSA-512 gated VM
        // branches (direct argument reuse like `pb_step0(nonce, MAGIC)`,
        // conjunctive `and` gates, nested `if (node == N0) if (zone == Z0)`,
        // merge-PHI payloads, and direct `select` arms) must be OTP-encrypted
        // under the gate preimage before VM constant-pool (`cval`) emission so
        // dumping the VM constant pool never exposes gated payloads or reused
        // magic constants.
        let ir = r#"
define internal i32 @mix_helper(i32 %a, i32 %b) noinline {
entry:
  %x = xor i32 %a, %b
  %y = mul i32 %x, 1664525
  %z = add i32 %y, 1013904223
  ret i32 %z
}

define range(i32 0, 2147483647) i32 @gated_vm_eval(i32 %magic, i64 %node, i32 %zone, i32 %nonce) {
entry:
  %c_m = icmp eq i32 %magic, 1865256513
  br i1 %c_m, label %magic_hit, label %check_nested

magic_hit:
  ; Reuses MAGIC (0x6f2d8e41 = 1865256513) as a helper arg + returns gated payload 0x5b7000c3 (1534066883)
  %h = call i32 @mix_helper(i32 %nonce, i32 1865256513)
  %out_m = xor i32 %h, 1534066883
  ret i32 %out_m

check_nested:
  %c_n = icmp eq i64 %node, 7875267972684529780
  br i1 %c_n, label %node_hit, label %check_sel

node_hit:
  %c_z = icmp eq i32 %zone, -1800052357
  br i1 %c_z, label %both_hit, label %node_only

both_hit:
  ; Nested-gate merge-PHI payload 0x3104008a (822345866)
  br label %merge_ret

node_only:
  ; Outer-gate merge-PHI payload 0x420800f4 (1107820788)
  br label %merge_ret

merge_ret:
  %pv = phi i32 [ 822345866, %both_hit ], [ 1107820788, %node_only ]
  ret i32 %pv

check_sel:
  ; Conjunctive `and` gate feeding direct `select` payload 0x2a9100e7 (714146023)
  %ca = icmp eq i64 %node, -5177066779966154142
  %cb = icmp eq i32 %zone, 797025869
  %both = and i1 %ca, %cb
  %sv = select i1 %both, i32 714146023, i32 %nonce
  ret i32 %sv
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        let mut obf = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        util::set_native_test_target(&obf);

        let cfg = VmConfig {
            superinstructions: true,
            handler_diversify: true,
            handler_nonlinear: true,
            keyed_bytecode: true,
            opaque_dispatch: true,
            threaded_dispatch: true,
            skip_loops: false,
            outline_loops: false,
            shared_engine: false,
            inline_callees: false,
            outline_islands: false,
            stack_bytecode: true,
            max_functions: 4,
        };
        let mut rng = StdRng::seed_from_u64(707);
        let stats =
            transform_with_config(&mut obf, &mut rng, None, cfg, &HashSet::new(), None).unwrap();
        assert!(stats.functions >= 1);
        obf.verify().unwrap();

        let ir_out = obf.print_to_string().to_string();
        // None of the gated payloads or reused MAGIC may appear in plaintext in
        // IR or the VM's `.lyra.vm.cval` constant pools!
        for lit in [
            "1865256513",           // 0x6f2d8e41 (reused MAGIC arg!)
            "1534066883",           // 0x5b7000c3 (magic_hit payload)
            "822345866",            // 0x3104008a (nested both_hit PHI payload)
            "1107820788",           // 0x420800f4 (outer node_only PHI payload)
            "714146023",            // 0x2a9100e7 (conjunctive select payload)
            "7875267972684529780",  // 0x6d4a91e83b5c2074 (node0)
            "-1800052357",          // 0x94c2e17b (zone0)
            "-5177066779966154142", // 0xb8275e109c43da62 (node1)
            "797025869",            // 0x2f81a64d (zone1)
        ] {
            assert!(
                !ir_out.contains(lit),
                "gated secret/payload {lit} must not appear in plaintext VM IR or cval pool"
            );
        }
        assert!(
            !ir_out.contains("range(i32 0, 2147483647)"),
            "return range(...) attr must be stripped when gated return constants are OTP-bound"
        );

        type EvalFn = unsafe extern "C" fn(i32, i64, i32, i32) -> i32;
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_ee = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let fp = unsafe { plain_ee.get_function::<EvalFn>("gated_vm_eval") }.unwrap();
        let fo = unsafe { obf_ee.get_function::<EvalFn>("gated_vm_eval") }.unwrap();
        for &(m, n, z, nonce) in &[
            (0x6f2d_8e41_u32 as i32, 0, 0, 42),
            (
                0,
                0x6d4a_91e8_3b5c_2074_u64 as i64,
                0x94c2_e17b_u32 as i32,
                7,
            ),
            (0, 0x6d4a_91e8_3b5c_2074_u64 as i64, 123, 7),
            (
                0,
                0xb827_5e10_9c43_da62_u64 as i64,
                0x2f81_a64d_u32 as i32,
                99,
            ),
            (0, 0xb827_5e10_9c43_da62_u64 as i64, 1, 99),
            (1, 2, 3, 12345),
        ] {
            assert_eq!(
                unsafe { fo.call(m, n, z, nonce) },
                unsafe { fp.call(m, n, z, nonce) },
                "VM OTP mismatch at ({m:#x}, {n:#x}, {z:#x}, {nonce})"
            );
        }
    }

    #[test]
    fn vm_switch_and_critical_edge_phi_payloads_are_otp_encrypted_under_preimage() {
        // Regression for macvault Target #5A: Clang -O2 lowers nested if/else-if
        // chains into `switch i64` + inner `switch i32` / `br i1` with critical
        // edges jumping directly into a shared merge-PHI block. bindGatedVmConstants
        // must split eligible critical edges and encrypt both switch-dominated
        // instructions and critical-edge PHI payloads in standalone and shared-engine
        // VM modes so none appear in plaintext in `.lyra.vm.cval` pools.
        let ir = r#"
define internal i32 @sw_fallback(i32 %a, i32 %b) noinline {
entry:
  %x = xor i32 %a, %b
  %y = add i32 %x, 305419896
  ret i32 %y
}

define range(i32 0, 2147483647) i32 @switch_policy_eval(i64 %org_id, i32 %tier_key) {
entry:
  switch i64 %org_id, label %default_arm [
    i64 8952753244355038486, label %org0
    i64 3024250785255105975, label %org1
    i64 -3163076824447726802, label %org2
  ]

org0:
  switch i32 %tier_key, label %org0_miss [
    i32 -1907744311, label %merge
    i32 1065063634, label %org0_t1
  ]

org0_t1:
  br label %merge

org0_miss:
  %m0 = call i32 @sw_fallback(i32 %tier_key, i32 270544960)
  br label %merge

org1:
  %c_t2 = icmp eq i32 %tier_key, -988370889
  br i1 %c_t2, label %merge, label %org1_miss

org1_miss:
  %m1 = call i32 @sw_fallback(i32 %tier_key, i32 540033104)
  br label %merge

org2:
  %low = and i32 %tier_key, 255
  %org2_v = xor i32 %low, 2102395105
  br label %merge

default_arm:
  %lo32 = trunc i64 %org_id to i32
  %md = call i32 @sw_fallback(i32 %lo32, i32 %tier_key)
  br label %merge

merge:
  %res = phi i32 [ %md, %default_arm ], [ 2102395105, %org0_t1 ], [ %m0, %org0_miss ], [ 1661993143, %org0 ], [ %m1, %org1_miss ], [ %org2_v, %org2 ], [ 1676607671, %org1 ]
  ret i32 %res
}

define i32 @sibling_vm_fn(i32 %x, i32 %y) {
entry:
  %a = xor i32 %x, 123456789
  %b = mul i32 %a, %y
  %c = add i32 %b, 987654321
  ret i32 %c
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type EvalFn = unsafe extern "C" fn(i64, i32) -> i32;
        let fp = unsafe { plain_ee.get_function::<EvalFn>("switch_policy_eval") }.unwrap();

        for &shared in &[false, true] {
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let cfg = VmConfig {
                superinstructions: true,
                handler_diversify: true,
                handler_nonlinear: true,
                keyed_bytecode: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: shared,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: true,
                max_functions: 4,
            };
            let mut rng = StdRng::seed_from_u64(if shared { 713 } else { 711 });
            let stats = transform_with_config(&mut obf, &mut rng, None, cfg, &HashSet::new(), None)
                .unwrap();
            assert!(stats.functions >= 1);
            obf.verify().unwrap();

            let ir_out = obf.print_to_string().to_string();
            for lit in [
                "1661993143",
                "2102395105",
                "1676607671",
                "8952753244355038486",
                "3024250785255105975",
                "-3163076824447726802",
                "-1907744311",
                "1065063634",
                "-988370889",
                "270544960",
                "540033104",
            ] {
                assert!(
                    !ir_out.contains(lit),
                    "shared={shared}: switch/critical-edge secret {lit} leaked in plaintext VM IR or cval pool"
                );
            }
            assert!(
                !ir_out.contains("range(i32 0, 2147483647)"),
                "shared={shared}: return range(...) attr must be stripped"
            );

            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fo = unsafe { obf_ee.get_function::<EvalFn>("switch_policy_eval") }.unwrap();
            for &(org, tier) in &[
                (0x7c3e_91a4_5b82_0d16_u64 as i64, 0x8e4a_21c9_u32 as i32),
                (0x7c3e_91a4_5b82_0d16_u64 as i64, 0x3f7b_94d2_u32 as i32),
                (0x7c3e_91a4_5b82_0d16_u64 as i64, 0x1111_2222_u32 as i32),
                (0x29f8_4c10_e6d3_a5b7_u64 as i64, 0xc516_a837_u32 as i32),
                (0x29f8_4c10_e6d3_a5b7_u64 as i64, 0x3333_4444_u32 as i32),
                (0xd41a_7e63_0985_cb2e_u64 as i64, 0x1234_5678_u32 as i32),
                (0x1122_3344_5566_7788_u64 as i64, 0x99aa_bbcc_u32 as i32),
            ] {
                assert_eq!(
                    unsafe { fo.call(org, tier) },
                    unsafe { fp.call(org, tier) },
                    "shared={shared}: switch_policy_eval mismatch at ({org:#x}, {tier:#x})"
                );
            }
        }
    }

    #[test]
    fn vm_gated_constants_use_rsa_midpoint_with_per_constant_domain_separation() {
        // Two sibling 64-bit constants under the SAME branch gate (`dept == 0x6b2c91d3`)
        // whose XOR (`0x3333_3333_0000_0000`) and difference (`0x1110_eeef_0000_0000`)
        // would cancel under a shared two-time pad, plus a nested branch constant
        // and a select constant. All must be derived from @__lyra_pf_mid64 (RSA-512
        // midpoint) with independent per-use domain separation.
        let ir = r#"
define i64 @multi_const_gate(i32 %dept, i32 %tier, i32 %flag) #0 {
entry:
  %d_ok = icmp eq i32 %dept, 1798083027
  br i1 %d_ok, label %dept_hit, label %miss

dept_hit:
  %sel = select i1 %d_ok, i64 -7383523446158068958, i64 0
  %f_nz = icmp ne i32 %flag, 0
  br i1 %f_nz, label %branch_a, label %branch_b

branch_a:
  %a1 = xor i64 %sel, 1229782938247303441
  %t_ok = icmp eq i32 %tier, 1327400615
  br i1 %t_ok, label %tier_hit, label %done_a

tier_hit:
  %t1 = add i64 %a1, 6148914691236517205
  ret i64 %t1

done_a:
  ret i64 %a1

branch_b:
  %b1 = add i64 %sel, 2459565876494606882
  ret i64 %b1

miss:
  ret i64 7
}

attributes #0 = { "lyra.vm.force" }
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type GateFn = unsafe extern "C" fn(i32, i32, i32) -> i64;
        let fp = unsafe { plain_ee.get_function::<GateFn>("multi_const_gate") }.unwrap();

        let mut obf = parse(&ctx, ir);
        util::set_native_test_target(&obf);
        let cfg = VmConfig {
            superinstructions: true,
            opaque_dispatch: true,
            keyed_bytecode: true,
            handler_diversify: true,
            handler_nonlinear: true,
            threaded_dispatch: true,
            stack_bytecode: true,
            shared_engine: false,
            max_functions: 4,
            ..VmConfig::default()
        };
        let mut rng = StdRng::seed_from_u64(907);
        let stats =
            transform_with_config(&mut obf, &mut rng, None, cfg, &HashSet::new(), None).unwrap();
        assert_eq!(stats.functions, 1);
        obf.verify().unwrap();

        let ir_out = obf.print_to_string().to_string();
        assert!(
            ir_out.contains("define internal i64 @__lyra_pf_mid64("),
            "VM OTP must derive keys through RSA-512 midpoint helper @__lyra_pf_mid64"
        );
        assert!(
            ir_out.contains(".lyra.vm.otppf."),
            "VM OTP must emit dedicated RSA-512 parameter tables"
        );
        for leaked in [
            "1798083027",
            "1327400615",
            "-7383523446158068958",
            "1229782938247303441",
            "2459565876494606882",
            "6148914691236517205",
            "3689348814741910323",
        ] {
            assert!(
                !ir_out.contains(leaked),
                "gated secret or two-time-pad cancellation {leaked} leaked in VM IR"
            );
        }

        // Verify opaque_symbols renames __lyra_pf_mid64 and all .lyra.vm.otppf.* globals cleanly.
        {
            let mut renamed = obf.clone();
            super::super::opaque_symbols::apply(&ctx, &mut renamed).unwrap();
            renamed.verify().unwrap();
            let clean = renamed.print_to_string().to_string();
            assert!(!clean.contains("__lyra_pf_mid64"));
            assert!(!clean.contains(".lyra.vm.otppf."));
            assert!(!clean.contains("__lyra_"));
        }

        let obf_ee = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let fo = unsafe { obf_ee.get_function::<GateFn>("multi_const_gate") }.unwrap();
        for &(dept, tier, flag) in &[
            (1798083027, 1327400615, 1),
            (1798083027, 1327400615, 0),
            (1798083027, 0, 1),
            (1798083027, 1327400614, 1),
            (1798083026, 1327400615, 1),
            (0, 0, 0),
            (-1, -1, 1),
        ] {
            assert_eq!(
                unsafe { fo.call(dept, tier, flag) },
                unsafe { fp.call(dept, tier, flag) },
                "multi_const_gate mismatch at ({dept:#x}, {tier:#x}, {flag})"
            );
        }
    }

    #[test]
    fn large_single_fn_keeps_threaded_dispatch_split_path_key_nonlinear_bc_and_cbc_cinit() {
        // Multi-width, multi-block kernel with >32 handlers and >40 records:
        // exercises the lifted 128-handler UseThreadedDispatch cap, unlimited
        // UseEncryptedDCtx ([12 x i32]), split 2-slot RecordPathKey folded
        // nonlinearly into PcKey/FieldMask/NextTable, RodataChk-coupled
        // CBC-chained polymorphic cinit + encrypted [8 x i64] cmeta, and
        // rotated multi-key --vm-stack-bytecode (zero urem i32).
        let ir = r#"
declare i32 @llvm.fshl.i32(i32, i32, i32)
declare i32 @llvm.fshr.i32(i32, i32, i32)
declare i32 @llvm.bswap.i32(i32)
declare i32 @llvm.bitreverse.i32(i32)
declare i32 @llvm.ctpop.i32(i32)
declare i32 @llvm.ctlz.i32(i32, i1)
declare i32 @llvm.cttz.i32(i32, i1)
declare i32 @llvm.umin.i32(i32, i32)
declare i32 @llvm.umax.i32(i32, i32)
declare i32 @llvm.smin.i32(i32, i32)
declare i32 @llvm.smax.i32(i32, i32)
declare i32 @llvm.uadd.sat.i32(i32, i32)
declare i32 @llvm.usub.sat.i32(i32, i32)
declare i32 @llvm.sadd.sat.i32(i32, i32)
declare i32 @llvm.ssub.sat.i32(i32, i32)
declare i32 @llvm.abs.i32(i32, i1)
declare i64 @llvm.fshl.i64(i64, i64, i64)
declare i64 @llvm.fshr.i64(i64, i64, i64)
declare i64 @llvm.bswap.i64(i64)
declare i64 @llvm.ctpop.i64(i64)
declare i64 @llvm.umin.i64(i64, i64)
declare i64 @llvm.smax.i64(i64, i64)
declare i16 @llvm.bswap.i16(i16)
declare i16 @llvm.uadd.sat.i16(i16, i16)
declare i8 @llvm.usub.sat.i8(i8, i8)

define i64 @large_single_cipher(i64 noundef %x, i64 noundef %k, i32 noundef %mode) "lyra.vm.force" {
entry:
  %buf = alloca [8 x i32], align 4
  %xlo = trunc i64 %x to i32
  %xhi64 = lshr i64 %x, 32
  %xhi = trunc i64 %xhi64 to i32
  %klo = trunc i64 %k to i32
  %khi64 = lshr i64 %k, 32
  %khi = trunc i64 %khi64 to i32
  %g0 = getelementptr inbounds [8 x i32], ptr %buf, i64 0, i64 0
  %g1 = getelementptr inbounds [8 x i32], ptr %buf, i64 0, i64 1
  %g2 = getelementptr inbounds [8 x i32], ptr %buf, i64 0, i64 2
  %g3 = getelementptr inbounds [8 x i32], ptr %buf, i64 0, i64 3
  %g4 = getelementptr inbounds [8 x i32], ptr %buf, i64 0, i64 4
  %g5 = getelementptr inbounds [8 x i32], ptr %buf, i64 0, i64 5
  %g6 = getelementptr inbounds [8 x i32], ptr %buf, i64 0, i64 6
  %g7 = getelementptr inbounds [8 x i32], ptr %buf, i64 0, i64 7
  %b0 = trunc i32 %xlo to i8
  %b1 = call i8 @llvm.usub.sat.i8(i8 %b0, i8 19)
  %b2 = add i8 %b1, 91
  %b3 = xor i8 %b2, -43
  %b4 = mul i8 %b3, 13
  %b4z = zext i8 %b4 to i32
  store i32 %b4z, ptr %g0, align 4
  %s0 = trunc i32 %xhi to i16
  %s1 = call i16 @llvm.bswap.i16(i16 %s0)
  %s2 = call i16 @llvm.uadd.sat.i16(i16 %s1, i16 21931)
  %s3 = xor i16 %s2, -13895
  %s4 = sext i16 %s3 to i32
  store i32 %s4, ptr %g1, align 4
  %p0 = xor i32 %klo, 1116352408
  %q0 = xor i32 %khi, 1899447441
  %d0 = or i32 %q0, 1
  %u0 = udiv i32 %xlo, %d0
  store i32 %u0, ptr %g2, align 4
  %u1 = urem i32 %xhi, %d0
  store i32 %u1, ptr %g3, align 4
  %a0 = call i32 @llvm.fshl.i32(i32 %p0, i32 %p0, i32 7)
  store i32 %a0, ptr %g4, align 4
  %a1 = call i32 @llvm.fshr.i32(i32 %a0, i32 %a0, i32 11)
  store i32 %a1, ptr %g5, align 4
  %a2 = call i32 @llvm.bswap.i32(i32 %a1)
  store i32 %a2, ptr %g6, align 4
  %a3 = call i32 @llvm.bitreverse.i32(i32 %a2)
  store i32 %a3, ptr %g7, align 4
  %r0 = load i32, ptr %g0, align 4
  %r1 = load i32, ptr %g1, align 4
  %r2 = load i32, ptr %g2, align 4
  %r3 = load i32, ptr %g3, align 4
  %r4 = load i32, ptr %g4, align 4
  %r5 = load i32, ptr %g5, align 4
  %r6 = load i32, ptr %g6, align 4
  %r7 = load i32, ptr %g7, align 4
  %v0 = call i32 @llvm.ctpop.i32(i32 %r6)
  store i32 %v0, ptr %g0, align 4
  %v1 = call i32 @llvm.ctlz.i32(i32 %r7, i1 false)
  store i32 %v1, ptr %g1, align 4
  %v2 = call i32 @llvm.cttz.i32(i32 %r4, i1 false)
  store i32 %v2, ptr %g2, align 4
  %v3 = call i32 @llvm.umin.i32(i32 %r5, i32 %q0)
  store i32 %v3, ptr %g3, align 4
  %v4 = call i32 @llvm.umax.i32(i32 %r6, i32 %p0)
  store i32 %v4, ptr %g4, align 4
  %v5 = call i32 @llvm.smin.i32(i32 %r7, i32 %r1)
  store i32 %v5, ptr %g5, align 4
  %v6 = call i32 @llvm.smax.i32(i32 %v5, i32 %r2)
  store i32 %v6, ptr %g6, align 4
  %v7 = call i32 @llvm.uadd.sat.i32(i32 %v3, i32 %v4)
  store i32 %v7, ptr %g7, align 4
  %v8 = call i32 @llvm.usub.sat.i32(i32 %v7, i32 %v0)
  store i32 %v8, ptr %g0, align 4
  %v9 = call i32 @llvm.sadd.sat.i32(i32 %v6, i32 %v1)
  store i32 %v9, ptr %g1, align 4
  %v10 = call i32 @llvm.ssub.sat.i32(i32 %v9, i32 %v2)
  store i32 %v10, ptr %g2, align 4
  %v11 = call i32 @llvm.abs.i32(i32 %v10, i1 false)
  store i32 %v11, ptr %g3, align 4
  %m8 = xor i32 %v8, %v11
  %m9 = add i32 %m8, %r3
  %sel = and i32 %mode, 3
  switch i32 %sel, label %c3 [
    i32 0, label %c0
    i32 1, label %c1
    i32 2, label %c2
  ]
c0:
  %l0 = load i32, ptr %g0, align 4
  %c0a = mul i32 %l0, -1640531527
  %c0b = xor i32 %c0a, %q0
  %c0c = lshr i32 %c0b, 5
  %c0d = add i32 %c0b, %c0c
  br label %join
c1:
  %l1 = load i32, ptr %g1, align 4
  %c1a = sub i32 %l1, -2048144789
  %c1b = shl i32 %c1a, 4
  %c1c = xor i32 %c1a, %c1b
  %c1d = add i32 %c1c, %p0
  br label %join
c2:
  %l2 = load i32, ptr %g2, align 4
  %c2a = add i32 %l2, 608135816
  %c2b = mul i32 %c2a, 16777619
  %c2c = xor i32 %c2b, %m8
  %c2d = sub i32 %c2c, %r0
  br label %join
c3:
  %l3 = load i32, ptr %g3, align 4
  %c3a = xor i32 %l3, 1367130551
  %c3b = add i32 %c3a, %m9
  %c3c = mul i32 %c3b, 73244475
  %c3d = xor i32 %c3c, %r5
  br label %join
join:
  %acc = phi i32 [ %c0d, %c0 ], [ %c1d, %c1 ], [ %c2d, %c2 ], [ %c3d, %c3 ]
  %cmp = icmp ult i32 %acc, %q0
  %adj = select i1 %cmp, i32 2654435761, i32 1013904223
  %fin32 = xor i32 %acc, %adj
  %w0 = zext i32 %fin32 to i64
  %w1 = shl i64 %w0, 32
  %w2 = zext i32 %m9 to i64
  %w3 = or i64 %w1, %w2
  %w4 = xor i64 %w3, %k
  %w5 = call i64 @llvm.fshl.i64(i64 %w4, i64 %w4, i64 13)
  %w6 = call i64 @llvm.fshr.i64(i64 %w5, i64 %w5, i64 19)
  %w7 = call i64 @llvm.bswap.i64(i64 %w6)
  %w8 = call i64 @llvm.ctpop.i64(i64 %w7)
  %w9 = call i64 @llvm.umin.i64(i64 %w7, i64 %k)
  %w10 = call i64 @llvm.smax.i64(i64 %w9, i64 %x)
  %w11 = xor i64 %w10, %w8
  %w12 = mul i64 %w11, -7046029254386353131
  %w13 = add i64 %w12, 6364136223846793005
  ret i64 %w13
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        type CipherFn = unsafe extern "C" fn(u64, u64, u32) -> u64;
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let fp = unsafe { plain_ee.get_function::<CipherFn>("large_single_cipher") }.unwrap();

        let mut seed_irs = Vec::new();
        for seed in [0u64, 42u64] {
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let cfg = VmConfig {
                superinstructions: true,
                handler_diversify: true,
                keyed_bytecode: true,
                handler_nonlinear: true,
                opaque_dispatch: true,
                threaded_dispatch: true,
                skip_loops: false,
                outline_loops: false,
                shared_engine: false,
                inline_callees: false,
                outline_islands: false,
                stack_bytecode: true,
                max_functions: 4,
            };
            let stats = transform_with_config(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                cfg,
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            assert!(
                stats.handlers > 32,
                "fixture must exercise >32 single-fn handlers, got {}",
                stats.handlers
            );
            assert!(
                stats.bytecode_records > 40,
                "fixture must exercise >40 single-fn records, got {}",
                stats.bytecode_records
            );
            assert!(
                stats.threaded_dispatch_sites > 0,
                "single-fn VM with >32 handlers must retain direct-threaded dispatch"
            );
            assert_eq!(stats.stack_bytecode_functions, 1);
            obf.verify().unwrap();

            let ir_out = obf.print_to_string().to_string();
            assert!(
                ir_out.contains("%vm.dctx = alloca [12 x i32]"),
                "single-fn VM with >40 records must emit [12 x i32] encrypted vm.dctx"
            );
            assert!(
                ir_out.contains("vm.pathb.base")
                    && ir_out.contains("vm.key.pc.pk")
                    && ir_out.contains("vm.key.pc.sq")
                    && (ir_out.contains("vm.key.slot.sq") || ir_out.contains("vm.rf.slot.sq")),
                "expected split 2-slot RecordPathKey and nonlinear PcKey/FieldMask in IR"
            );
            assert!(
                ir_out.contains("vm.sc.rloop")
                    && ir_out.contains("vm.sc.rot")
                    && ir_out.contains("vm.sn.rot")
                    && ir_out.contains("vm.sc.pka")
                    && ir_out.contains("vm.sc.pkb")
                    && ir_out.contains("vm.sn.delta"),
                "expected rotated multi-key --vm-stack-bytecode in IR"
            );
            assert!(
                !ir_out.contains("urem i32"),
                "rotated stack bytecode must use Lemire fast-range, never urem i32"
            );
            assert!(
                ir_out.contains("@__lyra_vm_cinit_d_")
                    && ir_out.contains("vm.ci.sq")
                    && ir_out.contains("vm.ci.rot")
                    && ir_out.contains("[8 x i64]")
                    && ir_out.contains("%vm.domctx = alloca [13 x i64]")
                    && ir_out.contains("%vm.domhist = alloca [32 x i64]")
                    && ir_out.contains("%vm.domep = alloca i32")
                    && ir_out.contains("vm.rm.nxnb")
                    && ir_out.contains("vm.wcd.sq2")
                    && ir_out.contains("vm.dd.sq2"),
                "expected RodataChk-coupled CBC-chained domain cinit, value-coupled step avalanche, and rolling-epoch vm.domctx/vm.domhist"
            );
            assert!(
                ir_out.contains("call void @llvm.memset.inline.p0.i64(ptr align 16 %vm.domctx, i8 0, i64 104, i1 true)")
                    && ir_out.contains("call void @llvm.memset.inline.p0.i64(ptr align 16 %vm.domhist, i8 0, i64 256, i1 true)")
                    && ir_out.contains("call void @llvm.memset.inline.p0.i64(ptr align 4 %vm.domep, i8 0, i64 4, i1 true)")
                    && ir_out.contains("call void @llvm.memset.inline.p0.i64(ptr align 16 %vm.dctx, i8 0, i64 48, i1 true)"),
                "expected full volatile wipe of [13 x i64] vm.domctx (104B), [32 x i64] vm.domhist (256B), i32 vm.domep (4B), and [12 x i32] vm.dctx (48B)"
            );

            // Verify opaque_symbols neutralizes all cinit/cmeta/dom/VM runtime names.
            {
                let mut renamed = obf.clone();
                super::super::opaque_symbols::apply(&ctx, &mut renamed).unwrap();
                renamed.verify().unwrap();
                let clean = renamed.print_to_string().to_string();
                assert!(!clean.contains("__lyra_vm_cinit_"));
                assert!(!clean.contains("__lyra_vm_dom_"));
                assert!(!clean.contains(".lyra.vm.cmeta."));
                assert!(!clean.contains("__lyra_"));
            }

            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fo = unsafe { obf_ee.get_function::<CipherFn>("large_single_cipher") }.unwrap();
            for &(x, k, mode) in &[
                (0u64, 0u64, 0u32),
                (0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00, 0),
                (0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00, 1),
                (0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00, 2),
                (0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00, 3),
                (u64::MAX, 1, 7),
                (0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef, 2),
                (0x8000_0000_0000_0001, 0xffff_0000_aaaa_5555, 1),
            ] {
                assert_eq!(
                    unsafe { fo.call(x, k, mode) },
                    unsafe { fp.call(x, k, mode) },
                    "large_single_cipher parity mismatch seed={seed} x={x:#x} k={k:#x} mode={mode}"
                );
            }
            seed_irs.push(ir_out);
        }
        assert_ne!(
            seed_irs[0], seed_irs[1],
            "hardened VM IR must vary across seeds"
        );
    }

    #[test]
    fn rotated_stack_bytecode_and_cbc_cinit_cross_lower_all_five_targets() {
        let ir = r#"
define i64 @xtarget_hard_vm(i64 noundef %a, i64 noundef %b, i32 noundef %sel) "lyra.vm.force" {
entry:
  %t0 = xor i64 %a, 7046029254386353131
  %t1 = add i64 %t0, %b
  %t2 = mul i64 %t1, 6364136223846793005
  %m = and i32 %sel, 3
  switch i32 %m, label %d3 [
    i32 0, label %d0
    i32 1, label %d1
    i32 2, label %d2
  ]
d0:
  %r0 = add i64 %t2, 11400714819323198485
  br label %done
d1:
  %r1 = xor i64 %t2, 14029467366897019727
  br label %done
d2:
  %r2 = sub i64 %t2, 1609587929392839161
  br label %done
d3:
  %r3 = lshr i64 %t2, 17
  %r3b = xor i64 %r3, %a
  br label %done
done:
  %res = phi i64 [ %r0, %d0 ], [ %r1, %d1 ], [ %r2, %d2 ], [ %r3b, %d3 ]
  ret i64 %res
}
"#;
        let ctx = Context::create();
        super::super::util::init_llvm_test_targets();
        for triple_str in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&ctx, ir);
            let triple = inkwell::targets::TargetTriple::create(triple_str);
            m.set_triple(&triple);
            let target = inkwell::targets::Target::from_triple(&triple).unwrap();
            let tm = target
                .create_target_machine(
                    &triple,
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    inkwell::targets::RelocMode::PIC,
                    inkwell::targets::CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let stats = transform_with_config(
                &mut m,
                &mut StdRng::seed_from_u64(77),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: false,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 1, "triple={triple_str}");
            assert!(stats.threaded_dispatch_sites > 0, "triple={triple_str}");
            assert_eq!(stats.stack_bytecode_functions, 1, "triple={triple_str}");
            m.verify().unwrap();
            let obj = tm
                .write_to_memory_buffer(&m, inkwell::targets::FileType::Object)
                .unwrap_or_else(|e| panic!("lowering failed on {triple_str}: {e}"));
            assert!(!obj.as_slice().is_empty(), "empty obj on {triple_str}");
        }
    }

    #[test]
    fn slot_keyed_degree4_register_domain_and_value_coupled_step_execute_and_wipe() {
        let ir = r#"
define i64 @dom_i32_i64_loop(i64 noundef %x, i32 noundef %k) "lyra.vm.force" {
entry:
  %lo0 = trunc i64 %x to i32
  %hi0 = lshr i64 %x, 32
  %hi1 = trunc i64 %hi0 to i32
  %a0 = xor i32 %lo0, 1779033703
  %b0 = add i32 %hi1, %k
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %in, %merge ]
  %a = phi i32 [ %a0, %entry ], [ %an, %merge ]
  %b = phi i32 [ %b0, %entry ], [ %bn, %merge ]
  %acc = phi i64 [ %x, %entry ], [ %accn, %merge ]
  %m = and i32 %a, 3
  switch i32 %m, label %c3 [
    i32 0, label %c0
    i32 1, label %c1
    i32 2, label %c2
  ]
c0:
  %s0 = mul i32 %a, 73244475
  %t0 = xor i32 %s0, %b
  br label %merge
c1:
  %s1 = add i32 %a, %b
  %t1 = xor i32 %s1, -1640531527
  br label %merge
c2:
  %s2 = sub i32 %a, %b
  %t2 = mul i32 %s2, 374761393
  br label %merge
c3:
  %s3 = lshr i32 %b, 5
  %t3 = add i32 %s3, %a
  br label %merge
merge:
  %tv = phi i32 [ %t0, %c0 ], [ %t1, %c1 ], [ %t2, %c2 ], [ %t3, %c3 ]
  %an = xor i32 %b, %tv
  %bn = add i32 %a, %i
  %tve = zext i32 %tv to i64
  %sh = shl i64 %acc, 7
  %sr = lshr i64 %acc, 57
  %rot = or i64 %sh, %sr
  %accn = xor i64 %rot, %tve
  %in = add i32 %i, 1
  %done = icmp eq i32 %in, 6
  br i1 %done, label %exit, label %loop
exit:
  %ae = zext i32 %an to i64
  %be = zext i32 %bn to i64
  %bsh = shl i64 %be, 32
  %pack = or i64 %bsh, %ae
  %out = xor i64 %accn, %pack
  ret i64 %out
}

define double @dom_fp_mix(double noundef %x, float noundef %y, i32 noundef %n) "lyra.vm.force" {
entry:
  %yd = fpext float %y to double
  %base = fadd double %x, %yd
  %pos = icmp sgt i32 %n, 0
  br i1 %pos, label %then, label %else
then:
  %p = fmul double %base, 1.5
  %p2 = fadd double %p, 0.25
  br label %done
else:
  %q = fsub double %base, 0.75
  %q2 = fmul double %q, 2.0
  br label %done
done:
  %res = phi double [ %p2, %then ], [ %q2, %else ]
  ret double %res
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type IntFn = unsafe extern "C" fn(u64, u32) -> u64;
        type FpFn = unsafe extern "C" fn(f64, f32, i32) -> f64;
        let fp_int = unsafe { plain_ee.get_function::<IntFn>("dom_i32_i64_loop") }.unwrap();
        let fp_fp = unsafe { plain_ee.get_function::<FpFn>("dom_fp_mix") }.unwrap();

        for &(seed, shared_engine) in &[(0u64, false), (42u64, false), (42u64, true)] {
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let stats = transform_with_config(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 2, "seed={seed} shared={shared_engine}");
            obf.verify().unwrap();
            let ir_out = obf.print_to_string().to_string();
            assert!(
                ir_out.contains("%vm.domctx = alloca [13 x i64]")
                    && ir_out.contains("%vm.domhist = alloca [32 x i64]")
                    && ir_out.contains("%vm.domep = alloca i32")
                    && (ir_out.contains("vm.rm.nxnb") || ir_out.contains("vm.ww.nxnb"))
                    && ir_out.contains("vm.dd.sq2")
                    && ir_out.contains("vm.dd.sm.ord")
                    && ir_out.contains("vm.a2b.kmk")
                    && (ir_out.contains("vm.de.sq2") || ir_out.contains("vm.dea.sq2")),
                "missing rolling-epoch domain, zero-coexistence dom decode, K-blinded A2B, or value-coupled step (seed={seed} shared={shared_engine})"
            );
            assert!(
                ir_out.contains("call void @llvm.memset.inline.p0.i64(ptr align 16 %vm.domctx, i8 0, i64 104, i1 true)")
                    && ir_out.contains("call void @llvm.memset.inline.p0.i64(ptr align 16 %vm.domhist, i8 0, i64 256, i1 true)")
                    && ir_out.contains("call void @llvm.memset.inline.p0.i64(ptr align 4 %vm.domep, i8 0, i64 4, i1 true)"),
                "missing 104B/256B/4B volatile wipes of vm.domctx/vm.domhist/vm.domep (seed={seed} shared={shared_engine})"
            );

            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fo_int = unsafe { obf_ee.get_function::<IntFn>("dom_i32_i64_loop") }.unwrap();
            let fo_fp = unsafe { obf_ee.get_function::<FpFn>("dom_fp_mix") }.unwrap();
            for &(x, k) in &[
                (0u64, 0u32),
                (0x1122_3344_5566_7788, 0x1234_5678),
                (u64::MAX, u32::MAX),
                (0xdead_beef_cafe_babe, 0x9e37_79b9),
            ] {
                assert_eq!(
                    unsafe { fo_int.call(x, k) },
                    unsafe { fp_int.call(x, k) },
                    "dom_i32_i64_loop mismatch seed={seed} shared={shared_engine}"
                );
            }
            for &(x, y, n) in &[(1.25f64, 2.5f32, 1), (-3.5f64, 0.75f32, -1), (0.0, 0.0, 0)] {
                assert_eq!(
                    unsafe { fo_fp.call(x, y, n) }.to_bits(),
                    unsafe { fp_fp.call(x, y, n) }.to_bits(),
                    "dom_fp_mix mismatch seed={seed} shared={shared_engine}"
                );
            }
        }
    }

    #[test]
    fn epoch_keyed_bnt_domain_per_slot_rel_jump_table_and_silent_integrity_folding_execute_exactly()
    {
        let ir = r#"
define i64 @epoch_dom_rel_oracle(i64 noundef %a, i64 noundef %b, i32 noundef %n) "lyra.vm.force" {
entry:
  %init0 = xor i64 %a, 7046029254386353131
  %init1 = add i64 %b, -7046029254386353131
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %in, %latch ]
  %x = phi i64 [ %init0, %entry ], [ %xn, %latch ]
  %y = phi i64 [ %init1, %entry ], [ %yn, %latch ]
  %t32 = trunc i64 %x to i32
  %sel = and i32 %t32, 3
  switch i32 %sel, label %c3 [
    i32 0, label %c0
    i32 1, label %c1
    i32 2, label %c2
  ]
c0:
  %r0 = mul i64 %x, 6364136223846793005
  %v0 = xor i64 %r0, %y
  br label %latch
c1:
  %r1 = add i64 %x, %y
  %s1 = lshr i64 %r1, 13
  %v1 = xor i64 %r1, %s1
  br label %latch
c2:
  %r2 = sub i64 %x, %y
  %v2 = mul i64 %r2, 2862933555777941757
  br label %latch
c3:
  %r3 = shl i64 %y, 9
  %v3 = add i64 %x, %r3
  br label %latch
latch:
  %v = phi i64 [ %v0, %c0 ], [ %v1, %c1 ], [ %v2, %c2 ], [ %v3, %c3 ]
  %xn = xor i64 %y, %v
  %yn = add i64 %x, 1442695040888963407
  %in = add i32 %i, 1
  %done = icmp uge i32 %in, %n
  br i1 %done, label %exit, label %loop
exit:
  %out = xor i64 %xn, %yn
  ret i64 %out
}

define i32 @epoch_dom_peer(i32 noundef %x, i32 noundef %y) "lyra.vm.force" {
entry:
  %m = mul i32 %x, 2654435761
  %a = add i32 %m, %y
  %c = icmp sgt i32 %a, 0
  br i1 %c, label %pos, label %neg
pos:
  %p = xor i32 %a, 305419896
  br label %done
neg:
  %q = sub i32 %y, %a
  br label %done
done:
  %r = phi i32 [ %p, %pos ], [ %q, %neg ]
  ret i32 %r
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type Oracle64 = unsafe extern "C" fn(u64, u64, u32) -> u64;
        type Oracle32 = unsafe extern "C" fn(i32, i32) -> i32;
        let fp64 = unsafe { plain_ee.get_function::<Oracle64>("epoch_dom_rel_oracle") }.unwrap();
        let fp32 = unsafe { plain_ee.get_function::<Oracle32>("epoch_dom_peer") }.unwrap();

        for &(seed, shared_engine) in &[(0u64, false), (42u64, false), (42u64, true)] {
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let stats = transform_with_config(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 2, "seed={seed} shared={shared_engine}");
            assert!(
                stats.threaded_dispatch_sites > 0,
                "expected threaded dispatch sites (seed={seed} shared={shared_engine})"
            );
            obf.verify().unwrap();

            let ir_out = obf.print_to_string().to_string();
            // Pillar 1: Per-write BNT epoch-keyed domain across inline and outlined paths,
            // zero legacy static __lyra_vm_dom_* helpers.
            assert!(
                !ir_out.contains("__lyra_vm_dom_"),
                "legacy static __lyra_vm_dom_* helpers must be eliminated"
            );
            assert!(
                ir_out.contains("vm.dd.lxe")
                    && (ir_out.contains("vm.cmd.lxe") || ir_out.contains("vm.de.lxe")),
                "expected BNT epoch-mixed domain slot parameters (seed={seed} shared={shared_engine})"
            );
            assert!(
                !shared_engine
                    || (ir_out.contains("vm.rm.dom")
                        && ir_out.contains("vm.rmd.s0e")
                        && ir_out.contains("vm.rmd.sq2")
                        && ir_out.contains("vm.rds.lxe")
                        && ir_out.contains("vm.ww.dom")
                        && ir_out.contains("vm.wwd.s0e")
                        && ir_out.contains("vm.wwd.sq2")
                        && ir_out.contains("vm.wds.lxe")
                        && ir_out.contains("vm.wwd.pa")
                        && ir_out.contains("vm.wwd.sk.ord")
                        && ir_out.contains("vm.wwd.pb")),
                "shared-engine @__lyra_vm_read/@__lyra_vm_write must perform split-domain outer epoch-keyed domain + split-XorM via PoolCtx[8] with dispersed inner domain at callers"
            );
            // Pillar 2: Silent TagCell step folding on all targets + per-slot quadratic
            // relative jump-table offsets & silent RodataDelta folding on ELF/Mach-O.
            assert!(
                ir_out.contains("vm.tag.stp"),
                "expected silent TagCell step folding (seed={seed} shared={shared_engine})"
            );
            if !cfg!(target_os = "windows") {
                assert!(
                    ir_out.contains("vm.rel.smul")
                        && ir_out.contains("vm.rel.sq")
                        && ir_out.contains("vm.rel.bias.chk")
                        && ir_out.contains("vm.hdl.sbias")
                        && ir_out.contains("vm.th.sbias"),
                    "expected per-slot quadratic relative jump-table offsets and silent RodataDelta folding (seed={seed} shared={shared_engine})"
                );
            }

            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fo64 = unsafe { obf_ee.get_function::<Oracle64>("epoch_dom_rel_oracle") }.unwrap();
            let fo32 = unsafe { obf_ee.get_function::<Oracle32>("epoch_dom_peer") }.unwrap();
            for &(a, b, n) in &[
                (0u64, 0u64, 1u32),
                (1, 2, 5),
                (0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00, 12),
                (u64::MAX, 0xdead_beef_cafe_babe, 9),
            ] {
                assert_eq!(
                    unsafe { fo64.call(a, b, n) },
                    unsafe { fp64.call(a, b, n) },
                    "epoch_dom_rel_oracle mismatch seed={seed} shared={shared_engine}"
                );
            }
            for &(x, y) in &[(0, 0), (17, -9), (-123456, 789012), (i32::MAX, i32::MIN)] {
                assert_eq!(
                    unsafe { fo32.call(x, y) },
                    unsafe { fp32.call(x, y) },
                    "epoch_dom_peer mismatch seed={seed} shared={shared_engine}"
                );
            }
        }
    }

    #[test]
    fn target_b_shared_engine_implicit_flow_byte_nibble_and_dynamic_prerot_domain_execute_exactly()
    {
        let ir = r#"
define i64 @if_dom_a(i64 noundef %x, i64 noundef %y) "lyra.vm.force" {
entry:
  %t0 = xor i64 %x, 7046029254386353131
  %t1 = add i64 %t0, %y
  %t2 = mul i64 %t1, 6364136223846793005
  %c = icmp ugt i64 %t2, %x
  br i1 %c, label %hi, label %lo
hi:
  %r0 = xor i64 %t2, %y
  br label %done
lo:
  %r1 = sub i64 %t2, %x
  br label %done
done:
  %res = phi i64 [ %r0, %hi ], [ %r1, %lo ]
  ret i64 %res
}

define i64 @if_dom_b(i64 noundef %u, i64 noundef %v) "lyra.vm.force" {
entry:
  %a = add i64 %u, 11400714819323198485
  %b = xor i64 %a, %v
  %c = mul i64 %b, 2862933555777941757
  %d = lshr i64 %c, 19
  %e = xor i64 %c, %d
  ret i64 %e
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type PairFn = unsafe extern "C" fn(u64, u64) -> u64;
        let fp_a = unsafe { plain_ee.get_function::<PairFn>("if_dom_a") }.unwrap();
        let fp_b = unsafe { plain_ee.get_function::<PairFn>("if_dom_b") }.unwrap();

        for &(seed, shared_engine) in &[(0u64, false), (42u64, true)] {
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let stats = transform_with_config(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 2, "seed={seed} shared={shared_engine}");
            obf.verify().unwrap();
            let ir_out = obf.print_to_string().to_string();
            // Verify permuted multi-crumb implicit flow fires on BOTH single-fn AND shared-engine!
            assert!(
                ir_out.contains("vm.if.perm")
                    && ir_out.contains("vm.if.acc")
                    && ir_out.contains("vm.if.nib")
                    && ir_out.contains("vm.if.phi"),
                "expected multi-crumb permuted implicit-flow propagation (seed={seed} shared={shared_engine})"
            );
            // Verify dynamic PreRot (`T = rol(x ^ SlotK, PreRot)`), dynamic
            // vm.domctx multipliers, and per-site barriered SlotStatic splits
            // (zero shared 64-bit immediates and zero trace-O3 cinit constant leaks).
            assert!(
                ir_out.contains("vm.dd.prot")
                    && ir_out.contains("vm.dd.mr")
                    && ir_out.contains("vm.dd.dmk")
                    && ir_out.contains("vm.dd.dma")
                    && ir_out.contains("vm.dd.dmq")
                    && ir_out.contains("vm.dd.sq1")
                    && ir_out.contains("vm.dd.sq2")
                    && ir_out.contains("vm.dd.ss")
                    && (!shared_engine
                        || (ir_out.contains("vm.rds.prot")
                            && ir_out.contains("vm.wds.prot")
                            && ir_out.contains("vm.rds.ss")
                            && ir_out.contains("vm.wds.ss"))),
                "expected dynamic PreRot, vm.domctx multipliers, and per-site dispersed SlotStatic splits (seed={seed} shared={shared_engine})"
            );
            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fo_a = unsafe { obf_ee.get_function::<PairFn>("if_dom_a") }.unwrap();
            let fo_b = unsafe { obf_ee.get_function::<PairFn>("if_dom_b") }.unwrap();
            // Sweep all 256 low-byte values on arg 0 and 16 low-nibble values on arg 1.
            for b0 in 0u64..256 {
                let x = 0x1122_3344_5566_7700u64 | b0;
                let y = 0x99aa_bbcc_ddee_ff00u64 | (b0 & 0xF);
                assert_eq!(
                    unsafe { fo_a.call(x, y) },
                    unsafe { fp_a.call(x, y) },
                    "if_dom_a mismatch seed={seed} shared={shared_engine} b0={b0}"
                );
                assert_eq!(
                    unsafe { fo_b.call(x, y) },
                    unsafe { fp_b.call(x, y) },
                    "if_dom_b mismatch seed={seed} shared={shared_engine} b0={b0}"
                );
            }
        }
    }

    #[test]
    fn target_c_three_way_one_to_many_and_sibling_fused_4input_superdag_execute_exactly() {
        let ir = r#"
define i64 @target_c_one_to_many_and_siblings(i64 noundef %a, i64 noundef %b, i64 noundef %c, i64 noundef %d) "lyra.vm.force" {
entry:
  %sel = trunc i64 %a to i32
  %m = and i32 %sel, 3
  switch i32 %m, label %p3 [
    i32 0, label %p0
    i32 1, label %p1
    i32 2, label %p2
  ]
p0:
  %x0 = xor i64 %a, %b
  %x1 = add i64 %x0, %c
  %x2 = mul i64 %x1, 6364136223846793005
  br label %done
p1:
  %y0 = xor i64 %b, %c
  %y1 = add i64 %y0, %d
  %y2 = mul i64 %y1, 6364136223846793005
  br label %done
p2:
  %z0 = xor i64 %c, %d
  %z1 = add i64 %z0, %a
  %z2 = mul i64 %z1, 6364136223846793005
  br label %done
p3:
  ; Two parallel sibling legs sharing %a -> sibling-fused >= 4-input multi-output SuperDag.
  %leg1a = xor i64 %a, %b
  %leg1b = add i64 %leg1a, %c
  %leg2a = sub i64 %a, %c
  %leg2b = xor i64 %leg2a, %d
  %join = add i64 %leg1b, %leg2b
  br label %done
done:
  %res = phi i64 [ %x2, %p0 ], [ %y2, %p1 ], [ %z2, %p2 ], [ %join, %p3 ]
  ret i64 %res
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type QuadFn = unsafe extern "C" fn(u64, u64, u64, u64) -> u64;
        let fp = unsafe { plain_ee.get_function::<QuadFn>("target_c_one_to_many_and_siblings") }
            .unwrap();

        for seed in [0u64, 42] {
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let stats = transform_with_config(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: false,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 1);
            assert!(
                stats.diversified_variants >= 2,
                "seed={seed}: expected >=2 one-to-many handler variants (3-way splitting), got {}",
                stats.diversified_variants
            );
            obf.verify().unwrap();
            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fo = unsafe { obf_ee.get_function::<QuadFn>("target_c_one_to_many_and_siblings") }
                .unwrap();
            for &(a, b, c, d) in &[
                (0u64, 0, 0, 0),
                (1, 2, 3, 4),
                (
                    0x1122_3344_5566_7788,
                    0x99aa_bbcc_ddee_ff00,
                    0x0123_4567_89ab_cdef,
                    0xfedc_ba98_7654_3210,
                ),
                (u64::MAX, 1, u64::MAX - 7, 0x8000_0000_0000_0001),
            ] {
                assert_eq!(
                    unsafe { fo.call(a, b, c, d) },
                    unsafe { fp.call(a, b, c, d) },
                    "target_c mismatch seed={seed}"
                );
            }
        }
    }

    #[test]
    fn target_i_split_domain_vm_read_write_helpers_contain_zero_inner_secrets_and_execute_across_5_targets(
    ) {
        let ir = r#"
define i64 @split_dom_mix64(i64 noundef %a, i64 noundef %b, i32 noundef %c, i32 noundef %d) "lyra.vm.force" {
entry:
  %t0 = xor i32 %c, %d
  %t1 = add i32 %t0, 17911
  %t2 = mul i32 %t1, 2246822519
  %t3 = lshr i32 %t2, 13
  %t4 = ashr i32 %t2, 7
  %t5 = shl i32 %t3, 3
  %t6 = or i32 %t4, %t5
  %t7 = and i32 %t6, 268435455
  %t8 = sub i32 %t7, %c
  %t9 = or i32 %t8, 1
  %td = udiv i32 %t2, %t9
  %tr = urem i32 %t1, %t9
  %c_lt = icmp ult i32 %td, %tr
  %c_sgt = icmp sgt i32 %t8, %d
  %ts0 = select i1 %c_lt, i32 %td, i32 %tr
  %ts1 = select i1 %c_sgt, i32 %ts0, i32 %t8
  %ext = zext i32 %ts1 to i64
  %sext = sext i32 %t4 to i64
  %x0 = add i64 %a, %ext
  %x1 = xor i64 %x0, %b
  %x2 = mul i64 %x1, 6364136223846793005
  %x3 = lshr i64 %x2, 19
  %x4 = ashr i64 %x2, 11
  %x5 = shl i64 %x3, 5
  %x6 = or i64 %x4, %x5
  %x7 = and i64 %x6, %sext
  %x8 = sub i64 %x2, %x7
  %x9 = or i64 %x8, 1
  %xd = udiv i64 %a, %x9
  %xr = urem i64 %b, %x9
  %q_eq = icmp eq i64 %xd, %xr
  %q_slt = icmp slt i64 %x8, %b
  %xs0 = select i1 %q_eq, i64 %x8, i64 %xd
  %xs1 = select i1 %q_slt, i64 %xs0, i64 %xr
  %sel = and i32 %ts1, 3
  switch i32 %sel, label %b3 [
    i32 0, label %b0
    i32 1, label %b1
    i32 2, label %b2
  ]
b0:
  %r0 = xor i64 %xs1, %a
  %r0b = add i64 %r0, 991234567
  br label %done
b1:
  %r1 = sub i64 %xs1, %b
  %r1b = xor i64 %r1, %ext
  br label %done
b2:
  %r2 = mul i64 %xs1, 2862933555777941757
  %r2b = add i64 %r2, %a
  br label %done
b3:
  %r3 = add i64 %xs1, %b
  %r3b = xor i64 %r3, 305419896
  br label %done
done:
  %out = phi i64 [ %r0b, %b0 ], [ %r1b, %b1 ], [ %r2b, %b2 ], [ %r3b, %b3 ]
  ret i64 %out
}

define i64 @split_dom_peer(i64 noundef %a, i64 noundef %b, i32 noundef %c, i32 noundef %d) "lyra.vm.force" {
entry:
  %s0 = call i64 @split_dom_mix64(i64 %a, i64 %b, i32 %c, i32 %d)
  %s1 = add i32 %c, 37
  %s2 = xor i32 %d, 113
  %s3 = call i64 @split_dom_mix64(i64 %s0, i64 %a, i32 %s1, i32 %s2)
  %out = xor i64 %s0, %s3
  ret i64 %out
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type MixFn = unsafe extern "C" fn(u64, u64, u32, u32) -> u64;
        let fp_mix = unsafe { plain_ee.get_function::<MixFn>("split_dom_mix64") }.unwrap();
        let fp_peer = unsafe { plain_ee.get_function::<MixFn>("split_dom_peer") }.unwrap();

        for &(seed, shared_engine, superinstructions) in &[
            (0u64, false, false),
            (1, false, false),
            (42, false, false),
            (0, true, true),
            (1, true, true),
            (42, true, true),
        ] {
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let stats = transform_with_config(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                VmConfig {
                    superinstructions,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 2, "seed={seed} shared={shared_engine}");
            obf.verify().unwrap();

            let mut read_helper_count = 0usize;
            let mut write_helper_count = 0usize;
            for f in obf.get_functions() {
                let name = f.get_name().to_str().unwrap_or("");
                if name.starts_with("__lyra_vm_read_32") || name.starts_with("__lyra_vm_read_64") {
                    read_helper_count += 1;
                    let fn_ir = f.print_to_string().to_string();
                    assert!(
                        fn_ir.contains("vm.rmd.sq2")
                            && fn_ir.contains("vm.rmd.v1e")
                            && fn_ir.contains("vm.rmd.bnt.ord"),
                        "read helper {name} must run outer inverse E_outer^-1 -> (V1^EffKey, BNT) (seed={seed} shared={shared_engine}):\n{fn_ir}"
                    );
                    for forbidden in [
                        "vm.rmd.prot",
                        "vm.rmd.sk0",
                        "vm.rmd.sk1",
                        "vm.rmd.ss",
                        "vm.rmd.di",
                        "vm.rmd.sq1",
                        "vm.rmd.sa",
                        "vm.rmd.lxe",
                        "vm.rmd.vt",
                        "vm.rmd.v0",
                    ] {
                        assert!(
                            !fn_ir.contains(forbidden),
                            "read helper {name} must NOT contain inner domain secret/token `{forbidden}` (seed={seed} shared={shared_engine}):\n{fn_ir}"
                        );
                    }
                } else if name.starts_with("__lyra_vm_write_32")
                    || name.starts_with("__lyra_vm_write_64")
                {
                    write_helper_count += 1;
                    let fn_ir = f.print_to_string().to_string();
                    assert!(
                        fn_ir.contains("vm.wwd.sq2") && fn_ir.contains("vm.wwd.v1"),
                        "write helper {name} must run outer forward E_outer(V1) -> Y (seed={seed} shared={shared_engine}):\n{fn_ir}"
                    );
                    for forbidden in [
                        "vm.wwd.prot",
                        "vm.wwd.sk0",
                        "vm.wwd.sk1",
                        "vm.wwd.ss",
                        "vm.wwd.d.enc",
                        "vm.wwd.sq1",
                        "vm.wwd.sa",
                        "vm.wwd.lxe",
                        "vm.wwd.ta",
                        "vm.wwd.v0",
                    ] {
                        assert!(
                            !fn_ir.contains(forbidden),
                            "write helper {name} must NOT contain inner domain secret/token `{forbidden}` (seed={seed} shared={shared_engine}):\n{fn_ir}"
                        );
                    }
                }
            }
            assert!(
                read_helper_count >= 2 && write_helper_count >= 2,
                "expected 32-bit and 64-bit outlined read/write helpers (read={read_helper_count}, write={write_helper_count}, seed={seed}, shared={shared_engine})"
            );

            let mod_ir = obf.print_to_string().to_string();
            assert!(
                mod_ir.contains("%vm.odomctx = alloca [4 x i64]")
                    && mod_ir.contains("vm.odm.mk")
                    && mod_ir.contains("vm.rds.prot")
                    && mod_ir.contains("vm.rds.ss")
                    && mod_ir.contains("vm.rds.di")
                    && mod_ir.contains("vm.rds.sm.ord")
                    && mod_ir.contains("vm.wds.prot")
                    && mod_ir.contains("vm.wds.ss")
                    && mod_ir.contains("vm.wds.d.enc")
                    && (mod_ir.contains("vm.wds.ord") || mod_ir.contains("vm.cm.oob")),
                "expected isolated OuterDomCtx (vm.odomctx) + dispersed caller-side E_inner decode/encode (vm.rds.* / vm.wds.*) (seed={seed} shared={shared_engine})"
            );

            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fo_mix = unsafe { obf_ee.get_function::<MixFn>("split_dom_mix64") }.unwrap();
            let fo_peer = unsafe { obf_ee.get_function::<MixFn>("split_dom_peer") }.unwrap();
            for &(a, b, c, d) in &[
                (0u64, 0, 0u32, 0u32),
                (1, 2, 3, 4),
                (
                    0x1122_3344_5566_7788,
                    0x99aa_bbcc_ddee_ff00,
                    0xdead_beef,
                    0xcafe_babe,
                ),
                (u64::MAX, 0x8000_0000_0000_0001, u32::MAX, 0x8000_0001),
            ] {
                assert_eq!(
                    unsafe { fo_mix.call(a, b, c, d) },
                    unsafe { fp_mix.call(a, b, c, d) },
                    "split_dom_mix64 mismatch seed={seed} shared={shared_engine}"
                );
                assert_eq!(
                    unsafe { fo_peer.call(a, b, c, d) },
                    unsafe { fp_peer.call(a, b, c, d) },
                    "split_dom_peer mismatch seed={seed} shared={shared_engine}"
                );
            }
        }

        // Verify 5-target native object lowering (ELF x86-64/ARM64, Mach-O ARM64,
        // COFF x86-64/ARM64) with split-domain shared-engine + stack-bytecode.
        use inkwell::targets::{
            CodeModel, FileType, InitializationConfig, RelocMode, Target, TargetTriple,
        };
        Target::initialize_all(&InitializationConfig::default());
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&ctx, ir);
            m.set_triple(&TargetTriple::create(triple));
            let target = Target::from_triple(&TargetTriple::create(triple)).unwrap();
            let tm = target
                .create_target_machine(
                    &TargetTriple::create(triple),
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st = transform_with_config(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: true,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(st.functions, 2, "triple={triple}");
            m.verify().unwrap();
            let obj = tm
                .write_to_memory_buffer(&m, FileType::Object)
                .unwrap_or_else(|e| panic!("object emission failed for {triple}: {e}"));
            assert!(
                !obj.as_slice().is_empty(),
                "expected non-empty object buffer for {triple}"
            );
        }
    }

    #[test]
    fn target_j_cbc_stack_bytecode_soa_banks_and_zero_plaintext_masked_ioframe_execute_across_5_targets(
    ) {
        let ir = r#"
define internal i64 @tj_leaf_mix(i64 noundef %a, i32 noundef %b) noinline "lyra.vm.force" {
entry:
  %bz = zext i32 %b to i64
  %x0 = xor i64 %a, %bz
  %x1 = mul i64 %x0, 6364136223846793005
  %x2 = add i64 %x1, 1442695040888963407
  %x3 = lshr i64 %x2, 17
  %x4 = xor i64 %x2, %x3
  ret i64 %x4
}

define internal i64 @tj_dense_policy(i64 noundef %x, i32 noundef %k) noinline "lyra.vm.force" {
entry:
  %sel = and i32 %k, 7
  switch i32 %sel, label %d7 [
    i32 0, label %d0
    i32 1, label %d1
    i32 2, label %d2
    i32 3, label %d3
    i32 4, label %d4
    i32 5, label %d5
    i32 6, label %d6
  ]
d0:
  %r0 = call i64 @tj_leaf_mix(i64 %x, i32 %k)
  %o0 = add i64 %r0, 11
  br label %done
d1:
  %r1 = call i64 @tj_leaf_mix(i64 %x, i32 101)
  %o1 = xor i64 %r1, 23
  br label %done
d2:
  %o2 = sub i64 %x, 37
  br label %done
d3:
  %o3 = mul i64 %x, 2862933555777941757
  br label %done
d4:
  %o4 = add i64 %x, 53
  br label %done
d5:
  %o5 = xor i64 %x, 71
  br label %done
d6:
  %o6 = shl i64 %x, 3
  br label %done
d7:
  %o7 = lshr i64 %x, 2
  br label %done
done:
  %out = phi i64 [ %o0, %d0 ], [ %o1, %d1 ], [ %o2, %d2 ], [ %o3, %d3 ],
                 [ %o4, %d4 ], [ %o5, %d5 ], [ %o6, %d6 ], [ %o7, %d7 ]
  ret i64 %out
}

define i64 @tj_driver(i64 noundef %x, i32 noundef %k) "lyra.no_vm" {
entry:
  %a = call i64 @tj_leaf_mix(i64 %x, i32 %k)
  %k2 = add i32 %k, 1
  %b = call i64 @tj_dense_policy(i64 %a, i32 %k2)
  %c = call i64 @tj_dense_policy(i64 %x, i32 %k)
  %res = xor i64 %b, %c
  ret i64 %res
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type DrvFn = unsafe extern "C" fn(u64, u32) -> u64;
        let fp = unsafe { plain_ee.get_function::<DrvFn>("tj_driver") }.unwrap();

        for &(seed, shared_engine, stack_bytecode) in &[
            (0u64, false, false),
            (42, false, true),
            (0, true, true),
            (1, true, true),
            (42, true, true),
        ] {
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let stats = transform_with_config(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(stats.functions, 2, "seed={seed} shared={shared_engine}");
            obf.verify().unwrap();

            // Run arg_encode after virtualization to verify it cleanly skips
            // ctx-entangled shared-engine entry stubs without re-introducing
            // plaintext adapter decodes.
            let _ = super::super::arg_encode::apply_with_options(&ctx, &mut obf, true).unwrap();
            obf.verify().unwrap();

            let mod_ir = obf.print_to_string().to_string();
            // Pillar J2: Split SoA bytecode banks (`bc.b1`, `bc.b2`, and `bc.b3`
            // on 4-bank non-SwitchDense functions).
            assert!(
                mod_ir.contains(".lyra.vm.bc.b1") && mod_ir.contains(".lyra.vm.bc.b2"),
                "expected split SoA bytecode banks (seed={seed} shared={shared_engine} stack={stack_bytecode})"
            );
            if !shared_engine {
                // `tj_leaf_mix` has no SwitchDense -> must emit 4 heterogeneous banks (`bc.b3`).
                assert!(
                    mod_ir.contains(".lyra.vm.bc.b3"),
                    "expected 4-bank SoA split for non-SwitchDense VM (seed={seed})"
                );
            }
            if stack_bytecode {
                // Pillar J1: CBC/Feistel stack bytecode unpacker + encrypted
                // volatile-wiped `[8 x i32]` `vm.sctx` + position-coupled keys.
                assert!(
                    mod_ir.contains("vm.cbc.pw")
                        && mod_ir.contains("vm.cbc.nx")
                        && mod_ir.contains("vm.ncbc.pw")
                        && mod_ir.contains("%vm.sctx = alloca [8 x i32]")
                        && mod_ir.contains("vm.sc.pm")
                        && mod_ir.contains("call void @llvm.memset.inline.p0.i64(ptr %vm.sctx, i8 0, i64 32, i1 true)"),
                    "expected CBC/Feistel stack unpacker + volatile-wiped vm.sctx (seed={seed} shared={shared_engine})"
                );
            }
            if shared_engine {
                // Pillar J3: Zero-plaintext additive IoFrame <-> CtxKey fusion
                // inside shared-engine entry stubs (zero `ctx.dec`, zero `vs.ret64`).
                let mut checked_stubs = 0usize;
                for f in obf.get_functions() {
                    if f.get_string_attribute(AttributeLoc::Function, "lyra.vm.entry_stub")
                        .is_some()
                        && f.get_string_attribute(AttributeLoc::Function, "lyra.vm.ctx_entangled")
                            .is_some()
                    {
                        let fn_ir = f.print_to_string().to_string();
                        checked_stubs += 1;
                        assert!(
                            fn_ir.contains("ctx.umb")
                                && fn_ir.contains("ctx.aa")
                                && fn_ir.contains("ctx.ab.ord")
                                && fn_ir.contains("ctx.rp1b")
                                && fn_ir.contains("ctx.rb.ord")
                                && fn_ir.contains("ctx.rp2b"),
                            "expected zero-plaintext additive CtxKey<->IoFrame fusion in stub:\n{fn_ir}"
                        );
                        assert!(
                            !fn_ir.contains("%ctx.dec =")
                                && !fn_ir.contains("%vs.ret64 =")
                                && !fn_ir.contains("%vs.retf ="),
                            "entangled shared-engine entry stub must NOT materialize plaintext args or return:\n{fn_ir}"
                        );
                    }
                }
                assert!(
                    checked_stubs >= 1,
                    "expected at least one ctx-entangled shared-engine entry stub (seed={seed})"
                );
            }

            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fo = unsafe { obf_ee.get_function::<DrvFn>("tj_driver") }.unwrap();
            for k in 0u32..16 {
                for &x in &[
                    0u64,
                    1,
                    0x1122_3344_5566_7788,
                    0xdead_beef_cafe_babe,
                    u64::MAX,
                ] {
                    assert_eq!(
                        unsafe { fo.call(x, k) },
                        unsafe { fp.call(x, k) },
                        "tj_driver mismatch seed={seed} shared={shared_engine} stack={stack_bytecode} x={x:#x} k={k}"
                    );
                }
            }

            // Verify opaque-symbols renames every split SoA bank global cleanly.
            super::super::opaque_symbols::apply(&ctx, &mut obf).unwrap();
            obf.verify().unwrap();
            let renamed = obf.print_to_string().to_string();
            assert!(
                !renamed.contains(".lyra.vm.bc.b"),
                "opaque-symbols must scrub all split SoA bank global names"
            );
        }

        // Verify 5-target native object lowering (ELF x86-64/ARM64, Mach-O ARM64,
        // COFF x86-64/ARM64) with CBC stack bytecode + SoA banks + masked IoFrame.
        use inkwell::targets::{
            CodeModel, FileType, InitializationConfig, RelocMode, Target, TargetTriple,
        };
        Target::initialize_all(&InitializationConfig::default());
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&ctx, ir);
            m.set_triple(&TargetTriple::create(triple));
            let target = Target::from_triple(&TargetTriple::create(triple)).unwrap();
            let tm = target
                .create_target_machine(
                    &TargetTriple::create(triple),
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st = transform_with_config(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: true,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(st.functions, 2, "triple={triple}");
            m.verify().unwrap();
            let obj = tm
                .write_to_memory_buffer(&m, FileType::Object)
                .unwrap_or_else(|e| panic!("Target J object emission failed for {triple}: {e}"));
            assert!(
                !obj.as_slice().is_empty(),
                "expected non-empty Target J object buffer for {triple}"
            );
        }
    }

    #[test]
    fn rolling_32epoch_domhist_and_polymorphic_4topology_feistel_inner_domain_execute_across_5_targets(
    ) {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        // Four functions exercising multi-iteration loops, branches, 32/64-bit ARX,
        // FP mixes, and shared-engine VCall/VRet so rolling 32-epoch vm.domhist
        // ratchets across many writes, multiple live epochs coexist in registers,
        // and all 4 per-function unbalanced 2-round Feistel topologies appear.
        let ir = r#"
define internal i32 @roll_helper(i32 noundef %a, i32 noundef %b) noinline {
entry:
  %x0 = xor i32 %a, %b
  %m0 = mul i32 %x0, 2654435761
  %s0 = lshr i32 %m0, 13
  %x1 = xor i32 %m0, %s0
  %p0 = add i32 %x1, 1013904223
  %c = icmp ugt i32 %p0, %a
  br i1 %c, label %hi, label %lo
hi:
  %h1 = mul i32 %p0, 2246822519
  %h2 = xor i32 %h1, %b
  ret i32 %h2
lo:
  %l1 = add i32 %p0, %a
  %l2 = mul i32 %l1, 3266489917
  ret i32 %l2
}

define i64 @roll_loop_entry(i64 noundef %seed, i32 noundef %rounds) {
entry:
  %n = and i32 %rounds, 15
  %n1 = add i32 %n, 4
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %inext, %body ]
  %acc = phi i64 [ %seed, %entry ], [ %acc_next, %body ]
  %state32 = phi i32 [ 305419896, %entry ], [ %st_next, %body ]
  %done = icmp eq i32 %i, %n1
  br i1 %done, label %exit, label %body
body:
  %lo = trunc i64 %acc to i32
  %h = call i32 @roll_helper(i32 %lo, i32 %state32)
  %h64 = zext i32 %h to i64
  %sh = shl i64 %h64, 17
  %x0 = xor i64 %acc, %sh
  %m0 = mul i64 %x0, -7046029254386353131
  %r0 = lshr i64 %m0, 29
  %acc_next = add i64 %m0, %r0
  %st_next = xor i32 %state32, %h
  %inext = add i32 %i, 1
  br label %loop
exit:
  %fin = zext i32 %state32 to i64
  %out = xor i64 %acc, %fin
  ret i64 %out
}

define i64 @roll_branch_a(i64 noundef %x, i64 noundef %y) {
entry:
  %k0 = xor i64 %x, 12345678901234567
  %k1 = add i64 %y, 98765432109876543
  %c = icmp eq i64 %k0, %k1
  br i1 %c, label %eq, label %neq
eq:
  %e0 = mul i64 %x, 6364136223846793005
  %e1 = add i64 %e0, 1442695040888963407
  ret i64 %e1
neq:
  %n0 = xor i64 %k0, %k1
  %n1 = mul i64 %n0, -4658895280553007687
  %n2 = lshr i64 %n1, 27
  %n3 = xor i64 %n1, %n2
  ret i64 %n3
}

define i32 @roll_branch_b(i32 noundef %x, i32 noundef %y, i32 noundef %z) {
entry:
  %a0 = add i32 %x, %y
  %a1 = xor i32 %a0, %z
  %a2 = mul i32 %a1, 1664525
  %a3 = add i32 %a2, 1013904223
  %cond = icmp slt i32 %a3, %x
  br i1 %cond, label %t, label %f
t:
  %t0 = xor i32 %a3, -559038737
  %t1 = mul i32 %t0, 2246822519
  ret i32 %t1
f:
  %f0 = add i32 %a3, 1985229328
  %f1 = xor i32 %f0, %y
  ret i32 %f1
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type LoopFn = unsafe extern "C" fn(u64, u32) -> u64;
        type BranchAFn = unsafe extern "C" fn(u64, u64) -> u64;
        type BranchBFn = unsafe extern "C" fn(u32, u32, u32) -> u32;
        let ref_loop = unsafe { plain_ee.get_function::<LoopFn>("roll_loop_entry") }.unwrap();
        let ref_a = unsafe { plain_ee.get_function::<BranchAFn>("roll_branch_a") }.unwrap();
        let ref_b = unsafe { plain_ee.get_function::<BranchBFn>("roll_branch_b") }.unwrap();

        let mut saw_r1_add = false;
        let mut saw_r1_xor = false;
        let mut saw_r2_add = false;
        let mut saw_r2_xor = false;
        let mut saw_swap = false;
        let mut saw_noswap = false;

        for shared_engine in [false, true] {
            for seed in [0u64, 1, 42] {
                let mut obf = parse(&ctx, ir);
                util::set_native_test_target(&obf);
                let stats = transform_with_config(
                    &mut obf,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    VmConfig {
                        superinstructions: true,
                        handler_diversify: true,
                        keyed_bytecode: true,
                        handler_nonlinear: true,
                        opaque_dispatch: true,
                        threaded_dispatch: true,
                        skip_loops: false,
                        outline_loops: false,
                        shared_engine,
                        inline_callees: false,
                        outline_islands: false,
                        stack_bytecode: true,
                        max_functions: 4,
                    },
                    &HashSet::new(),
                    None,
                )
                .unwrap();
                assert_eq!(stats.functions, 4, "seed={seed} shared={shared_engine}");
                obf.verify().unwrap();
                let txt = obf.print_to_string().to_string();

                // Verify rolling 32-epoch stack history, volatile wipes, and
                // strict OuterDomCtx helper isolation.
                assert!(
                    txt.contains("%vm.domctx = alloca [13 x i64]")
                        && txt.contains("%vm.odomctx = alloca [4 x i64]")
                        && txt.contains("%vm.domhist = alloca [32 x i64]")
                        && txt.contains("%vm.domep = alloca i32"),
                    "missing rolling-epoch allocas (seed={seed} shared={shared_engine})"
                );
                assert!(
                    txt.contains("call void @llvm.memset.inline.p0.i64(ptr align 16 %vm.domctx, i8 0, i64 104, i1 true)")
                        && txt.contains("call void @llvm.memset.inline.p0.i64(ptr align 16 %vm.odomctx, i8 0, i64 32, i1 true)")
                        && txt.contains("call void @llvm.memset.inline.p0.i64(ptr align 16 %vm.domhist, i8 0, i64 256, i1 true)")
                        && txt.contains("call void @llvm.memset.inline.p0.i64(ptr align 4 %vm.domep, i8 0, i64 4, i1 true)"),
                    "missing volatile wipes for domctx/odomctx/domhist/domep (seed={seed} shared={shared_engine})"
                );
                assert!(
                    txt.contains("vm.ep.step")
                        && txt.contains("vm.ep.nx")
                        && txt.contains("vm.ep.ok")
                        && (txt.contains(".ebnt") && (txt.contains("vm.rds.ep") || txt.contains("vm.dd.ep"))),
                    "missing branchless monotonic epoch ratchet or BNT epoch stamp/extract (seed={seed} shared={shared_engine})"
                );
                assert!(
                    txt.contains(".f1.") && txt.contains(".f2."),
                    "missing 2-round unbalanced Feistel inner algebra markers (seed={seed} shared={shared_engine})"
                );
                // Ensure shared read/write helpers never touch vm.domhist/vm.domep.
                for f in obf.get_functions() {
                    let name = f.get_name().to_str().unwrap_or("");
                    if name.starts_with("__lyra_vm_read_") || name.starts_with("__lyra_vm_write_") {
                        let ftxt = f.print_to_string().to_string();
                        assert!(
                            !ftxt.contains("vm.domhist") && !ftxt.contains("vm.ep."),
                            "helper {name} must stay outer-only and never touch rolling epoch history"
                        );
                    }
                }
                if txt.contains(".l1a") {
                    saw_r1_add = true;
                }
                if txt.contains(".l1x") {
                    saw_r1_xor = true;
                }
                if txt.contains(".r1a") {
                    saw_r2_add = true;
                }
                if txt.contains(".r1x") {
                    saw_r2_xor = true;
                }
                if txt.contains(".rsh") {
                    saw_swap = true;
                }
                if txt.contains(".lsh") {
                    saw_noswap = true;
                }

                // Semantic parity across loop iterations (exercising >20 writes / rolling epochs),
                // branches, and shared-engine VCall/VRet.
                let ee = obf
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                let obf_loop = unsafe { ee.get_function::<LoopFn>("roll_loop_entry") }.unwrap();
                let obf_a = unsafe { ee.get_function::<BranchAFn>("roll_branch_a") }.unwrap();
                let obf_b = unsafe { ee.get_function::<BranchBFn>("roll_branch_b") }.unwrap();
                for &(s, r) in &[
                    (0u64, 0u32),
                    (1, 5),
                    (0x0123_4567_89ab_cdef, 12),
                    (u64::MAX, 15),
                ] {
                    assert_eq!(
                        unsafe { obf_loop.call(s, r) },
                        unsafe { ref_loop.call(s, r) },
                        "roll_loop_entry mismatch s={s:#x} r={r} seed={seed} shared={shared_engine}"
                    );
                }
                for &(x, y) in &[
                    (0u64, 0u64),
                    (12345678901234567, 0u64.wrapping_sub(98765432109876543)),
                    (0xdead_beef_cafe_babe, 0x1357_9bdf_2468_ace0),
                    (u64::MAX, u64::MAX),
                ] {
                    assert_eq!(
                        unsafe { obf_a.call(x, y) },
                        unsafe { ref_a.call(x, y) },
                        "roll_branch_a mismatch seed={seed} shared={shared_engine}"
                    );
                }
                for &(x, y, z) in &[
                    (0u32, 0u32, 0u32),
                    (1, 2, 3),
                    (0x8000_0000, 0x7fff_ffff, 42),
                    (u32::MAX, 0x1234_5678, 0x9abc_def0),
                ] {
                    assert_eq!(
                        unsafe { obf_b.call(x, y, z) },
                        unsafe { ref_b.call(x, y, z) },
                        "roll_branch_b mismatch seed={seed} shared={shared_engine}"
                    );
                }

                // Verify opaque_symbols neutralizes all internal helper names cleanly.
                let mut renamed = obf.clone();
                super::super::opaque_symbols::apply(&ctx, &mut renamed).unwrap();
                renamed.verify().unwrap();
                let clean = renamed.print_to_string().to_string();
                assert!(!clean.contains("__lyra_vm_cinit_"));
                assert!(!clean.contains("__lyra_vm_read_"));
                assert!(!clean.contains("__lyra_vm_write_"));
            }
        }
        assert!(
            saw_r1_add && saw_r1_xor && saw_r2_add && saw_r2_xor && saw_swap && saw_noswap,
            "expected all 4 polymorphic Feistel round topologies across functions/seeds"
        );

        // Cross-target object emission across all 5 native CI triples.
        util::init_llvm_test_targets();
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&ctx, ir);
            m.set_triple(&TargetTriple::create(triple));
            let target = Target::from_triple(&TargetTriple::create(triple)).unwrap();
            let tm = target
                .create_target_machine(
                    &TargetTriple::create(triple),
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st = transform_with_config(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: true,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(st.functions, 4, "triple={triple}");
            m.verify().unwrap();
            let obj = tm
                .write_to_memory_buffer(&m, FileType::Object)
                .unwrap_or_else(|e| {
                    panic!("rolling-epoch VM object emission failed for {triple}: {e}")
                });
            assert!(
                !obj.as_slice().is_empty(),
                "expected non-empty rolling-epoch object buffer for {triple}"
            );
        }
    }

    #[test]
    fn target_n_vm_supports_scmp_ucmp_fptosat_and_inline_mem_intrinsics() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let ir = r#"
declare i8 @llvm.scmp.i8.i64(i64, i64)
declare i8 @llvm.ucmp.i8.i64(i64, i64)
declare i8 @llvm.scmp.i8.i128(i128, i128)
declare i32 @llvm.fptosi.sat.i32.f64(double)
declare i64 @llvm.fptoui.sat.i64.f32(float)
declare void @llvm.memcpy.inline.p0.p0.i64(ptr noalias writeonly, ptr noalias readonly, i64 immarg, i1 immarg)
declare void @llvm.memset.inline.p0.i64(ptr writeonly, i8, i64 immarg, i1 immarg)

define i64 @cmp_and_sat_and_inline_mem(i64 noundef %a, i64 noundef %b, double noundef %fd, float noundef %ff) {
entry:
  %buf = alloca [16 x i8], align 8
  %src = alloca [16 x i8], align 8
  call void @llvm.memset.inline.p0.i64(ptr align 8 %src, i8 90, i64 16, i1 true)
  store i64 %a, ptr %src, align 8
  call void @llvm.memcpy.inline.p0.p0.i64(ptr align 8 %buf, ptr align 8 %src, i64 16, i1 false)
  %loaded = load i64, ptr %buf, align 8
  %sc = call i8 @llvm.scmp.i8.i64(i64 %a, i64 %b)
  %uc = call i8 @llvm.ucmp.i8.i64(i64 %a, i64 %b)
  %a128 = sext i64 %a to i128
  %b128 = sext i64 %b to i128
  %s128 = call i8 @llvm.scmp.i8.i128(i128 %a128, i128 %b128)
  %si = call i32 @llvm.fptosi.sat.i32.f64(double %fd)
  %ui = call i64 @llvm.fptoui.sat.i64.f32(float %ff)
  %sc64 = sext i8 %sc to i64
  %uc64 = sext i8 %uc to i64
  %s128_64 = sext i8 %s128 to i64
  %si64 = sext i32 %si to i64
  %m0 = xor i64 %loaded, %ui
  %m1 = add i64 %m0, %si64
  %m2 = add i64 %m1, %sc64
  %m3 = xor i64 %m2, %uc64
  %out = add i64 %m3, %s128_64
  call void @llvm.memset.inline.p0.i64(ptr align 8 %buf, i8 0, i64 16, i1 true)
  ret i64 %out
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let p_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type TargetFn = unsafe extern "C" fn(i64, i64, f64, f32) -> i64;
        let pf = unsafe { p_ee.get_function::<TargetFn>("cmp_and_sat_and_inline_mem") }.unwrap();

        let cases: &[(i64, i64, f64, f32)] = &[
            (0, 0, 0.0, 0.0),
            (-1, 1, 123.75, 42.5),
            (1, -1, -99999.25, -5.0),
            (i64::MIN, i64::MAX, 1e20, 1e30),
            (i64::MAX, i64::MIN, -1e20, f32::NAN),
            (42, 42, f64::NAN, f32::INFINITY),
        ];

        for &seed in &[0u64, 42] {
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let st = transform_with_config(
                &mut obf,
                &mut StdRng::seed_from_u64(seed),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: false,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: false,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(
                st.functions, 1,
                "expected cmp_and_sat_and_inline_mem virtualized"
            );
            obf.verify().unwrap();
            let o_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let of =
                unsafe { o_ee.get_function::<TargetFn>("cmp_and_sat_and_inline_mem") }.unwrap();
            for &(a, b, fd, ff) in cases {
                assert_eq!(
                    unsafe { of.call(a, b, fd, ff) },
                    unsafe { pf.call(a, b, fd, ff) },
                    "mismatch seed={seed} a={a} b={b} fd={fd} ff={ff}"
                );
            }
        }

        // Cross-target object emission across all 5 native CI triples.
        util::init_llvm_test_targets();
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&ctx, ir);
            m.set_triple(&TargetTriple::create(triple));
            let target = Target::from_triple(&TargetTriple::create(triple)).unwrap();
            let tm = target
                .create_target_machine(
                    &TargetTriple::create(triple),
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st = transform_with_config(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: false,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: false,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(st.functions, 1, "triple={triple}");
            m.verify().unwrap();
            let obj = tm
                .write_to_memory_buffer(&m, FileType::Object)
                .unwrap_or_else(|e| panic!("target N VM lowering failed for {triple}: {e}"));
            assert!(!obj.as_slice().is_empty(), "empty object for {triple}");
        }
    }

    #[test]
    fn target_o_split_prefix_a2b_operand_tag22_zero_coexist_commit_and_decoys() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let ir = r#"
define i64 @target_o_oracle(i64 noundef %a, i64 noundef %b, i32 noundef %c, i32 noundef %d) "lyra.vm.force" {
entry:
  %s0 = add i32 %c, %d
  %s1 = sub i32 %s0, 17
  %s2 = xor i32 %s1, %c
  %s3 = add i32 %s2, %d
  %s4 = mul i32 %s3, 3
  %s5 = add i32 %s4, %s1
  %s6 = lshr i32 %s5, 3
  %s6a = ashr i32 %s4, 2
  %s6b = shl i32 %s6, 1
  %s6c = or i32 %s6a, %s6b
  %s7 = xor i32 %s6c, %s2
  %s8 = add i32 %s7, %s0
  %s9 = or i32 %s8, 1
  %sd = udiv i32 %s4, %s9
  %sr = urem i32 %s5, %s9
  %eq32 = icmp eq i32 %sd, %sr
  %ne32 = icmp ne i32 %s8, %c
  %c16 = trunc i32 %s8 to i16
  %d16 = trunc i32 %c to i16
  %eq16 = icmp eq i16 %c16, %d16
  %ult32 = icmp ult i32 %s5, %d
  %sgt32 = icmp sgt i32 %s7, %c
  %sel32a = select i1 %eq32, i32 %s3, i32 %sd
  %sel32b = select i1 %ne32, i32 %sel32a, i32 %sr
  %sel32c = select i1 %ult32, i32 %sel32b, i32 %s4
  %sel32d = select i1 %eq16, i32 %sel32c, i32 %s5
  %sel32 = select i1 %sgt32, i32 %sel32d, i32 %s8
  %ext = zext i32 %sel32 to i64
  %sext = sext i32 %s7 to i64
  %w0 = add i64 %a, %b
  %w1 = xor i64 %w0, %a
  %w2 = add i64 %w1, %b
  %w3 = sub i64 %w2, 1234567
  %w4 = mul i64 %w3, 5
  %w5 = lshr i64 %w4, 7
  %w5a = ashr i64 %w4, 5
  %w5b = shl i64 %w5, 3
  %w5c = or i64 %w5a, %w5b
  %w6 = xor i64 %w5c, %sext
  %w7 = add i64 %w6, %a
  %w7o = or i64 %w7, 1
  %wd = udiv i64 %a, %w7o
  %wr = urem i64 %b, %w7o
  %eq64 = icmp eq i64 %wd, %wr
  %slt64 = icmp slt i64 %w3, %a
  %ugt64 = icmp ugt i64 %w6, %b
  %w8a = select i1 %eq64, i64 %wd, i64 %wr
  %w8b = select i1 %slt64, i64 %w8a, i64 %w4
  %w8 = select i1 %ugt64, i64 %w8b, i64 %w7
  %w9 = add i64 %w8, %ext
  %tag = and i32 %sel32, 3
  switch i32 %tag, label %sw3 [
    i32 0, label %sw0
    i32 1, label %sw1
    i32 2, label %sw2
  ]

sw0:
  %e0 = xor i64 %w9, 4919
  %e1 = add i64 %e0, %a
  %e2 = sub i64 %e1, %w1
  br label %join

sw1:
  %n0 = add i64 %w9, %w1
  %n1 = xor i64 %n0, %ext
  %n2 = add i64 %n1, %b
  br label %join

sw2:
  %m0 = mul i64 %w9, 2862933555777941757
  %m1 = add i64 %m0, %a
  %m2 = xor i64 %m1, %w2
  br label %join

sw3:
  %k0 = sub i64 %w9, %b
  %k1 = xor i64 %k0, 305419896
  %k2 = add i64 %k1, %ext
  br label %join

join:
  %res = phi i64 [ %e2, %sw0 ], [ %n2, %sw1 ], [ %m2, %sw2 ], [ %k2, %sw3 ]
  ret i64 %res
}

define i64 @target_o_peer(i64 noundef %x, i64 noundef %y, i32 noundef %u, i32 noundef %v) "lyra.vm.force" {
entry:
  %r0 = call i64 @target_o_oracle(i64 %x, i64 %y, i32 %u, i32 %v)
  %t0 = add i32 %u, %v
  %t1 = add i32 %t0, 91
  %t2 = xor i32 %t1, %v
  %eq = icmp eq i32 %t2, %u
  %t3 = select i1 %eq, i32 %t0, i32 %t2
  %r1 = call i64 @target_o_oracle(i64 %r0, i64 %x, i32 %t3, i32 %t1)
  %out = xor i64 %r0, %r1
  ret i64 %out
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let p_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type TargetFn = unsafe extern "C" fn(i64, i64, i32, i32) -> i64;
        let pf_oracle = unsafe { p_ee.get_function::<TargetFn>("target_o_oracle") }.unwrap();
        let pf_peer = unsafe { p_ee.get_function::<TargetFn>("target_o_peer") }.unwrap();

        let cases: &[(i64, i64, i32, i32)] = &[
            (0, 0, 0, 0),
            (1, 2, 3, 4),
            (
                0x1122_3344_5566_7788u64 as i64,
                0x99aa_bbcc_ddee_ff00u64 as i64,
                0x1234_5678,
                0x9abc_def0u32 as i32,
            ),
            (i64::MIN, i64::MAX, i32::MIN, i32::MAX),
            (-1, 1, -1, 1),
            (1234567, 0, 17, 0),
        ];

        for &seed in &[0u64, 42] {
            for &(shared_engine, stack_bytecode) in &[(false, false), (true, true)] {
                let mut obf = parse(&ctx, ir);
                util::set_native_test_target(&obf);
                let st = transform_with_config(
                    &mut obf,
                    &mut StdRng::seed_from_u64(seed),
                    None,
                    VmConfig {
                        superinstructions: shared_engine,
                        handler_diversify: true,
                        keyed_bytecode: true,
                        handler_nonlinear: true,
                        opaque_dispatch: true,
                        threaded_dispatch: true,
                        skip_loops: false,
                        outline_loops: false,
                        shared_engine,
                        inline_callees: false,
                        outline_islands: false,
                        stack_bytecode,
                        max_functions: 4,
                    },
                    &HashSet::new(),
                    None,
                )
                .unwrap();
                assert_eq!(st.functions, 2, "seed={seed} shared={shared_engine}");
                obf.verify().unwrap();

                // Prong 1: Split-prefix A2B helpers MUST take exactly 3 params
                // `(P2In, G2In, TKey)` with zero `MOut` or Shift=1/2 inside the helper.
                let mut a2b_helpers = 0usize;
                let mut rf_helpers = 0usize;
                let mut wr_helpers = 0usize;
                let mut eq_helpers = 0usize;
                for f in obf.get_functions() {
                    let name = f.get_name().to_str().unwrap_or("");
                    if name.starts_with("__lyra_vm_a2b_32") || name.starts_with("__lyra_vm_a2b_64")
                    {
                        a2b_helpers += 1;
                        assert_eq!(
                            f.count_params(),
                            3,
                            "split-prefix A2B helper {name} must take exactly 3 args (no MOut)"
                        );
                        let fn_ir = f.print_to_string().to_string();
                        assert!(
                            !fn_ir.contains("vm.a2b.pmb")
                                && !fn_ir.contains("vm.a2b.p0")
                                && !fn_ir.contains(", 2\n")
                                && fn_ir.contains(", 4\n")
                                && fn_ir.contains("vm.a2b.c"),
                            "split-prefix A2B helper {name} must start at Shift=4 with no P0/MOut:\n{fn_ir}"
                        );
                    } else if name.starts_with("__lyra_vm_read_32")
                        || name.starts_with("__lyra_vm_read_64")
                    {
                        let fn_ir = f.print_to_string().to_string();
                        assert!(
                            !fn_ir.contains(".vk") && !fn_ir.contains(".lxk") && !fn_ir.contains(".fiw"),
                            "shared read helper {name} must NOT observe per-register Key22:\n{fn_ir}"
                        );
                    } else if name.starts_with("__lyra_vm_read_f_32")
                        || name.starts_with("__lyra_vm_read_f_64")
                    {
                        rf_helpers += 1;
                        let fn_ir = f.print_to_string().to_string();
                        assert!(
                            fn_ir.contains("vm.rf.ot.t22")
                                && fn_ir.contains("vm.rf.tkc")
                                && fn_ir.contains("vm.rf.nodom"),
                            "Prong 3 operand Tag22 / dom-skip check missing in {name}:\n{fn_ir}"
                        );
                    } else if name.starts_with("__lyra_vm_write_32")
                        || name.starts_with("__lyra_vm_write_64")
                    {
                        wr_helpers += 1;
                        let fn_ir = f.print_to_string().to_string();
                        assert!(
                            fn_ir.contains("decoy:")
                                && fn_ir.contains("vm.ww.d01")
                                && fn_ir.contains("vm.ww.dtag")
                                && !fn_ir.contains(".vk")
                                && !fn_ir.contains(".lxk")
                                && !fn_ir.contains(".fiw"),
                            "Prong 5 scattered tag-verified decoy refresh or zero-Key22 isolation missing in {name}:\n{fn_ir}"
                        );
                    } else if name.starts_with("__lyra_vm_eq_") {
                        eq_helpers += 1;
                    }
                }
                assert!(
                    a2b_helpers >= 1
                        && wr_helpers >= 1
                        && (stack_bytecode || rf_helpers >= 1)
                        && (shared_engine || eq_helpers >= 1),
                    "expected split-prefix A2B ({a2b_helpers}), read_f ({rf_helpers}), write ({wr_helpers}), and eq ({eq_helpers}) helpers (shared={shared_engine} stack_bytecode={stack_bytecode})"
                );

                let mod_ir = obf.print_to_string().to_string();
                let has_key22_enc = mod_ir.contains("vm.wds.lxk")
                    || mod_ir.contains("vm.cmd.lxk")
                    || mod_ir.contains("vm.de.lxk");
                let has_key22_dec = mod_ir.contains("vm.rds.lxk") || mod_ir.contains("vm.dd.lxk");
                let has_key22_baked = mod_ir.contains("vm.vr.bk")
                    && (mod_ir.contains("vm.rds.fi") || mod_ir.contains("vm.dd.fi"));
                let has_goubin_b2a = mod_ir.contains("vm.b2a.t0")
                    && mod_ir.contains("vm.b2a.g2")
                    && mod_ir.contains("vm.b2a.s0")
                    && !mod_ir.contains("vm.b2a.and");
                let has_split_epsh = mod_ir.contains(".epsa");
                let has_eidx = mod_ir.contains("vm.cb.eidx");
                let has_didx = mod_ir.contains("vm.cm.didx");
                let has_oob = mod_ir.contains("vm.cm.oob");
                let has_p2in = mod_ir.contains("vm.a2b.p2in");
                let has_g2in = mod_ir.contains("vm.a2b.g2in");
                let has_eqbl = eq_helpers == 0
                    || (mod_ir.contains("vm.eq.bl") && mod_ir.contains("vm.eq.lab"));
                assert!(
                    has_key22_enc
                        && has_key22_dec
                        && has_key22_baked
                        && has_goubin_b2a
                        && has_split_epsh
                        && has_eidx
                        && has_didx
                        && has_oob
                        && has_p2in
                        && has_g2in
                        && has_eqbl,
                    "missing Target O v4 markers (seed={seed} shared={shared_engine} stack={stack_bytecode}: enc={has_key22_enc} dec={has_key22_dec} baked={has_key22_baked} b2a={has_goubin_b2a} epsh={has_split_epsh} eidx={has_eidx} didx={has_didx} oob={has_oob} p2in={has_p2in} g2in={has_g2in} eqbl={has_eqbl})"
                );

                let o_ee = obf
                    .create_jit_execution_engine(OptimizationLevel::Aggressive)
                    .unwrap();
                let of_oracle =
                    unsafe { o_ee.get_function::<TargetFn>("target_o_oracle") }.unwrap();
                let of_peer = unsafe { o_ee.get_function::<TargetFn>("target_o_peer") }.unwrap();
                for &(a, b, c, d) in cases {
                    assert_eq!(
                        unsafe { of_oracle.call(a, b, c, d) },
                        unsafe { pf_oracle.call(a, b, c, d) },
                        "oracle mismatch seed={seed} shared={shared_engine}"
                    );
                    assert_eq!(
                        unsafe { of_peer.call(a, b, c, d) },
                        unsafe { pf_peer.call(a, b, c, d) },
                        "peer mismatch seed={seed} shared={shared_engine}"
                    );
                }
            }
        }

        // Cross-target object emission across all 5 native CI triples.
        util::init_llvm_test_targets();
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        ] {
            let mut m = parse(&ctx, ir);
            m.set_triple(&TargetTriple::create(triple));
            let target = Target::from_triple(&TargetTriple::create(triple)).unwrap();
            let tm = target
                .create_target_machine(
                    &TargetTriple::create(triple),
                    "generic",
                    "",
                    OptimizationLevel::Aggressive,
                    RelocMode::PIC,
                    CodeModel::Default,
                )
                .unwrap();
            m.set_data_layout(&tm.get_target_data().get_data_layout());
            let st = transform_with_config(
                &mut m,
                &mut StdRng::seed_from_u64(42),
                None,
                VmConfig {
                    superinstructions: true,
                    handler_diversify: true,
                    keyed_bytecode: true,
                    handler_nonlinear: true,
                    opaque_dispatch: true,
                    threaded_dispatch: true,
                    skip_loops: false,
                    outline_loops: false,
                    shared_engine: true,
                    inline_callees: false,
                    outline_islands: false,
                    stack_bytecode: true,
                    max_functions: 4,
                },
                &HashSet::new(),
                None,
            )
            .unwrap();
            assert_eq!(st.functions, 2, "triple={triple}");
            m.verify().unwrap();
            let obj = tm
                .write_to_memory_buffer(&m, FileType::Object)
                .unwrap_or_else(|e| panic!("Target O VM lowering failed for {triple}: {e}"));
            assert!(!obj.as_slice().is_empty(), "empty object for {triple}");
        }
    }
}
