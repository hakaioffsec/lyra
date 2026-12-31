// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Register-only literal decoding. The empty asm has an initialized, tied
//! input/output register: its result is exactly C xor K. XOR with K therefore
//! recovers C for every bit pattern, independently of signed interpretation.
//! LLVM cannot inspect that identity, but no memory, frame, or observable side
//! effect is introduced. Replacing just the operand preserves flags, metadata,
//! and poison behavior (including exact/nsw/nuw and unknown other operands).

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use anyhow::Result;
use inkwell::basic_block::BasicBlock;
use inkwell::context::Context;
use inkwell::module::Module;
use inkwell::types::{AsTypeRef, FloatType, IntType};
use inkwell::values::{
    AsValueRef, BasicValue, BasicValueEnum, InstructionOpcode, InstructionValue, IntValue,
};
use llvm_sys::core::*;
use llvm_sys::prelude::{LLVMBasicBlockRef, LLVMTypeRef, LLVMValueRef};
use llvm_sys::LLVMTypeKind;
use rand::RngExt;

use super::coverage::{self, Counts};
use super::integer_decoder::{self, Decoder, Exclusions};
use super::{seed, util};

const FUNCTION_LIMIT: usize = 8;
const TIER3_FUNCTION_LIMIT: usize = 24;
const MODULE_LIMIT: usize = 128;
const MARKER: &str = "lyra.constant_blind";
const ZERO_MARKER: &str = "lyra.constant_blind_zero";
const FP_MARKER: &str = "lyra.constant_blind_fp";
const ICMP_MARKER: &str = "lyra.constant_blind_icmp";

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PointFunctionStats {
    pub functions_transformed: u64,
    pub sites_transformed: u64,
    pub instructions_added: u64,
    pub dyn_eq_sites_transformed: u64,
    pub hot_i128_sites_transformed: u64,
    pub hot_i128_functions_transformed: u64,
}

impl PointFunctionStats {
    pub fn add_assign(&mut self, other: Self) {
        self.functions_transformed += other.functions_transformed;
        self.sites_transformed += other.sites_transformed;
        self.instructions_added += other.instructions_added;
        self.dyn_eq_sites_transformed += other.dyn_eq_sites_transformed;
        self.hot_i128_sites_transformed += other.hot_i128_sites_transformed;
        self.hot_i128_functions_transformed += other.hot_i128_functions_transformed;
    }
}

unsafe extern "C" {
    fn lyra_constant_blind_memeq_module(
        module: llvm_sys::prelude::LLVMModuleRef,
        seed: u64,
        stats: *mut PointFunctionStats,
    ) -> i32;
    fn lyra_constant_blind_icmp_module(
        module: llvm_sys::prelude::LLVMModuleRef,
        seed: u64,
        stats: *mut PointFunctionStats,
    ) -> i32;
}

#[derive(Clone, Copy)]
struct Site<'ctx> {
    instruction: InstructionValue<'ctx>,
    insert_before: InstructionValue<'ctx>,
    phi_pred: Option<LLVMBasicBlockRef>,
    index: u32,
    literal: IntValue<'ctx>,
    bits: u64,
    fn_order: usize,
    order: usize,
    fn_rank: u8,
    tier: u8,
    entropy_score: u16,
}

/// Module-wide ranking for bounded constant-blinding selection (`MODULE_LIMIT`):
/// - Genuine high-entropy user constants (tier 3) always beat structural masks,
///   synthetic pass constants, and small/narrow literals anywhere in the module,
///   distributing round-robin across functions if tier-3 sites themselves exceed
///   `MODULE_LIMIT`.
/// - Remaining budget across tiers 0..=2 is distributed round-robin across every
///   eligible function (every function's rank-0 site before any function's
///   rank-1 site, etc.), preferring higher tier/entropy within each round so
///   early boilerplate or EH functions never starve later user functions.
fn module_rank_key(s: &Site<'_>) -> (u8, u8, u16, Reverse<usize>, Reverse<usize>) {
    if s.tier >= 3 {
        (
            3,
            u8::MAX - s.fn_rank,
            s.entropy_score,
            Reverse(s.fn_order),
            Reverse(s.order),
        )
    } else {
        let tier_score = u16::from(s.tier) * 512 + s.entropy_score;
        (
            2,
            u8::MAX - s.fn_rank,
            tier_score,
            Reverse(s.fn_order),
            Reverse(s.order),
        )
    }
}

fn is_contiguous_ones(x: u64) -> bool {
    if x == 0 {
        return false;
    }
    let low = x & x.wrapping_neg();
    let shifted = x.wrapping_add(low);
    (shifted & shifted.wrapping_sub(1)) == 0
}

pub(crate) fn is_high_entropy_literal(width: u32, bits: u64) -> bool {
    if width < 32 {
        return false;
    }
    let mask = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let value = bits & mask;
    let inverted = (!value) & mask;
    value > 0xff && inverted > 0xff
}

/// Ranks an integer literal for bounded constant-blinding selection within the
/// per-function 8-site cap:
/// - Tier 3: genuine high-entropy user constants (magic/crypto/table literals),
///   sub-ranked by non-trivial/distinct byte diversity and bit transitions.
/// - Tier 2: user structural masks / powers-of-two / single-byte broadcasts
///   (e.g. `0x7fffffff`, `0x00010000`, `0x01010101`, `0x00ff00ff`).
/// - Tier 1: synthetic MBA/arg-encode constants (`width >= 32`, non-small).
/// - Tier 0: small or narrow (`i8`/`i16`) literals.
pub(crate) fn literal_priority(width: u32, bits: u64, synthetic: bool) -> (u8, u16) {
    if !is_high_entropy_literal(width, bits) {
        return (0, 0);
    }
    if synthetic {
        return (1, 0);
    }
    let mask = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let value = bits & mask;
    let inverted = (!value) & mask;
    let byte_count = (width / 8) as usize;
    let mut seen = [0u64; 4];
    let mut distinct_bytes = 0u16;
    let mut non_trivial_bytes = 0u16;
    for b_idx in 0..byte_count {
        let byte = ((value >> (b_idx * 8)) & 0xff) as usize;
        let slot = byte >> 6;
        let bit = 1u64 << (byte & 63);
        if (seen[slot] & bit) == 0 {
            seen[slot] |= bit;
            distinct_bytes += 1;
        }
        if byte != 0x00 && byte != 0xff {
            non_trivial_bytes += 1;
        }
    }
    let transitions = ((value ^ (value >> 1)) & (mask >> 1)).count_ones() as u16;
    let is_structural = is_contiguous_ones(value)
        || is_contiguous_ones(inverted)
        || distinct_bytes <= 1
        || (distinct_bytes <= 2 && transitions <= 8);
    if is_structural {
        return (2, distinct_bytes * 16 + transitions);
    }
    let width_bonus = if width == 64 { 8 } else { 0 };
    let score = non_trivial_bytes * 32 + distinct_bytes * 16 + transitions + width_bonus;
    (3, score)
}

/// True for non-trivial small (`<= 0xff` / negative small values other than -1)
/// or narrow (`i8`/`i16`) literals that stay Tier-0 in unannotated builds
/// (excluding `0`, `1`, and all-ones/`-1`).
pub(crate) fn is_nontrivial_small_or_narrow_literal(width: u32, bits: u64) -> bool {
    if !matches!(width, 8 | 16 | 32 | 64) || is_high_entropy_literal(width, bits) {
        return false;
    }
    let mask = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let value = bits & mask;
    value != 0 && value != 1 && value != mask
}

/// Function-aware priority ranking: explicitly source-annotated functions
/// (`lyra.cb.annotated`) promote non-trivial narrow (`i8`/`i16`) and small
/// user literals into Tier 3 with sub-scores strictly below genuine `>= 32`-bit
/// high-entropy constants (`>= 65`), so magic/crypto literals still rank first
/// while domain constants (range bounds, narrow status codes) get adaptive
/// per-function headroom instead of starving in Tier 0.
pub(crate) fn literal_priority_for_function(
    width: u32,
    bits: u64,
    synthetic: bool,
    annotated_priority: bool,
) -> (u8, u16) {
    let base = literal_priority(width, bits, synthetic);
    if annotated_priority
        && !synthetic
        && base.0 == 0
        && is_nontrivial_small_or_narrow_literal(width, bits)
    {
        let mask = if width == 64 {
            u64::MAX
        } else {
            (1u64 << width) - 1
        };
        let value = bits & mask;
        let wide_narrow_bonus = if value > 0xff { 8u16 } else { 0u16 };
        let sub_score = 1u16 + (width / 8) as u16 + wide_narrow_bonus;
        return (3, sub_score);
    }
    base
}

#[derive(Clone)]
enum FpSiteKind<'ctx> {
    Scalar {
        int_ty: IntType<'ctx>,
        fp_ty: FloatType<'ctx>,
        bits: u64,
    },
    Vector {
        elem_int_ty: IntType<'ctx>,
        int_vec_ty: LLVMTypeRef,
        fp_vec_ty: LLVMTypeRef,
        lanes: Vec<u64>,
    },
}

struct FpSite<'ctx> {
    instruction: InstructionValue<'ctx>,
    index: u32,
    kind: FpSiteKind<'ctx>,
    order: usize,
}

struct VecIntSite<'ctx> {
    instruction: InstructionValue<'ctx>,
    index: u32,
    elem_int_ty: IntType<'ctx>,
    vec_ty: LLVMTypeRef,
    lanes: Vec<u64>,
    fn_order: usize,
}

pub(crate) fn is_assume_only_instruction(inst: InstructionValue<'_>) -> bool {
    unsafe {
        let mut u = LLVMGetFirstUse(inst.as_value_ref());
        if u.is_null() {
            return false;
        }
        while !u.is_null() {
            let user = LLVMGetUser(u);
            if user.is_null() || LLVMIsACallInst(user).is_null() {
                return false;
            }
            let called = LLVMGetCalledValue(user);
            if called.is_null() {
                return false;
            }
            let mut len = 0usize;
            let ptr = LLVMGetValueName2(called, &mut len);
            if ptr.is_null() || len == 0 {
                return false;
            }
            let bytes = std::slice::from_raw_parts(ptr as *const u8, len);
            if bytes != b"llvm.assume" {
                return false;
            }
            u = LLVMGetNextUse(u);
        }
        true
    }
}

pub(crate) fn is_eligible_operand(opcode: InstructionOpcode, index: u32) -> bool {
    allowed(opcode, index)
}

fn allowed(opcode: InstructionOpcode, index: u32) -> bool {
    use InstructionOpcode::*;
    match opcode {
        Add | Sub | Mul | UDiv | SDiv | URem | SRem | And | Or | Xor | Shl | LShr | AShr | ICmp => {
            index < 2
        }
        Select => index == 1 || index == 2,
        Trunc | ZExt | SExt | Store | Return => index == 0,
        Phi => true,
        _ => false,
    }
}

/// For a `PHINode` incoming constant at `index`, resolves a safe insertion
/// anchor right before the incoming predecessor block's terminator (only when
/// the predecessor is outside MSVC EH funclets and ends in a non-EH branch,
/// switch, or indirectbr terminator).
fn phi_predecessor_anchor<'ctx>(
    phi: InstructionValue<'ctx>,
    index: u32,
    win_entry_blocks: Option<&HashSet<usize>>,
) -> Option<(InstructionValue<'ctx>, LLVMBasicBlockRef)> {
    let pred_raw = unsafe { LLVMGetIncomingBlock(phi.as_value_ref(), index) };
    if pred_raw.is_null() {
        return None;
    }
    if win_entry_blocks.is_some_and(|allowed| !allowed.contains(&(pred_raw as usize))) {
        return None;
    }
    let pred_bb = unsafe { BasicBlock::new(pred_raw)? };
    let term = pred_bb.get_terminator()?;
    if matches!(
        term.get_opcode(),
        InstructionOpcode::UncondBr
            | InstructionOpcode::CondBr
            | InstructionOpcode::Switch
            | InstructionOpcode::IndirectBr
    ) {
        Some((term, pred_raw))
    } else {
        None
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

/// Pure arithmetic floating-point LLVM intrinsics whose constant operands can
/// be safely register-blinded without violating immediate-argument or ABI
/// contracts (`fmuladd`, `fma`, `minnum`, `maxnum`, `minimum`, `maximum`,
/// `copysign`, `fabs`).
fn allowed_fp_instruction(instruction: InstructionValue<'_>, index: u32) -> bool {
    let opcode = instruction.get_opcode();
    if allowed_fp(opcode, index) {
        return true;
    }
    if opcode != InstructionOpcode::Call {
        return false;
    }
    unsafe {
        let called = LLVMGetCalledValue(instruction.as_value_ref());
        if called.is_null() {
            return false;
        }
        let mut len = 0usize;
        let ptr = LLVMGetValueName2(called, &mut len);
        if ptr.is_null() || len == 0 {
            return false;
        }
        let name = std::slice::from_raw_parts(ptr as *const u8, len);
        if name.starts_with(b"llvm.fmuladd.") || name.starts_with(b"llvm.fma.") {
            index < 3
        } else if name.starts_with(b"llvm.minnum.")
            || name.starts_with(b"llvm.maxnum.")
            || name.starts_with(b"llvm.minimum.")
            || name.starts_with(b"llvm.maximum.")
            || name.starts_with(b"llvm.copysign.")
        {
            index < 2
        } else if name.starts_with(b"llvm.fabs.") {
            index == 0
        } else {
            false
        }
    }
}

/// Returns true when an IEEE-754 f32/f64 bit pattern has a non-trivial
/// mantissa (> 10 significant bits), distinguishing real algorithmic weights
/// from simple dyadic fractions like `0.25`, `1.5`, `4.25`, or `-3.75`.
fn is_high_entropy_fp_bits(bits: u64, is_f64: bool) -> bool {
    let mantissa = if is_f64 {
        bits & ((1u64 << 52) - 1)
    } else {
        bits & ((1u64 << 23) - 1)
    };
    if mantissa == 0 {
        return false;
    }
    let sig = mantissa >> mantissa.trailing_zeros();
    sig >= (1u64 << 10)
}

unsafe fn extract_const_fp_vector<'ctx>(
    context: &'ctx Context,
    operand: LLVMValueRef,
) -> Option<(IntType<'ctx>, LLVMTypeRef, LLVMTypeRef, Vec<u64>, bool)> {
    unsafe {
        if LLVMIsAConstantDataVector(operand).is_null() && LLVMIsAConstantVector(operand).is_null()
        {
            return None;
        }
        let ty = LLVMTypeOf(operand);
        if LLVMGetTypeKind(ty) != LLVMTypeKind::LLVMVectorTypeKind {
            return None;
        }
        let n = LLVMGetVectorSize(ty);
        if !(2..=8).contains(&n) {
            return None;
        }
        let elem_ty = LLVMGetElementType(ty);
        let (elem_int_ty, is_f64, elem_bits) = match LLVMGetTypeKind(elem_ty) {
            LLVMTypeKind::LLVMFloatTypeKind => (context.i32_type(), false, 32u32),
            LLVMTypeKind::LLVMDoubleTypeKind => (context.i64_type(), true, 64u32),
            _ => return None,
        };
        if n * elem_bits > 256 {
            return None;
        }
        let mut lanes = Vec::with_capacity(n as usize);
        let mut any_high = false;
        let mut all_zero = true;
        for i in 0..n {
            let elem = LLVMGetAggregateElement(operand, i);
            if elem.is_null() || LLVMIsAConstantFP(elem).is_null() {
                return None;
            }
            let bc = LLVMConstBitCast(elem, elem_int_ty.as_type_ref());
            if bc.is_null() || LLVMIsAConstantInt(bc).is_null() {
                return None;
            }
            let bits = LLVMConstIntGetZExtValue(bc);
            if bits != 0 {
                all_zero = false;
            }
            if is_high_entropy_fp_bits(bits, is_f64) {
                any_high = true;
            }
            lanes.push(bits);
        }
        if all_zero {
            return None;
        }
        let int_vec_ty = LLVMVectorType(elem_int_ty.as_type_ref(), n);
        Some((elem_int_ty, int_vec_ty, ty, lanes, any_high))
    }
}

unsafe fn extract_const_int_vector<'ctx>(
    context: &'ctx Context,
    operand: LLVMValueRef,
) -> Option<(IntType<'ctx>, LLVMTypeRef, Vec<u64>)> {
    unsafe {
        if LLVMIsAConstantDataVector(operand).is_null() && LLVMIsAConstantVector(operand).is_null()
        {
            return None;
        }
        let ty = LLVMTypeOf(operand);
        if LLVMGetTypeKind(ty) != LLVMTypeKind::LLVMVectorTypeKind {
            return None;
        }
        let n = LLVMGetVectorSize(ty);
        if !(2..=16).contains(&n) {
            return None;
        }
        let elem_ty = LLVMGetElementType(ty);
        if LLVMGetTypeKind(elem_ty) != LLVMTypeKind::LLVMIntegerTypeKind {
            return None;
        }
        let bits = LLVMGetIntTypeWidth(elem_ty);
        let elem_int_ty = match bits {
            8 => context.i8_type(),
            16 => context.i16_type(),
            32 => context.i32_type(),
            64 => context.i64_type(),
            _ => return None,
        };
        if n * bits > 256 {
            return None;
        }
        let mut lanes = Vec::with_capacity(n as usize);
        for i in 0..n {
            let elem = LLVMGetAggregateElement(operand, i);
            if elem.is_null() || LLVMIsAConstantInt(elem).is_null() {
                return None;
            }
            lanes.push(LLVMConstIntGetZExtValue(elem));
        }
        // Skip uniform splats (all-zeros, all-ones, single repeated mask byte).
        if lanes.iter().all(|&v| v == lanes[0]) {
            return None;
        }
        Some((elem_int_ty, ty, lanes))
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
    apply_with_options(context, module, false, false)
}

pub fn apply_memeq<'ctx>(module: &mut Module<'ctx>) -> Result<PointFunctionStats> {
    let mut memeq_rng = seed::for_pass(
        "constant_blinding_memeq",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let stats = transform_memeq(module, &mut memeq_rng)?;
    if stats.sites_transformed > 0 {
        tracing::info!(
            target: "lyra::pass",
            functions = stats.functions_transformed,
            "constant-blind: protected {} byte-slice equality site(s) via rsa-512 point functions",
            stats.sites_transformed
        );
    }
    if stats.hot_i128_sites_transformed > 0 {
        tracing::info!(
            target: "lyra::pass",
            functions = stats.hot_i128_functions_transformed,
            "constant-blind: protected {} hot-loop i128 equality site(s) via keyed 128-bit hash",
            stats.hot_i128_sites_transformed
        );
    }
    Ok(stats)
}

pub fn apply_with_options<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    fp: bool,
    icmp: bool,
) -> Result<()> {
    apply_with_options_and_pre_memeq(context, module, fp, icmp, PointFunctionStats::default())
}

pub fn apply_with_options_and_pre_memeq<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    fp: bool,
    icmp: bool,
    pre_memeq: PointFunctionStats,
) -> Result<()> {
    tracing::debug!(target: "lyra::pass", pass = "constant-blind", fp = fp, icmp = icmp, "applying pass");
    let mut memeq_stats = pre_memeq;
    let memeq_result = if icmp {
        let mut memeq_rng = seed::for_pass(
            "constant_blinding_memeq",
            module.get_name().to_str().unwrap_or("module"),
            module.get_source_file_name().to_str().unwrap_or(""),
        );
        transform_memeq(module, &mut memeq_rng).map(|stats| {
            memeq_stats.add_assign(stats);
        })
    } else {
        Ok(())
    };
    let mut icmp_stats = PointFunctionStats::default();
    let icmp_result = if icmp && memeq_result.is_ok() {
        let mut icmp_rng = seed::for_pass(
            "constant_blinding_icmp",
            module.get_name().to_str().unwrap_or("module"),
            module.get_source_file_name().to_str().unwrap_or(""),
        );
        transform_icmp(module, &mut icmp_rng).map(|stats| {
            icmp_stats = stats;
        })
    } else {
        Ok(())
    };
    let mut rng = seed::for_pass(
        "constant_blinding",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut zero_rng = seed::for_pass(
        "constant_blinding_zero",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let int_zero_seed = zero_rng.random::<u64>();
    let fp_zero_seed = zero_rng.random::<u64>();
    let mut counts = coverage::enabled().then(Counts::with_function_tracking);
    let mut int_extra_instructions = 0usize;
    let mut int_functions_blinded = 0usize;
    let mut int_tier_stats = IntTierStats::default();
    let result = if memeq_result.is_ok() && icmp_result.is_ok() {
        transform_inner(
            context,
            module,
            &mut rng,
            int_zero_seed,
            counts.as_mut(),
            &mut int_extra_instructions,
            &mut int_functions_blinded,
            &mut int_tier_stats,
        )
    } else {
        Ok(0)
    };
    let mut fp_transformed = 0usize;
    let mut fp_extra_instructions = 0usize;
    let fp_result = if fp && memeq_result.is_ok() && icmp_result.is_ok() && result.is_ok() {
        let mut fp_rng = seed::for_pass(
            "constant_blinding_fp",
            module.get_name().to_str().unwrap_or("module"),
            module.get_source_file_name().to_str().unwrap_or(""),
        );
        let r = transform_fp_inner(
            context,
            module,
            &mut fp_rng,
            fp_zero_seed,
            None,
            &mut fp_extra_instructions,
        );
        if let Ok(n) = r {
            fp_transformed = n;
        }
        r
    } else {
        Ok(0)
    };
    let ok = memeq_result.is_ok() && icmp_result.is_ok() && result.is_ok() && fp_result.is_ok();
    if let Some(counts) = counts.as_mut() {
        if ok
            && (fp_transformed > 0
                || icmp_stats.sites_transformed > 0
                || icmp_stats.dyn_eq_sites_transformed > 0
                || memeq_stats.sites_transformed > 0
                || memeq_stats.hot_i128_sites_transformed > 0)
        {
            let fp_kind = context.get_kind_id(FP_MARKER);
            let icmp_kind = context.get_kind_id(ICMP_MARKER);
            for function in module.get_functions() {
                if function.count_basic_blocks() == 0 {
                    continue;
                }
                let has_aux = function
                    .get_basic_block_iter()
                    .flat_map(|b| b.get_instructions())
                    .any(|i| {
                        i.get_metadata(fp_kind).is_some() || i.get_metadata(icmp_kind).is_some()
                    });
                if has_aux {
                    counts.record_function(&function.get_name().to_string_lossy());
                }
            }
        }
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
                "\"complete\":{},\"functions_blinded\":{},\"tier3_transformed\":{},\"general_transformed\":{},\"phi_transformed\":{},\"instructions_added\":{},\"fp_transformed\":{},\"fp_instructions_added\":{},\"icmp_transformed\":{},\"icmp_functions\":{},\"icmp_instructions_added\":{},\"dyn_eq_transformed\":{},\"memeq_transformed\":{},\"memeq_functions\":{},\"hot_i128_transformed\":{},\"hot_i128_functions\":{},\"memeq_instructions_added\":{},",
                ok,
                int_functions_blinded,
                int_tier_stats.tier3,
                int_tier_stats.general,
                int_tier_stats.phi,
                counts.transformed * 2
                    + int_extra_instructions
                    + fp_transformed * 3
                    + fp_extra_instructions
                    + icmp_stats.instructions_added as usize
                    + memeq_stats.instructions_added as usize,
                fp_transformed,
                fp_transformed * 3 + fp_extra_instructions,
                icmp_stats.sites_transformed,
                icmp_stats.functions_transformed,
                icmp_stats.instructions_added,
                icmp_stats.dyn_eq_sites_transformed,
                memeq_stats.sites_transformed,
                memeq_stats.functions_transformed,
                memeq_stats.hot_i128_sites_transformed,
                memeq_stats.hot_i128_functions_transformed,
                memeq_stats.instructions_added,
            ),
        );
    }
    memeq_result?;
    icmp_result?;
    let transformed = result?;
    let _ = fp_result?;
    tracing::info!(
        target: "lyra::pass",
        functions = int_functions_blinded,
        fp = fp_transformed,
        icmp_pf = icmp_stats.sites_transformed,
        dyn_eq = icmp_stats.dyn_eq_sites_transformed,
        memeq_pf = memeq_stats.sites_transformed,
        hot_i128 = memeq_stats.hot_i128_sites_transformed,
        "constant-blind: blinded {transformed} constant operand(s)"
    );
    Ok(())
}

fn transform_memeq<'ctx>(
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
) -> Result<PointFunctionStats> {
    let mut stats = PointFunctionStats::default();
    let pass_seed = rng.random::<u64>();
    let rc =
        unsafe { lyra_constant_blind_memeq_module(module.as_mut_ptr(), pass_seed, &mut stats) };
    anyhow::ensure!(rc == 0, "point-function constant-blind-memeq bridge failed");
    if stats.sites_transformed > 0 || stats.hot_i128_sites_transformed > 0 {
        util::verify_module(module)?;
    }
    Ok(stats)
}

fn transform_icmp<'ctx>(
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
) -> Result<PointFunctionStats> {
    let mut stats = PointFunctionStats::default();
    let pass_seed = rng.random::<u64>();
    let rc = unsafe { lyra_constant_blind_icmp_module(module.as_mut_ptr(), pass_seed, &mut stats) };
    anyhow::ensure!(rc == 0, "point-function constant-blind-icmp bridge failed");
    if stats.sites_transformed > 0 || stats.hot_i128_sites_transformed > 0 {
        util::verify_module(module)?;
    }
    Ok(stats)
}

#[derive(Default)]
struct IntTierStats {
    tier3: usize,
    general: usize,
    phi: usize,
}

#[cfg(test)]
fn transform<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
) -> Result<usize> {
    let mut extra = 0usize;
    let mut fns = 0usize;
    let mut tier_stats = IntTierStats::default();
    transform_inner(
        context,
        module,
        rng,
        0x517c_c1b7_2722_0a95,
        counts,
        &mut extra,
        &mut fns,
        &mut tier_stats,
    )
}

#[allow(clippy::too_many_arguments)]
fn transform_inner<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    zero_seed: u64,
    mut counts: Option<&mut Counts>,
    extra_instructions_out: &mut usize,
    functions_blinded_out: &mut usize,
    tier_stats_out: &mut IntTierStats,
) -> Result<usize> {
    let supported = integer_decoder::supported_target(module);
    if !supported && counts.is_none() {
        return Ok(0);
    }
    let mut transformed = 0;
    let marker = context.get_kind_id(MARKER);
    let zero_marker = context.get_kind_id(ZERO_MARKER);
    let fp_marker = context.get_kind_id(FP_MARKER);
    let icmp_marker = context.get_kind_id(ICMP_MARKER);
    let gep_marker = context.get_kind_id(super::gep_offset::MARKER);
    let global_marker = context.get_kind_id(super::indirect_global::MARKER);
    let array_marker = context.get_kind_id(super::array_encoding::MARKER);
    let opaque_coupled_marker = context.get_kind_id(super::opaque_predicates::COUPLED_MARKER);
    let opaque_synthetic_marker = context.get_kind_id(super::opaque_predicates::SYNTHETIC_MARKER);
    let synthetic_icmp_marker = context.get_kind_id("lyra.synthetic_icmp");
    let arg_encode_marker = context.get_kind_id(super::arg_encode::MARKER);
    let flatten_marker = context.get_kind_id(super::control_flow_flatten::MARKER);
    let ib_marker = context.get_kind_id(super::indirect_branch::MARKER);
    let ib_switch_marker = context.get_kind_id("lyra.ib.switch.index");
    let ic_marker = context.get_kind_id("lyra.ic.index");
    let mba_coeff_marker = context.get_kind_id(super::nonlinear_mba::COEFF_MARKER);
    let mut decoder = Decoder::new(context, marker, c"blind.opaque", "blind.decode");
    decoder.enable_opaque_zero(zero_seed, zero_marker);
    let exclusions = Exclusions::new();
    let module_used: usize = module.get_functions().map(|f| retained(f, marker)).sum();
    let mod_cap = MODULE_LIMIT.saturating_sub(module_used);
    let mut module_selected: Vec<Site<'ctx>> = Vec::new();
    let mut vec_int_selected: Vec<VecIntSite<'ctx>> = Vec::new();
    const VEC_INT_FN_LIMIT: usize = 8;
    for (fn_order, function) in module.get_functions().enumerate() {
        let function_used = retained(function, marker);
        let exclusion = exclusions.reason_allowing_eh(function);
        let win_entry_blocks = if exclusion.is_none() {
            util::windows_eh_entry_blocks(&function)
        } else {
            None
        };
        // Snapshot source-order operands before insertion, never the new decoder.
        // Capacity and length stay bounded even for enormous input functions,
        // prioritizing genuine high-entropy user constants over structural masks,
        // synthetic pass coefficients, and small/narrow literals, then merging
        // module-wide so early boilerplate functions cannot starve later ones.
        // Tier-3 genuine high-entropy user literals get adaptive per-function
        // headroom up to `TIER3_FUNCTION_LIMIT` (24), while general sites
        // (tiers 0..=2) remain capped at `FUNCTION_LIMIT` (8) and total module
        // sites stay strictly bounded by `MODULE_LIMIT` (128).
        let annotated_priority = function
            .get_string_attribute(
                inkwell::attributes::AttributeLoc::Function,
                crate::annotations::ANNOTATED_CONSTANT_BLIND_ATTR,
            )
            .is_some();
        let general_cap = FUNCTION_LIMIT.saturating_sub(function_used);
        let tier3_cap = TIER3_FUNCTION_LIMIT.saturating_sub(function_used);
        let mut selected_t3: Vec<Site<'ctx>> = Vec::new();
        let mut selected_gen: Vec<Site<'ctx>> = Vec::new();
        let mut fn_vec_int_count = 0usize;
        let mut eligible_count = 0usize;
        let mut seen_phi_edges: HashSet<(usize, usize)> = HashSet::new();
        for block in function.get_basic_block_iter() {
            let win_block_excluded = win_entry_blocks
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(&(block.as_mut_ptr() as usize)));
            for instruction in block.get_instructions() {
                if instruction.get_metadata(marker).is_some()
                    || instruction.get_metadata(zero_marker).is_some()
                    || instruction.get_metadata(fp_marker).is_some()
                    || instruction.get_metadata(icmp_marker).is_some()
                    || instruction.get_metadata(gep_marker).is_some()
                    || instruction.get_metadata(global_marker).is_some()
                    || instruction.get_metadata(array_marker).is_some()
                    || instruction.get_metadata(opaque_coupled_marker).is_some()
                {
                    continue;
                }
                let opcode = instruction.get_opcode();
                for index in 0..instruction.get_num_operands() {
                    // Inspect the raw value before wrapping it: calls may carry
                    // metadata operands, which are not LLVM basic values.
                    let operand = unsafe { LLVMGetOperand(instruction.as_value_ref(), index) };
                    if unsafe { LLVMIsAConstantInt(operand).is_null() } {
                        if supported
                            && exclusion.is_none()
                            && !win_block_excluded
                            && opcode != InstructionOpcode::Phi
                            && allowed(opcode, index)
                            && !is_assume_only_instruction(instruction)
                            && fn_vec_int_count < VEC_INT_FN_LIMIT
                            && vec_int_selected.len() < mod_cap
                        {
                            if let Some((elem_int_ty, vec_ty, lanes)) =
                                unsafe { extract_const_int_vector(context, operand) }
                            {
                                vec_int_selected.push(VecIntSite {
                                    instruction,
                                    index,
                                    elem_int_ty,
                                    vec_ty,
                                    lanes,
                                    fn_order,
                                });
                                fn_vec_int_count += 1;
                            }
                        }
                        continue;
                    }
                    let mut insert_before = instruction;
                    let mut phi_pred: Option<LLVMBasicBlockRef> = None;
                    let mut phi_unsupported = false;
                    if opcode == InstructionOpcode::Phi {
                        if let Some((anchor, pred_raw)) =
                            phi_predecessor_anchor(instruction, index, win_entry_blocks.as_ref())
                        {
                            // Multi-edge switch predecessors targeting the same PHI
                            // must share a single SSA incoming value.
                            if !seen_phi_edges
                                .insert((instruction.as_value_ref() as usize, pred_raw as usize))
                            {
                                continue;
                            }
                            insert_before = anchor;
                            phi_pred = Some(pred_raw);
                        } else {
                            phi_unsupported = true;
                        }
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
                    } else if win_block_excluded {
                        Some("eh_funclet")
                    } else if !allowed(opcode, index) || phi_unsupported {
                        Some("unsupported_context")
                    } else if is_assume_only_instruction(instruction) {
                        Some("assume_hint")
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
                    let order = eligible_count;
                    eligible_count += 1;
                    let bits = literal
                        .get_zero_extended_constant()
                        .expect("supported ConstantInt width");
                    if tier3_cap > 0 && mod_cap > 0 {
                        let synthetic = instruction.get_metadata(mba_coeff_marker).is_some()
                            || instruction.get_metadata(synthetic_icmp_marker).is_some()
                            || instruction.get_metadata(opaque_synthetic_marker).is_some()
                            || instruction.get_metadata(arg_encode_marker).is_some()
                            || instruction.get_metadata(flatten_marker).is_some()
                            || instruction.get_metadata(ib_marker).is_some()
                            || instruction.get_metadata(ib_switch_marker).is_some()
                            || instruction.get_metadata(ic_marker).is_some();
                        let (tier, entropy_score) = literal_priority_for_function(
                            width,
                            bits,
                            synthetic,
                            annotated_priority,
                        );
                        let candidate = Site {
                            instruction,
                            insert_before,
                            phi_pred,
                            index,
                            literal,
                            bits,
                            fn_order,
                            order,
                            fn_rank: 0,
                            tier,
                            entropy_score,
                        };
                        if tier >= 3 {
                            selected_t3.push(candidate);
                        } else if general_cap > 0 {
                            if selected_gen.len() < general_cap {
                                if selected_gen.capacity() == 0 {
                                    selected_gen.reserve_exact(general_cap);
                                }
                                selected_gen.push(candidate);
                            } else if let Some((worst_idx, worst)) = selected_gen
                                .iter()
                                .enumerate()
                                .min_by_key(|(_, s)| (s.tier, s.entropy_score, Reverse(s.order)))
                            {
                                if (
                                    candidate.tier,
                                    candidate.entropy_score,
                                    Reverse(candidate.order),
                                ) > (worst.tier, worst.entropy_score, Reverse(worst.order))
                                {
                                    selected_gen[worst_idx] = candidate;
                                }
                            }
                        }
                    }
                }
            }
        }
        // Prioritize distinct, low-multiplicity Tier-3 literals ahead of bulk
        // repeated constants (e.g. unrolled hash-loop primes repeated >4 times
        // in the same function) so partial blinding of a loop constant never
        // starves unique constants under bounded per-function / module caps.
        if !selected_t3.is_empty() {
            let mut total_occ: HashMap<(u32, u64), usize> = HashMap::new();
            for s in &selected_t3 {
                let w = s.literal.get_type().get_bit_width();
                *total_occ.entry((w, s.bits)).or_insert(0) += 1;
            }
            let mut seen_occ: HashMap<(u32, u64), usize> = HashMap::new();
            let mut ranked_t3: Vec<(bool, usize, u16, usize, Site<'ctx>)> = selected_t3
                .into_iter()
                .map(|s| {
                    let key = (s.literal.get_type().get_bit_width(), s.bits);
                    let bulk = total_occ[&key] > 4;
                    let dup = {
                        let e = seen_occ.entry(key).or_insert(0);
                        let cur = *e;
                        *e += 1;
                        cur
                    };
                    (bulk, dup, s.entropy_score, s.order, s)
                })
                .collect();
            ranked_t3.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| b.2.cmp(&a.2))
                    .then_with(|| a.3.cmp(&b.3))
            });
            selected_t3 = ranked_t3
                .into_iter()
                .take(tier3_cap)
                .map(|(_, _, _, _, s)| s)
                .collect();
        }
        selected_gen.sort_by(|a, b| {
            (b.tier, b.entropy_score, Reverse(b.order)).cmp(&(
                a.tier,
                a.entropy_score,
                Reverse(a.order),
            ))
        });
        let gen_take = general_cap.saturating_sub(selected_t3.len());
        let mut selected = selected_t3;
        selected.extend(selected_gen.into_iter().take(gen_take));
        let fn_skipped = eligible_count.saturating_sub(selected.len());
        if fn_skipped > 0 {
            if let Some(counts) = counts.as_deref_mut() {
                if mod_cap == 0 {
                    counts.skip("module_budget", fn_skipped);
                } else {
                    counts.skip("function_budget", fn_skipped);
                }
            }
        }
        for (rank, mut site) in selected.into_iter().enumerate() {
            site.fn_rank = rank as u8;
            if module_selected.len() < mod_cap {
                if module_selected.capacity() == 0 {
                    module_selected.reserve_exact(mod_cap);
                }
                module_selected.push(site);
            } else {
                if let Some(counts) = counts.as_deref_mut() {
                    counts.skip("module_budget", 1);
                }
                if let Some((worst_idx, worst)) = module_selected
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, s)| module_rank_key(s))
                {
                    if module_rank_key(&site) > module_rank_key(worst) {
                        module_selected[worst_idx] = site;
                    }
                }
            }
        }
    }
    module_selected.sort_by_key(|site| (site.fn_order, site.order));
    let mut blinded_fn_orders: HashSet<usize> = HashSet::new();
    for site in module_selected {
        let decoded = decoder.emit(site.insert_before, site.literal.get_type(), site.bits, rng)?;
        if let Some(pred_raw) = site.phi_pred {
            let n_ops = site.instruction.get_num_operands();
            let mut updated = false;
            for k in 0..n_ops {
                if unsafe { LLVMGetIncomingBlock(site.instruction.as_value_ref(), k) } == pred_raw {
                    assert!(site.instruction.set_operand(k, decoded));
                    updated = true;
                }
            }
            assert!(updated);
        } else {
            assert!(site.instruction.set_operand(site.index, decoded));
        }
        if site.tier >= 3 {
            tier_stats_out.tier3 += 1;
        } else {
            tier_stats_out.general += 1;
        }
        if site.phi_pred.is_some() {
            tier_stats_out.phi += 1;
        }
        blinded_fn_orders.insert(site.fn_order);
        transformed += 1;
        if let Some(counts) = counts.as_deref_mut() {
            counts.transformed += 1;
            if let Some(parent_fn) = site.instruction.get_parent().and_then(|bb| bb.get_parent()) {
                counts.record_function(&parent_fn.get_name().to_string_lossy());
            }
        }
    }
    if !vec_int_selected.is_empty() {
        let vec_builder = context.create_builder();
        let vec_annotation = context.metadata_node(&[]);
        let dbg_kind = context.get_kind_id("dbg");
        let i32_ty = context.i32_type();
        let remaining_vec_cap = mod_cap.saturating_sub(module_used + transformed);
        for vsite in vec_int_selected.into_iter().take(remaining_vec_cap) {
            let elem_bits = vsite.elem_int_ty.get_bit_width();
            let mask = if elem_bits == 64 {
                u64::MAX
            } else {
                (1u64 << elem_bits) - 1
            };
            let mut opaque_vec = unsafe { LLVMGetPoison(vsite.vec_ty) };
            let mut key_consts: Vec<LLVMValueRef> = Vec::with_capacity(vsite.lanes.len());
            for (lane_idx, lane_bits) in vsite.lanes.iter().copied().enumerate() {
                let mut key = rng.random::<u64>() & mask;
                if key == 0 {
                    key = 1;
                }
                let encoded = vsite.elem_int_ty.const_int((lane_bits ^ key) & mask, false);
                let masked_lane = decoder.emit_opaque_operand(vsite.instruction, encoded)?;
                key_consts.push(vsite.elem_int_ty.const_int(key, false).as_value_ref());
                vec_builder.position_before(&vsite.instruction);
                let idx_val = i32_ty.const_int(lane_idx as u64, false);
                opaque_vec = unsafe {
                    LLVMBuildInsertElement(
                        vec_builder.as_mut_ptr(),
                        opaque_vec,
                        masked_lane.as_value_ref(),
                        idx_val.as_value_ref(),
                        c"blind.vi".as_ptr(),
                    )
                };
                if !unsafe { LLVMIsAInstruction(opaque_vec) }.is_null() {
                    let inst = unsafe { InstructionValue::new(opaque_vec) };
                    inst.set_metadata(vec_annotation, marker)
                        .map_err(|e| anyhow::anyhow!("set constant-blind vec metadata: {e}"))?;
                }
            }
            let key_vec =
                unsafe { LLVMConstVector(key_consts.as_mut_ptr(), key_consts.len() as u32) };
            vec_builder.position_before(&vsite.instruction);
            let decoded_vec = unsafe {
                LLVMBuildXor(
                    vec_builder.as_mut_ptr(),
                    opaque_vec,
                    key_vec,
                    c"blind.decode".as_ptr(),
                )
            };
            if !unsafe { LLVMIsAInstruction(decoded_vec) }.is_null() {
                let dec_inst = unsafe { InstructionValue::new(decoded_vec) };
                dec_inst
                    .set_metadata(vec_annotation, marker)
                    .map_err(|e| anyhow::anyhow!("set constant-blind vec xor metadata: {e}"))?;
                let before_dbg =
                    unsafe { LLVMGetMetadata(vsite.instruction.as_value_ref(), dbg_kind) };
                if !before_dbg.is_null() {
                    unsafe { LLVMSetMetadata(decoded_vec, dbg_kind, before_dbg) };
                }
            }
            let basic_vec = unsafe { BasicValueEnum::new(decoded_vec) };
            assert!(vsite.instruction.set_operand(vsite.index, basic_vec));
            blinded_fn_orders.insert(vsite.fn_order);
            transformed += 1;
            if let Some(counts) = counts.as_deref_mut() {
                counts.considered += 1;
                counts.eligible += 1;
                counts.transformed += 1;
                if let Some(parent_fn) = vsite
                    .instruction
                    .get_parent()
                    .and_then(|bb| bb.get_parent())
                {
                    counts.record_function(&parent_fn.get_name().to_string_lossy());
                }
            }
        }
    }
    *extra_instructions_out = decoder.extra_instructions_added();
    *functions_blinded_out = blinded_fn_orders.len();
    util::verify_module(module)?;
    Ok(transformed)
}

#[cfg(test)]
fn transform_fp<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    counts: Option<&mut Counts>,
) -> Result<usize> {
    let mut extra = 0usize;
    transform_fp_inner(
        context,
        module,
        rng,
        0x94d0_49bb_1331_11eb,
        counts,
        &mut extra,
    )
}

fn transform_fp_inner<'ctx>(
    context: &'ctx Context,
    module: &mut Module<'ctx>,
    rng: &mut impl RngExt,
    zero_seed: u64,
    mut counts: Option<&mut Counts>,
    extra_instructions_out: &mut usize,
) -> Result<usize> {
    let supported = integer_decoder::supported_target(module);
    if !supported && counts.is_none() {
        return Ok(0);
    }
    let mut transformed = 0;
    let marker = context.get_kind_id(MARKER);
    let zero_marker = context.get_kind_id(ZERO_MARKER);
    let fp_marker = context.get_kind_id(FP_MARKER);
    let icmp_marker = context.get_kind_id(ICMP_MARKER);
    let gep_marker = context.get_kind_id(super::gep_offset::MARKER);
    let global_marker = context.get_kind_id(super::indirect_global::MARKER);
    let array_marker = context.get_kind_id(super::array_encoding::MARKER);
    let mut decoder = Decoder::new(context, fp_marker, c"blind.fp.opaque", "blind.fp.decode");
    decoder.enable_opaque_zero(zero_seed, zero_marker);
    let builder = context.create_builder();
    let annotation = context.metadata_node(&[]);
    let exclusions = Exclusions::new();
    let mut module_used: usize = module
        .get_functions()
        .map(|f| retained_fp(f, fp_marker))
        .sum();
    for function in module.get_functions() {
        let function_used = retained_fp(function, fp_marker);
        let exclusion = exclusions.reason_allowing_eh(function);
        let win_entry_blocks = if exclusion.is_none() {
            util::windows_eh_entry_blocks(&function)
        } else {
            None
        };
        let mut sites_hi: Vec<FpSite<'ctx>> = Vec::new();
        let mut sites_gen: Vec<FpSite<'ctx>> = Vec::new();
        let mut fp_order = 0usize;
        let gen_cap = FUNCTION_LIMIT.saturating_sub(function_used);
        let hi_cap = TIER3_FUNCTION_LIMIT.saturating_sub(function_used);
        let mut eligible_fp_in_fn = 0usize;
        for block in function.get_basic_block_iter() {
            let win_block_excluded = win_entry_blocks
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(&(block.as_mut_ptr() as usize)));
            for instruction in block.get_instructions() {
                if instruction.get_metadata(marker).is_some()
                    || instruction.get_metadata(zero_marker).is_some()
                    || instruction.get_metadata(fp_marker).is_some()
                    || instruction.get_metadata(icmp_marker).is_some()
                    || instruction.get_metadata(gep_marker).is_some()
                    || instruction.get_metadata(global_marker).is_some()
                    || instruction.get_metadata(array_marker).is_some()
                {
                    continue;
                }
                for index in 0..instruction.get_num_operands() {
                    let operand = unsafe { LLVMGetOperand(instruction.as_value_ref(), index) };
                    let is_scalar_fp = unsafe { !LLVMIsAConstantFP(operand).is_null() };
                    let vec_fp = if !is_scalar_fp {
                        unsafe { extract_const_fp_vector(context, operand) }
                    } else {
                        None
                    };
                    if !is_scalar_fp && vec_fp.is_none() {
                        continue;
                    }
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.considered += 1;
                    }
                    let scalar_types = if is_scalar_fp {
                        let ty_kind = unsafe { LLVMGetTypeKind(LLVMTypeOf(operand)) };
                        match ty_kind {
                            LLVMTypeKind::LLVMFloatTypeKind => {
                                Some((context.i32_type(), context.f32_type(), false))
                            }
                            LLVMTypeKind::LLVMDoubleTypeKind => {
                                Some((context.i64_type(), context.f64_type(), true))
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    let reason = if !supported {
                        Some("unsupported_target")
                    } else if let Some(reason) = exclusion {
                        Some(reason)
                    } else if win_block_excluded {
                        Some("eh_funclet")
                    } else if !allowed_fp_instruction(instruction, index) {
                        Some("unsupported_context")
                    } else if is_scalar_fp && scalar_types.is_none() {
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
                    let (kind, high_entropy) = if let Some((int_ty, fp_ty, is_f64)) = scalar_types {
                        let bitcast = unsafe { LLVMConstBitCast(operand, int_ty.as_type_ref()) };
                        if unsafe { LLVMIsAConstantInt(bitcast).is_null() } {
                            if let Some(counts) = counts.as_deref_mut() {
                                counts.skip("unsupported_constant", 1);
                            }
                            continue;
                        }
                        let bits = unsafe { LLVMConstIntGetZExtValue(bitcast) };
                        let hi = is_high_entropy_fp_bits(bits, is_f64);
                        (
                            FpSiteKind::Scalar {
                                int_ty,
                                fp_ty,
                                bits,
                            },
                            hi,
                        )
                    } else {
                        let (elem_int_ty, int_vec_ty, fp_vec_ty, lanes, any_hi) = vec_fp.unwrap();
                        (
                            FpSiteKind::Vector {
                                elem_int_ty,
                                int_vec_ty,
                                fp_vec_ty,
                                lanes,
                            },
                            any_hi,
                        )
                    };
                    if let Some(counts) = counts.as_deref_mut() {
                        counts.eligible += 1;
                    }
                    eligible_fp_in_fn += 1;
                    let order = fp_order;
                    fp_order += 1;
                    let site = FpSite {
                        instruction,
                        index,
                        kind,
                        order,
                    };
                    if high_entropy {
                        if sites_hi.len() < hi_cap {
                            sites_hi.push(site);
                        }
                    } else if sites_gen.len() < gen_cap {
                        sites_gen.push(site);
                    }
                }
            }
        }
        let gen_take = gen_cap.saturating_sub(sites_hi.len());
        let mut sites = sites_hi;
        sites.extend(sites_gen.into_iter().take(gen_take));
        sites.sort_by_key(|s| s.order);
        let mod_rem = MODULE_LIMIT.saturating_sub(module_used);
        let mod_skipped = sites.len().saturating_sub(mod_rem);
        let fn_skipped = eligible_fp_in_fn.saturating_sub(sites.len());
        if sites.len() > mod_rem {
            sites.truncate(mod_rem);
        }
        if let Some(counts) = counts.as_deref_mut() {
            if mod_rem == 0 {
                if eligible_fp_in_fn > 0 {
                    counts.skip("module_budget", eligible_fp_in_fn);
                }
            } else if sites.len() >= mod_rem {
                let remaining_skipped = eligible_fp_in_fn.saturating_sub(sites.len());
                if remaining_skipped > 0 {
                    counts.skip("module_budget", remaining_skipped);
                }
            } else {
                if fn_skipped > 0 {
                    counts.skip("function_budget", fn_skipped);
                }
                if mod_skipped > 0 {
                    counts.skip("module_budget", mod_skipped);
                }
            }
        }
        let i32_ty = context.i32_type();
        for site in sites {
            match site.kind {
                FpSiteKind::Scalar {
                    int_ty,
                    fp_ty,
                    bits,
                } => {
                    let decoded_int = decoder.emit(site.instruction, int_ty, bits, rng)?;
                    builder.position_before(&site.instruction);
                    let decoded_fp = builder.build_bit_cast(decoded_int, fp_ty, "blind.fp.cast")?;
                    decoded_fp
                        .as_instruction_value()
                        .expect("non-constant bitcast")
                        .set_metadata(annotation, fp_marker)
                        .map_err(|e| anyhow::anyhow!("set constant-blind-fp metadata: {e}"))?;
                    assert!(site.instruction.set_operand(site.index, decoded_fp));
                }
                FpSiteKind::Vector {
                    elem_int_ty,
                    int_vec_ty,
                    fp_vec_ty,
                    lanes,
                } => {
                    let mut vec_val = unsafe { LLVMGetPoison(int_vec_ty) };
                    for (lane_idx, lane_bits) in lanes.iter().copied().enumerate() {
                        let decoded_lane =
                            decoder.emit(site.instruction, elem_int_ty, lane_bits, rng)?;
                        builder.position_before(&site.instruction);
                        let idx_val = i32_ty.const_int(lane_idx as u64, false);
                        vec_val = unsafe {
                            LLVMBuildInsertElement(
                                builder.as_mut_ptr(),
                                vec_val,
                                decoded_lane.as_value_ref(),
                                idx_val.as_value_ref(),
                                c"blind.fp.vi".as_ptr(),
                            )
                        };
                        if !unsafe { LLVMIsAInstruction(vec_val) }.is_null() {
                            let inst = unsafe { InstructionValue::new(vec_val) };
                            inst.set_metadata(annotation, fp_marker).map_err(|e| {
                                anyhow::anyhow!("set constant-blind-fp vec metadata: {e}")
                            })?;
                        }
                    }
                    builder.position_before(&site.instruction);
                    let cast_val = unsafe {
                        LLVMBuildBitCast(
                            builder.as_mut_ptr(),
                            vec_val,
                            fp_vec_ty,
                            c"blind.fp.vcast".as_ptr(),
                        )
                    };
                    if !unsafe { LLVMIsAInstruction(cast_val) }.is_null() {
                        let inst = unsafe { InstructionValue::new(cast_val) };
                        inst.set_metadata(annotation, fp_marker).map_err(|e| {
                            anyhow::anyhow!("set constant-blind-fp vcast metadata: {e}")
                        })?;
                    }
                    let basic_fp = unsafe { BasicValueEnum::new(cast_val) };
                    assert!(site.instruction.set_operand(site.index, basic_fp));
                }
            }
            transformed += 1;
            if let Some(counts) = counts.as_deref_mut() {
                counts.transformed += 1;
            }
            module_used += 1;
        }
    }
    *extra_instructions_out = decoder.extra_instructions_added();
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

    #[test]
    fn icmp_point_function_executes_exactly_skips_loops_and_exclusions() {
        let context = Context::create();
        let ir = r#"
define i32 @pf_nonvm(i32 noundef %a, i64 noundef %b) memory(none) {
entry:
  %eq32 = icmp eq i32 %a, 2083629541
  br i1 %eq32, label %hit32, label %miss32
hit32:
  %ne64 = icmp ne i64 %b, -7255824250732358129
  %res = select i1 %ne64, i32 7, i32 99
  ret i32 %res
miss32:
  %sm = icmp eq i32 %a, 42
  %mres = select i1 %sm, i32 5, i32 0
  ret i32 %mres
}

define i32 @pf_loop_skip(i32 noundef %n) memory(none) {
entry:
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %next, %loop ]
  %acc = phi i32 [ 0, %entry ], [ %nacc, %loop ]
  %hit = icmp eq i32 %i, 826366246
  %inc = zext i1 %hit to i32
  %nacc = add i32 %acc, %inc
  %next = add i32 %i, 1
  %done = icmp eq i32 %next, %n
  br i1 %done, label %exit, label %loop
exit:
  ret i32 %nacc
}

define i32 @pf_excluded(i32 noundef %x) "lyra.no_obfuscate" {
entry:
  %eq = icmp eq i32 %x, 2083629541
  %r = zext i1 %eq to i32
  ret i32 %r
}
"#;
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_icmp(&mut obf, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(stats.functions_transformed, 1);
        assert_eq!(stats.sites_transformed, 2);
        let text = obf.print_to_string().to_string();
        assert!(text.contains("define internal { i64, i64 } @__lyra_pf_check("));
        assert!(text.contains("pf_nonvm.lyra.pf.cb.0"));
        assert!(text.contains("pf_nonvm.lyra.pf.cb.1"));
        assert!(!text.contains("pf_nonvm.lyra.pf.cb.2"));
        // Loop body and lyra.no_obfuscate function remain untouched.
        assert!(text.contains("826366246"));
        let excl_ir = obf
            .get_function("pf_excluded")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(excl_ir.contains("2083629541"));
        let nonvm_ir = obf
            .get_function("pf_nonvm")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(!nonvm_ir.contains("2083629541"));
        assert!(!nonvm_ir.contains("-7255824250732358129"));

        // Verify emitted PadK[0..7] words have zero SplitMix64 state correlation.
        let unsm = |mut x: u64| -> u64 {
            for (shift, mult) in [
                (31u32, 0x319642b2d24d8ec3u64),
                (27u32, 0x96de1b173f119089u64),
                (30u32, 1u64),
            ] {
                let mut s = shift;
                while s < 64 {
                    x ^= x >> s;
                    s *= 2;
                }
                x = x.wrapping_mul(mult);
            }
            x
        };
        let mut checked_tables = 0usize;
        for line in text.lines() {
            if line.contains(".lyra.pf.cb.") && line.contains(" x i64]") {
                let start = line.find('[').unwrap();
                let body = &line[start..];
                let nums: Vec<u64> = body
                    .split("i64 ")
                    .skip(1)
                    .map(|tok| {
                        let raw = tok
                            .split(|c: char| !c.is_ascii_digit() && c != '-')
                            .next()
                            .unwrap();
                        raw.parse::<i64>().unwrap() as u64
                    })
                    .collect();
                assert!(
                    (34..=40).contains(&nums.len()),
                    "polymorphic PF table length must be in 34..=40, got {}",
                    nums.len()
                );
                for pair in nums.windows(2) {
                    for b0 in 0..=1u64 {
                        for b1 in 0..=1u64 {
                            let diff = unsm(pair[1] ^ b1).wrapping_sub(unsm(pair[0] ^ b0));
                            assert_ne!(
                                diff, 0x9e3779b97f4a7c15u64,
                                "PF table words must not come from an invertible SplitMix64 stream"
                            );
                        }
                    }
                }
                checked_tables += 1;
            }
        }
        assert_eq!(checked_tables, 2);

        // Plain integer blinding after transform_icmp must not recursively touch marked sites.
        transform(&context, &mut obf, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert!(obf.verify().is_ok());

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut run_m = parse(&context, ir);
            util::set_native_test_target(&run_m);
            transform_icmp(&mut run_m, &mut StdRng::seed_from_u64(42)).unwrap();
            transform(&context, &mut run_m, &mut StdRng::seed_from_u64(42), None).unwrap();
            let engine = run_m.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(u32, u64) -> u32;
                let ref_fn = plain_engine.get_function::<FnTy>("pf_nonvm").unwrap();
                let obf_fn = engine.get_function::<FnTy>("pf_nonvm").unwrap();
                let hit_a = 2083629541u32;
                let hit_b = 0x9b4e21c75a83d60fu64;
                for (a, b) in [
                    (hit_a, hit_b),
                    (hit_a, 0),
                    (hit_a, u64::MAX),
                    (42, hit_b),
                    (0, 0),
                    (u32::MAX, u64::MAX),
                ] {
                    assert_eq!(obf_fn.call(a, b), ref_fn.call(a, b));
                }
                for bit in 0..32u32 {
                    assert_eq!(
                        obf_fn.call(hit_a ^ (1u32 << bit), hit_b),
                        ref_fn.call(hit_a ^ (1u32 << bit), hit_b)
                    );
                }
                for bit in 0..64u32 {
                    assert_eq!(
                        obf_fn.call(hit_a, hit_b ^ (1u64 << bit)),
                        ref_fn.call(hit_a, hit_b ^ (1u64 << bit))
                    );
                }
            }
        }
    }

    #[test]
    fn rsa_point_function_memeq_erases_secrets_preserves_semantics_and_skips_unsafe_uses() {
        let ir = r#"
@sec16 = private unnamed_addr constant [16 x i8] c"LYRA_SECRET_K16!"
@sec56 = private unnamed_addr constant [56 x i8] c"0123456789abcdef_LYRA_MAX_56_BYTE_POINT_FUNCTION_TOKEN!!"
@sec_shared = private unnamed_addr constant [12 x i8] c"SHARED_TOKEN"
@sec_offset = private unnamed_addr constant [20 x i8] c"XXXXOFFSET_SECRET_12"
@sec_zeros = private unnamed_addr constant [16 x i8] zeroinitializer
@sec_order = private unnamed_addr constant [8 x i8] c"ORDER_8B"
@sec_short = private unnamed_addr constant [3 x i8] c"ABC"
@sec_long = private unnamed_addr constant [129 x i8] c"0123456789abcdef_0123456789abcdef_0123456789abcdef_0123456789abcdef_0123456789abcdef_0123456789abcdef_LYRA_OVER_128_BYTE_SKIP_129"
@sec_noobf = private unnamed_addr constant [8 x i8] c"NOOBF_8B", !lyra.no_obfuscate !0
@mut_buf = internal global [16 x i8] zeroinitializer

!0 = !{}

declare i32 @memcmp(ptr, ptr, i64)
declare i32 @bcmp(ptr, ptr, i64)

define i32 @check_memeq(ptr %a, ptr %b, ptr %c) {
entry:
  %c1 = call i32 @memcmp(ptr %a, ptr @sec16, i64 16)
  %eq1 = icmp eq i32 %c1, 0
  %c2 = call i32 @bcmp(ptr @sec56, ptr %b, i64 56)
  %ne2 = icmp ne i32 %c2, 0
  %off_ptr = getelementptr inbounds [20 x i8], ptr @sec_offset, i64 0, i64 4
  %c3 = call i32 @memcmp(ptr %c, ptr %off_ptr, i64 16)
  %eq3 = icmp eq i32 %c3, 0
  %c4 = call i32 @memcmp(ptr @mut_buf, ptr @sec_shared, i64 12)
  %eq4 = icmp eq i32 %c4, 0
  %r1 = select i1 %eq1, i32 1, i32 0
  %r2 = select i1 %ne2, i32 0, i32 2
  %r3 = select i1 %eq3, i32 4, i32 0
  %r4 = select i1 %eq4, i32 8, i32 0
  %s1 = or i32 %r1, %r2
  %s2 = or i32 %r3, %r4
  %res = or i32 %s1, %s2
  ret i32 %res
}

define i8 @keep_shared_live() {
  %v = load i8, ptr @sec_shared
  ret i8 %v
}

define i32 @skip_unsafe_memcmp(ptr %p, i32 %n) {
entry:
  %ord = call i32 @memcmp(ptr %p, ptr @sec_order, i64 8)
  %lt = icmp slt i32 %ord, 0
  %z = call i32 @memcmp(ptr %p, ptr @sec_zeros, i64 16)
  %zq = icmp eq i32 %z, 0
  %sh = call i32 @memcmp(ptr %p, ptr @sec_short, i64 3)
  %shq = icmp eq i32 %sh, 0
  %lg = call i32 @memcmp(ptr %p, ptr @sec_long, i64 129)
  %lgq = icmp eq i32 %lg, 0
  %no = call i32 @memcmp(ptr %p, ptr @sec_noobf, i64 8)
  %noq = icmp eq i32 %no, 0
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %lc = call i32 @memcmp(ptr %p, ptr @sec_order, i64 8)
  %lq = icmp eq i32 %lc, 0
  %ni = add i32 %i, 1
  %done = icmp uge i32 %ni, %n
  br i1 %done, label %exit, label %loop

exit:
  %a = zext i1 %lt to i32
  %b = zext i1 %zq to i32
  %c = zext i1 %shq to i32
  %d = zext i1 %lgq to i32
  %e = zext i1 %noq to i32
  %f = zext i1 %lq to i32
  %s1 = add i32 %a, %b
  %s2 = add i32 %c, %d
  %s3 = add i32 %e, %f
  %s4 = add i32 %s1, %s2
  %tot = add i32 %s4, %s3
  ret i32 %tot
}
"#;
        let context = Context::create();
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_memeq(&mut obf, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(stats.functions_transformed, 1);
        assert_eq!(stats.sites_transformed, 4);
        assert!(obf.verify().is_ok());

        let text = obf.print_to_string().to_string();
        assert!(text.contains("@__lyra_pf_memeq"));
        // Dead secret globals must be completely erased from IR / .rodata.
        assert!(!text.contains("LYRA_SECRET_K16!"));
        assert!(!text.contains("LYRA_MAX_56_BYTE_POINT_FUNCTION_TOKEN!!"));
        assert!(!text.contains("OFFSET_SECRET_12"));
        // Live shared global and unsafe/skipped globals must remain untouched.
        assert!(text.contains("SHARED_TOKEN"));
        assert!(text.contains("ORDER_8B"));
        assert!(text.contains("NOOBF_8B"));

        // Verify opaque_symbols renames __lyra_pf_memeq and .lyra.pf.mem.* cleanly.
        {
            let mut m = parse(&context, ir);
            util::set_native_test_target(&m);
            transform_memeq(&mut m, &mut StdRng::seed_from_u64(42)).unwrap();
            crate::obfuscator::opaque_symbols::apply(&context, &mut m).unwrap();
            assert!(m.verify().is_ok());
            let renamed = m.print_to_string().to_string();
            assert!(!renamed.contains("__lyra_pf_memeq"));
            assert!(!renamed.contains(".lyra.pf.mem."));
            assert!(!renamed.contains("LYRA_SECRET_K16!"));
        }

        let sec16 = *b"LYRA_SECRET_K16!";
        let sec56 = *b"0123456789abcdef_LYRA_MAX_56_BYTE_POINT_FUNCTION_TOKEN!!";
        let sec_off = *b"OFFSET_SECRET_12";

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut run_m = parse(&context, ir);
            util::set_native_test_target(&run_m);
            transform_memeq(&mut run_m, &mut StdRng::seed_from_u64(42)).unwrap();
            let engine = run_m.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type CheckFn = unsafe extern "C" fn(*const u8, *const u8, *const u8) -> i32;
                let obf_fn = engine.get_function::<CheckFn>("check_memeq").unwrap();
                // Exact hits (mut_buf is zeroinitializer != SHARED_TOKEN, so bit 8 is 0).
                assert_eq!(
                    obf_fn.call(sec16.as_ptr(), sec56.as_ptr(), sec_off.as_ptr()),
                    1 | 2 | 4
                );
                // Unaligned buffer check (+1 offset inside larger slice).
                let mut unaligned = [0u8; 64];
                unaligned[1..17].copy_from_slice(&sec16);
                assert_eq!(
                    obf_fn.call(unaligned[1..].as_ptr(), sec56.as_ptr(), sec_off.as_ptr()),
                    1 | 2 | 4
                );
                // Exhaustive single-bit flips across all 128 bits of sec16.
                for bit in 0..128usize {
                    let mut flipped = sec16;
                    flipped[bit / 8] ^= 1u8 << (bit % 8);
                    assert_eq!(
                        obf_fn.call(flipped.as_ptr(), sec56.as_ptr(), sec_off.as_ptr()),
                        2 | 4
                    );
                }
                // Exhaustive single-bit flips across all 448 bits of sec56.
                for bit in 0..448usize {
                    let mut flipped = sec56;
                    flipped[bit / 8] ^= 1u8 << (bit % 8);
                    assert_eq!(
                        obf_fn.call(sec16.as_ptr(), flipped.as_ptr(), sec_off.as_ptr()),
                        1 | 4
                    );
                }
                // Single-bit flips on offset slice sec_off.
                for bit in 0..128usize {
                    let mut flipped = sec_off;
                    flipped[bit / 8] ^= 1u8 << (bit % 8);
                    assert_eq!(
                        obf_fn.call(sec16.as_ptr(), sec56.as_ptr(), flipped.as_ptr()),
                        1 | 2
                    );
                }
            }
        }
    }

    #[test]
    fn rsa_point_function_switch_cases_preserve_phis_and_exactness() {
        let ir = r#"
define i32 @pf_switch_dispatch(i32 %x, i64 %y) {
entry:
  switch i32 %x, label %def [
    i32 0, label %small
    i32 -559038737, label %shared_phi
    i32 -1640531527, label %shared_phi
    i32 -889275714, label %def
  ]

small:
  br label %merge

shared_phi:
  %p = phi i32 [ 77, %entry ], [ 77, %entry ]
  br label %merge

def:
  %dp = phi i32 [ 99, %entry ], [ 99, %entry ]
  switch i64 %y, label %def64 [
    i64 11190919529460323855, label %hit64
    i64 7, label %small64
  ]

hit64:
  %h64 = add i32 %dp, 1000
  br label %merge

small64:
  %s64 = add i32 %dp, 7
  br label %merge

def64:
  br label %merge

merge:
  %out = phi i32 [ 11, %small ], [ %p, %shared_phi ], [ %h64, %hit64 ], [ %s64, %small64 ], [ %dp, %def64 ]
  ret i32 %out
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::None)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_icmp(&mut obf, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(stats.functions_transformed, 1);
        assert_eq!(stats.sites_transformed, 4);
        assert!(obf.verify().is_ok());

        let text = obf.print_to_string().to_string();
        assert!(text.contains("@__lyra_pf_check"));
        assert!(text.contains("lyra.pf.sw.chk"));
        assert!(!text.contains("-559038737"));
        assert!(!text.contains("-1640531527"));
        assert!(!text.contains("-889275714"));
        assert!(!text.contains("11190919529460323855"));

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut run_m = parse(&context, ir);
            util::set_native_test_target(&run_m);
            transform_icmp(&mut run_m, &mut StdRng::seed_from_u64(42)).unwrap();
            let engine = run_m.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type SwFn = unsafe extern "C" fn(u32, u64) -> i32;
                let ref_fn = plain_engine
                    .get_function::<SwFn>("pf_switch_dispatch")
                    .unwrap();
                let obf_fn = engine.get_function::<SwFn>("pf_switch_dispatch").unwrap();
                let c1 = 0xdead_beefu32;
                let c2 = 0x9e37_79b9u32;
                let c3 = 0xcafe_babeu32;
                let c64 = 0x9b4e_21c7_5a83_d60fu64;
                for &(x, y) in &[
                    (0u32, 0u64),
                    (1, 7),
                    (c1, 0),
                    (c2, c64),
                    (c3, c64),
                    (c3, 7),
                    (c3, 0),
                    (u32::MAX, u64::MAX),
                ] {
                    assert_eq!(obf_fn.call(x, y), ref_fn.call(x, y));
                }
                for bit in 0..32u32 {
                    assert_eq!(
                        obf_fn.call(c1 ^ (1u32 << bit), 0),
                        ref_fn.call(c1 ^ (1u32 << bit), 0)
                    );
                    assert_eq!(
                        obf_fn.call(c2 ^ (1u32 << bit), c64),
                        ref_fn.call(c2 ^ (1u32 << bit), c64)
                    );
                }
                for bit in 0..64u32 {
                    assert_eq!(
                        obf_fn.call(c3, c64 ^ (1u64 << bit)),
                        ref_fn.call(c3, c64 ^ (1u64 << bit))
                    );
                }
            }
        }
    }

    #[test]
    fn rsa_point_function_i128_and_or_tree_with_zero_leaf_execute_exactly() {
        let ir = r#"
define i32 @pf_i128_and_ortree(i128 %u, i128 %v, i64 %w0, i64 %w1) {
entry:
  %eq128 = icmp eq i128 %u, 104039579620319426262964791539928291660
  %x0 = xor i128 %u, 104039579620319426262964791539928291660
  %x1 = xor i128 %v, 65388606685710968035179064027675647825
  %or128 = or i128 %x0, %x1
  %eq_pair = icmp eq i128 %or128, 0
  %d0 = xor i64 %w0, 5567941585826634060
  %or64 = or i64 %d0, %w1
  %ne_zero = icmp ne i64 %or64, 0
  %r1 = select i1 %eq128, i32 1, i32 0
  %r2 = select i1 %eq_pair, i32 2, i32 0
  %r3 = select i1 %ne_zero, i32 0, i32 4
  %s = or i32 %r1, %r2
  %out = or i32 %s, %r3
  ret i32 %out
}
"#;
        let context = Context::create();
        let plain = parse(&context, ir);
        let plain_engine = plain
            .create_jit_execution_engine(OptimizationLevel::None)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_icmp(&mut obf, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(stats.functions_transformed, 1);
        assert_eq!(stats.sites_transformed, 3);
        assert!(obf.verify().is_ok());

        let text = obf.print_to_string().to_string();
        assert!(text.contains("@__lyra_pf_memeq"));
        assert!(!text.contains("104039579620319426262964791539928291660"));
        assert!(!text.contains("65388606685710968035179064027675647825"));
        assert!(!text.contains("5567941585826634060"));

        let u_hit: u128 = 104039579620319426262964791539928291660;
        let v_hit: u128 = 65388606685710968035179064027675647825;
        let w0_hit: u64 = 5567941585826634060;

        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut run_m = parse(&context, ir);
            util::set_native_test_target(&run_m);
            transform_icmp(&mut run_m, &mut StdRng::seed_from_u64(42)).unwrap();
            let engine = run_m.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type Fn128 = unsafe extern "C" fn(u128, u128, u64, u64) -> i32;
                let ref_fn = plain_engine
                    .get_function::<Fn128>("pf_i128_and_ortree")
                    .unwrap();
                let obf_fn = engine.get_function::<Fn128>("pf_i128_and_ortree").unwrap();
                for &(u, v, w0, w1) in &[
                    (u_hit, v_hit, w0_hit, 0u64),
                    (u_hit, 0, w0_hit, 1),
                    (0, v_hit, w0_hit, 0),
                    (u128::MAX, u128::MAX, u64::MAX, u64::MAX),
                ] {
                    assert_eq!(obf_fn.call(u, v, w0, w1), ref_fn.call(u, v, w0, w1));
                }
                for bit in 0..128u32 {
                    assert_eq!(
                        obf_fn.call(u_hit ^ (1u128 << bit), v_hit, w0_hit, 0),
                        ref_fn.call(u_hit ^ (1u128 << bit), v_hit, w0_hit, 0)
                    );
                    assert_eq!(
                        obf_fn.call(u_hit, v_hit ^ (1u128 << bit), w0_hit, 0),
                        ref_fn.call(u_hit, v_hit ^ (1u128 << bit), w0_hit, 0)
                    );
                }
                for bit in 0..64u32 {
                    assert_eq!(
                        obf_fn.call(u_hit, v_hit, w0_hit ^ (1u64 << bit), 0),
                        ref_fn.call(u_hit, v_hit, w0_hit ^ (1u64 << bit), 0)
                    );
                    assert_eq!(
                        obf_fn.call(u_hit, v_hit, w0_hit, 1u64 << bit),
                        ref_fn.call(u_hit, v_hit, w0_hit, 1u64 << bit)
                    );
                }
            }
        }
    }

    #[test]
    fn pre_vm_memeq_rewrites_multiword_or_tree_and_skips_merged_dispatcher_switch() {
        let ir = r#"
            define i32 @expanded_memcmp_check(ptr %p) {
            entry:
                %w0 = load i64, ptr %p, align 1
                %d0 = xor i64 %w0, 5715719247134611788
                %p1 = getelementptr i8, ptr %p, i64 8
                %w1 = load i64, ptr %p1, align 1
                %d1 = xor i64 %w1, 6865830357072039764
                %o = or i64 %d0, %d1
                %eq = icmp eq i64 %o, 0
                %res = zext i1 %eq to i32
                ret i32 %res
            }

            define internal fastcc i32 @lyra.merged.0(i32 %lyra.merge.sel, i32 %x) #0 {
            lyra.merge.entry:
                switch i32 %lyra.merge.sel, label %lyra.merge.default [
                    i32 77777771, label %arm0
                    i32 88888882, label %arm1
                ]
            arm0:
                switch i32 %x, label %def_x [
                    i32 99999993, label %hit_x
                ]
            hit_x:
                ret i32 42
            def_x:
                ret i32 1
            arm1:
                %r = add i32 %x, 7
                ret i32 %r
            lyra.merge.default:
                unreachable
            }
            attributes #0 = { noinline "lyra.merge" }
        "#;
        let context = Context::create();
        let mut m = parse(&context, ir);
        util::set_native_test_target(&m);
        // Pre-VM apply_memeq must rewrite the 2-word ExpandMemCmp OR-tree before VM.
        let mem_stats = transform_memeq(&mut m, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(mem_stats.sites_transformed, 1);
        let after_mem = m.print_to_string().to_string();
        assert!(after_mem.contains("@__lyra_pf_memeq"));
        assert!(!after_mem.contains("5715719247134611788"));
        assert!(!after_mem.contains("6865830357072039764"));

        // Post-VM transform_icmp must skip the entry-block synthetic merge switch
        // (77777771 / 88888882) while still protecting the user switch in arm0 (99999993).
        let icmp_stats = transform_icmp(&mut m, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(icmp_stats.sites_transformed, 1);
        let after_icmp = m.print_to_string().to_string();
        assert!(after_icmp.contains("77777771"));
        assert!(after_icmp.contains("88888882"));
        assert!(!after_icmp.contains("99999993"));
        assert!(after_icmp.contains("@__lyra_pf_check"));
        m.verify().unwrap();
    }

    #[test]
    fn merge_entry_and_flattened_selector_icmps_and_mba_trivial_icmps_skip_rsa512() {
        let ir = r#"
            define internal i32 @lyra.merged.test(i32 %lyra.merge.sel, i32 %x) #0 {
            lyra.merge.entry:
                %lyra.arg.dec.xor = xor i32 %lyra.merge.sel, 111111111
                %lyra.arg.dec = mul i32 %lyra.arg.dec.xor, 222222223
                %sel_slot = alloca i32, align 4
                store i32 %lyra.arg.dec, ptr %sel_slot, align 4
                %entry_cmp = icmp eq i32 %lyra.arg.dec, 77777771
                br i1 %entry_cmp, label %arm0, label %dispatch
            dispatch:
                %reloaded = load i32, ptr %sel_slot, align 4
                %flat_cmp = icmp eq i32 %reloaded, 88888882
                br i1 %flat_cmp, label %arm1, label %done
            arm0:
                %user_cmp = icmp eq i32 %x, 99999993
                %r0 = zext i1 %user_cmp to i32
                ret i32 %r0
            arm1:
                ret i32 7
            done:
                ret i32 0
            }

            define i32 @mba_trivial_vs_secret(i32 noundef %rounds, i32 noundef %key) {
            entry:
                %zero = icmp eq i32 %rounds, 0
                br i1 %zero, label %early, label %check
            early:
                ret i32 0
            check:
                %secret = icmp eq i32 %key, 2083629541
                %r = zext i1 %secret to i32
                ret i32 %r
            }
            attributes #0 = { noinline "lyra.merge" }
        "#;
        let context = Context::create();
        let mut m = parse(&context, ir);
        util::set_native_test_target(&m);

        // Run --mba-nonlinear first so `rounds == 0` becomes `P(rounds) == P(0)`
        // tagged with `!lyra.synthetic_icmp`, while `key == 2083629541` stays eligible.
        crate::obfuscator::nonlinear_mba::apply(&context, &mut m).unwrap();
        let icmp_stats = transform_icmp(&mut m, &mut StdRng::seed_from_u64(42)).unwrap();
        // Exactly 2 RSA-512 sites: user_cmp (99999993) in arm0 and secret (2083629541)
        // in mba_trivial_vs_secret. Neither lyra.merge dispatcher icmp nor rounds==0
        // may trigger RSA-512.
        assert_eq!(icmp_stats.sites_transformed, 2);
        let after = m.print_to_string().to_string();
        assert!(after.contains("77777771"));
        assert!(after.contains("88888882"));
        assert!(!after.contains("99999993"));
        m.verify().unwrap();
    }

    #[test]
    fn prioritizes_source_high_entropy_literals_over_mba_coeffs_and_small_constants() {
        let ir = r#"
            define i32 @priority_test(i32 noundef %x) nounwind {
            entry:
                %s0 = add i32 %x, 1
                %s1 = add i32 %s0, 2
                %s2 = add i32 %s1, 3
                %s3 = add i32 %s2, 4
                %s4 = add i32 %s3, 5
                %s5 = add i32 %s4, 6
                %s6 = add i32 %s5, 7
                %s7 = add i32 %s6, 8
                %secret = xor i32 %s7, 1662111840
                ret i32 %secret
            }
        "#;
        let context = Context::create();
        let mut m = parse(&context, ir);
        util::set_native_test_target(&m);
        let plain_mod = m.clone();

        // Run --mba-nonlinear first so synthetic polynomial coefficients are inserted
        // alongside the source constant 1662111840 (0x6311d060) and small constants 1..8.
        crate::obfuscator::nonlinear_mba::apply(&context, &mut m).unwrap();
        let counts = run(&context, &mut m, 42);
        assert_eq!(counts.transformed, FUNCTION_LIMIT);
        let after = m.print_to_string().to_string();
        assert!(
            !after.contains("1662111840"),
            "high-entropy source constant 0x6311d060 must not be starved by MBA coeffs or small constants:\n{after}"
        );
        m.verify().unwrap();

        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_engine = m
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type F = unsafe extern "C" fn(u32) -> u32;
            let ref_fn = plain_engine.get_function::<F>("priority_test").unwrap();
            let obf_fn = obf_engine.get_function::<F>("priority_test").unwrap();
            for x in [0u32, 1, 42, 0x1234_5678, u32::MAX] {
                assert_eq!(obf_fn.call(x), ref_fn.call(x));
            }
        }
    }

    #[test]
    fn native_branchless_dyn_eq_absorbs_pack64_and_limbs_with_exact_jit_and_x64_lowering() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        util::init_llvm_test_targets();
        let ir = r#"
define i32 @dyn_handshake64(i32 noundef %a0, i32 noundef %a1, i32 noundef %b0, i32 noundef %b1, i64 noundef %resp) memory(none) {
entry:
  %lo32 = xor i32 %a0, %a1
  %hi32 = add i32 %b0, %b1
  %lo64 = zext i32 %lo32 to i64
  %hi64 = zext i32 %hi32 to i64
  %shl = shl nuw i64 %hi64, 32
  %packed = or disjoint i64 %shl, %lo64
  %eq = icmp eq i64 %resp, %packed
  %res = zext i1 %eq to i32
  ret i32 %res
}

define i32 @dyn_sub_ne32(i32 noundef %x, i32 noundef %y, i32 noundef %z) memory(none) {
entry:
  %diff = sub i32 %x, %y
  %ne = icmp ne i32 %diff, %z
  %r = select i1 %ne, i32 77, i32 13
  ret i32 %r
}

define i32 @dyn_loop_and_synth_skip(i32 noundef %n, i32 noundef %a, i32 noundef %b) memory(none) {
entry:
  %synth = icmp eq i32 %a, %b, !lyra.synthetic_icmp !0
  %vec_n = and i32 %n, -16
  %trip = icmp eq i32 %vec_n, %n
  %s0 = zext i1 %synth to i32
  %s1 = zext i1 %trip to i32
  %base = add i32 %s0, %s1
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
  %acc = phi i32 [ %base, %entry ], [ %nacc, %loop ]
  %hit = icmp eq i32 %i, %a
  %inc = zext i1 %hit to i32
  %nacc = add i32 %acc, %inc
  %ni = add i32 %i, 1
  %done = icmp eq i32 %ni, %n
  br i1 %done, label %exit, label %loop
exit:
  ret i32 %nacc
}

define i32 @dyn_excluded(i64 noundef %x, i64 noundef %y) "lyra.no_obfuscate" {
entry:
  %eq = icmp eq i64 %x, %y
  %r = zext i1 %eq to i32
  ret i32 %r
}

!0 = !{}
"#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_engine = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf_mod = parse(&context, ir);
        util::set_native_test_target(&obf_mod);
        let stats = transform_icmp(&mut obf_mod, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(stats.sites_transformed, 0);
        assert_eq!(stats.functions_transformed, 0);
        assert_eq!(stats.dyn_eq_sites_transformed, 2);
        assert!(obf_mod.verify().is_ok());

        let full_ir = obf_mod.print_to_string().to_string();
        // No unused RSA-512 helper should be emitted when only dynamic sites exist.
        assert!(!full_ir.contains("@__lyra_pf_check"));

        let hs_ir = obf_mod
            .get_function("dyn_handshake64")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !hs_ir.contains("icmp eq i64") && !hs_ir.contains("or disjoint i64"),
            "packed 64-bit dynamic eq and its packer must be eliminated:\n{hs_ir}"
        );
        assert!(
            !hs_ir.contains("%lo32 =") && !hs_ir.contains("%hi32 ="),
            "absorbed single-use xor/add 32-bit limbs must be erased:\n{hs_ir}"
        );
        let spn_ir = obf_mod
            .get_function("__lyra_pf_dyneq_spn")
            .expect("expected shared @__lyra_pf_dyneq_spn helper")
            .print_to_string()
            .to_string();
        assert!(
            hs_ir.contains("pf.ka.sa")
                && hs_ir.contains("@__lyra_pf_dyneq_spn")
                && spn_ir.contains("llvm.fshl.i64")
                && spn_ir.contains("@__lyra_pf_dyneq"),
            "expected masked Kogge-Stone SecAdd, 64-bit dynamic rotation, and shared homomorphic 512-bit SPN trapdoor eq:\n{hs_ir}\n{spn_ir}"
        );

        let sub_ir = obf_mod
            .get_function("dyn_sub_ne32")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !sub_ir.contains("icmp ne i32") && !sub_ir.contains("%diff = sub"),
            "32-bit dynamic ne and absorbed sub producer must be eliminated:\n{sub_ir}"
        );

        let skip_ir = obf_mod
            .get_function("dyn_loop_and_synth_skip")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !skip_ir.contains("pf.deq."),
            "synthetic and in-loop dynamic icmps must be skipped:\n{skip_ir}"
        );

        let excl_ir = obf_mod
            .get_function("dyn_excluded")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            excl_ir.contains("icmp eq i64") && !excl_ir.contains("pf.deq."),
            "lyra.no_obfuscate function must remain untouched:\n{excl_ir}"
        );

        // Verify exact JIT execution at both -O0 and -O3 across hits, edge cases, and all bit flips.
        for opt in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut run_mod = parse(&context, ir);
            util::set_native_test_target(&run_mod);
            let st = transform_icmp(&mut run_mod, &mut StdRng::seed_from_u64(42)).unwrap();
            assert_eq!(st.dyn_eq_sites_transformed, 2);
            let obf_engine = run_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type HsFn = unsafe extern "C" fn(u32, u32, u32, u32, u64) -> i32;
                type SubFn = unsafe extern "C" fn(u32, u32, u32) -> i32;
                let ref_hs = plain_engine
                    .get_function::<HsFn>("dyn_handshake64")
                    .unwrap();
                let obf_hs = obf_engine.get_function::<HsFn>("dyn_handshake64").unwrap();
                for &(a0, a1, b0, b1) in &[
                    (0u32, 0u32, 0u32, 0u32),
                    (u32::MAX, 0, u32::MAX, 1),
                    (0x1357_9bdf, 0x2468_ace0, 0x8000_0000, 0x8000_0000),
                    (0xdead_beef, 0xcafe_babe, 0x9e37_79b9, 0x7f4a_7c15),
                ] {
                    let lo = (a0 ^ a1) as u64;
                    let hi = (b0.wrapping_add(b1)) as u64;
                    let expected = (hi << 32) | lo;
                    assert_eq!(
                        obf_hs.call(a0, a1, b0, b1, expected),
                        ref_hs.call(a0, a1, b0, b1, expected)
                    );
                    assert_eq!(obf_hs.call(a0, a1, b0, b1, expected), 1);
                    for bit in 0..64u32 {
                        let wrong = expected ^ (1u64 << bit);
                        assert_eq!(
                            obf_hs.call(a0, a1, b0, b1, wrong),
                            ref_hs.call(a0, a1, b0, b1, wrong)
                        );
                        assert_eq!(obf_hs.call(a0, a1, b0, b1, wrong), 0);
                    }
                }

                let ref_sub = plain_engine.get_function::<SubFn>("dyn_sub_ne32").unwrap();
                let obf_sub = obf_engine.get_function::<SubFn>("dyn_sub_ne32").unwrap();
                for &(x, y) in &[
                    (0u32, 0u32),
                    (0, 1),
                    (1, 0),
                    (u32::MAX, u32::MAX),
                    (0x8000_0000, 1),
                    (0x1234_5678, 0x9abc_def0),
                ] {
                    let d = x.wrapping_sub(y);
                    assert_eq!(obf_sub.call(x, y, d), ref_sub.call(x, y, d));
                    assert_eq!(obf_sub.call(x, y, d), 13);
                    for bit in 0..32u32 {
                        let wrong = d ^ (1u32 << bit);
                        assert_eq!(obf_sub.call(x, y, wrong), ref_sub.call(x, y, wrong));
                        assert_eq!(obf_sub.call(x, y, wrong), 77);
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
        let st_x64 = transform_icmp(&mut x64_mod, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(st_x64.dyn_eq_sites_transformed, 2);
        assert!(x64_mod.verify().is_ok());
        let obj = tm
            .write_to_memory_buffer(&x64_mod, FileType::Object)
            .unwrap();
        assert!(!obj.as_slice().is_empty());
    }

    #[test]
    fn tier23_native_dyneq_depth2_select_rotate_barriers_and_beacon_free_feistel() {
        let ir = r#"
            declare i32 @llvm.fshl.i32(i32, i32, i32)

            define i32 @deep_dyn_eq64(i1 %cond, i32 %a, i32 %b, i32 %c, i64 %resp) {
                %sel = select i1 %cond, i32 %a, i32 %b
                %sh = lshr i32 %c, 11
                %lo = xor i32 %sel, %sh
                %rot = call i32 @llvm.fshl.i32(i32 %b, i32 %b, i32 13)
                %bar = call i32 asm "", "=r,0"(i32 %rot) #0
                %hi = add i32 %bar, %a
                %z_hi = zext i32 %hi to i64
                %s_hi = shl nuw i64 %z_hi, 32
                %z_lo = zext i32 %lo to i64
                %pack = or disjoint i64 %s_hi, %z_lo
                %eq = icmp eq i64 %resp, %pack
                %out = zext i1 %eq to i32
                ret i32 %out
            }

            attributes #0 = { nounwind willreturn memory(none) }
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
            let st = transform_icmp(&mut obf_mod, &mut StdRng::seed_from_u64(42)).unwrap();
            assert_eq!(st.dyn_eq_sites_transformed, 1);
            assert!(obf_mod.verify().is_ok());

            let fn_ir = obf_mod
                .get_function("deep_dyn_eq64")
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                !fn_ir.contains("and i32 %pf.deq.rt, 30"),
                "native dyneq must not emit and #0x1e beacon:\n{fn_ir}"
            );
            let spn_ir = obf_mod
                .get_function("__lyra_pf_dyneq_spn")
                .expect("expected shared @__lyra_pf_dyneq_spn helper")
                .print_to_string()
                .to_string();
            assert!(
                fn_ir.contains("@__lyra_pf_dyneq_spn")
                    && spn_ir.contains("spn.oab")
                    && fn_ir.contains("pf.deq.sab")
                    && fn_ir.contains("pf.deq.rtab")
                    && fn_ir.contains("pf.deq.shab"),
                "expected depth-2 select/rotate/shift absorption and shared homomorphic 512-bit SPN dyneq barriers:\n{fn_ir}\n{spn_ir}"
            );
            // Verify every fshl.i32 call uses identical first two operands (no shldl beacon).
            for line in fn_ir.lines() {
                if let Some(args) = line
                    .split("@llvm.fshl.i32(")
                    .nth(1)
                    .and_then(|s| s.split(')').next())
                {
                    let parts: Vec<&str> = args.split(',').map(|s| s.trim()).collect();
                    assert_eq!(parts.len(), 3);
                    assert_eq!(
                        parts[0], parts[1],
                        "unexpected cross-operand fshl (shldl beacon): {line}"
                    );
                }
            }

            let obf_engine = obf_mod.create_jit_execution_engine(opt).unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(bool, u32, u32, u32, u64) -> i32;
                let ref_fn = plain_engine.get_function::<FnTy>("deep_dyn_eq64").unwrap();
                let obf_fn = obf_engine.get_function::<FnTy>("deep_dyn_eq64").unwrap();
                for &cond in &[false, true] {
                    for &(a, b, c) in &[
                        (0u32, 0u32, 0u32),
                        (0x1357_9bdf, 0x2468_ace0, 0xfedc_ba98),
                        (u32::MAX, 0x8000_0001, 0x7fff_ffff),
                    ] {
                        let lo = (if cond { a } else { b }) ^ (c >> 11);
                        let hi = b.rotate_left(13).wrapping_add(a);
                        let expected = ((hi as u64) << 32) | (lo as u64);
                        assert_eq!(
                            obf_fn.call(cond, a, b, c, expected),
                            ref_fn.call(cond, a, b, c, expected)
                        );
                        assert_eq!(obf_fn.call(cond, a, b, c, expected), 1);
                        for bit in [0u32, 1, 15, 31, 32, 47, 63] {
                            let wrong = expected ^ (1u64 << bit);
                            assert_eq!(obf_fn.call(cond, a, b, c, wrong), 0);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn tier28_homomorphic_512bit_dyneq_carry_boundaries_and_msvc_x64_lowering() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        let ir = r#"
            define i32 @eq64_raw(i64 %x, i64 %y) nounwind {
                %eq = icmp eq i64 %x, %y
                %out = zext i1 %eq to i32
                ret i32 %out
            }

            define i32 @eq64_mixed(i64 %x, i64 %y) nounwind {
                %m0 = xor i64 %x, 11400714819323198485
                %m1 = mul i64 %m0, -49064778989728563
                %eq = icmp eq i64 %m1, %y
                %out = zext i1 %eq to i32
                ret i32 %out
            }

            define i32 @ne32_raw(i32 %x, i32 %y) nounwind {
                %m = xor i32 %x, 305419896
                %ne = icmp ne i32 %m, %y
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

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let st = transform_icmp(&mut obf, &mut StdRng::seed_from_u64(99)).unwrap();
        assert_eq!(st.dyn_eq_sites_transformed, 3);
        assert!(obf.verify().is_ok());

        // Plain non-mixed comparison stays on fast branchless path (no 512-bit helper call),
        // while mixed-origin eq64_mixed / ne32_raw use @__lyra_pf_dyneq.
        let raw_ir = obf
            .get_function("eq64_raw")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !raw_ir.contains("@__lyra_pf_dyneq") && raw_ir.contains("pf.deq.feq"),
            "non-mixed comparison should use fast branchless path:\n{raw_ir}"
        );
        let mixed_ir = obf
            .get_function("eq64_mixed")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            mixed_ir.contains("@__lyra_pf_dyneq"),
            "mixed-origin comparison should call __lyra_pf_dyneq:\n{mixed_ir}"
        );

        let helper = obf
            .get_function("__lyra_pf_dyneq")
            .expect("expected __lyra_pf_dyneq helper")
            .print_to_string()
            .to_string();
        assert!(
            helper.contains("pfd.carry") && helper.contains("pfd.ginv.p"),
            "expected carry-adjusted homomorphic 2-share exponentiation:\n{helper}"
        );

        let engine = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type Eq64Fn = unsafe extern "C" fn(u64, u64) -> i32;
            type Ne32Fn = unsafe extern "C" fn(u32, u32) -> i32;
            let ref64 = plain_engine.get_function::<Eq64Fn>("eq64_raw").unwrap();
            let obf64 = engine.get_function::<Eq64Fn>("eq64_raw").unwrap();
            let ref64m = plain_engine.get_function::<Eq64Fn>("eq64_mixed").unwrap();
            let obf64m = engine.get_function::<Eq64Fn>("eq64_mixed").unwrap();
            for &v in &[
                0u64,
                1,
                2,
                u64::MAX - 1,
                u64::MAX,
                1u64 << 63,
                (1u64 << 63) - 1,
                0x1a72_c88f_d130_5ea9,
            ] {
                assert_eq!(obf64.call(v, v), ref64.call(v, v));
                assert_eq!(obf64.call(v, v), 1);
                let expected =
                    (v ^ 11400714819323198485u64).wrapping_mul((-49064778989728563i64) as u64);
                assert_eq!(obf64m.call(v, expected), ref64m.call(v, expected));
                assert_eq!(obf64m.call(v, expected), 1);
                for bit in [0u32, 1, 31, 32, 62, 63] {
                    assert_eq!(
                        obf64m.call(v, expected ^ (1u64 << bit)),
                        ref64m.call(v, expected ^ (1u64 << bit))
                    );
                    assert_eq!(obf64.call(v, v ^ (1u64 << bit)), 0);
                }
            }
            let ref32 = plain_engine.get_function::<Ne32Fn>("ne32_raw").unwrap();
            let obf32 = engine.get_function::<Ne32Fn>("ne32_raw").unwrap();
            for &v in &[0u32, 1, u32::MAX, 0x8000_0000, 0x6311_d060] {
                let target = v ^ 305419896u32;
                assert_eq!(obf32.call(v, target), ref32.call(v, target));
                assert_eq!(obf32.call(v, target), 0);
                assert_eq!(obf32.call(v, target ^ 1), 1);
                assert_eq!(obf32.call(v, target ^ 0x8000_0000), 1);
            }
        }

        // Verify zero-libcall object lowering on both Linux x86-64 and Windows MSVC.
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
            let st_t = transform_icmp(&mut m, &mut StdRng::seed_from_u64(99)).unwrap();
            assert_eq!(st_t.dyn_eq_sites_transformed, 3);
            assert!(m.verify().is_ok());
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty());
        }
    }

    #[test]
    fn tier32_native_quadratic_spn_dyneq_no_goubin() {
        let ir = r#"
define i32 @native_t32_dyneq(i64 %nonce, i64 %resp) nounwind {
entry:
  %a = trunc i64 %nonce to i32
  %b64 = lshr i64 %nonce, 32
  %b = trunc i64 %b64 to i32
  %k0 = mul i32 %a, 666066193
  %k1 = xor i32 %k0, 1833642405
  %k2 = add i32 %b, %k1
  %hi = zext i32 %k2 to i64
  %hi_s = shl i64 %hi, 32
  %lo = zext i32 %k1 to i64
  %exp = or i64 %hi_s, %lo
  %ok = icmp eq i64 %resp, %exp
  %r = zext i1 %ok to i32
  ret i32 %r
}
"#;
        let context = Context::create();
        let mut m = parse(&context, ir);
        util::set_native_test_target(&m);
        let st = transform_icmp(&mut m, &mut StdRng::seed_from_u64(77)).unwrap();
        assert_eq!(st.dyn_eq_sites_transformed, 1);
        assert!(m.verify().is_ok());
        let fn_ir = m
            .get_function("native_t32_dyneq")
            .unwrap()
            .print_to_string()
            .to_string();
        let spn_ir = m
            .get_function("__lyra_pf_dyneq_spn")
            .expect("expected shared @__lyra_pf_dyneq_spn helper")
            .print_to_string()
            .to_string();
        assert!(
            fn_ir.contains("@__lyra_pf_dyneq_spn(")
                && spn_ir.contains("@__lyra_pf_dyneq(")
                && spn_ir.contains("spn.q2")
                && spn_ir.contains("spn.q32l2")
                && spn_ir.contains("spn.qsum")
                && !fn_ir.contains("pf.deq.ba"),
            "expected 2-round quadratic SPN via shared helper without Goubin B2A:\n{fn_ir}\n{spn_ir}"
        );
    }

    #[test]
    fn tier44_local_slice_const_eq_helper_folds_to_pf_memeq_and_erases_global() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let mut slice_body = String::new();
        for i in 0..28 {
            if i == 0 {
                slice_body.push_str("  %x0 = load i8, ptr %a, align 1\n");
                slice_body.push_str("  %y0 = load i8, ptr %b, align 1\n");
                slice_body.push_str("  %d0 = xor i8 %x0, %y0\n");
            } else {
                slice_body.push_str(&format!(
                    "  %pa{i} = getelementptr inbounds nuw i8, ptr %a, i64 {i}\n"
                ));
                slice_body.push_str(&format!(
                    "  %pb{i} = getelementptr inbounds nuw i8, ptr %b, i64 {i}\n"
                ));
                slice_body.push_str(&format!("  %x{i} = load i8, ptr %pa{i}, align 1\n"));
                slice_body.push_str(&format!("  %y{i} = load i8, ptr %pb{i}, align 1\n"));
                slice_body.push_str(&format!("  %t{i} = xor i8 %x{i}, %y{i}\n"));
                let prev = i - 1;
                slice_body.push_str(&format!("  %d{i} = or i8 %d{prev}, %t{i}\n"));
            }
        }
        let ir = format!(
            r#"
@SECRET_TOKEN = internal constant [28 x i8] c"LYRA_TIER44_ZERO_PLAIN_TOKEN", align 1
@ALT_TOKEN = internal constant [28 x i8] c"ALT_TIER44_INV_SLICE_SECRET!", align 1

define internal fastcc noundef zeroext i1 @slice_const_eq(ptr readonly captures(none) %a, ptr readonly captures(none) %b) nounwind {{
start:
{slice_body}  %ok = icmp eq i8 %d27, 0
  ret i1 %ok
}}

define internal fastcc noundef zeroext i1 @slice_const_ne(ptr readonly captures(none) %a, ptr readonly captures(none) %b) nounwind {{
start:
{slice_body}  %ne = icmp ne i8 %d27, 0
  ret i1 %ne
}}

define i32 @excluded_wrapper(ptr %buf, i32 %mode) "lyra.no_obfuscate" nounwind {{
entry:
  %r = call i32 @check_tokens(ptr %buf, i32 %mode)
  ret i32 %r
}}

define i32 @check_tokens(ptr %buf, i32 %mode) nounwind {{
entry:
  %is_self = icmp eq i32 %mode, 2
  br i1 %is_self, label %self_cmp, label %const_cmp

self_cmp:
  %self_ok = tail call fastcc zeroext i1 @slice_const_eq(ptr %buf, ptr %buf)
  %sr = zext i1 %self_ok to i32
  ret i32 %sr

const_cmp:
  %is_alt = icmp eq i32 %mode, 1
  br i1 %is_alt, label %alt_bb, label %main_bb

main_bb:
  %ok = tail call fastcc zeroext i1 @slice_const_eq(ptr %buf, ptr @SECRET_TOKEN)
  %r0 = zext i1 %ok to i32
  ret i32 %r0

alt_bb:
  %ne = tail call fastcc zeroext i1 @slice_const_ne(ptr @ALT_TOKEN, ptr %buf)
  %r1 = zext i1 %ne to i32
  ret i32 %r1
}}
"#
        );

        let context = Context::create();
        let plain = parse(&context, &ir);
        util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, &ir);
        util::set_native_test_target(&obf);
        let st = transform_memeq(&mut obf, &mut StdRng::seed_from_u64(44)).unwrap();
        assert_eq!(
            st.sites_transformed, 2,
            "expected both const slice helper calls folded"
        );
        assert!(obf.verify().is_ok());

        // Both secret token globals must be completely erased from the module!
        assert!(obf.get_global("SECRET_TOKEN").is_none());
        assert!(obf.get_global("ALT_TOKEN").is_none());
        let mod_ir = obf.print_to_string().to_string();
        assert!(!mod_ir.contains("LYRA_TIER44_ZERO_PLAIN_TOKEN"));
        assert!(!mod_ir.contains("ALT_TIER44_INV_SLICE_SECRET!"));
        let check_ir = obf
            .get_function("check_tokens")
            .unwrap()
            .print_to_string()
            .to_string();
        assert_eq!(check_ir.matches("@__lyra_pf_memeq(").count(), 2);
        // Dynamic-vs-dynamic call site remains intact.
        assert!(check_ir.contains("@slice_const_eq(ptr %buf, ptr %buf)"));

        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type CheckFn = unsafe extern "C" fn(*const u8, i32) -> i32;
            let rf = plain_eng.get_function::<CheckFn>("check_tokens").unwrap();
            let of = obf_eng.get_function::<CheckFn>("check_tokens").unwrap();
            let good_main = *b"LYRA_TIER44_ZERO_PLAIN_TOKEN";
            let good_alt = *b"ALT_TIER44_INV_SLICE_SECRET!";
            let zeros = [0u8; 28];
            for mode in [0i32, 1, 2] {
                for cand in [&good_main, &good_alt, &zeros] {
                    assert_eq!(
                        of.call(cand.as_ptr(), mode),
                        rf.call(cand.as_ptr(), mode),
                        "mode={mode}"
                    );
                }
            }
            assert_eq!(of.call(good_main.as_ptr(), 0), 1);
            assert_eq!(of.call(good_alt.as_ptr(), 1), 0);
            assert_eq!(of.call(good_main.as_ptr(), 1), 1);
            for pos in [0usize, 1, 13, 27] {
                let mut mutated = good_main;
                mutated[pos] ^= 1;
                assert_eq!(of.call(mutated.as_ptr(), 0), 0, "main flip at {pos}");
                let mut mutated_alt = good_alt;
                mutated_alt[pos] ^= 1;
                assert_eq!(of.call(mutated_alt.as_ptr(), 1), 1, "alt flip at {pos}");
            }
        }

        // Cross-target zero-libcall object lowering.
        util::init_llvm_test_targets();
        for (triple_str, cpu) in [
            ("x86_64-unknown-linux-gnu", "x86-64"),
            ("aarch64-unknown-linux-gnu", "generic"),
            ("x86_64-pc-windows-msvc", "x86-64"),
        ] {
            let mut m = parse(&context, &ir);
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
            let st_t = transform_memeq(&mut m, &mut StdRng::seed_from_u64(44)).unwrap();
            assert_eq!(st_t.sites_transformed, 2, "{triple_str}");
            assert!(m.verify().is_ok(), "{triple_str}");
            let obj = tm.write_to_memory_buffer(&m, FileType::Object).unwrap();
            assert!(!obj.as_slice().is_empty(), "{triple_str}");
        }
    }

    #[test]
    fn tier44_inline_vector_and_scalar_const_byte_trees_fold_and_fail_closed() {
        let ir = r#"
declare i8 @llvm.vector.reduce.or.v16i8(<16 x i8>)

; 1. Rust-style vectorized 26-byte AND-tree (<16 x i8> + <8 x i8> shuffle + 2 scalar i8)
define i32 @vec_and_eq26(ptr %p) nounwind {
entry:
  %v0 = load <16 x i8>, ptr %p, align 1
  %c0 = icmp eq <16 x i8> %v0, <i8 76, i8 89, i8 82, i8 65, i8 95, i8 86, i8 69, i8 67, i8 95, i8 84, i8 79, i8 75, i8 69, i8 78, i8 95, i8 48>
  %p16 = getelementptr inbounds nuw i8, ptr %p, i64 16
  %v1 = load <8 x i8>, ptr %p16, align 1
  %v1_16 = shufflevector <8 x i8> %v1, <8 x i8> poison, <16 x i32> <i32 0, i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7, i32 0, i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7>
  %c1 = icmp eq <16 x i8> %v1_16, <i8 49, i8 50, i8 51, i8 52, i8 53, i8 54, i8 55, i8 56, i8 49, i8 50, i8 51, i8 52, i8 53, i8 54, i8 55, i8 56>
  %m = and <16 x i1> %c0, %c1
  %bits = bitcast <16 x i1> %m to i16
  %vec_ok = icmp eq i16 %bits, -1
  %p24 = getelementptr inbounds nuw i8, ptr %p, i64 24
  %b24 = load i8, ptr %p24, align 1
  %ok24 = icmp eq i8 %b24, 57
  %p25 = getelementptr inbounds nuw i8, ptr %p, i64 25
  %b25 = load i8, ptr %p25, align 1
  %ok25 = icmp eq i8 %b25, 33
  %and0 = and i1 %vec_ok, %ok24
  %all = and i1 %and0, %ok25
  %r = zext i1 %all to i32
  ret i32 %r
}

; 2. Vectorized 16-byte XOR + llvm.vector.reduce.or == 0
define i32 @vec_xor_reduce16(ptr %p) nounwind {
entry:
  %v = load <16 x i8>, ptr %p, align 1
  %x = xor <16 x i8> %v, <i8 82, i8 69, i8 68, i8 85, i8 67, i8 69, i8 95, i8 49, i8 54, i8 95, i8 83, i8 69, i8 67, i8 82, i8 69, i8 84>
  %red = call i8 @llvm.vector.reduce.or.v16i8(<16 x i8> %x)
  %eq = icmp eq i8 %red, 0
  %r = zext i1 %eq to i32
  ret i32 %r
}

; 3. Inline scalar i8 XOR+OR tree (8 bytes)
define i32 @scalar_i8_or_tree(ptr %p) nounwind {
entry:
  %b0 = load i8, ptr %p, align 1
  %d0 = xor i8 %b0, 65
  %p1 = getelementptr inbounds i8, ptr %p, i64 1
  %b1 = load i8, ptr %p1, align 1
  %t1 = xor i8 %b1, 66
  %d1 = or i8 %d0, %t1
  %p2 = getelementptr inbounds i8, ptr %p, i64 2
  %b2 = load i8, ptr %p2, align 1
  %t2 = xor i8 %b2, 67
  %d2 = or i8 %d1, %t2
  %p3 = getelementptr inbounds i8, ptr %p, i64 3
  %b3 = load i8, ptr %p3, align 1
  %t3 = xor i8 %b3, 68
  %d3 = or i8 %d2, %t3
  %p4 = getelementptr inbounds i8, ptr %p, i64 4
  %b4 = load i8, ptr %p4, align 1
  %t4 = xor i8 %b4, 69
  %d4 = or i8 %d3, %t4
  %p5 = getelementptr inbounds i8, ptr %p, i64 5
  %b5 = load i8, ptr %p5, align 1
  %t5 = xor i8 %b5, 70
  %d5 = or i8 %d4, %t5
  %p6 = getelementptr inbounds i8, ptr %p, i64 6
  %b6 = load i8, ptr %p6, align 1
  %t6 = xor i8 %b6, 71
  %d6 = or i8 %d5, %t6
  %p7 = getelementptr inbounds i8, ptr %p, i64 7
  %b7 = load i8, ptr %p7, align 1
  %t7 = xor i8 %b7, 72
  %d7 = or i8 %d6, %t7
  %eq = icmp eq i8 %d7, 0
  %r = zext i1 %eq to i32
  ret i32 %r
}

; Fail-closed 1: intervening store between loads must NOT fold.
define i32 @reject_intervening_store(ptr %p, ptr %other) nounwind {
entry:
  %b0 = load i8, ptr %p, align 1
  %c0 = icmp eq i8 %b0, 65
  store i8 0, ptr %other, align 1
  %p1 = getelementptr inbounds i8, ptr %p, i64 1
  %b1 = load i8, ptr %p1, align 1
  %c1 = icmp eq i8 %b1, 66
  %p2 = getelementptr inbounds i8, ptr %p, i64 2
  %b2 = load i8, ptr %p2, align 1
  %c2 = icmp eq i8 %b2, 67
  %p3 = getelementptr inbounds i8, ptr %p, i64 3
  %b3 = load i8, ptr %p3, align 1
  %c3 = icmp eq i8 %b3, 68
  %a0 = and i1 %c0, %c1
  %a1 = and i1 %c2, %c3
  %all = and i1 %a0, %a1
  %r = zext i1 %all to i32
  ret i32 %r
}

; Fail-closed 2: non-contiguous gap (missing offset 2) must NOT fold.
define i32 @reject_gap(ptr %p) nounwind {
entry:
  %b0 = load i8, ptr %p, align 1
  %c0 = icmp eq i8 %b0, 65
  %p1 = getelementptr inbounds i8, ptr %p, i64 1
  %b1 = load i8, ptr %p1, align 1
  %c1 = icmp eq i8 %b1, 66
  %p3 = getelementptr inbounds i8, ptr %p, i64 3
  %b3 = load i8, ptr %p3, align 1
  %c3 = icmp eq i8 %b3, 68
  %p4 = getelementptr inbounds i8, ptr %p, i64 4
  %b4 = load i8, ptr %p4, align 1
  %c4 = icmp eq i8 %b4, 69
  %a0 = and i1 %c0, %c1
  %a1 = and i1 %c3, %c4
  %all = and i1 %a0, %a1
  %r = zext i1 %all to i32
  ret i32 %r
}

; Fail-closed 3: single scalar i64 load stays for scalar __lyra_pf_check.
define i32 @reject_single_scalar64(ptr %p) nounwind {
entry:
  %w = load i64, ptr %p, align 8
  %eq = icmp eq i64 %w, 1311768467294899695
  %r = zext i1 %eq to i32
  ret i32 %r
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
        let st = transform_memeq(&mut obf, &mut StdRng::seed_from_u64(44)).unwrap();
        assert_eq!(st.sites_transformed, 3);
        assert!(obf.verify().is_ok());

        for name in ["vec_and_eq26", "vec_xor_reduce16", "scalar_i8_or_tree"] {
            let fn_ir = obf
                .get_function(name)
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                fn_ir.contains("@__lyra_pf_memeq("),
                "{name} must fold to @__lyra_pf_memeq:\n{fn_ir}"
            );
            assert!(
                !fn_ir.contains("load <16 x i8>") && !fn_ir.contains("load i8,"),
                "{name} must erase dead comparison loads/constants:\n{fn_ir}"
            );
        }
        for name in [
            "reject_intervening_store",
            "reject_gap",
            "reject_single_scalar64",
        ] {
            let fn_ir = obf
                .get_function(name)
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                !fn_ir.contains("@__lyra_pf_memeq("),
                "{name} must stay untouched:\n{fn_ir}"
            );
        }

        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type PtrFn = unsafe extern "C" fn(*const u8) -> i32;
            let good26 = *b"LYRA_VEC_TOKEN_0123456789!";
            let good16 = *b"REDUCE_16_SECRET";
            let good8 = *b"ABCDEFGH";

            let rf26 = plain_eng.get_function::<PtrFn>("vec_and_eq26").unwrap();
            let of26 = obf_eng.get_function::<PtrFn>("vec_and_eq26").unwrap();
            assert_eq!(of26.call(good26.as_ptr()), 1);
            assert_eq!(of26.call(good26.as_ptr()), rf26.call(good26.as_ptr()));
            for pos in [0usize, 15, 16, 23, 24, 25] {
                let mut bad = good26;
                bad[pos] ^= 1;
                assert_eq!(of26.call(bad.as_ptr()), 0, "vec26 flip at {pos}");
            }

            let rf16 = plain_eng.get_function::<PtrFn>("vec_xor_reduce16").unwrap();
            let of16 = obf_eng.get_function::<PtrFn>("vec_xor_reduce16").unwrap();
            assert_eq!(of16.call(good16.as_ptr()), 1);
            assert_eq!(of16.call(good16.as_ptr()), rf16.call(good16.as_ptr()));
            for pos in [0usize, 7, 15] {
                let mut bad = good16;
                bad[pos] ^= 1;
                assert_eq!(of16.call(bad.as_ptr()), 0, "vec16 flip at {pos}");
            }

            let rf8 = plain_eng
                .get_function::<PtrFn>("scalar_i8_or_tree")
                .unwrap();
            let of8 = obf_eng.get_function::<PtrFn>("scalar_i8_or_tree").unwrap();
            assert_eq!(of8.call(good8.as_ptr()), 1);
            assert_eq!(of8.call(good8.as_ptr()), rf8.call(good8.as_ptr()));
            for pos in 0..8 {
                let mut bad = good8;
                bad[pos] ^= 1;
                assert_eq!(of8.call(bad.as_ptr()), 0, "i8 flip at {pos}");
            }
        }
    }

    #[test]
    fn entropy_tiering_prioritizes_magic_constants_over_structural_masks_and_powers_of_two() {
        // Ten structural masks/powers-of-two/byte-broadcasts appear BEFORE three
        // genuine high-entropy constants (0xa945b7d3, 0x9e3779b9, 0x6a09e667bb67ae85).
        // Within the 8-site/function budget, all three magic constants must win.
        let ir = r#"
            define i64 @mask_heavy(i32 noundef %x, i64 noundef %y) nounwind {
            entry:
                %m0 = and i32 %x, 2147483647
                %m1 = add i32 %m0, 65536
                %m2 = and i32 %m1, 16777215
                %m3 = xor i32 %m2, -65536
                %m4 = xor i32 %m3, -2147483648
                %m5 = add i32 %m4, 16843009
                %m6 = xor i32 %m5, 1431655765
                %m7 = and i32 %m6, 16711935
                %m8 = and i32 %m7, 65535
                %m9 = and i32 %m8, 16776960
                %k0 = xor i32 %m9, -1455048749
                %k1 = add i32 %k0, -1640531527
                %k1_64 = zext i32 %k1 to i64
                %k2 = xor i64 %y, 7640891576956012805
                %out = add i64 %k1_64, %k2
                ret i64 %out
            }
        "#;
        let context = Context::create();
        let mut m = parse(&context, ir);
        util::set_native_test_target(&m);
        let plain_mod = m.clone();

        let counts = run(&context, &mut m, 7);
        assert_eq!(counts.transformed, FUNCTION_LIMIT);
        m.verify().unwrap();
        let after = m.print_to_string().to_string();
        for secret in ["-1455048749", "-1640531527", "7640891576956012805"] {
            assert!(
                !after.contains(secret),
                "genuine high-entropy constant {secret} must not be starved by structural masks:\n{after}"
            );
        }

        let plain_eng = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let obf_eng = m
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type F = unsafe extern "C" fn(u32, u64) -> u64;
            let rf = plain_eng.get_function::<F>("mask_heavy").unwrap();
            let of = obf_eng.get_function::<F>("mask_heavy").unwrap();
            for (x, y) in [
                (0u32, 0u64),
                (1, 2),
                (0xdead_beef, 0x0123_4567_89ab_cdef),
                (u32::MAX, u64::MAX),
            ] {
                assert_eq!(of.call(x, y), rf.call(x, y));
            }
        }
    }

    #[test]
    fn eh_itanium_and_windows_msvc_support_constant_blind_fp_and_point_functions() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};

        util::init_llvm_test_targets();

        // 1. Itanium EH (`landingpad`): memeq + icmp + integer blind + fp blind all work & JIT.
        let itanium_ir = r#"
            @secret16 = private unnamed_addr constant [16 x i8] c"EH_ITA_TOK_98765", align 1
            declare i32 @__gxx_personality_v0(...)
            declare i32 @memcmp(ptr, ptr, i64)
            define internal i32 @no_throw_helper(i32 %x) nounwind {
                %r = xor i32 %x, 11
                ret i32 %r
            }
            define i32 @ita_eh_check(ptr %buf, i32 noundef %x, float noundef %f) personality ptr @__gxx_personality_v0 {
            entry:
                %v = invoke i32 @no_throw_helper(i32 %x) to label %cont unwind label %lpad
            cont:
                %mc = call i32 @memcmp(ptr %buf, ptr @secret16, i64 16)
                %eq_tok = icmp eq i32 %mc, 0
                %mix = xor i32 %v, -1455048749
                %eq_magic = icmp eq i32 %mix, 1513922161
                %fp = fadd float %f, 0x400921FB60000000
                %fp_i = fptosi float %fp to i32
                %b0 = zext i1 %eq_tok to i32
                %b1 = zext i1 %eq_magic to i32
                %s0 = shl i32 %b0, 8
                %s1 = shl i32 %b1, 4
                %s2 = or i32 %s0, %s1
                %res = add i32 %s2, %fp_i
                ret i32 %res
            lpad:
                %ex = landingpad { ptr, i32 } cleanup
                resume { ptr, i32 } %ex
            }
        "#;
        let context = Context::create();
        let plain_ita = parse(&context, itanium_ir);
        util::set_native_test_target(&plain_ita);
        let plain_eng = plain_ita
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf_ita = parse(&context, itanium_ir);
        util::set_native_test_target(&obf_ita);
        let pre = apply_memeq(&mut obf_ita).unwrap();
        assert_eq!(pre.sites_transformed, 1);
        apply_with_options_and_pre_memeq(&context, &mut obf_ita, true, true, pre).unwrap();
        obf_ita.verify().unwrap();
        let ita_ir = obf_ita
            .get_function("ita_eh_check")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(ita_ir.contains("@__lyra_pf_memeq("), "{ita_ir}");
        assert!(ita_ir.contains("@__lyra_pf_check("), "{ita_ir}");
        assert!(ita_ir.contains("blind.opaque"), "{ita_ir}");
        assert!(ita_ir.contains("blind.fp.opaque"), "{ita_ir}");
        assert!(!ita_ir.contains("-1455048749"), "{ita_ir}");
        assert!(!ita_ir.contains("1513922161"), "{ita_ir}");

        let obf_eng = obf_ita
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type F = unsafe extern "C" fn(*const u8, u32, f32) -> i32;
            let rf = plain_eng.get_function::<F>("ita_eh_check").unwrap();
            let of = obf_eng.get_function::<F>("ita_eh_check").unwrap();
            let good = *b"EH_ITA_TOK_98765";
            let bad = *b"EH_ITA_TOK_98764";
            let target_x = (1513922161u32 ^ 0xa945b7d3u32) ^ 11u32;
            for (buf, x, f) in [
                (good.as_ptr(), target_x, 1.5f32),
                (bad.as_ptr(), target_x, 1.5f32),
                (good.as_ptr(), 42u32, -2.25f32),
            ] {
                assert_eq!(of.call(buf, x, f), rf.call(buf, x, f));
            }
        }

        // 2. Windows MSVC SEH (`__CxxFrameHandler3`, `catchswitch`/`catchpad`):
        // entry-color blocks transform and lower cleanly to COFF x86-64; funclet
        // catchpad block stays untouched (no un-bundled calls inside funclet).
        let msvc_ir = r#"
            target triple = "x86_64-pc-windows-msvc"
            target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
            @win_secret16 = private unnamed_addr constant [16 x i8] c"EH_WIN_TOK_54321", align 1
            declare i32 @__CxxFrameHandler3(...)
            declare i32 @memcmp(ptr, ptr, i64)
            declare i32 @may_throw(i32)
            define i32 @win_eh_check(ptr %buf, i32 noundef %x, float noundef %f) personality ptr @__CxxFrameHandler3 {
            entry:
                %v = invoke i32 @may_throw(i32 %x) to label %cont unwind label %catch.dispatch
            cont:
                %mc = call i32 @memcmp(ptr %buf, ptr @win_secret16, i64 16)
                %eq_tok = icmp eq i32 %mc, 0
                %mix = xor i32 %v, -1455048749
                %eq_magic = icmp eq i32 %mix, 1513922161
                %fp = fadd float %f, 0x4005BF0A80000000
                %fp_i = fptosi float %fp to i32
                %b0 = zext i1 %eq_tok to i32
                %b1 = zext i1 %eq_magic to i32
                %r = add i32 %b0, %b1
                %r2 = add i32 %r, %fp_i
                br label %exit
            catch.dispatch:
                %cs = catchswitch within none [label %catch] unwind to caller
            catch:
                %cp = catchpad within %cs [ptr null, i32 64, ptr null]
                %c_mix = xor i32 %x, -559038737
                %c_eq = icmp eq i32 %c_mix, -889275714
                %c_res = zext i1 %c_eq to i32
                catchret from %cp to label %exit
            exit:
                %ans = phi i32 [ %r2, %cont ], [ %c_res, %catch ]
                ret i32 %ans
            }
        "#;
        let mut win_mod = parse(&context, msvc_ir);
        let pre_w = apply_memeq(&mut win_mod).unwrap();
        assert_eq!(pre_w.sites_transformed, 1);
        apply_with_options_and_pre_memeq(&context, &mut win_mod, true, true, pre_w).unwrap();
        win_mod.verify().unwrap();
        let win_ir = win_mod
            .get_function("win_eh_check")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(win_ir.contains("@__lyra_pf_memeq("), "{win_ir}");
        assert!(win_ir.contains("@__lyra_pf_check("), "{win_ir}");
        assert!(win_ir.contains("blind.opaque"), "{win_ir}");
        assert!(win_ir.contains("blind.fp.opaque"), "{win_ir}");
        assert!(!win_ir.contains("-1455048749"), "{win_ir}");
        assert!(!win_ir.contains("1513922161"), "{win_ir}");
        // Catchpad funclet constants must remain untouched (no un-bundled calls in funclet).
        assert!(win_ir.contains("-559038737"), "{win_ir}");
        assert!(win_ir.contains("-889275714"), "{win_ir}");

        let triple = TargetTriple::create("x86_64-pc-windows-msvc");
        let target = Target::from_triple(&triple).unwrap();
        let tm = target
            .create_target_machine(
                &triple,
                "generic",
                "",
                OptimizationLevel::Aggressive,
                RelocMode::Default,
                CodeModel::Default,
            )
            .unwrap();
        let obj = tm
            .write_to_memory_buffer(&win_mod, FileType::Object)
            .expect("Windows MSVC EH module must lower to COFF x86-64 object");
        assert!(obj.as_slice().len() > 64);
    }

    #[test]
    fn module_wide_selection_prevents_early_boilerplate_from_starving_late_functions() {
        let context = Context::create();
        let mut ir = String::new();
        // 24 early functions with 8 small/synthetic constants each (192 > MODULE_LIMIT=128).
        for f in 0..24 {
            ir.push_str(&format!("define i32 @early_{f}(i32 %x) {{\n"));
            let mut prev = "%x".to_string();
            for n in 0..8 {
                let next = format!("%v{n}");
                let lit = 10 + n;
                ir.push_str(&format!("  {next} = xor i32 {prev}, {lit}\n"));
                prev = next;
            }
            ir.push_str(&format!("  ret i32 {prev}\n}}\n"));
        }
        // Late user function with a genuine high-entropy constant (Tier 3).
        ir.push_str(
            "define i32 @late_secret(i32 %x) {\n\
             %a = xor i32 %x, -1455048749\n\
             %b = add i32 %a, 1513922161\n\
             ret i32 %b\n\
             }\n",
        );
        // Late witness function with only small constants (Tier 0), like lyra_dylib_witness.
        ir.push_str(
            "define i32 @late_witness(i32 %x) {\n\
             %a = add i32 %x, 17\n\
             %b = xor i32 %a, 90\n\
             ret i32 %b\n\
             }\n",
        );
        let mut module = parse(&context, &ir);
        util::set_native_test_target(&module);
        let counts = run(&context, &mut module, 42);
        assert_eq!(counts.transformed, MODULE_LIMIT);
        let marker = context.get_kind_id(MARKER);
        // Both late Tier-3 constants must be blinded.
        let late_secret = module.get_function("late_secret").unwrap();
        assert_eq!(retained(late_secret, marker), 2);
        let secret_ir = late_secret.print_to_string().to_string();
        assert!(!secret_ir.contains("-1455048749"), "{secret_ir}");
        assert!(!secret_ir.contains("1513922161"), "{secret_ir}");
        // Late Tier-0 witness must also receive fair round-robin budget (not starved to 0).
        let late_witness = module.get_function("late_witness").unwrap();
        assert_eq!(retained(late_witness, marker), 2);
        // Budget accounting must remain exact: transformed + skips == eligible.
        let skipped_total: usize = counts.skip_reasons.values().sum();
        assert_eq!(counts.transformed + skipped_total, counts.eligible);
    }

    #[test]
    fn tier53_chained_memeq_handles_57_to_128_bytes_and_msvc_wrapped_memcmp() {
        use inkwell::targets::{CodeModel, FileType, RelocMode, Target, TargetTriple};
        let sec57 = *b"0123456789abcdef_LYRA_CHAINED_57_BYTE_TWO_CHUNK_TOKEN_57!";
        let sec80 =
            *b"LYRA_80_BYTE_SECRET_TOKEN_PART_ALPHA_0123456789abcdef_PART_BETA_9876543210fedcba";
        let sec128 = *b"LYRA_128_BYTE_THREE_CHUNK_SECRET_A_0123456789abcdef_B_fedcba9876543210_C_112233445566778899aabbccddeeff00_TAIL_END_TOKEN_128_XYZ";
        let ir = r#"
@sec57 = private unnamed_addr constant [57 x i8] c"0123456789abcdef_LYRA_CHAINED_57_BYTE_TWO_CHUNK_TOKEN_57!"
@sec80 = private unnamed_addr constant [80 x i8] c"LYRA_80_BYTE_SECRET_TOKEN_PART_ALPHA_0123456789abcdef_PART_BETA_9876543210fedcba"
@sec128 = private unnamed_addr constant [128 x i8] c"LYRA_128_BYTE_THREE_CHUNK_SECRET_A_0123456789abcdef_B_fedcba9876543210_C_112233445566778899aabbccddeeff00_TAIL_END_TOKEN_128_XYZ"
@sec129 = private unnamed_addr constant [129 x i8] c"0123456789abcdef_0123456789abcdef_0123456789abcdef_0123456789abcdef_0123456789abcdef_0123456789abcdef_LYRA_OVER_128_BYTE_SKIP_129"

declare i32 @memcmp(ptr, ptr, i64)

define i32 @check_chained(ptr %a, ptr %b, ptr %c, ptr %d) {
entry:
  %c1 = call i32 @memcmp(ptr %a, ptr @sec57, i64 57)
  %f1 = freeze i32 %c1
  %s1 = sext i32 %f1 to i64
  %eq1 = icmp eq i64 %s1, 0
  %c2 = call i32 @memcmp(ptr @sec80, ptr %b, i64 80)
  %ne2 = icmp ne i32 %c2, 0
  %c3 = call i32 @memcmp(ptr %c, ptr @sec128, i64 128)
  %eq3 = icmp eq i32 %c3, 0
  %c4 = call i32 @memcmp(ptr %d, ptr @sec129, i64 129)
  %eq4 = icmp eq i32 %c4, 0
  %r1 = select i1 %eq1, i32 1, i32 0
  %r2 = select i1 %ne2, i32 0, i32 2
  %r3 = select i1 %eq3, i32 4, i32 0
  %r4 = select i1 %eq4, i32 8, i32 0
  %m1 = or i32 %r1, %r2
  %m2 = or i32 %r3, %r4
  %out = or i32 %m1, %m2
  ret i32 %out
}
"#;
        let context = Context::create();
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_memeq(&mut obf, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(stats.functions_transformed, 1);
        assert_eq!(stats.sites_transformed, 3);
        obf.verify().unwrap();

        let text = obf.print_to_string().to_string();
        assert!(!text.contains("LYRA_CHAINED_57_BYTE"), "{text}");
        assert!(!text.contains("LYRA_80_BYTE_SECRET"), "{text}");
        assert!(!text.contains("LYRA_128_BYTE_THREE_CHUNK"), "{text}");
        // 129-byte oversize stays intact.
        assert!(text.contains("LYRA_OVER_128_BYTE_SKIP_129"), "{text}");
        // Multi-chunk parameter globals (.c0/.c1/.c2) emitted.
        assert!(text.contains(".c0") && text.contains(".c1") && text.contains(".c2"));

        let engine = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let mut sec129 = [0u8; 129];
        sec129.copy_from_slice(b"0123456789abcdef_0123456789abcdef_0123456789abcdef_0123456789abcdef_0123456789abcdef_0123456789abcdef_LYRA_OVER_128_BYTE_SKIP_129");
        unsafe {
            type CheckFn = unsafe extern "C" fn(*const u8, *const u8, *const u8, *const u8) -> i32;
            let f = engine.get_function::<CheckFn>("check_chained").unwrap();
            assert_eq!(
                f.call(
                    sec57.as_ptr(),
                    sec80.as_ptr(),
                    sec128.as_ptr(),
                    sec129.as_ptr()
                ),
                15
            );
            // Flip first, mid-boundary, and last byte of each chained token.
            for idx in [0usize, 27, 28, 56] {
                let mut bad57 = sec57;
                bad57[idx] ^= 0x01;
                assert_eq!(
                    f.call(
                        bad57.as_ptr(),
                        sec80.as_ptr(),
                        sec128.as_ptr(),
                        sec129.as_ptr()
                    ),
                    14,
                    "sec57 flip at {idx}"
                );
            }
            for idx in [0usize, 39, 40, 79] {
                let mut bad80 = sec80;
                bad80[idx] ^= 0x80;
                assert_eq!(
                    f.call(
                        sec57.as_ptr(),
                        bad80.as_ptr(),
                        sec128.as_ptr(),
                        sec129.as_ptr()
                    ),
                    13,
                    "sec80 flip at {idx}"
                );
            }
            for idx in [0usize, 41, 42, 84, 85, 127] {
                let mut bad128 = sec128;
                bad128[idx] ^= 0x40;
                assert_eq!(
                    f.call(
                        sec57.as_ptr(),
                        sec80.as_ptr(),
                        bad128.as_ptr(),
                        sec129.as_ptr()
                    ),
                    11,
                    "sec128 flip at {idx}"
                );
            }
        }

        // Cross-target COFF x86-64 lowering check.
        util::init_llvm_test_targets();
        let mut coff_mod = parse(&context, ir);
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
        coff_mod.set_triple(&triple);
        coff_mod.set_data_layout(&tm.get_target_data().get_data_layout());
        let stats = transform_memeq(&mut coff_mod, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(stats.sites_transformed, 3);
        coff_mod.verify().unwrap();
        assert!(
            tm.write_to_memory_buffer(&coff_mod, FileType::Object)
                .unwrap()
                .as_slice()
                .len()
                > 64
        );
    }

    #[test]
    fn tier53_user_secrets_outrank_flatten_and_indbr_synthetic_constants() {
        let context = Context::create();
        let mut ir =
            String::from("define i32 @flattened_gate(i32 %x, i1 %c, ptr %slot) {\nentry:\n");
        // 12 synthetic high-entropy flattening/indirect-branch constants exceeding
        // the 8-site/function cap, followed by a real high-entropy user secret.
        let mut prev = "%x".to_owned();
        for idx in 0..6u32 {
            let k = 0x51a9_2731u32.wrapping_add(idx.wrapping_mul(0x1357_2469));
            let name = format!("%f{idx}");
            ir.push_str(&format!(
                "  {name} = xor i32 {prev}, {}, !lyra.flatten !0\n",
                k as i32
            ));
            prev = name;
        }
        for idx in 0..6u32 {
            let k = 0x9b3e_4c71u32.wrapping_add(idx.wrapping_mul(0x2468_1357));
            let name = format!("%i{idx}");
            ir.push_str(&format!(
                "  {name} = select i1 %c, i32 {prev}, i32 {}, !lyra.ib.index !0\n",
                k as i32
            ));
            prev = name;
        }
        // User secret stored at the end of the function (matching flattened return spill).
        ir.push_str("  store i32 -380935211, ptr %slot, align 4\n");
        ir.push_str(&format!("  ret i32 {prev}\n}}\n!0 = !{{}}\n"));

        let mut module = parse(&context, &ir);
        util::set_native_test_target(&module);
        let mut rng = StdRng::seed_from_u64(42);
        let transformed = transform(&context, &mut module, &mut rng, None).unwrap();
        assert_eq!(transformed, FUNCTION_LIMIT);
        let printed = module.print_to_string().to_string();
        assert!(
            !printed.contains("store i32 -380935211"),
            "user secret store must be blinded ahead of synthetic flatten/indbr constants:\n{printed}"
        );
        module.verify().unwrap();
    }

    #[test]
    fn tier56_adaptive_tier3_function_headroom_and_bounds() {
        let context = Context::create();
        let marker = context.get_kind_id(MARKER);

        // Case A: 12 genuine Tier-3 high-entropy constants + 6 small Tier-0 constants.
        // All 12 Tier-3 literals must be blinded (within TIER3_FUNCTION_LIMIT=16),
        // zero Tier-0 literals expanded, exact JIT parity, and strict idempotence.
        let mut ir_a = String::from("define i32 @twelve_magic(i32 %x) {\nentry:\n");
        let mut prev = "%x".to_owned();
        let mut magics = Vec::new();
        for i in 0..12u32 {
            let c = 0x3b71_9c5du32.wrapping_add(i.wrapping_mul(0x1f3d_5b79));
            assert_eq!(literal_priority(32, u64::from(c), false).0, 3);
            magics.push(c as i32);
            let n = format!("%m{i}");
            ir_a.push_str(&format!("  {n} = xor i32 {prev}, {}\n", c as i32));
            prev = n;
        }
        for i in 0..6u32 {
            let n = format!("%s{i}");
            ir_a.push_str(&format!("  {n} = add i32 {prev}, {}\n", i + 1));
            prev = n;
        }
        ir_a.push_str(&format!("  ret i32 {prev}\n}}\n"));

        let plain_a = parse(&context, &ir_a);
        util::set_native_test_target(&plain_a);
        let plain_eng = plain_a
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut mod_a = parse(&context, &ir_a);
        util::set_native_test_target(&mod_a);
        let mut counts_a = Counts::default();
        let n_a = transform(
            &context,
            &mut mod_a,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts_a),
        )
        .unwrap();
        assert_eq!(n_a, 12);
        assert_eq!(counts_a.transformed, 12);
        assert_eq!(counts_a.skip_reasons.get("function_budget"), Some(&6));
        assert_eq!(
            retained(mod_a.get_function("twelve_magic").unwrap(), marker),
            12
        );
        let printed_a = mod_a.print_to_string().to_string();
        for m in &magics {
            assert!(
                !printed_a.contains(&format!(", {m}\n")),
                "Tier-3 literal {m} must be blinded:\n{printed_a}"
            );
        }
        // Re-application must be strictly idempotent (must not blind the 6 Tier-0 literals).
        let mut counts_a2 = Counts::default();
        let n_a2 = transform(
            &context,
            &mut mod_a,
            &mut StdRng::seed_from_u64(99),
            Some(&mut counts_a2),
        )
        .unwrap();
        assert_eq!(n_a2, 0);
        assert_eq!(counts_a2.skip_reasons.get("function_budget"), Some(&6));
        let obf_eng = mod_a
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type F = unsafe extern "C" fn(u32) -> u32;
            let r = plain_eng.get_function::<F>("twelve_magic").unwrap();
            let o = obf_eng.get_function::<F>("twelve_magic").unwrap();
            for x in [0u32, 1, 0x1234_5678, 0xdead_beef, u32::MAX] {
                assert_eq!(o.call(x), r.call(x));
            }
        }

        // Case B: 20 Tier-0/1/2 constants (no Tier-3) still cap strictly at FUNCTION_LIMIT (8).
        let mut ir_b = String::from("define i32 @structural_only(i32 %x) {\nentry:\n");
        let mut prev = "%x".to_owned();
        for i in 0..20u32 {
            let c = if i < 10 {
                1u32 << (i + 12) // Tier 2 power-of-two structural mask
            } else {
                i + 1 // Tier 0 small literal
            };
            assert!(literal_priority(32, u64::from(c), false).0 < 3);
            let n = format!("%v{i}");
            ir_b.push_str(&format!("  {n} = xor i32 {prev}, {}\n", c as i32));
            prev = n;
        }
        ir_b.push_str(&format!("  ret i32 {prev}\n}}\n"));
        let mut mod_b = parse(&context, &ir_b);
        util::set_native_test_target(&mod_b);
        let mut counts_b = Counts::default();
        let n_b = transform(
            &context,
            &mut mod_b,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts_b),
        )
        .unwrap();
        assert_eq!(n_b, FUNCTION_LIMIT);
        assert_eq!(counts_b.skip_reasons.get("function_budget"), Some(&12));

        // Case C: 28 genuine Tier-3 constants cap strictly at TIER3_FUNCTION_LIMIT (24).
        let mut ir_c = String::from("define i32 @twenty_eight_magic(i32 %x) {\nentry:\n");
        let mut prev = "%x".to_owned();
        for i in 0..28u32 {
            let c = 0x51a9_2731u32.wrapping_add(i.wrapping_mul(0x1357_246b));
            assert_eq!(literal_priority(32, u64::from(c), false).0, 3);
            let n = format!("%m{i}");
            ir_c.push_str(&format!("  {n} = xor i32 {prev}, {}\n", c as i32));
            prev = n;
        }
        ir_c.push_str(&format!("  ret i32 {prev}\n}}\n"));
        let mut mod_c = parse(&context, &ir_c);
        util::set_native_test_target(&mod_c);
        let mut counts_c = Counts::default();
        let n_c = transform(
            &context,
            &mut mod_c,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts_c),
        )
        .unwrap();
        assert_eq!(n_c, TIER3_FUNCTION_LIMIT);
        assert_eq!(counts_c.skip_reasons.get("function_budget"), Some(&4));
        assert_eq!(
            transform(&context, &mut mod_c, &mut StdRng::seed_from_u64(43), None).unwrap(),
            0
        );

        // Case D: 8 functions x 20 Tier-3 constants (160 total) strictly obey MODULE_LIMIT (128)
        // with fair round-robin distribution (no function starved).
        let mut ir_d = String::new();
        for f in 0..8u32 {
            ir_d.push_str(&format!("define i32 @fn_{f}(i32 %x) {{\nentry:\n"));
            let mut prev = "%x".to_owned();
            for i in 0..20u32 {
                let c = 0x2468_ace1u32
                    .wrapping_add(f.wrapping_mul(0x0103_0507))
                    .wrapping_add(i.wrapping_mul(0x1123_3547));
                assert_eq!(literal_priority(32, u64::from(c), false).0, 3);
                let n = format!("%v{i}");
                ir_d.push_str(&format!("  {n} = xor i32 {prev}, {}\n", c as i32));
                prev = n;
            }
            ir_d.push_str(&format!("  ret i32 {prev}\n}}\n"));
        }
        let mut mod_d = parse(&context, &ir_d);
        util::set_native_test_target(&mod_d);
        let mut counts_d = Counts::default();
        let n_d = transform(
            &context,
            &mut mod_d,
            &mut StdRng::seed_from_u64(42),
            Some(&mut counts_d),
        )
        .unwrap();
        assert_eq!(n_d, MODULE_LIMIT);
        assert_eq!(counts_d.skip_reasons.get("module_budget"), Some(&32));
        for f in 0..8u32 {
            let func = mod_d.get_function(&format!("fn_{f}")).unwrap();
            let got = retained(func, marker);
            assert!(
                got == 16,
                "fn_{f} should get fair round-robin share of MODULE_LIMIT, got {got}"
            );
        }

        // Case E: Synthetic indirect-branch/switch/call markers (`lyra.ib.index`,
        // `lyra.ib.switch.index`, `lyra.ic.index`) are tier-1 synthetic and must
        // not crowd out genuine Tier-3 user constants even beyond FUNCTION_LIMIT.
        let mut ir_e =
            String::from("define i32 @ib_ic_synthetic_priority(i32 %x, ptr %slot) {\nentry:\n");
        let mut prev = "%x".to_owned();
        for i in 0..10u32 {
            let k = 0x41a9_2731u32.wrapping_add(i.wrapping_mul(0x1357_2469));
            let n = format!("%syn{i}");
            let md = match i % 3 {
                0 => "!lyra.ib.index !0",
                1 => "!lyra.ib.switch.index !0",
                _ => "!lyra.ic.index !0",
            };
            ir_e.push_str(&format!("  {n} = xor i32 {prev}, {}, {md}\n", k as i32));
            prev = n;
        }
        ir_e.push_str("  store i32 -933333839, ptr %slot, align 4\n");
        ir_e.push_str(&format!("  ret i32 {prev}\n}}\n!0 = !{{}}\n"));
        let mut mod_e = parse(&context, &ir_e);
        util::set_native_test_target(&mod_e);
        let n_e = transform(&context, &mut mod_e, &mut StdRng::seed_from_u64(42), None).unwrap();
        assert_eq!(n_e, FUNCTION_LIMIT);
        let printed_e = mod_e.print_to_string().to_string();
        assert!(
            !printed_e.contains("store i32 -933333839"),
            "genuine user secret must outrank lyra.ib/ib.switch/ic synthetic masks:\n{printed_e}"
        );
    }

    #[test]
    fn tier57_fast_quadratic_tfunction_dyneq_phi_array_promotion_and_budgets() {
        let ir = r#"
            @tbl = internal constant [4 x i64] [i64 111, i64 222, i64 333, i64 444], align 8

            define i32 @fast_quad_raw(i64 %x, i64 %y) nounwind {
            entry:
                %eq = icmp eq i64 %x, %y
                %out = zext i1 %eq to i32
                ret i32 %out
            }

            define i32 @phi_mixed_dyneq(i64 %seed, i32 %n, i64 %expected) nounwind {
            entry:
                br label %loop
            loop:
                %i = phi i32 [ 0, %entry ], [ %inext, %loop ]
                %acc = phi i64 [ %seed, %entry ], [ %next, %loop ]
                %x0 = xor i64 %acc, 11400714819323198485
                %next = mul i64 %x0, -49064778989728563
                %inext = add i32 %i, 1
                %done = icmp eq i32 %inext, %n
                br i1 %done, label %exit, label %loop
            exit:
                %eq = icmp eq i64 %next, %expected
                %out = zext i1 %eq to i32
                ret i32 %out
            }

            define i32 @array_encode_dyneq(i32 %idx, i64 %expected) nounwind {
            entry:
                %m = and i32 %idx, 3
                %p = getelementptr inbounds [4 x i64], ptr @tbl, i32 0, i32 %m
                %v = load i64, ptr %p, align 8, !lyra.array_encode !0
                %eq = icmp eq i64 %v, %expected
                %out = zext i1 %eq to i32
                ret i32 %out
            }

            !0 = !{}
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        util::set_native_test_target(&plain);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let st = transform_icmp(&mut obf, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(st.dyn_eq_sites_transformed, 3);
        assert!(obf.verify().is_ok());

        let raw_ir = obf
            .get_function("fast_quad_raw")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !raw_ir.contains("@__lyra_pf_dyneq")
                && raw_ir.contains("pf.deq.qsum")
                && raw_ir.contains("pf.deq.tf1")
                && raw_ir.contains("pf.deq.tf2")
                && raw_ir.contains("pf.deq.feq"),
            "fast dynamic eq must use 2-share quadratic polynomial + 2-round Klimov-Shamir T-function:\n{raw_ir}"
        );
        for promoted in ["phi_mixed_dyneq", "array_encode_dyneq"] {
            let fn_ir = obf
                .get_function(promoted)
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                fn_ir.contains("@__lyra_pf_dyneq_spn("),
                "{promoted} must promote through broadened mixing analysis to @__lyra_pf_dyneq_spn:\n{fn_ir}"
            );
        }

        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type RawFn = unsafe extern "C" fn(u64, u64) -> i32;
            type PhiFn = unsafe extern "C" fn(u64, i32, u64) -> i32;
            type ArrFn = unsafe extern "C" fn(i32, u64) -> i32;
            let r_raw = plain_eng.get_function::<RawFn>("fast_quad_raw").unwrap();
            let o_raw = obf_eng.get_function::<RawFn>("fast_quad_raw").unwrap();
            for &v in &[
                0u64,
                1,
                2,
                u64::MAX - 1,
                u64::MAX,
                1u64 << 63,
                0x9e37_79b9_7f4a_7c15,
            ] {
                assert_eq!(o_raw.call(v, v), r_raw.call(v, v));
                assert_eq!(o_raw.call(v, v), 1);
                for bit in [0u32, 1, 15, 31, 32, 62, 63] {
                    assert_eq!(o_raw.call(v, v ^ (1u64 << bit)), 0);
                }
            }
            let r_phi = plain_eng.get_function::<PhiFn>("phi_mixed_dyneq").unwrap();
            let o_phi = obf_eng.get_function::<PhiFn>("phi_mixed_dyneq").unwrap();
            for &(seed, n) in &[(0u64, 1i32), (0x1234_5678_9abc_def0, 4), (u64::MAX, 3)] {
                let mut acc = seed;
                for _ in 0..n {
                    acc = (acc ^ 11400714819323198485u64)
                        .wrapping_mul((-49064778989728563i64) as u64);
                }
                assert_eq!(o_phi.call(seed, n, acc), r_phi.call(seed, n, acc));
                assert_eq!(o_phi.call(seed, n, acc), 1);
                assert_eq!(o_phi.call(seed, n, acc ^ 1), 0);
                assert_eq!(o_phi.call(seed, n, acc ^ (1u64 << 63)), 0);
            }
            let r_arr = plain_eng
                .get_function::<ArrFn>("array_encode_dyneq")
                .unwrap();
            let o_arr = obf_eng.get_function::<ArrFn>("array_encode_dyneq").unwrap();
            for (idx, exp) in [(0, 111u64), (1, 222), (2, 333), (3, 444)] {
                assert_eq!(o_arr.call(idx, exp), r_arr.call(idx, exp));
                assert_eq!(o_arr.call(idx, exp), 1);
                assert_eq!(o_arr.call(idx, exp ^ 1), 0);
            }
        }

        // Verify per-function cap (6) and per-module cap (16) + idempotency.
        let mut budget_ir = String::new();
        for f in 0..4u32 {
            budget_ir.push_str(&format!(
                "define i32 @bud_{f}(i64 %a, i64 %b) nounwind {{\nentry:\n"
            ));
            let mut acc = "0".to_owned();
            for i in 0..7u32 {
                let xi = format!("%x{i}");
                let yi = format!("%y{i}");
                let ci = format!("%c{i}");
                let zi = format!("%z{i}");
                let ai = format!("%s{i}");
                budget_ir.push_str(&format!(
                    "  {xi} = add i64 %a, {}\n  {yi} = add i64 %b, {}\n  {ci} = icmp eq i64 {xi}, {yi}\n  {zi} = zext i1 {ci} to i32\n  {ai} = add i32 {acc}, {zi}\n",
                    i + 1,
                    i + 10
                ));
                acc = ai;
            }
            budget_ir.push_str(&format!("  ret i32 {acc}\n}}\n"));
        }
        let mut bud_mod = parse(&context, &budget_ir);
        util::set_native_test_target(&bud_mod);
        let st_bud = transform_icmp(&mut bud_mod, &mut StdRng::seed_from_u64(7)).unwrap();
        assert_eq!(st_bud.dyn_eq_sites_transformed, 16);
        // First function hits per-function limit 6, leaving 1 untouched `icmp eq i64`.
        let fn0 = bud_mod
            .get_function("bud_0")
            .unwrap()
            .print_to_string()
            .to_string();
        assert_eq!(fn0.matches("icmp eq i64").count(), 1, "{fn0}");
        assert!(bud_mod.verify().is_ok());
    }

    #[test]
    fn tier61_transitive_hot_loop_callees_skip_rsa_while_bounded_and_forced_vm_keep_it() {
        let ir = r#"
            @tag_hot = private unnamed_addr constant [8 x i8] c"HOT_MODE", align 1
            @tag_bounded = private unnamed_addr constant [8 x i8] c"BND_MODE", align 1
            @tag_forced = private unnamed_addr constant [8 x i8] c"FRC_MODE", align 1
            declare i32 @bcmp(ptr, ptr, i64)

            define internal i32 @hot_leaf(ptr %p, i64 %x, i64 %y) noinline {
            entry:
              %mc = call i32 @bcmp(ptr %p, ptr @tag_hot, i64 8)
              %meq = icmp eq i32 %mc, 0
              %ceq = icmp eq i64 %x, 3735928559
              %mix = mul i64 %x, 6364136223846793005
              %deq = icmp eq i64 %mix, %y
              %a = zext i1 %meq to i32
              %b = zext i1 %ceq to i32
              %c = zext i1 %deq to i32
              %s1 = add i32 %a, %b
              %s2 = add i32 %s1, %c
              ret i32 %s2
            }

            define internal i32 @hot_mid(ptr %p, i64 %x, i64 %y) noinline {
            entry:
              %r = call i32 @hot_leaf(ptr %p, i64 %x, i64 %y)
              ret i32 %r
            }

            define internal i32 @forced_vm_leaf(ptr %p, i64 %x) noinline "lyra.vm.force" {
            entry:
              %mc = call i32 @bcmp(ptr %p, ptr @tag_forced, i64 8)
              %meq = icmp eq i32 %mc, 0
              %ceq = icmp eq i64 %x, 3405691582
              %a = zext i1 %meq to i32
              %b = zext i1 %ceq to i32
              %s = add i32 %a, %b
              ret i32 %s
            }

            define i32 @hot_driver(ptr %p, i64 %n, i64 %x, i64 %y) {
            entry:
              %zero = icmp eq i64 %n, 0
              br i1 %zero, label %exit, label %loop
            loop:
              %i = phi i64 [ 0, %entry ], [ %next, %loop ]
              %acc = phi i32 [ 0, %entry ], [ %acc2, %loop ]
              %r1 = call i32 @hot_mid(ptr %p, i64 %x, i64 %y)
              %r2 = call i32 @forced_vm_leaf(ptr %p, i64 %x)
              %acc1 = add i32 %acc, %r1
              %acc2 = add i32 %acc1, %r2
              %next = add i64 %i, 1
              %done = icmp eq i64 %next, %n
              br i1 %done, label %exit, label %loop
            exit:
              %res = phi i32 [ 0, %entry ], [ %acc2, %loop ]
              ret i32 %res
            }

            define internal i32 @bounded_leaf(ptr %p, i64 %x) noinline {
            entry:
              %mc = call i32 @bcmp(ptr %p, ptr @tag_bounded, i64 8)
              %meq = icmp eq i32 %mc, 0
              %ceq = icmp eq i64 %x, 2882400018
              %a = zext i1 %meq to i32
              %b = zext i1 %ceq to i32
              %s = add i32 %a, %b
              ret i32 %s
            }

            define i32 @bounded_driver(ptr %p, i64 %x) {
            entry:
              br label %loop
            loop:
              %i = phi i32 [ 0, %entry ], [ %next, %loop ]
              %acc = phi i32 [ 0, %entry ], [ %acc1, %loop ]
              %r = call i32 @bounded_leaf(ptr %p, i64 %x)
              %acc1 = add i32 %acc, %r
              %next = add i32 %i, 1
              %done = icmp eq i32 %next, 4
              br i1 %done, label %exit, label %loop
            exit:
              ret i32 %acc1
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let mut rng = StdRng::seed_from_u64(42);
        transform_memeq(&mut module, &mut rng).unwrap();
        transform_icmp(&mut module, &mut rng).unwrap();
        module.verify().unwrap();

        let hot_ir = module
            .get_function("hot_leaf")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !hot_ir.contains("@__lyra_pf_memeq(")
                && !hot_ir.contains("@__lyra_pf_check(")
                && !hot_ir.contains("@__lyra_pf_dyneq")
                && !hot_ir.contains("pf.deq.feq"),
            "transitive hot-loop callee must skip RSA-512 and heavy dynamic-equality expansion:\n{hot_ir}"
        );

        for kept in ["bounded_leaf", "forced_vm_leaf"] {
            let fn_ir = module
                .get_function(kept)
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                fn_ir.contains("@__lyra_pf_memeq(") && fn_ir.contains("@__lyra_pf_check("),
                "{kept} must retain full RSA-512 point-function coverage:\n{fn_ir}"
            );
        }
    }

    #[test]
    fn phi_incoming_constants_blinded_with_opaque_zero_and_jit_parity() {
        let ir = r#"
define i32 @tiered_pricing(i32 %units) nounwind {
entry:
  %lt10 = icmp ult i32 %units, 10
  br i1 %lt10, label %low, label %check_mid

check_mid:
  %lt100 = icmp ult i32 %units, 100
  br i1 %lt100, label %mid, label %high

low:
  br label %join

mid:
  br label %join

high:
  br label %join

join:
  %price = phi i32 [ 1250, %low ], [ 1125, %mid ], [ 1000, %high ]
  %total = mul i32 %units, %price
  ret i32 %total
}

define i32 @switch_multi_edge_phi(i32 %k) nounwind {
entry:
  switch i32 %k, label %join [
    i32 1, label %join
    i32 2, label %join
    i32 3, label %alt
  ]

alt:
  br label %join

join:
  %v = phi i32 [ 9901, %entry ], [ 9901, %entry ], [ 9901, %entry ], [ 54321, %alt ]
  ret i32 %v
}
"#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let mut rng = StdRng::seed_from_u64(42);
        let mut counts = Counts::default();
        let transformed = transform(&context, &mut module, &mut rng, Some(&mut counts)).unwrap();
        module.verify().unwrap();

        let text = module.print_to_string().to_string();
        assert!(
            transformed >= 5,
            "expected all 3 pricing PHI constants + 2 switch PHI constants blinded (got {transformed}):\n{text}"
        );
        let marker = context.get_kind_id(MARKER);
        let retained_total: usize = module.get_functions().map(|f| retained(f, marker)).sum();
        assert_eq!(retained_total, transformed);
        assert!(
            text.contains("!lyra.constant_blind_zero"),
            "expected MBA opaque zero marker in blinded IR:\n{text}"
        );
        for raw in ["[ 1250,", "[ 1125,", "[ 1000,", "[ 9901,", "[ 54321,"] {
            assert!(
                !text.contains(raw),
                "raw PHI constant `{raw}` leaked unblinded:\n{text}"
            );
        }

        for level in [OptimizationLevel::None, OptimizationLevel::Aggressive] {
            let mut jit_mod = parse(&context, ir);
            util::set_native_test_target(&mut jit_mod);
            let mut jit_rng = StdRng::seed_from_u64(42);
            transform(&context, &mut jit_mod, &mut jit_rng, None).unwrap();
            let eng = jit_mod.create_jit_execution_engine(level).unwrap();
            unsafe {
                type FnTy = unsafe extern "C" fn(u32) -> u32;
                let price_fn = eng.get_function::<FnTy>("tiered_pricing").unwrap();
                for (u, expected) in [
                    (1, 1250),
                    (9, 11250),
                    (10, 11250),
                    (99, 111375),
                    (100, 100000),
                ] {
                    assert_eq!(
                        price_fn.call(u),
                        expected,
                        "tiered_pricing({u}) level={level:?}"
                    );
                }
                let sw_fn = eng.get_function::<FnTy>("switch_multi_edge_phi").unwrap();
                assert_eq!(sw_fn.call(0), 9901);
                assert_eq!(sw_fn.call(1), 9901);
                assert_eq!(sw_fn.call(2), 9901);
                assert_eq!(sw_fn.call(3), 54321);
            }
        }
    }

    #[test]
    fn synthetic_opaque_predicate_and_icmp_constants_do_not_evict_user_tier3_constants() {
        let mut ir = String::from(
            r#"
define i64 @user_secrets(i64 %x) nounwind {
entry:
  %a = xor i64 %x, 8746958176233354595
  %b = add i64 %a, 9901
  %c = mul i64 %b, 1250
  ret i64 %c
}
"#,
        );
        // Add 30 synthetic-only functions with coupled branches + llvm.assume hints
        // so opaque-predicates + dead assumes generate far more than MODULE_LIMIT (128).
        ir.push_str("declare void @llvm.assume(i1 noundef)\n");
        for i in 0..30 {
            ir.push_str(&format!(
                r#"
define i32 @branchy_{i}(i32 %x, i32 %y, i64 %cap) nounwind {{
entry:
  %assume_c = icmp ult i64 %cap, 88686269585142076
  call void @llvm.assume(i1 %assume_c)
  %c1 = icmp ult i32 %x, %y
  br i1 %c1, label %t1, label %f1
t1:
  %c2 = icmp eq i32 %x, 0
  br i1 %c2, label %t2, label %f1
t2:
  %r1 = add i32 %x, %y
  ret i32 %r1
f1:
  %r2 = xor i32 %x, %y
  ret i32 %r2
}}
"#
            ));
        }

        let context = Context::create();
        let mut module = parse(&context, &ir);
        util::set_native_test_target(&module);
        super::super::opaque_predicates::apply_with_options(&context, &mut module, true).unwrap();
        super::super::advanced_mba::apply(&context, &mut module).unwrap();
        let mut rng = StdRng::seed_from_u64(42);
        let transformed = transform(&context, &mut module, &mut rng, None).unwrap();
        module.verify().unwrap();
        let marker = context.get_kind_id(MARKER);
        let retained_total: usize = module.get_functions().map(|f| retained(f, marker)).sum();
        assert_eq!(retained_total, transformed);

        let user_ir = module
            .get_function("user_secrets")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !user_ir.contains("8746958176233354595")
                && !user_ir.contains("9901")
                && !user_ir.contains("1250"),
            "synthetic opaque-predicate/MBA/assume constants must not evict user Tier-3 constants:\n{user_ir}"
        );
        let b0_ir = module
            .get_function("branchy_0")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            b0_ir.contains("icmp ult i64 %cap, 88686269585142076"),
            "llvm.assume-only comparison constant must not be blinded:\n{b0_ir}"
        );
    }

    #[test]
    fn bulk_unrolled_loop_constants_do_not_starve_unique_tier3_constants() {
        let mut ir =
            String::from("define i64 @unrolled_plus_unique(i64 %x, i32 %u) nounwind {\nentry:\n");
        let mut prev = "%x".to_owned();
        for i in 0..26 {
            let next = format!("%h{i}");
            ir.push_str(&format!("  {next} = mul i64 {prev}, 1099511628211\n"));
            prev = next;
        }
        ir.push_str(&format!(
            "  %a = add i32 %u, 1250\n\
             %b = add i32 %a, 1125\n\
             %c = add i32 %b, 1000\n\
             %d = icmp ult i32 %c, 9901\n\
             %z = zext i1 %d to i64\n\
             %r = xor i64 {prev}, %z\n\
             ret i64 %r\n}}\n"
        ));
        let context = Context::create();
        let mut module = parse(&context, &ir);
        util::set_native_test_target(&module);
        let mut rng = StdRng::seed_from_u64(42);
        let transformed = transform(&context, &mut module, &mut rng, None).unwrap();
        module.verify().unwrap();
        assert_eq!(transformed, TIER3_FUNCTION_LIMIT);
        let text = module.print_to_string().to_string();
        for unique in ["1250", "1125", "1000", "9901"] {
            assert!(
                !text.contains(unique),
                "unique Tier-3 literal `{unique}` was starved by bulk repeated constant:\n{text}"
            );
        }
    }

    #[test]
    fn point_function_skips_bitmasks_and_tagged_niches_while_protecting_magic_constants() {
        let ir = r#"
            define i32 @classify_frame(i64 noundef %tag, i32 noundef %magic) noinline {
            entry:
              %is_niche = icmp eq i64 %tag, -9223372036854775805
              br i1 %is_niche, label %niche, label %check_mask
            niche:
              ret i32 1
            check_mask:
              %is_mask = icmp eq i64 %tag, 1095216660480
              br i1 %is_mask, label %mask, label %check_magic
            mask:
              ret i32 2
            check_magic:
              %is_magic = icmp eq i32 %magic, 322420958
              br i1 %is_magic, label %hit, label %miss
            hit:
              ret i32 99
            miss:
              ret i32 0
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let mut rng = StdRng::seed_from_u64(42);
        let stats = transform_icmp(&mut module, &mut rng).unwrap();
        module.verify().unwrap();
        // Only the genuine magic constant `0x1337c0de` (322420958) should receive
        // an RSA-512 point function; the tagged pointer niche and shifted mask must not.
        assert_eq!(stats.sites_transformed, 1);
        assert_eq!(stats.functions_transformed, 1);
        let text = module.print_to_string().to_string();
        assert!(text.contains("@__lyra_pf_check("));
        assert!(!text.contains("322420958"));
        assert!(text.contains("-9223372036854775805"));
        assert!(text.contains("1095216660480"));

        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let f = engine
                .get_function::<unsafe extern "C" fn(i64, i32) -> i32>("classify_frame")
                .unwrap();
            assert_eq!(f.call(-9223372036854775805, 0), 1);
            assert_eq!(f.call(1095216660480, 0), 2);
            assert_eq!(f.call(7, 0x1337_c0de), 99);
            assert_eq!(f.call(7, 0x1337_c0df), 0);
        }
    }

    #[test]
    fn coverage_records_transformed_functions_and_tier_phi_breakdown() {
        let ir = r#"
            define i32 @route_packet(i32 noundef %kind, i32 noundef %x) noinline {
            entry:
              %c0 = icmp ult i32 %kind, 5
              br i1 %c0, label %fast, label %slow
            fast:
              br label %merge
            slow:
              br label %merge
            merge:
              %weight = phi i32 [ 4097, %fast ], [ 8195, %slow ]
              %sum = add i32 %x, %weight
              ret i32 %sum
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let mut counts = Counts::with_function_tracking();
        let mut extra = 0usize;
        let mut fns = 0usize;
        let mut tier_stats = IntTierStats::default();
        let mut rng = StdRng::seed_from_u64(42);
        let transformed = transform_inner(
            &context,
            &mut module,
            &mut rng,
            0x517c_c1b7_2722_0a95,
            Some(&mut counts),
            &mut extra,
            &mut fns,
            &mut tier_stats,
        )
        .unwrap();
        module.verify().unwrap();
        assert_eq!(transformed, 3);
        assert_eq!(fns, 1);
        assert_eq!(tier_stats.tier3, 2);
        assert_eq!(tier_stats.general, 1);
        assert_eq!(tier_stats.phi, 2);
        assert!(counts.transformed_functions.contains("route_packet"));

        let engine = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let f = engine
                .get_function::<unsafe extern "C" fn(i32, i32) -> i32>("route_packet")
                .unwrap();
            assert_eq!(f.call(2, 100), 4197);
            assert_eq!(f.call(9, 100), 8295);
        }
    }

    #[test]
    fn point_function_skips_flattened_dispatcher_and_cubic_bitmask_and_ext_decl_dyneq() {
        let ir = r#"
            declare i64 @ext_buf_len(ptr) nounwind

            define i32 @serialize_like(ptr noundef %p, i64 noundef %x, i64 noundef %y) noinline {
            entry:
              %is_max = icmp eq i64 %x, 9223372036854775807
              br i1 %is_max, label %hit_max, label %check_len
            hit_max:
              ret i32 1
            check_len:
              %n = call i64 @ext_buf_len(ptr %p)
              %eq_len = icmp eq i64 %n, %y
              br i1 %eq_len, label %eq_bb, label %ne_bb
            eq_bb:
              ret i32 2
            ne_bb:
              %sw = add i32 0, 1
              switch i32 %sw, label %def [
                i32 305419896, label %c1
                i32 1144201745, label %c2
              ], !lyra.flatten !0
            c1:
              ret i32 3
            c2:
              ret i32 4
            def:
              ret i32 5
            }

            !0 = !{}
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        // Run nonlinear MBA first (cubic-encodes `icmp eq %x, 0x7fffffffffffffff`),
        // then run constant_blinding_icmp.
        super::super::nonlinear_mba::apply(&context, &mut module).unwrap();
        let mut rng = StdRng::seed_from_u64(42);
        let stats = transform_icmp(&mut module, &mut rng).unwrap();
        module.verify().unwrap();

        // Neither the cubic-encoded i64::MAX check nor the !lyra.flatten switch
        // dispatcher may receive an RSA-512 point function.
        assert_eq!(stats.sites_transformed, 0);
        let text = module.print_to_string().to_string();
        assert!(!text.contains("@__lyra_pf_check("), "{text}");
        // The external-declaration length comparison must stay on the fast
        // branchless dyn_eq path, never promoted to 512-bit __lyra_pf_dyneq_spn.
        assert!(!text.contains("@__lyra_pf_dyneq_spn("), "{text}");
        assert!(!text.contains("@__lyra_pf_dyneq("), "{text}");
    }

    #[test]
    fn tier72_vtable_and_fn_ptr_table_hot_loop_callees_skip_rsa_while_cold_and_forced_vm_keep_it() {
        let ir = r#"
            @vtable_rust = private unnamed_addr constant <{ [24 x i8], ptr }>
              <{ [24 x i8] zeroinitializer, ptr @hot_rust_trait_method }>, align 8
            @_ZTV8HotStage = linkonce_odr unnamed_addr constant { [5 x ptr] }
              { [5 x ptr] [ptr null, ptr null, ptr null, ptr null, ptr @hot_cpp_virtual_method] }, align 8
            @vtable_forced = private unnamed_addr constant <{ [24 x i8], ptr }>
              <{ [24 x i8] zeroinitializer, ptr @hot_forced_vm_trait_method }>, align 8
            @vtable_cold = private unnamed_addr constant <{ [24 x i8], ptr }>
              <{ [24 x i8] zeroinitializer, ptr @cold_unrelated_trait_method }>, align 8
            @fn_tbl = private constant [2 x ptr] [ptr @hot_table_cb_a, ptr @hot_table_cb_b], align 8

            define internal i64 @hot_rust_trait_method(ptr %self, i64 %x) noinline nounwind {
            entry:
              %c = icmp eq i64 %x, 1234605616436508552
              %r = select i1 %c, i64 7, i64 %x
              ret i64 %r
            }

            define internal i64 @hot_cpp_virtual_method(ptr %self, i64 %x) noinline nounwind {
            entry:
              %c = icmp eq i64 %x, 2469211232873017104
              %r = select i1 %c, i64 11, i64 %x
              ret i64 %r
            }

            define internal i64 @hot_forced_vm_trait_method(ptr %self, i64 %x) noinline nounwind "lyra.vm.force" {
            entry:
              %c = icmp eq i64 %x, 3703816849309525656
              %r = select i1 %c, i64 13, i64 %x
              ret i64 %r
            }

            ; Different signature (takes 2 i64s instead of 1) so vtable slot matching
            ; must NOT falsely classify it as a hot-loop callee.
            define internal i64 @cold_unrelated_trait_method(ptr %self, i64 %x, i64 %y) noinline nounwind {
            entry:
              %c = icmp eq i64 %x, 4938422465746034208
              %s = add i64 %x, %y
              %r = select i1 %c, i64 19, i64 %s
              ret i64 %r
            }

            define internal i64 @hot_table_cb_a(i64 %x) noinline nounwind {
            entry:
              %c = icmp eq i64 %x, 6173028082182542760
              %r = select i1 %c, i64 23, i64 %x
              ret i64 %r
            }

            define internal i64 @hot_table_cb_b(i64 %x) noinline nounwind {
            entry:
              %c = icmp eq i64 %x, 7407633698619051312
              %r = select i1 %c, i64 29, i64 %x
              ret i64 %r
            }

            define internal i64 @hot_local_cb_arg(i64 %x) noinline nounwind {
            entry:
              %c = icmp eq i64 %x, 8642239315055559864
              %r = select i1 %c, i64 31, i64 %x
              ret i64 %r
            }

            define i64 @run_rust_dyn_loop(ptr %objs, ptr %vtables, i64 %n, i64 %seed) noinline nounwind {
            entry:
              br label %loop
            loop:
              %i = phi i64 [ 0, %entry ], [ %ni, %loop ]
              %acc = phi i64 [ %seed, %entry ], [ %nacc, %loop ]
              %vt_ptr = getelementptr inbounds ptr, ptr %vtables, i64 %i
              %vt = load ptr, ptr %vt_ptr, align 8
              %slot = getelementptr inbounds i8, ptr %vt, i64 24
              %fp = load ptr, ptr %slot, align 8
              %obj_ptr = getelementptr inbounds ptr, ptr %objs, i64 %i
              %obj = load ptr, ptr %obj_ptr, align 8
              %nacc = call i64 %fp(ptr %obj, i64 %acc)
              %ni = add i64 %i, 1
              %cond = icmp ult i64 %ni, %n
              br i1 %cond, label %loop, label %done
            done:
              ret i64 %nacc
            }

            define i64 @run_cpp_virtual_loop(ptr %objs, i64 %n, i64 %seed) noinline nounwind {
            entry:
              br label %loop
            loop:
              %i = phi i64 [ 0, %entry ], [ %ni, %loop ]
              %acc = phi i64 [ %seed, %entry ], [ %nacc, %loop ]
              %op = getelementptr inbounds ptr, ptr %objs, i64 %i
              %obj = load ptr, ptr %op, align 8
              %vt = load ptr, ptr %obj, align 8
              %slot = getelementptr inbounds i8, ptr %vt, i64 16
              %fp = load ptr, ptr %slot, align 8
              %nacc = call i64 %fp(ptr %obj, i64 %acc)
              %ni = add i64 %i, 1
              %cond = icmp ult i64 %ni, %n
              br i1 %cond, label %loop, label %done
            done:
              ret i64 %nacc
            }

            define i64 @run_fn_tbl_loop(i64 %n, i64 %seed) noinline nounwind {
            entry:
              br label %loop
            loop:
              %i = phi i64 [ 0, %entry ], [ %ni, %loop ]
              %acc = phi i64 [ %seed, %entry ], [ %nacc, %loop ]
              %idx = and i64 %i, 1
              %slot = getelementptr inbounds [2 x ptr], ptr @fn_tbl, i64 0, i64 %idx
              %fp = load ptr, ptr %slot, align 8
              %nacc = call i64 %fp(i64 %acc)
              %ni = add i64 %i, 1
              %cond = icmp ult i64 %ni, %n
              br i1 %cond, label %loop, label %done
            done:
              ret i64 %nacc
            }

            define internal i64 @run_local_cb_loop(ptr %cb, i64 %n, i64 %seed) noinline nounwind {
            entry:
              br label %loop
            loop:
              %i = phi i64 [ 0, %entry ], [ %ni, %loop ]
              %acc = phi i64 [ %seed, %entry ], [ %nacc, %loop ]
              %nacc = call i64 %cb(i64 %acc)
              %ni = add i64 %i, 1
              %cond = icmp ult i64 %ni, %n
              br i1 %cond, label %loop, label %done
            done:
              ret i64 %nacc
            }

            define i64 @register_vtables_and_run(ptr %slot, i64 %n, i64 %seed) nounwind {
            entry:
              store ptr @vtable_rust, ptr %slot, align 8
              store ptr getelementptr inbounds (i8, ptr @_ZTV8HotStage, i64 16), ptr %slot, align 8
              store ptr @vtable_forced, ptr %slot, align 8
              store ptr @vtable_cold, ptr %slot, align 8
              %r = call i64 @run_local_cb_loop(ptr @hot_local_cb_arg, i64 %n, i64 %seed)
              ret i64 %r
            }
        "#;
        let context = Context::create();
        let mut module = parse(&context, ir);
        util::set_native_test_target(&module);
        let mut rng = StdRng::seed_from_u64(42);
        let stats = transform_icmp(&mut module, &mut rng).unwrap();
        module.verify().unwrap();

        // Only `cold_unrelated_trait_method` and `hot_forced_vm_trait_method`
        // should receive RSA-512 point functions; all five hot-dispatched
        // vtable/table/local-callback targets must skip RSA-512.
        assert_eq!(
            stats.sites_transformed, 2,
            "sites_transformed={} dyn_eq={}",
            stats.sites_transformed, stats.dyn_eq_sites_transformed
        );
        for skipped in [
            "hot_rust_trait_method",
            "hot_cpp_virtual_method",
            "hot_table_cb_a",
            "hot_table_cb_b",
            "hot_local_cb_arg",
        ] {
            let f_ir = module
                .get_function(skipped)
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                !f_ir.contains("@__lyra_pf_check("),
                "hot-dispatched `{skipped}` must skip RSA-512:\n{f_ir}"
            );
        }
        for protected in ["cold_unrelated_trait_method", "hot_forced_vm_trait_method"] {
            let f_ir = module
                .get_function(protected)
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                f_ir.contains("@__lyra_pf_check("),
                "`{protected}` must retain RSA-512:\n{f_ir}"
            );
        }
    }

    #[test]
    fn tier74_annotated_small_and_narrow_constants_get_tier3_priority_without_affecting_unannotated(
    ) {
        let ir = r#"
            define i32 @annotated_policy(i32 noundef %qty, i16 noundef %status) noinline nounwind "lyra.cb.annotated" {
            entry:
              ; Saturate 8 general-tier structural masks first so Tier-0 would starve
              ; if annotated promotion were not active.
              %m0 = and i32 %qty, 2147483647
              %m1 = xor i32 %m0, 65536
              %m2 = xor i32 %m1, 131072
              %m3 = xor i32 %m2, 262144
              %m4 = xor i32 %m3, 524288
              %m5 = xor i32 %m4, 1048576
              %m6 = xor i32 %m5, 2097152
              %m7 = xor i32 %m6, 4194304
              %c1 = icmp ult i32 %qty, 9
              %c2 = icmp ult i32 %qty, 90
              %c3 = icmp eq i16 %status, 400
              %c4 = icmp eq i16 %status, 401
              %z1 = zext i1 %c1 to i32
              %z2 = zext i1 %c2 to i32
              %z3 = zext i1 %c3 to i32
              %z4 = zext i1 %c4 to i32
              %s1 = add i32 %m7, %z1
              %s2 = add i32 %s1, %z2
              %s3 = add i32 %s2, %z3
              %s4 = add i32 %s3, %z4
              ret i32 %s4
            }

            define i32 @unannotated_policy(i32 noundef %qty, i16 noundef %status) noinline nounwind {
            entry:
              %m0 = and i32 %qty, 2147483647
              %m1 = xor i32 %m0, 65536
              %m2 = xor i32 %m1, 131072
              %m3 = xor i32 %m2, 262144
              %m4 = xor i32 %m3, 524288
              %m5 = xor i32 %m4, 1048576
              %m6 = xor i32 %m5, 2097152
              %m7 = xor i32 %m6, 4194304
              %c1 = icmp ult i32 %qty, 9
              %c2 = icmp ult i32 %qty, 90
              %c3 = icmp eq i16 %status, 400
              %c4 = icmp eq i16 %status, 401
              %z1 = zext i1 %c1 to i32
              %z2 = zext i1 %c2 to i32
              %z3 = zext i1 %c3 to i32
              %z4 = zext i1 %c4 to i32
              %s1 = add i32 %m7, %z1
              %s2 = add i32 %s1, %z2
              %s3 = add i32 %s2, %z3
              %s4 = add i32 %s3, %z4
              ret i32 %s4
            }
        "#;
        let context = Context::create();
        let plain = parse(&context, ir);
        let plain_eng = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let mut rng = StdRng::seed_from_u64(42);
        let mut extra = 0usize;
        let mut fns = 0usize;
        let mut tier_stats = IntTierStats::default();
        transform_inner(
            &context,
            &mut obf,
            &mut rng,
            0x517c_c1b7_2722_0a95,
            None,
            &mut extra,
            &mut fns,
            &mut tier_stats,
        )
        .unwrap();
        obf.verify().unwrap();
        assert!(tier_stats.tier3 >= 4);

        let ann_ir = obf
            .get_function("annotated_policy")
            .unwrap()
            .print_to_string()
            .to_string();
        for lit in [
            "i32 %qty, 9",
            "i32 %qty, 90",
            "i16 %status, 400",
            "i16 %status, 401",
        ] {
            assert!(
                !ann_ir.contains(lit),
                "annotated function must blind small/narrow literal `{lit}`:\n{ann_ir}"
            );
        }
        let unann_ir = obf
            .get_function("unannotated_policy")
            .unwrap()
            .print_to_string()
            .to_string();
        for lit in [
            "i32 %qty, 9",
            "i32 %qty, 90",
            "i16 %status, 400",
            "i16 %status, 401",
        ] {
            assert!(
                unann_ir.contains(lit),
                "unannotated function must preserve default Tier-0/8-site budget (`{lit}`):\n{unann_ir}"
            );
        }

        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            let p_fn = plain_eng
                .get_function::<unsafe extern "C" fn(i32, i16) -> i32>("annotated_policy")
                .unwrap();
            let o_fn = obf_eng
                .get_function::<unsafe extern "C" fn(i32, i16) -> i32>("annotated_policy")
                .unwrap();
            for &(q, s) in &[
                (0, 200),
                (8, 400),
                (9, 401),
                (89, 400),
                (90, 500),
                (1000, 401),
            ] {
                assert_eq!(o_fn.call(q, s), p_fn.call(q, s), "q={q} s={s}");
            }
        }
    }

    #[test]
    fn tier76_flattened_source_switch_secrets_receive_rsa_point_function() {
        let ir = r#"
            define i64 @flattened_switch_dispatch(i64 noundef %id, i64 noundef %x) noinline nounwind {
            entry:
              %flag = icmp ne i64 %x, 0
              br i1 %flag, label %dispatch, label %early
            early:
              %e = xor i64 %x, 7
              ret i64 %e
            dispatch:
              switch i64 %id, label %def [
                i64 6669332620772628197, label %arm0
                i64 3352007783028583705, label %arm1
              ]
            arm0:
              %r0 = add i64 %x, 111
              br label %done
            arm1:
              %r1 = add i64 %x, 222
              br label %done
            def:
              %rd = add i64 %x, 333
              br label %done
            done:
              %res = phi i64 [ %r0, %arm0 ], [ %r1, %arm1 ], [ %rd, %def ]
              ret i64 %res
            }
        "#;
        let context = Context::create();
        let plain_mod = parse(&context, ir);
        util::set_native_test_target(&plain_mod);
        let plain_eng = plain_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        // Flatten first so the source switch becomes `lyra.flatten.match` icmp + dispatcher switch.
        let mut flat_rng = StdRng::seed_from_u64(42);
        let flat_st = crate::obfuscator::control_flow_flatten::apply(&context, &mut obf)
            .unwrap_or_else(|e| panic!("flatten failed: {e}"));
        let _ = (&mut flat_rng, flat_st);
        let after_flat = obf.print_to_string().to_string();
        assert!(
            after_flat.contains("lyra.flatten.match"),
            "expected flattened source-switch comparisons:\n{after_flat}"
        );
        assert!(
            !after_flat.contains(
                "lyra.flatten.match = icmp eq i64 %id, 6669332620772628197, !lyra.synthetic_icmp"
            ),
            "flattened source-switch match must not be marked synthetic:\n{after_flat}"
        );

        let icmp_st = transform_icmp(&mut obf, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(
            icmp_st.sites_transformed, 2,
            "expected both flattened source-switch magic constants to receive RSA-512 point functions"
        );
        let after_pf = obf.print_to_string().to_string();
        assert!(
            !after_pf.contains("6669332620772628197") && !after_pf.contains("3352007783028583705"),
            "plaintext magic switch constants must not remain after --constant-blind-icmp:\n{after_pf}"
        );
        obf.verify().unwrap();

        let obf_eng = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type FnTy = unsafe extern "C" fn(i64, i64) -> i64;
            let p_fn = plain_eng
                .get_function::<FnTy>("flattened_switch_dispatch")
                .unwrap();
            let o_fn = obf_eng
                .get_function::<FnTy>("flattened_switch_dispatch")
                .unwrap();
            for &(id, x) in &[
                (6669332620772628197i64, 5i64),
                (3352007783028583705, 5),
                (6669332620772628196, 5),
                (0, 5),
                (6669332620772628197, 0),
            ] {
                assert_eq!(o_fn.call(id, x), p_fn.call(id, x), "id={id} x={x}");
            }
        }
    }

    #[test]
    fn tier85_non_vm_pf_dark_select_and_branch_bind_outputs_without_exposing_secret() {
        let context = Context::create();
        let ir = r#"
define i64 @auth_branch_gate(i64 noundef %x, i64 noundef %y) noinline {
entry:
  %c = icmp eq i64 %x, 5733577112202604053
  br i1 %c, label %ok, label %fail
ok:
  %p = xor i64 %y, 123456789
  %res = or i64 %p, 1152921504606846976
  ret i64 %res
fail:
  %q = add i64 %y, 7
  ret i64 %q
}

define i64 @auth_select_gate(i64 noundef %x, i64 noundef %y) noinline {
entry:
  %c = icmp ne i64 %x, 5733577112202604053
  %okv = xor i64 %y, 987654321
  %failv = add i64 %y, 3
  %r = select i1 %c, i64 %failv, i64 %okv
  ret i64 %r
}
"#;
        let plain = parse(&context, ir);
        let mut obf = parse(&context, ir);
        super::super::util::set_native_test_target(&plain);
        super::super::util::set_native_test_target(&obf);
        let st = transform_icmp(&mut obf, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(st.sites_transformed, 2);
        obf.verify().unwrap();
        let text = obf.print_to_string().to_string();
        assert!(
            text.contains("pf.dk.bar") && text.contains("pf.dk.bind"),
            "expected Tier 85 non-VM dark-branch & dark-select output binding:\n{text}"
        );
        assert!(
            !text.contains("5733577112202604053"),
            "secret target must remain hidden from dark-bound IR:\n{text}"
        );
        let pe = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let oe = obf
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type FnTy = unsafe extern "C" fn(i64, i64) -> i64;
            for name in ["auth_branch_gate", "auth_select_gate"] {
                let pf = pe.get_function::<FnTy>(name).unwrap();
                let of = oe.get_function::<FnTy>(name).unwrap();
                for &(x, y) in &[
                    (5733577112202604053i64, 0i64),
                    (5733577112202604053, 0x1234_5678),
                    (5733577112202604052, 0x1234_5678),
                    (0, 42),
                    (-1, -7),
                ] {
                    assert_eq!(of.call(x, y), pf.call(x, y), "{name}({x}, {y})");
                }
            }
        }
    }

    #[test]
    fn point_function_skips_recursive_cycle_and_transitive_callees() {
        let context = Context::create();
        let ir = r#"
define internal i32 @rec_leaf(i32 noundef %x, i32 noundef %y) noinline {
entry:
  %m = mul i32 %x, 2654435761
  %c0 = icmp eq i32 %m, 305419896
  %c1 = icmp eq i32 %m, %y
  %r0 = select i1 %c0, i32 7, i32 3
  %r1 = select i1 %c1, i32 11, i32 %r0
  ret i32 %r1
}

define i32 @rec_dfs(i32 noundef %d, i32 noundef %x, i32 noundef %y) {
entry:
  %v = call i32 @rec_leaf(i32 noundef %x, i32 noundef %y)
  %c = icmp eq i32 %x, 1145141919
  %v2 = select i1 %c, i32 42, i32 %v
  %done = icmp ule i32 %d, 0
  br i1 %done, label %ret_bb, label %go
go:
  %d1 = sub i32 %d, 1
  %sub = call i32 @rec_dfs(i32 noundef %d1, i32 noundef %v2, i32 noundef %y)
  %acc = add i32 %v2, %sub
  ret i32 %acc
ret_bb:
  ret i32 %v2
}

define i32 @cold_check(i32 noundef %x) {
entry:
  %c = icmp eq i32 %x, 305419896
  %r = zext i1 %c to i32
  ret i32 %r
}
"#;
        let mut obf = parse(&context, ir);
        util::set_native_test_target(&obf);
        let stats = transform_icmp(&mut obf, &mut StdRng::seed_from_u64(42)).unwrap();
        assert_eq!(
            stats.sites_transformed, 1,
            "only cold_check should get RSA-512 (got {})",
            stats.sites_transformed
        );
        assert_eq!(
            stats.dyn_eq_sites_transformed, 0,
            "rec_leaf must skip RSA-512 dyn_eq (got {})",
            stats.dyn_eq_sites_transformed
        );
        let rec_ir = obf
            .get_function("rec_dfs")
            .unwrap()
            .print_to_string()
            .to_string();
        let leaf_ir = obf
            .get_function("rec_leaf")
            .unwrap()
            .print_to_string()
            .to_string();
        let cold_ir = obf
            .get_function("cold_check")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(!rec_ir.contains("@__lyra_pf_check"));
        assert!(!leaf_ir.contains("@__lyra_pf_check") && !leaf_ir.contains("@__lyra_pf_dyneq"));
        assert!(cold_ir.contains("@__lyra_pf_check"));
    }

    #[test]
    fn keyed_token_pf_check_and_memeq_scrub_ret_and_execute_exactly() {
        let ir = r#"
@target_str = private unnamed_addr constant [16 x i8] c"LYRA-KEYED-TOK-1", align 1
declare i32 @bcmp(ptr nocapture readonly, ptr nocapture readonly, i64)

define i32 @check_both(i64 %x, ptr %buf) {
entry:
  %c1 = icmp eq i64 %x, 8019374808596678003
  %bc = call i32 @bcmp(ptr %buf, ptr @target_str, i64 16)
  %c2 = icmp eq i32 %bc, 0
  %r1 = zext i1 %c1 to i32
  %r2 = zext i1 %c2 to i32
  %s2 = shl i32 %r2, 1
  %out = or i32 %r1, %s2
  ret i32 %out
}
"#;
        type CheckFn = unsafe extern "C" fn(i64, *const u8) -> i32;
        for &seed in &[13u64, 42u64] {
            let ctx = Context::create();
            let plain = parse(&ctx, ir);
            util::set_native_test_target(&plain);
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let stats = transform_icmp(&mut obf, &mut StdRng::seed_from_u64(seed)).unwrap();
            assert!(stats.sites_transformed >= 1);
            let mstats = transform_memeq(&mut obf, &mut StdRng::seed_from_u64(seed)).unwrap();
            assert!(mstats.sites_transformed >= 1);
            obf.verify().unwrap();
            let text = obf.print_to_string().to_string();
            assert!(
                text.contains("define internal { i64, i64 } @__lyra_pf_check(")
                    && text.contains("define internal { i64, i64 } @__lyra_pf_memeq(")
                    && text.contains("pf.ret.scrub"),
                "expected keyed {{i64, i64}} token+midpoint returns with ret scrubber in both PF helpers:\n{text}"
            );
            let obf_ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let fo = unsafe { obf_ee.get_function::<CheckFn>("check_both") }.unwrap();
            let good_buf = b"LYRA-KEYED-TOK-1";
            let bad_buf = b"LYRA-KEYED-TOK-2";
            assert_eq!(
                unsafe { fo.call(8019374808596678003, good_buf.as_ptr()) },
                3
            );
            assert_eq!(unsafe { fo.call(8019374808596678003, bad_buf.as_ptr()) }, 1);
            assert_eq!(
                unsafe { fo.call(8019374808596678004, good_buf.as_ptr()) },
                2
            );
            assert_eq!(unsafe { fo.call(0, bad_buf.as_ptr()) }, 0);
        }
    }

    #[test]
    fn memeq_pf_binds_gated_outputs_with_preimage_otp_against_token_forcing() {
        // Covers all 3 memeq_pf site shapes:
        //  1) `memcmp`/`bcmp` -> `icmp eq 0` -> `select` (C/C++ `gk_check_grant`)
        //  2) `-O2`-folded `load i128` + `icmp eq i128` -> `select` (Rust `sealbox` `override`)
        //  3) `memcmp` -> `br` -> `ret` (branch-gated secret payload)
        // Verifies:
        //  - Plaintext gated payloads (`0x7f4ca913`, `0x8c2e51d7`, `0x5e3a19c2`) NEVER appear in IR.
        //  - True preimages return exact payloads via MCJIT.
        //  - Simulating Unicorn/Karyo token-forcing (patching `@__lyra_pf_memeq` to always return
        //    its match token!) on wrong input bytes returns pseudorandom garbage, NEVER the payload.
        let ir = r#"
@k_grant = private unnamed_addr constant [16 x i8] c"gk64-3m8z-q5nx-1", align 1
@k_branch = private unnamed_addr constant [16 x i8] c"BR-99K7-X2QP-44!", align 1
declare i32 @bcmp(ptr nocapture readonly, ptr nocapture readonly, i64)

define i32 @check_i128_override(ptr readonly %buf) noinline {
entry:
  %v = load i128, ptr %buf, align 1
  %eq = icmp eq i128 %v, 74702494056336459292909865931736891987
  %res = select i1 %eq, i32 2135730451, i32 0
  ret i32 %res
}

define i32 @check_memcmp_select(ptr readonly %buf) noinline {
entry:
  %c = call i32 @bcmp(ptr %buf, ptr @k_grant, i64 16)
  %eq = icmp eq i32 %c, 0
  %res = select i1 %eq, i32 -1943121449, i32 0
  ret i32 %res
}

define i32 @check_memcmp_branch(ptr readonly %buf) noinline {
entry:
  %c = call i32 @bcmp(ptr %buf, ptr @k_branch, i64 16)
  %eq = icmp eq i32 %c, 0
  br i1 %eq, label %ok, label %deny
ok:
  ret i32 1580865986
deny:
  ret i32 0
}
"#;
        type CheckPtrFn = unsafe extern "C" fn(*const u8) -> i32;
        for &seed in &[77u64, 211u64] {
            let ctx = Context::create();
            let mut obf = parse(&ctx, ir);
            util::set_native_test_target(&obf);
            let mstats = transform_memeq(&mut obf, &mut StdRng::seed_from_u64(seed)).unwrap();
            assert_eq!(mstats.sites_transformed, 3);
            obf.verify().unwrap();
            let text = obf.print_to_string().to_string();
            assert!(
                text.contains("pf.mid")
                    && text.contains("pf.dk.bar")
                    && text.contains("pf.dk.bind"),
                "expected RSA-midpoint preimage-bound dark OTP on all memeq_pf consumers (seed {seed}):\n{text}"
            );
            // None of the literal gated secret payloads may remain in IR!
            for literal in ["2135730451", "-1943121449", "2351845847", "1580865986"] {
                assert!(
                    !text.contains(literal),
                    "gated secret payload {literal} leaked in plaintext IR (seed {seed})"
                );
            }
            // Verify exact MCJIT semantics on true & wrong preimages.
            let ee = obf
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let f_i128 = unsafe { ee.get_function::<CheckPtrFn>("check_i128_override") }.unwrap();
            let f_sel = unsafe { ee.get_function::<CheckPtrFn>("check_memcmp_select") }.unwrap();
            let f_br = unsafe { ee.get_function::<CheckPtrFn>("check_memcmp_branch") }.unwrap();
            let master = b"SBX-94K2-M7VQ-38";
            let grant = b"gk64-3m8z-q5nx-1";
            let br_sec = b"BR-99K7-X2QP-44!";
            let wrong = b"WRONG-PREIMAGE!!";
            assert_eq!(
                unsafe { f_i128.call(master.as_ptr()) },
                0x7f4c_a913_u32 as i32
            );
            assert_eq!(unsafe { f_i128.call(wrong.as_ptr()) }, 0);
            assert_eq!(
                unsafe { f_sel.call(grant.as_ptr()) },
                0x8c2e_51d7_u32 as i32
            );
            assert_eq!(unsafe { f_sel.call(wrong.as_ptr()) }, 0);
            assert_eq!(
                unsafe { f_br.call(br_sec.as_ptr()) },
                0x5e3a_19c2_u32 as i32
            );
            assert_eq!(unsafe { f_br.call(wrong.as_ptr()) }, 0);

            // Simulate Unicorn/Karyo attacker forcing `@__lyra_pf_memeq` to ALWAYS match:
            // rewrite every `pf.mem.eq` / `pf.bt.eq` comparison result to `i1 true` and
            // re-execute on wrong inputs — none of the 3 gated secrets may be recovered!
            let forced_ir = text
                .replace("icmp eq i64 %pf.mem.eq", "icmp eq i64 0, 0 ; orig: ")
                .replace("icmp eq i64 %pf.bt.eq", "icmp eq i64 0, 0 ; orig: ");
            // Use robust line-level replacement of the token decode icmp (`= icmp eq i64 %..., %...`)
            let mut patched_lines = Vec::new();
            for line in text.lines() {
                if let Some((lhs, rhs)) = line.split_once(" = icmp eq i64 ") {
                    if rhs.contains("pf.mem.eq")
                        || rhs.contains("pf.bt.eq")
                        || lhs.contains("pf.mem.eq")
                    {
                        patched_lines.push(format!("{lhs} = icmp eq i64 0, 0"));
                        continue;
                    }
                }
                patched_lines.push(line.to_string());
            }
            let _ = forced_ir;
            let forced_ctx = Context::create();
            let forced_mod = parse(&forced_ctx, &patched_lines.join("\n"));
            forced_mod.verify().unwrap();
            let fee = forced_mod
                .create_jit_execution_engine(OptimizationLevel::Aggressive)
                .unwrap();
            let ff_i128 = unsafe { fee.get_function::<CheckPtrFn>("check_i128_override") }.unwrap();
            let ff_sel = unsafe { fee.get_function::<CheckPtrFn>("check_memcmp_select") }.unwrap();
            let ff_br = unsafe { fee.get_function::<CheckPtrFn>("check_memcmp_branch") }.unwrap();
            assert_ne!(
                unsafe { ff_i128.call(wrong.as_ptr()) },
                0x7f4c_a913_u32 as i32,
                "forcing @__lyra_pf_memeq must NOT reveal 0x7f4ca913 on wrong input!"
            );
            assert_ne!(
                unsafe { ff_sel.call(wrong.as_ptr()) },
                0x8c2e_51d7_u32 as i32,
                "forcing @__lyra_pf_memeq must NOT reveal 0x8c2e51d7 on wrong input!"
            );
            assert_ne!(
                unsafe { ff_br.call(wrong.as_ptr()) },
                0x5e3a_19c2_u32 as i32,
                "forcing @__lyra_pf_memeq must NOT reveal 0x5e3a19c2 on wrong input!"
            );
        }
    }

    #[test]
    fn memeq_pf_elevates_zext_icmp_ne_i128_and_strips_return_range_attr() {
        // Exact Clang 23 `-O2` lowering of `std::memcmp(s, "pb64-2w8m-k5cz-9", 16) == 0`
        // with LLVM `range(i32 -933293145, 1)` on the return attribute and caller.
        let ir = r#"
define noundef range(i32 -933293145, 1) i32 @check_clang_zext_i128(ptr readonly %p, i64 %len) noinline {
entry:
  %ok = icmp eq i64 %len, 16
  br i1 %ok, label %chk, label %done
chk:
  %v = load i128, ptr %p, align 1
  %ne = icmp ne i128 %v, 76002131432466281519247681186868650608
  %z = zext i1 %ne to i32
  %eq = icmp eq i32 %z, 0
  %sel = select i1 %eq, i32 -933293145, i32 0
  br label %done
done:
  %r = phi i32 [ 0, %entry ], [ %sel, %chk ]
  ret i32 %r
}

define i32 @call_check(ptr readonly %p, i64 %len) {
entry:
  %r = call noundef range(i32 -933293145, 1) i32 @check_clang_zext_i128(ptr %p, i64 %len)
  ret i32 %r
}
"#;
        let ctx = Context::create();
        let mut module = parse(&ctx, ir);
        util::set_native_test_target(&module);
        let mut rng = StdRng::seed_from_u64(607);
        let memeq_stats = transform_memeq(&mut module, &mut rng).unwrap();
        assert_eq!(memeq_stats.sites_transformed, 1);
        module.verify().unwrap();

        let ir_out = module.print_to_string().to_string();
        assert!(
            !ir_out.contains("-933293145") && !ir_out.contains("3361674151"),
            "0xc85f13a7 must be OTP-folded and stripped from range(...) attrs:\n{ir_out}"
        );
        assert!(
            !ir_out.contains("76002131432466281519247681186868650608"),
            "16-byte secret i128 immediate must be eliminated from IR"
        );
        assert!(ir_out.contains("pf.mid") && ir_out.contains("pf.dk.bind"));

        type CallFn = unsafe extern "C" fn(*const u8, u64) -> i32;
        let ee = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let f = unsafe { ee.get_function::<CallFn>("call_check") }.unwrap();
        let hit = *b"pb64-2w8m-k5cz-9";
        let miss = *b"wrong-admin-0000";
        assert_eq!(unsafe { f.call(hit.as_ptr(), 16) }, 0xc85f_13a7_u32 as i32);
        assert_eq!(unsafe { f.call(miss.as_ptr(), 16) }, 0);
        assert_eq!(unsafe { f.call(hit.as_ptr(), 8) }, 0);
    }

    #[test]
    fn hot_loop_i128_memcmp_fold_uses_fast_blinded_xor_without_rsa_or_plaintext_leak() {
        // Weakness #1 regression: when a function is called from an unbounded
        // hot loop (e.g., CLI argv/server frame loop), RSA-512 memeq_pf is
        // intentionally skipped for latency safety, yet Clang -O2 folds 16-byte
        // memcmp into `load i128; icmp ne i128 %v, <16B-secret>`. The fast O(1)
        // hot-loop i128 fallback must blind both 64-bit halves behind tied-reg
        // barriers so the 16-byte secret never leaks verbatim in IR or .text.
        let ir = r#"
define internal i32 @hot_check_16b(ptr readonly %p, i64 %len) noinline {
entry:
  %len_ok = icmp eq i64 %len, 16
  br i1 %len_ok, label %chk, label %done
chk:
  %v = load i128, ptr %p, align 1
  %ne = icmp ne i128 %v, 76002131432466281519247681186868650608
  %sel = select i1 %ne, i32 0, i32 1
  br label %done
done:
  %res = phi i32 [ %sel, %chk ], [ 0, %entry ]
  ret i32 %res
}

define i32 @hot_dispatch_loop(ptr readonly %p, i64 %len, i64 %n) {
entry:
  %z = icmp eq i64 %n, 0
  br i1 %z, label %exit, label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %acc = phi i32 [ 0, %entry ], [ %acc2, %loop ]
  %r = call i32 @hot_check_16b(ptr %p, i64 %len)
  %acc2 = add i32 %acc, %r
  %next = add i64 %i, 1
  %cond = icmp ult i64 %next, %n
  br i1 %cond, label %loop, label %exit
exit:
  %out = phi i32 [ 0, %entry ], [ %acc2, %loop ]
  ret i32 %out
}
"#;
        let ctx = Context::create();
        let mut module = parse(&ctx, ir);
        util::set_native_test_target(&module);
        let mut rng = StdRng::seed_from_u64(701);
        let stats = transform_memeq(&mut module, &mut rng).unwrap();
        assert_eq!(
            stats.sites_transformed, 0,
            "hot-loop i128 compare must not be misreported as an RSA-512 site"
        );
        assert_eq!(
            stats.functions_transformed, 0,
            "hot-loop i128 function must not be misreported as an RSA-512 function"
        );
        assert_eq!(stats.hot_i128_sites_transformed, 1);
        assert_eq!(stats.hot_i128_functions_transformed, 1);
        module.verify().unwrap();

        let ir_out = module.print_to_string().to_string();
        // Fast non-invertible Davies-Meyer path: NO RSA-512 helper in hot loop,
        // NO plaintext i128 or 64-bit halves, and NO static XOR pair recovering
        // either 64-bit half from the barrier/mask pair!
        assert!(
            !ir_out.contains("@__lyra_pf_memeq"),
            "hot-loop callee must NOT incur RSA-512 memeq_pf:\n{ir_out}"
        );
        assert!(
            !ir_out.contains("76002131432466281519247681186868650608"),
            "16-byte secret i128 literal must be eliminated from IR"
        );
        // 0x6d3877322d343662 (lo) and 0x392d7a63356b2d6d (hi)
        assert!(
            !ir_out.contains("7870173355521013346") && !ir_out.contains("4120084699560553837"),
            "plaintext 64-bit halves must not appear in IR"
        );
        assert!(
            ir_out.contains("pf.i128.dm0")
                && ir_out.contains("pf.i128.dm1")
                && ir_out.contains("pf.i128.lob")
                && ir_out.contains("pf.i128.hib"),
            "expected Davies-Meyer feed-forward and digest barriers:\n{ir_out}"
        );
        // Verify no two i64 constants in hot_check_16b XOR to plaintext lo or hi!
        let fn_ir = module
            .get_function("hot_check_16b")
            .unwrap()
            .print_to_string()
            .to_string();
        let mut i64_consts: Vec<u64> = Vec::new();
        for tok in fn_ir.split(|c: char| !c.is_ascii_digit() && c != '-') {
            if tok.len() >= 6 {
                if let Ok(v) = tok.parse::<i64>() {
                    i64_consts.push(v as u64);
                }
            }
        }
        let plain_lo = u64::from_le_bytes(*b"b64-2w8m");
        let plain_hi = u64::from_le_bytes(*b"-k5cz-9\0");
        let real_lo = u64::from_le_bytes(*b"pb64-2w8");
        let real_hi = u64::from_le_bytes(*b"m-k5cz-9");
        for &a in &i64_consts {
            for &b in &i64_consts {
                let x = a ^ b;
                assert!(
                    x != real_lo && x != real_hi && x != plain_lo && x != plain_hi,
                    "hot-loop i128 hash must not expose any static XOR pair recovering plaintext secret"
                );
            }
        }

        type LoopFn = unsafe extern "C" fn(*const u8, u64, u64) -> i32;
        let ee = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let f = unsafe { ee.get_function::<LoopFn>("hot_dispatch_loop") }.unwrap();
        let hit = *b"pb64-2w8m-k5cz-9";
        assert_eq!(unsafe { f.call(hit.as_ptr(), 16, 5) }, 5);
        for byte_idx in 0..16 {
            let mut flipped = hit;
            flipped[byte_idx] ^= 1;
            assert_eq!(
                unsafe { f.call(flipped.as_ptr(), 16, 5) },
                0,
                "1-bit flip at byte {byte_idx} must fail Davies-Meyer match"
            );
        }
        assert_eq!(unsafe { f.call(hit.as_ptr(), 8, 5) }, 0);
        assert_eq!(unsafe { f.call(hit.as_ptr(), 16, 0) }, 0);
    }

    #[test]
    fn arm64_ortree_zext_icmp_and_nonvm_cff_dominated_payloads_use_rsa_midpoint_otp() {
        let ir = r#"
define i32 @arm64_ortree_license(ptr readonly %p, i64 %len) {
entry:
  %oklen = icmp eq i64 %len, 16
  br i1 %oklen, label %chk, label %ret0
chk:
  %w0 = load i64, ptr %p, align 1
  %x0 = xor i64 %w0, 3778864428652852846
  %p8 = getelementptr inbounds i8, ptr %p, i64 8
  %w1 = load i64, ptr %p8, align 1
  %x1 = xor i64 %w1, 3687724032979381623
  %orv = or i64 %x0, %x1
  %ne = icmp ne i64 %orv, 0
  %z = zext i1 %ne to i32
  %eq0 = icmp eq i32 %z, 0
  %tok = select i1 %eq0, i32 -729929288, i32 0
  ret i32 %tok
ret0:
  ret i32 0
}

define i32 @nonvm_unflat_gate(i64 %acct, i32 %role, i32 %cv) {
entry:
  %c0 = icmp eq i64 %acct, -7255835826304958695
  br i1 %c0, label %lvl1, label %miss
lvl1:
  %c1 = icmp eq i32 %role, 1814680707
  br i1 %c1, label %hit, label %miss
hit:
  %x = xor i32 %cv, 1209008357
  %y = add i32 %x, 4919
  ret i32 %y
miss:
  %m = xor i32 %cv, 287454020
  ret i32 %m
}

"#;
        let cff_ir = r#"
define i32 @nonvm_cff_gate(i64 %acct, i32 %role, i32 %cv) {
entry:
  %c0 = icmp eq i64 %acct, -7255835826304958695
  br i1 %c0, label %lvl1, label %miss
lvl1:
  %c1 = icmp eq i32 %role, 1814680707
  br i1 %c1, label %hit0, label %chk2
chk2:
  %c2 = icmp eq i32 %role, -747526050
  br i1 %c2, label %hit1, label %miss
hit0:
  %x0 = xor i32 %cv, 1209008357
  %y0 = add i32 %x0, 4919
  ret i32 %y0
hit1:
  %x1 = xor i32 %cv, 1495269555
  %y1 = add i32 %x1, 9838
  ret i32 %y1
miss:
  %m = xor i32 %cv, 287454020
  ret i32 %m
}
"#;
        let ctx = Context::create();
        let mut module = parse(&ctx, ir);
        util::set_native_test_target(&module);
        let mem_st = transform_memeq(&mut module, &mut StdRng::seed_from_u64(719)).unwrap();
        assert_eq!(mem_st.sites_transformed, 1);
        let icmp_st = transform_icmp(&mut module, &mut StdRng::seed_from_u64(719)).unwrap();
        assert!(icmp_st.sites_transformed >= 2);
        module.verify().unwrap();

        let mut cff_mod = parse(&ctx, cff_ir);
        util::set_native_test_target(&cff_mod);
        let cff_outcomes = crate::obfuscator::control_flow_flatten::apply_with_report(
            &ctx,
            &mut cff_mod,
            true,
            false,
        )
        .unwrap();
        assert_eq!(
            cff_outcomes.values().filter(|v| v.is_none()).count(),
            1,
            "nonvm_cff_gate must be control-flow-flattened"
        );
        let cff_icmp_st = transform_icmp(&mut cff_mod, &mut StdRng::seed_from_u64(719)).unwrap();
        assert!(cff_icmp_st.sites_transformed >= 3);
        cff_mod.verify().unwrap();

        let ir_out = module.print_to_string().to_string();
        let cff_out = cff_mod.print_to_string().to_string();
        assert!(ir_out.contains("pf.mid.v") && ir_out.contains("pf.mid.raw"));
        assert!(cff_out.contains("pf.mid.v") && cff_out.contains("pf.cff.dk.ld"));
        assert!(!cff_out.contains("lyra.cff.state"));
        assert!(!cff_out.contains("lyra.cff.unique_"));
        // Every gated payload constant (0xd47e29b8, 0x481000e5, 0x592000b3, 0x1337, 0x266e)
        // must be OTP-encrypted and absent from BOTH unflattened & flattened static IR!
        for secret_lit in [
            ", -729929288",
            ", 3565038008",
            ", 1209008357",
            ", 1495269555",
            ", 4919\n",
            ", 9838\n",
        ] {
            assert!(
                !ir_out.contains(secret_lit),
                "gated payload literal {secret_lit:?} leaked in unflattened IR"
            );
            assert!(
                !cff_out.contains(secret_lit),
                "gated payload literal {secret_lit:?} leaked in CFF IR"
            );
        }

        let ee = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let cff_ee = cff_mod
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        unsafe {
            type LicFn = unsafe extern "C" fn(*const u8, u64) -> i32;
            type GateFn = unsafe extern "C" fn(u64, u32, u32) -> i32;
            let lic = ee.get_function::<LicFn>("arm64_ortree_license").unwrap();
            let unflat = ee.get_function::<GateFn>("nonvm_unflat_gate").unwrap();
            let cff = cff_ee.get_function::<GateFn>("nonvm_cff_gate").unwrap();

            let good_lic = *b"nv64-9q4w-h7xm-3";
            let bad_lic = *b"nv64-9q4w-h7xm-4";
            assert_eq!(lic.call(good_lic.as_ptr(), 16), 0xd47e_29b8_u32 as i32);
            assert_eq!(lic.call(bad_lic.as_ptr(), 16), 0);

            let acct0: u64 = 0x9b4e_17c2_508a_3f19;
            let role0: u32 = 0x6c29_d483;
            let role1: u32 = 0xd371_a85e;
            for &cv in &[0u32, 42u32, 0xdead_beef] {
                let exp0 = ((cv ^ 0x4810_00e5).wrapping_add(0x1337)) as i32;
                let exp1 = ((cv ^ 0x5920_00b3).wrapping_add(0x266e)) as i32;
                let expm = (cv ^ 0x1122_3344) as i32;
                assert_eq!(unflat.call(acct0, role0, cv), exp0);
                assert_eq!(unflat.call(acct0, 1, cv), expm);
                assert_eq!(unflat.call(1, role0, cv), expm);
                assert_eq!(cff.call(acct0, role0, cv), exp0);
                assert_eq!(cff.call(acct0, role1, cv), exp1);
                assert_eq!(cff.call(acct0, 1, cv), expm);
                assert_eq!(cff.call(1, role0, cv), expm);
            }
        }
    }

    #[test]
    fn hot_loop_i128_davies_meyer_hash_binds_dark_payloads_and_splits_telemetry() {
        // Mixed cold RSA-512 memeq_pf + hot-loop i128 Davies-Meyer regression:
        // verifies clean telemetry split (`sites_transformed` / `functions_transformed`
        // vs `hot_i128_sites_transformed` / `hot_i128_functions_transformed`),
        // midpoint-coupled dark OTP on hot-loop match payloads (`HOT_GRANT` /
        // `FAST_GRANT`) with zero overhead on reject paths, and exact MCJIT parity.
        let ir = r#"
define internal i32 @cold_admin(ptr readonly %p, i64 %len) noinline {
entry:
  %len_ok = icmp eq i64 %len, 16
  br i1 %len_ok, label %chk, label %done
chk:
  %v = load i128, ptr %p, align 1
  %ne = icmp ne i128 %v, 142525834978601371517550451520900525156
  %z = zext i1 %ne to i32
  %eq = icmp eq i32 %z, 0
  %sel = select i1 %eq, i32 -779142555, i32 0
  br label %done
done:
  %r = phi i32 [ 0, %entry ], [ %sel, %chk ]
  ret i32 %r
}

define internal i32 @hot_auth(ptr readonly %p, i32 %mix) noinline {
entry:
  %v0 = load i128, ptr %p, align 1
  %ne0 = icmp ne i128 %v0, 44152497669518484228620654252064066628
  %z0 = zext i1 %ne0 to i32
  %eq0 = icmp eq i32 %z0, 0
  br i1 %eq0, label %hit0, label %chk1
hit0:
  %m0 = mul i32 %mix, 668265261
  %o0 = xor i32 %m0, 1284630451
  br label %done
chk1:
  %v1 = load i128, ptr %p, align 1
  %ne1 = icmp ne i128 %v1, 46779718906589845434076217019338673220
  %z1 = zext i1 %ne1 to i32
  %eq1 = icmp eq i32 %z1, 0
  br i1 %eq1, label %hit1, label %miss
hit1:
  %m1 = mul i32 %mix, -2048144789
  %o1 = xor i32 %m1, 2116397257
  br label %done
miss:
  %mm = and i32 %mix, 16777215
  br label %done
done:
  %out = phi i32 [ %o0, %hit0 ], [ %o1, %hit1 ], [ %mm, %miss ]
  ret i32 %out
}

define i32 @frame_loop(ptr readonly %p, i32 %seed, i64 %n) {
entry:
  %z = icmp eq i64 %n, 0
  br i1 %z, label %exit, label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %acc = phi i32 [ %seed, %entry ], [ %acc2, %loop ]
  %r = call i32 @hot_auth(ptr %p, i32 %acc)
  %acc2 = xor i32 %acc, %r
  %next = add i64 %i, 1
  %cond = icmp ult i64 %next, %n
  br i1 %cond, label %loop, label %exit
exit:
  %out = phi i32 [ %seed, %entry ], [ %acc2, %loop ]
  ret i32 %out
}

define i32 @run_admin(ptr readonly %p, i64 %len) {
entry:
  %r = call i32 @cold_admin(ptr %p, i64 %len)
  ret i32 %r
}
"#;
        let ctx = Context::create();
        let mut module = parse(&ctx, ir);
        util::set_native_test_target(&module);
        let mut rng = StdRng::seed_from_u64(733);
        let stats = transform_memeq(&mut module, &mut rng).unwrap();
        assert_eq!(stats.sites_transformed, 1, "only cold_admin uses RSA-512");
        assert_eq!(
            stats.functions_transformed, 1,
            "only cold_admin counted as RSA-512 function"
        );
        assert_eq!(
            stats.hot_i128_sites_transformed, 2,
            "both hot_auth i128 compares counted as hot_i128"
        );
        assert_eq!(
            stats.hot_i128_functions_transformed, 1,
            "only hot_auth counted as hot_i128 function"
        );
        module.verify().unwrap();

        let ir_out = module.print_to_string().to_string();
        let hot_fn_ir = module
            .get_function("hot_auth")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(
            !hot_fn_ir.contains("@__lyra_pf_memeq"),
            "hot_auth must not call RSA-512 helper:\n{hot_fn_ir}"
        );
        assert!(
            hot_fn_ir.contains("pf.i128.dm0")
                && hot_fn_ir.contains("pf.i128.dm1")
                && hot_fn_ir.contains("pf.i128.mid")
                && hot_fn_ir.contains("pf.dk.um")
                && hot_fn_ir.contains("pf.dk.bind"),
            "hot_auth must emit Davies-Meyer hash + non-cancelling midpoint dark OTP binding:\n{hot_fn_ir}"
        );
        for leaked in [
            "44152497669518484228620654252064066628",
            "46779718906589845434076217019338673220",
            "142525834978601371517550451520900525156",
            "1284630451", // 0x4c91e7b3 HOT_GRANT
            "2116397257", // 0x7e25a8c9 FAST_GRANT
            "-779142555", // 0xd18f3a65 ADMIN_TOK
        ] {
            assert!(
                !ir_out.contains(leaked),
                "secret or gated payload {leaked} leaked in plaintext IR"
            );
        }

        type LoopFn = unsafe extern "C" fn(*const u8, u32, u64) -> u32;
        type AdminFn = unsafe extern "C" fn(*const u8, u64) -> u32;
        let ee = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let fl = unsafe { ee.get_function::<LoopFn>("frame_loop") }.unwrap();
        let fa = unsafe { ee.get_function::<AdminFn>("run_admin") }.unwrap();

        let k_hot = *b"DL-HOT-K9m2x4v7!";
        let k_fast = *b"DL-FAST-8p3q6r1#";
        let k_miss = *b"DL-MISS-00000000";
        let k_adm = *b"dl-adm-6t8w-3z9k";
        let expected_loop = |key: &[u8; 16], seed: u32, n: u64| -> u32 {
            let mut acc = seed;
            for _ in 0..n {
                let r = if key == b"DL-HOT-K9m2x4v7!" {
                    acc.wrapping_mul(0x27d4_eb2d) ^ 0x4c91_e7b3
                } else if key == b"DL-FAST-8p3q6r1#" {
                    acc.wrapping_mul(0x85eb_ca6b) ^ 0x7e25_a8c9
                } else {
                    acc & 0x00ff_ffff
                };
                acc ^= r;
            }
            acc
        };
        for key in [&k_hot, &k_fast, &k_miss] {
            assert_eq!(
                unsafe { fl.call(key.as_ptr(), 0x1234_5678, 7) },
                expected_loop(key, 0x1234_5678, 7)
            );
        }
        assert_eq!(unsafe { fa.call(k_adm.as_ptr(), 16) }, 0xd18f_3a65);
        assert_eq!(unsafe { fa.call(k_miss.as_ptr(), 16) }, 0);
    }

    #[test]
    fn memeq_pf_rewrites_strcmp_strncmp_wcscmp_and_wmemcmp_safely() {
        let wchar_ty = if cfg!(windows) { "i16" } else { "i32" };
        let wauth = [
            b'W' as u32,
            b'C' as u32,
            b'S' as u32,
            b'-' as u32,
            b'K' as u32,
            b'9' as u32,
            b'm' as u32,
            b'4' as u32,
            b'q' as u32,
            b'7' as u32,
            0u32,
        ];
        let wmem = [
            b'W' as u32,
            b'M' as u32,
            b'E' as u32,
            b'M' as u32,
            b'-' as u32,
            b'7' as u32,
            b'x' as u32,
            b'3' as u32,
        ];
        let fmt_warr = |vals: &[u32]| -> String {
            vals.iter()
                .map(|v| format!("{wchar_ty} {v}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let ir = format!(
            r#"
@.str.auth = private unnamed_addr constant [13 x i8] c"AUTH-STR-91x\00", align 1
@.str.pfx  = private unnamed_addr constant [13 x i8] c"PFX-TOK-482q\00", align 1
@.wstr.auth = private unnamed_addr constant [11 x {wchar_ty}] [{wauth_elems}], align 4
@.wstr.mem  = private unnamed_addr constant [8 x {wchar_ty}] [{wmem_elems}], align 4

declare i32 @strcmp(ptr, ptr)
declare i32 @strncmp(ptr, ptr, i64)
declare i32 @wcscmp(ptr, ptr)
declare i32 @wmemcmp(ptr, ptr, i64)

define i32 @check_strcmp(ptr %s) noinline {{
entry:
  %c = call i32 @strcmp(ptr %s, ptr @.str.auth)
  %eq = icmp eq i32 %c, 0
  %r = select i1 %eq, i32 1518222481, i32 0
  ret i32 %r
}}

define i32 @check_strncmp(ptr %s) noinline {{
entry:
  %c = call i32 @strncmp(ptr %s, ptr @.str.pfx, i64 12)
  %eq = icmp eq i32 %c, 0
  %r = select i1 %eq, i32 1804553634, i32 0
  ret i32 %r
}}

define i32 @check_wcscmp(ptr %s) noinline {{
entry:
  %c = call i32 @wcscmp(ptr %s, ptr @.wstr.auth)
  %eq = icmp eq i32 %c, 0
  %r = select i1 %eq, i32 2090884787, i32 0
  ret i32 %r
}}

define i32 @check_wmemcmp(ptr %s) noinline {{
entry:
  %c = call i32 @wmemcmp(ptr %s, ptr @.wstr.mem, i64 8)
  %eq = icmp eq i32 %c, 0
  %r = select i1 %eq, i32 -1918800956, i32 0
  ret i32 %r
}}
"#,
            wauth_elems = fmt_warr(&wauth),
            wmem_elems = fmt_warr(&wmem),
        );
        let ctx = Context::create();
        let mut module = parse(&ctx, &ir);
        util::set_native_test_target(&module);
        let mut rng = StdRng::seed_from_u64(811);
        let stats = transform_memeq(&mut module, &mut rng).unwrap();
        assert_eq!(stats.sites_transformed, 4);
        assert_eq!(stats.functions_transformed, 4);
        module.verify().unwrap();

        let ir_out = module.print_to_string().to_string();
        assert!(ir_out.contains("@__lyra_pf_memeq"));
        assert!(ir_out.contains("pf.str.scan"));
        for leaked in [
            "AUTH-STR-91x",
            "PFX-TOK-482q",
            "1518222481",
            "1804553634",
            "2090884787",
            "-1918800956",
        ] {
            assert!(
                !ir_out.contains(leaked),
                "strcmp/strncmp/wcscmp/wmemcmp secret {leaked} leaked in IR"
            );
        }

        let ee = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type StrFn = unsafe extern "C" fn(*const u8) -> i32;
        let f_strcmp = unsafe { ee.get_function::<StrFn>("check_strcmp") }.unwrap();
        let f_strncmp = unsafe { ee.get_function::<StrFn>("check_strncmp") }.unwrap();
        let f_wcscmp = unsafe { ee.get_function::<StrFn>("check_wcscmp") }.unwrap();
        let f_wmemcmp = unsafe { ee.get_function::<StrFn>("check_wmemcmp") }.unwrap();

        // strcmp: exact match vs extra char vs short NUL-terminated buffer vs mismatch
        assert_eq!(
            unsafe { f_strcmp.call(b"AUTH-STR-91x\0".as_ptr()) },
            0x5a7e_3c91u32 as i32
        );
        assert_eq!(unsafe { f_strcmp.call(b"AUTH-STR-91xZ\0".as_ptr()) }, 0);
        assert_eq!(unsafe { f_strcmp.call(b"AUTH-STR-91y\0".as_ptr()) }, 0);
        assert_eq!(unsafe { f_strcmp.call(b"\0".as_ptr()) }, 0);
        assert_eq!(unsafe { f_strcmp.call(b"AU\0".as_ptr()) }, 0);

        // strncmp(12): exact 12B prefix matches even with trailing non-NUL suffix; short NUL misses safely
        assert_eq!(
            unsafe { f_strncmp.call(b"PFX-TOK-482q\0".as_ptr()) },
            0x6b8f_4da2u32 as i32
        );
        assert_eq!(
            unsafe { f_strncmp.call(b"PFX-TOK-482qEXTRA\0".as_ptr()) },
            0x6b8f_4da2u32 as i32
        );
        assert_eq!(unsafe { f_strncmp.call(b"PFX-TOK-482r\0".as_ptr()) }, 0);
        assert_eq!(unsafe { f_strncmp.call(b"PFX\0".as_ptr()) }, 0);
        assert_eq!(unsafe { f_strncmp.call(b"\0".as_ptr()) }, 0);

        // wcscmp & wmemcmp using host wchar_t layout
        let to_wbytes = |vals: &[u32]| -> Vec<u8> {
            let mut out = Vec::new();
            for &v in vals {
                if cfg!(windows) {
                    out.extend_from_slice(&(v as u16).to_le_bytes());
                } else {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
            out
        };
        let wauth_ok = to_wbytes(&wauth);
        let mut wauth_long = wauth[..wauth.len() - 1].to_vec();
        wauth_long.push(b'Z' as u32);
        wauth_long.push(0);
        let wauth_short = to_wbytes(&[b'W' as u32, b'C' as u32, 0]);
        let wauth_empty = to_wbytes(&[0]);
        let mut wauth_bad = wauth.to_vec();
        wauth_bad[5] = b'8' as u32;
        assert_eq!(
            unsafe { f_wcscmp.call(wauth_ok.as_ptr()) },
            0x7ca0_5eb3u32 as i32
        );
        assert_eq!(unsafe { f_wcscmp.call(to_wbytes(&wauth_long).as_ptr()) }, 0);
        assert_eq!(unsafe { f_wcscmp.call(to_wbytes(&wauth_bad).as_ptr()) }, 0);
        assert_eq!(unsafe { f_wcscmp.call(wauth_short.as_ptr()) }, 0);
        assert_eq!(unsafe { f_wcscmp.call(wauth_empty.as_ptr()) }, 0);

        let wmem_ok = to_wbytes(&wmem);
        let mut wmem_bad = wmem.to_vec();
        wmem_bad[7] = b'4' as u32;
        assert_eq!(
            unsafe { f_wmemcmp.call(wmem_ok.as_ptr()) },
            0x8da1_6bc4u32 as i32
        );
        assert_eq!(unsafe { f_wmemcmp.call(to_wbytes(&wmem_bad).as_ptr()) }, 0);
    }

    #[test]
    fn memeq_pf_handles_non_inbounds_gep_and_wide_vector_freeze_select() {
        // 1) Non-inbounds GEP lowered by full-LTO opt -O2 (matches wp_check_license).
        // 2) Wide <8 x i16> + <4 x i16> + freeze + shufflevector + bitcast <8 x i1> to i8
        //    + select i1 %len_eq, i1 %vec_eq, i1 false (matches MSVC std::wstring_view).
        let ir = r#"
define i32 @check_non_inbounds_gep(ptr readonly %p) noinline {
entry:
  %lo = load i64, ptr %p, align 1
  %c0 = icmp eq i64 %lo, 3550131995676177751
  %p8 = getelementptr i8, ptr %p, i64 8
  %hi = load i64, ptr %p8, align 1
  %c1 = icmp eq i64 %hi, 3977328203482838829
  %ok = and i1 %c0, %c1
  %r = select i1 %ok, i32 826366246, i32 0
  ret i32 %r
}

define i32 @check_wide_vec_freeze(ptr readonly %p, i64 %len) noinline {
entry:
  %len_eq = icmp eq i64 %len, 12
  br i1 %len_eq, label %cmp, label %done

cmp:
  %v0 = load <8 x i16>, ptr %p, align 2
  %f0 = freeze <8 x i16> %v0
  %m0 = icmp eq <8 x i16> %f0, <i16 87, i16 83, i16 86, i16 45, i16 55, i16 120, i16 51, i16 113>
  %p16 = getelementptr inbounds nuw i8, ptr %p, i64 16
  %v1 = load <4 x i16>, ptr %p16, align 2
  %f1 = freeze <4 x i16> %v1
  %m1 = icmp eq <4 x i16> %f1, <i16 45, i16 75, i16 57, i16 109>
  %m1w = shufflevector <4 x i1> %m1, <4 x i1> <i1 true, i1 true, i1 true, i1 true>, <8 x i32> <i32 0, i32 1, i32 2, i32 3, i32 4, i32 5, i32 6, i32 7>
  %both = and <8 x i1> %m0, %m1w
  %bits = bitcast <8 x i1> %both to i8
  %all = icmp eq i8 %bits, -1
  %gated = select i1 %len_eq, i1 %all, i1 false
  br label %done

done:
  %ok = phi i1 [ false, %entry ], [ %gated, %cmp ]
  %r = select i1 %ok, i32 655894552, i32 0
  ret i32 %r
}
"#;
        let ctx = Context::create();
        let mut module = parse(&ctx, ir);
        util::set_native_test_target(&module);
        let mut rng = StdRng::seed_from_u64(823);
        let stats = transform_memeq(&mut module, &mut rng).unwrap();
        assert_eq!(stats.sites_transformed, 2);
        assert_eq!(stats.functions_transformed, 2);
        module.verify().unwrap();

        let ir_out = module.print_to_string().to_string();
        for leaked in [
            "3550131995676177751",
            "3977328203482838829",
            "826366246",
            "655894552",
            "i16 87, i16 83, i16 86",
            "i16 45, i16 75, i16 57, i16 109",
        ] {
            assert!(
                !ir_out.contains(leaked),
                "non-inbounds/wide-vec secret {leaked} leaked in IR"
            );
        }

        let ee = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type GepFn = unsafe extern "C" fn(*const u8) -> i32;
        type WsvFn = unsafe extern "C" fn(*const u16, u64) -> i32;
        let f_gep = unsafe { ee.get_function::<GepFn>("check_non_inbounds_gep") }.unwrap();
        let f_wsv = unsafe { ee.get_function::<WsvFn>("check_wide_vec_freeze") }.unwrap();

        let mut buf16 = [0u8; 16];
        buf16[..8].copy_from_slice(&3550131995676177751u64.to_le_bytes());
        buf16[8..].copy_from_slice(&3977328203482838829u64.to_le_bytes());
        assert_eq!(unsafe { f_gep.call(buf16.as_ptr()) }, 826366246);
        buf16[11] ^= 1;
        assert_eq!(unsafe { f_gep.call(buf16.as_ptr()) }, 0);

        let mut wbuf: [u16; 12] = [87, 83, 86, 45, 55, 120, 51, 113, 45, 75, 57, 109];
        assert_eq!(unsafe { f_wsv.call(wbuf.as_ptr(), 12) }, 655894552);
        // Short-circuit safety: wrong length with null pointer must never dereference.
        assert_eq!(unsafe { f_wsv.call(std::ptr::null(), 5) }, 0);
        wbuf[10] ^= 1;
        assert_eq!(unsafe { f_wsv.call(wbuf.as_ptr(), 12) }, 0);
    }

    #[test]
    fn memeq_pf_folds_proven_short_circuit_wide_chain_and_skips_unproven() {
        // 1) MSVC std::wstring SSO/heap layout: local alloca holding 16B inline buffer/heap ptr,
        //    length at +16, capacity at +24, dominating `icmp eq %len, 8`, followed by an 8-BB
        //    short-circuit `select` + `load i16` + `icmp eq` chain -> must fold into RSA-512.
        // 2) Unproven raw-pointer 8-BB short-circuit `i16` chain without dereferenceability or
        //    length proof -> must be conservatively skipped to preserve memory safety.
        let ir = r#"
define i32 @check_sso_wstring_chain(ptr readonly %src, i64 %len, i64 %cap) noinline {
entry:
  %sso = alloca [32 x i8], align 8
  %is_heap = icmp ugt i64 %cap, 7
  br i1 %is_heap, label %store_heap, label %store_inline

store_heap:
  store ptr %src, ptr %sso, align 8
  br label %setup_meta

store_inline:
  %v0 = load <8 x i16>, ptr %src, align 2
  store <8 x i16> %v0, ptr %sso, align 8
  br label %setup_meta

setup_meta:
  %lenp = getelementptr inbounds i8, ptr %sso, i64 16
  store i64 %len, ptr %lenp, align 8
  %capp = getelementptr inbounds i8, ptr %sso, i64 24
  store i64 %cap, ptr %capp, align 8
  %rd_len = load i64, ptr %lenp, align 8
  %len_ok = icmp eq i64 %rd_len, 8
  br i1 %len_ok, label %bb0, label %miss

bb0:
  %rd_cap = load i64, ptr %capp, align 8
  %heap0 = icmp ugt i64 %rd_cap, 7
  %hp0 = load ptr, ptr %sso, align 8
  %base0 = select i1 %heap0, ptr %hp0, ptr %sso
  %c0 = load i16, ptr %base0, align 2
  %k0 = icmp eq i16 %c0, 87
  br i1 %k0, label %bb1, label %miss

bb1:
  %base1 = select i1 %heap0, ptr %hp0, ptr %sso
  %p1 = getelementptr inbounds i8, ptr %base1, i64 2
  %c1 = load i16, ptr %p1, align 2
  %k1 = icmp eq i16 %c1, 83
  br i1 %k1, label %bb2, label %miss

bb2:
  %base2 = select i1 %heap0, ptr %hp0, ptr %sso
  %p2 = getelementptr inbounds i8, ptr %base2, i64 4
  %c2 = load i16, ptr %p2, align 2
  %k2 = icmp eq i16 %c2, 79
  br i1 %k2, label %bb3, label %miss

bb3:
  %base3 = select i1 %heap0, ptr %hp0, ptr %sso
  %p3 = getelementptr inbounds i8, ptr %base3, i64 6
  %c3 = load i16, ptr %p3, align 2
  %k3 = icmp eq i16 %c3, 45
  br i1 %k3, label %bb4, label %miss

bb4:
  %base4 = select i1 %heap0, ptr %hp0, ptr %sso
  %p4 = getelementptr inbounds i8, ptr %base4, i64 8
  %c4 = load i16, ptr %p4, align 2
  %k4 = icmp eq i16 %c4, 57
  br i1 %k4, label %bb5, label %miss

bb5:
  %base5 = select i1 %heap0, ptr %hp0, ptr %sso
  %p5 = getelementptr inbounds i8, ptr %base5, i64 10
  %c5 = load i16, ptr %p5, align 2
  %k5 = icmp eq i16 %c5, 113
  br i1 %k5, label %bb6, label %miss

bb6:
  %base6 = select i1 %heap0, ptr %hp0, ptr %sso
  %p6 = getelementptr inbounds i8, ptr %base6, i64 12
  %c6 = load i16, ptr %p6, align 2
  %k6 = icmp eq i16 %c6, 52
  br i1 %k6, label %bb7, label %miss

bb7:
  %base7 = select i1 %heap0, ptr %hp0, ptr %sso
  %p7 = getelementptr inbounds i8, ptr %base7, i64 14
  %c7 = load i16, ptr %p7, align 2
  %k7 = icmp eq i16 %c7, 122
  br i1 %k7, label %hit, label %miss

hit:
  ret i32 -1640531527

miss:
  ret i32 0
}

define i32 @check_unproven_chain(ptr readonly %p) noinline {
entry:
  %c0 = load i16, ptr %p, align 2
  %k0 = icmp eq i16 %c0, 65
  br i1 %k0, label %b1, label %miss
b1:
  %p1 = getelementptr inbounds i8, ptr %p, i64 2
  %c1 = load i16, ptr %p1, align 2
  %k1 = icmp eq i16 %c1, 66
  br i1 %k1, label %b2, label %miss
b2:
  %p2 = getelementptr inbounds i8, ptr %p, i64 4
  %c2 = load i16, ptr %p2, align 2
  %k2 = icmp eq i16 %c2, 67
  br i1 %k2, label %b3, label %miss
b3:
  %p3 = getelementptr inbounds i8, ptr %p, i64 6
  %c3 = load i16, ptr %p3, align 2
  %k3 = icmp eq i16 %c3, 68
  br i1 %k3, label %hit, label %miss
hit:
  ret i32 305419896
miss:
  ret i32 0
}
"#;
        let ctx = Context::create();
        let mut module = parse(&ctx, ir);
        util::set_native_test_target(&module);
        let mut rng = StdRng::seed_from_u64(839);
        let stats = transform_memeq(&mut module, &mut rng).unwrap();
        assert_eq!(stats.sites_transformed, 1);
        assert_eq!(stats.functions_transformed, 1);
        module.verify().unwrap();

        let sso_ir = module
            .get_function("check_sso_wstring_chain")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(sso_ir.contains("@__lyra_pf_memeq"));
        assert!(!sso_ir.contains("-1640531527"));
        let unproven_ir = module
            .get_function("check_unproven_chain")
            .unwrap()
            .print_to_string()
            .to_string();
        assert!(!unproven_ir.contains("@__lyra_pf_memeq"));

        let ee = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type SsoFn = unsafe extern "C" fn(*const u16, u64, u64) -> i32;
        let f_sso = unsafe { ee.get_function::<SsoFn>("check_sso_wstring_chain") }.unwrap();
        let mut wbuf: [u16; 8] = [87, 83, 79, 45, 57, 113, 52, 122];
        // Both inline SSO (cap=7) and heap (cap=15) paths match and reject identically.
        assert_eq!(
            unsafe { f_sso.call(wbuf.as_ptr(), 8, 7) },
            0x9e37_79b9u32 as i32
        );
        assert_eq!(
            unsafe { f_sso.call(wbuf.as_ptr(), 8, 15) },
            0x9e37_79b9u32 as i32
        );
        assert_eq!(unsafe { f_sso.call(wbuf.as_ptr(), 7, 7) }, 0);
        wbuf[4] ^= 1;
        assert_eq!(unsafe { f_sso.call(wbuf.as_ptr(), 8, 7) }, 0);
        assert_eq!(unsafe { f_sso.call(wbuf.as_ptr(), 8, 15) }, 0);
    }

    #[test]
    fn constant_blind_handles_fmuladd_fma_fp_vectors_and_int_vectors() {
        let ir = r#"
declare double @llvm.fmuladd.f64(double, double, double)
declare <2 x double> @llvm.fma.v2f64(<2 x double>, <2 x double>, <2 x double>)

define double @fp_fma_and_simd(double %x, <2 x double> %v, <4 x float> %fv) noinline {
entry:
  %a0 = call double @llvm.fmuladd.f64(double %x, double 0x3ff3be76c8b43958, double 0x3fe62e42fefa39ef)
  %a1 = fmul double %a0, 0x3fd34413509f79ff
  %a2 = fadd double %a1, 0x3fc5555555555555
  %a3 = fmul double %a2, 0x3fb999999999999a
  %a4 = fadd double %a3, 0x3fa745d1745d1746
  %a5 = fmul double %a4, 0x3f9123456789abcd
  %a6 = fadd double %a5, 0x3f823456789abcde
  %a7 = fmul double %a6, 0x3f73456789abcdef
  %a8 = fadd double %a7, 0x3f6456789abcdef1
  %vd = call <2 x double> @llvm.fma.v2f64(<2 x double> %v, <2 x double> <double 0x3ff51eb851eb851f, double 0x3fe999999999999a>, <2 x double> <double 0x3fd5555555555555, double 0x3fc999999999999a>)
  %vf = fmul <4 x float> %fv, <float 0x3fb99999a0000000, float 0x3fc5555560000000, float 0x3fd3441360000000, float 0x3fe62e4300000000>
  %d0 = extractelement <2 x double> %vd, i32 0
  %d1 = extractelement <2 x double> %vd, i32 1
  %f0 = extractelement <4 x float> %vf, i32 0
  %f3 = extractelement <4 x float> %vf, i32 3
  %fd0 = fpext float %f0 to double
  %fd3 = fpext float %f3 to double
  %s0 = fadd double %a8, %d0
  %s1 = fadd double %s0, %d1
  %s2 = fadd double %s1, %fd0
  %s3 = fadd double %s2, %fd3
  ret double %s3
}

define i32 @int_simd_and_splat(<4 x i32> %a, <8 x i16> %b) noinline {
entry:
  %v0 = xor <4 x i32> %a, <i32 324508639, i32 610839776, i32 916255320, i32 1220490908>
  %v1 = add <4 x i32> %v0, splat (i32 7)
  %w0 = xor <8 x i16> %b, <i16 4660, i16 8738, i16 13107, i16 17476, i16 21845, i16 26214, i16 30583, i16 31234>
  %e0 = extractelement <4 x i32> %v1, i32 0
  %e3 = extractelement <4 x i32> %v1, i32 3
  %we0 = extractelement <8 x i16> %w0, i32 0
  %we7 = extractelement <8 x i16> %w0, i32 7
  %wz0 = zext i16 %we0 to i32
  %wz7 = zext i16 %we7 to i32
  %r0 = add i32 %e0, %e3
  %r1 = xor i32 %r0, %wz0
  %r2 = add i32 %r1, %wz7
  ret i32 %r2
}
"#;
        let ctx = Context::create();
        let plain = parse(&ctx, ir);
        util::set_native_test_target(&plain);
        let plain_ee = plain
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();

        let mut obf = parse(&ctx, ir);
        util::set_native_test_target(&obf);
        let marker = ctx.get_kind_id(MARKER);
        let fp_marker = ctx.get_kind_id(FP_MARKER);

        let int_t = transform(&ctx, &mut obf, &mut StdRng::seed_from_u64(501), None).unwrap();
        let fp_t = transform_fp(&ctx, &mut obf, &mut StdRng::seed_from_u64(502), None).unwrap();
        obf.verify().unwrap();

        // 13 high-entropy FP sites (10 scalars including both fmuladd constants + 3 SIMD vectors)
        // must all be blinded under TIER3_FUNCTION_LIMIT (24), with 1:1 retained_fp parity.
        assert_eq!(fp_t, 13);
        let retained_fp_total: usize = obf.get_functions().map(|f| retained_fp(f, fp_marker)).sum();
        assert_eq!(retained_fp_total, fp_t);

        // Both non-splat integer vectors must be blinded while splat (i32 7) is skipped,
        // preserving exact 1:1 `retained(f, marker) == transformed` invariant.
        assert_eq!(int_t, 2);
        let retained_int_total: usize = obf.get_functions().map(|f| retained(f, marker)).sum();
        assert_eq!(retained_int_total, int_t);

        let ir_out = obf.print_to_string().to_string();
        for leaked in [
            "0x3FF3BE76C8B43958",
            "0x3FE62E42FEFA39EF",
            "0x3FF51EB851EB851F",
            "0x3FD5555555555555",
            "324508639",
            "1220490908",
            "i16 4660, i16 8738",
        ] {
            assert!(
                !ir_out.contains(leaked),
                "FP/SIMD/int-vector secret {leaked} leaked in IR"
            );
        }
        assert!(
            ir_out.contains("splat (i32 7)"),
            "uniform small integer splat must remain unblinded"
        );

        // Second pass must be idempotent for both int and FP blinding.
        assert_eq!(
            transform(&ctx, &mut obf, &mut StdRng::seed_from_u64(503), None).unwrap(),
            0
        );
        assert_eq!(
            transform_fp(&ctx, &mut obf, &mut StdRng::seed_from_u64(504), None).unwrap(),
            0
        );

        // Execute wrapper via MCJIT to avoid SIMD ABI quirks across architectures.
        let harness = r#"
define i64 @run_fp_bits(double %x) {
entry:
  %v0 = insertelement <2 x double> poison, double %x, i32 0
  %v1 = insertelement <2 x double> %v0, double 2.25, i32 1
  %xf = fptrunc double %x to float
  %f0 = insertelement <4 x float> poison, float %xf, i32 0
  %f1 = insertelement <4 x float> %f0, float 1.25, i32 1
  %f2 = insertelement <4 x float> %f1, float -0.5, i32 2
  %f3 = insertelement <4 x float> %f2, float 3.5, i32 3
  %r = call double @fp_fma_and_simd(double %x, <2 x double> %v1, <4 x float> %f3)
  %b = bitcast double %r to i64
  ret i64 %b
}

define i32 @run_int(i32 %x) {
entry:
  %a0 = insertelement <4 x i32> poison, i32 %x, i32 0
  %a1 = insertelement <4 x i32> %a0, i32 11, i32 1
  %a2 = insertelement <4 x i32> %a1, i32 22, i32 2
  %a3 = insertelement <4 x i32> %a2, i32 %x, i32 3
  %x16 = trunc i32 %x to i16
  %b0 = insertelement <8 x i16> poison, i16 %x16, i32 0
  %b1 = insertelement <8 x i16> %b0, i16 1, i32 1
  %b2 = insertelement <8 x i16> %b1, i16 2, i32 2
  %b3 = insertelement <8 x i16> %b2, i16 3, i32 3
  %b4 = insertelement <8 x i16> %b3, i16 4, i32 4
  %b5 = insertelement <8 x i16> %b4, i16 5, i32 5
  %b6 = insertelement <8 x i16> %b5, i16 6, i32 6
  %b7 = insertelement <8 x i16> %b6, i16 %x16, i32 7
  %r = call i32 @int_simd_and_splat(<4 x i32> %a3, <8 x i16> %b7)
  ret i32 %r
}
"#;
        let full_ir = format!("{ir}\n{harness}");
        let plain2 = parse(&ctx, &full_ir);
        util::set_native_test_target(&plain2);
        let mut obf2 = parse(&ctx, &full_ir);
        util::set_native_test_target(&obf2);
        transform(&ctx, &mut obf2, &mut StdRng::seed_from_u64(501), None).unwrap();
        transform_fp(&ctx, &mut obf2, &mut StdRng::seed_from_u64(502), None).unwrap();
        obf2.verify().unwrap();
        drop(plain_ee);
        let pe = plain2
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        let oe = obf2
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type FpBitsFn = unsafe extern "C" fn(f64) -> u64;
        type IntRunFn = unsafe extern "C" fn(i32) -> i32;
        let p_fp = unsafe { pe.get_function::<FpBitsFn>("run_fp_bits") }.unwrap();
        let o_fp = unsafe { oe.get_function::<FpBitsFn>("run_fp_bits") }.unwrap();
        let p_int = unsafe { pe.get_function::<IntRunFn>("run_int") }.unwrap();
        let o_int = unsafe { oe.get_function::<IntRunFn>("run_int") }.unwrap();
        for &x in &[-3.25f64, 0.0, 1.5, 42.125] {
            assert_eq!(unsafe { o_fp.call(x) }, unsafe { p_fp.call(x) });
        }
        for &x in &[-123456i32, 0, 1, 0x1234_5678] {
            assert_eq!(unsafe { o_int.call(x) }, unsafe { p_int.call(x) });
        }
    }

    #[test]
    fn memeq_pf_dark_key_binds_through_zext_freeze_and_critical_edge_phis() {
        // Regressions surfaced by live blind testing (`idiomauth` Linux):
        // 1) `zext i1 -> freeze i32 -> icmp eq i32, 0 -> select i1, TOK, 0`
        //    (Clang `-O2` libstdc++ `std::string` SSO/heap compare) plus direct `freeze i1`.
        // 2) Critical match edge `br i1 %eq, label %merge, label %miss` directly into a
        //    multi-predecessor merge block with `phi i32 [ TOK, %cmp_bb ]` (plus a sibling
        //    non-integer `ptr` PHI to prove all PHIs rewrite cleanly), across `i128`
        //    (`std::string_view`) and chained `strncmp` + `strcmp`.
        let sso_lo = u64::from_le_bytes(*b"sso-11b-");
        let sso_hi = u64::from_le_bytes(*b"-11b-k7x");
        let ir = format!(
            r#"
@.str.pref = private unnamed_addr constant [11 x i8] c"pref-7x4z-\00", align 1
@.str.tail = private unnamed_addr constant [7 x i8] c"tail99\00", align 1

declare i32 @strncmp(ptr, ptr, i64)
declare i32 @strcmp(ptr, ptr)

define range(i32 0, 1100146084) i32 @check_zext_freeze_select(ptr readonly %p) noinline {{
entry:
  %lo = load i64, ptr %p, align 1
  %x0 = xor i64 %lo, {sso_lo}
  %p3 = getelementptr i8, ptr %p, i64 3
  %hi = load i64, ptr %p3, align 1
  %x1 = xor i64 %hi, {sso_hi}
  %or = or i64 %x0, %x1
  %ne = icmp ne i64 %or, 0
  %ext = zext i1 %ne to i32
  %frz = freeze i32 %ext
  %eq = icmp eq i32 %frz, 0
  %eq_f = freeze i1 %eq
  %tok = select i1 %eq_f, i32 1100146083, i32 0
  ret i32 %tok
}}

define range(i32 0, 1672742854) i32 @check_critical_edge_i128_and_ptr_phi(ptr readonly %p, i64 %len) noinline {{
entry:
  %is_null = icmp eq ptr %p, null
  br i1 %is_null, label %merge, label %check_len

check_len:
  %len_ok = icmp eq i64 %len, 16
  br i1 %len_ok, label %cmp_bb, label %miss

cmp_bb:
  %v = load i128, ptr %p, align 1
  %ne = icmp ne i128 %v, 44162780690261379780106968901243205235
  %z = zext i1 %ne to i32
  %eq = icmp eq i32 %z, 0
  br i1 %eq, label %merge, label %miss

miss:
  br label %merge

merge:
  %keep_ptr = phi ptr [ null, %entry ], [ %p, %miss ], [ %p, %cmp_bb ]
  %res = phi i32 [ 0, %entry ], [ 0, %miss ], [ 1672742853, %cmp_bb ]
  %nonnull = icmp ne ptr %keep_ptr, null
  %out = select i1 %nonnull, i32 %res, i32 0
  ret i32 %out
}}

define range(i32 -2049562137, 1) i32 @check_critical_edge_strncmp_chain(ptr readonly %s) noinline {{
entry:
  %is_null = icmp eq ptr %s, null
  br i1 %is_null, label %merge, label %chk1

chk1:
  %c1 = call i32 @strncmp(ptr %s, ptr @.str.pref, i64 10)
  %eq1 = icmp eq i32 %c1, 0
  br i1 %eq1, label %chk2, label %miss

chk2:
  %p10 = getelementptr inbounds nuw i8, ptr %s, i64 10
  %c2 = call i32 @strcmp(ptr %p10, ptr @.str.tail)
  %eq2 = icmp eq i32 %c2, 0
  br i1 %eq2, label %merge, label %miss

miss:
  br label %merge

merge:
  %res = phi i32 [ 0, %entry ], [ 0, %miss ], [ -2049562137, %chk2 ]
  ret i32 %res
}}
"#
        );
        let ctx = Context::create();
        let mut module = parse(&ctx, &ir);
        util::set_native_test_target(&module);
        let mut rng = StdRng::seed_from_u64(935);
        let stats = transform_memeq(&mut module, &mut rng).unwrap();
        assert_eq!(stats.sites_transformed, 4);
        assert_eq!(stats.functions_transformed, 3);
        module.verify().unwrap();

        let ir_out = module.print_to_string().to_string();
        for fn_name in [
            "check_zext_freeze_select",
            "check_critical_edge_i128_and_ptr_phi",
            "check_critical_edge_strncmp_chain",
        ] {
            let fn_ir = module
                .get_function(fn_name)
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                fn_ir.contains("pf.dk.um") && fn_ir.contains("pf.dk.bind"),
                "{fn_name} must dark-key bind its gated return token:\n{fn_ir}"
            );
            assert!(
                !fn_ir.contains("range(i32"),
                "{fn_name} must strip return range(...) attribute after dark-key binding:\n{fn_ir}"
            );
        }
        assert!(
            ir_out.contains("pf.dk.edge:"),
            "critical match edges must split into dedicated pf.dk.edge landing blocks"
        );
        for leaked in [
            "1100146083",
            "1672742853",
            "-2049562137",
            "pref-7x4z-",
            "tail99",
        ] {
            assert!(
                !ir_out.contains(leaked),
                "dark-bound token or string {leaked} leaked in plaintext IR"
            );
        }

        let ee = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type PtrFn = unsafe extern "C" fn(*const u8) -> i32;
        type PtrLenFn = unsafe extern "C" fn(*const u8, u64) -> i32;
        let f_frz = unsafe { ee.get_function::<PtrFn>("check_zext_freeze_select") }.unwrap();
        let f_sv =
            unsafe { ee.get_function::<PtrLenFn>("check_critical_edge_i128_and_ptr_phi") }.unwrap();
        let f_nc =
            unsafe { ee.get_function::<PtrFn>("check_critical_edge_strncmp_chain") }.unwrap();

        let mut buf11 = *b"sso-11b-k7x";
        assert_eq!(unsafe { f_frz.call(buf11.as_ptr()) }, 1100146083);
        buf11[9] ^= 1;
        assert_eq!(unsafe { f_frz.call(buf11.as_ptr()) }, 0);

        let mut sv16 = 44162780690261379780106968901243205235u128.to_le_bytes();
        assert_eq!(unsafe { f_sv.call(sv16.as_ptr(), 16) }, 1672742853);
        assert_eq!(unsafe { f_sv.call(sv16.as_ptr(), 15) }, 0);
        assert_eq!(unsafe { f_sv.call(std::ptr::null(), 16) }, 0);
        sv16[12] ^= 1;
        assert_eq!(unsafe { f_sv.call(sv16.as_ptr(), 16) }, 0);

        assert_eq!(
            unsafe { f_nc.call(b"pref-7x4z-tail99\0".as_ptr()) },
            -2049562137
        );
        assert_eq!(unsafe { f_nc.call(b"pref-7x4z-tail98\0".as_ptr()) }, 0);
        assert_eq!(unsafe { f_nc.call(b"pref-7x4z-tail99X\0".as_ptr()) }, 0);
        assert_eq!(unsafe { f_nc.call(b"pref\0".as_ptr()) }, 0);
        assert_eq!(unsafe { f_nc.call(std::ptr::null()) }, 0);
    }

    #[test]
    fn memeq_pf_folds_constant_time_and_early_exit_comparison_loops() {
        // 1) Constant-time i8 XOR-OR accumulator loop (32B).
        // 2) Constant-time widening zext i8 -> i16 XOR-OR accumulator loop (17B vs [18 x i16]).
        // 3) Proven early-exit 2-BB i16 comparison loop (dereferenceable(40)) with critical-edge
        //    merge PHI -> dark-key bound via LatchBB.
        // 4) Unproven early-exit 2-BB loop (no dereferenceability proof) -> skipped for memory safety.
        // 5) Volatile-bounded constant-time loop -> skipped to preserve volatile semantics.
        let u16_vals: Vec<u16> = b"W16-KEY-9f4c-2a7e\0".iter().map(|&b| b as u16).collect();
        let u16_init = u16_vals
            .iter()
            .map(|v| format!("i16 {v}"))
            .collect::<Vec<_>>()
            .join(", ");
        let u16_20_vals: Vec<u16> = b"U16-CT-8k4m-2q7x-9v!".iter().map(|&b| b as u16).collect();
        let u16_20_init = u16_20_vals
            .iter()
            .map(|v| format!("i16 {v}"))
            .collect::<Vec<_>>()
            .join(", ");
        let ir = format!(
            r#"
@CT_KEY_32 = private unnamed_addr constant [32 x i8] c"CT-KEY-32-9q4w7e2r8t5y1u6i3o0p!#", align 1
@WIDE_U16_KEY = internal unnamed_addr constant [18 x i16] [{u16_init}], align 2
@U16_20_KEY = internal unnamed_addr constant [20 x i16] [{u16_20_init}], align 2
@UNPROVEN_KEY = internal unnamed_addr constant [8 x i16] [i16 65, i16 66, i16 67, i16 68, i16 69, i16 70, i16 71, i16 72], align 2
@VOL_KEY = internal unnamed_addr constant [8 x i8] c"VOL-1234", align 1

define range(i32 0, 1100146084) i32 @ct_eq_u8_32(ptr readonly %p) noinline {{
entry:
  br label %loop

loop:
  %i = phi i64 [ 0, %entry ], [ %inext, %loop ]
  %diff = phi i32 [ 0, %entry ], [ %dnext, %loop ]
  %vp = getelementptr inbounds nuw i8, ptr %p, i64 %i
  %v = load i8, ptr %vp, align 1
  %kp = getelementptr inbounds nuw i8, ptr @CT_KEY_32, i64 %i
  %k = load i8, ptr %kp, align 1
  %x = xor i8 %k, %v
  %xz = zext i8 %x to i32
  %dnext = or i32 %diff, %xz
  %inext = add nuw nsw i64 %i, 1
  %done = icmp eq i64 %inext, 32
  br i1 %done, label %exit, label %loop

exit:
  %eq = icmp eq i32 %dnext, 0
  %res = select i1 %eq, i32 1100146083, i32 0
  ret i32 %res
}}

define range(i32 -1763230984, 1) i32 @ct_eq_wide_u16_zext(ptr readonly %p) noinline {{
entry:
  br label %loop

loop:
  %i = phi i64 [ 0, %entry ], [ %inext, %loop ]
  %diff = phi i32 [ 0, %entry ], [ %dnext, %loop ]
  %vp = getelementptr inbounds nuw i8, ptr %p, i64 %i
  %v = load i8, ptr %vp, align 1
  %kp = getelementptr inbounds nuw [2 x i8], ptr @WIDE_U16_KEY, i64 %i
  %k = load i16, ptr %kp, align 2
  %vz = zext i8 %v to i16
  %x = xor i16 %k, %vz
  %xz = zext i16 %x to i32
  %dnext = or i32 %diff, %xz
  %inext = add nuw nsw i64 %i, 1
  %done = icmp eq i64 %inext, 17
  br i1 %done, label %exit, label %loop

exit:
  %eq = icmp eq i32 %dnext, 0
  %res = select i1 %eq, i32 -1763230984, i32 0
  ret i32 %res
}}

define range(i32 0, 1959074007) i32 @early_exit_u16_20(ptr readonly dereferenceable(40) %p, i64 %n) noinline nofree nosync {{
entry:
  %okn = icmp eq i64 %n, 20
  br i1 %okn, label %hdr, label %done

hdr:
  %i = phi i64 [ 0, %entry ], [ %inext, %latch ]
  %vp = getelementptr inbounds nuw [2 x i8], ptr %p, i64 %i
  %v = load i16, ptr %vp, align 2
  %kp = getelementptr inbounds nuw [2 x i8], ptr @U16_20_KEY, i64 %i
  %k = load i16, ptr %kp, align 2
  %eq = icmp eq i16 %v, %k
  br i1 %eq, label %latch, label %done

latch:
  %inext = add nuw nsw i64 %i, 1
  %fin = icmp eq i64 %inext, 20
  br i1 %fin, label %done, label %hdr

done:
  %res = phi i32 [ 0, %entry ], [ 1959074006, %latch ], [ 0, %hdr ]
  ret i32 %res
}}

define i32 @early_exit_unproven(ptr readonly %p) noinline {{
entry:
  br label %hdr

hdr:
  %i = phi i64 [ 0, %entry ], [ %inext, %latch ]
  %vp = getelementptr inbounds nuw [2 x i8], ptr %p, i64 %i
  %v = load i16, ptr %vp, align 2
  %kp = getelementptr inbounds nuw [2 x i8], ptr @UNPROVEN_KEY, i64 %i
  %k = load i16, ptr %kp, align 2
  %eq = icmp eq i16 %v, %k
  br i1 %eq, label %latch, label %done

latch:
  %inext = add nuw nsw i64 %i, 1
  %fin = icmp eq i64 %inext, 8
  br i1 %fin, label %done, label %hdr

done:
  %res = phi i32 [ 305419896, %latch ], [ 0, %hdr ]
  ret i32 %res
}}

define i32 @ct_eq_volatile_bound(ptr readonly %p) noinline {{
entry:
  %slot = alloca i64, align 8
  store volatile i64 8, ptr %slot, align 8
  br label %loop

loop:
  %i = phi i64 [ 0, %entry ], [ %inext, %loop ]
  %diff = phi i32 [ 0, %entry ], [ %dnext, %loop ]
  %vp = getelementptr inbounds nuw i8, ptr %p, i64 %i
  %v = load i8, ptr %vp, align 1
  %kp = getelementptr inbounds nuw i8, ptr @VOL_KEY, i64 %i
  %k = load i8, ptr %kp, align 1
  %x = xor i8 %k, %v
  %xz = zext i8 %x to i32
  %dnext = or i32 %diff, %xz
  %inext = add nuw nsw i64 %i, 1
  %bound = load volatile i64, ptr %slot, align 8
  %cont = icmp ult i64 %inext, %bound
  br i1 %cont, label %loop, label %exit

exit:
  %eq = icmp eq i32 %dnext, 0
  %res = select i1 %eq, i32 42424242, i32 0
  ret i32 %res
}}
"#
        );
        let ctx = Context::create();
        let mut module = parse(&ctx, &ir);
        util::set_native_test_target(&module);
        let mut rng = StdRng::seed_from_u64(936);
        let stats = transform_memeq(&mut module, &mut rng).unwrap();
        assert_eq!(stats.sites_transformed, 3);
        assert_eq!(stats.functions_transformed, 3);
        module.verify().unwrap();

        let ir_out = module.print_to_string().to_string();
        for fn_name in ["ct_eq_u8_32", "ct_eq_wide_u16_zext", "early_exit_u16_20"] {
            let fn_ir = module
                .get_function(fn_name)
                .unwrap()
                .print_to_string()
                .to_string();
            assert!(
                fn_ir.contains("@__lyra_pf_memeq")
                    && fn_ir.contains("pf.dk.um")
                    && fn_ir.contains("pf.dk.bind"),
                "{fn_name} must fold into RSA-512 memeq_pf with dark-key binding:\n{fn_ir}"
            );
            assert!(
                !fn_ir.contains("range(i32"),
                "{fn_name} must strip return range(...) attr"
            );
        }
        // Unproven early-exit and volatile-bounded loops must stay untransformed.
        assert!(!module
            .get_function("early_exit_unproven")
            .unwrap()
            .print_to_string()
            .to_string()
            .contains("@__lyra_pf_memeq"));
        assert!(!module
            .get_function("ct_eq_volatile_bound")
            .unwrap()
            .print_to_string()
            .to_string()
            .contains("@__lyra_pf_memeq"));
        // Dead constant equality globals and plaintext tokens must vanish.
        for leaked in [
            "CT-KEY-32-9q4w7e2r8t5y1u6i3o0p!#",
            "@CT_KEY_32",
            "@WIDE_U16_KEY",
            "@U16_20_KEY",
            "1100146083",
            "-1763230984",
            "1959074006",
        ] {
            assert!(
                !ir_out.contains(leaked),
                "folded loop global or token {leaked} leaked in IR"
            );
        }

        let ee = module
            .create_jit_execution_engine(OptimizationLevel::Aggressive)
            .unwrap();
        type PtrFn = unsafe extern "C" fn(*const u8) -> i32;
        type Ptr16LenFn = unsafe extern "C" fn(*const u16, u64) -> i32;
        let f_u8 = unsafe { ee.get_function::<PtrFn>("ct_eq_u8_32") }.unwrap();
        let f_u16z = unsafe { ee.get_function::<PtrFn>("ct_eq_wide_u16_zext") }.unwrap();
        let f_ee = unsafe { ee.get_function::<Ptr16LenFn>("early_exit_u16_20") }.unwrap();

        let mut b32 = *b"CT-KEY-32-9q4w7e2r8t5y1u6i3o0p!#";
        assert_eq!(unsafe { f_u8.call(b32.as_ptr()) }, 1100146083);
        b32[31] ^= 1;
        assert_eq!(unsafe { f_u8.call(b32.as_ptr()) }, 0);

        let mut b17 = *b"W16-KEY-9f4c-2a7e";
        assert_eq!(unsafe { f_u16z.call(b17.as_ptr()) }, -1763230984);
        b17[8] ^= 1;
        assert_eq!(unsafe { f_u16z.call(b17.as_ptr()) }, 0);

        let mut w20 = u16_20_vals.clone();
        assert_eq!(unsafe { f_ee.call(w20.as_ptr(), 20) }, 1959074006);
        assert_eq!(unsafe { f_ee.call(w20.as_ptr(), 19) }, 0);
        w20[19] ^= 1;
        assert_eq!(unsafe { f_ee.call(w20.as_ptr(), 20) }, 0);
    }
}
