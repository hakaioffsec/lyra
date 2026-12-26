// Copyright (c) 2025 Hakai Offensive Security.
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU General Public License as published by the
// Free Software Foundation, either version 3 or (at your option) any later
// version. See LICENSE and the generated-output permission in LICENSE-EXCEPTION.md.
//
// Obfuscation passes.
//
// Passes are opt-in; see ROADMAP.md for supported subsets and measured limits.
// String encryption changes selected globals, block shuffle changes layout,
// indirect branches/calls change selected control transfers, MBA rewrites only
// proven-defined scalar integer expressions, and constant blinding decodes literals.
//
// The old BCF, CFF and instruction-substitution implementations were removed for
// correctness reasons. Bounded flattening and opaque predicates are independent;
// opaque predicates mask existing conditions without shared-global BCF or fake edges.

pub mod advanced_mba;
pub mod arg_encode;
pub mod array_encoding;
pub mod block_duplicate;
pub mod block_outline;
pub mod constant_blinding;
pub mod control_flow_flatten;
mod coverage;
pub mod function_clone;
pub mod function_merge;
pub mod gep_offset;
pub mod import_obfuscation;
pub mod indirect_branch;
pub mod indirect_call;
pub mod indirect_global;
mod integer_decoder;
pub mod mba;
pub mod nonlinear_mba;
pub mod opaque_predicates;
pub mod opaque_symbols;
pub mod seed;
pub mod shuffle_blocks;
pub mod string_encryption;
pub mod util;
pub mod virtualization;

use anyhow::Result;
use inkwell::context::Context;
use inkwell::module::Module;
use llvm_sys::prelude::LLVMValueRef;
use std::collections::{HashMap, HashSet};

pub struct Obfuscator<'ctx> {
    pub context: &'ctx Context,
    pub module: Module<'ctx>,
}

impl<'ctx> Obfuscator<'ctx> {
    pub fn apply_import_obfuscation(
        &mut self,
        mappings: &[import_obfuscation::ImportMapping],
    ) -> Result<()> {
        import_obfuscation::apply(self.context, &mut self.module, mappings)
    }

    pub fn apply_array_encoding(&mut self, indexed: bool) -> Result<()> {
        array_encoding::apply_with_options(self.context, &mut self.module, indexed)
    }

    pub fn apply_string_encryption(
        &mut self,
        wide_globals: &[String],
        lazy: bool,
        stack: bool,
    ) -> Result<()> {
        string_encryption::apply_with_mode(
            self.context,
            &mut self.module,
            wide_globals,
            lazy,
            stack,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_virtualization_with_outline(
        &mut self,
        superinstructions: bool,
        handler_diversify: bool,
        keyed_bytecode: bool,
        handler_nonlinear: bool,
        opaque_dispatch: bool,
        threaded_dispatch: bool,
        skip_loops: bool,
        outline_loops: bool,
        max_functions: usize,
    ) -> Result<()> {
        let _ = self.apply_virtualization_with_forced_and_outline(
            superinstructions,
            handler_diversify,
            keyed_bytecode,
            handler_nonlinear,
            opaque_dispatch,
            threaded_dispatch,
            skip_loops,
            outline_loops,
            max_functions,
            &HashSet::new(),
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_virtualization_with_forced_and_outline(
        &mut self,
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
        virtualization::apply_with_forced_and_outline(
            self.context,
            &mut self.module,
            superinstructions,
            handler_diversify,
            keyed_bytecode,
            handler_nonlinear,
            opaque_dispatch,
            threaded_dispatch,
            skip_loops,
            outline_loops,
            max_functions,
            forced_vm,
        )
    }

    pub fn apply_function_clone(&mut self) -> Result<()> {
        function_clone::apply(self.context, &mut self.module)?;
        Ok(())
    }

    pub fn apply_function_merge(&mut self, heterogeneous: bool) -> Result<()> {
        function_merge::apply_with_options(self.context, &mut self.module, heterogeneous)?;
        Ok(())
    }

    pub fn apply_arg_encode(&mut self, pack: bool) -> Result<()> {
        arg_encode::apply_with_options(self.context, &mut self.module, pack)?;
        Ok(())
    }

    pub fn apply_block_outline(&mut self) -> Result<()> {
        block_outline::apply(self.context, &mut self.module)?;
        Ok(())
    }

    pub fn apply_block_duplicate(&mut self) -> Result<()> {
        block_duplicate::apply(self.context, &mut self.module)?;
        Ok(())
    }

    pub fn apply_opaque_predicates(&mut self, coupled: bool) -> Result<()> {
        opaque_predicates::apply_with_options(self.context, &mut self.module, coupled)?;
        Ok(())
    }

    pub fn apply_control_flow_flatten(&mut self, keyed: bool, distributed: bool) -> Result<()> {
        control_flow_flatten::apply_with_options(
            self.context,
            &mut self.module,
            keyed,
            distributed,
        )?;
        Ok(())
    }

    pub(crate) fn apply_control_flow_flatten_with_report(
        &mut self,
        keyed: bool,
        distributed: bool,
    ) -> Result<HashMap<LLVMValueRef, Option<&'static str>>> {
        control_flow_flatten::apply_with_report(self.context, &mut self.module, keyed, distributed)
    }

    pub fn apply_shuffle_blocks(&mut self, layout: bool) -> Result<()> {
        shuffle_blocks::apply_with_options(self.context, &mut self.module, layout)?;
        Ok(())
    }

    pub fn apply_indirect_branch(&mut self) -> Result<()> {
        indirect_branch::apply(self.context, &mut self.module)?;
        Ok(())
    }

    pub fn apply_indirect_call(&mut self) -> Result<()> {
        indirect_call::apply(self.context, &mut self.module)?;
        Ok(())
    }

    pub fn apply_indirect_global(&mut self, extended: bool) -> Result<()> {
        indirect_global::apply_with_options(self.context, &mut self.module, extended)
    }

    pub fn apply_gep_offset(&mut self, dynamic: bool) -> Result<()> {
        gep_offset::apply_with_options(self.context, &mut self.module, dynamic)
    }

    pub fn apply_mba(&mut self) -> Result<()> {
        mba::apply(self.context, &mut self.module)?;
        Ok(())
    }

    pub fn apply_advanced_mba(&mut self) -> Result<()> {
        advanced_mba::apply(self.context, &mut self.module)?;
        Ok(())
    }

    pub fn apply_nonlinear_mba(&mut self) -> Result<()> {
        nonlinear_mba::apply(self.context, &mut self.module)?;
        Ok(())
    }

    pub fn apply_constant_blind_memeq(&mut self) -> Result<constant_blinding::PointFunctionStats> {
        constant_blinding::apply_memeq(&mut self.module)
    }

    #[cfg(test)]
    pub fn apply_constant_blinding(&mut self, fp: bool, icmp: bool) -> Result<()> {
        constant_blinding::apply_with_options(self.context, &mut self.module, fp, icmp)?;
        Ok(())
    }

    pub fn apply_constant_blinding_with_pre_memeq(
        &mut self,
        fp: bool,
        icmp: bool,
        pre_memeq: constant_blinding::PointFunctionStats,
    ) -> Result<()> {
        constant_blinding::apply_with_options_and_pre_memeq(
            self.context,
            &mut self.module,
            fp,
            icmp,
            pre_memeq,
        )?;
        Ok(())
    }

    pub fn apply_opaque_symbols(&mut self) -> Result<()> {
        opaque_symbols::apply(self.context, &mut self.module)?;
        Ok(())
    }
}
