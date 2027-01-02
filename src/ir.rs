// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::obfuscator::{
    self,
    import_obfuscation::{validate_mappings, ImportMapping},
    virtualization::{DEFAULT_MAX_FUNCTIONS, MAX_VM_FUNCTIONS_LIMIT},
};
use crate::workdir::WorkDir;
use anyhow::{Context, Result};
use clap::Parser;
use inkwell::attributes::AttributeLoc;
use inkwell::context::Context as LLVMContext;
use inkwell::memory_buffer::MemoryBuffer;
use inkwell::values::AsValueRef;
use llvm_sys::prelude::LLVMValueRef;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Once;

/// Built-in curated pass presets shared across Cargo, `lyra ir`, `lyra cc`, and `lyra cmake`.
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Preset {
    /// Practical low-overhead hardening: data, structural, arithmetic, and constant blinding without VM or flattening.
    Balanced,
    /// Hybrid low-overhead VM hardening: all `balanced` passes plus opaque-dispatch VM on loop-free/cold functions (`--vm-skip-loops`).
    BalancedVm,
    /// All 17 non-import passes with advanced linear MBA and all compatible hardening modifiers.
    MaxAdvanced,
    /// All 17 non-import passes with nonlinear polynomial MBA and all compatible hardening modifiers.
    MaxNonlinear,
    /// Focused VM virtualization (super-instructions, nonlinear handlers, keyed bytecode) plus data and constant blinding.
    VmHardened,
}

impl Preset {
    pub(crate) fn from_name(name: &str) -> Result<Self> {
        match name {
            "balanced" => Ok(Self::Balanced),
            "balanced-vm" => Ok(Self::BalancedVm),
            "max-advanced" => Ok(Self::MaxAdvanced),
            "max-nonlinear" => Ok(Self::MaxNonlinear),
            "vm-hardened" => Ok(Self::VmHardened),
            _ => anyhow::bail!("unknown profile preset: {name}"),
        }
    }

    pub(crate) fn passes(self) -> &'static [&'static str] {
        match self {
            Preset::Balanced => &[
                "array-encode",
                "array-encode-indexed",
                "string-enc",
                "string-lazy",
                "function-clone",
                "function-merge",
                "function-merge-heterogeneous",
                "arg-encode",
                "arg-pack",
                "block-outline",
                "opaque-predicates",
                "opaque-predicates-coupled",
                "shuffle-blocks",
                "shuffle-layout",
                "indirect-global",
                "indirect-global-extended",
                "indirect-call",
                "gep-offset",
                "gep-dynamic",
                "mba-advanced",
                "constant-blind",
                "constant-blind-fp",
                "constant-blind-icmp",
                "opaque-symbols",
            ],
            Preset::BalancedVm => &[
                "array-encode",
                "array-encode-indexed",
                "string-enc",
                "string-lazy",
                "virtualize",
                "vm-superinstructions",
                "vm-handler-diversify",
                "vm-handler-nonlinear",
                "vm-keyed-bytecode",
                "vm-opaque-dispatch",
                "vm-skip-loops",
                "function-clone",
                "function-merge",
                "function-merge-heterogeneous",
                "arg-encode",
                "arg-pack",
                "block-outline",
                "opaque-predicates",
                "opaque-predicates-coupled",
                "shuffle-blocks",
                "shuffle-layout",
                "indirect-global",
                "indirect-global-extended",
                "indirect-call",
                "gep-offset",
                "gep-dynamic",
                "mba-advanced",
                "constant-blind",
                "constant-blind-fp",
                "constant-blind-icmp",
                "opaque-symbols",
            ],
            Preset::MaxAdvanced => &[
                "array-encode",
                "array-encode-indexed",
                "string-enc",
                "string-lazy",
                "virtualize",
                "vm-superinstructions",
                "vm-handler-diversify",
                "vm-handler-nonlinear",
                "vm-keyed-bytecode",
                "vm-opaque-dispatch",
                "function-clone",
                "function-merge",
                "function-merge-heterogeneous",
                "arg-encode",
                "arg-pack",
                "block-outline",
                "block-duplicate",
                "opaque-predicates",
                "opaque-predicates-coupled",
                "control-flow-flatten",
                "flatten-keyed",
                "flatten-distributed",
                "shuffle-blocks",
                "shuffle-layout",
                "indirect-branch",
                "indirect-global",
                "indirect-global-extended",
                "indirect-call",
                "gep-offset",
                "gep-dynamic",
                "mba-advanced",
                "constant-blind",
                "constant-blind-fp",
                "constant-blind-icmp",
                "opaque-symbols",
            ],
            Preset::MaxNonlinear => &[
                "array-encode",
                "array-encode-indexed",
                "string-enc",
                "string-lazy",
                "virtualize",
                "vm-superinstructions",
                "vm-handler-diversify",
                "vm-handler-nonlinear",
                "vm-keyed-bytecode",
                "vm-opaque-dispatch",
                "vm-threaded-dispatch",
                "function-clone",
                "function-merge",
                "function-merge-heterogeneous",
                "arg-encode",
                "arg-pack",
                "block-outline",
                "block-duplicate",
                "opaque-predicates",
                "opaque-predicates-coupled",
                "control-flow-flatten",
                "flatten-keyed",
                "flatten-distributed",
                "shuffle-blocks",
                "shuffle-layout",
                "indirect-branch",
                "indirect-global",
                "indirect-global-extended",
                "indirect-call",
                "gep-offset",
                "gep-dynamic",
                "mba-nonlinear",
                "constant-blind",
                "constant-blind-fp",
                "constant-blind-icmp",
                "opaque-symbols",
            ],
            Preset::VmHardened => &[
                "array-encode",
                "array-encode-indexed",
                "string-enc",
                "string-lazy",
                "virtualize",
                "vm-superinstructions",
                "vm-handler-diversify",
                "vm-handler-nonlinear",
                "vm-keyed-bytecode",
                "vm-opaque-dispatch",
                "vm-threaded-dispatch",
                "constant-blind",
                "constant-blind-fp",
                "constant-blind-icmp",
                "opaque-symbols",
            ],
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedLayerOverride {
    pub(crate) functions: Vec<String>,
    pub(crate) passes: Box<PassOptions>,
}

/// The shared opt-in IR pass configuration for every frontend.
#[derive(clap::Args, Debug, Clone, Default)]
pub(crate) struct PassOptions {
    /// Load a bounded version-1 or version-2 JSON pass profile; CLI options add to its policy.
    #[arg(long, value_name = "FILE", conflicts_with = "preset")]
    pub(crate) profile: Option<PathBuf>,
    #[arg(skip)]
    profile_resolved: bool,
    /// Enable a built-in curated pass preset; additive CLI options combine with it.
    #[arg(long, value_enum, conflicts_with = "profile")]
    pub(crate) preset: Option<Preset>,
    #[arg(skip)]
    preset_resolved: bool,
    /// Internal lossless transport for resolved version-2 profile layer overrides.
    #[arg(long = "internal-overrides-json", hide = true, value_name = "JSON")]
    pub(crate) internal_overrides_json: Option<String>,
    #[arg(skip)]
    pub(crate) resolved_overrides: Vec<ResolvedLayerOverride>,
    /// Select exact UTF-8 LLVM linkage names (repeatable; empty means all).
    #[arg(long, value_name = "NAME", allow_hyphen_values = true)]
    pub(crate) include_function: Vec<String>,
    /// Exclude exact LLVM linkage names; exclusions override includes.
    #[arg(long, value_name = "NAME", allow_hyphen_values = true)]
    pub(crate) exclude_function: Vec<String>,
    /// Resolve selected imports in the already-loaded provider containing ANCHOR.
    #[arg(long)]
    pub(crate) import_obfuscate: bool,
    /// Bind SYMBOL to the provider of an ordinary imported ANCHOR (repeatable).
    #[arg(long, value_name = "SYMBOL=ANCHOR")]
    pub(crate) import_map: Vec<ImportMapping>,
    /// Encode closed local constant arrays and decode supported reads/copies.
    #[arg(long)]
    pub(crate) array_encode: bool,
    /// Use per-element affine/XOR key schedules for element-indexed arrays; requires --array-encode.
    #[arg(long)]
    pub(crate) array_encode_indexed: bool,
    /// Encrypt eligible local strings with a global-constructor decrypt stub.
    #[arg(long)]
    pub(crate) string_enc: bool,
    /// Select exact LLVM global names for typed wide storage; requires --string-enc.
    #[arg(long, value_name = "NAME", allow_hyphen_values = true)]
    pub(crate) wide_string_global: Vec<String>,
    /// Decode eligible encrypted strings lazily on first use with atomic sync; requires --string-enc.
    #[arg(long, conflicts_with = "string_stack")]
    pub(crate) string_lazy: bool,
    /// Decode eligible non-escaping short byte strings onto the stack and volatile-zero after use; requires --string-enc.
    #[arg(long, conflicts_with = "string_lazy")]
    pub(crate) string_stack: bool,
    /// Interpret eligible bounded functions as seeded instruction bytecode.
    #[arg(long)]
    pub(crate) virtualize: bool,
    /// Fuse bounded adjacent VM operations; requires --virtualize.
    #[arg(long)]
    pub(crate) vm_superinstructions: bool,
    /// Diversify eligible proven-defined VM integer handlers; requires --virtualize.
    #[arg(long)]
    pub(crate) vm_handler_diversify: bool,
    /// Upgrade diversified VM handlers (i8-i64) to nonlinear quadratic/cubic polynomial MBA; requires --vm-handler-diversify.
    #[arg(long)]
    pub(crate) vm_handler_nonlinear: bool,
    /// Encode VM bytecode words with per-PC keys and blind VM integer constants; requires --virtualize.
    #[arg(long)]
    pub(crate) vm_keyed_bytecode: bool,
    /// Shuffle VM bytecode layout and encode PCs/opcodes through barriered affine transforms; requires --vm-keyed-bytecode.
    #[arg(long)]
    pub(crate) vm_opaque_dispatch: bool,
    /// Emit polymorphic direct-threaded handler tails and inline VReg access to remove central dispatcher/helper trace landmarks; requires --vm-opaque-dispatch.
    #[arg(long)]
    pub(crate) vm_threaded_dispatch: bool,
    /// Keep functions containing natural loops and their transitive in-loop callees native; requires --virtualize.
    #[arg(long)]
    pub(crate) vm_skip_loops: bool,
    /// Outline eligible hot inner natural loops into native noinline helpers before VM selection so cold outer policy logic can be virtualized at native inner-loop speed; requires --virtualize.
    #[arg(long)]
    pub(crate) vm_outline_loops: bool,
    /// Merge eligible VM functions into one shared multi-function interpreter engine with VM-internal masked VCall/VRet, threaded live state, and caller-entangled CtxKey boundaries; requires --virtualize.
    #[arg(long)]
    pub(crate) vm_shared_engine: bool,
    /// Inline small local non-recursive leaf callees transactionally into VM candidates before bytecode lowering; requires --virtualize.
    #[arg(long)]
    pub(crate) vm_inline_callees: bool,
    /// Outline VM-unsupported non-entry native islands (varargs, unsupported intrinsics/vectors/complex aggregates) via CodeExtractor before VM selection so enclosing orchestrators can be virtualized; requires --virtualize.
    #[arg(long)]
    pub(crate) vm_outline_islands: bool,
    /// Unpack VM bytecode onto a per-invocation re-keyed stack window volatile-zeroized on every exit; requires --vm-keyed-bytecode.
    #[arg(long)]
    pub(crate) vm_stack_bytecode: bool,
    /// Maximum eligible functions virtualized per module (1..=16, default 4); requires --virtualize.
    #[arg(long, value_name = "N")]
    pub(crate) vm_max_functions: Option<usize>,
    /// Diversify eligible local leaf functions with an MBA-rewritten clone.
    #[arg(long)]
    pub(crate) function_clone: bool,
    /// Merge compatible local non-address-taken functions behind a seeded dispatcher.
    #[arg(long)]
    pub(crate) function_merge: bool,
    /// Also merge orphaned local functions with distinct parameter lists or void/non-void returns via typed union slots; requires --function-merge.
    #[arg(long)]
    pub(crate) function_merge_heterogeneous: bool,
    /// Bijectively encode scalar i32/i64 arguments and return values across direct local calls.
    #[arg(long)]
    pub(crate) arg_encode: bool,
    /// Pack pairs of narrow noundef scalar parameters (i8/i16/i32) into a single encoded i64 parameter; requires --arg-encode.
    #[arg(long)]
    pub(crate) arg_pack: bool,
    /// Outline at most one eligible acyclic block per function.
    #[arg(long)]
    pub(crate) block_outline: bool,
    /// Duplicate eligible multi-predecessor merge blocks with bounded diversification.
    #[arg(long)]
    pub(crate) block_duplicate: bool,
    /// Mask eligible conditional branches with quadratic-residue guards.
    #[arg(long)]
    pub(crate) opaque_predicates: bool,
    /// Couple opaque predicate guards to live parameter state through tied-register barriers; requires --opaque-predicates.
    #[arg(long)]
    pub(crate) opaque_predicates_coupled: bool,
    /// Flatten eligible bounded whole-function CFGs through a dispatcher.
    #[arg(long)]
    pub(crate) control_flow_flatten: bool,
    /// Encode flattened dispatcher state with a per-invocation rolling key; requires --control-flow-flatten.
    #[arg(long)]
    pub(crate) flatten_keyed: bool,
    /// Split the keyed flattening dispatcher into 2-3 chained dispatchers; requires --flatten-keyed.
    #[arg(long)]
    pub(crate) flatten_distributed: bool,
    /// Shuffle non-entry basic blocks; final layout depends on the backend.
    #[arg(long)]
    pub(crate) shuffle_blocks: bool,
    /// Also permute eligible module function order and intra-block pure SSA DAGs; requires --shuffle-blocks.
    #[arg(long)]
    pub(crate) shuffle_layout: bool,
    /// Rewrite eligible branches and switches through block-address tables.
    #[arg(long)]
    pub(crate) indirect_branch: bool,
    /// Route eligible local data references through immutable pointer tables.
    #[arg(long)]
    pub(crate) indirect_global: bool,
    /// Also route eligible PHI-edge and local-alias operands; requires --indirect-global.
    #[arg(long)]
    pub(crate) indirect_global_extended: bool,
    /// Route eligible calls to local functions through encoded pointers.
    #[arg(long)]
    pub(crate) indirect_call: bool,
    /// Decode constant field/array GEP offsets without integer-encoding pointers.
    #[arg(long)]
    pub(crate) gep_offset: bool,
    /// Also decode bounded dynamic-index GEP strides and mixed field offsets; requires --gep-offset.
    #[arg(long)]
    pub(crate) gep_dynamic: bool,
    /// Apply two rounds of scalar integer Mixed Boolean-Arithmetic substitution.
    #[arg(long)]
    pub(crate) mba: bool,
    /// Generate seeded linear MBA; an alternative to --mba and --mba-nonlinear.
    #[arg(long, conflicts_with_all = ["mba", "mba_nonlinear"])]
    pub(crate) mba_advanced: bool,
    /// Generate seeded nonlinear polynomial MBA; an alternative to --mba and --mba-advanced.
    #[arg(long, conflicts_with_all = ["mba", "mba_advanced"])]
    pub(crate) mba_nonlinear: bool,
    /// Blind selected integer literals through tied-register barriers.
    #[arg(long)]
    pub(crate) constant_blind: bool,
    /// Also blind selected scalar IEEE-754 float/double literals via bit-exact integer bitcasts; requires --constant-blind.
    #[arg(long)]
    pub(crate) constant_blind_fp: bool,
    /// Also replace loop-free non-trivial 32/64-bit constant equality comparisons with RSA-512 trapdoor point functions; requires --constant-blind.
    #[arg(long)]
    pub(crate) constant_blind_icmp: bool,
    /// Rename eligible internal/private functions, globals, aliases, and Lyra block labels to neutral seeded identifiers.
    #[arg(long)]
    pub(crate) opaque_symbols: bool,
    /// Fail the build if any source-annotated function (`#[lyra::vm]`, `LYRA_VM`, etc.) cannot be transformed as requested.
    #[arg(long)]
    pub(crate) strict_annotations: bool,
}

impl PassOptions {
    pub(crate) fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.profile.is_none() || self.profile_resolved,
            "resolve the public profile before processing IR"
        );
        anyhow::ensure!(
            self.preset.is_none() || self.preset_resolved,
            "resolve the built-in preset before processing IR"
        );
        anyhow::ensure!(
            !(self.profile.is_some() && self.preset.is_some()),
            "--preset and --profile are mutually exclusive"
        );
        crate::selection::validate_names(&self.include_function)?;
        crate::selection::validate_names(&self.exclude_function)?;
        crate::selection::validate_wide_names(&self.wide_string_global)?;
        let any_string_enc = self.string_enc
            || self
                .resolved_overrides
                .iter()
                .any(|ov| ov.passes.string_enc);
        anyhow::ensure!(
            self.wide_string_global.is_empty() || any_string_enc,
            "--wide-string-global requires --string-enc"
        );
        anyhow::ensure!(
            !self.string_lazy || self.string_enc,
            "--string-lazy requires --string-enc"
        );
        anyhow::ensure!(
            !self.array_encode_indexed || self.array_encode,
            "--array-encode-indexed requires --array-encode"
        );
        anyhow::ensure!(
            !self.string_stack || self.string_enc,
            "--string-stack requires --string-enc"
        );
        anyhow::ensure!(
            !(self.string_lazy && self.string_stack),
            "--string-lazy and --string-stack are mutually exclusive"
        );
        anyhow::ensure!(
            usize::from(self.mba)
                + usize::from(self.mba_advanced)
                + usize::from(self.mba_nonlinear)
                <= 1,
            "--mba, --mba-advanced, and --mba-nonlinear are mutually exclusive"
        );
        anyhow::ensure!(
            !self.vm_superinstructions || self.virtualize,
            "--vm-superinstructions requires --virtualize"
        );
        anyhow::ensure!(
            !self.vm_handler_diversify || self.virtualize,
            "--vm-handler-diversify requires --virtualize"
        );
        anyhow::ensure!(
            !self.vm_handler_nonlinear || self.vm_handler_diversify,
            "--vm-handler-nonlinear requires --vm-handler-diversify"
        );
        anyhow::ensure!(
            !self.vm_keyed_bytecode || self.virtualize,
            "--vm-keyed-bytecode requires --virtualize"
        );
        anyhow::ensure!(
            !self.vm_opaque_dispatch || self.vm_keyed_bytecode,
            "--vm-opaque-dispatch requires --vm-keyed-bytecode"
        );
        anyhow::ensure!(
            !self.vm_threaded_dispatch || self.vm_opaque_dispatch,
            "--vm-threaded-dispatch requires --vm-opaque-dispatch"
        );
        anyhow::ensure!(
            !self.vm_skip_loops || self.virtualize,
            "--vm-skip-loops requires --virtualize"
        );
        anyhow::ensure!(
            !self.vm_outline_loops || self.virtualize,
            "--vm-outline-loops requires --virtualize"
        );
        anyhow::ensure!(
            !self.vm_shared_engine || self.virtualize,
            "--vm-shared-engine requires --virtualize"
        );
        anyhow::ensure!(
            !self.vm_inline_callees || self.virtualize,
            "--vm-inline-callees requires --virtualize"
        );
        anyhow::ensure!(
            !self.vm_outline_islands || self.virtualize,
            "--vm-outline-islands requires --virtualize"
        );
        anyhow::ensure!(
            !self.vm_stack_bytecode || self.vm_keyed_bytecode,
            "--vm-stack-bytecode requires --vm-keyed-bytecode"
        );
        if let Some(max_fns) = self.vm_max_functions {
            anyhow::ensure!(self.virtualize, "--vm-max-functions requires --virtualize");
            anyhow::ensure!(
                (1..=MAX_VM_FUNCTIONS_LIMIT).contains(&max_fns),
                "--vm-max-functions must be between 1 and {MAX_VM_FUNCTIONS_LIMIT}"
            );
        }
        anyhow::ensure!(
            !self.function_merge_heterogeneous || self.function_merge,
            "--function-merge-heterogeneous requires --function-merge"
        );
        anyhow::ensure!(
            !self.arg_pack || self.arg_encode,
            "--arg-pack requires --arg-encode"
        );
        anyhow::ensure!(
            !self.gep_dynamic || self.gep_offset,
            "--gep-dynamic requires --gep-offset"
        );
        anyhow::ensure!(
            !self.opaque_predicates_coupled || self.opaque_predicates,
            "--opaque-predicates-coupled requires --opaque-predicates"
        );
        anyhow::ensure!(
            !self.flatten_keyed || self.control_flow_flatten,
            "--flatten-keyed requires --control-flow-flatten"
        );
        anyhow::ensure!(
            !self.flatten_distributed || self.flatten_keyed,
            "--flatten-distributed requires --flatten-keyed"
        );
        anyhow::ensure!(
            !self.indirect_global_extended || self.indirect_global,
            "--indirect-global-extended requires --indirect-global"
        );
        anyhow::ensure!(
            !self.shuffle_layout || self.shuffle_blocks,
            "--shuffle-layout requires --shuffle-blocks"
        );
        anyhow::ensure!(
            !self.constant_blind_fp || self.constant_blind,
            "--constant-blind-fp requires --constant-blind"
        );
        anyhow::ensure!(
            !self.constant_blind_icmp || self.constant_blind,
            "--constant-blind-icmp requires --constant-blind"
        );
        anyhow::ensure!(
            self.import_obfuscate != self.import_map.is_empty(),
            "--import-obfuscate requires --import-map SYMBOL=ANCHOR and vice versa"
        );
        if self.import_obfuscate {
            validate_mappings(&self.import_map)?;
        }
        anyhow::ensure!(
            self.resolved_overrides.len() <= crate::profile::MAX_OVERRIDES,
            "at most {} override layers per profile",
            crate::profile::MAX_OVERRIDES
        );
        let mut seen_override_fns: HashSet<&str> = HashSet::new();
        for ov in &self.resolved_overrides {
            anyhow::ensure!(
                !ov.functions.is_empty(),
                "profile override functions list must not be empty"
            );
            crate::selection::validate_names(&ov.functions)?;
            for name in &ov.functions {
                anyhow::ensure!(
                    seen_override_fns.insert(name.as_str()),
                    "duplicate function in profile overrides: {name}"
                );
            }
            anyhow::ensure!(
                !ov.passes.import_obfuscate && ov.passes.import_map.is_empty(),
                "import-obfuscate must be configured at the top level of a profile"
            );
            anyhow::ensure!(
                ov.passes.resolved_overrides.is_empty(),
                "nested profile overrides are unsupported"
            );
            ov.passes.validate()?;
        }
        Ok(())
    }

    fn resolve_override_entries(
        entries: &[crate::profile::ProfileOverride],
    ) -> Result<Vec<ResolvedLayerOverride>> {
        let allowed = Self::default().switches();
        let mut resolved_list = Vec::with_capacity(entries.len());
        for entry in entries {
            let mut flags = Vec::new();
            if let Some(preset_name) = &entry.preset {
                let preset = Preset::from_name(preset_name)?;
                flags.extend(preset.passes().iter().map(|pass| format!("--{pass}")));
            }
            let mut seen = HashSet::new();
            for pass in &entry.passes {
                anyhow::ensure!(
                    allowed.iter().any(|(_, flag)| &flag[2..] == pass),
                    "unknown profile override pass: {pass}"
                );
                anyhow::ensure!(
                    pass != "import-obfuscate",
                    "import-obfuscate must be configured at the top level of a profile"
                );
                anyhow::ensure!(seen.insert(pass), "duplicate profile override pass: {pass}");
                flags.push(format!("--{pass}"));
            }
            if let Some(max_fns) = entry.vm_max_functions {
                flags.push(format!("--vm-max-functions={max_fns}"));
            }
            #[derive(Parser)]
            #[command(args_override_self = true)]
            struct ResolvedOverride {
                #[command(flatten)]
                passes: PassOptions,
            }
            let parsed = ResolvedOverride::try_parse_from(
                std::iter::once("profile-override".to_owned()).chain(flags),
            )?
            .passes;
            parsed.validate()?;
            resolved_list.push(ResolvedLayerOverride {
                functions: entry.functions.clone(),
                passes: Box::new(parsed),
            });
        }
        Ok(resolved_list)
    }

    pub(crate) fn resolve_internal_overrides(&mut self) -> Result<()> {
        if let Some(raw) = self.internal_overrides_json.take() {
            let entries = crate::profile::parse_overrides_json(&raw)?;
            self.resolved_overrides = Self::resolve_override_entries(&entries)?;
        }
        Ok(())
    }

    pub(crate) fn export_overrides(&self) -> Vec<crate::profile::ProfileOverride> {
        self.resolved_overrides
            .iter()
            .map(|ov| crate::profile::ProfileOverride {
                functions: ov.functions.clone(),
                preset: None,
                passes: ov
                    .passes
                    .enabled_pass_names()
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                vm_max_functions: ov.passes.vm_max_functions,
            })
            .collect()
    }

    /// Resolve once, then validate the additive union rather than either half.
    pub(crate) fn resolve_profile(&mut self, cli_seed: Option<u64>) -> Result<Option<u64>> {
        anyhow::ensure!(
            self.internal_overrides_json.is_none(),
            "--internal-overrides-json is an internal option"
        );
        anyhow::ensure!(
            !(self.profile.is_some() && self.preset.is_some()),
            "--preset and --profile are mutually exclusive"
        );
        if let Some(preset) = self.preset {
            anyhow::ensure!(!self.preset_resolved, "preset already resolved");
            crate::selection::validate_names(&self.include_function)?;
            crate::selection::validate_names(&self.exclude_function)?;
            crate::selection::validate_wide_names(&self.wide_string_global)?;
            let mut flags: Vec<String> = preset
                .passes()
                .iter()
                .map(|pass| format!("--{pass}"))
                .collect();
            flags.extend(self.internal_args());
            #[derive(Parser)]
            #[command(args_override_self = true)]
            struct Resolved {
                #[command(flatten)]
                passes: PassOptions,
            }
            let mut resolved =
                Resolved::try_parse_from(std::iter::once("preset".to_owned()).chain(flags))?.passes;
            resolved.preset = Some(preset);
            resolved.preset_resolved = true;
            resolved.validate()?;
            *self = resolved;
            return Ok(cli_seed);
        }
        let Some(path) = &self.profile else {
            self.validate()?;
            return Ok(cli_seed);
        };
        anyhow::ensure!(!self.profile_resolved, "profile already resolved");
        let profile = crate::profile::load(path)?;
        crate::selection::validate_names(&profile.include_functions)?;
        crate::selection::validate_names(&profile.exclude_functions)?;
        crate::selection::validate_names(&self.include_function)?;
        crate::selection::validate_names(&self.exclude_function)?;
        crate::selection::validate_wide_names(&profile.wide_string_globals)?;
        crate::selection::validate_wide_names(&self.wide_string_global)?;
        let allowed = Self::default().switches();
        let mut seen = HashSet::new();
        let mut flags = Vec::new();
        if let Some(preset_name) = &profile.preset {
            let preset = Preset::from_name(preset_name)?;
            flags.extend(preset.passes().iter().map(|pass| format!("--{pass}")));
        }
        for pass in &profile.passes {
            anyhow::ensure!(
                allowed.iter().any(|(_, flag)| &flag[2..] == pass),
                "unknown profile pass: {pass}"
            );
            anyhow::ensure!(seen.insert(pass), "duplicate profile pass: {pass}");
            flags.push(format!("--{pass}"));
        }
        if let Some(max_fns) = profile.vm_max_functions {
            flags.push(format!("--vm-max-functions={max_fns}"));
        }
        for (flag, values) in [
            ("--import-map", &profile.import_map),
            ("--include-function", &profile.include_functions),
            ("--exclude-function", &profile.exclude_functions),
            ("--wide-string-global", &profile.wide_string_globals),
        ] {
            flags.extend(values.iter().map(|value| format!("{flag}={value}")));
        }
        flags.extend(self.internal_args());
        let resolved_overrides = Self::resolve_override_entries(&profile.overrides)?;
        #[derive(Parser)]
        #[command(args_override_self = true)]
        struct Resolved {
            #[command(flatten)]
            passes: PassOptions,
        }
        let mut resolved =
            Resolved::try_parse_from(std::iter::once("profile".to_owned()).chain(flags))?.passes;
        resolved.profile = self.profile.clone();
        resolved.profile_resolved = true;
        resolved.resolved_overrides = resolved_overrides;
        resolved.validate()?;
        *self = resolved;
        Ok(cli_seed.or(Some(profile.seed)))
    }

    pub(crate) fn protect_profile(&self, output: &Path) -> Result<()> {
        if let Some(profile) = &self.profile {
            reject_alias(profile, output).context("output aliases the pass profile")?;
            // Resolve existing symlinks and normalize missing components without
            // creating directories just to detect `new/../profile.json`.
            let destination = resolve_destination_path(output)?;
            reject_alias(profile, &destination).context("output aliases the pass profile")?;
        }
        Ok(())
    }

    fn switches(&self) -> [(bool, &'static str); 46] {
        [
            (self.import_obfuscate, "--import-obfuscate"),
            (self.array_encode, "--array-encode"),
            (self.array_encode_indexed, "--array-encode-indexed"),
            (self.string_enc, "--string-enc"),
            (self.string_lazy, "--string-lazy"),
            (self.string_stack, "--string-stack"),
            (self.virtualize, "--virtualize"),
            (self.vm_superinstructions, "--vm-superinstructions"),
            (self.vm_handler_diversify, "--vm-handler-diversify"),
            (self.vm_handler_nonlinear, "--vm-handler-nonlinear"),
            (self.vm_keyed_bytecode, "--vm-keyed-bytecode"),
            (self.vm_opaque_dispatch, "--vm-opaque-dispatch"),
            (self.vm_threaded_dispatch, "--vm-threaded-dispatch"),
            (self.vm_skip_loops, "--vm-skip-loops"),
            (self.vm_outline_loops, "--vm-outline-loops"),
            (self.vm_shared_engine, "--vm-shared-engine"),
            (self.vm_inline_callees, "--vm-inline-callees"),
            (self.vm_outline_islands, "--vm-outline-islands"),
            (self.vm_stack_bytecode, "--vm-stack-bytecode"),
            (self.function_clone, "--function-clone"),
            (self.function_merge, "--function-merge"),
            (
                self.function_merge_heterogeneous,
                "--function-merge-heterogeneous",
            ),
            (self.arg_encode, "--arg-encode"),
            (self.arg_pack, "--arg-pack"),
            (self.block_outline, "--block-outline"),
            (self.block_duplicate, "--block-duplicate"),
            (self.opaque_predicates, "--opaque-predicates"),
            (
                self.opaque_predicates_coupled,
                "--opaque-predicates-coupled",
            ),
            (self.control_flow_flatten, "--control-flow-flatten"),
            (self.flatten_keyed, "--flatten-keyed"),
            (self.flatten_distributed, "--flatten-distributed"),
            (self.shuffle_blocks, "--shuffle-blocks"),
            (self.shuffle_layout, "--shuffle-layout"),
            (self.indirect_branch, "--indirect-branch"),
            (self.indirect_global, "--indirect-global"),
            (self.indirect_global_extended, "--indirect-global-extended"),
            (self.indirect_call, "--indirect-call"),
            (self.gep_offset, "--gep-offset"),
            (self.gep_dynamic, "--gep-dynamic"),
            (self.mba, "--mba"),
            (self.mba_advanced, "--mba-advanced"),
            (self.mba_nonlinear, "--mba-nonlinear"),
            (self.constant_blind, "--constant-blind"),
            (self.constant_blind_fp, "--constant-blind-fp"),
            (self.constant_blind_icmp, "--constant-blind-icmp"),
            (self.opaque_symbols, "--opaque-symbols"),
        ]
    }

    pub(crate) fn enabled_pass_names(&self) -> Vec<&'static str> {
        self.switches()
            .into_iter()
            .filter_map(|(enabled, flag)| enabled.then_some(&flag[2..]))
            .collect()
    }

    pub(crate) fn valid_override_pass_names() -> HashSet<&'static str> {
        Self::default()
            .switches()
            .into_iter()
            .filter_map(|(_, flag)| {
                let name = &flag[2..];
                (name != "import-obfuscate").then_some(name)
            })
            .collect()
    }

    pub(crate) fn from_preset_for_layer(preset: Preset) -> Result<Self> {
        let flags = preset.passes().iter().map(|pass| format!("--{pass}"));
        #[derive(Parser)]
        #[command(args_override_self = true)]
        struct ResolvedLayer {
            #[command(flatten)]
            passes: PassOptions,
        }
        let parsed = ResolvedLayer::try_parse_from(
            std::iter::once("annotation-preset".to_owned()).chain(flags),
        )?
        .passes;
        parsed.validate()?;
        Ok(parsed)
    }

    pub(crate) fn clone_for_annotation_layer(&self) -> Self {
        let mut cloned = self.clone();
        cloned.profile = None;
        cloned.profile_resolved = false;
        cloned.preset = None;
        cloned.preset_resolved = false;
        cloned.internal_overrides_json = None;
        cloned.resolved_overrides.clear();
        cloned.include_function.clear();
        cloned.exclude_function.clear();
        cloned.import_obfuscate = false;
        cloned.import_map.clear();
        cloned.wide_string_global.clear();
        cloned
    }

    pub(crate) fn enable_layer_pass_with_upgrade(&mut self, pass: &str) -> Result<()> {
        match pass {
            "array-encode" => self.array_encode = true,
            "array-encode-indexed" => self.array_encode_indexed = true,
            "string-enc" => self.string_enc = true,
            "string-lazy" => {
                self.string_stack = false;
                self.string_lazy = true;
            }
            "string-stack" => {
                self.string_lazy = false;
                self.string_stack = true;
            }
            "virtualize" => self.virtualize = true,
            "vm-superinstructions" => self.vm_superinstructions = true,
            "vm-handler-diversify" => self.vm_handler_diversify = true,
            "vm-handler-nonlinear" => self.vm_handler_nonlinear = true,
            "vm-keyed-bytecode" => self.vm_keyed_bytecode = true,
            "vm-opaque-dispatch" => self.vm_opaque_dispatch = true,
            "vm-threaded-dispatch" => self.vm_threaded_dispatch = true,
            "vm-skip-loops" => self.vm_skip_loops = true,
            "vm-outline-loops" => self.vm_outline_loops = true,
            "vm-shared-engine" => self.vm_shared_engine = true,
            "vm-inline-callees" => self.vm_inline_callees = true,
            "vm-outline-islands" => self.vm_outline_islands = true,
            "vm-stack-bytecode" => self.vm_stack_bytecode = true,
            "function-clone" => self.function_clone = true,
            "function-merge" => self.function_merge = true,
            "function-merge-heterogeneous" => self.function_merge_heterogeneous = true,
            "arg-encode" => self.arg_encode = true,
            "arg-pack" => self.arg_pack = true,
            "block-outline" => self.block_outline = true,
            "block-duplicate" => self.block_duplicate = true,
            "opaque-predicates" => self.opaque_predicates = true,
            "opaque-predicates-coupled" => self.opaque_predicates_coupled = true,
            "control-flow-flatten" => self.control_flow_flatten = true,
            "flatten-keyed" => self.flatten_keyed = true,
            "flatten-distributed" => self.flatten_distributed = true,
            "shuffle-blocks" => self.shuffle_blocks = true,
            "shuffle-layout" => self.shuffle_layout = true,
            "indirect-branch" => self.indirect_branch = true,
            "indirect-global" => self.indirect_global = true,
            "indirect-global-extended" => self.indirect_global_extended = true,
            "indirect-call" => self.indirect_call = true,
            "gep-offset" => self.gep_offset = true,
            "gep-dynamic" => self.gep_dynamic = true,
            "mba" => {
                self.mba_advanced = false;
                self.mba_nonlinear = false;
                self.mba = true;
            }
            "mba-advanced" => {
                self.mba = false;
                self.mba_nonlinear = false;
                self.mba_advanced = true;
            }
            "mba-nonlinear" => {
                self.mba = false;
                self.mba_advanced = false;
                self.mba_nonlinear = true;
            }
            "constant-blind" => self.constant_blind = true,
            "constant-blind-fp" => self.constant_blind_fp = true,
            "constant-blind-icmp" => self.constant_blind_icmp = true,
            "opaque-symbols" => self.opaque_symbols = true,
            "import-obfuscate" => {
                anyhow::bail!("`import-obfuscate` must be configured at the CLI/profile top level")
            }
            other => anyhow::bail!("unknown pass `{other}`"),
        }
        Ok(())
    }

    /// Upgrade `self` additively with all passes from `preset` without
    /// downgrading stronger already-enabled non-VM or MBA/string passes.
    pub(crate) fn upgrade_from_preset(&mut self, preset: Preset) -> Result<()> {
        for &pass in preset.passes() {
            match pass {
                "mba" if self.mba_advanced || self.mba_nonlinear => continue,
                "mba-advanced" if self.mba_nonlinear => continue,
                "string-lazy" if self.string_stack => continue,
                _ => self.enable_layer_pass_with_upgrade(pass)?,
            }
        }
        Ok(())
    }

    pub(crate) fn internal_args(&self) -> Vec<String> {
        let mut args: Vec<_> = self
            .switches()
            .into_iter()
            .filter_map(|(enabled, flag)| enabled.then(|| flag.to_owned()))
            .collect();
        if self.strict_annotations {
            args.push("--strict-annotations".to_owned());
        }
        args.extend(
            self.import_map
                .iter()
                .map(|mapping| format!("--import-map={}={}", mapping.symbol, mapping.anchor)),
        );
        args.extend(
            self.include_function
                .iter()
                .map(|name| format!("--include-function={name}")),
        );
        args.extend(
            self.exclude_function
                .iter()
                .map(|name| format!("--exclude-function={name}")),
        );
        args.extend(
            self.wide_string_global
                .iter()
                .map(|name| format!("--wide-string-global={name}")),
        );
        if let Some(max_fns) = self.vm_max_functions {
            args.push(format!("--vm-max-functions={max_fns}"));
        }
        if !self.resolved_overrides.is_empty() {
            let payload = serde_json::to_string(&self.export_overrides())
                .expect("serialize resolved profile overrides");
            args.push(format!("--internal-overrides-json={payload}"));
        }
        args
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "lyra ir",
    about = "Transform textual LLVM 23 IR transactionally"
)]
struct IrArgs {
    #[arg(long, value_name = "FILE")]
    input: PathBuf,
    #[arg(long, value_name = "FILE")]
    output: PathBuf,
    #[command(flatten)]
    passes: PassOptions,
    /// Master RNG seed; otherwise inherit LYRA_SEED or use OS entropy.
    #[arg(long, value_name = "U64")]
    seed: Option<u64>,
    /// Discard debug metadata (preserved by default).
    #[arg(long)]
    strip_debug: bool,
}

pub(crate) fn run(raw: &[OsString]) -> Result<()> {
    let mut args = match IrArgs::try_parse_from(
        std::iter::once(OsString::from("lyra ir")).chain(raw.iter().cloned()),
    ) {
        Ok(args) => args,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            error.exit()
        }
        Err(error) => return Err(error.into()),
    };
    args.seed = args.passes.resolve_profile(args.seed)?;
    args.passes.protect_profile(&args.output)?;
    if let Some(seed) = args.seed {
        std::env::set_var("LYRA_SEED", seed.to_string());
    }
    process_file(&args.input, &args.output, &args.passes, args.strip_debug)
}

/// Resolve existing symlinks and missing components without creating directories.
pub(crate) fn resolve_destination_path(path: &Path) -> Result<PathBuf> {
    let mut destination = PathBuf::new();
    for component in std::path::absolute(path)?.components() {
        match component {
            // A Windows drive/UNC prefix is not yet an absolute filesystem path.
            std::path::Component::Prefix(prefix) => destination.push(prefix.as_os_str()),
            std::path::Component::ParentDir => {
                destination.pop();
            }
            std::path::Component::CurDir => {}
            other => {
                destination.push(other.as_os_str());
                match fs::canonicalize(&destination) {
                    Ok(path) => destination = path,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error).context("resolve destination path"),
                }
            }
        }
    }
    Ok(destination)
}

/// Configure LLVM before creating the first module. Rust local names can exceed
/// LLVM's default limit; truncation can merge distinct cloned block labels.
pub(crate) fn initialize_llvm() {
    static INITIALIZE: Once = Once::new();
    INITIALIZE.call_once(|| {
        let args = [
            c"lyra".as_ptr(),
            c"--non-global-value-max-name-size=-1".as_ptr(),
        ];
        unsafe {
            inkwell::llvm_sys::support::LLVMParseCommandLineOptions(
                args.len() as i32,
                args.as_ptr(),
                std::ptr::null(),
            );
        }
    });
}

pub(crate) fn reject_alias(input: &Path, output: &Path) -> Result<()> {
    let source = fs::canonicalize(input).context("resolving input path")?;
    match fs::canonicalize(output) {
        Ok(destination) => {
            anyhow::ensure!(source != destination, "output aliases the input path");
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let input_meta = fs::metadata(input)?;
                let output_meta = fs::metadata(output)?;
                anyhow::ensure!(
                    input_meta.dev() != output_meta.dev() || input_meta.ino() != output_meta.ino(),
                    "output aliases the input file"
                );
            }
            #[cfg(windows)]
            {
                anyhow::ensure!(
                    windows_file_identity(input)? != windows_file_identity(output)?,
                    "output aliases the input file"
                );
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("resolving output path"),
    }
    Ok(())
}

#[cfg(windows)]
fn windows_file_identity(path: &Path) -> Result<(u32, u64)> {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct FileInformation {
        attributes: u32,
        creation_time: [u32; 2],
        access_time: [u32; 2],
        write_time: [u32; 2],
        volume_serial: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(
            handle: *mut std::ffi::c_void,
            information: *mut FileInformation,
        ) -> i32;
    }
    let file = fs::File::open(path).context("opening file for alias detection")?;
    let mut information = std::mem::MaybeUninit::<FileInformation>::uninit();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), information.as_mut_ptr()) } == 0 {
        return Err(std::io::Error::last_os_error()).context("checking file identity");
    }
    let information = unsafe { information.assume_init() };
    Ok((
        information.volume_serial,
        (u64::from(information.index_high) << 32) | u64::from(information.index_low),
    ))
}

/// Validate, transform and atomically publish textual IR. Configuration errors
/// precede all input access; reusable processing never mutates the environment.
pub(crate) fn process_file(
    input: &Path,
    output: &Path,
    passes: &PassOptions,
    strip_debug: bool,
) -> Result<()> {
    process_file_as(input, output, passes, strip_debug, Serialization::Text)
}

/// The Clang full-LTO path shares parsing, passes and verification with public IR.
pub(crate) fn process_file_bitcode(
    input: &Path,
    output: &Path,
    passes: &PassOptions,
    strip_debug: bool,
) -> Result<()> {
    process_file_as(input, output, passes, strip_debug, Serialization::Bitcode)
}

#[derive(Clone, Copy)]
enum Serialization {
    Text,
    Bitcode,
}

/// Parse and verify a textual LLVM 23 IR file into `context`.
/// Rejects NUL bytes (bitcode/object files) and invalid IR.
pub(crate) fn load_verified_ir_module<'ctx>(
    context: &'ctx LLVMContext,
    input: &Path,
) -> Result<inkwell::module::Module<'ctx>> {
    let mut bytes = fs::read_to_string(input)
        .context("read textual LLVM IR file")?
        .into_bytes();
    anyhow::ensure!(
        !bytes.contains(&0),
        "input must be textual LLVM IR without NUL bytes (not bitcode or an object)"
    );
    bytes.push(0);
    initialize_llvm();
    let buffer = MemoryBuffer::create_from_memory_range_copy(
        &bytes,
        input
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("input.ll"),
    );
    let module = context
        .create_module_from_ir(buffer)
        .map_err(|error| anyhow::anyhow!("parse textual LLVM IR: {error}"))?;
    module
        .verify()
        .map_err(|error| anyhow::anyhow!("verify input IR: {error}"))?;
    Ok(module)
}

fn process_file_as(
    input: &Path,
    output: &Path,
    passes: &PassOptions,
    strip_debug: bool,
    serialization: Serialization,
) -> Result<()> {
    passes.validate()?;
    passes.protect_profile(output)?;
    reject_alias(input, output)?;
    let context = LLVMContext::create();
    let module = load_verified_ir_module(&context, input)?;
    if strip_debug {
        unsafe {
            inkwell::llvm_sys::debuginfo::LLVMStripModuleDebugInfo(module.as_mut_ptr());
        }
    }
    let mut obfuscator = obfuscator::Obfuscator {
        context: &context,
        module,
    };
    let annotations = crate::annotations::extract_and_strip(&mut obfuscator.module)?;
    if passes.resolved_overrides.is_empty() && !annotations.has_pass_overrides() {
        // SAFETY: the module outlives this guard; every pass preserves marked
        // definitions/storage. Error returns drop the guard before the obfuscator.
        let selection = unsafe {
            crate::selection::SelectionGuard::apply(
                &obfuscator.module,
                &passes.include_function,
                &passes.exclude_function,
            )
        };
        apply_single_layer_pipeline(&mut obfuscator, passes)?;
        drop(selection);
    } else {
        apply_layered_pipeline(&mut obfuscator, passes, &annotations)?;
    }
    obfuscator
        .module
        .verify()
        .map_err(|error| anyhow::anyhow!("verify transformed IR: {error}"))?;
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).context("creating IR output directory")?;
    // A newly created parent can make paths such as new/../input.ll resolve.
    reject_alias(input, output)?;
    passes.protect_profile(output)?;
    let staging = WorkDir::create(parent, false)?;
    let staged = staging.path().join(match serialization {
        Serialization::Text => "output.ll",
        Serialization::Bitcode => "output.bc",
    });
    // LLVM's file-printing binding requires a UTF-8 path.
    anyhow::ensure!(
        staged.to_str().is_some(),
        "IR output directory must have a UTF-8 path"
    );
    match serialization {
        Serialization::Text => obfuscator
            .module
            .print_to_file(&staged)
            .map_err(|error| anyhow::anyhow!("write staged IR: {error}"))?,
        Serialization::Bitcode => anyhow::ensure!(
            obfuscator.module.write_bitcode_to_path(&staged),
            "write staged LLVM bitcode"
        ),
    }
    fs::rename(&staged, output).context("atomically publishing transformed IR")?;
    Ok(())
}

fn apply_single_layer_pipeline(
    obfuscator: &mut obfuscator::Obfuscator<'_>,
    passes: &PassOptions,
) -> Result<()> {
    if passes.import_obfuscate {
        obfuscator
            .apply_import_obfuscation(&passes.import_map)
            .context("Import obfuscation failed")?;
    }
    let pre_memeq_stats = if passes.constant_blind_icmp {
        obfuscator
            .apply_constant_blind_memeq()
            .context("Constant-blind memeq failed")?
    } else {
        obfuscator::constant_blinding::PointFunctionStats::default()
    };
    if passes.array_encode {
        obfuscator
            .apply_array_encoding(passes.array_encode_indexed)
            .context("Array encoding failed")?;
    }
    if passes.string_enc {
        obfuscator
            .apply_string_encryption(
                &passes.wide_string_global,
                passes.string_lazy,
                passes.string_stack,
            )
            .context("String encryption failed")?;
    }
    // Snapshot genuine source hot-loop callees BEFORE virtualization turns
    // acyclic callers into synthetic VM interpreter loops (`lyra.vm`).
    let _hot_loop_guard = obfuscator::advanced_mba::HotLoopCalleeGuard::mark(&obfuscator.module);
    if passes.virtualize {
        obfuscator
            .apply_virtualization_configured(
                crate::obfuscator::virtualization::VmConfig {
                    superinstructions: passes.vm_superinstructions,
                    handler_diversify: passes.vm_handler_diversify,
                    keyed_bytecode: passes.vm_keyed_bytecode,
                    handler_nonlinear: passes.vm_handler_nonlinear,
                    opaque_dispatch: passes.vm_opaque_dispatch,
                    threaded_dispatch: passes.vm_threaded_dispatch,
                    skip_loops: passes.vm_skip_loops,
                    outline_loops: passes.vm_outline_loops,
                    shared_engine: passes.vm_shared_engine,
                    inline_callees: passes.vm_inline_callees,
                    outline_islands: passes.vm_outline_islands,
                    stack_bytecode: passes.vm_stack_bytecode,
                    max_functions: passes
                        .vm_max_functions
                        .unwrap_or(if passes.vm_shared_engine {
                            crate::obfuscator::virtualization::MAX_SHARED_ENGINE_FUNCTIONS
                        } else {
                            DEFAULT_MAX_FUNCTIONS
                        }),
                },
                &HashSet::new(),
            )
            .context("VM virtualization failed")?;
    }
    if passes.function_clone {
        obfuscator
            .apply_function_clone()
            .context("Function cloning failed")?;
    }
    if passes.function_merge {
        obfuscator
            .apply_function_merge(passes.function_merge_heterogeneous)
            .context("Selective function merging failed")?;
    }
    if passes.arg_encode {
        obfuscator
            .apply_arg_encode(passes.arg_pack)
            .context("Argument/return encoding failed")?;
    }
    if passes.block_outline {
        obfuscator
            .apply_block_outline()
            .context("Block outlining failed")?;
    }
    if passes.block_duplicate {
        obfuscator
            .apply_block_duplicate()
            .context("Block duplication failed")?;
    }
    if passes.opaque_predicates {
        obfuscator
            .apply_opaque_predicates(passes.opaque_predicates_coupled)
            .context("Opaque predicates failed")?;
    }
    if passes.control_flow_flatten {
        obfuscator
            .apply_control_flow_flatten(passes.flatten_keyed, passes.flatten_distributed)
            .context("Control flow flattening failed")?;
    }
    if passes.shuffle_blocks {
        obfuscator
            .apply_shuffle_blocks(passes.shuffle_layout)
            .context("Shuffle blocks failed")?;
    }
    if passes.indirect_branch {
        obfuscator
            .apply_indirect_branch()
            .context("Indirect branch failed")?;
    }
    // Analyze startup reachability and hot-loop callees before indirect-call
    // shares target tables across unrelated functions and obscures the
    // original call graph. The RAII guard unconditionally strips temporary
    // `lyra.hot_loop_callee` markers before opaque-symbols or exit.
    if passes.indirect_global {
        obfuscator
            .apply_indirect_global(passes.indirect_global_extended)
            .context("Indirect global access failed")?;
    }
    _hot_loop_guard.refresh();
    if passes.indirect_call {
        obfuscator
            .apply_indirect_call()
            .context("Indirect call failed")?;
    }
    if passes.gep_offset {
        obfuscator
            .apply_gep_offset(passes.gep_dynamic)
            .context("GEP offset obfuscation failed")?;
    }
    if passes.mba {
        obfuscator.apply_mba().context("MBA failed")?;
    } else if passes.mba_advanced {
        obfuscator
            .apply_advanced_mba()
            .context("Advanced MBA failed")?;
    } else if passes.mba_nonlinear {
        obfuscator
            .apply_nonlinear_mba()
            .context("Nonlinear MBA failed")?;
    }
    if passes.constant_blind {
        obfuscator
            .apply_constant_blinding_with_pre_memeq(
                passes.constant_blind_fp,
                passes.constant_blind_icmp,
                pre_memeq_stats,
            )
            .context("Constant blinding failed")?;
    }
    drop(_hot_loop_guard);
    strip_temporary_flatten_acyclic(&obfuscator.module);
    if passes.opaque_symbols {
        obfuscator
            .apply_opaque_symbols()
            .context("Opaque symbol naming failed")?;
    }
    Ok(())
}

fn strip_temporary_flatten_acyclic(module: &inkwell::module::Module<'_>) {
    let mut cur = module.get_first_function();
    while let Some(f) = cur {
        f.remove_string_attribute(
            inkwell::attributes::AttributeLoc::Function,
            "lyra.flatten.acyclic",
        );
        f.remove_string_attribute(
            inkwell::attributes::AttributeLoc::Function,
            "lyra.flatten.cold",
        );
        cur = f.get_next_function();
    }
}

fn live_defined_functions(module: &inkwell::module::Module<'_>) -> HashSet<LLVMValueRef> {
    module
        .get_functions()
        .filter(|function| function.count_basic_blocks() > 0)
        .map(|function| function.as_value_ref())
        .collect()
}

fn is_internal_synthesized(function: &inkwell::values::FunctionValue<'_>) -> bool {
    for marker in ["lyra.runtime", "lyra.vm", "lyra.no_obfuscate"] {
        if function
            .get_string_attribute(AttributeLoc::Function, marker)
            .is_some()
        {
            return true;
        }
    }
    if let Ok(name) = function.get_name().to_str() {
        if name.starts_with("__lyra_") || name.starts_with("lyra_decrypt_strings_stub_") {
            return true;
        }
    }
    false
}

/// Execute Lyra's fixed canonical pass pipeline once across disjoint
/// per-function layer assignments (version-2 layered profiles and/or source
/// function annotations from `lyra-macros` / `include/lyra.h`). Layers sharing
/// identical options for a stage run together under a single `SelectionGuard`
/// so shared constant tables and strings are transformed once, while function-
/// synthesizing, virtualization, and flattening stages run per-layer (explicit
/// overrides and source annotations first) so distinct tiers never mix or
/// cross-merge.
fn apply_layered_pipeline(
    obfuscator: &mut obfuscator::Obfuscator<'_>,
    passes: &PassOptions,
    annotations: &crate::annotations::ModuleAnnotations,
) -> Result<()> {
    let included: HashSet<&[u8]> = passes
        .include_function
        .iter()
        .map(|name| name.as_bytes())
        .collect();
    let excluded: HashSet<&[u8]> = passes
        .exclude_function
        .iter()
        .map(|name| name.as_bytes())
        .collect();
    let mut override_lookup: std::collections::HashMap<&[u8], usize> =
        std::collections::HashMap::new();
    for (idx, ov) in passes.resolved_overrides.iter().enumerate() {
        for name in &ov.functions {
            override_lookup.insert(name.as_bytes(), idx + 1);
        }
    }

    // Build owned PassOptions for annotation-synthesized layers (deduplicated
    // by effective enabled passes + vm_max_functions so identically annotated
    // functions share a single layer).
    let mut owned_annotation_layers: Vec<(PassOptions, bool /*explicit_max*/)> = Vec::new();
    let mut ann_key_to_idx: std::collections::HashMap<
        (Vec<&'static str>, Option<usize>, bool),
        usize,
    > = std::collections::HashMap::new();
    let mut ann_fn_to_layer: std::collections::HashMap<LLVMValueRef, usize> =
        std::collections::HashMap::new();
    struct ActiveAnnotated {
        fn_ref: LLVMValueRef,
        name: String,
        requested_vm: bool,
        requested_flatten: bool,
        strict: bool,
        ineligible_before_passes: bool,
    }
    let mut active_annotated: Vec<ActiveAnnotated> = Vec::new();
    let forced_vm_all = annotations.forced_vm_set();

    let mut fn_by_ref: std::collections::HashMap<LLVMValueRef, inkwell::values::FunctionValue<'_>> =
        std::collections::HashMap::new();
    for function in obfuscator.module.get_functions() {
        if function.count_basic_blocks() > 0 {
            fn_by_ref.insert(function.as_value_ref(), function);
        }
    }

    let first_ann_layer = 1 + passes.resolved_overrides.len();
    for &fn_ref in &annotations.order {
        let ann = &annotations.by_fn[&fn_ref];
        if !ann.has_pass_directives() {
            continue;
        }
        let Some(&function) = fn_by_ref.get(&fn_ref) else {
            continue;
        };
        if function
            .get_string_attribute(AttributeLoc::Function, "lyra.no_obfuscate")
            .is_some()
        {
            continue;
        }
        let name = function.get_name().to_bytes();
        let is_excluded =
            (!included.is_empty() && !included.contains(name)) || excluded.contains(name);
        if is_excluded || override_lookup.contains_key(name) {
            continue;
        }
        let resolved = ann.resolve_pass_options(passes)?;
        let key = (
            resolved.enabled_pass_names(),
            resolved.vm_max_functions,
            ann.vm_max_functions.is_some(),
        );
        let ann_idx = if let Some(&existing) = ann_key_to_idx.get(&key) {
            existing
        } else {
            let idx = owned_annotation_layers.len();
            owned_annotation_layers.push((resolved.clone(), ann.vm_max_functions.is_some()));
            ann_key_to_idx.insert(key, idx);
            idx
        };
        ann_fn_to_layer.insert(fn_ref, first_ann_layer + ann_idx);
        let has_eh_aware_pass = resolved.mba
            || resolved.mba_advanced
            || resolved.mba_nonlinear
            || resolved.shuffle_blocks
            || resolved.block_duplicate
            || resolved.control_flow_flatten
            || resolved.indirect_branch
            || resolved.opaque_predicates
            || resolved.indirect_call
            || resolved.constant_blind
            || resolved.array_encode
            || resolved.string_enc
            || resolved.opaque_symbols;
        let ineligible_before_passes = if has_eh_aware_pass {
            obfuscator::util::should_skip_function_allowing_eh(&function)
        } else {
            obfuscator::util::should_skip_function(&function)
        };
        active_annotated.push(ActiveAnnotated {
            fn_ref,
            name: ann.name.clone(),
            requested_vm: ann.explicitly_requests_virtualize(),
            requested_flatten: ann.explicitly_requests_flatten(),
            strict: ann.strict || passes.strict_annotations,
            ineligible_before_passes,
        });
    }

    let mut layers: Vec<(&PassOptions, HashSet<LLVMValueRef>, bool, bool)> =
        Vec::with_capacity(1 + passes.resolved_overrides.len() + owned_annotation_layers.len());
    layers.push((passes, HashSet::new(), false, false));
    for ov in &passes.resolved_overrides {
        layers.push((&ov.passes, HashSet::new(), false, false));
    }
    for (ann_opts, explicit_max) in &owned_annotation_layers {
        layers.push((ann_opts, HashSet::new(), true, *explicit_max));
    }
    for function in obfuscator.module.get_functions() {
        if function.count_basic_blocks() == 0 {
            continue;
        }
        if function
            .get_string_attribute(AttributeLoc::Function, "lyra.no_obfuscate")
            .is_some()
        {
            continue;
        }
        let name = function.get_name().to_bytes();
        let is_excluded =
            (!included.is_empty() && !included.contains(name)) || excluded.contains(name);
        if is_excluded {
            continue;
        }
        let fn_ref = function.as_value_ref();
        let target_layer = override_lookup
            .get(name)
            .copied()
            .or_else(|| ann_fn_to_layer.get(&fn_ref).copied())
            .unwrap_or(0);
        layers[target_layer].1.insert(fn_ref);
    }

    let layer_order = |len: usize| -> Vec<usize> { (1..len).chain(std::iter::once(0)).collect() };

    fn run_grouped<K, KeyFn, RunFn>(
        obfuscator: &mut obfuscator::Obfuscator<'_>,
        layers: &[(&PassOptions, HashSet<LLVMValueRef>, bool, bool)],
        order: &[usize],
        mut key_fn: KeyFn,
        mut run_fn: RunFn,
    ) -> Result<()>
    where
        K: Eq + Clone,
        KeyFn: FnMut(&PassOptions) -> Option<K>,
        RunFn: FnMut(&mut obfuscator::Obfuscator<'_>, &K) -> Result<()>,
    {
        let mut groups: Vec<(K, Vec<usize>)> = Vec::new();
        for &idx in order {
            if let Some(key) = key_fn(layers[idx].0) {
                if let Some((_, indices)) = groups.iter_mut().find(|(k, _)| k == &key) {
                    indices.push(idx);
                } else {
                    groups.push((key, vec![idx]));
                }
            }
        }
        for (key, indices) in groups {
            let live = live_defined_functions(&obfuscator.module);
            let mut active = HashSet::new();
            for idx in indices {
                for &fn_ref in &layers[idx].1 {
                    if live.contains(&fn_ref) {
                        active.insert(fn_ref);
                    }
                }
            }
            if active.is_empty() {
                continue;
            }
            let guard = unsafe {
                crate::selection::SelectionGuard::apply_selected(&obfuscator.module, &active)
            };
            run_fn(obfuscator, &key)?;
            drop(guard);
        }
        Ok(())
    }

    fn run_per_layer<EnFn, RunFn>(
        obfuscator: &mut obfuscator::Obfuscator<'_>,
        layers: &mut [(&PassOptions, HashSet<LLVMValueRef>, bool, bool)],
        order: &[usize],
        adopt_new: bool,
        skip_vm: bool,
        mut enabled_fn: EnFn,
        mut run_fn: RunFn,
    ) -> Result<()>
    where
        EnFn: FnMut(&PassOptions) -> bool,
        RunFn: FnMut(
            &mut obfuscator::Obfuscator<'_>,
            &PassOptions,
            &HashSet<LLVMValueRef>,
            bool,
            bool,
        ) -> Result<()>,
    {
        for &idx in order {
            let (cfg, is_ann_layer, explicit_max) = (layers[idx].0, layers[idx].2, layers[idx].3);
            if !enabled_fn(cfg) {
                continue;
            }
            let before_live = live_defined_functions(&obfuscator.module);
            let vm_fns: HashSet<LLVMValueRef> = if skip_vm {
                obfuscator
                    .module
                    .get_functions()
                    .filter(|f| {
                        f.get_string_attribute(AttributeLoc::Function, "lyra.vm")
                            .is_some()
                    })
                    .map(|f| f.as_value_ref())
                    .collect()
            } else {
                HashSet::new()
            };
            let active: HashSet<LLVMValueRef> = layers[idx]
                .1
                .iter()
                .copied()
                .filter(|fn_ref| before_live.contains(fn_ref) && !vm_fns.contains(fn_ref))
                .collect();
            if active.is_empty() {
                continue;
            }
            let guard = unsafe {
                crate::selection::SelectionGuard::apply_selected(&obfuscator.module, &active)
            };
            run_fn(obfuscator, cfg, &active, is_ann_layer, explicit_max)?;
            drop(guard);
            let after_live = live_defined_functions(&obfuscator.module);
            layers[idx].1.retain(|fn_ref| after_live.contains(fn_ref));
            if adopt_new {
                for function in obfuscator.module.get_functions() {
                    if function.count_basic_blocks() == 0 {
                        continue;
                    }
                    let fn_ref = function.as_value_ref();
                    if !before_live.contains(&fn_ref) && !is_internal_synthesized(&function) {
                        layers[idx].1.insert(fn_ref);
                    }
                }
            }
        }
        Ok(())
    }

    let order = layer_order(layers.len());

    // 1. Import obfuscation (top-level only, across all globally selected functions).
    if passes.import_obfuscate {
        let live = live_defined_functions(&obfuscator.module);
        let active: HashSet<LLVMValueRef> = layers
            .iter()
            .flat_map(|(_, fns, _, _)| fns.iter().copied())
            .filter(|fn_ref| live.contains(fn_ref))
            .collect();
        if !active.is_empty() {
            let guard = unsafe {
                crate::selection::SelectionGuard::apply_selected(&obfuscator.module, &active)
            };
            obfuscator
                .apply_import_obfuscation(&passes.import_map)
                .context("Import obfuscation failed")?;
            drop(guard);
        }
    }

    // 2. Pre-VM constant-blind memeq (before array encoding so constant arrays
    //    used strictly as equality targets upgrade to one-way RSA-512 point
    //    functions while lookup tables / S-boxes proceed to array encoding).
    let mut pre_memeq_stats = obfuscator::constant_blinding::PointFunctionStats::default();
    run_grouped(
        obfuscator,
        &layers,
        &order,
        |p| p.constant_blind_icmp.then_some(()),
        |obf, _| {
            let stats = obf
                .apply_constant_blind_memeq()
                .context("Constant-blind memeq failed")?;
            pre_memeq_stats.add_assign(stats);
            Ok(())
        },
    )?;

    // 3. Array encoding (mark explicitly forced-VM functions so array encoding
    //    keeps their hoisted key schedule compact instead of duplicating native
    //    opaque-zero/MBA bloat into functions about to be virtualized).
    {
        let _force_vm_guard =
            crate::annotations::ForceVmGuard::apply(&obfuscator.module, &forced_vm_all);
        run_grouped(
            obfuscator,
            &layers,
            &order,
            |p| p.array_encode.then_some(p.array_encode_indexed),
            |obf, &indexed| {
                obf.apply_array_encoding(indexed)
                    .context("Array encoding failed")
            },
        )?;
    }

    // 4. String encryption.
    run_grouped(
        obfuscator,
        &layers,
        &order,
        |p| p.string_enc.then_some((p.string_lazy, p.string_stack)),
        |obf, &(lazy, stack)| {
            obf.apply_string_encryption(&passes.wide_string_global, lazy, stack)
                .context("String encryption failed")
        },
    )?;

    // Snapshot genuine source hot-loop callees BEFORE virtualization turns
    // acyclic callers into synthetic VM interpreter loops (`lyra.vm`).
    let _hot_loop_guard = obfuscator::advanced_mba::HotLoopCalleeGuard::mark(&obfuscator.module);

    // 5. VM virtualization (per-layer, explicit overrides and source annotations
    //    before base so explicitly targeted functions receive priority).
    let mut vm_outcomes: std::collections::HashMap<LLVMValueRef, Option<&'static str>> =
        std::collections::HashMap::new();
    run_per_layer(
        obfuscator,
        &mut layers,
        &order,
        /*adopt_new=*/ false,
        /*skip_vm=*/ false,
        |p| p.virtualize,
        |obf, p, active, is_ann_layer, explicit_max| {
            let layer_forced: HashSet<LLVMValueRef> = if is_ann_layer {
                active
                    .iter()
                    .copied()
                    .filter(|fn_ref| forced_vm_all.contains(fn_ref))
                    .collect()
            } else {
                HashSet::new()
            };
            let base_max = p.vm_max_functions.unwrap_or(DEFAULT_MAX_FUNCTIONS);
            let effective_max = if is_ann_layer && !explicit_max && !layer_forced.is_empty() {
                let already_vm =
                    crate::obfuscator::virtualization::count_virtualized_functions(&obf.module);
                (already_vm + layer_forced.len()).clamp(base_max, MAX_VM_FUNCTIONS_LIMIT)
            } else {
                base_max
            };
            let effective_max = if p.vm_shared_engine && !explicit_max {
                effective_max.max(crate::obfuscator::virtualization::MAX_SHARED_ENGINE_FUNCTIONS)
            } else {
                effective_max
            };
            let report = obf
                .apply_virtualization_configured(
                    crate::obfuscator::virtualization::VmConfig {
                        superinstructions: p.vm_superinstructions,
                        handler_diversify: p.vm_handler_diversify,
                        keyed_bytecode: p.vm_keyed_bytecode,
                        handler_nonlinear: p.vm_handler_nonlinear,
                        opaque_dispatch: p.vm_opaque_dispatch,
                        threaded_dispatch: p.vm_threaded_dispatch,
                        skip_loops: p.vm_skip_loops,
                        outline_loops: p.vm_outline_loops,
                        shared_engine: p.vm_shared_engine,
                        inline_callees: p.vm_inline_callees,
                        outline_islands: p.vm_outline_islands,
                        stack_bytecode: p.vm_stack_bytecode,
                        max_functions: effective_max,
                    },
                    &layer_forced,
                )
                .context("VM virtualization failed")?;
            for &fn_ref in active {
                if let Some(&outcome) = report.get(&fn_ref) {
                    vm_outcomes.insert(fn_ref, outcome);
                }
            }
            Ok(())
        },
    )?;

    // Module-level caller-entangled CtxKey boundary pass after per-layer
    // SelectionGuards have restored temporary `lyra.no_obfuscate` marks on
    // non-annotated callers (preserving genuine user exclusions).
    if layers
        .iter()
        .any(|(cfg, _, _, _)| cfg.virtualize && cfg.vm_shared_engine)
    {
        let name_to_layer: std::collections::HashMap<String, usize> = layers
            .iter()
            .enumerate()
            .flat_map(|(idx, (_, fns, _, _))| {
                obfuscator
                    .module
                    .get_functions()
                    .filter(move |f| fns.contains(&f.as_value_ref()))
                    .map(move |f| (f.get_name().to_string_lossy().into_owned(), idx))
            })
            .collect();
        let (ent_fns, _) = obfuscator
            .entangle_vm_caller_boundaries()
            .context("VM caller-entangled CtxKey pass failed")?;
        if ent_fns > 0 {
            let live = live_defined_functions(&obfuscator.module);
            for (_, fns, _, _) in &mut layers {
                fns.retain(|r| live.contains(r));
            }
            for f in obfuscator.module.get_functions() {
                if f.count_basic_blocks() == 0 {
                    continue;
                }
                if let Some(&idx) = name_to_layer.get(f.get_name().to_string_lossy().as_ref()) {
                    layers[idx].1.insert(f.as_value_ref());
                }
            }
        }
    }

    // 6. Function cloning (per-layer so clones stay inside their layer).
    run_per_layer(
        obfuscator,
        &mut layers,
        &order,
        /*adopt_new=*/ true,
        /*skip_vm=*/ true,
        |p| p.function_clone,
        |obf, _, _, _, _| {
            obf.apply_function_clone()
                .context("Function cloning failed")
        },
    )?;

    // 7. Function merging: group layers sharing `function_merge_heterogeneous`
    //    so cross-layer callers (e.g. base layer calling `#[lyra::vm]` entry
    //    stubs) remain eligible while standalone non-stub `lyra.vm` bodies stay
    //    excluded inside `function_merge`.
    {
        let mut groups: Vec<(bool, Vec<usize>)> = Vec::new();
        for &idx in &order {
            if layers[idx].0.function_merge {
                let key = layers[idx].0.function_merge_heterogeneous;
                if let Some((_, indices)) = groups.iter_mut().find(|(k, _)| *k == key) {
                    indices.push(idx);
                } else {
                    groups.push((key, vec![idx]));
                }
            }
        }
        for (heterogeneous, indices) in groups {
            let before_live = live_defined_functions(&obfuscator.module);
            let mut active = HashSet::new();
            for &idx in &indices {
                for &fn_ref in &layers[idx].1 {
                    if before_live.contains(&fn_ref) {
                        active.insert(fn_ref);
                    }
                }
            }
            if active.is_empty() {
                continue;
            }
            let guard = unsafe {
                crate::selection::SelectionGuard::apply_selected(&obfuscator.module, &active)
            };
            obfuscator
                .apply_function_merge(heterogeneous)
                .context("Selective function merging failed")?;
            drop(guard);
            let after_live = live_defined_functions(&obfuscator.module);
            for &idx in &indices {
                layers[idx].1.retain(|fn_ref| after_live.contains(fn_ref));
            }
            let owner_idx = indices[0];
            for function in obfuscator.module.get_functions() {
                if function.count_basic_blocks() == 0 {
                    continue;
                }
                let new_ref = function.as_value_ref();
                if !before_live.contains(&new_ref) && !is_internal_synthesized(&function) {
                    layers[owner_idx].1.insert(new_ref);
                }
            }
        }
    }

    // 8. Argument/return encoding (re-adopt functions replaced by --arg-pack
    //    into their owning layer so downstream passes and --opaque-symbols still
    //    see the packed replacement).
    {
        let mut groups: Vec<(bool, Vec<usize>)> = Vec::new();
        for &idx in &order {
            if layers[idx].0.arg_encode {
                let key = layers[idx].0.arg_pack;
                if let Some((_, indices)) = groups.iter_mut().find(|(k, _)| *k == key) {
                    indices.push(idx);
                } else {
                    groups.push((key, vec![idx]));
                }
            }
        }
        for (pack, indices) in groups {
            let before_live = live_defined_functions(&obfuscator.module);
            let mut active = HashSet::new();
            let mut name_to_owner: std::collections::HashMap<Vec<u8>, (usize, LLVMValueRef)> =
                std::collections::HashMap::new();
            for &idx in &indices {
                for &fn_ref in &layers[idx].1 {
                    if before_live.contains(&fn_ref) {
                        active.insert(fn_ref);
                    }
                }
            }
            if active.is_empty() {
                continue;
            }
            if pack {
                for function in obfuscator.module.get_functions() {
                    if function.count_basic_blocks() == 0 {
                        continue;
                    }
                    let fn_ref = function.as_value_ref();
                    if !active.contains(&fn_ref) {
                        continue;
                    }
                    if let Some(&owner) = indices.iter().find(|&&i| layers[i].1.contains(&fn_ref)) {
                        name_to_owner
                            .insert(function.get_name().to_bytes().to_vec(), (owner, fn_ref));
                    }
                }
            }
            let guard = unsafe {
                crate::selection::SelectionGuard::apply_selected(&obfuscator.module, &active)
            };
            obfuscator
                .apply_arg_encode(pack)
                .context("Argument/return encoding failed")?;
            drop(guard);
            if pack {
                let after_live = live_defined_functions(&obfuscator.module);
                for &idx in &indices {
                    layers[idx].1.retain(|fn_ref| after_live.contains(fn_ref));
                }
                for function in obfuscator.module.get_functions() {
                    if function.count_basic_blocks() == 0 {
                        continue;
                    }
                    let new_ref = function.as_value_ref();
                    if before_live.contains(&new_ref) || is_internal_synthesized(&function) {
                        continue;
                    }
                    if let Some(&(owner, old_ref)) =
                        name_to_owner.get(function.get_name().to_bytes())
                    {
                        layers[owner].1.insert(new_ref);
                        for entry in &mut active_annotated {
                            if entry.fn_ref == old_ref {
                                entry.fn_ref = new_ref;
                            }
                        }
                    }
                }
            }
        }
    }

    // 9. Block outlining (per-layer so outlined helpers inherit their layer).
    run_per_layer(
        obfuscator,
        &mut layers,
        &order,
        /*adopt_new=*/ true,
        /*skip_vm=*/ true,
        |p| p.block_outline,
        |obf, _, _, _, _| obf.apply_block_outline().context("Block outlining failed"),
    )?;

    // 10. Block duplication.
    run_grouped(
        obfuscator,
        &layers,
        &order,
        |p| p.block_duplicate.then_some(()),
        |obf, _| {
            obf.apply_block_duplicate()
                .context("Block duplication failed")
        },
    )?;

    // 11. Opaque predicates.
    run_grouped(
        obfuscator,
        &layers,
        &order,
        |p| p.opaque_predicates.then_some(p.opaque_predicates_coupled),
        |obf, &coupled| {
            obf.apply_opaque_predicates(coupled)
                .context("Opaque predicates failed")
        },
    )?;

    // 12. Control flow flattening (per-layer so explicit overrides and
    //     source-annotated functions receive priority ahead of base layer 0).
    let mut flatten_outcomes: std::collections::HashMap<LLVMValueRef, Option<&'static str>> =
        std::collections::HashMap::new();
    run_per_layer(
        obfuscator,
        &mut layers,
        &order,
        /*adopt_new=*/ false,
        /*skip_vm=*/ true,
        |p| p.control_flow_flatten,
        |obf, p, active, _, _| {
            let report = obf
                .apply_control_flow_flatten_with_report(p.flatten_keyed, p.flatten_distributed)
                .context("Control flow flattening failed")?;
            for &fn_ref in active {
                if let Some(&outcome) = report.get(&fn_ref) {
                    flatten_outcomes.insert(fn_ref, outcome);
                }
            }
            Ok(())
        },
    )?;

    // 13. Shuffle blocks / layout.
    run_grouped(
        obfuscator,
        &layers,
        &order,
        |p| p.shuffle_blocks.then_some(p.shuffle_layout),
        |obf, &layout| {
            obf.apply_shuffle_blocks(layout)
                .context("Shuffle blocks failed")
        },
    )?;

    // 14. Indirect branch.
    run_grouped(
        obfuscator,
        &layers,
        &order,
        |p| p.indirect_branch.then_some(()),
        |obf, _| {
            obf.apply_indirect_branch()
                .context("Indirect branch failed")
        },
    )?;

    // 15. Indirect global.
    run_grouped(
        obfuscator,
        &layers,
        &order,
        |p| p.indirect_global.then_some(p.indirect_global_extended),
        |obf, &extended| {
            obf.apply_indirect_global(extended)
                .context("Indirect global access failed")
        },
    )?;

    // Refresh transitive hot-loop callees after clone/merge/outline/flatten
    // (skipping synthetic `lyra.vm` and `lyra.flatten.acyclic` loops) before
    // `--indirect-call` rewrites direct calls into table loads.
    _hot_loop_guard.refresh();

    // 16. Indirect call.
    run_grouped(
        obfuscator,
        &layers,
        &order,
        |p| p.indirect_call.then_some(()),
        |obf, _| obf.apply_indirect_call().context("Indirect call failed"),
    )?;

    // 17. GEP offset obfuscation.
    run_grouped(
        obfuscator,
        &layers,
        &order,
        |p| p.gep_offset.then_some(p.gep_dynamic),
        |obf, &dynamic| {
            obf.apply_gep_offset(dynamic)
                .context("GEP offset obfuscation failed")
        },
    )?;

    // 18. MBA (legacy / advanced / nonlinear).
    run_grouped(
        obfuscator,
        &layers,
        &order,
        |p| {
            if p.mba {
                Some(0u8)
            } else if p.mba_advanced {
                Some(1u8)
            } else if p.mba_nonlinear {
                Some(2u8)
            } else {
                None
            }
        },
        |obf, &mode| match mode {
            0 => obf.apply_mba().context("MBA failed"),
            1 => obf.apply_advanced_mba().context("Advanced MBA failed"),
            _ => obf.apply_nonlinear_mba().context("Nonlinear MBA failed"),
        },
    )?;

    // 19. Constant blinding.
    let cb_annotated: HashSet<LLVMValueRef> = layers
        .iter()
        .filter(|(cfg, _, is_ann_layer, _)| *is_ann_layer && cfg.constant_blind)
        .flat_map(|(_, fns, _, _)| fns.iter().copied())
        .collect();
    let _cb_annotated_guard =
        crate::annotations::AnnotatedConstantBlindGuard::apply(&obfuscator.module, &cb_annotated);
    let mut pending_pre_memeq = Some(pre_memeq_stats);
    run_grouped(
        obfuscator,
        &layers,
        &order,
        |p| {
            p.constant_blind
                .then_some((p.constant_blind_fp, p.constant_blind_icmp))
        },
        |obf, &(fp, icmp)| {
            let pre = if icmp {
                pending_pre_memeq.take().unwrap_or_default()
            } else {
                obfuscator::constant_blinding::PointFunctionStats::default()
            };
            obf.apply_constant_blinding_with_pre_memeq(fp, icmp, pre)
                .context("Constant blinding failed")
        },
    )?;
    drop(_cb_annotated_guard);

    drop(_hot_loop_guard);
    strip_temporary_flatten_acyclic(&obfuscator.module);

    // 20. Opaque symbols (runs once at the very end across all selected layers
    //     plus Lyra-synthesized runtime helpers so `__lyra_*` names never leak).
    {
        let live = live_defined_functions(&obfuscator.module);
        let mut active = HashSet::new();
        for &idx in &order {
            if layers[idx].0.opaque_symbols {
                for &fn_ref in &layers[idx].1 {
                    if live.contains(&fn_ref) {
                        active.insert(fn_ref);
                    }
                }
            }
        }
        if !active.is_empty() {
            for function in obfuscator.module.get_functions() {
                if function.count_basic_blocks() == 0 {
                    continue;
                }
                if function
                    .get_string_attribute(AttributeLoc::Function, "lyra.no_obfuscate")
                    .is_some()
                {
                    continue;
                }
                let is_runtime = function
                    .get_string_attribute(AttributeLoc::Function, "lyra.runtime")
                    .is_some()
                    || function.get_name().to_str().is_ok_and(|name| {
                        name.starts_with("__lyra_")
                            || name.starts_with("lyra_decrypt_strings_stub_")
                    });
                if is_runtime {
                    active.insert(function.as_value_ref());
                }
            }
            let guard = unsafe {
                crate::selection::SelectionGuard::apply_selected(&obfuscator.module, &active)
            };
            obfuscator
                .apply_opaque_symbols()
                .context("Opaque symbol naming failed")?;
            drop(guard);
        }
    }

    // 21. Source-annotation diagnostics & strict enforcement.
    for entry in &active_annotated {
        if entry.requested_vm {
            if let Some(reason) = vm_outcomes
                .get(&entry.fn_ref)
                .copied()
                .unwrap_or(Some("function_exclusion"))
            {
                if entry.strict {
                    anyhow::bail!(
                        "strict annotation on function `{}` failed: virtualize skipped ({reason})",
                        entry.name
                    );
                }
                tracing::warn!(
                    target: "lyra::ir",
                    function = %entry.name,
                    reason = reason,
                    "source annotation could not virtualize; kept native"
                );
            }
        } else if entry.requested_flatten {
            if let Some(reason) = flatten_outcomes
                .get(&entry.fn_ref)
                .copied()
                .unwrap_or(Some("function_exclusion"))
            {
                if entry.strict {
                    anyhow::bail!(
                        "strict annotation on function `{}` failed: control-flow-flatten skipped ({reason})",
                        entry.name
                    );
                }
                tracing::warn!(
                    target: "lyra::ir",
                    function = %entry.name,
                    reason = reason,
                    "source annotation could not flatten; kept native"
                );
            }
        } else if entry.ineligible_before_passes {
            if entry.strict {
                anyhow::bail!(
                    "strict annotation on function `{}` failed: function is ineligible for obfuscation (EH, COMDAT, or non-unique linkage)",
                    entry.name
                );
            }
            tracing::warn!(
                target: "lyra::ir",
                function = %entry.name,
                "source annotation skipped: function is ineligible (eh, comdat, or non-unique linkage)"
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_profile_union_and_internal_transport_select_exact_storage() {
        use inkwell::values::AnyValue;

        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = work.path().join("input.ll");
        let output = work.path().join("output.ll");
        let profile = work.path().join("profile.json");
        let names = [" profile 雪 ", "--quotes'\"\\雪", "unselected"];
        let mut source = String::from(
            "target triple = \"x86_64-unknown-linux-gnu\"\n\
             target datalayout = \"e-p:64:64-i16:16-i32:32-i64:64-n8:16:32:64-S128\"\n",
        );
        for name in names {
            let escaped: String = name.bytes().map(|byte| format!("\\{byte:02X}")).collect();
            source.push_str(&format!(
                "@\"{escaped}\" = private constant [4 x i16] [i16 65, i16 0, i16 55296, i16 65535], align 2\n"
            ));
        }
        fs::write(&input, &source).unwrap();
        let context = LLVMContext::create();
        let original = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                source.as_bytes(),
                "original",
            ))
            .unwrap();
        for profile_enables_pass in [false, true] {
            fs::write(
                &profile,
                serde_json::to_vec(&serde_json::json!({
                    "version":1, "seed":7,
                    "passes":if profile_enables_pass { vec!["string-enc"] } else { vec![] },
                    "wide-string-globals":[names[0]],
                }))
                .unwrap(),
            )
            .unwrap();
            for separate_value in [false, true] {
                let mut raw = vec![
                    "lyra ir".to_owned(),
                    "--input".into(),
                    input.to_str().unwrap().into(),
                    "--output".into(),
                    output.to_str().unwrap().into(),
                    "--profile".into(),
                    profile.to_str().unwrap().into(),
                ];
                if !profile_enables_pass {
                    raw.push("--string-enc".into());
                }
                if separate_value {
                    raw.extend(["--wide-string-global".into(), names[1].into()]);
                } else {
                    raw.push(format!("--wide-string-global={}", names[1]));
                }
                let mut args = IrArgs::try_parse_from(raw).unwrap();
                args.passes.resolve_profile(None).unwrap();
                let transported = crate::argument_codec::decode(
                    &crate::argument_codec::encode(&args.passes.internal_args()).unwrap(),
                )
                .unwrap();
                let transported = if separate_value {
                    transported
                        .into_iter()
                        .flat_map(|flag| {
                            if let Some(name) = flag.strip_prefix("--wide-string-global=") {
                                vec!["--wide-string-global".to_owned(), name.to_owned()]
                            } else {
                                vec![flag]
                            }
                        })
                        .collect()
                } else {
                    transported
                };
                let internal = crate::parse_obfuscate_flags(&transported).unwrap();
                for passes in [&args.passes, &internal] {
                    process_file(&input, &output, passes, false).unwrap();
                    let transformed = context
                        .create_module_from_ir(MemoryBuffer::create_from_file(&output).unwrap())
                        .unwrap();
                    transformed.verify().unwrap();
                    for (index, name) in names.iter().enumerate() {
                        let before = original.get_global(name).unwrap();
                        let after = transformed.get_global(name).unwrap();
                        assert_eq!(
                            before.get_initializer().unwrap().get_type(),
                            after.get_initializer().unwrap().get_type(),
                        );
                        assert_eq!(before.get_alignment(), after.get_alignment());
                        let unchanged = before
                            .get_initializer()
                            .unwrap()
                            .print_to_string()
                            .to_string()
                            == after
                                .get_initializer()
                                .unwrap()
                                .print_to_string()
                                .to_string();
                        assert_eq!(unchanged, index == 2, "{name}");
                    }
                    assert_eq!(fs::read_to_string(&input).unwrap(), source);
                }
            }
        }
    }

    #[test]
    fn invalid_wide_cli_options_fail_before_loading_or_creating_files() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = work.path().join("missing.ll");
        let output = work.path().join("new/output.ll");
        let mut cases = vec![vec!["--wide-string-global=wide".to_owned()]];
        for invalid in ["".to_owned(), "nul\0name".into(), "雪".repeat(1366)] {
            cases.push(vec![
                "--string-enc".into(),
                format!("--wide-string-global={invalid}"),
            ]);
        }
        let mut too_many = vec!["--string-enc".to_owned()];
        too_many.extend((0..257).map(|_| "--wide-string-global=wide".to_owned()));
        cases.push(too_many);
        for flags in cases {
            let mut raw = vec![
                OsString::from("--input"),
                input.clone().into_os_string(),
                OsString::from("--output"),
                output.clone().into_os_string(),
            ];
            raw.extend(flags.into_iter().map(OsString::from));
            let error = run(&raw).unwrap_err();
            assert!(
                format!("{error:#}").contains("wide-string-global"),
                "{error:#}"
            );
            assert!(!input.exists());
            assert!(!output.parent().unwrap().exists());
        }
    }

    #[test]
    fn profiles_merge_effective_options_and_explicit_seed_wins() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let profile = work.path().join("profile with spaces.json");
        fs::write(
            &profile,
            r#"{
            "version":1,"seed":18446744073709551615,
            "passes":["import-obfuscate","virtualize","constant-blind"],
            "include-functions":[" profile 雪 "],
            "exclude-functions":["source opt out"]
        }"#,
        )
        .unwrap();
        for seed in [None, Some(0), Some(42)] {
            let mut args = IrArgs::try_parse_from([
                "lyra ir",
                "--input",
                "missing.ll",
                "--output",
                "output.ll",
                "--profile",
                profile.to_str().unwrap(),
                "--import-map=target=anchor",
                "--vm-superinstructions",
                "--vm-handler-diversify",
                "--constant-blind",
                "--include-function",
                "--leading-hyphen",
                "--exclude-function=another",
            ])
            .unwrap();
            assert_eq!(
                args.passes.resolve_profile(seed).unwrap(),
                seed.or(Some(u64::MAX))
            );
            assert!(
                args.passes.import_obfuscate
                    && args.passes.virtualize
                    && args.passes.vm_superinstructions
                    && args.passes.vm_handler_diversify
                    && args.passes.constant_blind
            );
            assert_eq!(args.passes.import_map[0].symbol, "target");
            assert_eq!(
                args.passes.include_function,
                [" profile 雪 ", "--leading-hyphen"]
            );
            assert_eq!(args.passes.exclude_function, ["source opt out", "another"]);
            let forwarded = args.passes.internal_args();
            assert!(!forwarded.iter().any(|flag| flag.starts_with("--profile")));
            let resolved = crate::parse_obfuscate_flags(
                &crate::argument_codec::decode(&crate::argument_codec::encode(&forwarded).unwrap())
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(resolved.include_function, args.passes.include_function);
            assert_eq!(resolved.exclude_function, args.passes.exclude_function);
            assert!(
                resolved.vm_superinstructions
                    && resolved.vm_handler_diversify
                    && resolved.import_obfuscate
            );
        }
        // A CLI-enabled pass may also satisfy a profile-side dependency.
        fs::write(&profile, r#"{"version":1,"seed":1,"passes":["vm-superinstructions","vm-handler-diversify"],"import-map":["target=anchor"]}"#).unwrap();
        let mut args = IrArgs::try_parse_from([
            "lyra ir",
            "--input",
            "missing.ll",
            "--output",
            "output.ll",
            "--profile",
            profile.to_str().unwrap(),
            "--virtualize",
            "--import-obfuscate",
        ])
        .unwrap();
        args.passes.resolve_profile(None).unwrap();
        assert!(
            args.passes.vm_superinstructions
                && args.passes.vm_handler_diversify
                && args.passes.virtualize
        );
    }

    #[test]
    fn invalid_profiles_and_effective_unions_preserve_inputs_and_outputs() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let profile = work.path().join("profile.json");
        let input = work.path().join("missing.ll");
        let output = work.path().join("output.ll");
        fs::write(&output, b"existing output").unwrap();
        let valid = serde_json::json!({"version":1, "seed":7, "passes":[]});
        let invalid = [
            serde_json::json!({"version":1,"seed":7,"passes":["unknown"]}),
            serde_json::json!({"version":1,"seed":7,"passes":["--mba"]}),
            serde_json::json!({"version":1,"seed":7,"passes":["mba","mba"]}),
            serde_json::json!({"version":1,"seed":7,"passes":["vm-superinstructions"]}),
            serde_json::json!({"version":1,"seed":7,"passes":["vm-handler-diversify"]}),
            serde_json::json!({"version":1,"seed":7,"passes":["gep-dynamic"]}),
            serde_json::json!({"version":1,"seed":7,"passes":["import-obfuscate"],"import-map":["target=target"]}),
            serde_json::json!({"version":1,"seed":7,"passes":[],"include-functions":[""]}),
            serde_json::json!({"version":1,"seed":7,"passes":[],"exclude-functions":["nul\u{0}name"]}),
            serde_json::json!({"version":1,"seed":7,"passes":[],"include-functions":["雪".repeat(1366)]}),
            serde_json::json!({"version":1,"seed":7,"passes":[],"exclude-functions":vec!["x";257]}),
            serde_json::json!({"version":1,"seed":7,"passes":[],"wide-string-globals":["wide"]}),
            serde_json::json!({"version":1,"seed":7,"passes":["string-lazy"]}),
            serde_json::json!({"version":1,"seed":7,"passes":["string-enc"],"wide-string-globals":[""]}),
            serde_json::json!({"version":1,"seed":7,"passes":["string-enc"],"wide-string-globals":["nul\u{0}name"]}),
            serde_json::json!({"version":1,"seed":7,"passes":["string-enc"],"wide-string-globals":["雪".repeat(1366)]}),
            serde_json::json!({"version":1,"seed":7,"passes":["string-enc"],"wide-string-globals":vec!["x";257]}),
        ];
        for document in invalid {
            let bytes = serde_json::to_vec(&document).unwrap();
            fs::write(&profile, &bytes).unwrap();
            let error = run(&[
                "--input".into(),
                input.clone().into_os_string(),
                "--output".into(),
                output.clone().into_os_string(),
                "--profile".into(),
                profile.clone().into_os_string(),
            ])
            .unwrap_err();
            assert!(!format!("{error:#}").contains("read textual LLVM IR"));
            assert!(!input.exists());
            assert_eq!(fs::read(&output).unwrap(), b"existing output");
            assert_eq!(fs::read(&profile).unwrap(), bytes);
        }
        for (base, cli) in [
            (
                serde_json::json!({"version":1,"seed":7,"passes":["mba"]}),
                "--mba-advanced".to_owned(),
            ),
            (
                serde_json::json!({"version":1,"seed":7,"passes":["mba"]}),
                "--mba-nonlinear".to_owned(),
            ),
            (
                serde_json::json!({"version":1,"seed":7,"passes":["mba-advanced"]}),
                "--mba-nonlinear".to_owned(),
            ),
            (
                serde_json::json!({"version":1,"seed":7,"passes":[],"include-functions":vec!["x";256]}),
                "--include-function=last".into(),
            ),
            (
                serde_json::json!({"version":1,"seed":7,"passes":["import-obfuscate"],"import-map":["target=anchor"]}),
                "--import-map=target=other".into(),
            ),
            (
                serde_json::json!({"version":1,"seed":7,"passes":["string-enc"],"wide-string-globals":vec!["x";256]}),
                "--wide-string-global=last".into(),
            ),
            (
                serde_json::json!({"version":1,"seed":7,"passes":[]}),
                "--wide-string-global=wide".into(),
            ),
            (valid, format!("--exclude-function={}", "x".repeat(4097))),
        ] {
            fs::write(&profile, serde_json::to_vec(&base).unwrap()).unwrap();
            assert!(run(&[
                "--input".into(),
                input.clone().into_os_string(),
                "--output".into(),
                output.clone().into_os_string(),
                "--profile".into(),
                profile.clone().into_os_string(),
                cli.into(),
            ])
            .is_err());
            assert_eq!(fs::read(&output).unwrap(), b"existing output");
        }
    }

    #[test]
    fn profile_output_aliases_fail_before_creating_directories_or_loading_ir() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let profile = work.path().join("profile.json");
        let content =
            br#"{"version":1,"seed":7,"passes":["string-enc"],"wide-string-globals":["wide"]}"#;
        fs::write(&profile, content).unwrap();
        let hardlink = work.path().join("hardlink.json");
        fs::hard_link(&profile, &hardlink).unwrap();
        let mut aliases = vec![
            profile.clone(),
            hardlink,
            work.path().join("new/../profile.json"),
        ];
        #[cfg(unix)]
        {
            let symlink = work.path().join("symlink.json");
            std::os::unix::fs::symlink(&profile, &symlink).unwrap();
            aliases.push(symlink);
        }
        for output in aliases {
            let error = run(&[
                "--input".into(),
                work.path().join("missing.ll").into_os_string(),
                "--output".into(),
                output.into_os_string(),
                "--profile".into(),
                profile.clone().into_os_string(),
            ])
            .unwrap_err();
            assert!(format!("{error:#}").contains("aliases"), "{error:#}");
            assert_eq!(fs::read(&profile).unwrap(), content);
            assert!(!work.path().join("new").exists());
        }
    }

    #[cfg(windows)]
    #[test]
    fn profile_destinations_accept_drive_and_verbatim_paths_without_creation() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let canonical = fs::canonicalize(work.path()).unwrap();
        let profile = canonical.join("profile.json");
        let content = br#"{"version":1,"seed":7,"passes":[]}"#;
        fs::write(&profile, content).unwrap();
        let passes = PassOptions {
            profile: Some(profile.clone()),
            ..PassOptions::default()
        };
        for root in [
            dunce::simplified(&canonical).to_path_buf(),
            canonical.clone(),
        ] {
            let output = root.join("missing").join("output.ll");
            assert_eq!(
                resolve_destination_path(&output).unwrap(),
                canonical.join("missing").join("output.ll")
            );
            passes.protect_profile(&output).unwrap();
            assert!(passes.protect_profile(&root.join("profile.json")).is_err());
            assert!(!root.join("missing").exists());
            assert_eq!(fs::read(&profile).unwrap(), content);
        }
    }

    #[test]
    fn selected_storage_changes_but_shared_and_source_opt_out_storage_stays_plain() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = work.path().join("input.ll");
        let output = work.path().join("output.ll");
        fs::write(&input, concat!(
            "@selected = private constant [20 x i8] c\"lyra-private-canary\\00\"\n",
            "@shared = private constant [20 x i8] c\"lyra-shared--canary\\00\"\n",
            "@source = private constant [20 x i8] c\"lyra-source--canary\\00\"\n",
            "declare void @consume(ptr)\n",
            "define void @chosen() { call void @consume(ptr @selected)\n",
            "call void @consume(ptr @shared)\nret void }\n",
            "define void @excluded() { call void @consume(ptr @shared)\nret void }\n",
            "define void @source_opt_out() \"lyra.no_obfuscate\" { call void @consume(ptr @source)\nret void }\n",
        )).unwrap();
        let options = PassOptions {
            string_enc: true,
            // Exclusion wins even when the same name is explicitly included.
            include_function: vec!["chosen".into(), "excluded".into(), "source_opt_out".into()],
            exclude_function: vec!["excluded".into()],
            ..Default::default()
        };
        process_file(&input, &output, &options, false).unwrap();
        let ir = fs::read_to_string(&output).unwrap();
        assert!(!ir.contains("c\"lyra-private-canary\\00\""));
        assert!(ir.contains("c\"lyra-shared--canary\\00\""));
        assert!(ir.contains("c\"lyra-source--canary\\00\""));
        assert!(ir.contains("call void @consume(ptr @shared)"));
        assert_eq!(ir.matches("\"lyra.no_obfuscate\"").count(), 1);
        assert!(!ir.contains("!lyra.no_obfuscate"));
        let excluded_body = |path: &Path| {
            let context = LLVMContext::create();
            let bytes = fs::read(path).unwrap();
            let module = context
                .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                    &bytes,
                    "body comparison",
                ))
                .unwrap();
            inkwell::values::AnyValue::print_to_string(&module.get_function("excluded").unwrap())
                .to_string()
        };
        assert_eq!(excluded_body(&input), excluded_body(&output));
    }

    const DEBUG_IR: &str = r#"
source_filename = "example.c"
define i32 @answer() !dbg !4 {
entry:
  ret i32 42, !dbg !7
}
!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2, !3}
!0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !1, producer: "fixture", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "example.c", directory: "/source")
!2 = !{i32 2, !"Dwarf Version", i32 4}
!3 = !{i32 2, !"Debug Info Version", i32 3}
!4 = distinct !DISubprogram(name: "answer", scope: !1, file: !1, line: 1, type: !5, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0)
!5 = !DISubroutineType(types: !6)
!6 = !{null}
!7 = !DILocation(line: 2, column: 1, scope: !4)
"#;

    #[test]
    fn debug_metadata_is_preserved_or_explicitly_stripped() {
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = dir.path().join("input with spaces.ll");
        let output = dir.path().join("nested/output.ll");
        fs::write(&input, DEBUG_IR).unwrap();
        for strip in [false, true] {
            process_file(&input, &output, &PassOptions::default(), strip).unwrap();
            let transformed = fs::read_to_string(&output).unwrap();
            assert_eq!(transformed.contains("!DICompileUnit"), !strip);
            assert_eq!(transformed.contains("!DILocation"), !strip);
            assert!(transformed.contains("ret i32 42"));
        }
        assert_eq!(fs::read_to_string(input).unwrap(), DEBUG_IR);
    }

    #[test]
    fn full_lto_bitcode_preserves_debug_and_applies_the_verified_pipeline() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = work.path().join("input.ll");
        let output = work.path().join("output.o");
        fs::write(
            &input,
            format!("target triple = \"x86_64-unknown-linux-gnu\"\n{DEBUG_IR}"),
        )
        .unwrap();
        let passes = PassOptions {
            constant_blind: true,
            ..Default::default()
        };
        for strip in [false, true] {
            process_file_bitcode(&input, &output, &passes, strip).unwrap();
            let bytes = fs::read(&output).unwrap();
            assert_eq!(&bytes[..4], b"BC\xc0\xde");
            let context = LLVMContext::create();
            let buffer = MemoryBuffer::create_from_memory_range_copy(&bytes, "LTO output");
            let module =
                inkwell::module::Module::parse_bitcode_from_buffer(&buffer, &context).unwrap();
            module.verify().unwrap();
            let ir = module.print_to_string().to_string();
            assert_eq!(ir.contains("!DICompileUnit"), !strip);
            assert!(ir.contains("lyra.constant_blind"), "{ir}");
            assert!(ir.contains("asm"), "{ir}");
            assert!(ir.contains("target triple = \"x86_64-unknown-linux-gnu\""));
        }
    }

    #[test]
    fn full_lto_bitcode_preserves_long_names_and_existing_outputs_on_failure() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = work.path().join("input.ll");
        let output = work.path().join("output.o");
        let prefix = "local".repeat(220);
        let first = format!("{prefix}_first");
        let second = format!("{prefix}_second");
        fs::write(&input, format!("define i32 @answer(i1 %condition) {{ entry: br i1 %condition, label %{first}, label %{second}\n{first}: ret i32 1\n{second}: ret i32 2\n}}")).unwrap();
        process_file_bitcode(&input, &output, &PassOptions::default(), false).unwrap();
        let original = fs::read(&output).unwrap();
        let context = LLVMContext::create();
        let buffer = MemoryBuffer::create_from_memory_range_copy(&original, "LTO output");
        let module = inkwell::module::Module::parse_bitcode_from_buffer(&buffer, &context).unwrap();
        let ir = module.print_to_string().to_string();
        assert!(ir.contains(&first) && ir.contains(&second));
        for invalid in [
            "not LLVM IR",
            "define i32 @bad() { entry: br label %entry }",
        ] {
            fs::write(&input, invalid).unwrap();
            assert!(process_file_bitcode(&input, &output, &PassOptions::default(), false).is_err());
            assert_eq!(fs::read(&output).unwrap(), original);
        }
        assert!(process_file_bitcode(&input, &input, &PassOptions::default(), false).is_err());
        assert_eq!(
            fs::read_to_string(&input).unwrap(),
            "define i32 @bad() { entry: br label %entry }"
        );
    }

    #[test]
    fn malformed_and_unverifiable_ir_preserve_existing_output() {
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = dir.path().join("input.ll");
        let output = dir.path().join("output.ll");
        for source in [
            "not LLVM IR",
            "define i32 @bad() { entry: br label %entry }",
            "BC\0\0",
        ] {
            fs::write(&input, source).unwrap();
            fs::write(&output, b"original output").unwrap();
            assert!(process_file(&input, &output, &PassOptions::default(), false).is_err());
            assert_eq!(fs::read(&output).unwrap(), b"original output");
        }
    }

    #[test]
    fn programmatic_invalid_configuration_precedes_input_access() {
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = dir.path().join("missing.ll");
        let output = dir.path().join("existing.ll");
        fs::write(&output, b"untouched").unwrap();
        for passes in [
            PassOptions {
                mba: true,
                mba_advanced: true,
                ..Default::default()
            },
            PassOptions {
                mba: true,
                mba_nonlinear: true,
                ..Default::default()
            },
            PassOptions {
                mba_advanced: true,
                mba_nonlinear: true,
                ..Default::default()
            },
            PassOptions {
                import_obfuscate: true,
                ..Default::default()
            },
            PassOptions {
                import_obfuscate: true,
                import_map: vec![ImportMapping {
                    symbol: "target".into(),
                    anchor: "target".into(),
                }],
                ..Default::default()
            },
            PassOptions {
                vm_superinstructions: true,
                ..Default::default()
            },
        ] {
            let error = process_file(&input, &output, &passes, false)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("--mba")
                    || error.contains("import")
                    || error.contains("anchor")
                    || error.contains("--vm-superinstructions"),
                "{error}"
            );
            assert_eq!(fs::read(&output).unwrap(), b"untouched");
        }
    }

    #[test]
    fn aliases_are_rejected_without_replacing_source() {
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = dir.path().join("source.ll");
        let source = "define i32 @answer() { ret i32 42 }\n";
        fs::write(&input, source).unwrap();
        let hardlink = dir.path().join("hardlink.ll");
        fs::hard_link(&input, &hardlink).unwrap();
        let mut aliases = vec![input.clone(), dir.path().join("new/../source.ll"), hardlink];
        #[cfg(unix)]
        {
            let symlink = dir.path().join("symlink.ll");
            std::os::unix::fs::symlink(&input, &symlink).unwrap();
            aliases.push(symlink);
        }
        for output in aliases {
            let error = process_file(&input, &output, &PassOptions::default(), false).unwrap_err();
            assert!(error.to_string().contains("aliases"), "{error}");
            assert_eq!(fs::read_to_string(&input).unwrap(), source);
        }
    }

    #[test]
    fn publication_failure_preserves_existing_destination() {
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = dir.path().join("input.ll");
        let output = dir.path().join("output.ll");
        fs::write(&input, "define i32 @answer() { ret i32 42 }\n").unwrap();
        fs::create_dir(&output).unwrap();
        fs::write(output.join("owned"), b"original output").unwrap();
        assert!(process_file(&input, &output, &PassOptions::default(), false).is_err());
        assert_eq!(fs::read(output.join("owned")).unwrap(), b"original output");
    }

    #[test]
    fn long_distinct_local_names_survive_textual_round_trip() {
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = dir.path().join("long-names.ll");
        let output = dir.path().join("output.ll");
        let prefix = "block".repeat(220);
        let first = format!("{prefix}_first");
        let second = format!("{prefix}_second");
        fs::write(&input, format!(
            "define i32 @answer(i1 %condition) {{\nentry:\n br i1 %condition, label %{first}, label %{second}\n{first}:\n ret i32 1\n{second}:\n ret i32 2\n}}\n"
        )).unwrap();
        process_file(&input, &output, &PassOptions::default(), false).unwrap();
        let transformed = fs::read_to_string(&output).unwrap();
        assert!(transformed.contains(&first));
        assert!(transformed.contains(&second));
        process_file(
            &output,
            &dir.path().join("roundtrip.ll"),
            &PassOptions::default(),
            false,
        )
        .unwrap();
    }

    #[test]
    fn public_pipeline_encrypts_eligible_private_storage() {
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = dir.path().join("input.ll");
        let output = dir.path().join("output.ll");
        fs::write(
            &input,
            concat!(
                "@secret = private constant [20 x i8] c\"lyra-private-canary\\00\"\n",
                "declare void @consume(ptr)\n",
                "define void @entry() { call void @consume(ptr @secret)\nret void }\n",
            ),
        )
        .unwrap();
        let passes = PassOptions {
            string_enc: true,
            ..Default::default()
        };
        process_file(&input, &output, &passes, false).unwrap();
        let transformed = fs::read_to_string(output).unwrap();
        assert!(!transformed.contains("c\"lyra-private-canary"));
        assert!(transformed.contains("@llvm.global_ctors"));
        assert!(transformed.contains("call void @consume(ptr @secret)"));
    }

    #[test]
    fn public_ir_parser_rejects_pe_options_and_conflicting_passes() {
        for flags in [
            vec!["--mba", "--mba-advanced"],
            vec!["--mba", "--mba-nonlinear"],
            vec!["--mba-advanced", "--mba-nonlinear"],
            vec!["--strip-rich-header"],
            vec!["--seed", "-1"],
        ] {
            assert!(IrArgs::try_parse_from(
                ["lyra ir", "--input", "input.ll", "--output", "output.ll"]
                    .into_iter()
                    .chain(flags)
            )
            .is_err());
        }
        for flag in [
            "--import-obfuscate",
            "--vm-superinstructions",
            "--vm-skip-loops",
        ] {
            let args = IrArgs::try_parse_from([
                "lyra ir",
                "--input",
                "input.ll",
                "--output",
                "output.ll",
                flag,
            ])
            .unwrap();
            assert!(args.passes.validate().is_err());
        }
        let args = IrArgs::try_parse_from([
            "lyra ir",
            "--input",
            "input.ll",
            "--output",
            "output.ll",
            "--seed",
            "0",
            "--strip-debug",
            "--mba-advanced",
        ])
        .unwrap();
        assert_eq!(args.seed, Some(0));
        assert!(args.strip_debug && args.passes.mba_advanced);
        let nl = IrArgs::try_parse_from([
            "lyra ir",
            "--input",
            "input.ll",
            "--output",
            "output.ll",
            "--seed",
            "0",
            "--mba-nonlinear",
        ])
        .unwrap();
        assert!(nl.passes.mba_nonlinear && !nl.passes.mba && !nl.passes.mba_advanced);

        // Built-in presets resolve cleanly across all five variants and never leak --preset into internal_args.
        for (name, expect_vm, expect_skip_loops, expect_flatten, expect_nl) in [
            ("balanced", false, false, false, false),
            ("balanced-vm", true, true, false, false),
            ("max-advanced", true, false, true, false),
            ("max-nonlinear", true, false, true, true),
            ("vm-hardened", true, false, false, false),
        ] {
            let mut parsed = IrArgs::try_parse_from([
                "lyra ir",
                "--input",
                "input.ll",
                "--output",
                "output.ll",
                "--preset",
                name,
                "--exclude-function=keep_me",
                "--seed",
                "42",
            ])
            .unwrap();
            assert_eq!(
                parsed.passes.resolve_profile(parsed.seed).unwrap(),
                Some(42)
            );
            assert_eq!(parsed.passes.virtualize, expect_vm);
            assert_eq!(parsed.passes.vm_skip_loops, expect_skip_loops);
            assert_eq!(parsed.passes.control_flow_flatten, expect_flatten);
            assert_eq!(parsed.passes.mba_nonlinear, expect_nl);
            assert_eq!(parsed.passes.exclude_function, vec!["keep_me"]);
            let internal = parsed.passes.internal_args();
            assert!(!internal.iter().any(|arg| arg.starts_with("--preset")));
            assert!(internal.iter().any(|arg| arg == "--constant-blind-fp"));
            assert!(internal.iter().any(|arg| arg == "--constant-blind-icmp"));
        }

        // Conflicting CLI pass against a preset is rejected during resolution.
        let mut conflict = IrArgs::try_parse_from([
            "lyra ir",
            "--input",
            "input.ll",
            "--output",
            "output.ll",
            "--preset",
            "max-advanced",
            "--mba-nonlinear",
        ])
        .unwrap();
        assert!(conflict.passes.resolve_profile(None).is_err());

        // --preset and --profile are mutually exclusive at CLI parse time.
        assert!(IrArgs::try_parse_from([
            "lyra ir",
            "--input",
            "input.ll",
            "--output",
            "output.ll",
            "--preset",
            "balanced",
            "--profile",
            "profile.json",
        ])
        .is_err());
    }

    #[test]
    fn vm_max_functions_enforces_bounds_and_controls_module_budget() {
        for bad_flags in [
            vec!["--vm-max-functions", "4"],
            vec!["--virtualize", "--vm-max-functions", "0"],
            vec!["--virtualize", "--vm-max-functions", "17"],
        ] {
            let args = IrArgs::try_parse_from(
                ["lyra ir", "--input", "input.ll", "--output", "output.ll"]
                    .into_iter()
                    .chain(bad_flags),
            )
            .unwrap();
            assert!(args.passes.validate().is_err());
        }

        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = dir.path().join("many.ll");
        let mut ir = String::from(
            "target datalayout = \"e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128\"\ntarget triple = \"x86_64-unknown-linux-gnu\"\n",
        );
        for i in 0..7 {
            ir.push_str(&format!(
                "define i32 @fn_{i}(i32 %a, i32 %b) {{\nentry:\n  %s = add i32 %a, %b\n  %x = xor i32 %s, {c}\n  %m = mul i32 %x, 3\n  %r = add i32 %m, %a\n  ret i32 %r\n}}\n",
                c = 17 + i
            ));
        }
        fs::write(&input, &ir).unwrap();

        let out_default = dir.path().join("out_default.ll");
        let mut p_default = PassOptions {
            virtualize: true,
            ..Default::default()
        };
        p_default.resolve_profile(Some(42)).unwrap();
        process_file(&input, &out_default, &p_default, false).unwrap();
        let ir_default = fs::read_to_string(&out_default).unwrap();
        assert_eq!(ir_default.matches(".lyra.vm.bytecode =").count(), 4);

        let out_six = dir.path().join("out_six.ll");
        let mut p_six = PassOptions {
            virtualize: true,
            vm_max_functions: Some(6),
            ..Default::default()
        };
        p_six.resolve_profile(Some(42)).unwrap();
        process_file(&input, &out_six, &p_six, false).unwrap();
        let ir_six = fs::read_to_string(&out_six).unwrap();
        assert_eq!(ir_six.matches(".lyra.vm.bytecode =").count(), 6);
    }

    #[test]
    fn layered_v2_profile_applies_per_function_tiers_and_round_trips_internal_args() {
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = dir.path().join("layered.ll");
        let output = dir.path().join("layered_out.ll");
        let profile_path = dir.path().join("layered_v2.json");

        fs::write(
            &input,
            concat!(
                "target datalayout = \"e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128\"\n",
                "target triple = \"x86_64-unknown-linux-gnu\"\n",
                "@SHARED_TBL = private constant [4 x i32] [i32 305419896, i32 2271560481, i32 19088743, i32 4275878552]\n",
                "define i32 @critical_fn(i32 %x, i32 %idx) {\n",
                "entry:\n",
                "  %m = and i32 %idx, 3\n",
                "  %p = getelementptr inbounds [4 x i32], ptr @SHARED_TBL, i32 0, i32 %m\n",
                "  %v = load i32, ptr %p\n",
                "  %a = xor i32 %x, %v\n",
                "  %b = add i32 %a, 305419896\n",
                "  ret i32 %b\n",
                "}\n",
                "define i32 @base_fn(i32 %x, i32 %idx) {\n",
                "entry:\n",
                "  %m = and i32 %idx, 3\n",
                "  %p = getelementptr inbounds [4 x i32], ptr @SHARED_TBL, i32 0, i32 %m\n",
                "  %v = load i32, ptr %p\n",
                "  %a = add i32 %x, %v\n",
                "  %b = xor i32 %a, 2271560481\n",
                "  ret i32 %b\n",
                "}\n",
                "define i32 @untouched_fn(i32 %x) {\n",
                "entry:\n",
                "  %r = add i32 %x, 123456789\n",
                "  ret i32 %r\n",
                "}\n",
            ),
        )
        .unwrap();

        fs::write(
            &profile_path,
            r#"{
                "version": 2,
                "seed": 42,
                "preset": "balanced",
                "exclude-functions": ["untouched_fn"],
                "overrides": [
                    {
                        "functions": ["critical_fn", "untouched_fn", " quoted'\"雪 "],
                        "preset": "vm-hardened",
                        "vm-max-functions": 6
                    }
                ]
            }"#,
        )
        .unwrap();

        let mut args = IrArgs::try_parse_from([
            "lyra ir",
            "--input",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--profile",
            profile_path.to_str().unwrap(),
        ])
        .unwrap();
        assert_eq!(args.passes.resolve_profile(args.seed).unwrap(), Some(42));
        assert!(!args.passes.virtualize);
        assert_eq!(args.passes.resolved_overrides.len(), 1);
        assert!(args.passes.resolved_overrides[0].passes.virtualize);
        assert_eq!(
            args.passes.resolved_overrides[0].passes.vm_max_functions,
            Some(6)
        );

        // Lossless internal transport round-trip (as used by Cargo LYRA_OBFUSCATE_FLAGS).
        let encoded = crate::argument_codec::encode(&args.passes.internal_args()).unwrap();
        let decoded = crate::argument_codec::decode(&encoded).unwrap();
        #[derive(Parser)]
        #[command(args_override_self = true)]
        struct RoundTrip {
            #[command(flatten)]
            passes: PassOptions,
        }
        let mut rt = RoundTrip::try_parse_from(std::iter::once("rt".to_owned()).chain(decoded))
            .unwrap()
            .passes;
        rt.resolve_internal_overrides().unwrap();
        rt.validate().unwrap();
        assert_eq!(rt.resolved_overrides.len(), 1);
        assert_eq!(
            rt.resolved_overrides[0].functions,
            vec!["critical_fn", "untouched_fn", " quoted'\"雪 "]
        );
        assert_eq!(rt.resolved_overrides[0].passes.vm_max_functions, Some(6));

        // Execute layered pipeline: critical_fn virtualized, base_fn native balanced,
        // untouched_fn completely unchanged (global exclusion wins over override),
        // and @SHARED_TBL encoded across both active layers.
        process_file(&input, &output, &rt, false).unwrap();
        let ir = fs::read_to_string(&output).unwrap();
        assert_eq!(
            ir.matches("lyra.vm").count() > 0,
            true,
            "critical_fn should be virtualized"
        );
        // Only critical_fn (1 function) should be virtualized, not base_fn or untouched_fn.
        assert!(
            ir.contains("define i32 @untouched_fn(i32 %x)"),
            "excluded function signature must remain intact"
        );
        assert!(
            ir.contains("add i32 %x, 123456789"),
            "excluded function body must remain untransformed even if named in an override"
        );
        // Shared constant array should be encoded (no plaintext 305419896 / 2271560481 in table).
        assert!(
            !ir.contains("i32 305419896, i32 2271560481"),
            "shared constant array used by base and override layers must be encoded"
        );

        // Reject import-obfuscate inside overrides.
        let bad_ov = dir.path().join("bad_ov.json");
        fs::write(
            &bad_ov,
            r#"{"version":2,"seed":1,"overrides":[{"functions":["critical_fn"],"passes":["import-obfuscate"]}]}"#,
        )
        .unwrap();
        let mut bad_args = IrArgs::try_parse_from([
            "lyra ir",
            "--input",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--profile",
            bad_ov.to_str().unwrap(),
        ])
        .unwrap();
        assert!(bad_args.passes.resolve_profile(None).is_err());
    }

    #[test]
    fn tier42_layered_opaque_symbols_renames_lyra_runtime_helpers_without_touching_excluded() {
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = dir.path().join("in.ll");
        let output = dir.path().join("out.ll");
        let source = r#"
target triple = "x86_64-unknown-linux-gnu"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"

@secret = private constant [20 x i8] c"LYRA_LAYERED_SECRET\00", align 1
declare i32 @puts(ptr readonly captures(none)) nounwind

define internal i32 @excluded_helper(i32 %x) "lyra.no_obfuscate" {
entry:
  %r = add i32 %x, 99
  ret i32 %r
}

define internal i32 @pack_target(i32 noundef %a, i32 noundef %b) {
entry:
  call void asm sideeffect "/* lyra.attr:pass=arg-encode,pass=arg-pack,pass=opaque-symbols */", ""()
  %m = mul i32 %a, 7
  %s = add i32 %m, %b
  ret i32 %s
}

define i32 @annotated_entry(i32 %x) {
entry:
  call void asm sideeffect "/* lyra.attr:pass=string-enc,pass=string-stack,pass=arg-encode,pass=arg-pack,pass=opaque-symbols */", ""()
  %p = call i32 @puts(ptr @secret)
  %k = call i32 @pack_target(i32 noundef %x, i32 noundef 13)
  %h = call i32 @excluded_helper(i32 %x)
  %t = add i32 %p, %k
  %out = add i32 %t, %h
  ret i32 %out
}
"#;
        fs::write(&input, source).unwrap();
        let args = IrArgs::try_parse_from([
            "lyra ir",
            "--input",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--seed",
            "42",
        ])
        .unwrap();
        process_file(&input, &output, &args.passes, false).unwrap();
        let out_ir = fs::read_to_string(&output).unwrap().replace("\r\n", "\n");
        assert!(
            !out_ir.contains("__lyra_stack_dec_") && !out_ir.contains("__lyra_stack_zero_"),
            "layered --opaque-symbols must rename synthesized __lyra_stack_* helpers:\n{out_ir}"
        );
        assert!(
            !out_ir.contains("@pack_target("),
            "layered --arg-pack replacement must be re-adopted and renamed by --opaque-symbols:\n{out_ir}"
        );
        assert!(
            out_ir.contains("define internal i32 @excluded_helper("),
            "user lyra.no_obfuscate helper name must remain preserved:\n{out_ir}"
        );
    }

    #[test]
    fn tier61_hot_loop_callee_guard_survives_indirect_call_and_leaves_no_attr_leak() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = work.path().join("in.ll");
        let output = work.path().join("out.ll");
        let source = r#"
target triple = "aarch64-apple-darwin"
target datalayout = "e-m:o-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-n32:64-S128-Fn32"

define internal i32 @hot_callee(i64 noundef %x, i64 noundef %y) noinline {
entry:
  %a = xor i64 %x, %y
  %b = add i64 %a, 7
  %eq = icmp eq i64 %b, 3735928559
  %deq = icmp eq i64 %x, %y
  %z0 = zext i1 %eq to i32
  %z1 = zext i1 %deq to i32
  %s = add i32 %z0, %z1
  ret i32 %s
}

define internal i32 @cold_callee(i64 noundef %x) noinline {
entry:
  %eq = icmp eq i64 %x, 3405691582
  %z = zext i1 %eq to i32
  ret i32 %z
}

define i32 @driver(i64 noundef %n, i64 noundef %x, i64 noundef %y) {
entry:
  %c = call i32 @cold_callee(i64 noundef %x)
  %z = icmp eq i64 %n, 0
  br i1 %z, label %exit, label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %acc = phi i32 [ %c, %entry ], [ %acc1, %loop ]
  %r = call i32 @hot_callee(i64 noundef %x, i64 noundef %y)
  %acc1 = add i32 %acc, %r
  %next = add i64 %i, 1
  %done = icmp eq i64 %next, %n
  br i1 %done, label %exit, label %loop
exit:
  %out = phi i32 [ %c, %entry ], [ %acc1, %loop ]
  ret i32 %out
}
"#;
        fs::write(&input, source).unwrap();
        let args = IrArgs::try_parse_from([
            "lyra ir",
            "--input",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--seed",
            "42",
            "--indirect-call",
            "--mba-advanced",
            "--constant-blind",
            "--constant-blind-icmp",
        ])
        .unwrap();
        process_file(&input, &output, &args.passes, false).unwrap();
        let out_ir = fs::read_to_string(&output).unwrap().replace("\r\n", "\n");
        assert!(
            !out_ir.contains("lyra.hot_loop_callee"),
            "temporary lyra.hot_loop_callee attribute must never leak into output IR:\n{out_ir}"
        );
        // Extract hot_callee and cold_callee definitions to verify hot_callee skipped RSA/pf.deq
        // even though --indirect-call hid its direct call site before constant-blind-icmp ran.
        let hot_start = out_ir.find("define internal i32 @hot_callee(").unwrap();
        let hot_end = hot_start + out_ir[hot_start..].find("\n}\n").unwrap();
        let hot_body = &out_ir[hot_start..hot_end];
        assert!(
            !hot_body.contains("@__lyra_pf_check(") && !hot_body.contains("pf.deq.feq"),
            "hot_callee must stay free of RSA-512 and heavy pf.deq across --indirect-call:\n{hot_body}"
        );
        let cold_start = out_ir.find("define internal i32 @cold_callee(").unwrap();
        let cold_end = cold_start + out_ir[cold_start..].find("\n}\n").unwrap();
        let cold_body = &out_ir[cold_start..cold_end];
        assert!(
            cold_body.contains("@__lyra_pf_check("),
            "cold_callee must retain RSA-512 point-function coverage:\n{cold_body}"
        );
    }

    #[test]
    fn v1_stability_lyra_macros_catalog_matches_core_pass_and_preset_contract() {
        let macros_src = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/lyra-macros/src/lib.rs"),
        )
        .expect("read crates/lyra-macros/src/lib.rs");

        fn extract_str_array(src: &str, const_name: &str) -> Vec<String> {
            let marker = format!("const {const_name}: &[&str] = &[");
            let start = src
                .find(&marker)
                .unwrap_or_else(|| panic!("missing {const_name} in lyra-macros"))
                + marker.len();
            let end = start + src[start..].find("];").expect("unterminated const array");
            src[start..end]
                .split('"')
                .skip(1)
                .step_by(2)
                .map(str::to_owned)
                .collect()
        }

        let macro_presets = extract_str_array(&macros_src, "VALID_PRESETS");
        assert_eq!(
            macro_presets,
            vec![
                "balanced",
                "balanced-vm",
                "max-advanced",
                "max-nonlinear",
                "vm-hardened",
            ]
        );
        for name in &macro_presets {
            assert!(
                Preset::from_name(name).is_ok(),
                "lyra-macros preset {name:?} must be accepted by Preset::from_name"
            );
        }

        let macro_passes = extract_str_array(&macros_src, "VALID_PASSES");
        assert!(
            !macro_passes.is_empty(),
            "lyra-macros VALID_PASSES must not be empty"
        );
        for pass in &macro_passes {
            assert_ne!(
                pass, "import-obfuscate",
                "import-obfuscate must remain top-level only"
            );
            let mut opts = PassOptions::default();
            opts.enable_layer_pass_with_upgrade(pass)
                .unwrap_or_else(|e| panic!("lyra-macros pass {pass:?} rejected by core: {e}"));
        }
    }

    #[test]
    fn layered_vm_annotation_elides_empty_post_vm_layers_and_keeps_semantics() {
        let ir = r#"
            target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
            target triple = "x86_64-unknown-linux-gnu"

            define internal i32 @annotated_calc(i32 noundef %x) noinline {
            entry:
              call void asm sideeffect "/* lyra.attr:vm,strict */", ""()
              %a = add i32 %x, 1250
              %b = xor i32 %a, 4099
              %c = mul i32 %b, 3
              ret i32 %c
            }

            define i32 @caller_entry(i32 noundef %x) noinline {
            entry:
              %r = call i32 @annotated_calc(i32 noundef %x)
              %out = add i32 %r, 7777
              ret i32 %out
            }
        "#;
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = dir.path().join("in.ll");
        let output = dir.path().join("out.ll");
        fs::write(&input, ir).unwrap();
        let mut args = IrArgs::try_parse_from([
            "ir",
            "--input",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--preset",
            "max-nonlinear",
            "--strict-annotations",
            "--seed",
            "42",
        ])
        .unwrap();
        args.passes.resolve_profile(args.seed).unwrap();
        process_file(&input, &output, &args.passes, false).unwrap();
        let out_ir = fs::read_to_string(&output).unwrap().replace("\r\n", "\n");
        assert!(out_ir.contains("\"lyra.vm\""), "{out_ir}");
        assert!(out_ir.contains("lyra.constant_blind"), "{out_ir}");
        assert!(!out_ir.contains("lyra.attr:"), "{out_ir}");
    }

    #[test]
    fn layered_pipeline_preserves_hot_loop_callee_guard_across_indirect_call() {
        let ir = r#"
            target triple = "x86_64-unknown-linux-gnu"
            target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"

            define internal i32 @annotated_vm_leaf(i32 noundef %x) noinline {
            entry:
              call void asm sideeffect "/* lyra.attr:vm,strict */", ""()
              %a = add i32 %x, 1250
              %b = xor i32 %a, 4099
              %c = mul i32 %b, 3
              ret i32 %c
            }

            define internal i32 @hot_callee(i64 noundef %x, i64 noundef %y) noinline {
            entry:
              %m = xor i64 %x, %y
              %is_magic = icmp eq i64 %m, 305419896
              %eq_dyn = icmp eq i64 %m, %y
              %both = and i1 %is_magic, %eq_dyn
              %r = zext i1 %both to i32
              ret i32 %r
            }

            define i32 @driver_loop(i32 noundef %n, i64 noundef %a, i64 noundef %b) noinline {
            entry:
              %seed = call i32 @annotated_vm_leaf(i32 noundef %n)
              br label %loop
            loop:
              %i = phi i32 [ 0, %entry ], [ %ni, %loop ]
              %acc = phi i32 [ %seed, %entry ], [ %nacc, %loop ]
              %v = call i32 @hot_callee(i64 noundef %a, i64 noundef %b)
              %nacc = add i32 %acc, %v
              %ni = add i32 %i, 1
              %done = icmp eq i32 %ni, %n
              br i1 %done, label %exit, label %loop
            exit:
              ret i32 %nacc
            }
        "#;
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = dir.path().join("in.ll");
        let output = dir.path().join("out.ll");
        fs::write(&input, ir).unwrap();
        let mut args = IrArgs::try_parse_from([
            "ir",
            "--input",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--preset",
            "max-nonlinear",
            "--strict-annotations",
            "--seed",
            "42",
        ])
        .unwrap();
        args.passes.resolve_profile(args.seed).unwrap();
        process_file(&input, &output, &args.passes, false).unwrap();
        let out_ir = fs::read_to_string(&output).unwrap().replace("\r\n", "\n");
        // Hot-loop callee must stay free of RSA-512 / 512-bit homomorphic checks
        // even in layered/annotated mode after `--indirect-call`, and temporary
        // `lyra.hot_loop_callee` attributes must not leak into final IR.
        assert!(!out_ir.contains("lyra.hot_loop_callee"), "{out_ir}");
        assert!(
            !out_ir.contains("__lyra_pf_check") && !out_ir.contains("__lyra_pf_dyneq"),
            "hot_callee in layered mode must not receive 512-bit point functions:\n{out_ir}"
        );
    }

    #[test]
    fn memeq_loop_precedes_array_encode_and_preserves_lut() {
        let ir = r#"
            target triple = "x86_64-unknown-linux-gnu"
            target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"

            @EQ_KEY = internal unnamed_addr constant [16 x i16] [
              i16 76, i16 121, i16 114, i16 97, i16 45, i16 80, i16 82, i16 50,
              i16 51, i16 54, i16 45, i16 76, i16 111, i16 111, i16 112, i16 33
            ], align 2
            @SBOX_LUT = internal unnamed_addr constant [16 x i32] [
              i32 287454020, i32 574908040, i32 862362060, i32 1149816080,
              i32 1437270100, i32 1724724120, i32 2012178140, i32 229963216,
              i32 517417236, i32 804871256, i32 1092325276, i32 1379779296,
              i32 1667233316, i32 1954687336, i32 987654321, i32 1234567890
            ], align 4

            define i32 @check_eq_and_sbox(ptr readonly %p, i64 %n, i64 %idx) noinline {
            entry:
              %ok = icmp eq i64 %n, 16
              br i1 %ok, label %loop, label %miss

            loop:
              %i = phi i64 [ 0, %entry ], [ %inext, %loop ]
              %diff = phi i32 [ 0, %entry ], [ %dnext, %loop ]
              %vp = getelementptr inbounds nuw i8, ptr %p, i64 %i
              %v = load i8, ptr %vp, align 1
              %kp = getelementptr inbounds nuw [2 x i8], ptr @EQ_KEY, i64 %i
              %k = load i16, ptr %kp, align 2
              %vz = zext i8 %v to i16
              %x = xor i16 %k, %vz
              %xz = zext i16 %x to i32
              %dnext = or i32 %diff, %xz
              %inext = add nuw nsw i64 %i, 1
              %done = icmp eq i64 %inext, 16
              br i1 %done, label %exit, label %loop

            exit:
              %eq = icmp eq i32 %dnext, 0
              %mi = and i64 %idx, 15
              %sp = getelementptr inbounds nuw [16 x i32], ptr @SBOX_LUT, i64 0, i64 %mi
              %sv = load i32, ptr %sp, align 4
              %res = select i1 %eq, i32 %sv, i32 0
              ret i32 %res

            miss:
              ret i32 0
            }

            define internal i32 @secret_helper(i32 %v) noinline {
              %r = xor i32 %v, 1337
              ret i32 %r
            }
        "#;
        let dir = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let input = dir.path().join("in.ll");
        let output = dir.path().join("out.ll");
        fs::write(&input, ir).unwrap();
        let mut args = IrArgs::try_parse_from([
            "ir",
            "--input",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--constant-blind",
            "--constant-blind-icmp",
            "--array-encode",
            "--array-encode-indexed",
            "--opaque-symbols",
            "--seed",
            "42",
        ])
        .unwrap();
        args.passes.resolve_profile(args.seed).unwrap();
        process_file(&input, &output, &args.passes, false).unwrap();
        let out_ir = fs::read_to_string(&output).unwrap().replace("\r\n", "\n");
        assert!(
            out_ir.contains("pf.dk.bind"),
            "equality loop must upgrade to RSA-512 memeq_pf with dark-key binding before array-encode:\n{out_ir}"
        );
        assert!(
            !out_ir.contains("@EQ_KEY"),
            "dead equality-target global @EQ_KEY must be erased after memeq_pf:\n{out_ir}"
        );
        assert!(
            out_ir.contains("lyra.array_encode") && !out_ir.contains("287454020"),
            "sibling lookup table @SBOX_LUT must still be array-encoded after memeq_pf:\n{out_ir}"
        );
        assert!(
            !out_ir.contains("@secret_helper") && !out_ir.contains("@__lyra_pf_memeq"),
            "opaque-symbols must rename local user functions and lyra.runtime helpers despite RSA-512 mulq inline asm:\n{out_ir}"
        );
    }
}
