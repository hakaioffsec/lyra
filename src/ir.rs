// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::obfuscator::{
    self,
    import_obfuscation::{validate_mappings, ImportMapping},
};
use crate::workdir::WorkDir;
use anyhow::{Context, Result};
use clap::Parser;
use inkwell::context::Context as LLVMContext;
use inkwell::memory_buffer::MemoryBuffer;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Once;

/// The shared opt-in IR pass configuration for every frontend.
#[derive(clap::Args, Debug, Clone, Default)]
pub(crate) struct PassOptions {
    /// Resolve selected imports in the already-loaded provider containing ANCHOR.
    #[arg(long, requires = "import_map")]
    pub(crate) import_obfuscate: bool,
    /// Bind SYMBOL to the provider of an ordinary imported ANCHOR (repeatable).
    #[arg(long, value_name = "SYMBOL=ANCHOR", requires = "import_obfuscate")]
    pub(crate) import_map: Vec<ImportMapping>,
    /// Encode closed local constant arrays and decode supported reads/copies.
    #[arg(long)]
    pub(crate) array_encode: bool,
    /// Encrypt eligible local strings with a global-constructor decrypt stub.
    #[arg(long)]
    pub(crate) string_enc: bool,
    /// Interpret eligible bounded functions as seeded instruction bytecode.
    #[arg(long)]
    pub(crate) virtualize: bool,
    /// Fuse bounded adjacent VM operations; requires --virtualize.
    #[arg(long, requires = "virtualize")]
    pub(crate) vm_superinstructions: bool,
    /// Diversify eligible local leaf functions with an MBA-rewritten clone.
    #[arg(long)]
    pub(crate) function_clone: bool,
    /// Outline at most one eligible acyclic block per function.
    #[arg(long)]
    pub(crate) block_outline: bool,
    /// Mask eligible conditional branches with quadratic-residue guards.
    #[arg(long)]
    pub(crate) opaque_predicates: bool,
    /// Flatten eligible bounded whole-function CFGs through a dispatcher.
    #[arg(long)]
    pub(crate) control_flow_flatten: bool,
    /// Shuffle non-entry basic blocks; final layout depends on the backend.
    #[arg(long)]
    pub(crate) shuffle_blocks: bool,
    /// Rewrite eligible branches and switches through block-address tables.
    #[arg(long)]
    pub(crate) indirect_branch: bool,
    /// Route eligible local data references through immutable pointer tables.
    #[arg(long)]
    pub(crate) indirect_global: bool,
    /// Route eligible calls to local functions through encoded pointers.
    #[arg(long)]
    pub(crate) indirect_call: bool,
    /// Decode constant field/array GEP offsets without integer-encoding pointers.
    #[arg(long)]
    pub(crate) gep_offset: bool,
    /// Apply two rounds of scalar integer Mixed Boolean-Arithmetic substitution.
    #[arg(long)]
    pub(crate) mba: bool,
    /// Generate seeded linear MBA; an alternative to --mba.
    #[arg(long, conflicts_with = "mba")]
    pub(crate) mba_advanced: bool,
    /// Blind selected integer literals through tied-register barriers.
    #[arg(long)]
    pub(crate) constant_blind: bool,
}

impl PassOptions {
    pub(crate) fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            !(self.mba && self.mba_advanced),
            "--mba and --mba-advanced are mutually exclusive"
        );
        anyhow::ensure!(
            !self.vm_superinstructions || self.virtualize,
            "--vm-superinstructions requires --virtualize"
        );
        anyhow::ensure!(
            self.import_obfuscate != self.import_map.is_empty(),
            "--import-obfuscate requires --import-map SYMBOL=ANCHOR and vice versa"
        );
        if self.import_obfuscate {
            validate_mappings(&self.import_map)?;
        }
        Ok(())
    }

    fn switches(&self) -> [(bool, &'static str); 17] {
        [
            (self.import_obfuscate, "--import-obfuscate"),
            (self.array_encode, "--array-encode"),
            (self.string_enc, "--string-enc"),
            (self.virtualize, "--virtualize"),
            (self.vm_superinstructions, "--vm-superinstructions"),
            (self.function_clone, "--function-clone"),
            (self.block_outline, "--block-outline"),
            (self.opaque_predicates, "--opaque-predicates"),
            (self.control_flow_flatten, "--control-flow-flatten"),
            (self.shuffle_blocks, "--shuffle-blocks"),
            (self.indirect_branch, "--indirect-branch"),
            (self.indirect_global, "--indirect-global"),
            (self.indirect_call, "--indirect-call"),
            (self.gep_offset, "--gep-offset"),
            (self.mba, "--mba"),
            (self.mba_advanced, "--mba-advanced"),
            (self.constant_blind, "--constant-blind"),
        ]
    }

    pub(crate) fn internal_args(&self) -> Vec<String> {
        let mut args: Vec<_> = self
            .switches()
            .into_iter()
            .filter_map(|(enabled, flag)| enabled.then(|| flag.to_owned()))
            .collect();
        // Mapping validation restricts both names to C identifiers, preserving
        // the Cargo wrapper's whitespace-delimited environment transport.
        args.extend(
            self.import_map
                .iter()
                .map(|mapping| format!("--import-map={}={}", mapping.symbol, mapping.anchor)),
        );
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
    let args = match IrArgs::try_parse_from(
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
    args.passes.validate()?;
    if let Some(seed) = args.seed {
        std::env::set_var("LYRA_SEED", seed.to_string());
    }
    process_file(&args.input, &args.output, &args.passes, args.strip_debug)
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
    passes.validate()?;
    reject_alias(input, output)?;
    let mut bytes = fs::read_to_string(input)
        .context("read textual LLVM IR file")?
        .into_bytes();
    anyhow::ensure!(
        !bytes.contains(&0),
        "input must be textual LLVM IR without NUL bytes (not bitcode or an object)"
    );
    bytes.push(0);
    initialize_llvm();
    let context = LLVMContext::create();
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
    if strip_debug {
        unsafe {
            inkwell::llvm_sys::debuginfo::LLVMStripModuleDebugInfo(module.as_mut_ptr());
        }
    }
    let mut obfuscator = obfuscator::Obfuscator {
        context: &context,
        module,
    };
    if passes.import_obfuscate {
        obfuscator
            .apply_import_obfuscation(&passes.import_map)
            .context("Import obfuscation failed")?;
    }
    if passes.array_encode {
        obfuscator
            .apply_array_encoding()
            .context("Array encoding failed")?;
    }
    if passes.string_enc {
        obfuscator
            .apply_string_encryption()
            .context("String encryption failed")?;
    }
    if passes.virtualize {
        obfuscator
            .apply_virtualization(passes.vm_superinstructions)
            .context("VM virtualization failed")?;
    }
    if passes.function_clone {
        obfuscator
            .apply_function_clone()
            .context("Function cloning failed")?;
    }
    if passes.block_outline {
        obfuscator
            .apply_block_outline()
            .context("Block outlining failed")?;
    }
    if passes.opaque_predicates {
        obfuscator
            .apply_opaque_predicates()
            .context("Opaque predicates failed")?;
    }
    if passes.control_flow_flatten {
        obfuscator
            .apply_control_flow_flatten()
            .context("Control flow flattening failed")?;
    }
    if passes.shuffle_blocks {
        obfuscator
            .apply_shuffle_blocks()
            .context("Shuffle blocks failed")?;
    }
    if passes.indirect_branch {
        obfuscator
            .apply_indirect_branch()
            .context("Indirect branch failed")?;
    }
    // Analyze startup reachability before indirect-call shares target tables
    // across unrelated functions and obscures the original call graph.
    if passes.indirect_global {
        obfuscator
            .apply_indirect_global()
            .context("Indirect global access failed")?;
    }
    if passes.indirect_call {
        obfuscator
            .apply_indirect_call()
            .context("Indirect call failed")?;
    }
    if passes.gep_offset {
        obfuscator
            .apply_gep_offset()
            .context("GEP offset obfuscation failed")?;
    }
    if passes.mba {
        obfuscator.apply_mba().context("MBA failed")?;
    } else if passes.mba_advanced {
        obfuscator
            .apply_advanced_mba()
            .context("Advanced MBA failed")?;
    }
    if passes.constant_blind {
        obfuscator
            .apply_constant_blinding()
            .context("Integer constant blinding failed")?;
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
    let staging = WorkDir::create(parent, false)?;
    let staged = staging.path().join("output.ll");
    // LLVM's file-printing binding requires a UTF-8 path.
    anyhow::ensure!(
        staged.to_str().is_some(),
        "IR output directory must have a UTF-8 path"
    );
    obfuscator
        .module
        .print_to_file(&staged)
        .map_err(|error| anyhow::anyhow!("write staged IR: {error}"))?;
    fs::rename(&staged, output).context("atomically publishing transformed IR")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
            vec!["--strip-rich-header"],
            vec!["--import-obfuscate"],
            vec!["--vm-superinstructions"],
            vec!["--seed", "-1"],
        ] {
            assert!(IrArgs::try_parse_from(
                ["lyra ir", "--input", "input.ll", "--output", "output.ll"]
                    .into_iter()
                    .chain(flags)
            )
            .is_err());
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
    }
}
