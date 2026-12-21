// Copyright (c) 2025 Hakai Offensive Security.
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU General Public License as published by the
// Free Software Foundation, either version 3 or (at your option) any later
// version. See LICENSE and the generated-output permission in LICENSE-EXCEPTION.md.

mod annotations;
mod argument_codec;
mod cargo_cmd;
mod clang;
mod clang_args;
mod cmake;
mod compile_commands;
mod doctor;
mod inspect;
mod ir;
mod obfuscator;
mod pe;
mod profile;
mod selection;
mod shim;
mod workdir;

use ir::PassOptions;

use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The kind of artefact lyra should build and obfuscate.
///
/// `bin` and `cdylib`/`dylib` go through the **linker** (rustc emits
/// `.o` objects and then invokes `link.exe`/`ld`/`ld64` to produce an
/// `.exe` / `.dll` / `.so` / `.dylib`). Both are routed through the
/// single-rustc path in `lyra_wrapper.rs`: emit IR, then transform
/// and substitute its object at the linker boundary.
///
/// `staticlib` produces a `.lib` / `.a` archive directly (no link
/// step). Its main `.o` lives inside that archive and is patched the
/// same way rlibs are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum CrateKind {
    /// Executable binary (`.exe`). Default.
    Bin,
    /// C-ABI dynamic library (`.dll` / `.so` / `.dylib`). Exports
    /// `#[no_mangle] pub extern "C"` functions for FFI consumers.
    Cdylib,
    /// Rust-native dynamic library (same file extension as cdylib
    /// but exports Rust ABI; rarely used outside rustc itself).
    Dylib,
    /// Static library archive (`.lib` / `.a`). The current wrapper passes
    /// this crate type through without obfuscating its archive.
    Staticlib,
}

impl CrateKind {
    pub(crate) fn cargo_build_arg(self, name: &str) -> Vec<String> {
        match self {
            CrateKind::Bin => vec!["--bin".into(), name.into()],
            // cargo `--lib` builds whichever crate-types are listed in
            // `[lib] crate-type = [...]`. The user is responsible for
            // having set it to include cdylib / dylib / staticlib.
            CrateKind::Cdylib | CrateKind::Dylib | CrateKind::Staticlib => {
                vec!["--lib".into()]
            }
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            CrateKind::Bin => "bin",
            CrateKind::Cdylib => "cdylib",
            CrateKind::Dylib => "dylib",
            CrateKind::Staticlib => "staticlib",
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "lyra",
    version,
    about = "LLVM-based code obfuscator for Rust, C and C++",
    long_about = "Lyra applies opt-in LLVM IR obfuscation to selected Rust crates, C/C++ compiler jobs and textual LLVM IR, with optional post-link processing for Cargo Windows PE outputs.",
    after_help = "Additional commands:\n  lyra doctor [--llvm-bin DIR] [--json] [--require-lto] [--require-rust]\n  lyra inspect [--input INPUT.ll | --project DIR | --compile-commands FILE | -- <clang|clang++|clang-cl> ARGS] [--json] [--emit-profile OUT.json]\n  lyra cargo [PASS FLAGS | --preset NAME] [--clean] [--obfuscate-crate CRATE] -- <CARGO SUBCOMMAND & ARGS>\n  lyra ir --input INPUT.ll --output OUTPUT.ll [PASS FLAGS | --preset NAME]\n  lyra cc [PASS FLAGS | --preset NAME] [--compile-and-link] -- <clang|clang++|clang-cl> <COMPILER ARGS>\n  lyra shim --output-dir DIR [PASS FLAGS | --preset NAME] [--compile-and-link] [--json]\n  lyra cmake --source DIR --build DIR [PASS FLAGS | --preset NAME]\n  lyra compile-commands --database compile_commands.json (--output-dir DIR | --in-place) [PASS FLAGS | --preset NAME]\n  lyra pe --input IN.exe --output OUT.exe [--strip-rich-header] [--randomize-section-names] [--jitter-section-sizes]\n\nRun lyra <subcommand> --help for details."
)]
struct Args {
    /// Path to the Rust project directory to obfuscate
    #[arg(short, long, value_name = "DIR")]
    project: PathBuf,

    /// Output path for the obfuscated artefact (`.exe`, `.dll`, `.so`,
    /// `.dylib`, or `.lib`/`.a` depending on `--crate-type`).
    #[arg(short, long, value_name = "FILE")]
    output: PathBuf,

    /// Target triple. Defaults to the host triple if not specified.
    ///
    /// Supported targets:
    ///   Windows:  x86_64-pc-windows-msvc, aarch64-pc-windows-msvc,
    ///             x86_64-pc-windows-gnu, x86_64-pc-windows-gnullvm
    ///   macOS:    aarch64-apple-darwin, x86_64-apple-darwin
    ///   Linux:    x86_64-unknown-linux-gnu, aarch64-unknown-linux-gnu
    #[arg(long)]
    target: Option<String>,

    /// What kind of artefact to build. Default `bin`. Use `cdylib` to
    /// obfuscate a Rust DLL with C-ABI exports.
    #[arg(long = "crate-type", value_enum, default_value_t = CrateKind::Bin)]
    crate_type: CrateKind,

    /// Shorthand for `--crate-type cdylib`. Conflicts with `--bin`
    /// and `--crate-type`.
    #[arg(long, conflicts_with_all = ["bin", "crate_type"])]
    lib: bool,

    #[command(flatten)]
    passes: PassOptions,

    /// Strip validated Rich build metadata from the final Windows EXE/DLL copy.
    /// Post-link, not an IR pass. Rejects signed images; use before signing.
    #[arg(long)]
    strip_rich_header: bool,

    /// Randomize standard section labels in the final native Windows EXE/DLL copy.
    /// Preserves TLS/CRT/custom names and layout; rejects signed/managed/system images.
    #[arg(long)]
    randomize_section_names: bool,

    /// Add bounded aligned zero padding to an eligible terminal PE data section.
    /// Preserves RVAs and mapped extents; skips overlays and unsupported tail sections.
    #[arg(long)]
    jitter_section_sizes: bool,

    /// Keep intermediate files for debugging
    #[arg(long)]
    keep_temps: bool,

    /// Name of the binary target to obfuscate (required when the project
    /// has multiple bin targets). If unset, the project's default bin is
    /// used. Only meaningful when `--crate-type bin` (default).
    #[arg(long, value_name = "NAME")]
    bin: Option<String>,

    /// Cargo features to enable; repeat or use a comma/space-separated list.
    #[arg(long, value_name = "FEATURES")]
    features: Vec<String>,

    /// Select Rust crates to obfuscate (repeatable; hyphens normalize to underscores).
    /// Defaults to the bin/cdylib target when omitted; an explicit list replaces
    /// that default. Lib-style crates have their rlib patched in place; the
    /// bin/cdylib target is handled via a linker shim.
    #[arg(long = "obfuscate-crate", value_name = "CRATE")]
    obfuscate_crate: Vec<String>,

    /// Enable verbose diagnostics from the lyra_linker shim (logs to
    /// `<temp>/obf/lyra_linker.log` regardless of this flag; enabling it
    /// additionally mirrors those lines to stderr).
    #[arg(long)]
    verbose_link: bool,

    /// Master RNG seed for IR passes and PE section names/sizes. If set, every pass
    /// derives its RNG from the seed and IR module inputs or original PE section table.
    /// Without this flag, passes use fresh OS entropy. Neither setting
    /// guarantees artifact uniqueness on every build.
    #[arg(long, value_name = "U64")]
    seed: Option<u64>,
}

impl Args {
    /// Resolve the effective `CrateKind` after considering the `--lib`
    /// shorthand.
    fn effective_kind(&self) -> CrateKind {
        if self.lib {
            CrateKind::Cdylib
        } else {
            self.crate_type
        }
    }
}

fn validate_post_link_options(args: &Args) -> Result<()> {
    for (enabled, flag) in [
        (args.strip_rich_header, "--strip-rich-header"),
        (args.randomize_section_names, "--randomize-section-names"),
        (args.jitter_section_sizes, "--jitter-section-sizes"),
    ] {
        if enabled {
            anyhow::ensure!(
                args.target
                    .as_deref()
                    .is_some_and(|target| target.contains("-windows-")),
                "{flag} requires a Windows target"
            );
            anyhow::ensure!(
                args.effective_kind() != CrateKind::Staticlib,
                "{flag} does not support staticlib archives; select a linked EXE or DLL"
            );
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let raw: Vec<_> = std::env::args_os().collect();
    match raw.get(1).and_then(|arg| arg.to_str()) {
        Some("cargo") => return cargo_cmd::run(&raw[2..]),
        Some("cc") => return clang::run(&raw[2..]),
        Some("cmake") => return cmake::run(&raw[2..]),
        Some("compile-commands") => return compile_commands::run(&raw[2..]),
        Some("doctor") => return doctor::run(&raw[2..]),
        Some("inspect") => return inspect::run(&raw[2..]),
        Some("ir") => return ir::run(&raw[2..]),
        Some("pe") => return pe::run(&raw[2..]),
        Some("shim") => return shim::run(&raw[2..]),
        Some("__obfuscate-ir") => return run_internal_obfuscate(&raw[2..]),
        _ => {}
    }

    let mut args = Args::parse_from(raw);
    args.seed = args.passes.resolve_profile(args.seed)?;
    args.passes.protect_profile(&args.output)?;

    if args.target.is_none() {
        args.target = Some(detect_host_triple()?);
    }
    validate_post_link_options(&args)?;
    if matches!(args.effective_kind(), CrateKind::Cdylib | CrateKind::Dylib)
        && args
            .target
            .as_deref()
            .is_some_and(|target| target.contains("windows"))
    {
        let extension = if args.target.as_deref().unwrap().contains("gnu") {
            "dll.a"
        } else {
            "dll.lib"
        };
        args.passes
            .protect_profile(&args.output.with_extension(extension))?;
    }

    if !args.project.exists() {
        anyhow::bail!(
            "Project directory does not exist: {}",
            args.project.display()
        );
    }
    if !args.project.join("Cargo.toml").exists() {
        anyhow::bail!(
            "Not a valid Rust project (missing Cargo.toml): {}",
            args.project.display()
        );
    }

    println!("\n╔═══════════════════════════════════════╗");
    println!(
        "║      Lyra LLVM Obfuscator v{}     ║",
        env!("CARGO_PKG_VERSION")
    );
    println!("╚═══════════════════════════════════════╝\n");

    println!("[*] Project: {}", args.project.display());
    let target = args.target.as_deref().unwrap();
    println!("[*] Target : {}", target);
    println!("[*] Output : {}", args.output.display());
    match args.seed {
        Some(s) => println!("[*] Seed   : {} (deterministic)", s),
        None => println!("[*] Seed   : (OS entropy, non-deterministic)"),
    }

    let mut passes: Vec<&str> = Vec::new();
    if args.passes.import_obfuscate {
        passes.push("Import Obfuscation");
    }
    if args.passes.array_encode {
        passes.push(if args.passes.array_encode_indexed {
            "Read-only Array Encoding (indexed)"
        } else {
            "Read-only Array Encoding"
        });
    }
    if args.passes.string_enc {
        passes.push(if args.passes.string_stack {
            "String Encryption (stack)"
        } else if args.passes.string_lazy {
            "String Encryption (lazy)"
        } else {
            "String Encryption"
        });
    }
    if args.passes.virtualize {
        passes.push(if args.passes.vm_opaque_dispatch {
            if args.passes.vm_skip_loops {
                "VM Virtualization (opaque dispatch, skip loops)"
            } else {
                "VM Virtualization (opaque dispatch)"
            }
        } else if args.passes.vm_skip_loops {
            "VM Virtualization (skip loops)"
        } else {
            match (
                args.passes.vm_superinstructions,
                args.passes.vm_handler_diversify,
                args.passes.vm_handler_nonlinear,
                args.passes.vm_keyed_bytecode,
            ) {
                (true, true, true, true) => "VM Virtualization (super-instructions, nonlinear handlers, keyed bytecode)",
                (true, true, true, false) => "VM Virtualization (super-instructions, nonlinear handlers)",
                (true, true, false, true) => "VM Virtualization (super-instructions, handler diversification, keyed bytecode)",
                (true, true, false, false) => "VM Virtualization (super-instructions, handler diversification)",
                (true, false, _, true) => "VM Virtualization (super-instructions, keyed bytecode)",
                (true, false, _, false) => "VM Virtualization (super-instructions)",
                (false, true, true, true) => "VM Virtualization (nonlinear handlers, keyed bytecode)",
                (false, true, true, false) => "VM Virtualization (nonlinear handlers)",
                (false, true, false, true) => "VM Virtualization (handler diversification, keyed bytecode)",
                (false, true, false, false) => "VM Virtualization (handler diversification)",
                (false, false, _, true) => "VM Virtualization (keyed bytecode)",
                (false, false, _, false) => "VM Virtualization",
            }
        });
    }
    if args.passes.function_clone {
        passes.push("Function Cloning");
    }
    if args.passes.function_merge {
        passes.push(if args.passes.function_merge_heterogeneous {
            "Selective Function Merging (heterogeneous)"
        } else {
            "Selective Function Merging"
        });
    }
    if args.passes.arg_encode {
        passes.push(if args.passes.arg_pack {
            "Argument/Return Encoding (packed)"
        } else {
            "Argument/Return Encoding"
        });
    }
    if args.passes.block_outline {
        passes.push("Block Outlining");
    }
    if args.passes.block_duplicate {
        passes.push("Block Duplication");
    }
    if args.passes.opaque_predicates {
        passes.push(if args.passes.opaque_predicates_coupled {
            "Opaque Predicates (coupled)"
        } else {
            "Opaque Predicates"
        });
    }
    if args.passes.control_flow_flatten {
        passes.push(if args.passes.flatten_distributed {
            "Control Flow Flattening (keyed, distributed)"
        } else if args.passes.flatten_keyed {
            "Control Flow Flattening (keyed)"
        } else {
            "Control Flow Flattening"
        });
    }
    if args.passes.shuffle_blocks {
        passes.push(if args.passes.shuffle_layout {
            "Shuffle Blocks (layout)"
        } else {
            "Shuffle Blocks"
        });
    }
    if args.passes.indirect_branch {
        passes.push("Indirect Branch");
    }
    if args.passes.indirect_global {
        passes.push(if args.passes.indirect_global_extended {
            "Indirect Global Access (extended)"
        } else {
            "Indirect Global Access"
        });
    }
    if args.passes.indirect_call {
        passes.push("Indirect Call");
    }
    if args.passes.gep_offset {
        passes.push(if args.passes.gep_dynamic {
            "GEP Offset Obfuscation (dynamic)"
        } else {
            "GEP Offset Obfuscation"
        });
    }
    if args.passes.mba {
        passes.push("MBA");
    }
    if args.passes.mba_advanced {
        passes.push("Advanced MBA");
    }
    if args.passes.mba_nonlinear {
        passes.push("Nonlinear MBA");
    }
    if args.passes.constant_blind {
        passes.push(
            match (
                args.passes.constant_blind_fp,
                args.passes.constant_blind_icmp,
            ) {
                (true, true) => "Constant Blinding (int+fp+icmp)",
                (true, false) => "Constant Blinding (int+fp)",
                (false, true) => "Constant Blinding (int+icmp)",
                (false, false) => "Integer Constant Blinding",
            },
        );
    }
    if args.passes.opaque_symbols {
        passes.push("Opaque Symbol Naming");
    }
    if passes.is_empty() {
        println!(
            "[*] Passes : none (use --import-obfuscate with --import-map, --array-encode, --string-enc, --virtualize, --function-clone, --function-merge, --block-outline, --block-duplicate, --opaque-predicates, --control-flow-flatten, --shuffle-blocks, --indirect-branch, --indirect-call, --indirect-global, --gep-offset, --mba or --mba-advanced or --mba-nonlinear, --constant-blind)"
        );
    } else {
        println!("[*] Passes : {}", passes.join(", "));
    }
    if args.strip_rich_header {
        println!("[*] Post-link: Rich Header stripping (final PE output only)");
    }
    if args.randomize_section_names {
        println!("[*] Post-link: PE section-name randomization (standard labels only)");
    }
    if args.jitter_section_sizes {
        println!("[*] Post-link: PE section-size jitter (up to 4 KiB terminal data padding)");
    }
    println!();

    let temp_dir = workdir::WorkDir::create(&std::env::temp_dir(), args.keep_temps)?;
    run_native_flow(&args, temp_dir.path())?;

    println!("\n╔═══════════════════════════════════════╗");
    println!("║         BUILD SUCCESSFUL! ✓           ║");
    println!("╚═══════════════════════════════════════╝");
    println!("\nOutput: {}\n", args.output.display());

    Ok(())
}

// ===========================================================================
// Main pipeline
// ===========================================================================
//
// 1. Launch `cargo build --bin <bin> --release --target <target>` with:
//      - RUSTC_WRAPPER        = path to lyra_wrapper.exe
//      - LYRA_OBFUSCATE_CRATES = comma-separated crate names
//      - LYRA_OBF_DIR          = temp dir for obfuscated artefacts
//      - LYRA_LYRA_EXE         = this executable (for `lyra __obfuscate-ir`)
//      - LYRA_LLC / LYRA_LLVM_AR = absolute paths to tools
//      - LYRA_LINKER_SHIM / LYRA_REAL_LINKER  = linker-shim wiring
//      - LYRA_TARGET / LYRA_OBFUSCATE_FLAGS   = pass-through config
//      - CARGO_PROFILE_RELEASE_LTO=off        = force-disable LTO so rlibs
//        contain plain machine-code .o files we can swap.
//
// 2. For each rustc invocation cargo makes, lyra_wrapper.exe inspects
//    --crate-name. If it's in LYRA_OBFUSCATE_CRATES:
//      - LIB crate: re-runs rustc with `--emit=llvm-ir` appended,
//        obfuscates the resulting IR (via `lyra __obfuscate-ir`), compiles
//        it to a .o, then patches the freshly-produced rlib in place using
//        llvm-ar (swapping the main codegen-unit .o with the obfuscated
//        one).
//      - BIN/shared-library crate: rustc emits IR and links in one invocation
//        through `lyra_linker`. At the link boundary the wrapper callback
//        transforms the emitted IR; the shim substitutes its object while
//        preserving the allocator shim and the original linker driver.
//
// 3. Copy the cargo-produced executable to --output.
// ===========================================================================

fn run_native_flow(args: &Args, temp_dir: &Path) -> Result<()> {
    let kind = args.effective_kind();
    let target = args.target.as_deref().unwrap();
    let metadata = read_cargo_metadata(&args.project)?;
    // Directory discovery uses Cargo's effective configuration, not guesses at
    // .cargo files or environment precedence. Metadata itself may resolve or
    // update Cargo state; this guarantee is before clean/build, not before Cargo.
    protect_profile_from_cargo_cleanup(&args.passes, &metadata)?;
    let target_directory = cargo_target_directory(&metadata)?;

    // Resolve the target name (bin name or lib name) from CLI + cargo metadata.
    let target_name = match kind {
        CrateKind::Bin => match &args.bin {
            Some(name) => name.clone(),
            None => detect_default_target(&args.project, &metadata, kind)
                .context("Could not determine bin crate name; pass --bin <NAME>")?,
        },
        CrateKind::Cdylib | CrateKind::Dylib | CrateKind::Staticlib => {
            if args.bin.is_some() {
                anyhow::bail!(
                    "--bin is only valid with --crate-type bin; got --crate-type {}",
                    kind.label()
                );
            }
            detect_default_target(&args.project, &metadata, kind)
                .context("Could not determine lib crate name from Cargo.toml")?
        }
    };
    args.passes.protect_profile(&cargo_target_output_path(
        target_directory,
        target,
        &target_name,
        kind,
    ))?;

    // Cargo target names may contain hyphens; rustc crate names use underscores.
    // Keep the Cargo name for target selection and artifact paths.
    let target_crate = target_name.replace('-', "_");
    let mut crates_to_obfuscate: Vec<String> = args
        .obfuscate_crate
        .iter()
        .map(|name| name.replace('-', "_"))
        .collect();
    if crates_to_obfuscate.is_empty() {
        crates_to_obfuscate.push(target_crate);
    } else if !crates_to_obfuscate.contains(&target_crate) {
        eprintln!(
            "[lyra] note: --obfuscate-crate list does not include target '{}'. \
             Lib crates will be obfuscated inside their rlibs, but the main \
             target's own source strings won't be. Add --obfuscate-crate {} \
             to include them.",
            target_name, target_name
        );
    }

    println!(
        "[ 1/3 ] Building {} ({}) with RUSTC_WRAPPER + obfuscation of {:?} ...",
        target_name,
        kind.label(),
        crates_to_obfuscate
    );

    let real_linker = find_real_linker(target)?;
    let shim_path = find_self_bin("lyra_linker")?;
    let wrapper_path = find_self_bin("lyra_wrapper")?;
    let lyra_exe = std::env::current_exe().context("current_exe")?;

    let llvm_bin = find_llvm_project_bin().context(
        "Could not locate llvm-project/build/bin. Expected alongside or two dirs above the lyra binary.",
    )?;
    let llc = llvm_bin.join(exe_name("llc"));
    let llvm_ar = llvm_bin.join(exe_name("llvm-ar"));

    let llc_abs = absolutize(&llc)?;
    let llvm_ar_abs = absolutize(&llvm_ar)?;

    let obf_dir = temp_dir.join("obf");
    fs::create_dir_all(&obf_dir).ok();

    println!("        real linker : {}", real_linker.display());
    println!("        shim        : {}", shim_path.display());
    println!("        wrapper     : {}", wrapper_path.display());
    println!("        obf dir     : {}", obf_dir.display());

    // `cargo clean` ensures the wrapper is invoked for every crate we care
    // about. Without a clean, cargo would skip anything it considers fresh.
    println!(
        "[ 2/3 ] cargo clean + cargo build {} ...",
        kind.cargo_build_arg(&target_name).join(" ")
    );
    let status = Command::new("cargo")
        .current_dir(&args.project)
        .arg("clean")
        .status()
        .context("cargo clean")?;
    if !status.success() {
        anyhow::bail!("cargo clean failed");
    }

    let mut cmd = Command::new("cargo");
    cmd.current_dir(&args.project);
    cmd.env("RUSTC_WRAPPER", &wrapper_path);
    cmd.env("LYRA_OBFUSCATE_CRATES", crates_to_obfuscate.join(","));
    cmd.env("LYRA_OBF_DIR", &obf_dir);
    cmd.env("LYRA_LYRA_EXE", &lyra_exe);
    cmd.env("LYRA_LLC", &llc_abs);
    cmd.env("LYRA_LLVM_AR", &llvm_ar_abs);
    cmd.env("LYRA_TARGET", target);
    cmd.env(
        "LYRA_OBFUSCATE_FLAGS",
        argument_codec::encode(&args.passes.internal_args())?,
    );
    cmd.env("LYRA_LINKER_SHIM", &shim_path);
    cmd.env("LYRA_REAL_LINKER", &real_linker);
    // Force LTO off across the whole build. Our obfuscated .o files are
    // produced by llc + clang without embedded bitcode and so cannot
    // participate in thin/fat LTO. Keeping rlibs + bin objects as plain
    // machine code lets link.exe consume them uniformly and overrides any
    // `[profile.release]` lto setting in the user's project.
    cmd.env("CARGO_PROFILE_RELEASE_LTO", "off");
    cmd.env("CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "1");
    if kind == CrateKind::Staticlib {
        cmd.env("LYRA_PRINT_NATIVE_STATIC_LIBS", "1");
    }
    if args.verbose_link {
        cmd.env("LYRA_DEBUG", "1");
    }
    if let Some(s) = args.seed {
        // Propagated through cargo -> rustc wrapper -> lyra __obfuscate-ir
        // subprocess. Every pass honours this via `obfuscator::seed`.
        cmd.env("LYRA_SEED", s.to_string());
    }
    cmd.args(["build", "--release", "--target", target]);
    for a in kind.cargo_build_arg(&target_name) {
        cmd.arg(a);
    }
    for features in &args.features {
        cmd.arg("--features").arg(features);
    }

    let status = cmd.status().context("cargo build via RUSTC_WRAPPER")?;
    if !status.success() {
        anyhow::bail!("cargo build via RUSTC_WRAPPER failed");
    }

    println!("[ 3/3 ] Copying final artefact to output...");
    let cargo_out = cargo_target_output_path(target_directory, target, &target_name, kind);
    if !cargo_out.exists() {
        anyhow::bail!(
            "expected cargo output at {} but file does not exist",
            cargo_out.display()
        );
    }
    args.passes.protect_profile(&args.output)?;
    if args.strip_rich_header || args.randomize_section_names || args.jitter_section_sizes {
        let report = pe::copy_processed(
            &cargo_out,
            &args.output,
            pe::Options {
                strip_rich_header: args.strip_rich_header,
                randomize_section_names: args.randomize_section_names,
                jitter_section_sizes: args.jitter_section_sizes,
                seed: args.seed,
            },
        )?;
        pe::print_report(&report);
    } else {
        if let Some(parent) = args.output.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).ok();
            }
        }
        args.passes.protect_profile(&args.output)?;
        fs::copy(&cargo_out, &args.output).with_context(|| {
            format!(
                "copying {} -> {}",
                cargo_out.display(),
                args.output.display()
            )
        })?;
    }
    let sz = fs::metadata(&args.output)?.len();
    println!(
        "        ✓ Artefact: {} bytes ({:.2} MB)",
        sz,
        sz as f64 / 1024.0 / 1024.0
    );

    // Windows targets produce an import library alongside the DLL that
    // C/C++ consumers need to link against. Copy it next to `--output`.
    //
    // MSVC toolchain:  `<name>.dll.lib`
    // GNU toolchain:   `lib<name>.dll.a`
    if (kind == CrateKind::Cdylib || kind == CrateKind::Dylib) && target.contains("windows") {
        let is_gnu = target.contains("gnu");
        let candidates: &[String] = &[
            // MSVC
            format!("{}.dll.lib", target_name),
            // GNU (MinGW)
            format!("lib{}.dll.a", target_name),
        ];
        let release_dir = cargo_out.parent();
        let import_src = release_dir.and_then(|dir| {
            candidates.iter().find_map(|name| {
                let p = dir.join(name);
                if p.exists() {
                    Some(p)
                } else {
                    None
                }
            })
        });
        if let Some(src) = import_src {
            let ext = if is_gnu { "dll.a" } else { "dll.lib" };
            let dst = args.output.with_extension(ext);
            args.passes.protect_profile(&dst)?;
            if let Err(e) = fs::copy(&src, &dst) {
                eprintln!(
                    "[lyra] warning: could not copy import lib {} -> {}: {}",
                    src.display(),
                    dst.display(),
                    e
                );
            } else {
                println!("        ✓ Import lib: {}", dst.display());
            }
        }
    }

    Ok(())
}

// ===========================================================================
// Path / tool resolution helpers
// ===========================================================================

pub(crate) fn detect_host_triple() -> Result<String> {
    let out = Command::new("rustc")
        .args(["-vV"])
        .output()
        .context("failed to run `rustc -vV` to detect host triple")?;
    if !out.status.success() {
        anyhow::bail!("`rustc -vV` exited with {}", out.status);
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        if let Some(triple) = line.strip_prefix("host: ") {
            return Ok(triple.trim().to_string());
        }
    }
    anyhow::bail!("`rustc -vV` output did not contain a `host:` line")
}

pub(crate) fn exe_name(stem: &str) -> String {
    if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    }
}

pub(crate) fn absolutize(p: &Path) -> Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

/// Locate the LLVM bin directory containing `llc` and `llvm-ar`.
///
/// Resolution order (first match wins):
///   1. `$LYRA_LLVM_BIN` env var (explicit override)
///   2. `$LLVM_SYS_231_PREFIX/bin` (the SDK used by llvm-sys)
///   3. In-tree build layouts relative to the lyra binary
///   4. System-installed LLVM 23
pub(crate) fn find_llvm_project_bin() -> Result<PathBuf> {
    if let Ok(v) = std::env::var("LYRA_LLVM_BIN") {
        let p = PathBuf::from(v);
        anyhow::ensure!(has_llc(&p), "LYRA_LLVM_BIN must contain LLVM 23 llc");
        return Ok(p);
    }

    if let Ok(v) = std::env::var("LLVM_SYS_231_PREFIX") {
        let p = PathBuf::from(v).join("bin");
        anyhow::ensure!(
            has_llc(&p),
            "LLVM_SYS_231_PREFIX must contain LLVM 23 llc in bin"
        );
        return Ok(p.canonicalize().unwrap_or(p));
    }

    let exe = std::env::current_exe().context("current_exe")?;
    let exe_dir = exe
        .parent()
        .ok_or_else(|| anyhow::anyhow!("exe has no parent"))?;

    let mut candidates = vec![
        // In-tree build: <repo>/target/release/lyra -> <repo>/llvm-project-23/build/bin
        exe_dir
            .join("..")
            .join("..")
            .join("llvm-project-23")
            .join("build")
            .join("bin"),
        exe_dir
            .join("..")
            .join("..")
            .join("llvm-project")
            .join("build")
            .join("bin"),
        // Side-by-side install layouts.
        exe_dir.join("llvm-project-23").join("build").join("bin"),
        exe_dir.join("llvm-project").join("build").join("bin"),
        // CWD fallbacks.
        PathBuf::from("llvm-project-23/build/bin"),
        PathBuf::from("llvm-project/build/bin"),
    ];

    // Homebrew installations are accepted only if llc reports LLVM 23.
    for prefix in ["/opt/homebrew/opt", "/usr/local/opt"] {
        candidates.push(PathBuf::from(prefix).join("llvm@23").join("bin"));
        candidates.push(PathBuf::from(prefix).join("llvm").join("bin"));
    }

    for c in &candidates {
        if has_llc(c) {
            return Ok(c.canonicalize().unwrap_or(c.clone()));
        }
    }

    anyhow::bail!(
        "could not find LLVM 23 bin directory with `llc`. Set $LYRA_LLVM_BIN or \
         $LLVM_SYS_231_PREFIX (tried: {})",
        candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
}

fn has_llc(dir: &Path) -> bool {
    let llc = dir.join(format!("llc{}", std::env::consts::EXE_SUFFIX));
    let Ok(output) = std::process::Command::new(llc).arg("--version").output() else {
        return false;
    };
    output.status.success()
        && String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| line.split_once("LLVM version "))
            .any(|(_, version)| version.starts_with("23."))
}

/// Compute the path cargo will write the final artefact to given the
/// crate kind and target triple.
///
/// The naming conventions implemented here:
///
/// | kind      | Windows (MSVC/gnu)    | Linux              | macOS                 |
/// |-----------|-----------------------|--------------------|-----------------------|
/// | bin       | `<name>.exe`          | `<name>`           | `<name>`              |
/// | cdylib    | `<name>.dll`          | `lib<name>.so`     | `lib<name>.dylib`     |
/// | dylib     | `<name>.dll`          | `lib<name>.so`     | `lib<name>.dylib`     |
/// | staticlib | `<name>.lib`          | `lib<name>.a`      | `lib<name>.a`         |
///
/// The `lib` prefix on Unix is added by cargo/rustc for linkable
/// artefacts (matches standard Unix library naming).
fn cargo_target_output_path(
    target_directory: &Path,
    target: &str,
    name: &str,
    kind: CrateKind,
) -> PathBuf {
    let release_dir = target_directory.join(target).join("release");
    let is_windows = target.contains("windows");
    let is_macos = target.contains("darwin") || target.contains("apple");

    let filename = match kind {
        CrateKind::Bin => {
            if is_windows {
                format!("{name}.exe")
            } else {
                name.to_string()
            }
        }
        CrateKind::Cdylib | CrateKind::Dylib => {
            if is_windows {
                format!("{name}.dll")
            } else if is_macos {
                format!("lib{name}.dylib")
            } else {
                format!("lib{name}.so")
            }
        }
        CrateKind::Staticlib => {
            if target.contains("windows-msvc") {
                format!("{name}.lib")
            } else {
                format!("lib{name}.a")
            }
        }
    };
    release_dir.join(filename)
}

pub(crate) fn read_cargo_metadata(project_dir: &Path) -> Result<serde_json::Value> {
    let out = Command::new("cargo")
        .current_dir(project_dir)
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .output()
        .context("cargo metadata")?;
    if !out.status.success() {
        anyhow::bail!("cargo metadata failed");
    }
    serde_json::from_slice(&out.stdout).context("parse cargo metadata")
}

fn cargo_target_directory(metadata: &serde_json::Value) -> Result<&Path> {
    let directory = Path::new(
        metadata["target_directory"]
            .as_str()
            .context("cargo metadata has no target directory")?,
    );
    anyhow::ensure!(
        directory.is_absolute(),
        "cargo target directory is not absolute"
    );
    Ok(directory)
}

pub(crate) fn protect_profile_from_cargo_cleanup(
    passes: &PassOptions,
    metadata: &serde_json::Value,
) -> Result<()> {
    let Some(profile) = &passes.profile else {
        return Ok(());
    };
    let target = cargo_target_directory(metadata)?;
    let build = metadata
        .get("build_directory")
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_str()
                .context("cargo metadata has an invalid build directory")
        })
        .transpose()?
        .map(Path::new)
        .filter(|directory| *directory != target);
    let profile = std::path::absolute(profile)?;
    for directory in std::iter::once(target).chain(build) {
        anyhow::ensure!(
            directory.is_absolute(),
            "cargo build directory is not absolute"
        );
        let directory = ir::resolve_destination_path(directory)?;
        // Include the access-path ancestors: a symlink inside a cleanup tree
        // must not disappear even when its final destination is outside the tree.
        for ancestor in profile.ancestors() {
            let resolved =
                fs::canonicalize(ancestor).context("resolve profile cleanup boundary")?;
            anyhow::ensure!(!resolved.starts_with(&directory),
                "pass profile is inside Cargo cleanup directory {}; move it outside Cargo's target/build directories",
                directory.display());
        }
    }
    Ok(())
}

/// Resolve the same package scope as `cargo build`: the current package, or a
/// virtual workspace's default members. Dependencies never select the output.
pub(crate) fn detect_default_target(
    project_dir: &Path,
    metadata: &serde_json::Value,
    kind: CrateKind,
) -> Result<String> {
    let packages = metadata["packages"]
        .as_array()
        .context("cargo metadata has no packages")?;
    let manifest = project_dir
        .join("Cargo.toml")
        .canonicalize()
        .context("resolve project manifest")?;
    let mut selected_package = None;
    for package in packages {
        let package_manifest = package["manifest_path"]
            .as_str()
            .context("cargo package has no manifest path")?;
        if Path::new(package_manifest).canonicalize()? == manifest {
            selected_package = Some(
                package["id"]
                    .as_str()
                    .context("cargo package has no identity")?,
            );
            break;
        }
    }
    select_metadata_target(metadata, selected_package, kind)
}

fn select_metadata_target(
    metadata: &serde_json::Value,
    selected_package: Option<&str>,
    kind: CrateKind,
) -> Result<String> {
    let packages = metadata["packages"]
        .as_array()
        .context("cargo metadata has no packages")?;
    let defaults = metadata["workspace_default_members"]
        .as_array()
        .context("cargo metadata has no workspace default members")?;
    let mut found = None;
    for package in packages {
        let selected = match selected_package {
            Some(id) => package["id"].as_str() == Some(id),
            None => defaults.contains(&package["id"]),
        };
        if !selected {
            continue;
        }
        for target in package["targets"]
            .as_array()
            .context("cargo package has no targets")?
        {
            // Examples also have crate_types=["bin"], but are not --bin targets.
            let types = if kind == CrateKind::Bin {
                &target["kind"]
            } else {
                &target["crate_types"]
            };
            if !types
                .as_array()
                .context("cargo target has no crate kinds")?
                .iter()
                .any(|value| value.as_str() == Some(kind.label()))
            {
                continue;
            }
            let name = target["name"]
                .as_str()
                .context("cargo target has no name")?;
            if found.is_some() {
                anyhow::bail!(
                    "project has multiple {} targets; select a package directory{}",
                    kind.label(),
                    if kind == CrateKind::Bin {
                        " or pass --bin <NAME>"
                    } else {
                        ""
                    }
                );
            }
            found = Some(name.to_owned());
        }
    }
    found.ok_or_else(|| {
        anyhow::anyhow!("no {} target found in selected package scope", kind.label())
    })
}

/// Resolve the path of the real system linker for `target`.
///
/// Resolution order (first match wins):
///   1. `$LYRA_REAL_LINKER` env var — explicit override for any target.
///   2. MSVC: `cc::windows_registry::find_tool` → `link.exe`.
///   3. windows-gnullvm: `clang` (uses LLVM's lld internally).
///   4. windows-gnu (MinGW): arch-specific cross-gcc, then plain `gcc`.
///   5. macOS/darwin: `cc`.
///   6. Everything else (linux-gnu, linux-musl, etc.): `cc`.
pub(crate) fn find_real_linker(target: &str) -> Result<PathBuf> {
    if let Ok(v) = std::env::var("LYRA_REAL_LINKER") {
        return Ok(PathBuf::from(v));
    }

    if target.contains("msvc") {
        if let Some(tool) = cc::windows_registry::find_tool(target, "link.exe") {
            return Ok(tool.path().to_path_buf());
        }
        Ok(PathBuf::from("link.exe"))
    } else if target.contains("windows") && target.contains("gnullvm") {
        // gnullvm targets use clang as the linker driver (clang invokes
        // lld internally with the right MinGW sysroot).
        Ok(PathBuf::from("clang"))
    } else if target.contains("windows") && target.contains("gnu") {
        let arch_prefix = if target.starts_with("x86_64") {
            "x86_64-w64-mingw32"
        } else if target.starts_with("i686") || target.starts_with("i586") {
            "i686-w64-mingw32"
        } else if target.starts_with("aarch64") {
            "aarch64-w64-mingw32"
        } else {
            "x86_64-w64-mingw32"
        };
        let cross = format!("{}-gcc", arch_prefix);
        if probe_tool(&cross) {
            return Ok(PathBuf::from(cross));
        }
        Ok(PathBuf::from("gcc"))
    } else if target.contains("darwin") || target.contains("apple") {
        Ok(PathBuf::from("cc"))
    } else {
        Ok(PathBuf::from("cc"))
    }
}

/// Returns true if `name` is reachable on PATH by running `name --version`.
/// Spawns a process once per build so the cost is negligible.
fn probe_tool(name: &str) -> bool {
    std::process::Command::new(name)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Path to a sibling executable (e.g. `lyra_linker`) in the same directory
/// as the currently running lyra binary.
pub(crate) fn find_self_bin(name: &str) -> Result<PathBuf> {
    let me = std::env::current_exe().context("current_exe")?;
    let dir = me
        .parent()
        .ok_or_else(|| anyhow::anyhow!("current_exe has no parent"))?;

    let with_exe = dir.join(format!("{name}.exe"));
    if with_exe.exists() {
        return Ok(with_exe);
    }
    let no_exe = dir.join(name);
    if no_exe.exists() {
        return Ok(no_exe);
    }

    // `cargo run --bin lyra` / `cargo build --bin lyra` builds *only* that
    // bin, so the sibling shims are absent from target/{debug,release} even
    // though the tree is perfectly healthy. That is the overwhelmingly
    // common cause of this error, but it applies only to a cargo output
    // dir — in an installed layout a missing shim is a genuinely broken
    // install and deserves different advice. The cargo layout is
    // `target/{debug,release}`, or `target/<triple>/{debug,release}` when
    // lyra itself was built with an explicit --target.
    let in_cargo_target_dir = matches!(
        dir.file_name().and_then(|s| s.to_str()),
        Some("debug") | Some("release")
    ) && dir
        .ancestors()
        .skip(1)
        .take(2)
        .any(|p| p.ends_with("target"));

    if in_cargo_target_dir {
        anyhow::bail!(
            "could not find '{name}' next to {}\n\n\
             lyra needs its sibling shims ('lyra_linker', 'lyra_wrapper') in the \
             same directory, and `cargo run --bin lyra` builds only `lyra`.\n\
             Build all three first, then re-run:\n\n    \
             cargo build --bins\n\n\
             (`cargo run` has no `--bins` flag, so the build step is separate; \
             after it, either `cargo run --bin lyra -- ...` or \
             `{}/lyra ...` works.)",
            me.display(),
            dir.display()
        );
    }

    anyhow::bail!(
        "could not find '{name}' next to {}\n\n\
         lyra expects 'lyra_linker' and 'lyra_wrapper' to sit alongside the \
         'lyra' executable. Reinstall lyra, or copy the missing shim into {}.",
        me.display(),
        dir.display()
    );
}

// ===========================================================================
// IR obfuscation
// ===========================================================================

#[derive(Parser)]
#[command(
    name = "__obfuscate-ir",
    disable_help_flag = true,
    args_override_self = true
)]
struct InternalPassArgs {
    #[command(flatten)]
    passes: PassOptions,
}

fn parse_obfuscate_flags(args: &[String]) -> Result<PassOptions> {
    let mut parsed = InternalPassArgs::try_parse_from(
        std::iter::once("__obfuscate-ir").chain(args.iter().map(String::as_str)),
    )?;
    anyhow::ensure!(
        parsed.passes.profile.is_none(),
        "profiles must be resolved by the public frontend"
    );
    parsed.passes.resolve_internal_overrides()?;
    parsed.passes.validate()?;
    Ok(parsed.passes)
}

/// Internal entry point invoked by `lyra_wrapper`:
///   lyra __obfuscate-ir <in.ll> <out.ll> [FLAGS]
fn run_internal_obfuscate(args: &[std::ffi::OsString]) -> Result<()> {
    if args.len() < 2 {
        anyhow::bail!("usage: lyra __obfuscate-ir <in.ll> <out.ll> [FLAGS]");
    }
    let input = PathBuf::from(&args[0]);
    let output = PathBuf::from(&args[1]);
    let options: Vec<_> = args[2..]
        .iter()
        .map(|arg| {
            arg.to_str()
                .map(str::to_owned)
                .context("IR pass flags must be UTF-8")
        })
        .collect::<Result<_>>()?;
    let flags = parse_obfuscate_flags(&options)?;

    eprintln!(
        "[lyra __obfuscate-ir] {} -> {} (import_obfuscate={}, import_maps={}, array_encode={}, array_encode_indexed={}, string_enc={}, string_lazy={}, string_stack={}, virtualize={}, vm_superinstructions={}, vm_handler_diversify={}, vm_handler_nonlinear={}, vm_keyed_bytecode={}, vm_opaque_dispatch={}, vm_skip_loops={}, vm_max_functions={}, overrides={}, function_clone={}, function_merge={}, function_merge_heterogeneous={}, arg_encode={}, arg_pack={}, block_outline={}, block_duplicate={}, opaque_predicates={}, opaque_predicates_coupled={}, control_flow_flatten={}, flatten_keyed={}, flatten_distributed={}, shuffle_blocks={}, shuffle_layout={}, indirect_branch={}, indirect_global={}, indirect_global_extended={}, indirect_call={}, gep_offset={}, gep_dynamic={}, mba={}, mba_advanced={}, mba_nonlinear={}, constant_blind={}, constant_blind_fp={}, constant_blind_icmp={}, opaque_symbols={})",
        input.display(),
        output.display(),
        flags.import_obfuscate,
        flags.import_map.len(),
        flags.array_encode,
        flags.array_encode_indexed,
        flags.string_enc,
        flags.string_lazy,
        flags.string_stack,
        flags.virtualize,
        flags.vm_superinstructions,
        flags.vm_handler_diversify,
        flags.vm_handler_nonlinear,
        flags.vm_keyed_bytecode,
        flags.vm_opaque_dispatch,
        flags.vm_skip_loops,
        flags.vm_max_functions.unwrap_or(obfuscator::virtualization::DEFAULT_MAX_FUNCTIONS),
        flags.resolved_overrides.len(),
        flags.function_clone,
        flags.function_merge,
        flags.function_merge_heterogeneous,
        flags.arg_encode,
        flags.arg_pack,
        flags.block_outline,
        flags.block_duplicate,
        flags.opaque_predicates,
        flags.opaque_predicates_coupled,
        flags.control_flow_flatten,
        flags.flatten_keyed,
        flags.flatten_distributed,
        flags.shuffle_blocks,
        flags.shuffle_layout,
        flags.indirect_branch,
        flags.indirect_global,
        flags.indirect_global_extended,
        flags.indirect_call,
        flags.gep_offset,
        flags.gep_dynamic,
        flags.mba,
        flags.mba_advanced,
        flags.mba_nonlinear,
        flags.constant_blind,
        flags.constant_blind_fp,
        flags.constant_blind_icmp,
        flags.opaque_symbols,
    );
    if flags.strict_annotations {
        eprintln!("[lyra __obfuscate-ir] strict_annotations=true");
    }
    ir::process_file(&input, &output, &flags, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_cleanup_rejects_profiles_in_real_default_and_configured_directories() {
        for configured in [false, true] {
            let work = workdir::WorkDir::create(&std::env::temp_dir(), false).unwrap();
            let project = work.path().join("project");
            fs::create_dir_all(project.join("src")).unwrap();
            fs::write(project.join("Cargo.toml"),
                "[package]\nname = \"cleanup_guard\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\n").unwrap();
            fs::write(project.join("src/main.rs"), "fn main() {}\n").unwrap();
            let target = if configured {
                work.path().join("configured target")
            } else {
                project.join("target")
            };
            let build = if configured {
                work.path().join("separate build")
            } else {
                target.clone()
            };
            if configured {
                fs::create_dir(project.join(".cargo")).unwrap();
                fs::write(
                    project.join(".cargo/config.toml"),
                    format!(
                        "[build]\ntarget-dir = {}\nbuild-dir = {}\n",
                        serde_json::to_string(&target).unwrap(),
                        serde_json::to_string(&build).unwrap(),
                    ),
                )
                .unwrap();
            }
            let cargo_home = work.path().join("cargo-home");
            fs::create_dir(&cargo_home).unwrap();
            let output = Command::new(env!("CARGO"))
                .current_dir(&project)
                .args([
                    "metadata",
                    "--format-version",
                    "1",
                    "--no-deps",
                    "--offline",
                ])
                .env("CARGO_HOME", &cargo_home)
                .env_remove("CARGO_TARGET_DIR")
                .env_remove("CARGO_BUILD_TARGET_DIR")
                .env_remove("CARGO_BUILD_BUILD_DIR")
                .env_remove("CARGO_BUILD_DIR")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                ir::resolve_destination_path(cargo_target_directory(&metadata).unwrap()).unwrap(),
                ir::resolve_destination_path(&target).unwrap()
            );
            assert_eq!(
                ir::resolve_destination_path(Path::new(
                    metadata["build_directory"].as_str().unwrap()
                ))
                .unwrap(),
                ir::resolve_destination_path(&build).unwrap()
            );
            let destination = work.path().join("existing-output");
            fs::write(&destination, b"keep output").unwrap();
            for directory in [&target, &build] {
                let profile = directory.join("nested/profile.json");
                fs::create_dir_all(profile.parent().unwrap()).unwrap();
                let original = br#"{"version":1,"seed":7,"passes":[]}"#;
                fs::write(&profile, original).unwrap();
                let mut args = Args::try_parse_from([
                    "lyra",
                    "--project",
                    project.to_str().unwrap(),
                    "--output",
                    destination.to_str().unwrap(),
                    "--profile",
                    profile.to_str().unwrap(),
                    "--bin",
                    "cleanup_guard",
                ])
                .unwrap();
                args.passes.resolve_profile(None).unwrap();
                let error =
                    protect_profile_from_cargo_cleanup(&args.passes, &metadata).unwrap_err();
                assert!(
                    error.to_string().contains("Cargo cleanup directory"),
                    "{error:#}"
                );
                assert_eq!(fs::read(&profile).unwrap(), original);
                assert_eq!(fs::read(&destination).unwrap(), b"keep output");
            }
        }
    }

    #[test]
    fn cargo_cleanup_uses_directory_identity_not_textual_prefixes() {
        let work = workdir::WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let target = work.path().join("target");
        let sibling = work.path().join("target-sibling");
        fs::create_dir(&target).unwrap();
        fs::create_dir(&sibling).unwrap();
        let profile = sibling.join("profile.json");
        let original = br#"{"version":1,"seed":7,"passes":[]}"#;
        fs::write(&profile, original).unwrap();
        let metadata = serde_json::json!({
            "target_directory": target,
            "build_directory": work.path().join("not-created-yet")
        });
        let mut args = Args::try_parse_from([
            "lyra",
            "--project",
            ".",
            "--output",
            "out",
            "--profile",
            profile.to_str().unwrap(),
        ])
        .unwrap();
        args.passes.resolve_profile(None).unwrap();
        protect_profile_from_cargo_cleanup(&args.passes, &metadata).unwrap();
        #[cfg(unix)]
        {
            let inside = target.join("profile-link.json");
            std::os::unix::fs::symlink(&profile, &inside).unwrap();
            args.passes.profile = Some(inside.clone());
            assert!(protect_profile_from_cargo_cleanup(&args.passes, &metadata).is_err());
            assert_eq!(fs::read(&inside).unwrap(), original);
            let outside = sibling.join("target-link");
            std::os::unix::fs::symlink(&target, &outside).unwrap();
            let protected = target.join("profile.json");
            fs::write(&protected, original).unwrap();
            args.passes.profile = Some(outside.join("profile.json"));
            assert!(protect_profile_from_cargo_cleanup(&args.passes, &metadata).is_err());
            assert_eq!(fs::read(&protected).unwrap(), original);
        }
        assert_eq!(fs::read(&profile).unwrap(), original);
    }

    #[test]
    fn internal_transport_preserves_exact_names_and_rejects_profiles() {
        let names = vec![
            " leading trailing ".to_owned(),
            "tabs\tand\nlines".into(),
            "quotes'\"slash\\雪".into(),
            "--import-obfuscate".into(),
            format!("{}a", "x".repeat(1100)),
            format!("{}b", "x".repeat(1100)),
            "x".repeat(4096),
        ];
        let flags: Vec<_> = names
            .iter()
            .map(|name| format!("--include-function={name}"))
            .chain(
                names
                    .iter()
                    .map(|name| format!("--exclude-function={name}")),
            )
            .collect();
        let parsed = parse_obfuscate_flags(
            &argument_codec::decode(&argument_codec::encode(&flags).unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(parsed.include_function, names);
        assert_eq!(parsed.exclude_function, names);
        assert!(!parsed.import_obfuscate);
        assert!(parse_obfuscate_flags(&["--profile=missing.json".into()]).is_err());
        for invalid in ["", "nul\0name", &"雪".repeat(1366)] {
            assert!(parse_obfuscate_flags(&[format!("--include-function={invalid}")]).is_err());
        }
        for invalid in ["", "nul\0name", &"雪".repeat(1366)] {
            assert!(parse_obfuscate_flags(&[
                "--string-enc".into(),
                format!("--wide-string-global={invalid}"),
            ])
            .is_err());
        }
        assert!(parse_obfuscate_flags(&["--wide-string-global=wide".into()]).is_err());
        let mut too_many = vec!["--string-enc".to_owned()];
        too_many.extend((0..257).map(|_| "--wide-string-global=wide".to_owned()));
        assert!(parse_obfuscate_flags(&too_many).is_err());
    }

    #[test]
    fn metadata_target_selection_excludes_host_members_and_other_artifact_types() {
        let metadata = serde_json::json!({
            "workspace_default_members": ["producer"],
            "packages": [
                {"id": "producer", "targets": [
                    {"name": "producer_dylib", "kind": ["dylib"], "crate_types": ["dylib", "rlib"]},
                    {"name": "example", "kind": ["example"], "crate_types": ["bin"]}
                ]},
                {"id": "host-helper", "targets": [
                    {"name": "host_helper", "kind": ["lib"], "crate_types": ["lib"]}
                ]},
                {"id": "other-member", "targets": [
                    {"name": "other", "kind": ["dylib"], "crate_types": ["dylib"]}
                ]}
            ]
        });
        for selected in [None, Some("producer")] {
            assert_eq!(
                select_metadata_target(&metadata, selected, CrateKind::Dylib).unwrap(),
                "producer_dylib"
            );
            assert!(select_metadata_target(&metadata, selected, CrateKind::Cdylib).is_err());
            assert!(select_metadata_target(&metadata, selected, CrateKind::Bin).is_err());
        }
        assert_eq!(
            select_metadata_target(&metadata, Some("other-member"), CrateKind::Dylib).unwrap(),
            "other"
        );
        let mut ambiguous = metadata;
        ambiguous["workspace_default_members"] = serde_json::json!(["producer", "other-member"]);
        assert!(select_metadata_target(&ambiguous, None, CrateKind::Dylib).is_err());
    }

    #[test]
    fn pe_layout_options_require_windows_linked_outputs_alone_or_composed() {
        for flags in [
            vec!["--randomize-section-names"],
            vec!["--randomize-section-names", "--strip-rich-header"],
            vec!["--jitter-section-sizes"],
            vec!["--jitter-section-sizes", "--strip-rich-header"],
            vec!["--jitter-section-sizes", "--randomize-section-names"],
            vec![
                "--jitter-section-sizes",
                "--randomize-section-names",
                "--strip-rich-header",
            ],
        ] {
            for target in [
                "aarch64-apple-darwin",
                "x86_64-unknown-linux-gnu",
                "x86_64-pc-windows-msvc",
                "x86_64-pc-windows-gnu",
                "x86_64-pc-windows-gnullvm",
            ] {
                for kind in ["bin", "cdylib", "dylib", "staticlib"] {
                    let args = Args::try_parse_from(
                        [
                            "lyra",
                            "--project",
                            ".",
                            "--output",
                            "out",
                            "--target",
                            target,
                            "--crate-type",
                            kind,
                        ]
                        .into_iter()
                        .chain(flags.iter().copied()),
                    )
                    .unwrap();
                    let result = validate_post_link_options(&args);
                    if !target.contains("-windows-") {
                        assert!(result.unwrap_err().to_string().contains("Windows target"));
                    } else if kind == "staticlib" {
                        assert!(result.unwrap_err().to_string().contains("staticlib"));
                    } else {
                        result.unwrap();
                    }
                }
            }
        }
    }

    #[test]
    fn rich_header_stripping_requires_windows_linked_output() {
        for target in [
            "x86_64-pc-windows-msvc",
            "x86_64-pc-windows-gnu",
            "x86_64-pc-windows-gnullvm",
            "aarch64-apple-darwin",
            "x86_64-unknown-linux-gnu",
        ] {
            for kind in ["bin", "cdylib", "dylib", "staticlib"] {
                let args = Args::try_parse_from([
                    "lyra",
                    "--project",
                    ".",
                    "--output",
                    "out",
                    "--target",
                    target,
                    "--crate-type",
                    kind,
                    "--strip-rich-header",
                ])
                .unwrap();
                let result = validate_post_link_options(&args);
                if !target.contains("-windows-") {
                    assert!(result.unwrap_err().to_string().contains("Windows target"));
                } else if kind == "staticlib" {
                    assert!(result.unwrap_err().to_string().contains("staticlib"));
                } else {
                    result.unwrap();
                }
            }
        }
        let dll = Args::try_parse_from([
            "lyra",
            "--project",
            ".",
            "--output",
            "out.dll",
            "--target",
            "x86_64-pc-windows-msvc",
            "--lib",
            "--strip-rich-header",
        ])
        .unwrap();
        validate_post_link_options(&dll).unwrap();
    }

    #[test]
    fn public_import_options_require_each_other_and_valid_identifiers() {
        for options in [
            vec!["--import-obfuscate"],
            vec!["--import-map=target=anchor"],
            vec!["--import-obfuscate", "--import-map=target name=anchor"],
            vec!["--import-obfuscate", "--import-map=target=bad/path"],
        ] {
            assert!(Args::try_parse_from(
                ["lyra", "--project", ".", "--output", "out"]
                    .into_iter()
                    .chain(options)
            )
            .map_err(anyhow::Error::from)
            .and_then(|args| args.passes.validate())
            .is_err());
        }
    }

    #[test]
    fn public_import_mappings_survive_whitespace_flag_transport() {
        let args = Args::try_parse_from([
            "lyra",
            "--project",
            "project with spaces",
            "--output",
            "output with spaces",
            "--import-obfuscate",
            "--import-map",
            "first=provider_anchor",
            "--import-map=second=provider_anchor",
            "--array-encode",
            "--string-enc",
            "--string-lazy",
            "--virtualize",
            "--vm-superinstructions",
            "--vm-handler-diversify",
            "--vm-keyed-bytecode",
            "--vm-opaque-dispatch",
            "--vm-skip-loops",
            "--arg-encode",
            "--control-flow-flatten",
            "--flatten-keyed",
            "--flatten-distributed",
            "--shuffle-blocks",
            "--shuffle-layout",
            "--indirect-global",
            "--indirect-global-extended",
            "--gep-offset",
            "--gep-dynamic",
            "--constant-blind",
            "--constant-blind-fp",
            "--constant-blind-icmp",
        ])
        .unwrap();
        args.passes.validate().unwrap();
        let transported =
            argument_codec::decode(&argument_codec::encode(&args.passes.internal_args()).unwrap())
                .unwrap();
        let parsed = parse_obfuscate_flags(&transported).unwrap();
        assert!(
            parsed.import_obfuscate
                && parsed.array_encode
                && parsed.string_enc
                && parsed.string_lazy
                && parsed.virtualize
                && parsed.vm_superinstructions
                && parsed.vm_handler_diversify
                && parsed.vm_keyed_bytecode
                && parsed.vm_opaque_dispatch
                && parsed.vm_skip_loops
                && parsed.arg_encode
                && parsed.control_flow_flatten
                && parsed.flatten_keyed
                && parsed.flatten_distributed
                && parsed.shuffle_blocks
                && parsed.shuffle_layout
                && parsed.indirect_global
                && parsed.indirect_global_extended
                && parsed.gep_offset
                && parsed.gep_dynamic
                && parsed.constant_blind
                && parsed.constant_blind_fp
                && parsed.constant_blind_icmp
        );
        assert_eq!(parsed.import_map[0].symbol, "first");
        assert_eq!(parsed.import_map[1].symbol, "second");
        assert!(parsed
            .import_map
            .iter()
            .all(|m| m.anchor == "provider_anchor"));
        let separated = [
            "--import-obfuscate",
            "--import-map",
            "first=provider_anchor",
        ]
        .map(str::to_owned);
        assert_eq!(
            parse_obfuscate_flags(&separated).unwrap().import_map[0].symbol,
            "first"
        );
    }

    #[test]
    fn invalid_import_configuration_precedes_ir_access_and_preserves_output() {
        let directory = std::env::temp_dir().join(format!(
            "lyra-import-options-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&directory).unwrap();
        let input = directory.join("does-not-exist.ll");
        let output = directory.join("output.ll");
        fs::write(&output, b"preserve existing output").unwrap();
        for options in [
            vec!["--import-obfuscate"],
            vec!["--import-map=target=anchor"],
            vec!["--import-obfuscate", "--import-map"],
            vec!["--import-obfuscate", "--import-map=bad/name=anchor"],
            vec!["--import-obfuscate", "--import-map=target=target"],
            vec![
                "--import-obfuscate",
                "--import-map=target=anchor",
                "--import-map=target=other",
            ],
            vec![
                "--import-obfuscate",
                "--import-map=target=anchor",
                "--import-map=anchor=other",
            ],
        ] {
            let args: Vec<_> = [input.to_str().unwrap(), output.to_str().unwrap()]
                .into_iter()
                .chain(options)
                .map(std::ffi::OsString::from)
                .collect();
            let error = run_internal_obfuscate(&args).unwrap_err().to_string();
            assert!(!error.contains("read IR"), "{error}");
            assert_eq!(fs::read(&output).unwrap(), b"preserve existing output");
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn public_mba_modes_are_alternatives() {
        for mode in ["--mba", "--mba-advanced", "--mba-nonlinear"] {
            let args =
                Args::try_parse_from(["lyra", "--project", ".", "--output", "out", mode]).unwrap();
            assert_eq!(args.passes.mba, mode == "--mba");
            assert_eq!(args.passes.mba_advanced, mode == "--mba-advanced");
            assert_eq!(args.passes.mba_nonlinear, mode == "--mba-nonlinear");
        }
        for modes in [
            ["--mba", "--mba-advanced"],
            ["--mba-advanced", "--mba"],
            ["--mba", "--mba-nonlinear"],
            ["--mba-nonlinear", "--mba"],
            ["--mba-advanced", "--mba-nonlinear"],
            ["--mba-nonlinear", "--mba-advanced"],
        ] {
            let error = Args::try_parse_from([
                "lyra",
                "--project",
                ".",
                "--output",
                "out",
                modes[0],
                modes[1],
            ])
            .unwrap_err();
            assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn internal_mba_conflict_preserves_output() {
        let directory = std::env::temp_dir().join(format!(
            "lyra-mba-conflict-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&directory).unwrap();
        let input = directory.join("input.ll");
        let output = directory.join("output.ll");
        fs::write(&input, "define i32 @main() { ret i32 0 }\n").unwrap();
        fs::write(&output, b"preserve existing output").unwrap();
        for modes in [
            ["--mba", "--mba-advanced"],
            ["--mba-advanced", "--mba"],
            ["--mba", "--mba-nonlinear"],
            ["--mba-nonlinear", "--mba"],
            ["--mba-advanced", "--mba-nonlinear"],
            ["--mba-nonlinear", "--mba-advanced"],
        ] {
            let args = vec![
                input.clone().into_os_string(),
                output.clone().into_os_string(),
                modes[0].into(),
                modes[1].into(),
            ];
            assert!(run_internal_obfuscate(&args).is_err());
            assert_eq!(fs::read(&output).unwrap(), b"preserve existing output");
        }
        fs::remove_dir_all(directory).unwrap();
    }
}
