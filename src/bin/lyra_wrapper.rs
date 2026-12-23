// Copyright (c) 2025 Hakai Offensive Security.
// Licensed under GNU GPL version 3 or later (see LICENSE).
// Generated-output permission: see LICENSE-EXCEPTION.md.
//
// lyra_wrapper - RUSTC_WRAPPER invoked by cargo once per crate compile.
//
// For each rustc invocation cargo hands us the rustc path plus all the
// flags cargo wants passed. We parse the args to find --crate-name and
// --crate-type. If the crate is in LYRA_OBFUSCATE_CRATES we intercept:
//
//   - For LIB crates (--crate-type=lib/rlib):
//       Run rustc once with --emit extended to include llvm-ir so it
//       emits both the rlib AND the crate's IR.
//       Post:    call lyra __obfuscate-ir to obfuscate the IR,
//                llc to compile it directly to a .o,
//                then rewrite the rlib in place, replacing the main
//                codegen-unit .o with our obfuscated .o.
//
//   - For linked outputs (bin/cdylib/dylib):
//       Run rustc once with link + llvm-ir emission and our linker shim.
//       The IR exists before linking; the shim calls our __link-codegen
//       mode to produce the transformed object, substitutes it, and relays
//       the original linker. Codegen output is replayed after rustc returns.
//
//   - For any other crate: exec real rustc as-is (pass-through).
//
// Environment variables:
//   LYRA_OBFUSCATE_CRATES   comma-separated list of crate names to intercept
//   LYRA_OBF_DIR            writable directory for obfuscated artefacts
//                           and the per-crate obj map
//   LYRA_LYRA_EXE           absolute path to the lyra binary that can run
//                           `__obfuscate-ir` in a subprocess
//   LYRA_LLC                path to llc
//   LYRA_LINKER_SHIM        absolute path to lyra_linker (for bin)
//   LYRA_REAL_LINKER        fallback when rustc has no explicit -C linker
//   LYRA_TARGET             target triple, e.g. x86_64-pc-windows-msvc,
//                           aarch64-apple-darwin, x86_64-unknown-linux-gnu
//   LYRA_OBFUSCATE_FLAGS    space-separated flags forwarded to
//                           `lyra __obfuscate-ir` (e.g. "--string-enc")
//   LYRA_DEBUG              if set, print extra diagnostics

use std::borrow::Cow;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

#[path = "../archive.rs"]
mod archive;

#[path = "../argument_codec.rs"]
mod argument_codec;

#[path = "../audit.rs"]
mod audit;

#[path = "../import_link_options.rs"]
mod import_link_options;

#[path = "../logging.rs"]
mod logging;

#[path = "../workdir.rs"]
mod workdir;

fn main() {
    logging::init();
    let all: Vec<String> = env::args().skip(1).collect();
    if all.is_empty() {
        tracing::error!(target: "lyra::wrapper", "no arguments");
        exit(1);
    }
    if all[0] == "__link-codegen" {
        exit(prepare_link_object());
    }

    let rustc = &all[0];
    let rustc_args = &all[1..];
    let debug = env::var("LYRA_DEBUG").is_ok();

    // Very early pass-through: cargo calls `rustc -vV` and `rustc --version`
    // and other probing commands. We should not attempt to intercept those.
    // Rule of thumb: if the args don't include --crate-name, pass through.
    let crate_name = find_opt_value(rustc_args, "--crate-name");
    let crate_name = match crate_name {
        Some(n) => n,
        None => {
            let st = Command::new(rustc).args(rustc_args).status();
            exit(match st {
                Ok(s) => s.code().unwrap_or(1),
                Err(e) => {
                    tracing::error!(target: "lyra::wrapper", error = %e, "failed to exec rustc");
                    1
                }
            });
        }
    };

    let targets = env::var("LYRA_OBFUSCATE_CRATES").unwrap_or_default();

    let target = env::var("LYRA_TARGET").unwrap_or_default();
    let crate_types = find_crate_types(rustc_args);
    let is_test_harness = is_test_harness_invocation(rustc_args);
    let is_linked_output = is_test_harness
        || crate_types
            .iter()
            .any(|t| t == "bin" || t == "cdylib" || t == "dylib");
    let is_rlib_output = !is_test_harness && crate_types.iter().any(|t| t == "lib" || t == "rlib");
    let is_staticlib_output = !is_test_harness && crate_types.iter().any(|t| t == "staticlib");
    let rustc_args = maybe_print_native_static_libs(
        rustc_args,
        is_staticlib_output,
        &target,
        env::var_os("LYRA_PRINT_NATIVE_STATIC_LIBS").is_some(),
    );
    let rustc_args = rustc_args.as_ref();

    let is_target_build =
        find_opt_value(rustc_args, "--target").is_some_and(|actual| actual == target);
    if is_target_build {
        if let Err(error) = validate_target_lto_options(rustc_args) {
            tracing::error!(target: "lyra::wrapper", "{error}");
            exit(1);
        }
    }

    let should_obfuscate = is_selected_target(rustc_args, &crate_name, &targets, &target);
    // Cargo compiles build dependencies for the host without --target. Never
    // lower those with the deployment target, even when the package is selected.

    if !should_obfuscate {
        let st = Command::new(rustc).args(rustc_args).status();
        exit(match st {
            Ok(s) => s.code().unwrap_or(1),
            Err(e) => {
                tracing::error!(target: "lyra::wrapper", error = %e, "exec rustc failed");
                1
            }
        });
    }

    if let Err(error) = validate_selected_cgu_options(rustc_args) {
        tracing::error!(target: "lyra::wrapper", "{error}");
        exit(1);
    }

    // Read-only IR capture mode used by `lyra inspect --project`:
    // runs real rustc with `--emit` extended to `llvm-ir` inside a private
    // temporary CARGO_TARGET_DIR and copies the emitted `.ll` + metadata
    // into LYRA_INSPECT_IR_DIR without running any obfuscation passes, linker
    // shims, or archive mutations.
    if let Ok(inspect_dir) = env::var("LYRA_INSPECT_IR_DIR") {
        let rc = handle_inspect_crate(
            rustc,
            rustc_args,
            &crate_name,
            &crate_types,
            is_test_harness,
            Path::new(&inspect_dir),
            debug,
        );
        exit(rc);
    }

    // Determine crate types.
    //
    // Routing:
    //   * `bin`, `cdylib`, `dylib` → handle_bin_crate (one rustc invocation,
    //     transformation at the linker boundary; also replaces emitted rlib
    //     and/or staticlib archives in mixed crate-type builds).
    //   * `lib`, `rlib`, `staticlib` → handle_lib_crate (emit IR, obfuscate,
    //     atomically replace the exact main CGU member inside each emitted
    //     rlib/staticlib archive).
    let import_mode = match import_link_options::import_mode_enabled(
        &env::var("LYRA_OBFUSCATE_FLAGS").unwrap_or_default(),
    ) {
        Ok(enabled) => enabled,
        Err(error) => {
            tracing::error!(target: "lyra::wrapper", "{error}");
            exit(1);
        }
    };
    let configured = match import_rustc_args(
        rustc_args,
        is_linked_output || is_rlib_output || is_staticlib_output,
        &target,
        import_mode,
    ) {
        Ok(args) => args,
        Err(error) => {
            tracing::error!(target: "lyra::wrapper", "{error}");
            exit(1);
        }
    };
    let rustc_args = configured.as_ref();

    if debug {
        tracing::debug!(
            target: "lyra::wrapper",
            crate_name = %crate_name,
            types = ?crate_types,
            linked = is_linked_output,
            rlib = is_rlib_output,
            staticlib = is_staticlib_output,
            "intercepting target crate"
        );
    }

    let obf_dir =
        PathBuf::from(env::var("LYRA_OBF_DIR").expect("lyra_wrapper: LYRA_OBF_DIR not set"));
    fs::create_dir_all(&obf_dir).ok();

    let rc = if is_linked_output {
        handle_bin_crate(
            rustc,
            rustc_args,
            &crate_name,
            &target,
            &obf_dir,
            is_rlib_output,
            is_staticlib_output,
            debug,
        )
    } else if is_rlib_output || is_staticlib_output {
        handle_lib_crate(
            rustc,
            rustc_args,
            &crate_name,
            &target,
            &obf_dir,
            is_rlib_output,
            is_staticlib_output,
            debug,
        )
    } else {
        Command::new(rustc)
            .args(rustc_args)
            .status()
            .map(|s| s.code().unwrap_or(1))
            .unwrap_or(1)
    };
    exit(rc);
}

// ---------------------------------------------------------------------------
// Read-only inspect IR capture (`lyra inspect --project`)
// ---------------------------------------------------------------------------

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn handle_inspect_crate(
    rustc: &str,
    rustc_args: &[String],
    crate_name: &str,
    crate_types: &[String],
    is_test_harness: bool,
    inspect_dir: &Path,
    debug: bool,
) -> i32 {
    let out_dir = find_opt_value(rustc_args, "--out-dir").unwrap_or_default();
    let extra = find_c_value(rustc_args, "extra-filename").unwrap_or_default();
    let modified = ensure_emit_has_llvm_ir(rustc_args);
    if debug {
        tracing::debug!(
            target: "lyra::wrapper",
            crate_name = %crate_name,
            types = ?crate_types,
            cmd = %modified.join(" "),
            "inspecting crate ir"
        );
    }
    let status = match Command::new(rustc).args(&modified).status() {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(target: "lyra::wrapper", error = %e, "failed to exec rustc for inspect");
            return 1;
        }
    };
    if !status.success() {
        return status.code().unwrap_or(1);
    }
    if out_dir.is_empty() {
        return 0;
    }
    let Some(ll_path) = find_emitted_ll(Path::new(&out_dir), crate_name, &extra) else {
        // Proc-macros or metadata-only crates might not emit a codegen unit;
        // if this is an ordinary bin/lib target, report clearly.
        tracing::error!(
            target: "lyra::wrapper",
            crate_name = %crate_name,
            out_dir = %out_dir,
            "inspect: could not find emitted .ll"
        );
        return 1;
    };
    if let Err(e) = fs::create_dir_all(inspect_dir) {
        tracing::error!(target: "lyra::wrapper", error = %e, "inspect: create dir failed");
        return 1;
    }
    let pid = std::process::id();
    let safe_crate: String = crate_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let kind_tag = if is_test_harness {
        "test"
    } else {
        crate_types.first().map(|s| s.as_str()).unwrap_or("crate")
    };
    let stem = format!("{safe_crate}__{kind_tag}__{pid}");
    let dest_ll_name = format!("{stem}.ll");
    let dest_ll = inspect_dir.join(&dest_ll_name);
    if let Err(e) = fs::copy(&ll_path, &dest_ll) {
        tracing::error!(target: "lyra::wrapper", error = %e, "inspect: failed to copy ir");
        return 1;
    }
    let mut effective_types: Vec<String> = crate_types.to_vec();
    if is_test_harness && !effective_types.iter().any(|t| t == "test") {
        effective_types.push("test".to_owned());
    }
    let types_json: Vec<String> = effective_types.iter().map(|t| json_escape_str(t)).collect();
    let meta_json = format!(
        "{{\"crate\":{},\"crate_types\":[{}],\"ll\":{}}}\n",
        json_escape_str(crate_name),
        types_json.join(","),
        json_escape_str(&dest_ll_name)
    );
    let meta_tmp = inspect_dir.join(format!("{stem}.meta.tmp"));
    let meta_dst = inspect_dir.join(format!("{stem}.meta.json"));
    if let Err(e) = fs::write(&meta_tmp, meta_json).and_then(|()| fs::rename(&meta_tmp, &meta_dst))
    {
        tracing::error!(target: "lyra::wrapper", error = %e, "inspect: failed to publish metadata");
        return 1;
    }
    0
}

// ---------------------------------------------------------------------------
// LIB / STATICLIB crate handling
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn handle_lib_crate(
    rustc: &str,
    rustc_args: &[String],
    crate_name: &str,
    target: &str,
    obf_dir: &Path,
    has_rlib: bool,
    has_staticlib: bool,
    debug: bool,
) -> i32 {
    let out_dir = find_opt_value(rustc_args, "--out-dir").unwrap_or_default();

    // Run rustc with --emit extended to include llvm-ir. We let
    // rustc write the .ll to the default location (out-dir/<crate>-<hash>...)
    // rather than forcing an explicit path, because some environments don't
    // let rustc write directly to a path outside out-dir.
    let modified = ensure_emit_has_llvm_ir(rustc_args);
    if debug {
        tracing::debug!(target: "lyra::wrapper", cmd = %modified.join(" "), "lib phase a: invoking rustc");
    }
    let status = match Command::new(rustc).args(&modified).status() {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(target: "lyra::wrapper", error = %e, "failed to exec rustc");
            return 1;
        }
    };
    if !status.success() {
        return status.code().unwrap_or(1);
    }

    // Find the .ll emitted by rustc in the out-dir. Filename pattern depends
    // on --extra-filename but is deterministic: <crate><extra>.<crate>.<cgu_hash>-cgu.N.rcgu.ll
    // We match "<normalized-crate><extra>" at the start.
    let extra = find_c_value(rustc_args, "extra-filename").unwrap_or_default();
    let ll_path = match find_emitted_ll(Path::new(&out_dir), crate_name, &extra) {
        Some(p) => p,
        None => {
            tracing::error!(
                target: "lyra::wrapper",
                crate_name = %crate_name,
                out_dir = %out_dir,
                "could not find emitted .ll"
            );
            return 1;
        }
    };
    if debug {
        tracing::debug!(target: "lyra::wrapper", path = %ll_path.display(), "found emitted ir");
    }

    let reloc = reloc_model_for(rustc_args);
    let Some(obf_o) = generate_object(crate_name, &extra, &ll_path, obf_dir, &reloc, debug) else {
        return 1;
    };

    if let Err(e) = patch_emitted_archives(
        Path::new(&out_dir),
        crate_name,
        &extra,
        target,
        &ll_path,
        &obf_o,
        has_rlib,
        has_staticlib,
        debug,
    ) {
        tracing::error!(target: "lyra::wrapper", error = %e, "archive patch failed");
        return 1;
    }

    0
}

// ---------------------------------------------------------------------------
// BIN crate handling
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn handle_bin_crate(
    rustc: &str,
    rustc_args: &[String],
    crate_name: &str,
    target: &str,
    obf_dir: &Path,
    also_rlib: bool,
    also_staticlib: bool,
    debug: bool,
) -> i32 {
    let out_dir = find_opt_value(rustc_args, "--out-dir").unwrap_or_default();
    let extra = find_c_value(rustc_args, "extra-filename").unwrap_or_default();
    let shim = env::var("LYRA_LINKER_SHIM").expect("lyra_wrapper: LYRA_LINKER_SHIM not set");
    let stem = artifact_stem(crate_name, &extra);
    let output = obf_dir.join(format!("{stem}.link-codegen.stdout"));
    let stderr_output = obf_dir.join(format!("{stem}.link-codegen.stderr"));
    for path in [&output, &stderr_output] {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::error!(
                    target: "lyra::wrapper",
                    error = %error,
                    "cannot clear prior codegen output"
                );
                return 1;
            }
        }
    }
    let mut modified = ensure_emit_has_llvm_ir(rustc_args);
    modified.extend([
        "-C".to_string(),
        format!("linker={shim}"),
        "--allow".to_string(),
        "linker_messages".to_string(),
    ]);
    if debug {
        tracing::debug!(target: "lyra::wrapper", cmd = %modified.join(" "), "linked rustc");
    }
    let mut command = Command::new(rustc);
    command
        .args(&modified)
        .env(
            "LYRA_LINK_CODEGEN",
            env::current_exe().expect("lyra_wrapper: current executable"),
        )
        .env("LYRA_LINK_CRATE", crate_name)
        .env("LYRA_LINK_OUT_DIR", &out_dir)
        .env("LYRA_LINK_EXTRA", &extra)
        .env("LYRA_LINK_RELOC", reloc_model_for(rustc_args))
        .env("LYRA_LINK_STDOUT", &output)
        .env("LYRA_LINK_STDERR", &stderr_output);
    if let Some(linker) = find_c_value(rustc_args, "linker") {
        command.env("LYRA_REAL_LINKER", linker);
    }
    let status = match command.status() {
        Ok(status) => status,
        Err(error) => {
            tracing::error!(target: "lyra::wrapper", error = %error, "rustc failed to start");
            return 1;
        }
    };
    // rustc captures linker output. Replay the callback's exact stdout (for
    // machine-readable LYRA_COVERAGE) and stderr (for colored tracing pass logs
    // on successful links; failed links already surfaced stderr through rustc).
    if status.success() {
        if let Ok(mut err_in) = fs::File::open(&stderr_output) {
            let _ = std::io::copy(&mut err_in, &mut std::io::stderr().lock());
        }
    }
    match fs::File::open(&output) {
        Ok(mut input) => {
            if let Err(error) = std::io::copy(&mut input, &mut std::io::stdout().lock()) {
                tracing::error!(target: "lyra::wrapper", error = %error, "cannot relay codegen output");
                return 1;
            }
        }
        Err(error) if status.success() => {
            tracing::error!(target: "lyra::wrapper", error = %error, "linked compilation produced no codegen output");
            return 1;
        }
        Err(_) => {}
    }
    if status.success() && (also_rlib || also_staticlib) {
        // Mixed cdylib+rlib/staticlib crates emit archives alongside the linked
        // output. Reuse the exact generated object so every delivered artifact
        // shares the same transformed codegen unit.
        let Some(ll_path) = find_emitted_ll(Path::new(&out_dir), crate_name, &extra) else {
            tracing::error!(
                target: "lyra::wrapper",
                crate_name = %crate_name,
                "missing emitted ir for mixed-output crate"
            );
            return 1;
        };
        let obf_o = obf_dir.join(format!("{stem}.obf.o"));
        if let Err(error) = patch_emitted_archives(
            Path::new(&out_dir),
            crate_name,
            &extra,
            target,
            &ll_path,
            &obf_o,
            also_rlib,
            also_staticlib,
            debug,
        ) {
            tracing::error!(target: "lyra::wrapper", error = %error, "mixed-output archive patch failed");
            return 1;
        }
    }
    status.code().unwrap_or(1)
}

fn prepare_link_object() -> i32 {
    let crate_name = env::var("LYRA_LINK_CRATE").expect("missing linked crate");
    let out_dir = env::var("LYRA_LINK_OUT_DIR").expect("missing linked output directory");
    let extra = env::var("LYRA_LINK_EXTRA").expect("missing linked filename suffix");
    let reloc = env::var("LYRA_LINK_RELOC").expect("missing linked relocation model");
    let obf_dir = PathBuf::from(env::var("LYRA_OBF_DIR").expect("missing obfuscation directory"));
    let Some(input) = find_emitted_ll(Path::new(&out_dir), &crate_name, &extra) else {
        tracing::error!(
            target: "lyra::wrapper",
            crate_name = %format!("{crate_name}{extra}"),
            "no unique llvm ir found before linking"
        );
        return 1;
    };
    let debug = env::var_os("LYRA_DEBUG").is_some();
    if generate_object(&crate_name, &extra, &input, &obf_dir, &reloc, debug).is_some() {
        0
    } else {
        1
    }
}

fn artifact_stem(crate_name: &str, extra: &str) -> String {
    if !extra.is_empty() && env::var_os("LYRA_MULTI_UNIT").is_some() {
        format!("{crate_name}{extra}")
    } else {
        crate_name.to_owned()
    }
}

fn is_test_harness_invocation(args: &[String]) -> bool {
    args.iter().any(|a| a == "--test")
}

fn generate_object(
    crate_name: &str,
    extra: &str,
    input: &Path,
    obf_dir: &Path,
    reloc: &str,
    debug: bool,
) -> Option<PathBuf> {
    let lyra = env::var("LYRA_LYRA_EXE").expect("missing LYRA_LYRA_EXE");
    let llc = env::var("LYRA_LLC").expect("missing LYRA_LLC");
    let target = env::var("LYRA_TARGET").expect("missing LYRA_TARGET");
    let flags = match argument_codec::decode(&env::var("LYRA_OBFUSCATE_FLAGS").unwrap_or_default())
    {
        Ok(flags) => flags,
        Err(error) => {
            tracing::error!(target: "lyra::wrapper", "{error}");
            return None;
        }
    };
    let stem = artifact_stem(crate_name, extra);
    let ir = obf_dir.join(format!("{stem}.obf.ll"));
    if !run_obfuscate_subprocess(&lyra, input, &ir, &flags, debug) {
        return None;
    }
    let object = obf_dir.join(format!("{stem}.obf.o"));
    compile_ir_to_obj(&llc, &target, reloc, &ir, &object, debug).then_some(object)
}

/// Require this invocation's exact crate/suffix and its single codegen unit.
fn find_emitted_ll(out_dir: &Path, crate_name: &str, extra: &str) -> Option<PathBuf> {
    let prefix = format!("{crate_name}{extra}.");
    let mut found = None;
    for entry in fs::read_dir(out_dir).ok()?.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("ll") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if name.starts_with(&prefix) {
            if found.is_some() {
                return None;
            }
            found = Some(path);
        }
    }
    found
}

// ---------------------------------------------------------------------------
// rlib / staticlib patching
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn patch_emitted_archives(
    out_dir: &Path,
    crate_name: &str,
    extra: &str,
    target: &str,
    ll_path: &Path,
    obf_o: &Path,
    has_rlib: bool,
    has_staticlib: bool,
    debug: bool,
) -> anyhow::Result<()> {
    if has_rlib {
        let rlib = find_rlib(out_dir, crate_name, extra).ok_or_else(|| {
            anyhow::anyhow!(
                "could not locate rlib for '{crate_name}' in '{}'",
                out_dir.display()
            )
        })?;
        if debug {
            tracing::debug!(
                target: "lyra::wrapper",
                rlib = %rlib.display(),
                object = %obf_o.display(),
                "patching rlib main object"
            );
        }
        archive::replace_main(&rlib, crate_name, extra, ll_path, obf_o)?;
    }
    if has_staticlib {
        let staticlib = find_staticlib(out_dir, crate_name, extra, target).ok_or_else(|| {
            anyhow::anyhow!(
                "could not locate staticlib for '{crate_name}' in '{}'",
                out_dir.display()
            )
        })?;
        if debug {
            tracing::debug!(
                target: "lyra::wrapper",
                staticlib = %staticlib.display(),
                object = %obf_o.display(),
                "patching staticlib main object"
            );
        }
        archive::replace_main(&staticlib, crate_name, extra, ll_path, obf_o)?;
    }
    Ok(())
}

/// Locate the exact rlib emitted by this rustc invocation for `crate_name`.
fn find_rlib(out_dir: &Path, crate_name: &str, extra: &str) -> Option<PathBuf> {
    let normalized = crate_name.replace('-', "_");
    [
        format!("lib{normalized}{extra}.rlib"),
        format!("{normalized}{extra}.rlib"),
    ]
    .into_iter()
    .map(|name| out_dir.join(name))
    .find(|path| path.is_file())
}

/// Locate the exact staticlib emitted by this rustc invocation for `crate_name`.
fn find_staticlib(out_dir: &Path, crate_name: &str, extra: &str, target: &str) -> Option<PathBuf> {
    let normalized = crate_name.replace('-', "_");
    let filename = if target.contains("windows-msvc") {
        format!("{normalized}{extra}.lib")
    } else {
        format!("lib{normalized}{extra}.a")
    };
    let path = out_dir.join(filename);
    path.is_file().then_some(path)
}

/// Emit rustc's downstream native-static-libs diagnostic for target staticlibs
/// (including unselected roots whose selected dependencies add loader libraries).
fn maybe_print_native_static_libs<'a>(
    args: &'a [String],
    is_staticlib: bool,
    target: &str,
    enabled: bool,
) -> Cow<'a, [String]> {
    if !enabled
        || !is_staticlib
        || find_opt_value(args, "--target").as_deref() != Some(target)
        || has_print_native_static_libs(args)
    {
        return Cow::Borrowed(args);
    }
    let mut configured = args.to_vec();
    configured.push("--print=native-static-libs".to_owned());
    Cow::Owned(configured)
}

fn has_print_native_static_libs(args: &[String]) -> bool {
    args.iter().enumerate().any(|(i, arg)| {
        arg == "--print=native-static-libs"
            || (arg == "--print" && args.get(i + 1).is_some_and(|v| v == "native-static-libs"))
    })
}

// ---------------------------------------------------------------------------
// Subprocess helpers
// ---------------------------------------------------------------------------

fn run_obfuscate_subprocess(
    lyra_exe: &str,
    ir_in: &Path,
    ir_out: &Path,
    obf_flags: &[String],
    debug: bool,
) -> bool {
    let mut cmd = Command::new(lyra_exe);
    cmd.arg("__obfuscate-ir").arg(ir_in).arg(ir_out);
    for f in obf_flags {
        cmd.arg(f);
    }
    if debug {
        tracing::debug!(
            target: "lyra::wrapper",
            exe = lyra_exe,
            input = %ir_in.display(),
            output = %ir_out.display(),
            flags = ?obf_flags,
            "running __obfuscate-ir"
        );
    }
    match cmd.status() {
        Ok(s) if s.success() => true,
        Ok(s) => {
            tracing::error!(
                target: "lyra::wrapper",
                exit_code = s.code().unwrap_or(-1),
                "obfuscate subprocess failed"
            );
            false
        }
        Err(e) => {
            tracing::error!(target: "lyra::wrapper", error = %e, "obfuscate subprocess failed to spawn");
            false
        }
    }
}

fn llc_target_triple(target: &str) -> &str {
    // Rust's gnullvm suffix selects the MinGW linker toolchain, not a distinct
    // LLVM ABI. Match the GNU triple that rustc writes into its IR.
    match target {
        "x86_64-pc-windows-gnullvm" => "x86_64-pc-windows-gnu",
        "aarch64-pc-windows-gnullvm" => "aarch64-pc-windows-gnu",
        other => other,
    }
}

fn compile_ir_to_obj(
    llc: &str,
    target: &str,
    reloc: &str,
    ll: &Path,
    out_o: &Path,
    debug: bool,
) -> bool {
    let target = llc_target_triple(target);
    // Emit objects directly. The assembly round trip loses COFF imported-global
    // section spelling (LLVM's \\01 symbol prefix can escape into a directive).
    // Relocation and section granularity belong to this code-generation step.
    if debug {
        tracing::debug!(
            target: "lyra::wrapper",
            target = target,
            reloc = reloc,
            input = %ll.display(),
            output = %out_o.display(),
            "running llc"
        );
    }
    match Command::new(llc)
        .args([
            "-mtriple",
            target,
            "--relocation-model",
            reloc,
            // Preserve the same full local names as Lyra's IR reader.
            "--non-global-value-max-name-size=-1",
            "--function-sections",
            "--data-sections",
            "-filetype=obj",
        ])
        .arg(ll)
        .arg("-o")
        .arg(out_o)
        .status()
    {
        Ok(status) if status.success() => true,
        Ok(status) => {
            tracing::error!(
                target: "lyra::wrapper",
                exit_code = ?status.code(),
                input = %ll.display(),
                output = %out_o.display(),
                target = target,
                reloc = reloc,
                "llc failed"
            );
            false
        }
        Err(error) => {
            tracing::error!(target: "lyra::wrapper", llc = llc, error = %error, "failed to spawn llc");
            false
        }
    }
}

// ---------------------------------------------------------------------------
// rustc arg parsing helpers
// ---------------------------------------------------------------------------

fn is_selected_target(args: &[String], crate_name: &str, crates: &str, target: &str) -> bool {
    crates.split(',').any(|name| name.trim() == crate_name)
        && find_opt_value(args, "--target").is_some_and(|actual| actual == target)
}

/// Add native dependencies to rustc itself, including rlib metadata. Appending
/// only at the final linker would lose them in unselected downstream consumers.
fn import_rustc_args<'a>(
    args: &'a [String],
    selected: bool,
    target: &str,
    enabled: bool,
) -> Result<Cow<'a, [String]>, &'static str> {
    if !selected || !enabled {
        return Ok(Cow::Borrowed(args));
    }
    let library = if target.contains("windows") {
        // Link arguments are additive: inspect every value, not only the last.
        for option in codegen_options(args) {
            if option
                .strip_prefix("link-arg=")
                .or_else(|| option.strip_prefix("link-args="))
                .is_some_and(import_link_options::has_windows_delay_load)
            {
                return Err("--import-obfuscate does not support Windows delay-load configuration");
            }
        }
        "kernel32"
    } else if target.contains("linux") || target.contains("darwin") {
        if reloc_model_for(args) != "pic" {
            return Err("--import-obfuscate requires PIC relocation on POSIX; explicit non-PIC flags are not overridden");
        }
        if target.contains("darwin") {
            "System"
        } else {
            "dl"
        }
    } else {
        return Ok(Cow::Borrowed(args));
    };
    let mut configured = args.to_vec();
    configured.push("-l".to_owned());
    configured.push(format!("dylib={library}"));
    Ok(Cow::Owned(configured))
}

fn find_opt_value(args: &[String], name: &str) -> Option<String> {
    // Accept both "--name VALUE" and "--name=VALUE"
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == name {
            if i + 1 < args.len() {
                return Some(args[i + 1].clone());
            }
        } else if let Some(rest) = a.strip_prefix(&format!("{name}=")) {
            return Some(rest.to_string());
        }
        i += 1;
    }
    None
}

/// Relocation model to hand `llc` so the obfuscated object matches the
/// codegen model rustc used for every *other* object in the link.
///
/// `llc`'s own default is `static`, which emits 32-bit absolute addresses
/// (`movl $sym, %eax`). rustc defaults to `RelocModel::Pic` on every target
/// lyra supports, so an unqualified `llc` run produces an object that
/// disagrees with the rest of the link:
///
///   * ELF/PIE (linux-gnu, musl): hard link error —
///     `relocation R_X86_64_32 cannot be used against local symbol`.
///   * COFF (windows-msvc/gnu/gnullvm): links, but bakes in
///     `IMAGE_REL_AMD64_ADDR32` fixups that assume the image loads below
///     4 GB — unsound under high-entropy ASLR. `pic` emits the
///     `leaq sym(%rip)` form MSVC and rustc both produce.
///   * Mach-O (apple-darwin): already position-independent; `pic` is a
///     verified no-op there.
///
/// rustc only puts `-C relocation-model` on the wire when the user asked for
/// it (RUSTFLAGS / profile), so we cannot read the default back — we
/// reproduce it. An explicit user setting still wins. LLVM has no separate
/// `pie` model: PIE is `pic` plus the `PIE Level` module flag that rustc
/// already stamps into bin-crate IR, so `pie` maps onto `pic`.
fn reloc_model_for(rustc_args: &[String]) -> String {
    match find_c_value(rustc_args, "relocation-model") {
        Some(explicit) if explicit == "pie" => "pic".to_string(),
        Some(explicit) => explicit,
        None => "pic".to_string(),
    }
}

/// rustc accepts short and long codegen-option spellings. Keep the original
/// sequence so additive link-args and last-wins options use the same parser.
fn codegen_options(args: &[String]) -> impl DoubleEndedIterator<Item = &str> {
    args.iter().enumerate().filter_map(|(index, argument)| {
        if argument == "-C" || argument == "--codegen" {
            args.get(index + 1).map(String::as_str)
        } else {
            argument
                .strip_prefix("-C")
                .or_else(|| argument.strip_prefix("--codegen="))
        }
    })
}

/// Find a codegen option with rustc's last-option precedence.
fn find_c_value(args: &[String], key: &str) -> Option<String> {
    codegen_options(args).rev().find_map(|option| {
        option
            .strip_prefix(key)?
            .strip_prefix('=')
            .map(str::to_owned)
    })
}

/// Find a codegen option that may appear either bare (`-C lto`) or with a
/// value (`-C lto=thin`), preserving rustc's last-option precedence.
fn find_c_flag_or_value<'a>(args: &'a [String], key: &str) -> Option<Option<&'a str>> {
    codegen_options(args).rev().find_map(|option| {
        let rest = option.strip_prefix(key)?;
        if rest.is_empty() {
            Some(None)
        } else {
            rest.strip_prefix('=').map(Some)
        }
    })
}

/// Reject explicit rustc LTO flags (typically from RUSTFLAGS or
/// `.cargo/config.toml`) on target builds. Cargo `[profile.release]` `lto`
/// settings (`thin`/`fat`) are already overridden via `CARGO_PROFILE_RELEASE_LTO=off`,
/// whereas explicit `-C lto` / `-C linker-plugin-lto` conflict with Cargo's
/// `-C embed-bitcode=no` and Lyra's native-object replacement.
fn validate_target_lto_options(args: &[String]) -> Result<(), String> {
    if let Some(lto) = find_c_flag_or_value(args, "lto") {
        let disabled = matches!(lto, Some("off" | "no" | "false" | "n"));
        if !disabled {
            let rendered = match lto {
                Some(val) => format!("-C lto={val}"),
                None => "-C lto".to_owned(),
            };
            return Err(format!(
                "unsupported rustc codegen option {rendered}: Lyra overrides \
                 [profile.release] lto automatically via CARGO_PROFILE_RELEASE_LTO=off, \
                 but explicit RUSTFLAGS/config LTO flags cannot be combined with per-crate \
                 IR transformation; remove {rendered} from RUSTFLAGS or pass -C lto=off"
            ));
        }
    }
    if let Some(plugin_lto) = find_c_flag_or_value(args, "linker-plugin-lto") {
        let disabled = matches!(plugin_lto, Some("no" | "false" | "n" | "off"));
        if !disabled {
            let rendered = match plugin_lto {
                Some(val) => format!("-C linker-plugin-lto={val}"),
                None => "-C linker-plugin-lto".to_owned(),
            };
            return Err(format!(
                "unsupported rustc codegen option {rendered}: Lyra emits native objects \
                 without embedded LLVM bitcode; remove {rendered} from RUSTFLAGS"
            ));
        }
    }
    Ok(())
}

/// Reject explicit multi-CGU settings on selected obfuscated crates.
fn validate_selected_cgu_options(args: &[String]) -> Result<(), String> {
    if let Some(cgu) = find_c_value(args, "codegen-units") {
        if cgu != "1" {
            return Err(format!(
                "unsupported rustc codegen option -C codegen-units={cgu}: Lyra requires \
                 a single codegen unit (-C codegen-units=1) per selected crate; remove \
                 -C codegen-units={cgu} from RUSTFLAGS"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
fn validate_codegen_options(args: &[String]) -> Result<(), String> {
    validate_target_lto_options(args)?;
    validate_selected_cgu_options(args)
}

fn find_crate_types(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--crate-type" {
            if i + 1 < args.len() {
                for t in args[i + 1].split(',') {
                    out.push(t.trim().to_string());
                }
                i += 2;
                continue;
            }
        } else if let Some(rest) = a.strip_prefix("--crate-type=") {
            for t in rest.split(',') {
                out.push(t.trim().to_string());
            }
        }
        i += 1;
    }
    out
}

/// Rewrite args so that any `--emit=...` (or `--emit ...`) includes
/// `llvm-ir`. Preserves all existing emit kinds.
fn ensure_emit_has_llvm_ir(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut handled = false;
    while i < args.len() {
        let a = &args[i];
        if a == "--emit" {
            if i + 1 < args.len() {
                let existing = &args[i + 1];
                out.push(a.clone());
                out.push(merge_emit_with_llvm_ir(existing));
                i += 2;
                handled = true;
                continue;
            }
        } else if let Some(rest) = a.strip_prefix("--emit=") {
            out.push(format!("--emit={}", merge_emit_with_llvm_ir(rest)));
            handled = true;
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    if !handled {
        out.push("--emit=link,dep-info,llvm-ir".to_string());
    }
    out
}

fn merge_emit_with_llvm_ir(existing: &str) -> String {
    let parts: Vec<&str> = existing
        .split(',')
        .filter(|p| !p.trim_start().starts_with("llvm-ir"))
        .collect();
    let mut s = parts.join(",");
    if !s.is_empty() {
        s.push(',');
    }
    s.push_str("llvm-ir");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_runtime_is_target_only_and_retained_in_rlib_arguments() {
        for (target, library) in [
            ("x86_64-unknown-linux-gnu", "dylib=dl"),
            ("aarch64-apple-darwin", "dylib=System"),
            ("x86_64-pc-windows-msvc", "dylib=kernel32"),
            ("x86_64-pc-windows-gnu", "dylib=kernel32"),
            ("x86_64-pc-windows-gnullvm", "dylib=kernel32"),
        ] {
            let host = [
                "--crate-name=provider_user",
                "--crate-type=rlib",
                "--emit=link",
            ]
            .map(str::to_owned);
            let host_selected = is_selected_target(&host, "provider_user", "provider_user", target);
            assert!(!host_selected);
            assert_eq!(
                import_rustc_args(&host, host_selected, target, true)
                    .unwrap()
                    .as_ref(),
                host.as_slice()
            );
            let mut args = host.to_vec();
            args.push(format!("--target={target}"));
            args.extend(
                ["-C", "linker=tool path/driver", "-Clink-arg=ordinary.lib"].map(str::to_owned),
            );
            let selected = is_selected_target(&args, "provider_user", "provider_user", target);
            assert!(selected);
            let configured = import_rustc_args(&args, selected, target, true).unwrap();
            assert_eq!(&configured[..args.len()], args.as_slice());
            assert_eq!(&configured[args.len()..], ["-l", library]);
            assert_eq!(
                find_c_value(&configured, "linker").as_deref(),
                Some("tool path/driver")
            );
            assert_eq!(
                import_rustc_args(&args, selected, target, false)
                    .unwrap()
                    .as_ref(),
                args.as_slice()
            );
            assert!(!is_selected_target(&args, "provider_user", "other", target));
            assert!(!is_selected_target(
                &args,
                "provider_user",
                "provider_user",
                "other-target"
            ));
        }
    }

    #[test]
    fn import_pic_validation_uses_last_explicit_relocation_without_overriding_it() {
        for target in ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"] {
            for model in ["static", "dynamic-no-pic", "ropi", "rwpi"] {
                let args = [
                    "-Crelocation-model=pic".to_owned(),
                    format!("-Crelocation-model={model}"),
                ];
                assert!(import_rustc_args(&args, true, target, true).is_err());
                assert!(import_rustc_args(&args, false, target, true).is_ok());
                assert!(import_rustc_args(&args, true, target, false).is_ok());
            }
            for model in ["pic", "pie"] {
                let args = [
                    "-Crelocation-model=static".to_owned(),
                    "-C".to_owned(),
                    format!("relocation-model={model}"),
                ];
                let configured = import_rustc_args(&args, true, target, true).unwrap();
                assert_eq!(&configured[..args.len()], args.as_slice());
                assert_eq!(reloc_model_for(&configured), "pic");
            }
        }
    }

    #[test]
    fn import_windows_rejects_each_additive_visible_delay_argument() {
        for flag in [
            "-Clink-arg=/DELAYLOAD:provider.dll",
            "-Clink-args=ordinary.lib -Wl,--delayload,provider.dll",
        ] {
            let args = [flag, "-C", "link-arg=ordinary.lib"].map(str::to_owned);
            assert!(import_rustc_args(&args, true, "x86_64-pc-windows-msvc", true).is_err());
            assert!(import_rustc_args(&args, true, "x86_64-pc-windows-msvc", false).is_ok());
            assert!(import_rustc_args(&args, false, "x86_64-pc-windows-msvc", true).is_ok());
        }
        let args = ["-C", "link-arg=/delayload:provider.dll"].map(str::to_owned);
        assert!(import_rustc_args(&args, true, "x86_64-pc-windows-msvc", true).is_err());
        // This is not a Windows link; do not interpret unrelated platform flags.
        assert!(import_rustc_args(&args, true, "x86_64-unknown-linux-gnu", true).is_ok());
        let args = [
            "--codegen",
            "link-args=/DELAYLOAD:provider.dll",
            "-Clink-arg=ordinary.lib",
        ]
        .map(str::to_owned);
        assert!(import_rustc_args(&args, true, "x86_64-pc-windows-msvc", true).is_err());
        let args = ["--codegen=relocation-model=static"].map(str::to_owned);
        assert!(import_rustc_args(&args, true, "aarch64-apple-darwin", true).is_err());
        let args = [
            "-Crelocation-model=static",
            "--codegen=relocation-model=pie",
            "-Clinker=old",
            "--codegen",
            "linker=tool path/driver",
        ]
        .map(str::to_owned);
        let configured = import_rustc_args(&args, true, "aarch64-apple-darwin", true).unwrap();
        assert_eq!(reloc_model_for(&configured), "pic");
        assert_eq!(
            find_c_value(&configured, "linker").as_deref(),
            Some("tool path/driver")
        );
    }

    #[test]
    fn codegen_options_preserve_last_explicit_linker_and_relocation() {
        let args: Vec<String> = [
            "-Clinker=host-cc",
            "-Crelocation-model=pic",
            "-C",
            "linker=/target tools/zigcc",
            "-C",
            "relocation-model=static",
            "-Clinker-flavor=gcc",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(
            find_c_value(&args, "linker").as_deref(),
            Some("/target tools/zigcc")
        );
        assert_eq!(reloc_model_for(&args), "static");
    }

    #[test]
    fn ir_selection_rejects_stale_metadata_and_multiple_codegen_units() {
        let directory = env::temp_dir().join(format!(
            "lyra-ir-selection-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&directory).unwrap();
        let wanted = directory.join("example-current.ll");
        fs::write(&wanted, b"current").unwrap();
        fs::write(directory.join("example-stale.ll"), b"stale").unwrap();
        fs::write(directory.join("example-currently.ll"), b"wrong suffix").unwrap();
        assert_eq!(
            find_emitted_ll(&directory, "example", "-current"),
            Some(wanted.clone())
        );
        fs::remove_file(wanted).unwrap();
        assert!(find_emitted_ll(&directory, "example", "-current").is_none());
        fs::write(directory.join("example-current.0.rcgu.ll"), b"unit zero").unwrap();
        fs::write(directory.join("example-current.1.rcgu.ll"), b"unit one").unwrap();
        assert!(find_emitted_ll(&directory, "example", "-current").is_none());
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linked_executable_discards_unreachable_code_and_data() {
        let llvm_bin = env::var_os("LYRA_LLVM_BIN")
            .map(PathBuf::from)
            .or_else(|| env::var_os("LLVM_SYS_231_PREFIX").map(|p| PathBuf::from(p).join("bin")))
            .unwrap_or_default();
        let llc = llvm_bin.join(format!("llc{}", env::consts::EXE_SUFFIX));
        let clang = llvm_bin.join(format!("clang{}", env::consts::EXE_SUFFIX));
        let rustc = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .arg("-vV")
            .output()
            .expect("read native target");
        assert!(rustc.status.success());
        let version = String::from_utf8(rustc.stdout).unwrap();
        let target = version
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .unwrap();
        let directory = env::temp_dir().join(format!(
            "lyra-sections-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&directory).unwrap();
        let ir = directory.join("sections.ll");
        fs::write(&ir, include_str!("../../tests/dead_sections.ir")).unwrap();
        let object = directory.join("sections.o");
        assert!(compile_ir_to_obj(
            llc.to_str().unwrap(),
            target,
            "pic",
            &ir,
            &object,
            false,
        ));
        let executable = directory.join("sections");
        let linked = Command::new(clang)
            .arg(format!("--target={target}"))
            .arg("-Wl,--gc-sections")
            .arg(object)
            .arg("-o")
            .arg(&executable)
            .status()
            .unwrap();
        assert!(linked.success());
        assert!(Command::new(&executable).status().unwrap().success());
        let bytes = fs::read(executable).unwrap();
        assert!(
            !bytes
                .windows(b"LYRA_DEAD_DATA".len())
                .any(|s| s == b"LYRA_DEAD_DATA"),
            "unreachable release content survived section garbage collection"
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rust_gnullvm_target_produces_a_windows_amd64_object() {
        let llvm_bin = env::var_os("LYRA_LLVM_BIN")
            .map(PathBuf::from)
            .or_else(|| env::var_os("LLVM_SYS_231_PREFIX").map(|p| PathBuf::from(p).join("bin")))
            .unwrap_or_default();
        let llc = llvm_bin.join(format!("llc{}", env::consts::EXE_SUFFIX));
        let directory = env::temp_dir().join(format!(
            "lyra-gnullvm-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&directory).unwrap();
        let ir = directory.join("probe.ll");
        fs::write(&ir, include_str!("../../tests/coff_import.ir")).unwrap();
        let object = directory.join("probe.o");
        assert!(compile_ir_to_obj(
            llc.to_str().unwrap(),
            "x86_64-pc-windows-gnullvm",
            "pic",
            &ir,
            &object,
            false,
        ));
        let bytes = fs::read(&object).unwrap();
        assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), 0x8664);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn long_local_names_preserve_native_branch_results() {
        let llvm_bin = env::var_os("LYRA_LLVM_BIN")
            .map(PathBuf::from)
            .or_else(|| env::var_os("LLVM_SYS_231_PREFIX").map(|p| PathBuf::from(p).join("bin")))
            .unwrap_or_default();
        let llc = llvm_bin.join(format!("llc{}", env::consts::EXE_SUFFIX));
        let clang = llvm_bin.join(format!("clang{}", env::consts::EXE_SUFFIX));
        let rustc = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .arg("-vV")
            .output()
            .expect("run rustc for the native target");
        assert!(rustc.status.success());
        let version = String::from_utf8(rustc.stdout).unwrap();
        let target = version
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .expect("rustc host triple");
        let directory = env::temp_dir().join(format!(
            "lyra-long-names-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&directory).unwrap();
        let ir = directory.join("long-names.ll");
        fs::write(
            &ir,
            include_str!("../../tests/long_names.ir.in")
                .replace("__LONG_LABEL__", &"L".repeat(1024)),
        )
        .unwrap();
        let object = directory.join("long-names.o");
        assert!(compile_ir_to_obj(
            llc.to_str().unwrap(),
            target,
            "pic",
            &ir,
            &object,
            true,
        ));
        let executable = directory.join(format!("long-names{}", env::consts::EXE_SUFFIX));
        let linked = Command::new(&clang)
            .arg(format!("--target={target}"))
            .arg(&object)
            .arg("-o")
            .arg(&executable)
            .status()
            .expect("link native name-boundary fixture");
        assert!(linked.success());
        // The IR main returns zero only when choose(1) == 12 and choose(0) == 22.
        assert!(
            Command::new(&executable).status().unwrap().success(),
            "long-prefix block names changed the two branch results"
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn staticlib_native_libs_flag_is_target_only_and_deduplicated() {
        let target = "aarch64-apple-darwin";
        let host = ["--crate-name=probe", "--crate-type=staticlib"].map(str::to_owned);
        assert_eq!(
            maybe_print_native_static_libs(&host, true, target, true).as_ref(),
            host.as_slice()
        );
        let mut targeted = host.to_vec();
        targeted.push(format!("--target={target}"));
        assert_eq!(
            maybe_print_native_static_libs(&targeted, true, target, false).as_ref(),
            targeted.as_slice()
        );
        assert_eq!(
            maybe_print_native_static_libs(&targeted, false, target, true).as_ref(),
            targeted.as_slice()
        );
        let configured = maybe_print_native_static_libs(&targeted, true, target, true);
        assert_eq!(
            configured.last().map(String::as_str),
            Some("--print=native-static-libs")
        );
        assert_eq!(
            maybe_print_native_static_libs(&configured, true, target, true).as_ref(),
            configured.as_ref()
        );
    }

    #[test]
    fn staticlib_lookup_matches_exact_invocation_and_target_format() {
        let dir = workdir::WorkDir::create(&env::temp_dir(), false).unwrap();
        let unix = dir.path().join("libstatic_probe-1234.a");
        let msvc = dir.path().join("static_probe-1234.lib");
        fs::write(&unix, b"a").unwrap();
        fs::write(&msvc, b"lib").unwrap();
        fs::write(dir.path().join("libstatic_probe-stale.a"), b"stale").unwrap();
        assert_eq!(
            find_staticlib(
                dir.path(),
                "static-probe",
                "-1234",
                "x86_64-unknown-linux-gnu"
            ),
            Some(unix.clone())
        );
        assert_eq!(
            find_staticlib(dir.path(), "static-probe", "-1234", "x86_64-pc-windows-gnu"),
            Some(unix)
        );
        assert_eq!(
            find_staticlib(
                dir.path(),
                "static-probe",
                "-1234",
                "x86_64-pc-windows-msvc"
            ),
            Some(msvc)
        );
        assert_eq!(
            find_staticlib(
                dir.path(),
                "static-probe",
                "-missing",
                "x86_64-unknown-linux-gnu"
            ),
            None
        );
    }

    #[test]
    fn codegen_validation_rejects_explicit_thinlto_plugin_lto_and_multi_cgu() {
        for bad in [
            vec!["-C", "lto"],
            vec!["-Clto=thin"],
            vec!["-C", "lto=fat"],
            vec!["--codegen=lto=yes"],
            vec!["-Clto=off", "-Clto=thin"],
            vec!["-C", "linker-plugin-lto"],
            vec!["-Clinker-plugin-lto=yes"],
            vec!["-C", "codegen-units=4"],
            vec!["-Ccodegen-units=1", "-Ccodegen-units=16"],
        ] {
            let args: Vec<String> = bad.into_iter().map(str::to_owned).collect();
            assert!(
                validate_codegen_options(&args).is_err(),
                "expected rejection for {args:?}"
            );
        }

        for good in [
            vec![],
            vec!["-C", "embed-bitcode=no", "-C", "codegen-units=1"],
            vec!["-Clto=thin", "-Clto=off"],
            vec!["-C", "lto=no"],
            vec!["-Clto=false"],
            vec!["-Clinker-plugin-lto=yes", "-Clinker-plugin-lto=no"],
            vec!["-Ccodegen-units=16", "-Ccodegen-units=1"],
        ] {
            let args: Vec<String> = good.into_iter().map(str::to_owned).collect();
            assert!(
                validate_codegen_options(&args).is_ok(),
                "expected acceptance for {args:?}: {:?}",
                validate_codegen_options(&args)
            );
        }
    }

    #[test]
    fn cross_target_llc_emits_valid_object_headers_for_all_supported_triples() {
        let llvm_bin = env::var_os("LYRA_LLVM_BIN")
            .map(PathBuf::from)
            .or_else(|| env::var_os("LLVM_SYS_231_PREFIX").map(|p| PathBuf::from(p).join("bin")))
            .unwrap_or_default();
        let llc = llvm_bin.join(format!("llc{}", env::consts::EXE_SUFFIX));
        let dir = workdir::WorkDir::create(&env::temp_dir(), false).unwrap();
        let ir = dir.path().join("cross.ll");
        fs::write(
            &ir,
            concat!(
                "define i32 @cross_probe(i32 %a, i32 %b) {\n",
                "entry:\n",
                "  %x = xor i32 %a, %b\n",
                "  %y = add i32 %x, 7\n",
                "  ret i32 %y\n",
                "}\n",
            ),
        )
        .unwrap();

        #[derive(Clone, Copy)]
        enum ObjKind {
            Elf(u16),
            MachO(u32),
            Coff(u16),
        }

        let matrix = [
            ("x86_64-unknown-linux-gnu", ObjKind::Elf(0x003e)),
            ("aarch64-unknown-linux-gnu", ObjKind::Elf(0x00b7)),
            ("x86_64-unknown-linux-musl", ObjKind::Elf(0x003e)),
            ("aarch64-unknown-linux-musl", ObjKind::Elf(0x00b7)),
            ("x86_64-apple-darwin", ObjKind::MachO(0x0100_0007)),
            ("aarch64-apple-darwin", ObjKind::MachO(0x0100_000c)),
            ("x86_64-pc-windows-msvc", ObjKind::Coff(0x8664)),
            ("aarch64-pc-windows-msvc", ObjKind::Coff(0xaa64)),
            ("x86_64-pc-windows-gnullvm", ObjKind::Coff(0x8664)),
            ("aarch64-pc-windows-gnullvm", ObjKind::Coff(0xaa64)),
        ];

        for (target, expected) in matrix {
            let obj = dir.path().join(format!("{target}.o"));
            assert!(
                compile_ir_to_obj(llc.to_str().unwrap(), target, "pic", &ir, &obj, false),
                "llc failed for cross-target {target}"
            );
            let bytes = fs::read(&obj).unwrap();
            assert!(bytes.len() >= 24, "truncated object for {target}");
            match expected {
                ObjKind::Elf(machine) => {
                    assert_eq!(&bytes[0..4], b"\x7fELF", "not ELF for {target}");
                    assert_eq!(bytes[4], 2, "not ELF64 for {target}");
                    assert_eq!(bytes[5], 1, "not little-endian ELF for {target}");
                    assert_eq!(
                        u16::from_le_bytes([bytes[18], bytes[19]]),
                        machine,
                        "wrong ELF e_machine for {target}"
                    );
                }
                ObjKind::MachO(cputype) => {
                    assert_eq!(
                        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
                        0xfeed_facf,
                        "not 64-bit Mach-O for {target}"
                    );
                    assert_eq!(
                        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
                        cputype,
                        "wrong Mach-O cputype for {target}"
                    );
                }
                ObjKind::Coff(machine) => {
                    assert_eq!(
                        u16::from_le_bytes([bytes[0], bytes[1]]),
                        machine,
                        "wrong COFF Machine header for {target}"
                    );
                }
            }
        }
    }
}
