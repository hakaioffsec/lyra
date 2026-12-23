// Copyright (c) 2025 Hakai Offensive Security.
// Licensed under GNU GPL version 3 or later (see LICENSE).
// Generated-output permission: see LICENSE-EXCEPTION.md.
//
// lyra_linker - linker shim invoked by rustc.
//
// rustc calls us with its standard linker command line. The wrapper's scoped
// callback transforms the already-emitted IR before we substitute the selected
// crate's object. Then we invoke the original linker (LYRA_REAL_LINKER).
//
// Environment variables:
//   LYRA_REAL_LINKER         absolute path to the real linker (e.g. link.exe)
//   LYRA_OBFUSCATE_CRATES    comma-separated list of crate names
//   LYRA_OBF_DIR             directory containing <crate>.obf.o artefacts
//   LYRA_LINK_CODEGEN        wrapper executable for the link-time callback
//   LYRA_LINK_STDOUT         callback output relayed by the wrapper after rustc
//   LYRA_LINK_CRATE          the current linked crate, which must be replaced
//   LYRA_DEBUG               if set, print what we're doing

use std::collections::HashMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

#[path = "../argument_codec.rs"]
mod argument_codec;

#[path = "../audit.rs"]
mod audit;

#[path = "../import_link_options.rs"]
mod import_link_options;

#[path = "../linker_response.rs"]
mod linker_response;
use linker_response::{decode_response_bytes, tokenize_response_file, write_response_file};

#[path = "../logging.rs"]
mod logging;

fn main() {
    logging::init();
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let debug = env::var("LYRA_DEBUG").is_ok();

    let real_linker = env::var("LYRA_REAL_LINKER").expect("lyra_linker: LYRA_REAL_LINKER not set");
    let codegen = env::var("LYRA_LINK_CODEGEN").expect("lyra_linker: missing codegen callback");
    let linked_crate = env::var("LYRA_LINK_CRATE").expect("lyra_linker: missing linked crate");
    let linked_extra = env::var("LYRA_LINK_EXTRA").unwrap_or_default();

    let crates: Vec<String> = env::var("LYRA_OBFUSCATE_CRATES")
        .map(|s| s.split(',').map(|s| s.trim().to_string()).collect())
        .unwrap_or_default();

    // Always write a log (regardless of LYRA_DEBUG) so we can diagnose
    // whether the shim actually matched anything and what was substituted.
    let log_path = env::var("LYRA_OBF_DIR")
        .ok()
        .map(|d| PathBuf::from(d).join("lyra_linker.log"));
    let mut log = log_path
        .as_ref()
        .and_then(|p| OpenOptions::new().create(true).append(true).open(p).ok());

    macro_rules! logln {
        ($($arg:tt)*) => {{
            let msg = format!($($arg)*);
            if debug { tracing::debug!(target: "lyra::linker", "{msg}"); }
            if let Some(ref mut f) = log { let _ = writeln!(f, "{msg}"); }
        }};
    }

    logln!("=== lyra_linker invoked ===");
    logln!("real_linker={real_linker}");
    logln!("crates={:?}", crates);

    // Rustc uses response files with target-specific quoting. Expand them before
    // validating linker options or substituting crate objects.
    let target = env::var("LYRA_TARGET").expect("lyra_linker: LYRA_TARGET not set");
    let msvc = target.contains("-windows-msvc");
    let expanded = expand_response_files(&raw_args, &mut log, debug, msvc);
    let import_mode = match import_link_options::import_mode_enabled(
        &env::var("LYRA_OBFUSCATE_FLAGS").unwrap_or_default(),
    ) {
        Ok(enabled) => enabled,
        Err(error) => {
            tracing::error!(target: "lyra::linker", "{error}");
            exit(1);
        }
    };
    if target.contains("windows")
        && import_mode
        && expanded
            .iter()
            .any(|arg| import_link_options::has_windows_delay_load(arg))
    {
        tracing::error!(
            target: "lyra::linker",
            "--import-obfuscate does not support windows delay-load configuration"
        );
        exit(1);
    }
    let output = fs::File::create(
        env::var("LYRA_LINK_STDOUT").expect("lyra_linker: missing codegen output path"),
    )
    .expect("lyra_linker: create codegen output");
    let stderr_path = env::var("LYRA_LINK_STDERR").ok();
    let mut codegen_cmd = Command::new(codegen);
    codegen_cmd.arg("__link-codegen").stdout(output);
    if let Some(ref err_path) = stderr_path {
        if let Ok(err_file) = fs::File::create(err_path) {
            codegen_cmd.stderr(err_file);
        }
    }
    let generated = codegen_cmd
        .status()
        .expect("lyra_linker: start codegen callback");
    if !generated.success() {
        // Relay callback diagnostics to rustc's captured linker stderr on failure.
        if let Some(ref err_path) = stderr_path {
            if let Ok(mut err_in) = fs::File::open(err_path) {
                let _ = std::io::copy(&mut err_in, &mut std::io::stderr().lock());
            }
        }
        exit(generated.code().unwrap_or(1));
    }
    if let Err(error) = audit::run(
        "link",
        std::iter::once(real_linker.as_str()).chain(expanded.iter().map(String::as_str)),
    ) {
        tracing::error!(target: "lyra::linker", error = %error, "original-input audit failed");
        exit(1);
    }
    // Build the per-crate obj map. Key the active linked crate by its exact
    // `{crate}{extra}` compilation-unit stem so parallel multi-target builds
    // (such as `lib` + `bin` or `lib` + `--test` sharing a crate name) never collide.
    let mut obj_map: HashMap<String, PathBuf> = HashMap::new();
    if let Ok(obf_dir) = env::var("LYRA_OBF_DIR") {
        let d = PathBuf::from(obf_dir);
        for c in &crates {
            let exact = if c == &linked_crate {
                d.join(format!("{linked_crate}{linked_extra}.obf.o"))
            } else {
                d.join(format!("{c}.obf.o"))
            };
            if exact.exists() {
                obj_map.insert(c.clone(), exact);
            } else if c == &linked_crate {
                let fallback = d.join(format!("{c}.obf.o"));
                if fallback.exists() {
                    obj_map.insert(c.clone(), fallback);
                }
            }
        }
    }
    logln!("obj_map={:?}", obj_map);

    logln!("expanded argv ({} tokens):", expanded.len());
    for (i, a) in expanded.iter().enumerate() {
        logln!("  [{i}] {a}");
    }

    let mut new_args: Vec<String> = Vec::with_capacity(expanded.len());
    let mut substituted: HashMap<String, bool> = HashMap::new();
    let mut total_replaced = 0usize;
    let mut total_dropped = 0usize;

    for arg in &expanded {
        if let Some(crate_name) = match_workspace_crate_object(arg, &crates) {
            if let Some(obf_path) = obj_map.get(&crate_name) {
                if !substituted.contains_key(&crate_name) {
                    new_args.push(obf_path.display().to_string());
                    substituted.insert(crate_name.clone(), true);
                    total_replaced += 1;
                    logln!(
                        "replace '{arg}' -> '{}' (crate={crate_name})",
                        obf_path.display()
                    );
                } else {
                    total_dropped += 1;
                    logln!("drop extra CGU '{arg}' (crate={crate_name})");
                }
                continue;
            } else {
                logln!(
                    "MATCHED '{arg}' as crate={crate_name} but no obj in map; leaving unchanged"
                );
            }
        }
        new_args.push(arg.clone());
    }

    logln!("summary: replaced {total_replaced} object(s), dropped {total_dropped} extra CGU(s)");
    if !substituted.contains_key(&linked_crate) {
        tracing::error!(
            target: "lyra::linker",
            crate_name = %linked_crate,
            "no object for linked crate was replaced"
        );
        exit(1);
    }

    tracing::info!(
        target: "lyra::linker",
        replaced = total_replaced,
        dropped_extra_cgus = total_dropped,
        "substituted crate object(s)"
    );

    let mut command = Command::new(&real_linker);
    if cfg!(windows) {
        // Native Windows has CreateProcess's ~32k command-line limit.
        let resp_name = format!(
            "lyra_linker_args-{linked_crate}{linked_extra}-{}.rsp",
            std::process::id()
        );
        let resp_file = env::var("LYRA_OBF_DIR")
            .map(|d| PathBuf::from(d).join(&resp_name))
            .unwrap_or_else(|_| std::env::temp_dir().join(&resp_name));
        if let Err(error) = write_response_file(&resp_file, &new_args, msvc) {
            tracing::error!(
                target: "lyra::linker",
                path = %resp_file.display(),
                error = %error,
                "failed to write response file"
            );
            exit(1);
        }
        logln!("wrote response file: {}", resp_file.display());
        let argument_path = response_file_path(&resp_file, msvc);
        logln!(
            "response filename passed to linker: {}",
            argument_path.display()
        );
        command.arg(format!("@{}", argument_path.display()));
    } else {
        // Driver wrappers must see their arguments. Hiding them in a response
        // file bypasses cargo-zigbuild's .def and other linker-flag adaptation.
        command.args(&new_args);
    }
    let status = command
        .status()
        .unwrap_or_else(|error| panic!("lyra_linker: exec '{real_linker}' failed: {error}"));

    logln!("real linker exit={:?}", status.code());
    exit(status.code().unwrap_or(1));
}

/// GNU response readers reject verbatim filenames. Simplify only when the
/// filesystem meaning is unchanged; MSVC paths and response contents stay intact.
fn response_file_path(path: &Path, msvc: bool) -> &Path {
    if msvc {
        path
    } else {
        dunce::simplified(path)
    }
}

/// GNU @files use whitespace separators, single/double quotes, and a backslash
/// escape for any following character. Unlike shell syntax, # is not a comment.
fn tokenize_gnu_response_file(body: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    let mut started = false;
    for ch in body.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
            started = true;
        } else if let Some(delimiter) = quote {
            if ch == delimiter {
                quote = None;
            } else {
                current.push(ch);
            }
        } else if matches!(ch, '\'' | '"') {
            quote = Some(ch);
            started = true;
        } else if ch.is_ascii_whitespace() || ch == '\u{b}' {
            if started {
                tokens.push(std::mem::take(&mut current));
                started = false;
            }
        } else {
            current.push(ch);
            started = true;
        }
    }
    if started {
        tokens.push(current);
    }
    tokens
}

/// Recursively expand target-quoted @files without changing ordinary arguments.
fn expand_response_files(
    args: &[String],
    log: &mut Option<std::fs::File>,
    debug: bool,
    msvc: bool,
) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    for a in args {
        if let Some(path) = a.strip_prefix('@') {
            let mut diag = |msg: &str| {
                if debug {
                    tracing::debug!(target: "lyra::linker", "{msg}");
                }
                if let Some(f) = log.as_mut() {
                    let _ = writeln!(f, "{msg}");
                }
            };
            diag(&format!("expanding response file '{path}'"));
            match fs::read(path) {
                Ok(bytes) => {
                    // rustc's response files on Windows may be written as
                    // UTF-16 LE with a BOM. Detect and decode.
                    let body = decode_response_bytes(&bytes);
                    diag(&format!(
                        "  read {} bytes, decoded to {} chars",
                        bytes.len(),
                        body.len()
                    ));
                    let tokens = if msvc {
                        tokenize_response_file(&body)
                    } else {
                        tokenize_gnu_response_file(&body)
                    };
                    diag(&format!("  tokenised into {} tokens", tokens.len()));
                    let expanded = expand_response_files(&tokens, log, debug, msvc);
                    out.extend(expanded);
                }
                Err(e) => {
                    diag(&format!(
                        "  WARNING: cannot read response file '{path}': {e}"
                    ));
                    out.push(a.clone());
                }
            }
        } else {
            out.push(a.clone());
        }
    }
    out
}

/// Determine whether `arg` looks like a codegen-unit object that belongs
/// to one of the listed crates.
///
/// rustc emits multiple `.rcgu.o` files per bin compile:
///   - the main CGU(s) from the crate's own source, named
///     `<crate>.<crate>.<cgu_hash>-cgu.N.rcgu.o` for bin crates or
///     `<crate>-<extra>.<crate>.<cgu_hash>-cgu.N.rcgu.o` for lib crates
///   - the allocator shim, named `<crate>.<random>.rcgu.o` with NO
///     `-cgu.N` segment. This shim defines `__rust_alloc`/`__rg_alloc`
///     and friends; it MUST NOT be dropped, or linking fails with
///     unresolved symbols.
///
/// We therefore require the filename to contain `-cgu.` before we
/// treat it as substitutable.
fn match_workspace_crate_object(arg: &str, crates: &[String]) -> Option<String> {
    let path = Path::new(arg);
    let filename = path.file_name().and_then(|n| n.to_str())?;

    if !filename.ends_with(".rcgu.o") && !filename.ends_with(".rcgu.obj") {
        return None;
    }

    // Only main-CGU objects have "-cgu." in their name. The allocator shim
    // (which must be preserved) does NOT.
    if !filename.contains("-cgu.") {
        return None;
    }

    for c in crates {
        let normalized = c.replace('-', "_");
        if filename.starts_with(&format!("{normalized}-"))
            || filename.starts_with(&format!("{normalized}."))
        {
            return Some(c.clone());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn gnu_response_filename_preserves_the_created_file() {
        let directory = env::temp_dir().join(format!(
            "lyra-response-path-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&directory).unwrap();
        let response = directory.join("quoted unicode-λ args.rsp");
        fs::write(&response, b"\"-fno-use-linker-plugin\"\n").unwrap();
        let canonical = response.canonicalize().unwrap();
        let argument = response_file_path(&canonical, false);
        assert!(!argument.to_string_lossy().starts_with(r"\\?\"));
        assert_eq!(fs::read(argument).unwrap(), fs::read(&canonical).unwrap());
        assert_eq!(response_file_path(&canonical, true), canonical);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn verbatim_only_response_names_do_not_alias_normal_names() {
        let directory = env::temp_dir().join(format!(
            "lyra-response-identity-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&directory).unwrap();
        let canonical = directory.canonicalize().unwrap();
        let normal = canonical.join("response");
        let verbatim = canonical.join("response.");
        fs::write(&normal, b"normal").unwrap();
        fs::write(&verbatim, b"verbatim").unwrap();
        let argument = response_file_path(&verbatim, false);
        assert_eq!(fs::read(argument).unwrap(), b"verbatim");
        assert_eq!(fs::read(&normal).unwrap(), b"normal");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn response_files_preserve_verbatim_paths_quotes_and_empty_arguments() {
        let directory = env::temp_dir().join(format!(
            "lyra-response-codec-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&directory).unwrap();
        let response = directory.join("quoted args.rsp");
        let args: Vec<String> = [
            r"\\?\D:\source with spaces\selected.obf.o",
            r"\\?\UNC\server\share\selected.obf.o",
            r"/LIBPATH:C:\SDK directory\",
            "/OUT:C:\\output directory\\program.exe",
            "quoted \"value\"",
            "unicode-λ.obj",
            "",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        write_response_file(&response, &args, true).unwrap();
        let bytes = fs::read(&response).unwrap();
        assert!(bytes.starts_with(&[0xff, 0xfe]));
        let decoded = decode_response_bytes(&bytes);
        assert_eq!(tokenize_response_file(&decoded), args);
        assert!(!decoded.contains("//?/"));
        write_response_file(&response, &args, false).unwrap();
        let decoded = fs::read_to_string(&response).unwrap();
        assert_eq!(tokenize_gnu_response_file(&decoded), args);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn windows_response_parser_handles_literal_backslashes_and_doubled_quotes() {
        assert_eq!(
            tokenize_response_file(r#"one "two three" "C:\SDK path\\" "a""b" "" "\\?\D:\x.obj""#),
            [
                "one",
                "two three",
                "C:\\SDK path\\",
                "a\"b",
                "",
                "\\\\?\\D:\\x.obj"
            ],
        );
    }

    #[test]
    fn windows_response_delay_load_is_visible_before_codegen() {
        let directory = env::temp_dir().join(format!(
            "lyra-import-response-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&directory).unwrap();
        let response = directory.join("link args.rsp");
        let body = "\"ordinary object.obj\" /DeLaYlOaD:provider.dll /OUT:program.exe";
        let bytes: Vec<_> = std::iter::once(0xfeffu16)
            .chain(body.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
        fs::write(&response, bytes).unwrap();
        let args = [format!("@{}", response.display())];
        let expanded = expand_response_files(&args, &mut None, false, true);
        assert_eq!(
            expanded,
            [
                "ordinary object.obj",
                "/DeLaYlOaD:provider.dll",
                "/OUT:program.exe"
            ]
        );
        assert!(expanded
            .iter()
            .any(|arg| import_link_options::has_windows_delay_load(arg)));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn gnu_response_files_preserve_escaped_paths_and_nested_arguments() {
        let directory = env::temp_dir().join(format!(
            "lyra-gnu-response-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&directory).unwrap();
        let inner = directory.join("nested arguments.rsp");
        let outer = directory.join("outer.rsp");
        fs::write(
            &inner,
            r#"-o C:\\output\ directory\\program.exe "" 'two words' "quoted\"value" #literal unicode-λ "C:\\trailing\\""#,
        )
        .unwrap();
        write_response_file(
            &outer,
            &[
                format!("@{}", inner.display()),
                "-fno-use-linker-plugin".into(),
            ],
            false,
        )
        .unwrap();
        let expanded =
            expand_response_files(&[format!("@{}", outer.display())], &mut None, false, false);
        assert_eq!(
            expanded,
            [
                "-o",
                r"C:\output directory\program.exe",
                "",
                "two words",
                "quoted\"value",
                "#literal",
                "unicode-λ",
                "C:\\trailing\\",
                "-fno-use-linker-plugin",
            ]
        );
        fs::remove_dir_all(directory).unwrap();
    }
}
