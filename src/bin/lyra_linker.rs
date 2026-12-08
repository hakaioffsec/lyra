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
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

#[path = "../audit.rs"]
mod audit;

#[path = "../import_link_options.rs"]
mod import_link_options;

fn main() {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let debug = env::var("LYRA_DEBUG").is_ok();

    let real_linker = env::var("LYRA_REAL_LINKER").expect("lyra_linker: LYRA_REAL_LINKER not set");
    let codegen = env::var("LYRA_LINK_CODEGEN").expect("lyra_linker: missing codegen callback");
    let linked_crate = env::var("LYRA_LINK_CRATE").expect("lyra_linker: missing linked crate");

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
            if debug { eprintln!("[lyra-linker] {msg}"); }
            if let Some(ref mut f) = log { let _ = writeln!(f, "{msg}"); }
        }};
    }

    logln!("=== lyra_linker invoked ===");
    logln!("real_linker={real_linker}");
    logln!("crates={:?}", crates);

    // MSVC link.exe (and LLVM lld-link) accept `@responsefile` to read
    // command-line arguments from a file, and rustc uses this routinely on
    // Windows because its full linker command is usually > 32kB.
    // We need to expand these so we can see (and potentially substitute)
    // the .rcgu.o paths inside.
    let expanded = expand_response_files(&raw_args, &mut log, debug);
    if env::var("LYRA_TARGET").is_ok_and(|target| target.contains("windows"))
        && import_link_options::import_mode_enabled(
            &env::var("LYRA_OBFUSCATE_FLAGS").unwrap_or_default(),
        )
        && expanded
            .iter()
            .any(|arg| import_link_options::has_windows_delay_load(arg))
    {
        eprintln!(
            "lyra_linker: --import-obfuscate does not support Windows delay-load configuration"
        );
        exit(1);
    }
    let output = fs::File::create(
        env::var("LYRA_LINK_STDOUT").expect("lyra_linker: missing codegen output path"),
    )
    .expect("lyra_linker: create codegen output");
    let generated = Command::new(codegen)
        .arg("__link-codegen")
        .stdout(output)
        .status()
        .expect("lyra_linker: start codegen callback");
    if !generated.success() {
        exit(generated.code().unwrap_or(1));
    }
    if let Err(error) = audit::run(
        "link",
        std::iter::once(real_linker.as_str()).chain(expanded.iter().map(String::as_str)),
    ) {
        eprintln!("[lyra-linker] original-input audit failed: {error}");
        exit(1);
    }
    // Build the per-crate obj map
    let mut obj_map: HashMap<String, PathBuf> = HashMap::new();
    if let Ok(obf_dir) = env::var("LYRA_OBF_DIR") {
        let d = PathBuf::from(obf_dir);
        for c in &crates {
            let p = d.join(format!("{c}.obf.o"));
            if p.exists() {
                obj_map.insert(c.clone(), p);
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
        eprintln!("[lyra-linker] no object for linked crate {linked_crate} was replaced");
        exit(1);
    }

    eprintln!(
        "[lyra-linker] replaced {total_replaced} crate object(s), dropped {total_dropped} extra CGU(s)"
    );

    let mut command = Command::new(&real_linker);
    if cfg!(windows) {
        // Native Windows has CreateProcess's ~32k command-line limit.
        let resp_file = env::var("LYRA_OBF_DIR")
            .map(|d| PathBuf::from(d).join("lyra_linker_args.rsp"))
            .unwrap_or_else(|_| std::env::temp_dir().join("lyra_linker_args.rsp"));
        let msvc = env::var("LYRA_TARGET")
            .expect("lyra_linker: LYRA_TARGET not set")
            .contains("-windows-msvc");
        if let Err(error) = write_response_file(&resp_file, &new_args, msvc) {
            eprintln!(
                "[lyra-linker] failed to write response file {}: {error}",
                resp_file.display()
            );
            exit(1);
        }
        logln!("wrote response file: {}", resp_file.display());
        command.arg(format!("@{}", resp_file.display()));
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

/// Recursively expand MSVC-style `@responsefile` arguments by reading each
/// response file and tokenising its contents. Non-`@` args are passed
/// through unchanged.
fn expand_response_files(
    args: &[String],
    log: &mut Option<std::fs::File>,
    debug: bool,
) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    for a in args {
        if let Some(path) = a.strip_prefix('@') {
            let mut diag = |msg: &str| {
                if debug {
                    eprintln!("[lyra-linker] {msg}");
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
                    let tokens = tokenize_response_file(&body);
                    diag(&format!("  tokenised into {} tokens", tokens.len()));
                    let expanded = expand_response_files(&tokens, log, debug);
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

/// Decode a linker response file's byte content. Many Windows tools
/// (including rustc) emit UTF-16 LE with a BOM; fall back to UTF-8
/// otherwise.
fn decode_response_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        // UTF-16 LE with BOM
        let body = &bytes[2..];
        let u16s: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        // UTF-16 BE with BOM
        let body = &bytes[2..];
        let u16s: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        // UTF-8 with BOM
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// Decode MSVC response quoting, including escaped quotes and trailing slashes.
fn tokenize_response_file(body: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut started = false;
    let mut chars = body.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if matches!(ch, ' ' | '\t' | '\r' | '\n') && !quoted {
            chars.next();
            if started {
                tokens.push(std::mem::take(&mut current));
                started = false;
            }
            continue;
        }
        started = true;
        let mut slashes = 0;
        while chars.peek() == Some(&'\\') {
            chars.next();
            slashes += 1;
        }
        if chars.peek() == Some(&'"') {
            chars.next();
            current.extend(std::iter::repeat_n('\\', slashes / 2));
            if slashes % 2 != 0 {
                current.push('"');
            } else if quoted && chars.peek() == Some(&'"') {
                chars.next();
                current.push('"');
            } else {
                quoted = !quoted;
            }
        } else if slashes != 0 {
            current.extend(std::iter::repeat_n('\\', slashes));
        } else if let Some(ch) = chars.next() {
            current.push(ch);
        }
    }
    if started {
        tokens.push(current);
    }
    tokens
}

/// Quote one Windows argument without changing filesystem path semantics.
fn quote_windows_argument(argument: &str) -> String {
    let mut quoted = String::with_capacity(argument.len() + 2);
    quoted.push('"');
    let mut slashes = 0;
    for ch in argument.chars() {
        if ch == '\\' {
            slashes += 1;
            continue;
        }
        quoted.extend(std::iter::repeat_n(
            '\\',
            if ch == '"' { slashes * 2 + 1 } else { slashes },
        ));
        quoted.push(ch);
        slashes = 0;
    }
    quoted.extend(std::iter::repeat_n('\\', slashes * 2));
    quoted.push('"');
    quoted
}

/// MSVC uses Windows quoting/UTF-16; GNU drivers use backslash-escaped UTF-8.
/// Never turn a verbatim \\?\ path into a //?/ linker option.
fn write_response_file(path: &Path, args: &[String], msvc: bool) -> std::io::Result<()> {
    let mut file = BufWriter::new(fs::File::create(path)?);
    if msvc {
        file.write_all(&[0xff, 0xfe])?;
    }
    for argument in args {
        if msvc {
            for word in quote_windows_argument(argument)
                .encode_utf16()
                .chain(std::iter::once(u16::from(b'\n')))
            {
                file.write_all(&word.to_le_bytes())?;
            }
        } else {
            write!(
                file,
                "\"{}\"\n",
                argument.replace('\\', "\\\\").replace('"', "\\\"")
            )?;
        }
    }
    file.flush()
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
        assert_eq!(shlex::split(&decoded).unwrap(), args);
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
        let expanded = expand_response_files(&args, &mut None, false);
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
}
