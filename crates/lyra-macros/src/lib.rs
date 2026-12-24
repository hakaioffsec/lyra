// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-dependency procedural attribute macros for per-function and
//! container-level (`impl` block and inline `mod { ... }`) obfuscation control
//! with the Lyra LLVM obfuscator.
//!
//! Typical usage:
//!
//! ```ignore
//! use lyra_macros as lyra;
//!
//! #[lyra::vm]
//! pub fn check_key(x: u64) -> bool {
//!     (x ^ 0x9e37_79b9_7f4a_7c15) == 0xdead_beef_cafe_babe
//! }
//!
//! #[lyra::vm]
//! impl Vault {
//!     pub fn verify(&self, x: u64) -> bool { x == self.0 }
//!
//!     #[lyra::no_obfuscate]
//!     pub fn hot_len(&self) -> usize { 64 }
//! }
//! ```

use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, Span, TokenStream, TokenTree};

const VALID_PRESETS: &[&str] = &[
    "balanced",
    "balanced-vm",
    "max-advanced",
    "max-nonlinear",
    "vm-hardened",
];

// Canonical per-function pass names accepted in Lyra v2 overrides (excluding
// top-level `import-obfuscate`).
const VALID_PASSES: &[&str] = &[
    "array-encode",
    "array-encode-indexed",
    "string-enc",
    "string-lazy",
    "string-stack",
    "virtualize",
    "vm-superinstructions",
    "vm-handler-diversify",
    "vm-handler-nonlinear",
    "vm-keyed-bytecode",
    "vm-opaque-dispatch",
    "vm-threaded-dispatch",
    "vm-skip-loops",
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
    "mba",
    "mba-advanced",
    "mba-nonlinear",
    "constant-blind",
    "constant-blind-fp",
    "constant-blind-icmp",
    "opaque-symbols",
];

/// Force/prioritize VM virtualization on this function (bypasses `--vm-skip-loops`
/// and permits small 1–3 instruction functions).
///
/// Supported arguments:
/// - `#[lyra::vm]` — additive opaque-dispatch VM stack
/// - `#[lyra::vm(hardened)]` — full `vm-hardened` preset
/// - `#[lyra::vm(balanced)]` — `balanced-vm` preset with loop-skipping disabled
/// - `#[lyra::vm(basic)]` — additive bare `--virtualize`
/// - Add `strict` (e.g. `#[lyra::vm(strict)]` or `#[lyra::vm(hardened, strict)]`)
///   to fail the Lyra build if virtualization is skipped due to unsupported IR.
#[proc_macro_attribute]
pub fn vm(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_vm_args(attr) {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

/// Permanently opt this function out of all Lyra obfuscation passes
/// (maps to LLVM function attribute `lyra.no_obfuscate`).
#[proc_macro_attribute]
pub fn no_obfuscate(attr: TokenStream, item: TokenStream) -> TokenStream {
    if let Some(first) = attr.into_iter().next() {
        return compile_error_at(
            first.span(),
            "`#[lyra::no_obfuscate]` does not accept arguments",
        );
    }
    inject_marker(item, "no_obfuscate")
}

/// Apply an explicit per-function preset and/or pass list matching Lyra v2
/// profile overrides.
///
/// Examples:
/// - `#[lyra::obfuscate(preset = "vm-hardened")]`
/// - `#[lyra::obfuscate(passes = ["control-flow-flatten", "mba-nonlinear"])]`
/// - `#[lyra::obfuscate(preset = "balanced", passes = ["mba-nonlinear"], strict)]`
#[proc_macro_attribute]
pub fn obfuscate(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_obfuscate_args(attr) {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

/// Apply control-flow flattening (default: keyed distributed).
///
/// Optional mode: `basic`, `keyed`, `distributed`, plus optional `strict`.
#[proc_macro_attribute]
pub fn flatten(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_mode_args(
        attr,
        "flatten",
        &[
            ("basic", "pass=control-flow-flatten"),
            ("keyed", "pass=control-flow-flatten,pass=flatten-keyed"),
            (
                "distributed",
                "pass=control-flow-flatten,pass=flatten-keyed,pass=flatten-distributed",
            ),
        ],
        "pass=control-flow-flatten,pass=flatten-keyed,pass=flatten-distributed",
    ) {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

/// Apply Mixed Boolean-Arithmetic substitution (default: `advanced`).
///
/// Optional mode: `legacy`, `advanced`, `nonlinear`, plus optional `strict`.
#[proc_macro_attribute]
pub fn mba(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_mode_args(
        attr,
        "mba",
        &[
            ("legacy", "pass=mba"),
            ("advanced", "pass=mba-advanced"),
            ("nonlinear", "pass=mba-nonlinear"),
        ],
        "pass=mba-advanced",
    ) {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

/// Apply nonlinear polynomial Mixed Boolean-Arithmetic substitution.
///
/// Optional argument: `strict`.
#[proc_macro_attribute]
pub fn mba_nonlinear(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_strict_only_args(attr, "mba_nonlinear", "pass=mba-nonlinear") {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

/// Apply constant blinding (default: integer + IEEE-754 FP + RSA-512 icmp).
///
/// Optional modifiers: `int`, `fp`, `icmp`, `strict`.
#[proc_macro_attribute]
pub fn constant_blind(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_constant_blind_args(attr) {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

/// Apply opaque predicate branch guards (default: parameter-coupled).
///
/// Optional mode: `basic`, `coupled`, plus optional `strict`.
#[proc_macro_attribute]
pub fn opaque_predicates(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_mode_args(
        attr,
        "opaque_predicates",
        &[
            ("basic", "pass=opaque-predicates"),
            (
                "coupled",
                "pass=opaque-predicates,pass=opaque-predicates-coupled",
            ),
        ],
        "pass=opaque-predicates,pass=opaque-predicates-coupled",
    ) {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

/// Outline an eligible acyclic basic block into a local helper function.
#[proc_macro_attribute]
pub fn block_outline(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_strict_only_args(attr, "block_outline", "pass=block-outline") {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

/// Duplicate eligible multi-predecessor merge blocks with diversification.
#[proc_macro_attribute]
pub fn block_duplicate(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_strict_only_args(attr, "block_duplicate", "pass=block-duplicate") {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

/// Rewrite eligible branches and switches through block-address tables.
#[proc_macro_attribute]
pub fn indirect_branch(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_strict_only_args(attr, "indirect_branch", "pass=indirect-branch") {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

/// Route eligible local direct calls through encoded function pointers.
#[proc_macro_attribute]
pub fn indirect_call(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_strict_only_args(attr, "indirect_call", "pass=indirect-call") {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

/// Shuffle non-entry basic blocks and optionally intra-block pure DAGs (default: `layout`).
///
/// Optional mode: `basic`, `layout`, plus optional `strict`.
#[proc_macro_attribute]
pub fn shuffle_blocks(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_mode_args(
        attr,
        "shuffle_blocks",
        &[
            ("basic", "pass=shuffle-blocks"),
            ("layout", "pass=shuffle-blocks,pass=shuffle-layout"),
        ],
        "pass=shuffle-blocks,pass=shuffle-layout",
    ) {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

/// Rename internal/private symbols and Lyra block labels to neutral seeded identifiers.
#[proc_macro_attribute]
pub fn opaque_symbols(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_strict_only_args(attr, "opaque_symbols", "pass=opaque-symbols") {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

/// Apply stack-ephemeral string encryption with zero-on-exit wiping (`--string-enc --string-stack`).
///
/// Optional argument: `strict`.
#[proc_macro_attribute]
pub fn string_stack(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_strict_only_args(attr, "string_stack", "pass=string-enc,pass=string-stack") {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

/// Apply read-only local integer array encoding (default: `indexed`).
///
/// Optional mode: `basic`, `indexed`, plus optional `strict`.
#[proc_macro_attribute]
pub fn array_encode(attr: TokenStream, item: TokenStream) -> TokenStream {
    match parse_mode_args(
        attr,
        "array_encode",
        &[
            ("basic", "pass=array-encode"),
            ("indexed", "pass=array-encode,pass=array-encode-indexed"),
        ],
        "pass=array-encode,pass=array-encode-indexed",
    ) {
        Ok(payload) => inject_marker(item, &payload),
        Err((span, msg)) => compile_error_at(span, &msg),
    }
}

// ============================================================================
// Argument parsing
// ============================================================================

type ParseErr = (Span, String);

fn split_comma_args(stream: TokenStream) -> Result<Vec<Vec<TokenTree>>, ParseErr> {
    let mut parts = Vec::new();
    let mut current = Vec::new();
    for tt in stream {
        match &tt {
            TokenTree::Punct(p) if p.as_char() == ',' => {
                if current.is_empty() {
                    return Err((tt.span(), "unexpected empty argument before `,`".into()));
                }
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(tt),
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }
    Ok(parts)
}

fn parse_single_ident(tokens: &[TokenTree]) -> Result<Ident, ParseErr> {
    match tokens {
        [TokenTree::Ident(id)] => Ok(id.clone()),
        [first, ..] => Err((
            first.span(),
            format!("expected an identifier, found `{first}`"),
        )),
        [] => Err((Span::call_site(), "expected an identifier".into())),
    }
}

fn parse_vm_args(attr: TokenStream) -> Result<String, ParseErr> {
    let mut mode: Option<&'static str> = None;
    let mut strict = false;
    for part in split_comma_args(attr)? {
        let id = parse_single_ident(&part)?;
        let name = id.to_string();
        match name.as_str() {
            "hardened" | "balanced" | "basic" => {
                if mode.is_some() {
                    return Err((
                        id.span(),
                        "duplicate VM mode in `#[lyra::vm(...)]`; specify at most one of `hardened`, `balanced`, or `basic`".into(),
                    ));
                }
                mode = Some(match name.as_str() {
                    "hardened" => "vm=hardened",
                    "balanced" => "vm=balanced",
                    _ => "vm=basic",
                });
            }
            "strict" => {
                if strict {
                    return Err((id.span(), "duplicate `strict` in `#[lyra::vm(...)]`".into()));
                }
                strict = true;
            }
            other => {
                return Err((
                    id.span(),
                    format!(
                        "unknown `#[lyra::vm]` option `{other}`; expected `hardened`, `balanced`, `basic`, or `strict`"
                    ),
                ));
            }
        }
    }
    let mut out = String::from(mode.unwrap_or("vm"));
    if strict {
        out.push_str(",strict");
    }
    Ok(out)
}

fn parse_mode_args(
    attr: TokenStream,
    macro_name: &str,
    modes: &[(&str, &str)],
    default_payload: &str,
) -> Result<String, ParseErr> {
    let mut chosen: Option<&str> = None;
    let mut strict = false;
    for part in split_comma_args(attr)? {
        let id = parse_single_ident(&part)?;
        let name = id.to_string();
        if name == "strict" {
            if strict {
                return Err((
                    id.span(),
                    format!("duplicate `strict` in `#[lyra::{macro_name}(...)]`"),
                ));
            }
            strict = true;
            continue;
        }
        if let Some((_, payload)) = modes.iter().find(|(m, _)| *m == name.as_str()) {
            if chosen.is_some() {
                return Err((
                    id.span(),
                    format!("duplicate mode in `#[lyra::{macro_name}(...)]`"),
                ));
            }
            chosen = Some(payload);
        } else {
            let expected: Vec<&str> = modes
                .iter()
                .map(|(m, _)| *m)
                .chain(std::iter::once("strict"))
                .collect();
            return Err((
                id.span(),
                format!(
                    "unknown `#[lyra::{macro_name}]` option `{name}`; expected one of: {}",
                    expected.join(", ")
                ),
            ));
        }
    }
    let mut out = String::from(chosen.unwrap_or(default_payload));
    if strict {
        out.push_str(",strict");
    }
    Ok(out)
}

fn parse_strict_only_args(
    attr: TokenStream,
    macro_name: &str,
    base_payload: &str,
) -> Result<String, ParseErr> {
    let mut strict = false;
    for part in split_comma_args(attr)? {
        let id = parse_single_ident(&part)?;
        if id.to_string() != "strict" {
            return Err((
                id.span(),
                format!("unknown `#[lyra::{macro_name}]` option `{id}`; only `strict` is accepted"),
            ));
        }
        if strict {
            return Err((
                id.span(),
                format!("duplicate `strict` in `#[lyra::{macro_name}(...)]`"),
            ));
        }
        strict = true;
    }
    let mut out = String::from(base_payload);
    if strict {
        out.push_str(",strict");
    }
    Ok(out)
}

fn parse_constant_blind_args(attr: TokenStream) -> Result<String, ParseErr> {
    let mut explicit_int = false;
    let mut explicit_fp = false;
    let mut explicit_icmp = false;
    let mut strict = false;
    for part in split_comma_args(attr)? {
        let id = parse_single_ident(&part)?;
        match id.to_string().as_str() {
            "int" => {
                if explicit_int {
                    return Err((
                        id.span(),
                        "duplicate `int` in `#[lyra::constant_blind]`".into(),
                    ));
                }
                explicit_int = true;
            }
            "fp" => {
                if explicit_fp {
                    return Err((
                        id.span(),
                        "duplicate `fp` in `#[lyra::constant_blind]`".into(),
                    ));
                }
                explicit_fp = true;
            }
            "icmp" => {
                if explicit_icmp {
                    return Err((
                        id.span(),
                        "duplicate `icmp` in `#[lyra::constant_blind]`".into(),
                    ));
                }
                explicit_icmp = true;
            }
            "strict" => {
                if strict {
                    return Err((
                        id.span(),
                        "duplicate `strict` in `#[lyra::constant_blind]`".into(),
                    ));
                }
                strict = true;
            }
            other => {
                return Err((
                    id.span(),
                    format!(
                        "unknown `#[lyra::constant_blind]` option `{other}`; expected `int`, `fp`, `icmp`, or `strict`"
                    ),
                ));
            }
        }
    }
    let mut directives = vec!["pass=constant-blind"];
    if !explicit_int && !explicit_fp && !explicit_icmp {
        directives.push("pass=constant-blind-fp");
        directives.push("pass=constant-blind-icmp");
    } else {
        if explicit_fp {
            directives.push("pass=constant-blind-fp");
        }
        if explicit_icmp {
            directives.push("pass=constant-blind-icmp");
        }
    }
    if strict {
        directives.push("strict");
    }
    Ok(directives.join(","))
}

fn parse_string_literal(tt: &TokenTree) -> Result<String, ParseErr> {
    let TokenTree::Literal(lit) = tt else {
        return Err((tt.span(), format!("expected string literal, found `{tt}`")));
    };
    parse_rust_string_literal(&lit.to_string()).map_err(|msg| (lit.span(), msg))
}

fn parse_rust_string_literal(raw: &str) -> Result<String, String> {
    if !raw.starts_with('"') || !raw.ends_with('"') || raw.len() < 2 {
        return Err(format!(
            "expected double-quoted string literal, found `{raw}`"
        ));
    }
    let inner = &raw[1..raw.len() - 1];
    if inner.contains('\\') {
        return Err("escape sequences are not allowed in Lyra preset/pass names".into());
    }
    Ok(inner.to_owned())
}

fn parse_obfuscate_args(attr: TokenStream) -> Result<String, ParseErr> {
    let parts = split_comma_args(attr)?;
    if parts.is_empty() {
        return Err((
            Span::call_site(),
            "`#[lyra::obfuscate(...)]` requires at least `preset = \"...\"` or `passes = [...]`"
                .into(),
        ));
    }
    let mut preset: Option<String> = None;
    let mut passes: Vec<String> = Vec::new();
    let mut saw_passes = false;
    let mut vm_max_functions: Option<usize> = None;
    let mut strict = false;

    for part in parts {
        if part.len() == 1 {
            let id = parse_single_ident(&part)?;
            if id.to_string() == "strict" {
                if strict {
                    return Err((
                        id.span(),
                        "duplicate `strict` in `#[lyra::obfuscate(...)]`".into(),
                    ));
                }
                strict = true;
                continue;
            }
            return Err((
                id.span(),
                format!(
                    "expected `preset = \"...\"`, `passes = [...]`, `vm_max_functions = N`, or `strict`, found `{id}`"
                ),
            ));
        }
        if part.len() != 3 {
            return Err((
                part[0].span(),
                "expected `key = value` or `strict` in `#[lyra::obfuscate(...)]`".into(),
            ));
        }
        let TokenTree::Ident(key) = &part[0] else {
            return Err((part[0].span(), "expected option name".into()));
        };
        let is_eq = matches!(&part[1], TokenTree::Punct(p) if p.as_char() == '=');
        if !is_eq {
            return Err((part[1].span(), "expected `=` after option name".into()));
        }
        match key.to_string().as_str() {
            "preset" => {
                if preset.is_some() {
                    return Err((key.span(), "duplicate `preset` option".into()));
                }
                let value = parse_string_literal(&part[2])?;
                if !VALID_PRESETS.contains(&value.as_str()) {
                    return Err((
                        part[2].span(),
                        format!(
                            "unknown Lyra preset `{value}`; expected one of: {}",
                            VALID_PRESETS.join(", ")
                        ),
                    ));
                }
                preset = Some(value);
            }
            "passes" => {
                if saw_passes {
                    return Err((key.span(), "duplicate `passes` option".into()));
                }
                saw_passes = true;
                let TokenTree::Group(group) = &part[2] else {
                    return Err((
                        part[2].span(),
                        "`passes` must be a bracketed list like `passes = [\"mba-nonlinear\"]`"
                            .into(),
                    ));
                };
                if group.delimiter() != Delimiter::Bracket {
                    return Err((group.span(), "`passes` must use `[...]` brackets".into()));
                }
                for item in split_comma_args(group.stream())? {
                    if item.len() != 1 {
                        return Err((
                            item[0].span(),
                            "each element in `passes = [...]` must be a string literal".into(),
                        ));
                    }
                    let pass = parse_string_literal(&item[0])?;
                    if pass == "import-obfuscate" {
                        return Err((
                            item[0].span(),
                            "`import-obfuscate` must be configured at the CLI/profile top level, not per function".into(),
                        ));
                    }
                    if !VALID_PASSES.contains(&pass.as_str()) {
                        return Err((item[0].span(), format!("unknown Lyra pass `{pass}`")));
                    }
                    if passes.contains(&pass) {
                        return Err((
                            item[0].span(),
                            format!("duplicate pass `{pass}` in `passes = [...]`"),
                        ));
                    }
                    passes.push(pass);
                }
            }
            "vm_max_functions" => {
                if vm_max_functions.is_some() {
                    return Err((key.span(), "duplicate `vm_max_functions` option".into()));
                }
                let TokenTree::Literal(lit) = &part[2] else {
                    return Err((
                        part[2].span(),
                        "`vm_max_functions` must be an integer between 1 and 16".into(),
                    ));
                };
                let parsed: usize = lit.to_string().parse().map_err(|_| {
                    (
                        lit.span(),
                        "`vm_max_functions` must be an integer between 1 and 16".into(),
                    )
                })?;
                if !(1..=16).contains(&parsed) {
                    return Err((
                        lit.span(),
                        "`vm_max_functions` must be between 1 and 16".into(),
                    ));
                }
                vm_max_functions = Some(parsed);
            }
            other => {
                return Err((
                    key.span(),
                    format!(
                        "unknown `#[lyra::obfuscate]` option `{other}`; expected `preset`, `passes`, `vm_max_functions`, or `strict`"
                    ),
                ));
            }
        }
    }

    if preset.is_none() && passes.is_empty() {
        return Err((
            Span::call_site(),
            "`#[lyra::obfuscate(...)]` requires a `preset` or at least one entry in `passes`"
                .into(),
        ));
    }

    let mut directives = Vec::new();
    if let Some(p) = preset {
        directives.push(format!("preset={p}"));
    }
    for pass in passes {
        directives.push(format!("pass={pass}"));
    }
    if let Some(max_fns) = vm_max_functions {
        directives.push(format!("vm_max_functions={max_fns}"));
    }
    if strict {
        directives.push("strict".to_owned());
    }
    let payload = directives.join(",");
    if payload.len() > 1024 || payload.contains("*/") {
        return Err((
            Span::call_site(),
            "Lyra annotation payload exceeds 1024-byte limit or contains invalid tokens".into(),
        ));
    }
    Ok(payload)
}

const LYRA_OBF_ATTR_NAMES: &[&str] = &[
    "vm",
    "obfuscate",
    "flatten",
    "mba",
    "mba_nonlinear",
    "constant_blind",
    "opaque_predicates",
    "block_outline",
    "block_duplicate",
    "indirect_branch",
    "indirect_call",
    "shuffle_blocks",
    "opaque_symbols",
    "string_stack",
    "array_encode",
];

// ============================================================================
// Item inspection and zero-overhead marker injection
// ============================================================================

fn inject_marker(item: TokenStream, payload: &str) -> TokenStream {
    let tokens: Vec<TokenTree> = item.into_iter().collect();
    if tokens.is_empty() {
        return compile_error_at(
            Span::call_site(),
            "lyra attributes can only be applied to function definitions, `impl` blocks, or inline `mod { ... }` blocks",
        );
    }

    let after_outer_attrs = scan_outer_attrs_end(&tokens);
    if is_impl_item(&tokens, after_outer_attrs) {
        return inject_impl_marker(&tokens, after_outer_attrs, payload, false).0;
    }
    if is_mod_item(&tokens, after_outer_attrs) {
        return inject_mod_marker(&tokens, after_outer_attrs, payload, false).0;
    }
    inject_fn_marker(&tokens, after_outer_attrs, payload)
}

fn scan_outer_attrs_end(tokens: &[TokenTree]) -> usize {
    let mut idx = 0;
    while idx + 1 < tokens.len() {
        let is_hash = matches!(&tokens[idx], TokenTree::Punct(p) if p.as_char() == '#');
        if !is_hash {
            break;
        }
        let TokenTree::Group(bracket) = &tokens[idx + 1] else {
            break;
        };
        if bracket.delimiter() != Delimiter::Bracket {
            break;
        }
        idx += 2;
    }
    idx
}

fn is_impl_item(tokens: &[TokenTree], start: usize) -> bool {
    let mut scan = start;
    while scan < tokens.len() {
        match &tokens[scan] {
            TokenTree::Ident(id) => match id.to_string().as_str() {
                "default" | "unsafe" => scan += 1,
                "impl" => return true,
                _ => return false,
            },
            _ => return false,
        }
    }
    false
}

fn is_mod_item(tokens: &[TokenTree], start: usize) -> bool {
    let mut scan = start;
    while scan < tokens.len() {
        match &tokens[scan] {
            TokenTree::Ident(id) => match id.to_string().as_str() {
                "pub" => {
                    scan += 1;
                    if matches!(
                        tokens.get(scan),
                        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                    ) {
                        scan += 1;
                    }
                }
                "unsafe" => scan += 1,
                "mod" => return true,
                _ => return false,
            },
            _ => return false,
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MethodLyraAttr {
    None,
    NoObfuscate,
    Obfuscate,
}

fn classify_lyra_attr_bracket(bracket: &Group) -> MethodLyraAttr {
    let inner: Vec<TokenTree> = bracket.stream().into_iter().collect();
    let mut segs: Vec<String> = Vec::new();
    let mut i = 0;
    // Skip optional leading `::`
    if i + 1 < inner.len()
        && matches!(&inner[i], TokenTree::Punct(p) if p.as_char() == ':')
        && matches!(&inner[i + 1], TokenTree::Punct(p) if p.as_char() == ':')
    {
        i += 2;
    }
    while i < inner.len() {
        match &inner[i] {
            TokenTree::Ident(id) => {
                segs.push(id.to_string());
                i += 1;
                if i + 1 < inner.len()
                    && matches!(&inner[i], TokenTree::Punct(p) if p.as_char() == ':')
                    && matches!(&inner[i + 1], TokenTree::Punct(p) if p.as_char() == ':')
                {
                    i += 2;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    let Some(last) = segs.last().map(String::as_str) else {
        return MethodLyraAttr::None;
    };
    if last == "no_obfuscate" {
        return MethodLyraAttr::NoObfuscate;
    }
    if LYRA_OBF_ATTR_NAMES.contains(&last) {
        if segs.len() == 1 || matches!(segs[segs.len() - 2].as_str(), "lyra" | "lyra_macros") {
            return MethodLyraAttr::Obfuscate;
        }
    }
    MethodLyraAttr::None
}

fn method_has_conflicting_lyra_attr(
    item_tokens: &[TokenTree],
    after_outer_attrs: usize,
    payload: &str,
) -> bool {
    let want_no_obf = payload == "no_obfuscate";
    let mut idx = 0;
    while idx + 1 < after_outer_attrs {
        if let TokenTree::Group(bracket) = &item_tokens[idx + 1] {
            match classify_lyra_attr_bracket(bracket) {
                MethodLyraAttr::NoObfuscate if !want_no_obf => return true,
                MethodLyraAttr::Obfuscate if want_no_obf => return true,
                _ => {}
            }
        }
        idx += 2;
    }
    false
}

enum ImplSubItemKind {
    Fn,
    NonFn,
}

fn classify_impl_subitem(tokens: &[TokenTree], start: usize) -> ImplSubItemKind {
    let mut scan = start;
    while scan < tokens.len() {
        match &tokens[scan] {
            TokenTree::Ident(id) => match id.to_string().as_str() {
                "pub" => {
                    scan += 1;
                    if matches!(
                        tokens.get(scan),
                        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                    ) {
                        scan += 1;
                    }
                }
                "default" | "unsafe" => {
                    scan += 1;
                }
                "extern" => {
                    scan += 1;
                    if matches!(tokens.get(scan), Some(TokenTree::Literal(_))) {
                        scan += 1;
                    }
                }
                "const" => {
                    // Distinguish `const fn` (method) from `const X: T = ...;` (assoc const).
                    let next = scan + 1;
                    if matches!(
                        tokens.get(next),
                        Some(TokenTree::Ident(nid))
                            if matches!(nid.to_string().as_str(), "fn" | "unsafe" | "extern")
                    ) {
                        scan += 1;
                    } else {
                        return ImplSubItemKind::NonFn;
                    }
                }
                "async" => {
                    scan += 1;
                }
                "fn" => return ImplSubItemKind::Fn,
                _ => return ImplSubItemKind::NonFn,
            },
            _ => return ImplSubItemKind::NonFn,
        }
    }
    ImplSubItemKind::NonFn
}

fn split_impl_items(
    tokens: &[TokenTree],
) -> Result<Vec<(usize, usize, ImplSubItemKind)>, ParseErr> {
    let mut items = Vec::new();
    let mut pos = 0;
    while pos < tokens.len() {
        let start = pos;
        let attr_rel = scan_outer_attrs_end(&tokens[pos..]);
        let item_kw_pos = pos + attr_rel;
        if item_kw_pos >= tokens.len() {
            return Err((
                tokens[start].span(),
                "dangling outer attribute inside `impl` block".into(),
            ));
        }
        let kind = classify_impl_subitem(tokens, item_kw_pos);
        let end = match kind {
            ImplSubItemKind::Fn => {
                // Scan past parameter list `(...)` at angle-bracket depth 0, then stop
                // at the method body `{ ... }` (or `;` if bodyless).
                let mut cur = item_kw_pos;
                let mut angle_depth: usize = 0;
                let mut saw_params = false;
                let mut prev_arrow_lead = false;
                let mut found_end = None;
                while cur < tokens.len() {
                    match &tokens[cur] {
                        TokenTree::Punct(p) => {
                            let ch = p.as_char();
                            if ch == '<' {
                                angle_depth += 1;
                                prev_arrow_lead = false;
                            } else if ch == '>' {
                                if !prev_arrow_lead && angle_depth > 0 {
                                    angle_depth -= 1;
                                }
                                prev_arrow_lead = false;
                            } else if ch == ';' && angle_depth == 0 {
                                found_end = Some(cur + 1);
                                break;
                            } else {
                                prev_arrow_lead =
                                    (ch == '-' || ch == '=') && p.spacing() == Spacing::Joint;
                            }
                        }
                        TokenTree::Group(g) if angle_depth == 0 => {
                            prev_arrow_lead = false;
                            if !saw_params && g.delimiter() == Delimiter::Parenthesis {
                                saw_params = true;
                            } else if saw_params && g.delimiter() == Delimiter::Brace {
                                found_end = Some(cur + 1);
                                break;
                            }
                        }
                        _ => {
                            prev_arrow_lead = false;
                        }
                    }
                    cur += 1;
                }
                match found_end {
                    Some(e) => e,
                    None => {
                        return Err((
                            tokens[item_kw_pos].span(),
                            "unterminated method inside `impl` block".into(),
                        ));
                    }
                }
            }
            ImplSubItemKind::NonFn => {
                // Associated `type`, associated `const`, or macro invocation.
                let mut cur = item_kw_pos;
                let mut saw_bang = false;
                let mut found_end = None;
                while cur < tokens.len() {
                    match &tokens[cur] {
                        TokenTree::Punct(p) if p.as_char() == ';' => {
                            found_end = Some(cur + 1);
                            break;
                        }
                        TokenTree::Punct(p) if p.as_char() == '!' => {
                            saw_bang = true;
                        }
                        TokenTree::Group(g) if saw_bang && g.delimiter() == Delimiter::Brace => {
                            found_end = Some(cur + 1);
                            break;
                        }
                        _ => {
                            saw_bang = false;
                        }
                    }
                    cur += 1;
                }
                match found_end {
                    Some(e) => e,
                    None => {
                        return Err((
                            tokens[item_kw_pos].span(),
                            "unterminated item inside `impl` block".into(),
                        ));
                    }
                }
            }
        };
        items.push((start, end, kind));
        pos = end;
    }
    Ok(items)
}

fn inject_impl_marker(
    tokens: &[TokenTree],
    after_outer_attrs: usize,
    payload: &str,
    allow_empty: bool,
) -> (TokenStream, usize) {
    // Reject `#[inline...]` on an `impl` block itself.
    let mut attr_idx = 0;
    while attr_idx + 1 < after_outer_attrs {
        if let TokenTree::Group(bracket) = &tokens[attr_idx + 1] {
            if let Err((span, msg)) = inspect_inline_attr(bracket) {
                return (compile_error_at(span, &msg), 0);
            }
        }
        attr_idx += 2;
    }

    let last_idx = tokens.len() - 1;
    let TokenTree::Group(body_group) = &tokens[last_idx] else {
        return (
            compile_error_at(
                tokens[last_idx].span(),
                "lyra attributes require an `impl` block with a `{ ... }` body",
            ),
            0,
        );
    };
    if body_group.delimiter() != Delimiter::Brace {
        return (
            compile_error_at(
                body_group.span(),
                "lyra attributes require an `impl` block with a `{ ... }` body",
            ),
            0,
        );
    }

    let body_tokens: Vec<TokenTree> = body_group.stream().into_iter().collect();
    let mut inner_end = 0;
    while inner_end + 2 < body_tokens.len() {
        let is_hash = matches!(&body_tokens[inner_end], TokenTree::Punct(p) if p.as_char() == '#');
        let is_bang =
            matches!(&body_tokens[inner_end + 1], TokenTree::Punct(p) if p.as_char() == '!');
        let is_bracket = matches!(
            &body_tokens[inner_end + 2],
            TokenTree::Group(g) if g.delimiter() == Delimiter::Bracket
        );
        if is_hash && is_bang && is_bracket {
            inner_end += 3;
        } else {
            break;
        }
    }

    let sub_items = match split_impl_items(&body_tokens[inner_end..]) {
        Ok(items) => items,
        Err((span, msg)) => return (compile_error_at(span, &msg), 0),
    };

    let mut fn_count = 0usize;
    let mut new_body = TokenStream::new();
    new_body.extend(body_tokens[..inner_end].iter().cloned());
    let rest = &body_tokens[inner_end..];
    for (start, end, kind) in sub_items {
        let slice = &rest[start..end];
        match kind {
            ImplSubItemKind::NonFn => {
                new_body.extend(slice.iter().cloned());
            }
            ImplSubItemKind::Fn => {
                fn_count += 1;
                let fn_attrs_end = scan_outer_attrs_end(slice);
                if method_has_conflicting_lyra_attr(slice, fn_attrs_end, payload) {
                    new_body.extend(slice.iter().cloned());
                } else {
                    new_body.extend(inject_fn_marker(slice, fn_attrs_end, payload));
                }
            }
        }
    }

    if fn_count == 0 && !allow_empty {
        return (
            compile_error_at(
                body_group.span(),
                "lyra attributes on `impl` blocks require at least one method definition",
            ),
            0,
        );
    }

    let mut rebuilt_body = Group::new(Delimiter::Brace, new_body);
    rebuilt_body.set_span(body_group.span());

    let mut output = TokenStream::new();
    output.extend(tokens[..last_idx].iter().cloned());
    output.extend(std::iter::once(TokenTree::Group(rebuilt_body)));
    (output, fn_count)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModSubItemKind {
    Fn,
    Impl,
    Mod,
    StructOrUnion,
    BracedNonFn,
    SemicolonItem,
    MacroCall,
}

fn classify_mod_subitem(tokens: &[TokenTree], start: usize) -> ModSubItemKind {
    let mut scan = start;
    while scan < tokens.len() {
        match &tokens[scan] {
            TokenTree::Ident(id) => match id.to_string().as_str() {
                "pub" => {
                    scan += 1;
                    if matches!(
                        tokens.get(scan),
                        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                    ) {
                        scan += 1;
                    }
                }
                "default" | "unsafe" | "auto" => {
                    scan += 1;
                }
                "extern" => {
                    scan += 1;
                    if matches!(
                        tokens.get(scan),
                        Some(TokenTree::Ident(nid)) if nid.to_string() == "crate"
                    ) {
                        return ModSubItemKind::SemicolonItem;
                    }
                    if matches!(tokens.get(scan), Some(TokenTree::Literal(_))) {
                        scan += 1;
                    }
                    if matches!(
                        tokens.get(scan),
                        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace
                    ) {
                        return ModSubItemKind::BracedNonFn;
                    }
                }
                "const" => {
                    let next = scan + 1;
                    if matches!(
                        tokens.get(next),
                        Some(TokenTree::Ident(nid))
                            if matches!(nid.to_string().as_str(), "fn" | "unsafe" | "extern")
                    ) {
                        scan += 1;
                    } else {
                        return ModSubItemKind::SemicolonItem;
                    }
                }
                "async" => {
                    scan += 1;
                }
                "fn" => return ModSubItemKind::Fn,
                "impl" => return ModSubItemKind::Impl,
                "mod" => return ModSubItemKind::Mod,
                "struct" | "union" => return ModSubItemKind::StructOrUnion,
                "enum" | "trait" => return ModSubItemKind::BracedNonFn,
                "use" | "type" | "static" => return ModSubItemKind::SemicolonItem,
                _ => return ModSubItemKind::MacroCall,
            },
            _ => return ModSubItemKind::MacroCall,
        }
    }
    ModSubItemKind::MacroCall
}

fn split_mod_items(tokens: &[TokenTree]) -> Result<Vec<(usize, usize, ModSubItemKind)>, ParseErr> {
    let mut items = Vec::new();
    let mut pos = 0;
    while pos < tokens.len() {
        let start = pos;
        let attr_rel = scan_outer_attrs_end(&tokens[pos..]);
        let item_kw_pos = pos + attr_rel;
        if item_kw_pos >= tokens.len() {
            return Err((
                tokens[start].span(),
                "dangling outer attribute inside inline `mod` block".into(),
            ));
        }
        let kind = classify_mod_subitem(tokens, item_kw_pos);
        let end = match kind {
            ModSubItemKind::Fn => {
                let mut cur = item_kw_pos;
                let mut angle_depth: usize = 0;
                let mut saw_params = false;
                let mut prev_arrow_lead = false;
                let mut found_end = None;
                while cur < tokens.len() {
                    match &tokens[cur] {
                        TokenTree::Punct(p) => {
                            let ch = p.as_char();
                            if ch == '<' {
                                angle_depth += 1;
                                prev_arrow_lead = false;
                            } else if ch == '>' {
                                if !prev_arrow_lead && angle_depth > 0 {
                                    angle_depth -= 1;
                                }
                                prev_arrow_lead = false;
                            } else if ch == ';' && angle_depth == 0 {
                                found_end = Some(cur + 1);
                                break;
                            } else {
                                prev_arrow_lead =
                                    (ch == '-' || ch == '=') && p.spacing() == Spacing::Joint;
                            }
                        }
                        TokenTree::Group(g) if angle_depth == 0 => {
                            prev_arrow_lead = false;
                            if !saw_params && g.delimiter() == Delimiter::Parenthesis {
                                saw_params = true;
                            } else if saw_params && g.delimiter() == Delimiter::Brace {
                                found_end = Some(cur + 1);
                                break;
                            }
                        }
                        _ => {
                            prev_arrow_lead = false;
                        }
                    }
                    cur += 1;
                }
                found_end.ok_or_else(|| {
                    (
                        tokens[item_kw_pos].span(),
                        "unterminated function inside inline `mod` block".into(),
                    )
                })?
            }
            ModSubItemKind::Impl | ModSubItemKind::BracedNonFn => {
                let mut cur = item_kw_pos;
                let mut angle_depth: usize = 0;
                let mut prev_arrow_lead = false;
                let mut found_end = None;
                while cur < tokens.len() {
                    match &tokens[cur] {
                        TokenTree::Punct(p) => {
                            let ch = p.as_char();
                            if ch == '<' {
                                angle_depth += 1;
                                prev_arrow_lead = false;
                            } else if ch == '>' {
                                if !prev_arrow_lead && angle_depth > 0 {
                                    angle_depth -= 1;
                                }
                                prev_arrow_lead = false;
                            } else {
                                prev_arrow_lead =
                                    (ch == '-' || ch == '=') && p.spacing() == Spacing::Joint;
                            }
                        }
                        TokenTree::Group(g)
                            if angle_depth == 0 && g.delimiter() == Delimiter::Brace =>
                        {
                            found_end = Some(cur + 1);
                            break;
                        }
                        _ => {
                            prev_arrow_lead = false;
                        }
                    }
                    cur += 1;
                }
                found_end.ok_or_else(|| {
                    (
                        tokens[item_kw_pos].span(),
                        "unterminated braced item inside inline `mod` block".into(),
                    )
                })?
            }
            ModSubItemKind::Mod | ModSubItemKind::StructOrUnion => {
                let mut cur = item_kw_pos;
                let mut angle_depth: usize = 0;
                let mut prev_arrow_lead = false;
                let mut found_end = None;
                while cur < tokens.len() {
                    match &tokens[cur] {
                        TokenTree::Punct(p) => {
                            let ch = p.as_char();
                            if ch == '<' {
                                angle_depth += 1;
                                prev_arrow_lead = false;
                            } else if ch == '>' {
                                if !prev_arrow_lead && angle_depth > 0 {
                                    angle_depth -= 1;
                                }
                                prev_arrow_lead = false;
                            } else if ch == ';' && angle_depth == 0 {
                                found_end = Some(cur + 1);
                                break;
                            } else {
                                prev_arrow_lead =
                                    (ch == '-' || ch == '=') && p.spacing() == Spacing::Joint;
                            }
                        }
                        TokenTree::Group(g)
                            if angle_depth == 0 && g.delimiter() == Delimiter::Brace =>
                        {
                            found_end = Some(cur + 1);
                            break;
                        }
                        _ => {
                            prev_arrow_lead = false;
                        }
                    }
                    cur += 1;
                }
                found_end.ok_or_else(|| {
                    (
                        tokens[item_kw_pos].span(),
                        "unterminated item inside inline `mod` block".into(),
                    )
                })?
            }
            ModSubItemKind::SemicolonItem => {
                let mut cur = item_kw_pos;
                let mut found_end = None;
                while cur < tokens.len() {
                    if matches!(&tokens[cur], TokenTree::Punct(p) if p.as_char() == ';') {
                        found_end = Some(cur + 1);
                        break;
                    }
                    cur += 1;
                }
                found_end.ok_or_else(|| {
                    (
                        tokens[item_kw_pos].span(),
                        "unterminated item inside inline `mod` block".into(),
                    )
                })?
            }
            ModSubItemKind::MacroCall => {
                let mut cur = item_kw_pos;
                let mut saw_bang = false;
                let mut found_end = None;
                while cur < tokens.len() {
                    match &tokens[cur] {
                        TokenTree::Punct(p) if p.as_char() == '!' => {
                            saw_bang = true;
                        }
                        TokenTree::Ident(_) if saw_bang => {
                            // `macro_rules! name { ... }`
                        }
                        TokenTree::Group(g) if saw_bang => {
                            if g.delimiter() == Delimiter::Brace {
                                found_end = Some(cur + 1);
                                break;
                            }
                            if matches!(
                                tokens.get(cur + 1),
                                Some(TokenTree::Punct(p)) if p.as_char() == ';'
                            ) {
                                found_end = Some(cur + 2);
                                break;
                            }
                            saw_bang = false;
                        }
                        TokenTree::Punct(p) if p.as_char() == ';' => {
                            found_end = Some(cur + 1);
                            break;
                        }
                        _ => {
                            saw_bang = false;
                        }
                    }
                    cur += 1;
                }
                found_end.ok_or_else(|| {
                    (
                        tokens[item_kw_pos].span(),
                        "unterminated macro item inside inline `mod` block".into(),
                    )
                })?
            }
        };
        items.push((start, end, kind));
        pos = end;
    }
    Ok(items)
}

fn inject_mod_marker(
    tokens: &[TokenTree],
    after_outer_attrs: usize,
    payload: &str,
    allow_empty: bool,
) -> (TokenStream, usize) {
    let mut attr_idx = 0;
    while attr_idx + 1 < after_outer_attrs {
        if let TokenTree::Group(bracket) = &tokens[attr_idx + 1] {
            if let Err((span, msg)) = inspect_inline_attr(bracket) {
                return (compile_error_at(span, &msg), 0);
            }
        }
        attr_idx += 2;
    }

    let last_idx = tokens.len() - 1;
    let body_group = match &tokens[last_idx] {
        TokenTree::Group(g) if g.delimiter() == Delimiter::Brace => g,
        TokenTree::Punct(p) if p.as_char() == ';' => {
            return (
                compile_error_at(
                    p.span(),
                    "lyra attributes cannot be applied to out-of-line module declarations (`mod name;`); annotate an inline `mod name { ... }` block or individual items inside the module file",
                ),
                0,
            );
        }
        other => {
            return (
                compile_error_at(
                    other.span(),
                    "lyra attributes require an inline `mod name { ... }` block",
                ),
                0,
            );
        }
    };

    let body_tokens: Vec<TokenTree> = body_group.stream().into_iter().collect();
    let mut inner_end = 0;
    while inner_end + 2 < body_tokens.len() {
        let is_hash = matches!(&body_tokens[inner_end], TokenTree::Punct(p) if p.as_char() == '#');
        let is_bang =
            matches!(&body_tokens[inner_end + 1], TokenTree::Punct(p) if p.as_char() == '!');
        let is_bracket = matches!(
            &body_tokens[inner_end + 2],
            TokenTree::Group(g) if g.delimiter() == Delimiter::Bracket
        );
        if is_hash && is_bang && is_bracket {
            inner_end += 3;
        } else {
            break;
        }
    }

    let sub_items = match split_mod_items(&body_tokens[inner_end..]) {
        Ok(items) => items,
        Err((span, msg)) => return (compile_error_at(span, &msg), 0),
    };

    let mut fn_count = 0usize;
    let mut new_body = TokenStream::new();
    new_body.extend(body_tokens[..inner_end].iter().cloned());
    let rest = &body_tokens[inner_end..];
    for (start, end, kind) in sub_items {
        let slice = &rest[start..end];
        match kind {
            ModSubItemKind::Fn => {
                fn_count += 1;
                let item_attrs_end = scan_outer_attrs_end(slice);
                if method_has_conflicting_lyra_attr(slice, item_attrs_end, payload) {
                    new_body.extend(slice.iter().cloned());
                } else {
                    new_body.extend(inject_fn_marker(slice, item_attrs_end, payload));
                }
            }
            ModSubItemKind::Impl => {
                let item_attrs_end = scan_outer_attrs_end(slice);
                if method_has_conflicting_lyra_attr(slice, item_attrs_end, payload) {
                    new_body.extend(slice.iter().cloned());
                } else {
                    let (ts, count) = inject_impl_marker(slice, item_attrs_end, payload, true);
                    fn_count += count;
                    new_body.extend(ts);
                }
            }
            ModSubItemKind::Mod => {
                let item_attrs_end = scan_outer_attrs_end(slice);
                if matches!(
                    slice.last(),
                    Some(TokenTree::Punct(p)) if p.as_char() == ';'
                ) {
                    return (
                        compile_error_at(
                            slice.last().unwrap().span(),
                            "lyra attributes cannot propagate into out-of-line module declarations (`mod name;`); annotate an inline `mod name { ... }` block or individual items inside the module file",
                        ),
                        0,
                    );
                }
                if method_has_conflicting_lyra_attr(slice, item_attrs_end, payload) {
                    new_body.extend(slice.iter().cloned());
                } else {
                    let (ts, count) = inject_mod_marker(slice, item_attrs_end, payload, true);
                    fn_count += count;
                    new_body.extend(ts);
                }
            }
            ModSubItemKind::StructOrUnion
            | ModSubItemKind::BracedNonFn
            | ModSubItemKind::SemicolonItem
            | ModSubItemKind::MacroCall => {
                new_body.extend(slice.iter().cloned());
            }
        }
    }

    if fn_count == 0 && !allow_empty {
        return (
            compile_error_at(
                body_group.span(),
                "lyra attributes on inline `mod` blocks require at least one function or method definition",
            ),
            0,
        );
    }

    let mut rebuilt_body = Group::new(Delimiter::Brace, new_body);
    rebuilt_body.set_span(body_group.span());

    let mut output = TokenStream::new();
    output.extend(tokens[..last_idx].iter().cloned());
    output.extend(std::iter::once(TokenTree::Group(rebuilt_body)));
    (output, fn_count)
}

fn inject_fn_marker(tokens: &[TokenTree], after_outer_attrs: usize, payload: &str) -> TokenStream {
    // 1. Inspect outer attributes `#[...]` for conflicting `#[inline]` / `#[inline(always)]`.
    let mut idx = 0;
    let mut has_inline_never = false;
    while idx + 1 < after_outer_attrs {
        if let TokenTree::Group(bracket) = &tokens[idx + 1] {
            match inspect_inline_attr(bracket) {
                Ok(true) => has_inline_never = true,
                Ok(false) => {}
                Err((span, msg)) => return compile_error_at(span, &msg),
            }
        }
        idx += 2;
    }

    // 2. Scan function qualifiers before the `fn` keyword.
    let mut found_fn = false;
    let mut scan = after_outer_attrs;
    while scan < tokens.len() {
        match &tokens[scan] {
            TokenTree::Ident(id) => match id.to_string().as_str() {
                "pub" => {
                    scan += 1;
                    if matches!(
                        tokens.get(scan),
                        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                    ) {
                        scan += 1;
                    }
                }
                "default" | "unsafe" => {
                    scan += 1;
                }
                "extern" => {
                    scan += 1;
                    if matches!(tokens.get(scan), Some(TokenTree::Literal(_))) {
                        scan += 1;
                    }
                }
                "const" => {
                    return compile_error_at(
                        id.span(),
                        "lyra attributes cannot be applied to `const fn`",
                    );
                }
                "async" => {
                    return compile_error_at(
                        id.span(),
                        "lyra attributes cannot be applied directly to `async fn`; annotate a synchronous helper function instead",
                    );
                }
                "fn" => {
                    found_fn = true;
                    break;
                }
                _ => {
                    return compile_error_at(
                        id.span(),
                        "lyra attributes can only be applied to function definitions, `impl` blocks, or inline `mod { ... }` blocks",
                    );
                }
            },
            other => {
                return compile_error_at(
                    other.span(),
                    "lyra attributes can only be applied to function definitions, `impl` blocks, or inline `mod { ... }` blocks",
                );
            }
        }
    }

    if !found_fn {
        return compile_error_at(
            tokens[after_outer_attrs.min(tokens.len() - 1)].span(),
            "lyra attributes can only be applied to function definitions, `impl` blocks, or inline `mod { ... }` blocks",
        );
    }

    // 3. The final top-level token of a function definition is always its `{ ... }` body.
    let last_idx = tokens.len() - 1;
    let TokenTree::Group(body_group) = &tokens[last_idx] else {
        return compile_error_at(
            tokens[last_idx].span(),
            "lyra attributes require a function definition with a `{ ... }` body",
        );
    };
    if body_group.delimiter() != Delimiter::Brace {
        return compile_error_at(
            body_group.span(),
            "lyra attributes require a function definition with a `{ ... }` body",
        );
    }

    // 4. Preserve any leading inner attributes `#![...]` inside `{ ... }`, then
    //    insert the comment-only zero-byte `core::arch::asm!` marker block.
    let body_tokens: Vec<TokenTree> = body_group.stream().into_iter().collect();
    let mut inner_end = 0;
    while inner_end + 2 < body_tokens.len() {
        let is_hash = matches!(&body_tokens[inner_end], TokenTree::Punct(p) if p.as_char() == '#');
        let is_bang =
            matches!(&body_tokens[inner_end + 1], TokenTree::Punct(p) if p.as_char() == '!');
        let is_bracket = matches!(
            &body_tokens[inner_end + 2],
            TokenTree::Group(g) if g.delimiter() == Delimiter::Bracket
        );
        if is_hash && is_bang && is_bracket {
            inner_end += 3;
        } else {
            break;
        }
    }

    let marker_stream = build_marker_tokens(payload);
    let mut new_body = TokenStream::new();
    new_body.extend(body_tokens[..inner_end].iter().cloned());
    new_body.extend(marker_stream);
    new_body.extend(body_tokens[inner_end..].iter().cloned());
    let mut rebuilt_body = Group::new(Delimiter::Brace, new_body);
    rebuilt_body.set_span(body_group.span());

    // 5. Reassemble: outer attributes, then `#[inline(never)]` (only once,
    //    placed AFTER outer attributes so stacked `#[lyra::...]` macros see it
    //    and never emit duplicate `#[inline(never)]`), then signature + body.
    let mut output = TokenStream::new();
    output.extend(tokens[..after_outer_attrs].iter().cloned());
    if !has_inline_never {
        let inline_never: TokenStream = "#[inline(never)]"
            .parse()
            .expect("valid #[inline(never)] token stream");
        output.extend(inline_never);
    }
    output.extend(tokens[after_outer_attrs..last_idx].iter().cloned());
    output.extend(std::iter::once(TokenTree::Group(rebuilt_body)));
    output
}

fn inspect_inline_attr(bracket: &Group) -> Result<bool, ParseErr> {
    let inner: Vec<TokenTree> = bracket.stream().into_iter().collect();
    let Some(TokenTree::Ident(first)) = inner.first() else {
        return Ok(false);
    };
    if first.to_string() != "inline" {
        return Ok(false);
    }
    if inner.len() == 2 {
        if let TokenTree::Group(args) = &inner[1] {
            if args.delimiter() == Delimiter::Parenthesis {
                let arg_tokens: Vec<TokenTree> = args.stream().into_iter().collect();
                if matches!(arg_tokens.as_slice(), [TokenTree::Ident(id)] if id.to_string() == "never")
                {
                    return Ok(true);
                }
            }
        }
    }
    Err((
        first.span(),
        "lyra attributes require a preserved function boundary and conflict with `#[inline]` / `#[inline(always)]`; remove it or use `#[inline(never)]`".into(),
    ))
}

fn build_marker_tokens(payload: &str) -> TokenStream {
    let asm_comment = format!("/* lyra.attr:{payload} */");
    let lit = Literal::string(&asm_comment);
    let src = format!(
        "{{ #[cfg(any(target_arch = \"x86_64\", target_arch = \"x86\", target_arch = \"aarch64\", target_arch = \"arm\", target_arch = \"riscv64\", target_arch = \"riscv32\"))] #[allow(unsafe_code, unused_unsafe)] unsafe {{ ::core::arch::asm!({lit}, options(nomem, nostack, preserves_flags)); }} }}"
    );
    src.parse().expect("valid Lyra marker token stream")
}

fn compile_error_at(span: Span, msg: &str) -> TokenStream {
    let mut out = Vec::new();
    let mut ident = Ident::new("compile_error", span);
    ident.set_span(span);
    out.push(TokenTree::Ident(ident));
    let mut bang = Punct::new('!', Spacing::Alone);
    bang.set_span(span);
    out.push(TokenTree::Punct(bang));
    let mut lit = Literal::string(msg);
    lit.set_span(span);
    let mut group = Group::new(
        Delimiter::Parenthesis,
        TokenStream::from(TokenTree::Literal(lit)),
    );
    group.set_span(span);
    out.push(TokenTree::Group(group));
    let mut semi = Punct::new(';', Spacing::Alone);
    semi.set_span(span);
    out.push(TokenTree::Punct(semi));
    out.into_iter().collect()
}
