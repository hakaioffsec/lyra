// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Structured, lowercase, ANSI-colored tracing logging shared across `lyra`,
//! `lyra_wrapper`, and `lyra_linker`.
//!
//! All human diagnostics go to `stderr` via `tracing` + `tracing-subscriber` so
//! `stdout` stays strictly reserved for machine-readable payloads (`--json`,
//! `LYRA_COVERAGE` JSONL, and `lyra inspect` reports).

#![allow(dead_code)]

use std::fmt;
use std::io::{self, IsTerminal, Write as _};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::EnvFilter;

const RESET: &str = "\x1b[0m";
const DIM: &str = "\x1b[2m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const DIM_CYAN: &str = "\x1b[2;36m";
const BOLD_RED: &str = "\x1b[1;31m";
const BOLD_YELLOW: &str = "\x1b[1;33m";
const BOLD_GREEN: &str = "\x1b[1;32m";
const BLUE: &str = "\x1b[34m";
const CYAN: &str = "\x1b[36m";
const MAGENTA: &str = "\x1b[35m";
const DIM_GRAY: &str = "\x1b[2;37m";

/// Determine whether ANSI colors should be emitted on `stderr`.
pub(crate) fn use_ansi_color() -> bool {
    if let Ok(val) = std::env::var("LYRA_COLOR") {
        let lower = val.trim().to_ascii_lowercase();
        match lower.as_str() {
            "always" | "1" | "true" | "yes" => return true,
            "never" | "0" | "false" | "no" => return false,
            _ => {}
        }
    }
    if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty() && v != "0") {
        return true;
    }
    io::stderr().is_terminal()
}

/// Color mode value to propagate into child processes (`LYRA_COLOR`) when the
/// user did not already force a preference.
pub(crate) fn child_color_env() -> &'static str {
    if use_ansi_color() {
        "always"
    } else {
        "never"
    }
}

/// Normalize a tracing target into a concise lowercase Lyra identity label.
pub(crate) fn normalize_identity(target: &str) -> (&'static str, Option<&str>) {
    if target == "lyra" || target == "lyra_ir" {
        return ("lyra", None);
    }
    if let Some(rest) = target.strip_prefix("lyra::") {
        if rest.is_empty() {
            return ("lyra", None);
        }
        if rest.starts_with("obfuscator::") || rest == "obfuscator" {
            return ("lyra", Some("pass"));
        }
        if rest == "cargo_cmd" {
            return ("lyra", Some("cargo"));
        }
        if rest == "clang" {
            return ("lyra", Some("cc"));
        }
        if rest == "compile_commands" {
            return ("lyra", Some("ccdb"));
        }
        return ("lyra", Some(rest));
    }
    if target == "lyra_wrapper" || target.starts_with("lyra_wrapper::") {
        return ("lyra", Some("wrapper"));
    }
    if target == "lyra_linker" || target.starts_with("lyra_linker::") {
        return ("lyra", Some("linker"));
    }
    ("lyra", Some(target))
}

#[derive(Default)]
struct FieldCollector {
    message: Option<String>,
    status: Option<String>,
    fields: Vec<(String, String)>,
}

impl FieldCollector {
    fn push_value(&mut self, field: &Field, value: String) {
        match field.name() {
            "message" => self.message = Some(value),
            "status" => self.status = Some(value),
            name => self.fields.push((name.to_owned(), value)),
        }
    }
}

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.push_value(field, format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.push_value(field, value.to_owned());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.push_value(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.push_value(field, value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push_value(field, value.to_string());
    }
}

fn badge_for(level: Level, status: Option<&str>) -> (&'static str, &'static str) {
    if let Some(st) = status {
        match st {
            "ok" => return ("ok   ", BOLD_GREEN),
            "done" => return ("done ", BOLD_GREEN),
            "fail" => return ("fail ", BOLD_RED),
            "warn" => return ("warn ", BOLD_YELLOW),
            "skip" => return ("skip ", DIM_GRAY),
            "plan" => return ("plan ", CYAN),
            "step" => return ("step ", CYAN),
            _ => {}
        }
    }
    match level {
        Level::ERROR => ("error", BOLD_RED),
        Level::WARN => ("warn ", BOLD_YELLOW),
        Level::INFO => ("info ", BLUE),
        Level::DEBUG => ("debug", MAGENTA),
        Level::TRACE => ("trace", DIM_GRAY),
    }
}

/// Custom lowercase identity formatter for all Lyra binaries.
pub(crate) struct LyraFormatter {
    ansi: bool,
}

impl LyraFormatter {
    pub(crate) fn new(ansi: bool) -> Self {
        Self { ansi }
    }
}

impl<S, N> FormatEvent<S, N> for LyraFormatter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let meta = event.metadata();
        let (root, sub) = normalize_identity(meta.target());

        let mut collector = FieldCollector::default();
        event.record(&mut collector);

        let (badge, badge_color) = badge_for(*meta.level(), collector.status.as_deref());

        // 1. Lowercase brand identity column (e.g. `lyra`, `lyra::pass`, `lyra::doctor`).
        let mut id_len = root.len();
        if self.ansi {
            write!(writer, "{BOLD_CYAN}{root}{RESET}")?;
        } else {
            write!(writer, "{root}")?;
        }
        if let Some(sub) = sub {
            id_len += 2 + sub.len();
            if self.ansi {
                write!(writer, "{DIM_CYAN}::{sub}{RESET}")?;
            } else {
                write!(writer, "::{sub}")?;
            }
        }
        // Pad identity softly to 16 columns for clean scan alignment.
        let pad = 16usize.saturating_sub(id_len).max(1);
        for _ in 0..pad {
            writer.write_char(' ')?;
        }

        // 2. Lowercase level / status badge.
        if self.ansi {
            write!(writer, "{badge_color}{badge}{RESET} ")?;
        } else {
            write!(writer, "{badge} ")?;
        }

        // 3. Primary message.
        if let Some(msg) = &collector.message {
            write!(writer, "{msg}")?;
        }

        // 4. Structured `key=value` metadata fields.
        for (key, value) in &collector.fields {
            if self.ansi {
                write!(writer, " {DIM}{key}={RESET}{value}")?;
            } else {
                write!(writer, " {key}={value}")?;
            }
        }

        writeln!(writer)
    }
}

/// Initialize the global tracing subscriber once for the current binary.
///
/// Reads `LYRA_LOG`, falling back to `RUST_LOG`, defaulting to `debug` when
/// `LYRA_DEBUG` is set or `info` otherwise. Writes exclusively to `stderr`.
pub(crate) fn init() {
    let default_level = if std::env::var_os("LYRA_DEBUG").is_some_and(|v| !v.is_empty()) {
        "debug"
    } else {
        "info"
    };
    let filter = EnvFilter::try_from_env("LYRA_LOG")
        .or_else(|_| EnvFilter::try_from_env("RUST_LOG"))
        .unwrap_or_else(|_| EnvFilter::new(default_level));
    let ansi = use_ansi_color();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_ansi(ansi)
        .event_format(LyraFormatter::new(ansi))
        .try_init();
}

/// Write a pure machine-readable line (e.g. JSON or `LYRA_COVERAGE`) to `stdout`.
pub(crate) fn write_stdout_line(text: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}

/// Write raw machine-readable text (already newline-terminated) to `stdout`.
pub(crate) fn write_stdout_raw(text: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_lyra_identities_to_lowercase() {
        assert_eq!(normalize_identity("lyra"), ("lyra", None));
        assert_eq!(normalize_identity("lyra::doctor"), ("lyra", Some("doctor")));
        assert_eq!(
            normalize_identity("lyra::obfuscator::virtualization"),
            ("lyra", Some("pass"))
        );
        assert_eq!(
            normalize_identity("lyra::cargo_cmd"),
            ("lyra", Some("cargo"))
        );
        assert_eq!(normalize_identity("lyra::clang"), ("lyra", Some("cc")));
        assert_eq!(
            normalize_identity("lyra_wrapper"),
            ("lyra", Some("wrapper"))
        );
        assert_eq!(normalize_identity("lyra_linker"), ("lyra", Some("linker")));
    }

    #[test]
    fn custom_formatter_renders_lowercase_identity_and_status_badges() {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        #[derive(Clone)]
        struct BufWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl io::Write for BufWriter {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let writer = BufWriter(buf.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .event_format(LyraFormatter::new(false))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "lyra::doctor", status = "ok", check = "llvm_tools", "llc and clang verified");
            tracing::warn!(target: "lyra::pass", "kept native");
        });
        let rendered = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(
            rendered.contains("lyra::doctor    ok    llc and clang verified check=llvm_tools\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("lyra::pass      warn  kept native\n"),
            "{rendered}"
        );
        assert!(!rendered.contains('\x1b'));

        let ansi_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let ansi_writer = BufWriter(ansi_buf.clone());
        let ansi_sub = tracing_subscriber::fmt()
            .with_writer(move || ansi_writer.clone())
            .with_ansi(true)
            .event_format(LyraFormatter::new(true))
            .finish();
        tracing::subscriber::with_default(ansi_sub, || {
            tracing::info!(target: "lyra::toolchain", status = "ok", release = "1.102.0-nightly", "ready");
        });
        let ansi_rendered = String::from_utf8(ansi_buf.lock().unwrap().clone()).unwrap();
        assert!(ansi_rendered.contains("\x1b["), "{ansi_rendered}");
        assert!(ansi_rendered.contains("lyra"), "{ansi_rendered}");
        assert!(ansi_rendered.contains("toolchain"), "{ansi_rendered}");
        assert!(ansi_rendered.contains("ready"), "{ansi_rendered}");
    }
}
