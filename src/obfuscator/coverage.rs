// Copyright (c) 2025 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

pub(super) fn enabled() -> bool {
    std::env::var_os("LYRA_COVERAGE").is_some_and(|value| value == "1")
}

#[derive(Default)]
pub(super) struct Counts {
    pub considered: usize,
    pub eligible: usize,
    pub transformed: usize,
    pub skipped: usize,
    pub skip_reasons: BTreeMap<&'static str, usize>,
    pub track_functions: bool,
    pub transformed_functions: BTreeSet<String>,
}

impl Counts {
    pub fn with_function_tracking() -> Self {
        Self {
            track_functions: true,
            ..Self::default()
        }
    }

    pub fn record_function(&mut self, name: &str) {
        self.track_functions = true;
        if !name.is_empty() && !self.transformed_functions.contains(name) {
            self.transformed_functions.insert(name.to_owned());
        }
    }

    pub fn skip(&mut self, reason: &'static str, count: usize) {
        if count != 0 {
            self.skipped += count;
            *self.skip_reasons.entry(reason).or_default() += count;
        }
    }

    pub fn merge(&mut self, other: &Self) {
        self.considered += other.considered;
        self.eligible += other.eligible;
        self.transformed += other.transformed;
        self.track_functions |= other.track_functions;
        for (&reason, &count) in &other.skip_reasons {
            self.skip(reason, count);
        }
        for name in &other.transformed_functions {
            if !self.transformed_functions.contains(name) {
                self.transformed_functions.insert(name.clone());
            }
        }
    }

    pub fn json(&self) -> String {
        let mut json = format!(
            "{{\"considered\":{},\"eligible\":{},\"transformed\":{},\"skipped\":{},\"skip_reasons\":{{",
            self.considered, self.eligible, self.transformed, self.skipped
        );
        for (index, (reason, count)) in self.skip_reasons.iter().enumerate() {
            if index != 0 {
                json.push(',');
            }
            write!(json, "{}:{}", quote(reason), count).unwrap();
        }
        json.push_str("}}");
        json
    }

    // Extra fields are internally generated JSON, never input text.
    pub fn emit(&self, pass: &str, unit: &str, module: &str, extra: &str) {
        let counts = self.json();
        let fn_field = if self.track_functions && !extra.contains("\"transformed_functions\":") {
            let names: Vec<String> = self.transformed_functions.iter().cloned().collect();
            format!("\"transformed_functions\":{},", json_string_array(&names))
        } else {
            String::new()
        };
        let line = format!(
            "LYRA_COVERAGE {{\"schema_version\":1,\"pass\":{},\"unit\":{},\"module\":{},{}{}{}",
            quote(pass),
            quote(unit),
            quote(module),
            extra,
            fn_field,
            &counts[1..]
        );
        let _ = crate::logging::write_stdout_line(&line);
    }
}

pub(super) fn json_string_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (index, item) in items.iter().enumerate() {
        if index != 0 {
            out.push(',');
        }
        out.push_str(&quote(item));
    }
    out.push(']');
    out
}

fn quote(text: &str) -> String {
    let mut json = String::with_capacity(text.len() + 2);
    json.push('"');
    for ch in text.chars() {
        match ch {
            '"' => json.push_str("\\\""),
            '\\' => json.push_str("\\\\"),
            '\u{00}'..='\u{1f}' => write!(json, "\\u{:04x}", ch as u32).unwrap(),
            _ => json.push(ch),
        }
    }
    json.push('"');
    json
}
