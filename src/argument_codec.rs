// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{Context, Result};

/// Shell-style quoting is only a transport codec; never execute this as a shell command.
#[allow(dead_code)]
pub(crate) fn encode(args: &[String]) -> Result<String> {
    shlex::try_join(args.iter().map(String::as_str)).context("encode internal pass arguments")
}

#[allow(dead_code)]
pub(crate) fn decode(flags: &str) -> Result<Vec<String>> {
    anyhow::ensure!(!flags.contains('\0'), "NUL in internal pass arguments");
    shlex::split(flags).context("malformed quoting in internal pass arguments")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_arguments_round_trip_without_shell_interpretation() {
        let args = vec![
            "--include-function= space\tline\n'\"\\雪$HOME`cmd` ".into(),
            format!("--include-function={}a", "x".repeat(1100)),
            format!("--exclude-function={}b", "x".repeat(1100)),
            "--include-function=--import-obfuscate".into(),
            "--import-map=target=anchor".into(),
        ];
        assert_eq!(decode(&encode(&args).unwrap()).unwrap(), args);
        for invalid in ["'unterminated", "\"unterminated", "trailing\\", "nul\0byte"] {
            assert!(decode(invalid).is_err());
        }
        assert!(encode(&["nul\0byte".into()]).is_err());
    }
}
