// Copyright (c) 2025 Hakai Offensive Security.
// Licensed under GNU GPL version 3 or later (see LICENSE).
// Generated-output permission: see LICENSE-EXCEPTION.md.

pub fn import_mode_enabled(flags: &str) -> bool {
    flags
        .split_whitespace()
        .any(|flag| flag == "--import-obfuscate")
}

/// Inspect visible driver/linker tokens, never open response files here.
/// Commas handle -Wl,...; whitespace handles rustc's additive -C link-args.
pub fn has_windows_delay_load(argument: &str) -> bool {
    argument
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .any(|token| {
            let token = token.trim_matches('"');
            let option = token.trim_start_matches(['/', '-']);
            ["delayload", "delay-load", "delay"].iter().any(|name| {
                option.eq_ignore_ascii_case(name)
                    || option
                        .get(..name.len())
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(name))
                        && option
                            .as_bytes()
                            .get(name.len())
                            .is_some_and(|c| matches!(c, b':' | b'='))
            }) && (token.starts_with('/') || token.starts_with('-'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_visible_delay_load_forms_without_reading_response_files() {
        for argument in [
            "/DELAYLOAD:provider.dll",
            "-delayload:provider.dll",
            "--delayload=provider.dll",
            "--delayload",
            "--delay-load=provider.dll",
            "/DELAY:UNLOAD",
            "-Wl,--delayload,provider.dll",
            "-Wl,/DeLaYlOaD:provider.dll",
            "ordinary.lib /delayload:provider.dll",
            "\"/DELAYLOAD:provider with spaces.dll\"",
        ] {
            assert!(has_windows_delay_load(argument), "{argument}");
        }
        for argument in [
            "provider_delayload.lib",
            "/LIBPATH:delay",
            "--delayload-helper=provider.dll",
            "-Wl,--as-needed",
            "@delayload.rsp",
            "C:\\libraries\\delayload.lib",
        ] {
            assert!(!has_windows_delay_load(argument), "{argument}");
        }
    }
}
