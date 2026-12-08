// Copyright (c) 2026 Hakai Offensive Security.
// Licensed under GNU GPL version 3 or later (see LICENSE).
// Generated-output permission: see LICENSE-EXCEPTION.md.

use std::fs;
use std::io::{BufWriter, Write};
use std::path::Path;

/// Decode UTF-16 LE/BE or UTF-8 linker responses, recognizing their BOMs.
pub(crate) fn decode_response_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    String::from_utf8_lossy(bytes).into_owned()
}

/// Decode MSVC quoting, including escaped quotes and trailing slashes.
pub(crate) fn tokenize_response_file(body: &str) -> Vec<String> {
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
pub(crate) fn write_response_file(path: &Path, args: &[String], msvc: bool) -> std::io::Result<()> {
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
            file.write_all(b"\"")?;
            for byte in argument.as_bytes() {
                if matches!(byte, b'\\' | b'"') {
                    file.write_all(b"\\")?;
                }
                file.write_all(std::slice::from_ref(byte))?;
            }
            file.write_all(b"\"\n")?;
        }
    }
    file.flush()
}
