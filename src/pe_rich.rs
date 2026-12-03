// Copyright (c) 2026 Hakai Offensive Security.
// Licensed under GNU GPL version 3 or later (see LICENSE).
// Generated-output permission: see LICENSE-EXCEPTION.md.

use anyhow::{bail, ensure, Context, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_DOS_BYTES: usize = 1024 * 1024;
const MAX_CANDIDATES: usize = 64;
const DANS: u32 = u32::from_le_bytes(*b"DanS");
const RICH: u32 = u32::from_le_bytes(*b"Rich");
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StripOutcome {
    Absent,
    Stripped {
        offset: u64,
        bytes: u64,
        checksum_updated: bool,
    },
}

struct Header {
    rich: Option<Range<usize>>,
    checksum_offset: usize,
    checksum: u32,
}

fn word(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn dword(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_header(file: &mut File, length: u64) -> Result<Header> {
    ensure!(
        length <= u32::MAX as u64,
        "unsupported PE bounds: file exceeds 32-bit checksum length"
    );
    ensure!(length >= 64, "invalid PE: truncated DOS header");
    let mut dos_header = [0; 64];
    file.read_exact(&mut dos_header)
        .context("reading PE DOS header")?;
    ensure!(
        &dos_header[..2] == b"MZ",
        "invalid PE: missing MZ signature"
    );
    let pe = dword(&dos_header, 0x3c) as usize;
    ensure!(pe >= 64, "invalid PE: e_lfanew overlaps DOS header");
    ensure!(
        pe <= MAX_DOS_BYTES,
        "unsupported PE bounds: e_lfanew exceeds 1 MiB"
    );
    ensure!(
        pe as u64 + 24 <= length,
        "invalid PE: truncated PE/COFF header"
    );
    let dos_end = usize::from(word(&dos_header, 8)) * 16;
    ensure!(
        (64..=pe).contains(&dos_end),
        "invalid PE: DOS header paragraphs exceed DOS area"
    );
    let reloc_start = usize::from(word(&dos_header, 0x18));
    let reloc_size = usize::from(word(&dos_header, 6)) * 4;
    let reloc_end = reloc_start + reloc_size;
    ensure!(
        reloc_size == 0 || reloc_end <= pe,
        "invalid PE: DOS relocations exceed DOS area"
    );

    let mut dos = vec![0; pe];
    dos[..64].copy_from_slice(&dos_header);
    file.read_exact(&mut dos[64..])
        .context("reading bounded PE DOS area")?;
    let mut coff = [0; 24];
    file.read_exact(&mut coff)
        .context("reading PE/COFF header")?;
    ensure!(&coff[..4] == b"PE\0\0", "invalid PE: missing PE signature");
    ensure!(
        word(&coff, 22) & 2 != 0,
        "invalid PE: not an executable image"
    );
    let sections = usize::from(word(&coff, 6));
    ensure!(
        (1..=96).contains(&sections),
        "invalid PE: executable must have 1..=96 sections"
    );
    let optional_size = usize::from(word(&coff, 20));
    let table_end = pe + 24 + optional_size + sections * 40;
    ensure!(
        table_end as u64 <= length,
        "invalid PE: truncated optional header or section table"
    );
    ensure!(optional_size >= 2, "invalid PE: missing optional header");
    let mut headers = vec![0; optional_size + sections * 40];
    file.read_exact(&mut headers)
        .context("reading bounded PE image headers")?;
    let directory_start = match word(&headers, 0) {
        0x10b => 96,
        0x20b => 112,
        _ => bail!("invalid PE: optional header is not PE32 or PE32+"),
    };
    ensure!(
        optional_size >= directory_start,
        "invalid PE: truncated optional header fields"
    );
    let directories = dword(&headers, directory_start - 4) as usize;
    ensure!(
        directories <= (optional_size - directory_start) / 8,
        "invalid PE: declared data directories exceed optional header"
    );
    if directories > 4 {
        let certificate = directory_start + 4 * 8;
        ensure!(
            dword(&headers, certificate) == 0 && dword(&headers, certificate + 4) == 0,
            "signed PE input: certificate table is nonzero; strip Rich metadata before signing"
        );
    }
    let size_of_headers = dword(&headers, 60) as u64;
    ensure!(
        size_of_headers >= table_end as u64 && size_of_headers <= length,
        "invalid PE: SizeOfHeaders does not contain the headers or exceeds the file"
    );
    let entry = dword(&headers, 16) as u64;
    ensure!(
        entry == 0 || entry >= size_of_headers,
        "invalid PE: entry point lies within headers"
    );
    for section in headers[optional_size..].chunks_exact(40) {
        let size = dword(section, 16) as u64;
        let offset = dword(section, 20) as u64;
        if size != 0 {
            ensure!(
                offset >= size_of_headers && offset + size <= length,
                "invalid PE: section raw data overlaps headers or exceeds file bounds"
            );
        }
    }
    let relocations = if reloc_size == 0 {
        0..0
    } else {
        reloc_start..reloc_end
    };
    Ok(Header {
        rich: find_rich(&dos, dos_end, relocations)?,
        checksum_offset: pe + 24 + 64,
        checksum: dword(&headers, 64),
    })
}

fn candidate(count: &mut usize) -> Result<()> {
    *count += 1;
    ensure!(
        *count <= MAX_CANDIDATES,
        "unsupported Rich bounds: more than 64 marker/candidate attempts"
    );
    Ok(())
}

fn rich_checksum(dos: &[u8], start: usize, end: usize, key: u32) -> u32 {
    let mut sum = start as u32;
    for (offset, &byte) in dos[..start].iter().enumerate() {
        if !(0x3c..0x40).contains(&offset) {
            sum = sum.wrapping_add(u32::from(byte).rotate_left(offset as u32));
        }
    }
    for offset in (start + 16..end).step_by(8) {
        sum =
            sum.wrapping_add((dword(dos, offset) ^ key).rotate_left(dword(dos, offset + 4) ^ key));
    }
    sum
}

fn find_rich(
    dos: &[u8],
    dos_end: usize,
    relocations: Range<usize>,
) -> Result<Option<Range<usize>>> {
    let mut markers = Vec::new();
    let mut starts = Vec::new();
    let mut attempts = 0;
    // Also recognize orphan DanS/padding structures, without guessing a span to erase.
    for offset in 64..dos.len().saturating_sub(3) {
        if dword(dos, offset) == RICH {
            candidate(&mut attempts)?;
            markers.push(offset);
        }
        if offset % 4 == 0 {
            let plain = dword(dos, offset) == DANS;
            let encoded = offset + 16 <= dos.len()
                && dword(dos, offset) ^ dword(dos, offset + 4) == DANS
                && dword(dos, offset + 4) == dword(dos, offset + 8)
                && dword(dos, offset + 4) == dword(dos, offset + 12);
            if plain || encoded {
                candidate(&mut attempts)?;
                starts.push(offset);
            }
        }
    }
    if markers.is_empty() && starts.is_empty() {
        return Ok(None);
    }
    let mut valid = None;
    for &end in &markers {
        if end % 4 != 0 || end + 8 > dos.len() {
            continue;
        }
        let key = dword(dos, end + 4);
        for start in (64..end).step_by(4) {
            if dword(dos, start) ^ key != DANS {
                continue;
            }
            candidate(&mut attempts)?;
            // Retain malformed candidates too: only incidental words *inside* the
            // single validated record may be ignored.
            if !starts.contains(&start) {
                starts.push(start);
            }
            if start < dos_end
                || start + 16 > end
                || (end - start - 16) % 8 != 0
                || (start < relocations.end && relocations.start < end + 8)
                || (start + 4..start + 16)
                    .step_by(4)
                    .any(|at| dword(dos, at) != key)
                || rich_checksum(dos, start, end, key) != key
            {
                continue;
            }
            ensure!(
                valid.is_none(),
                "ambiguous Rich structure: multiple validated records"
            );
            valid = Some(start..end + 8);
        }
    }
    let span = valid.context(
        "malformed Rich structure: missing boundary, padding, record pairs, or valid checksum",
    )?;
    ensure!(
        markers.iter().all(|&at| span.contains(&at)) && starts.iter().all(|&at| span.contains(&at)),
        "ambiguous or malformed Rich structure: markers outside the validated record"
    );
    Ok(Some(span))
}

#[derive(Default)]
struct PeChecksum {
    sum: u64,
    low: Option<u8>,
}

impl PeChecksum {
    fn update(&mut self, mut bytes: &[u8]) {
        if let Some(low) = self.low.take() {
            if let Some((&high, rest)) = bytes.split_first() {
                self.sum += u64::from(u16::from_le_bytes([low, high]));
                bytes = rest;
            } else {
                self.low = Some(low);
                return;
            }
        }
        let mut pairs = bytes.chunks_exact(2);
        for pair in &mut pairs {
            self.sum += u64::from(u16::from_le_bytes([pair[0], pair[1]]));
        }
        self.low = pairs.remainder().first().copied();
    }

    fn finish(mut self, length: u64) -> u32 {
        self.sum += u64::from(self.low.unwrap_or(0));
        while self.sum >> 16 != 0 {
            self.sum = (self.sum & 0xffff) + (self.sum >> 16);
        }
        (self.sum as u32).wrapping_add(length as u32)
    }
}

struct Staging {
    path: PathBuf,
    file: Option<File>,
    published: bool,
}

impl Staging {
    fn create(parent: &Path) -> Result<Self> {
        for _ in 0..16 {
            let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(".lyra-rich-{}-{serial}.tmp", std::process::id()));
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(file) => {
                    return Ok(Self {
                        path,
                        file: Some(file),
                        published: false,
                    })
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(error).context("creating sibling Rich output staging file")
                }
            }
        }
        bail!("could not create unique Rich output staging file after 16 collisions")
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        self.file.take();
        if !self.published {
            // Windows cannot unlink a read-only staging file after a failed rename.
            #[cfg(windows)]
            if let Ok(metadata) = fs::metadata(&self.path) {
                let mut permissions = metadata.permissions();
                if permissions.readonly() {
                    permissions.set_readonly(false);
                    let _ = fs::set_permissions(&self.path, permissions);
                }
            }
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn zero_overlap(bytes: &mut [u8], offset: u64, span: &Range<usize>) {
    let start = offset.max(span.start as u64);
    let end = (offset + bytes.len() as u64).min(span.end as u64);
    if start < end {
        bytes[(start - offset) as usize..(end - offset) as usize].fill(0);
    }
}

/// Copy an unsigned, sectioned PE32/PE32+ image and remove only validated Rich
/// provenance. DOS areas above 1 MiB, over 64 candidates, and files above 4 GiB-1
/// are unsupported. The source and existing destination survive any failure.
pub(crate) fn copy_stripped(source: &Path, output: &Path) -> Result<StripOutcome> {
    let mut input =
        File::open(source).with_context(|| format!("opening PE source {}", source.display()))?;
    let metadata = input.metadata().context("reading PE source metadata")?;
    ensure!(
        metadata.is_file(),
        "invalid PE: source is not a regular file"
    );
    let header = read_header(&mut input, metadata.len())?;
    let source_path = fs::canonicalize(source).context("resolving PE source path")?;
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).context("creating Rich output directory")?;
    // Creating a missing component can make `new/../source.exe` resolve to
    // the original. Check the final path after its parents exist, before staging.
    match fs::canonicalize(output) {
        Ok(path) => ensure!(path != source_path, "Rich output aliases the source path"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("resolving Rich output path"),
    }
    let mut staging = Staging::create(parent)?;
    let file = staging.file.as_mut().expect("new staging file is open");
    input
        .seek(SeekFrom::Start(0))
        .context("rewinding PE source")?;
    let update_checksum = header.rich.is_some() && header.checksum != 0;
    let checksum_span = header.checksum_offset..header.checksum_offset + 4;
    let mut checksum = PeChecksum::default();
    let mut buffer = [0; 64 * 1024];
    let mut copied = 0u64;
    loop {
        let size = input.read(&mut buffer).context("reading PE source image")?;
        if size == 0 {
            break;
        }
        ensure!(
            copied + size as u64 <= metadata.len(),
            "PE source changed length while copying"
        );
        let bytes = &mut buffer[..size];
        if let Some(span) = &header.rich {
            zero_overlap(bytes, copied, span);
        }
        if update_checksum {
            zero_overlap(bytes, copied, &checksum_span);
            checksum.update(bytes);
        }
        file.write_all(bytes).context("writing staged PE image")?;
        copied += size as u64;
    }
    ensure!(
        copied == metadata.len(),
        "PE source changed length while copying"
    );
    if update_checksum {
        file.seek(SeekFrom::Start(header.checksum_offset as u64))
            .context("seeking staged PE checksum")?;
        file.write_all(&checksum.finish(copied).to_le_bytes())
            .context("writing staged PE checksum")?;
    }
    file.sync_all().context("syncing staged PE image")?;
    file.set_permissions(metadata.permissions())
        .context("preserving PE source permissions")?;
    staging.file.take();
    fs::rename(&staging.path, output).context("atomically publishing stripped PE image")?;
    staging.published = true;
    Ok(match header.rich {
        Some(span) => StripOutcome::Stripped {
            offset: span.start as u64,
            bytes: span.len() as u64,
            checksum_updated: update_checksum,
        },
        None => StripOutcome::Absent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PE: usize = 0x180;
    const START: usize = 0x90;
    const RAW: usize = 0x400;
    const CHECKSUM: usize = PE + 24 + 64;
    const RECORDS: [(u32, u32); 3] = [(0x10203, 0), (0xdecafbad, 32), (0x01020304, 37)];

    struct FixtureDir(PathBuf);

    impl FixtureDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "lyra-rich-test-{}-{}",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for FixtureDir {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn put16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn rotated(value: u32, count: usize) -> u32 {
        let wide = u64::from(value) << (count % 32);
        wide as u32 | (wide >> 32) as u32
    }

    fn fixture_key(bytes: &[u8], start: usize, records: &[(u32, u32)]) -> u32 {
        let mut sum = start as u32;
        for at in 0..start {
            if at < 60 || at >= 64 {
                sum = sum.wrapping_add(rotated(u32::from(bytes[at]), at));
            }
        }
        for &(id, count) in records {
            sum = sum.wrapping_add(rotated(id, count as usize));
        }
        sum
    }

    fn install_rich(bytes: &mut [u8], start: usize, records: &[(u32, u32)]) -> Range<usize> {
        let key = fixture_key(bytes, start, records);
        put32(bytes, start, DANS ^ key);
        for at in (start + 4..start + 16).step_by(4) {
            put32(bytes, at, key);
        }
        for (index, &(id, count)) in records.iter().enumerate() {
            put32(bytes, start + 16 + index * 8, id ^ key);
            put32(bytes, start + 20 + index * 8, count ^ key);
        }
        let end = start + 16 + records.len() * 8;
        put32(bytes, end, RICH);
        put32(bytes, end + 4, key);
        start..end + 8
    }

    fn fixture(pe64: bool, rich: bool, checksum: u32) -> Vec<u8> {
        let mut bytes = vec![0; 0x605];
        bytes[..2].copy_from_slice(b"MZ");
        put16(&mut bytes, 8, 4);
        put16(&mut bytes, 0x18, 0x40);
        put32(&mut bytes, 0x3c, PE as u32);
        bytes[64..PE].fill(0x90);
        bytes[PE..PE + 4].copy_from_slice(b"PE\0\0");
        put16(&mut bytes, PE + 4, if pe64 { 0x8664 } else { 0x14c });
        put16(&mut bytes, PE + 6, 1);
        let optional_size = if pe64 { 240 } else { 224 };
        put16(&mut bytes, PE + 20, optional_size as u16);
        put16(&mut bytes, PE + 22, 0x102);
        let optional = PE + 24;
        put16(&mut bytes, optional, if pe64 { 0x20b } else { 0x10b });
        put32(&mut bytes, optional + 16, 0x1000);
        put32(&mut bytes, optional + 32, 0x1000);
        put32(&mut bytes, optional + 36, 0x200);
        put32(&mut bytes, optional + 56, 0x2000);
        put32(&mut bytes, optional + 60, RAW as u32);
        put32(&mut bytes, CHECKSUM, checksum);
        put16(&mut bytes, optional + 68, 3);
        put32(&mut bytes, optional + if pe64 { 108 } else { 92 }, 16);
        let section = optional + optional_size;
        bytes[section..section + 5].copy_from_slice(b".text");
        put32(&mut bytes, section + 8, 0x200);
        put32(&mut bytes, section + 12, 0x1000);
        put32(&mut bytes, section + 16, 0x200);
        put32(&mut bytes, section + 20, RAW as u32);
        put32(&mut bytes, section + 36, 0x60000020);
        for (index, byte) in bytes[RAW..].iter_mut().enumerate() {
            *byte = index.wrapping_mul(17) as u8;
        }
        bytes[RAW..RAW + 8].copy_from_slice(b"RichDanS");
        bytes[0x600..0x605].copy_from_slice(b"Rich!");
        if rich {
            install_rich(&mut bytes, START, &RECORDS);
        }
        bytes
    }

    // Independent byte-weighted one's-complement oracle, not a word/carry fold.
    fn checksum_oracle(bytes: &[u8]) -> u32 {
        let sum: u64 = bytes
            .iter()
            .enumerate()
            .filter(|(at, _)| !(CHECKSUM..CHECKSUM + 4).contains(at))
            .map(|(at, &byte)| u64::from(byte) * if at % 2 == 0 { 1 } else { 256 })
            .sum();
        let reduced = if sum != 0 && sum % 65535 == 0 {
            65535
        } else {
            sum % 65535
        };
        (reduced as u32).wrapping_add(bytes.len() as u32)
    }

    fn rejection_preserves(bytes: &[u8], message: &str) {
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        fs::write(&source, bytes).unwrap();
        fs::write(&output, b"existing output").unwrap();
        let error = copy_stripped(&source, &output).unwrap_err().to_string();
        assert!(error.contains(message), "{error}");
        assert_eq!(fs::read(&source).unwrap(), bytes);
        assert_eq!(fs::read(&output).unwrap(), b"existing output");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
        let nested = dir.path("not-created/output.exe");
        assert!(copy_stripped(&source, &nested).is_err());
        assert!(!nested.parent().unwrap().exists());
    }

    #[test]
    fn pe32_and_pe64_strip_preserve_bytes_source_and_idempotence() {
        for pe64 in [false, true] {
            for nonzero in [false, true] {
                let dir = FixtureDir::new();
                let source = dir.path("source.exe");
                let output = dir.path("nested/output.exe");
                let again = dir.path("again.exe");
                let original = fixture(pe64, true, if nonzero { 0x12345678 } else { 0 });
                fs::write(&source, &original).unwrap();
                let span = START..START + 48;
                assert_eq!(
                    copy_stripped(&source, &output).unwrap(),
                    StripOutcome::Stripped {
                        offset: START as u64,
                        bytes: 48,
                        checksum_updated: nonzero,
                    }
                );
                let stripped = fs::read(&output).unwrap();
                assert_eq!(stripped.len(), original.len());
                for at in 0..original.len() {
                    if span.contains(&at) {
                        assert_eq!(stripped[at], 0);
                    } else if !(nonzero && (CHECKSUM..CHECKSUM + 4).contains(&at)) {
                        assert_eq!(stripped[at], original[at], "byte {at:#x}");
                    }
                }
                assert_eq!(
                    dword(&stripped, CHECKSUM),
                    if nonzero {
                        checksum_oracle(&stripped)
                    } else {
                        0
                    }
                );
                assert_eq!(fs::read(&source).unwrap(), original);
                assert_eq!(
                    copy_stripped(&output, &again).unwrap(),
                    StripOutcome::Absent
                );
                assert_eq!(fs::read(&again).unwrap(), stripped);
            }
        }
    }

    #[test]
    fn absent_copies_identically_even_with_checksum_and_payload_markers() {
        for pe64 in [false, true] {
            let dir = FixtureDir::new();
            let source = dir.path("source.exe");
            let output = dir.path("output.exe");
            let bytes = fixture(pe64, false, 0x12345678);
            fs::write(&source, &bytes).unwrap();
            fs::write(&output, b"old destination").unwrap();
            assert_eq!(
                copy_stripped(&source, &output).unwrap(),
                StripOutcome::Absent
            );
            assert_eq!(fs::read(&output).unwrap(), bytes);
        }
    }

    #[test]
    fn checksum_known_vectors_and_fragmented_reads() {
        for (bytes, expected) in [
            (&[1u8, 2, 3][..], 0x207),
            (&[255u8; 5][..], 0x104),
            (&[255u8; 4][..], 0x10003),
        ] {
            for chunk in 1..=bytes.len() {
                let mut checksum = PeChecksum::default();
                for part in bytes.chunks(chunk) {
                    checksum.update(part);
                    checksum.update(&[]);
                }
                assert_eq!(checksum.finish(bytes.len() as u64), expected);
            }
        }
    }

    #[test]
    fn signed_images_reject_offset_or_size_even_without_rich() {
        for pe64 in [false, true] {
            for rich in [false, true] {
                for field in [0, 4] {
                    let mut bytes = fixture(pe64, rich, 0);
                    let certificate = PE + 24 + if pe64 { 112 } else { 96 } + 32;
                    put32(&mut bytes, certificate + field, 1);
                    rejection_preserves(&bytes, "signed PE");
                }
            }
        }
    }

    #[test]
    fn malformed_pe_headers_and_sections_reject_without_publication() {
        let original = fixture(false, true, 0);
        for length in [0, 2, 63, PE + 23, PE + 24 + 223, RAW - 1] {
            rejection_preserves(&original[..length], "invalid PE");
        }
        let optional = PE + 24;
        let section = optional + 224;
        for (offset, value, width) in [
            (0, 0, 2),
            (0x3c, 63, 4),
            (PE, 0, 4),
            (PE + 22, 0, 2),
            (PE + 6, 0, 2),
            (PE + 6, 97, 2),
            (PE + 20, 1, 2),
            (PE + 20, 95, 2),
            (optional, 0x107, 2),
            (optional + 92, u32::MAX, 4),
            (optional + 60, (section + 40 - 1) as u32, 4),
            (optional + 60, u32::MAX, 4),
            (optional + 16, 64, 4),
            (section + 20, 64, 4),
            (section + 20, u32::MAX, 4),
            (section + 16, u32::MAX, 4),
            (8, 0, 2),
            (8, u16::MAX as u32, 2),
            (6, u16::MAX as u32, 2),
        ] {
            let mut bytes = original.clone();
            if width == 2 {
                put16(&mut bytes, offset, value as u16);
            } else {
                put32(&mut bytes, offset, value);
            }
            rejection_preserves(&bytes, "invalid PE");
        }
        let mut bytes = original;
        put32(&mut bytes, 0x3c, u32::MAX);
        rejection_preserves(&bytes, "unsupported PE bounds");
    }

    #[test]
    fn pe64_optional_header_and_directory_bounds_reject() {
        let mut bytes = fixture(true, false, 0);
        put16(&mut bytes, PE + 20, 111);
        rejection_preserves(&bytes, "invalid PE");
        let mut bytes = fixture(true, false, 0);
        put32(&mut bytes, PE + 24 + 108, u32::MAX);
        rejection_preserves(&bytes, "invalid PE");
    }

    #[test]
    fn malformed_rich_checksum_padding_pairs_and_missing_markers_reject() {
        let original = fixture(false, true, 0);
        for offset in [
            START,
            START + 4,
            START + 8,
            START + 12,
            START + 16,
            START + 40,
            START + 44,
        ] {
            let mut bytes = original.clone();
            bytes[offset] ^= 1;
            rejection_preserves(&bytes, "Rich");
        }
        let mut bytes = original.clone();
        bytes[START + 40..START + 48].fill(0);
        let key = dword(&original, START + 44);
        put32(&mut bytes, START + 36, RICH);
        put32(&mut bytes, START + 40, key);
        rejection_preserves(&bytes, "Rich");
        let mut bytes = fixture(false, false, 0);
        put32(&mut bytes, PE - 4, RICH);
        rejection_preserves(&bytes, "Rich");
        let mut bytes = fixture(false, false, 0);
        bytes[START + 1..START + 5].copy_from_slice(b"Rich");
        rejection_preserves(&bytes, "Rich");
    }

    #[test]
    fn rich_cannot_overlap_dos_paragraphs_or_relocations() {
        for relocation in [false, true] {
            let mut bytes = fixture(false, false, 0);
            if relocation {
                put16(&mut bytes, 6, 4);
                put16(&mut bytes, 0x18, START as u16);
            } else {
                put16(&mut bytes, 8, (START / 16 + 1) as u16);
            }
            install_rich(&mut bytes, START, &RECORDS);
            rejection_preserves(&bytes, "Rich");
        }
    }

    #[test]
    fn multiple_valid_records_and_external_malformed_markers_reject() {
        let mut bytes = fixture(false, true, 0);
        install_rich(&mut bytes, 0x100, &RECORDS);
        rejection_preserves(&bytes, "ambiguous Rich");
        let mut bytes = fixture(false, true, 0);
        put32(&mut bytes, 0x100, RICH);
        rejection_preserves(&bytes, "Rich");
    }

    #[test]
    fn incidental_rich_and_dans_words_inside_encoded_records_are_not_boundaries() {
        let dir = FixtureDir::new();
        let mut bytes = fixture(false, false, 0);
        let key = 0x12345678;
        let first = RICH ^ key;
        let second = DANS ^ key;
        let base = fixture_key(&bytes, START, &[]);
        let third = key
            .wrapping_sub(base)
            .wrapping_sub(first)
            .wrapping_sub(second);
        let span = install_rich(&mut bytes, START, &[(first, 0), (second, 0), (third, 0)]);
        assert_eq!(dword(&bytes, span.end - 4), key);
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        fs::write(&source, &bytes).unwrap();
        assert_eq!(
            copy_stripped(&source, &output).unwrap(),
            StripOutcome::Stripped {
                offset: START as u64,
                bytes: span.len() as u64,
                checksum_updated: false,
            }
        );
        let stripped = fs::read(output).unwrap();
        assert!(stripped[span.clone()].iter().all(|&byte| byte == 0));
        assert_eq!(&stripped[..span.start], &bytes[..span.start]);
        assert_eq!(&stripped[span.end..], &bytes[span.end..]);
    }

    #[test]
    fn candidate_and_scan_limits_reject_before_publication() {
        let mut bytes = fixture(false, false, 0);
        for at in (64..64 + 65 * 4).step_by(4) {
            put32(&mut bytes, at, RICH);
        }
        rejection_preserves(&bytes, "unsupported Rich bounds");
        let mut bytes = fixture(false, false, 0);
        put32(&mut bytes, 0x3c, MAX_DOS_BYTES as u32 + 1);
        rejection_preserves(&bytes, "unsupported PE bounds");
    }

    #[test]
    fn maximum_dos_bound_and_streaming_patch_across_copy_chunks() {
        let dir = FixtureDir::new();
        let base = fixture(false, false, 0);
        let shift = MAX_DOS_BYTES - PE;
        let raw = RAW + shift;
        let mut bytes = vec![0; base.len() + shift];
        bytes[..PE].copy_from_slice(&base[..PE]);
        bytes[MAX_DOS_BYTES..].copy_from_slice(&base[PE..]);
        put32(&mut bytes, 0x3c, MAX_DOS_BYTES as u32);
        put32(&mut bytes, MAX_DOS_BYTES + 24 + 60, raw as u32);
        put32(&mut bytes, MAX_DOS_BYTES + 24 + 16, 0x200000);
        put32(&mut bytes, MAX_DOS_BYTES + 24 + 56, 0x201000);
        let section = MAX_DOS_BYTES + 24 + 224;
        put32(&mut bytes, section + 12, 0x200000);
        put32(&mut bytes, section + 20, raw as u32);
        let span = install_rich(&mut bytes, 64 * 1024 - 20, &RECORDS);
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        fs::write(&source, &bytes).unwrap();
        assert_eq!(
            copy_stripped(&source, &output).unwrap(),
            StripOutcome::Stripped {
                offset: span.start as u64,
                bytes: span.len() as u64,
                checksum_updated: false,
            }
        );
        assert_eq!(fs::read(&source).unwrap(), bytes);
        bytes[span].fill(0);
        assert_eq!(fs::read(&output).unwrap(), bytes);
    }

    #[test]
    fn oversized_file_length_rejects_before_reading() {
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let bytes = fixture(false, true, 0);
        fs::write(&source, &bytes).unwrap();
        let mut file = File::open(&source).unwrap();
        let error = read_header(&mut file, u64::from(u32::MAX) + 1)
            .err()
            .unwrap();
        assert!(error.to_string().contains("unsupported PE bounds"));
        assert_eq!(file.stream_position().unwrap(), 0);
        assert_eq!(fs::read(&source).unwrap(), bytes);
    }

    #[test]
    fn source_path_alias_and_publication_failure_preserve_files_and_cleanup() {
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let bytes = fixture(false, true, 0);
        fs::write(&source, &bytes).unwrap();
        assert!(copy_stripped(&source, &source)
            .unwrap_err()
            .to_string()
            .contains("aliases"));
        let output = dir.path("existing-directory");
        fs::create_dir(&output).unwrap();
        fs::write(output.join("sentinel"), b"keep").unwrap();
        assert!(copy_stripped(&source, &output).is_err());
        assert_eq!(fs::read(&source).unwrap(), bytes);
        assert_eq!(fs::read(output.join("sentinel")).unwrap(), b"keep");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
    }

    #[test]
    fn creating_output_parent_cannot_turn_destination_into_source() {
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("new-directory/../source.exe");
        let bytes = fixture(false, true, 0);
        fs::write(&source, &bytes).unwrap();
        let error = copy_stripped(&source, &output).unwrap_err();
        assert!(error.to_string().contains("aliases"));
        assert_eq!(fs::read(&source).unwrap(), bytes);
        assert!(fs::read_dir(&dir.0).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".lyra-rich-")
        }));
    }

    #[test]
    fn replacing_destination_hardlink_never_modifies_source_inode() {
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        let bytes = fixture(false, true, 0);
        fs::write(&source, &bytes).unwrap();
        fs::hard_link(&source, &output).unwrap();
        assert!(matches!(
            copy_stripped(&source, &output).unwrap(),
            StripOutcome::Stripped { .. }
        ));
        assert_eq!(fs::read(&source).unwrap(), bytes);
        assert_ne!(fs::read(&output).unwrap(), bytes);
    }

    #[cfg(unix)]
    #[test]
    fn staged_bytes_are_not_exposed_to_other_users() {
        use std::os::unix::fs::PermissionsExt;
        let dir = FixtureDir::new();
        let staging = Staging::create(&dir.0).unwrap();
        assert_eq!(
            staging
                .file
                .as_ref()
                .unwrap()
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }

    #[cfg(windows)]
    #[test]
    fn readonly_source_and_failed_publication_leave_no_staging_file() {
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("existing-directory");
        let bytes = fixture(true, true, 0);
        fs::write(&source, &bytes).unwrap();
        fs::create_dir(&output).unwrap();
        fs::write(output.join("sentinel"), b"keep").unwrap();
        let writable = fs::metadata(&source).unwrap().permissions();
        let mut readonly = writable.clone();
        readonly.set_readonly(true);
        fs::set_permissions(&source, readonly).unwrap();
        let result = copy_stripped(&source, &output);
        let source_still_readonly = fs::metadata(&source).unwrap().permissions().readonly();
        fs::set_permissions(&source, writable).unwrap();
        assert!(result.is_err());
        assert!(source_still_readonly);
        assert_eq!(fs::read(&source).unwrap(), bytes);
        assert_eq!(fs::read(output.join("sentinel")).unwrap(), b"keep");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn permissions_and_symlink_destinations_preserve_original_files() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        let other = dir.path("other.exe");
        let bytes = fixture(false, true, 0);
        fs::write(&source, &bytes).unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o751)).unwrap();
        symlink(&source, &output).unwrap();
        assert!(copy_stripped(&source, &output)
            .unwrap_err()
            .to_string()
            .contains("aliases"));
        fs::remove_file(&output).unwrap();
        fs::write(&other, b"other target").unwrap();
        symlink(&other, &output).unwrap();
        copy_stripped(&source, &output).unwrap();
        assert!(!fs::symlink_metadata(&output)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o751
        );
        assert_eq!(fs::read(&other).unwrap(), b"other target");
        assert_eq!(fs::read(&source).unwrap(), bytes);
    }
}
