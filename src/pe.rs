// Copyright (c) 2026 Hakai Offensive Security.
// Licensed under GNU GPL version 3 or later (see LICENSE).
// Generated-output permission: see LICENSE-EXCEPTION.md.

use crate::obfuscator::seed;
use anyhow::{bail, ensure, Context, Result};
use clap::Parser;
use rand::RngExt;
use std::ffi::OsString;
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

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Options {
    pub strip_rich_header: bool,
    pub randomize_section_names: bool,
    pub jitter_section_sizes: bool,
    pub seed: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RichOutcome {
    Absent,
    Stripped { offset: u64, bytes: u64 },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SectionOutcome {
    pub considered: usize,
    pub renamed: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum JitterOutcome {
    Unchanged {
        reason: &'static str,
    },
    Padded {
        section: usize,
        old_raw_size: u32,
        new_raw_size: u32,
        bytes_added: u32,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Report {
    pub rich: Option<RichOutcome>,
    pub sections: Option<SectionOutcome>,
    pub jitter: Option<JitterOutcome>,
    pub checksum_updated: bool,
}

struct NameChange {
    offset: usize,
    name: [u8; 8],
}

struct DwordChange {
    offset: usize,
    value: u32,
}

struct JitterPlan {
    outcome: JitterOutcome,
    changes: Option<[DwordChange; 2]>,
}

impl JitterPlan {
    fn unchanged(reason: &'static str) -> Self {
        Self {
            outcome: JitterOutcome::Unchanged { reason },
            changes: None,
        }
    }

    fn bytes_added(&self) -> u32 {
        match self.outcome {
            JitterOutcome::Padded { bytes_added, .. } => bytes_added,
            JitterOutcome::Unchanged { .. } => 0,
        }
    }
}

struct Header {
    rich: Option<Range<usize>>,
    names: Vec<NameChange>,
    section_count: usize,
    jitter: Option<JitterPlan>,
    checksum_offset: usize,
    checksum: u32,
    edits_end: usize,
}

fn eligible_name(name: &[u8]) -> bool {
    matches!(
        name,
        b".text\0\0\0"
            | b".rdata\0\0"
            | b".data\0\0\0"
            | b".bss\0\0\0\0"
            | b".pdata\0\0"
            | b".xdata\0\0"
            | b".rsrc\0\0\0"
            | b".reloc\0\0"
            | b".idata\0\0"
            | b".edata\0\0"
    )
}

const NAME_ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const NAME_SPACE: u64 = 36u64.pow(7);

fn unique_name(mut code: u64, occupied: &[[u8; 8]]) -> [u8; 8] {
    // At most 192 occupied names, versus 36^7 candidates. Walking distinct
    // candidates guarantees a free name within occupied.len() + 1 attempts.
    for _ in 0..=occupied.len() {
        let mut name = [b'.'; 8];
        let mut digits = code;
        for byte in name[1..].iter_mut().rev() {
            *byte = NAME_ALPHABET[(digits % 36) as usize];
            digits /= 36;
        }
        if !occupied.contains(&name) {
            return name;
        }
        code = (code + 1) % NAME_SPACE;
    }
    unreachable!("the bounded occupied set cannot exhaust the name space")
}

fn plan_names(table: &[u8], table_offset: usize, master: Option<u64>) -> Vec<NameChange> {
    let eligible = table
        .chunks_exact(40)
        .filter(|section| eligible_name(&section[..8]))
        .count();
    if eligible == 0 {
        return Vec::new();
    }
    let mut occupied = Vec::with_capacity(table.len() / 40 + eligible);
    occupied.extend(table.chunks_exact(40).map(|section| {
        <[u8; 8]>::try_from(&section[..8]).expect("section header has eight name bytes")
    }));
    let mut rng = seed::for_post_link(master, "pe_section_names", table);
    let mut changes = Vec::with_capacity(eligible);
    for (index, section) in table.chunks_exact(40).enumerate() {
        if eligible_name(&section[..8]) {
            let name = unique_name(rng.random_range(0..NAME_SPACE), &occupied);
            occupied.push(name);
            changes.push(NameChange {
                offset: table_offset + index * 40,
                name,
            });
        }
    }
    changes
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

fn align_up(value: u64, alignment: u64) -> u64 {
    // Callers use validated power-of-two u32 alignments and u32 values.
    (value + alignment - 1) & !(alignment - 1)
}

fn plan_jitter(
    headers: &[u8],
    optional_size: usize,
    optional_offset: usize,
    length: u64,
    master: Option<u64>,
) -> Result<JitterPlan> {
    let file_alignment = u64::from(dword(headers, 36));
    let section_alignment = u64::from(dword(headers, 32));
    ensure!(
        file_alignment.is_power_of_two() && (512..=65536).contains(&file_alignment),
        "unsupported PE jitter geometry: FileAlignment must be a power of two in 512..=65536"
    );
    ensure!(
        section_alignment.is_power_of_two()
            && section_alignment >= 4096
            && section_alignment >= file_alignment,
        "unsupported PE jitter geometry: SectionAlignment must be paged and at least FileAlignment"
    );
    let size_of_headers = u64::from(dword(headers, 60));
    let size_of_image = u64::from(dword(headers, 56));
    let mapped_headers = align_up(size_of_headers, section_alignment);
    ensure!(
        size_of_headers % file_alignment == 0
            && size_of_image % section_alignment == 0
            && mapped_headers <= size_of_image,
        "invalid PE jitter geometry: unaligned or out-of-bounds headers/image"
    );
    ensure!(
        u64::from(dword(headers, 16)) < size_of_image,
        "invalid PE jitter geometry: entry point exceeds image bounds"
    );
    let table = &headers[optional_size..];
    let mut raw_ranges = [(0u64, 0u64); 96];
    let mut virtual_ranges = [(0u64, 0u64); 96];
    let mut raw_tail = None;
    let mut virtual_tail = None;
    let mut raw_end = 0;
    let mut virtual_end = 0;
    for (index, section) in table.chunks_exact(40).enumerate() {
        let raw_size = u64::from(dword(section, 16));
        let raw_start = u64::from(dword(section, 20));
        if raw_size != 0 {
            let end = raw_start + raw_size;
            ensure!(
                raw_start % file_alignment == 0
                    && raw_size % file_alignment == 0
                    && raw_start >= size_of_headers
                    && end <= length,
                "invalid PE jitter geometry: unaligned or out-of-bounds raw section"
            );
            ensure!(
                raw_ranges[..index]
                    .iter()
                    .all(|&(start, previous_end)| end <= start || raw_start >= previous_end),
                "invalid PE jitter geometry: overlapping raw sections"
            );
            raw_ranges[index] = (raw_start, end);
            if end > raw_end {
                raw_end = end;
                raw_tail = Some(index);
            }
        }
        let virtual_size = u64::from(dword(section, 8));
        let span = align_up(virtual_size.max(raw_size), section_alignment);
        if span != 0 {
            let start = u64::from(dword(section, 12));
            let end = start + span;
            ensure!(
                start % section_alignment == 0
                    && start >= mapped_headers
                    && end <= size_of_image,
                "invalid PE jitter geometry: unaligned, overflowing or out-of-bounds virtual section"
            );
            ensure!(
                virtual_ranges[..index]
                    .iter()
                    .all(|&(previous_start, previous_end)| {
                        end <= previous_start || start >= previous_end
                    }),
                "invalid PE jitter geometry: overlapping virtual sections"
            );
            virtual_ranges[index] = (start, end);
            if end > virtual_end {
                virtual_end = end;
                virtual_tail = Some(index);
            }
        }
    }
    let Some(index) = raw_tail else {
        return Ok(JitterPlan::unchanged("no-terminal-data-section"));
    };
    if raw_end < length {
        return Ok(JitterPlan::unchanged("overlay"));
    }
    let section = &table[index * 40..index * 40 + 40];
    let virtual_size = u64::from(dword(section, 8));
    let raw_size = u64::from(dword(section, 16));
    let flags = dword(section, 36);
    if virtual_tail != Some(index)
        || !matches!(
            &section[..8],
            b".rdata\0\0"
                | b".data\0\0\0"
                | b".pdata\0\0"
                | b".xdata\0\0"
                | b".rsrc\0\0\0"
                | b".reloc\0\0"
                | b".idata\0\0"
                | b".edata\0\0"
        )
        || flags & 0x40 == 0
        || flags & (0x20 | 0x80 | 0x20000000) != 0
        || virtual_size == 0
        || virtual_size > raw_size
    {
        return Ok(JitterPlan::unchanged("no-terminal-data-section"));
    }
    let canonical_raw = align_up(virtual_size, file_alignment);
    let mapped_span = virtual_ranges[index].1 - virtual_ranges[index].0;
    let max_raw = mapped_span
        .min(canonical_raw + 4096)
        // SectionAlignment may exceed the loader's 4 KiB page granularity.
        // Never make another page raw-backed, even inside the same allocation.
        .min(align_up(raw_size, 4096))
        .min(raw_size + (u64::from(u32::MAX) - length));
    let available = max_raw.saturating_sub(raw_size) / file_alignment;
    if available == 0 {
        return Ok(JitterPlan::unchanged("no-padding-room"));
    }
    let mut rng = seed::for_post_link(master, "pe_section_size_jitter", table);
    let delta = (rng.random_range(1..=available) * file_alignment) as u32;
    let new_raw_size = raw_size as u32 + delta;
    let initialized = dword(headers, 8)
        .checked_add(delta)
        .context("invalid PE jitter geometry: SizeOfInitializedData overflow")?;
    Ok(JitterPlan {
        outcome: JitterOutcome::Padded {
            section: index,
            old_raw_size: raw_size as u32,
            new_raw_size,
            bytes_added: delta,
        },
        changes: Some([
            DwordChange {
                offset: optional_offset + optional_size + index * 40 + 16,
                value: new_raw_size,
            },
            DwordChange {
                offset: optional_offset + 8,
                value: initialized,
            },
        ]),
    })
}

fn read_header(file: &mut File, length: u64, options: Options) -> Result<Header> {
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

    let dos = if options.strip_rich_header {
        let mut dos = vec![0; pe];
        dos[..64].copy_from_slice(&dos_header);
        file.read_exact(&mut dos[64..])
            .context("reading bounded PE DOS area")?;
        Some(dos)
    } else {
        file.seek(SeekFrom::Start(pe as u64))
            .context("seeking PE signature")?;
        None
    };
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
            "signed PE input: certificate table is nonzero; apply PE cleanup before signing"
        );
    }
    if options.randomize_section_names || options.jitter_section_sizes {
        ensure!(
            matches!(word(&headers, 68), 2 | 3) && word(&coff, 22) & 0x1000 == 0,
            "unsupported PE section edits: only native user-mode GUI/CUI images are supported"
        );
        if directories > 14 {
            let clr = directory_start + 14 * 8;
            ensure!(
                dword(&headers, clr) == 0 && dword(&headers, clr + 4) == 0,
                "unsupported PE section edits: managed/CLR images are not supported"
            );
        }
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
        rich: dos
            .as_deref()
            .map(|dos| find_rich(dos, dos_end, relocations))
            .transpose()?
            .flatten(),
        names: if options.randomize_section_names {
            plan_names(
                &headers[optional_size..],
                pe + 24 + optional_size,
                options.seed,
            )
        } else {
            Vec::new()
        },
        section_count: sections,
        jitter: options
            .jitter_section_sizes
            .then(|| plan_jitter(&headers, optional_size, pe + 24, length, options.seed))
            .transpose()?,
        checksum_offset: pe + 24 + 64,
        checksum: dword(&headers, 64),
        edits_end: table_end,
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
            let path = parent.join(format!(".lyra-pe-{}-{serial}.tmp", std::process::id()));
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
                Err(error) => return Err(error).context("creating sibling PE output staging file"),
            }
        }
        bail!("could not create unique PE output staging file after 16 collisions")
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

fn patch_overlap(bytes: &mut [u8], offset: u64, patch_offset: usize, patch: &[u8]) {
    let start = offset.max(patch_offset as u64);
    let end = (offset + bytes.len() as u64).min(patch_offset as u64 + patch.len() as u64);
    if start < end {
        bytes[(start - offset) as usize..(end - offset) as usize].copy_from_slice(
            &patch[(start - patch_offset as u64) as usize..(end - patch_offset as u64) as usize],
        );
    }
}

/// Apply selected post-link metadata edits in one validated, staged PE copy.
/// Rich parsing is conditional; section naming never interprets or changes it.
/// Signed images are rejected and source/output aliases cannot be published.
pub(crate) fn copy_processed(source: &Path, output: &Path, options: Options) -> Result<Report> {
    let mut input =
        File::open(source).with_context(|| format!("opening PE source {}", source.display()))?;
    let metadata = input.metadata().context("reading PE source metadata")?;
    ensure!(
        metadata.is_file(),
        "invalid PE: source is not a regular file"
    );
    let header = read_header(&mut input, metadata.len(), options)?;
    let source_path = fs::canonicalize(source).context("resolving PE source path")?;
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).context("creating PE output directory")?;
    // Creating a missing component can make `new/../source.exe` resolve to
    // the original. Check the final path after its parents exist, before staging.
    match fs::canonicalize(output) {
        Ok(path) => ensure!(path != source_path, "PE output aliases the source path"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("resolving PE output path"),
    }
    let mut staging = Staging::create(parent)?;
    let file = staging.file.as_mut().expect("new staging file is open");
    input
        .seek(SeekFrom::Start(0))
        .context("rewinding PE source")?;
    let bytes_added = header.jitter.as_ref().map_or(0, JitterPlan::bytes_added);
    let update_checksum = (header.rich.is_some() || !header.names.is_empty() || bytes_added != 0)
        && header.checksum != 0;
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
        if copied < header.edits_end as u64 {
            if let Some(span) = &header.rich {
                zero_overlap(bytes, copied, span);
            }
            for change in &header.names {
                patch_overlap(bytes, copied, change.offset, &change.name);
            }
            if let Some(changes) = header
                .jitter
                .as_ref()
                .and_then(|plan| plan.changes.as_ref())
            {
                for change in changes {
                    patch_overlap(bytes, copied, change.offset, &change.value.to_le_bytes());
                }
            }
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
    if bytes_added != 0 {
        let zeros = &mut buffer[..bytes_added as usize];
        zeros.fill(0);
        file.write_all(zeros)
            .context("appending PE section padding")?;
        if update_checksum {
            checksum.update(zeros);
        }
        copied += u64::from(bytes_added);
    }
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
    fs::rename(&staging.path, output).context("atomically publishing processed PE image")?;
    staging.published = true;
    Ok(Report {
        rich: options.strip_rich_header.then(|| match header.rich {
            Some(span) => RichOutcome::Stripped {
                offset: span.start as u64,
                bytes: span.len() as u64,
            },
            None => RichOutcome::Absent,
        }),
        sections: options.randomize_section_names.then_some(SectionOutcome {
            considered: header.section_count,
            renamed: header.names.len(),
        }),
        jitter: header.jitter.map(|plan| plan.outcome),
        checksum_updated: update_checksum,
    })
}

pub(crate) fn print_report(report: &Report) {
    if let Some(rich) = &report.rich {
        match rich {
            RichOutcome::Absent => tracing::info!(
                target: "lyra::pe",
                "rich header: absent; no rich bytes changed"
            ),
            RichOutcome::Stripped { offset, bytes } => tracing::info!(
                target: "lyra::pe",
                status = "ok",
                "rich header: stripped {bytes} bytes at file offset 0x{offset:x} (pe checksum updated: {})",
                report.checksum_updated,
            ),
        }
    }
    if let Some(sections) = &report.sections {
        tracing::info!(
            target: "lyra::pe",
            status = "ok",
            "pe section names: renamed {}/{} sections; preserved {} names (pe checksum updated: {})",
            sections.renamed,
            sections.considered,
            sections.considered - sections.renamed,
            report.checksum_updated,
        );
    }
    if let Some(jitter) = &report.jitter {
        match jitter {
            JitterOutcome::Unchanged { reason } => {
                tracing::info!(
                    target: "lyra::pe",
                    status = "skip",
                    "pe section-size jitter: unchanged ({reason})"
                );
            }
            JitterOutcome::Padded {
                section,
                old_raw_size,
                new_raw_size,
                bytes_added,
            } => {
                tracing::info!(
                    target: "lyra::pe",
                    status = "ok",
                    "pe section-size jitter: added {bytes_added} bytes to section {section} (raw size {old_raw_size} -> {new_raw_size}; pe checksum updated: {})",
                    report.checksum_updated,
                );
            }
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "lyra pe",
    version,
    about = "Apply validated post-link Windows PE metadata operations transactionally"
)]
struct PeArgs {
    /// Input unsigned Windows PE executable or DLL
    #[arg(long, value_name = "FILE")]
    input: PathBuf,
    /// Output PE file path (must not alias --input)
    #[arg(long, value_name = "FILE")]
    output: PathBuf,
    /// Strip validated MSVC Rich header metadata before signing
    #[arg(long)]
    strip_rich_header: bool,
    /// Randomize canonical Windows PE section names before signing
    #[arg(long)]
    randomize_section_names: bool,
    /// Add bounded aligned zero padding to an eligible terminal PE data section
    #[arg(long)]
    jitter_section_sizes: bool,
    /// Deterministic seed for PE section-name randomization and size jitter
    #[arg(long, value_name = "U64")]
    seed: Option<u64>,
}

pub(crate) fn run(raw: &[OsString]) -> Result<()> {
    let args = match PeArgs::try_parse_from(
        std::iter::once(OsString::from("lyra pe")).chain(raw.iter().cloned()),
    ) {
        Ok(args) => args,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            error.exit()
        }
        Err(error) => return Err(error.into()),
    };
    ensure!(
        args.strip_rich_header || args.randomize_section_names || args.jitter_section_sizes,
        "select at least one PE operation: --strip-rich-header, --randomize-section-names, or --jitter-section-sizes"
    );
    let report = copy_processed(
        &args.input,
        &args.output,
        Options {
            strip_rich_header: args.strip_rich_header,
            randomize_section_names: args.randomize_section_names,
            jitter_section_sizes: args.jitter_section_sizes,
            seed: args.seed,
        },
    )?;
    print_report(&report);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RICH_OPTIONS: Options = Options {
        strip_rich_header: true,
        randomize_section_names: false,
        jitter_section_sizes: false,
        seed: None,
    };

    fn strip(source: &Path, output: &Path) -> Result<Report> {
        copy_processed(source, output, RICH_OPTIONS)
    }

    fn rich_report(span: Option<(u64, u64)>, checksum_updated: bool) -> Report {
        Report {
            rich: Some(match span {
                Some((offset, bytes)) => RichOutcome::Stripped { offset, bytes },
                None => RichOutcome::Absent,
            }),
            sections: None,
            jitter: None,
            checksum_updated,
        }
    }

    const STANDARD_NAMES: [[u8; 8]; 10] = [
        *b".text\0\0\0",
        *b".rdata\0\0",
        *b".data\0\0\0",
        *b".bss\0\0\0\0",
        *b".pdata\0\0",
        *b".xdata\0\0",
        *b".rsrc\0\0\0",
        *b".reloc\0\0",
        *b".idata\0\0",
        *b".edata\0\0",
    ];
    const PRESERVED_NAMES: [[u8; 8]; 6] = [
        *b".tls\0\0\0\0",
        *b".CRT\0\0\0\0",
        *b".custom1",
        *b"/4\0\0\0\0\0\0",
        *b".TEXT\0\0\0",
        *b".text\0XY",
    ];

    fn names_fixture(pe64: bool, rich: bool, names: &[[u8; 8]], checksum: u32) -> (Vec<u8>, usize) {
        let base = fixture(pe64, rich, checksum);
        let table = PE + 24 + if pe64 { 240 } else { 224 };
        let raw = 0x2000;
        let mut bytes = vec![0; raw + 0x205];
        bytes[..table].copy_from_slice(&base[..table]);
        bytes[raw..].copy_from_slice(&base[RAW..]);
        put16(&mut bytes, PE + 6, names.len() as u16);
        put32(&mut bytes, PE + 24 + 60, raw as u32);
        put32(&mut bytes, PE + 24 + 16, 0x10000);
        put32(&mut bytes, PE + 24 + 56, (17 + names.len() as u32) * 0x1000);
        for (index, name) in names.iter().enumerate() {
            let at = table + index * 40;
            bytes[at..at + 8].copy_from_slice(name);
            put32(&mut bytes, at + 12, 0x10000 + index as u32 * 0x1000);
            if index == 0 {
                put32(&mut bytes, at + 8, 0x200);
                put32(&mut bytes, at + 16, 0x200);
                put32(&mut bytes, at + 20, raw as u32);
            }
            put32(&mut bytes, at + 36, 0x60000020);
        }
        (bytes, table)
    }

    fn names_at(bytes: &[u8], table: usize, count: usize) -> Vec<[u8; 8]> {
        (0..count)
            .map(|index| {
                bytes[table + index * 40..table + index * 40 + 8]
                    .try_into()
                    .unwrap()
            })
            .collect()
    }

    fn valid_random_name(name: &[u8; 8]) -> bool {
        name[0] == b'.'
            && name[1..]
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    }

    #[test]
    fn section_names_preserve_every_other_byte_and_compose_with_rich() {
        let names: Vec<_> = STANDARD_NAMES.into_iter().chain(PRESERVED_NAMES).collect();
        for pe64 in [false, true] {
            for nonzero in [false, true] {
                for master in [Some(0), Some(1), Some(42), None] {
                    for strip_rich_header in [false, true] {
                        let dir = FixtureDir::new();
                        let source = dir.path("source.exe");
                        let output = dir.path("output.exe");
                        let (original, table) =
                            names_fixture(pe64, true, &names, u32::from(nonzero));
                        fs::write(&source, &original).unwrap();
                        let options = Options {
                            strip_rich_header,
                            randomize_section_names: true,
                            jitter_section_sizes: false,
                            seed: master,
                        };
                        let report = copy_processed(&source, &output, options).unwrap();
                        assert_eq!(
                            report.sections,
                            Some(SectionOutcome {
                                considered: 16,
                                renamed: 10
                            })
                        );
                        assert_eq!(report.checksum_updated, nonzero);
                        assert_eq!(report.jitter, None);
                        assert_eq!(
                            report.rich,
                            strip_rich_header.then_some(RichOutcome::Stripped {
                                offset: START as u64,
                                bytes: 48
                            })
                        );
                        let result = fs::read(&output).unwrap();
                        let generated = names_at(&result, table, names.len());
                        for index in 0..10 {
                            assert!(valid_random_name(&generated[index]));
                            assert!(!names.contains(&generated[index]));
                            assert!(!generated[..index].contains(&generated[index]));
                        }
                        assert_eq!(&generated[10..], &PRESERVED_NAMES);
                        assert_eq!(result.len(), original.len());
                        for at in 0..original.len() {
                            let in_name = (0..10).any(|index| {
                                (table + index * 40..table + index * 40 + 8).contains(&at)
                            });
                            if strip_rich_header && (START..START + 48).contains(&at) {
                                assert_eq!(result[at], 0);
                            } else if !in_name
                                && !(nonzero && (CHECKSUM..CHECKSUM + 4).contains(&at))
                            {
                                assert_eq!(result[at], original[at], "byte {at:#x}");
                            }
                        }
                        assert_eq!(
                            dword(&result, CHECKSUM),
                            if nonzero { checksum_oracle(&result) } else { 0 }
                        );
                        assert_eq!(fs::read(&source).unwrap(), original);
                        if master.is_some() {
                            let repeat = dir.path("other-output-path.exe");
                            copy_processed(&source, &repeat, options).unwrap();
                            assert_eq!(fs::read(repeat).unwrap(), result);
                        }
                        let again = dir.path("again.exe");
                        let repeated = copy_processed(&output, &again, options).unwrap();
                        assert_eq!(
                            repeated.sections,
                            Some(SectionOutcome {
                                considered: 16,
                                renamed: 0
                            })
                        );
                        assert!(!repeated.checksum_updated);
                        assert_eq!(fs::read(again).unwrap(), result);
                    }
                }
            }
        }
    }

    #[test]
    fn name_seed_ignores_timestamp_checksum_path_and_rich_selection() {
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let (original, table) = names_fixture(true, true, &STANDARD_NAMES, 0);
        let mut choices = Vec::new();
        for (index, (master, strip_rich_header)) in [(0, false), (0, true), (1, false), (42, false)]
            .into_iter()
            .enumerate()
        {
            let mut bytes = original.clone();
            put32(&mut bytes, PE + 8, 100 + index as u32);
            put32(&mut bytes, CHECKSUM, index as u32);
            fs::write(&source, bytes).unwrap();
            let output = dir.path(&format!("output-{index}.exe"));
            copy_processed(
                &source,
                &output,
                Options {
                    strip_rich_header,
                    randomize_section_names: true,
                    jitter_section_sizes: false,
                    seed: Some(master),
                },
            )
            .unwrap();
            choices.push(names_at(
                &fs::read(output).unwrap(),
                table,
                STANDARD_NAMES.len(),
            ));
        }
        assert_eq!(choices[0], choices[1]);
        assert_ne!(choices[0], choices[2]);
        assert_ne!(choices[0], choices[3]);
    }

    #[test]
    fn unknown_names_are_noops_and_names_only_never_parses_rich() {
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        let (mut bytes, _) = names_fixture(false, true, &PRESERVED_NAMES, 0x12345678);
        bytes[START + 4] ^= 1; // Malformed Rich metadata is not this operation's input.
        fs::write(&source, &bytes).unwrap();
        let options = Options {
            randomize_section_names: true,
            seed: Some(0),
            ..Options::default()
        };
        let report = copy_processed(&source, &output, options).unwrap();
        assert_eq!(report.rich, None);
        assert_eq!(
            report.sections,
            Some(SectionOutcome {
                considered: 6,
                renamed: 0
            })
        );
        assert!(!report.checksum_updated);
        assert_eq!(fs::read(&output).unwrap(), bytes);
        assert!(copy_processed(
            &source,
            &output,
            Options {
                strip_rich_header: true,
                ..options
            }
        )
        .is_err());
        assert_eq!(fs::read(&output).unwrap(), bytes);

        let (mut malformed, table) = names_fixture(true, true, &STANDARD_NAMES, 0);
        malformed[START + 4] ^= 1;
        fs::write(&source, &malformed).unwrap();
        let report = copy_processed(&source, &output, options).unwrap();
        assert_eq!(report.sections.unwrap().renamed, 10);
        let result = fs::read(&output).unwrap();
        assert_eq!(&result[..table], &malformed[..table]);

        let (absent, _) = names_fixture(true, false, &STANDARD_NAMES, 1);
        fs::write(&source, &absent).unwrap();
        let report = copy_processed(
            &source,
            &output,
            Options {
                strip_rich_header: true,
                ..options
            },
        )
        .unwrap();
        assert_eq!(report.rich, Some(RichOutcome::Absent));
        assert_eq!(report.sections.unwrap().renamed, 10);
        assert!(report.checksum_updated);
    }

    #[test]
    fn section_naming_rejects_signed_managed_and_system_images_without_publication() {
        for pe64 in [false, true] {
            let (original, _) = names_fixture(pe64, true, &STANDARD_NAMES, 0);
            let directories = PE + 24 + if pe64 { 112 } else { 96 };
            for (at, value, width) in [
                (directories + 4 * 8, 1, 4),
                (directories + 4 * 8 + 4, 1, 4),
                (directories + 14 * 8, 1, 4),
                (directories + 14 * 8 + 4, 1, 4),
                (PE + 24 + 68, 1, 2),
                (PE + 24 + 68, 10, 2),
                (PE + 22, 0x1002, 2),
            ] {
                let dir = FixtureDir::new();
                let source = dir.path("source.exe");
                let output = dir.path("output.exe");
                let mut bytes = original.clone();
                if width == 2 {
                    put16(&mut bytes, at, value as u16);
                } else {
                    put32(&mut bytes, at, value);
                }
                fs::write(&source, &bytes).unwrap();
                fs::write(&output, b"preserve existing destination").unwrap();
                for strip_rich_header in [false, true] {
                    let result = copy_processed(
                        &source,
                        &output,
                        Options {
                            strip_rich_header,
                            randomize_section_names: true,
                            jitter_section_sizes: false,
                            seed: Some(42),
                        },
                    );
                    assert!(result.is_err());
                    assert_eq!(fs::read(&source).unwrap(), bytes);
                    assert_eq!(fs::read(&output).unwrap(), b"preserve existing destination");
                    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
                }
            }
        }
    }

    #[test]
    fn duplicate_original_names_and_collision_walk_remain_unique() {
        let mut occupied = vec![unique_name(0, &[]), unique_name(NAME_SPACE - 1, &[])];
        for _ in 0..96 {
            let name = unique_name(NAME_SPACE - 1, &occupied);
            assert!(valid_random_name(&name));
            assert!(!occupied.contains(&name));
            occupied.push(name);
        }
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        let originals = [STANDARD_NAMES[0]; 96];
        let (bytes, table) = names_fixture(true, false, &originals, 0);
        fs::write(&source, bytes).unwrap();
        let report = copy_processed(
            &source,
            &output,
            Options {
                randomize_section_names: true,
                seed: Some(42),
                ..Options::default()
            },
        )
        .unwrap();
        assert_eq!(
            report.sections,
            Some(SectionOutcome {
                considered: 96,
                renamed: 96
            })
        );
        let names = names_at(&fs::read(output).unwrap(), table, 96);
        for (index, name) in names.iter().enumerate() {
            assert!(valid_random_name(name));
            assert!(!originals.contains(name) && !names[..index].contains(name));
        }
    }

    #[test]
    fn name_patch_crosses_stream_chunk_boundary_without_touching_adjacent_bytes() {
        let dir = FixtureDir::new();
        let base = fixture(false, true, 0);
        let pe = 0xff00;
        let optional_size = 228; // Valid optional-header padding puts Name at 65532.
        let table = pe + 24 + optional_size;
        let raw = 0x10400;
        let mut bytes = vec![0; raw + 0x205];
        bytes[..PE].copy_from_slice(&base[..PE]);
        bytes[pe..pe + 24 + 224].copy_from_slice(&base[PE..PE + 24 + 224]);
        bytes[table..table + 40].copy_from_slice(&base[PE + 24 + 224..PE + 24 + 224 + 40]);
        bytes[raw..].copy_from_slice(&base[RAW..]);
        put32(&mut bytes, 0x3c, pe as u32);
        put16(&mut bytes, pe + 20, optional_size as u16);
        put32(&mut bytes, pe + 24 + 60, raw as u32);
        put32(&mut bytes, pe + 24 + 16, 0x20000);
        put32(&mut bytes, pe + 24 + 56, 0x21000);
        put32(&mut bytes, table + 12, 0x20000);
        put32(&mut bytes, table + 20, raw as u32);
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        fs::write(&source, &bytes).unwrap();
        let report = copy_processed(
            &source,
            &output,
            Options {
                randomize_section_names: true,
                seed: Some(0),
                ..Options::default()
            },
        )
        .unwrap();
        assert_eq!(report.sections.unwrap().renamed, 1);
        let result = fs::read(output).unwrap();
        assert_eq!(&result[..table], &bytes[..table]);
        assert_eq!(&result[table + 8..], &bytes[table + 8..]);
        assert!(valid_random_name(
            &result[table..table + 8].try_into().unwrap()
        ));
    }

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
        checksum_oracle_at(bytes, CHECKSUM)
    }

    fn checksum_oracle_at(bytes: &[u8], checksum_offset: usize) -> u32 {
        let sum: u64 = bytes
            .iter()
            .enumerate()
            .filter(|(at, _)| !(checksum_offset..checksum_offset + 4).contains(at))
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
        let error = strip(&source, &output).unwrap_err().to_string();
        assert!(error.contains(message), "{error}");
        assert_eq!(fs::read(&source).unwrap(), bytes);
        assert_eq!(fs::read(&output).unwrap(), b"existing output");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
        let nested = dir.path("not-created/output.exe");
        assert!(strip(&source, &nested).is_err());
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
                    strip(&source, &output).unwrap(),
                    rich_report(Some((START as u64, 48)), nonzero)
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
                assert_eq!(strip(&output, &again).unwrap(), rich_report(None, false));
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
            assert_eq!(strip(&source, &output).unwrap(), rich_report(None, false));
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
            strip(&source, &output).unwrap(),
            rich_report(Some((START as u64, span.len() as u64)), false)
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
            strip(&source, &output).unwrap(),
            rich_report(Some((span.start as u64, span.len() as u64)), false)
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
        let error = read_header(&mut file, u64::from(u32::MAX) + 1, RICH_OPTIONS)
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
        assert!(strip(&source, &source)
            .unwrap_err()
            .to_string()
            .contains("aliases"));
        let output = dir.path("existing-directory");
        fs::create_dir(&output).unwrap();
        fs::write(output.join("sentinel"), b"keep").unwrap();
        assert!(strip(&source, &output).is_err());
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
        let error = strip(&source, &output).unwrap_err();
        assert!(error.to_string().contains("aliases"));
        assert_eq!(fs::read(&source).unwrap(), bytes);
        assert!(fs::read_dir(&dir.0).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".lyra-pe-")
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
            strip(&source, &output).unwrap().rich,
            Some(RichOutcome::Stripped { .. })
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
        let result = strip(&source, &output);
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
        assert!(strip(&source, &output)
            .unwrap_err()
            .to_string()
            .contains("aliases"));
        fs::remove_file(&output).unwrap();
        fs::write(&other, b"other target").unwrap();
        symlink(&other, &output).unwrap();
        strip(&source, &output).unwrap();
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

    const JITTER_OPTIONS: Options = Options {
        strip_rich_header: false,
        randomize_section_names: false,
        jitter_section_sizes: true,
        seed: Some(0),
    };

    fn jitter_fixture(pe64: bool, checksum: u32) -> (Vec<u8>, usize) {
        let mut bytes = fixture(pe64, true, checksum);
        bytes.resize(RAW + 0x400, 0x5a);
        let table = PE + 24 + if pe64 { 240 } else { 224 };
        put16(&mut bytes, PE + 6, 2);
        put32(&mut bytes, PE + 24 + 8, 0x200);
        put32(&mut bytes, PE + 24 + 56, 0x3000);
        let tail = table + 40;
        bytes[tail..tail + 8].copy_from_slice(b".data\0\0\0");
        put32(&mut bytes, tail + 8, 0x180);
        put32(&mut bytes, tail + 12, 0x2000);
        put32(&mut bytes, tail + 16, 0x200);
        put32(&mut bytes, tail + 20, (RAW + 0x200) as u32);
        put32(&mut bytes, tail + 36, 0xc0000040);
        (bytes, table)
    }

    // Independent division-based loader allocation oracle.
    fn mapped_spans(bytes: &[u8], optional: usize, table: usize) -> Vec<(u64, u64)> {
        let alignment = u64::from(dword(bytes, optional + 32));
        (0..usize::from(word(bytes, optional - 18)))
            .map(|index| {
                let at = table + index * 40;
                let size = u64::from(dword(bytes, at + 8).max(dword(bytes, at + 16)));
                let start = u64::from(dword(bytes, at + 12));
                (start, start + size.div_ceil(alignment) * alignment)
            })
            .collect()
    }

    fn assert_padding(
        original: &[u8],
        result: &[u8],
        report: &Report,
        options: Options,
        pe: usize,
        table: usize,
    ) -> u32 {
        let Some(JitterOutcome::Padded {
            section,
            old_raw_size,
            new_raw_size,
            bytes_added,
        }) = report.jitter.as_ref()
        else {
            panic!("expected positive padding, got {:?}", report.jitter);
        };
        let optional = pe + 24;
        let at = table + section * 40;
        let alignment = dword(original, optional + 36);
        let canonical = dword(original, at + 8).div_ceil(alignment) * alignment;
        assert!(*bytes_added > 0 && *bytes_added <= 4096);
        assert_eq!(bytes_added % alignment, 0);
        assert_eq!(*old_raw_size, dword(original, at + 16));
        assert_eq!(*new_raw_size, old_raw_size + bytes_added);
        assert!(*new_raw_size <= canonical + 4096);
        assert_eq!(old_raw_size.div_ceil(4096), new_raw_size.div_ceil(4096));
        assert_eq!(dword(result, at + 16), *new_raw_size);
        assert_eq!(result.len(), original.len() + *bytes_added as usize);
        assert!(result[original.len()..].iter().all(|&byte| byte == 0));
        assert_eq!(
            dword(result, optional + 8),
            dword(original, optional + 8) + bytes_added
        );
        assert_eq!(
            mapped_spans(original, optional, table),
            mapped_spans(result, optional, table)
        );
        let checksum_at = optional + 64;
        let nonzero = dword(original, checksum_at) != 0;
        assert_eq!(report.checksum_updated, nonzero);
        assert_eq!(
            dword(result, checksum_at),
            if nonzero {
                checksum_oracle_at(result, checksum_at)
            } else {
                0
            }
        );
        let count = usize::from(word(original, pe + 6));
        for offset in 0..original.len() {
            let name = options.randomize_section_names
                && (0..count)
                    .any(|index| (table + index * 40..table + index * 40 + 8).contains(&offset));
            let rich = options.strip_rich_header && (START..START + 48).contains(&offset);
            if rich {
                assert_eq!(result[offset], 0);
            } else if !name
                && !(at + 16..at + 20).contains(&offset)
                && !(optional + 8..optional + 12).contains(&offset)
                && !(nonzero && (checksum_at..checksum_at + 4).contains(&offset))
            {
                assert_eq!(result[offset], original[offset], "byte {offset:#x}");
            }
        }
        *bytes_added
    }

    #[test]
    fn jitter_padding_preserves_payload_mapping_and_checksums_and_composes() {
        for pe64 in [false, true] {
            for checksum in [0, 0x12345678] {
                for seed in [Some(0), Some(1), Some(42), None] {
                    let dir = FixtureDir::new();
                    let source = dir.path("source.exe");
                    let output = dir.path("output.exe");
                    let (original, table) = jitter_fixture(pe64, checksum);
                    fs::write(&source, &original).unwrap();
                    let mut baseline = None;
                    let mut named = None;
                    for (strip_rich_header, randomize_section_names) in
                        [(false, false), (true, false), (false, true), (true, true)]
                    {
                        let options = Options {
                            strip_rich_header,
                            randomize_section_names,
                            seed,
                            ..JITTER_OPTIONS
                        };
                        let report = copy_processed(&source, &output, options).unwrap();
                        let result = fs::read(&output).unwrap();
                        assert_eq!(
                            report.rich,
                            strip_rich_header.then_some(RichOutcome::Stripped {
                                offset: START as u64,
                                bytes: 48,
                            })
                        );
                        assert_eq!(
                            report.sections,
                            randomize_section_names.then_some(SectionOutcome {
                                considered: 2,
                                renamed: 2,
                            })
                        );
                        let delta = assert_padding(&original, &result, &report, options, PE, table);
                        if seed.is_some() {
                            if let Some(previous) = baseline {
                                assert_eq!(delta, previous);
                            }
                            baseline = Some(delta);
                            let repeat = dir.path("repeat.exe");
                            copy_processed(&source, &repeat, options).unwrap();
                            assert_eq!(fs::read(repeat).unwrap(), result);
                            if randomize_section_names {
                                let generated = names_at(&result, table, 2);
                                if let Some(previous) = &named {
                                    assert_eq!(&generated, previous);
                                }
                                named = Some(generated);
                                copy_processed(
                                    &source,
                                    &output,
                                    Options {
                                        jitter_section_sizes: false,
                                        ..options
                                    },
                                )
                                .unwrap();
                                assert_eq!(
                                    names_at(&fs::read(&output).unwrap(), table, 2),
                                    named.clone().unwrap()
                                );
                            }
                        }
                        assert_eq!(fs::read(&source).unwrap(), original);
                    }
                }
            }
        }
    }

    fn assert_jitter_unchanged(bytes: &[u8], reason: &'static str) {
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        fs::write(&source, bytes).unwrap();
        let report = copy_processed(&source, &output, JITTER_OPTIONS).unwrap();
        assert_eq!(report.jitter, Some(JitterOutcome::Unchanged { reason }));
        assert!(!report.checksum_updated);
        assert_eq!(fs::read(output).unwrap(), bytes);
        assert_eq!(fs::read(source).unwrap(), bytes);
    }

    #[test]
    fn jitter_uses_only_exact_standard_initialized_data_tail() {
        for pe64 in [false, true] {
            let (original, table) = jitter_fixture(pe64, 1);
            let tail = table + 40;
            for name in STANDARD_NAMES.into_iter().chain(PRESERVED_NAMES).chain([
                *b".data\0XY",
                *b".DATA\0\0\0",
                *b".rdata$x",
            ]) {
                let mut bytes = original.clone();
                bytes[tail..tail + 8].copy_from_slice(&name);
                if STANDARD_NAMES[1..].contains(&name) && name != *b".bss\0\0\0\0" {
                    let dir = FixtureDir::new();
                    let source = dir.path("source.exe");
                    let output = dir.path("output.exe");
                    fs::write(&source, &bytes).unwrap();
                    let report = copy_processed(&source, &output, JITTER_OPTIONS).unwrap();
                    assert_padding(
                        &bytes,
                        &fs::read(output).unwrap(),
                        &report,
                        JITTER_OPTIONS,
                        PE,
                        table,
                    );
                } else {
                    assert_jitter_unchanged(&bytes, "no-terminal-data-section");
                }
            }
            for flags in [0xc0000000, 0xc0000060, 0xc00000c0, 0xe0000040] {
                let mut bytes = original.clone();
                put32(&mut bytes, tail + 36, flags);
                assert_jitter_unchanged(&bytes, "no-terminal-data-section");
            }
            for virtual_size in [0, 0x201] {
                let mut bytes = original.clone();
                put32(&mut bytes, tail + 8, virtual_size);
                assert_jitter_unchanged(&bytes, "no-terminal-data-section");
            }
            // An earlier eligible section must not be selected as a fallback.
            let mut bytes = original.clone();
            bytes[table..table + 8].copy_from_slice(b".rdata\0\0");
            put32(&mut bytes, table + 36, 0x40000040);
            bytes[tail..tail + 8].copy_from_slice(b".custom1");
            assert_jitter_unchanged(&bytes, "no-terminal-data-section");
            // Physical and virtual order are independent, not table order.
            let mut bytes = original.clone();
            put32(&mut bytes, table + 12, 0x2000);
            put32(&mut bytes, tail + 12, 0x1000);
            assert_jitter_unchanged(&bytes, "no-terminal-data-section");
            let mut bytes = original.clone();
            let first: [u8; 40] = bytes[table..tail].try_into().unwrap();
            bytes.copy_within(tail..tail + 40, table);
            bytes[tail..tail + 40].copy_from_slice(&first);
            let dir = FixtureDir::new();
            let source = dir.path("source.exe");
            let output = dir.path("output.exe");
            fs::write(&source, &bytes).unwrap();
            let report = copy_processed(&source, &output, JITTER_OPTIONS).unwrap();
            assert!(matches!(
                report.jitter,
                Some(JitterOutcome::Padded { section: 0, .. })
            ));
            assert_padding(
                &bytes,
                &fs::read(output).unwrap(),
                &report,
                JITTER_OPTIONS,
                PE,
                table,
            );
        }
    }

    #[test]
    fn jitter_overlay_and_empty_raw_layout_are_noops() {
        let (mut bytes, table) = jitter_fixture(false, 1);
        bytes.extend_from_slice(b"do not consume this overlay");
        assert_jitter_unchanged(&bytes, "overlay");
        // Other selected edits still act when padding is skipped.
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        fs::write(&source, &bytes).unwrap();
        let options = Options {
            strip_rich_header: true,
            randomize_section_names: true,
            ..JITTER_OPTIONS
        };
        let report = copy_processed(&source, &output, options).unwrap();
        assert_eq!(
            report.jitter,
            Some(JitterOutcome::Unchanged { reason: "overlay" })
        );
        assert!(report.checksum_updated);
        let result = fs::read(&output).unwrap();
        copy_processed(
            &source,
            &output,
            Options {
                jitter_section_sizes: false,
                ..options
            },
        )
        .unwrap();
        assert_eq!(fs::read(output).unwrap(), result);
        assert_eq!(&result[RAW..], &bytes[RAW..]);
        let (mut bytes, _) = jitter_fixture(false, 1);
        for index in 0..2 {
            put32(&mut bytes, table + index * 40 + 16, 0);
        }
        bytes.truncate(RAW);
        assert_jitter_unchanged(&bytes, "no-terminal-data-section");
    }

    #[test]
    fn jitter_capacity_is_alignment_and_cumulative_bound_limited() {
        for (virtual_size, old_raw, section_alignment) in [
            (0x1000, 0x1000, 0x1000),
            (0x180, 0x1000, 0x2000),
            (0x180, 0x1200, 0x2000),
            (0x180, 0x1400, 0x2000),
        ] {
            let (mut bytes, table) = jitter_fixture(false, 1);
            let tail = table + 40;
            put32(&mut bytes, tail + 8, virtual_size);
            put32(&mut bytes, tail + 16, old_raw);
            put32(&mut bytes, PE + 24 + 32, section_alignment);
            put32(&mut bytes, table + 12, section_alignment);
            put32(&mut bytes, tail + 12, section_alignment * 2);
            put32(&mut bytes, PE + 24 + 56, section_alignment * 3);
            bytes.resize(RAW + 0x200 + old_raw as usize, 0x5a);
            assert_jitter_unchanged(&bytes, "no-padding-room");
        }
        let (mut bytes, table) = jitter_fixture(true, 1);
        put32(&mut bytes, PE + 24 + 32, 0x2000);
        put32(&mut bytes, table + 12, 0x2000);
        put32(&mut bytes, table + 40 + 12, 0x4000);
        put32(&mut bytes, PE + 24 + 56, 0x6000);
        let initial = bytes.clone();
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        let mut exhausted = false;
        for _ in 0..9 {
            fs::write(&source, &bytes).unwrap();
            let report = copy_processed(&source, &output, JITTER_OPTIONS).unwrap();
            let result = fs::read(&output).unwrap();
            if matches!(
                report.jitter,
                Some(JitterOutcome::Unchanged {
                    reason: "no-padding-room"
                })
            ) {
                assert_eq!(result, bytes);
                exhausted = true;
                break;
            }
            assert_padding(&bytes, &result, &report, JITTER_OPTIONS, PE, table);
            assert!(result.len() <= initial.len() + 4096);
            bytes = result;
        }
        assert!(exhausted);
        assert_eq!(dword(&bytes, table + 40 + 16), 0x1000);
        assert_eq!(
            mapped_spans(&initial, PE + 24, table),
            mapped_spans(&bytes, PE + 24, table)
        );
    }

    fn jitter_rejection_preserves(bytes: &[u8]) {
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        fs::write(&source, bytes).unwrap();
        fs::write(&output, b"keep destination").unwrap();
        for options in [
            JITTER_OPTIONS,
            Options {
                strip_rich_header: true,
                randomize_section_names: true,
                ..JITTER_OPTIONS
            },
        ] {
            assert!(copy_processed(&source, &output, options).is_err());
            assert_eq!(fs::read(&source).unwrap(), bytes);
            assert_eq!(fs::read(&output).unwrap(), b"keep destination");
            assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
            let missing = dir.path("not-created/output.exe");
            assert!(copy_processed(&source, &missing, options).is_err());
            assert!(!missing.parent().unwrap().exists());
        }
    }

    #[test]
    fn jitter_rejects_malformed_alignment_overlaps_bounds_and_aggregate_overflow() {
        for pe64 in [false, true] {
            let (original, table) = jitter_fixture(pe64, 0);
            let optional = PE + 24;
            let tail = table + 40;
            for (at, value) in [
                (optional + 36, 0),
                (optional + 36, 256),
                (optional + 36, 768),
                (optional + 36, 0x20000),
                (optional + 36, 0x2000),
                (optional + 32, 0),
                (optional + 32, 0x200),
                (optional + 32, 0x1800),
                (optional + 60, RAW as u32 + 1),
                (optional + 56, 0),
                (optional + 56, 0x3001),
                (optional + 56, 0x2000),
                (optional + 16, 0x3000),
                (tail + 20, (RAW + 1) as u32),
                (tail + 20, RAW as u32),
                (tail + 20, u32::MAX),
                (tail + 16, 0x1ff),
                (tail + 16, u32::MAX),
                (tail + 12, 0x2001),
                (tail + 12, 0x1000),
                (tail + 12, 0),
                (tail + 12, 0xfffff000),
                (tail + 8, u32::MAX),
                (optional + 8, u32::MAX),
            ] {
                let mut bytes = original.clone();
                put32(&mut bytes, at, value);
                jitter_rejection_preserves(&bytes);
            }
            // Rounded allocation, not just VirtualSize, must be disjoint.
            let mut bytes = original.clone();
            put32(&mut bytes, table + 8, 0x1001);
            jitter_rejection_preserves(&bytes);
        }
    }

    #[test]
    fn jitter_rejects_signatures_managed_and_system_images() {
        for pe64 in [false, true] {
            let (original, _) = jitter_fixture(pe64, 0);
            let directories = PE + 24 + if pe64 { 112 } else { 96 };
            for at in [
                directories + 4 * 8,
                directories + 4 * 8 + 4,
                directories + 14 * 8,
                directories + 14 * 8 + 4,
            ] {
                let mut bytes = original.clone();
                put32(&mut bytes, at, 1);
                jitter_rejection_preserves(&bytes);
            }
            for (at, value) in [(PE + 24 + 68, 1), (PE + 24 + 68, 10), (PE + 22, 0x1102)] {
                let mut bytes = original.clone();
                put16(&mut bytes, at, value);
                jitter_rejection_preserves(&bytes);
            }
        }
    }

    #[test]
    fn jitter_only_bypasses_rich_parsing_and_disabled_geometry_is_unchanged() {
        let (mut bytes, table) = jitter_fixture(false, 0);
        bytes[START + 4] ^= 1;
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        fs::write(&source, &bytes).unwrap();
        let report = copy_processed(&source, &output, JITTER_OPTIONS).unwrap();
        assert_padding(
            &bytes,
            &fs::read(&output).unwrap(),
            &report,
            JITTER_OPTIONS,
            PE,
            table,
        );
        let before = fs::read(&output).unwrap();
        assert!(copy_processed(
            &source,
            &output,
            Options {
                strip_rich_header: true,
                ..JITTER_OPTIONS
            }
        )
        .is_err());
        assert_eq!(fs::read(&output).unwrap(), before);
        put32(&mut bytes, PE + 24 + 36, 3);
        fs::write(&source, &bytes).unwrap();
        let report = copy_processed(&source, &output, Options::default()).unwrap();
        assert_eq!(
            report,
            Report {
                rich: None,
                sections: None,
                jitter: None,
                checksum_updated: false
            }
        );
        assert_eq!(fs::read(output).unwrap(), bytes);
    }

    #[test]
    fn jitter_patches_and_payload_cross_stream_boundaries() {
        // Place each four-byte size patch across a copy-chunk boundary.
        for pe in [65534 - 24 - 224 - 40 - 16, 65535 - 24 - 8] {
            let (base, old_table) = jitter_fixture(false, 1);
            let table = pe + 24 + 224;
            let raw = 0x10400;
            let mut bytes = vec![0; raw + 0x400];
            bytes[..PE].copy_from_slice(&base[..PE]);
            bytes[pe..table + 80].copy_from_slice(&base[PE..old_table + 80]);
            bytes[raw..].copy_from_slice(&base[RAW..]);
            put32(&mut bytes, 0x3c, pe as u32);
            put32(&mut bytes, pe + 24 + 60, raw as u32);
            put32(&mut bytes, pe + 24 + 16, 0x20000);
            put32(&mut bytes, pe + 24 + 56, 0x22000);
            put32(&mut bytes, table + 12, 0x20000);
            put32(&mut bytes, table + 20, raw as u32);
            put32(&mut bytes, table + 40 + 12, 0x21000);
            put32(&mut bytes, table + 40 + 20, raw as u32 + 0x200);
            let options = Options {
                strip_rich_header: true,
                randomize_section_names: true,
                ..JITTER_OPTIONS
            };
            let dir = FixtureDir::new();
            let source = dir.path("source.exe");
            let output = dir.path("output.exe");
            fs::write(&source, &bytes).unwrap();
            let report = copy_processed(&source, &output, options).unwrap();
            assert_padding(
                &bytes,
                &fs::read(output).unwrap(),
                &report,
                options,
                pe,
                table,
            );
            assert_eq!(fs::read(source).unwrap(), bytes);
        }
    }

    #[test]
    fn jitter_preserves_alias_and_publication_failure_guarantees() {
        let (bytes, _) = jitter_fixture(false, 1);
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        fs::write(&source, &bytes).unwrap();
        for output in [source.clone(), dir.path("new-directory/../source.exe")] {
            assert!(copy_processed(&source, &output, JITTER_OPTIONS)
                .unwrap_err()
                .to_string()
                .contains("aliases"));
            assert_eq!(fs::read(&source).unwrap(), bytes);
        }
        let output = dir.path("existing-directory");
        fs::create_dir(&output).unwrap();
        fs::write(output.join("sentinel"), b"keep").unwrap();
        assert!(copy_processed(&source, &output, JITTER_OPTIONS).is_err());
        assert_eq!(fs::read(output.join("sentinel")).unwrap(), b"keep");
        let hardlink = dir.path("hardlink.exe");
        fs::hard_link(&source, &hardlink).unwrap();
        let report = copy_processed(&source, &hardlink, JITTER_OPTIONS).unwrap();
        assert!(matches!(report.jitter, Some(JitterOutcome::Padded { .. })));
        assert_eq!(fs::read(&source).unwrap(), bytes);
        assert!(fs::read_dir(&dir.0).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".lyra-pe-")
        }));
    }

    #[test]
    fn jitter_larger_section_alignment_fills_only_an_existing_partial_page() {
        let (mut bytes, table) = jitter_fixture(true, 1);
        let tail = table + 40;
        put32(&mut bytes, PE + 24 + 32, 0x10000);
        put32(&mut bytes, table + 12, 0x10000);
        put32(&mut bytes, tail + 12, 0x20000);
        put32(&mut bytes, PE + 24 + 56, 0x30000);
        put32(&mut bytes, tail + 16, 0xe00);
        bytes.resize(RAW + 0x200 + 0xe00, 0x5a);
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        fs::write(&source, &bytes).unwrap();
        let report = copy_processed(&source, &output, JITTER_OPTIONS).unwrap();
        let result = fs::read(output).unwrap();
        assert_eq!(
            assert_padding(&bytes, &result, &report, JITTER_OPTIONS, PE, table),
            0x200
        );
        assert_jitter_unchanged(&result, "no-padding-room");
    }

    #[test]
    fn jitter_file_alignment_and_checksum_length_limit_bound_whole_units() {
        let (mut bytes, table) = jitter_fixture(false, 1);
        put32(&mut bytes, PE + 24 + 36, 0x400);
        put32(&mut bytes, PE + 24 + 8, 0x400);
        put32(&mut bytes, table + 16, 0x400);
        put32(&mut bytes, table + 40 + 16, 0x400);
        put32(&mut bytes, table + 40 + 20, 0x800);
        bytes.resize(0xc00, 0x5a);
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        fs::write(&source, &bytes).unwrap();
        let report = copy_processed(&source, &output, JITTER_OPTIONS).unwrap();
        assert_padding(
            &bytes,
            &fs::read(output).unwrap(),
            &report,
            JITTER_OPTIONS,
            PE,
            table,
        );

        // Exercise 32-bit length arithmetic with bounded headers, not a 4 GiB file.
        for (length, expected) in [(0xfffffc00u64, Some(512)), (0xfffffe00, None)] {
            let (mut bytes, table) = jitter_fixture(false, 0);
            put32(&mut bytes, table + 40 + 20, (length - 512) as u32);
            let plan =
                plan_jitter(&bytes[PE + 24..table + 80], 224, PE + 24, length, Some(0)).unwrap();
            match expected {
                Some(delta) => {
                    assert_eq!(plan.bytes_added(), delta);
                    assert!(length + u64::from(delta) <= u64::from(u32::MAX));
                }
                None => assert_eq!(
                    plan.outcome,
                    JitterOutcome::Unchanged {
                        reason: "no-padding-room"
                    }
                ),
            }
        }
    }

    #[test]
    fn jitter_seed_ignores_timestamp_checksum_and_output_path() {
        let (original, _) = jitter_fixture(true, 0);
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        for seed in [0, 1, 42] {
            let mut baseline = None;
            for index in 0..3 {
                let mut bytes = original.clone();
                put32(&mut bytes, PE + 8, 100 + index);
                put32(&mut bytes, CHECKSUM, index);
                fs::write(&source, &bytes).unwrap();
                let report = copy_processed(
                    &source,
                    &dir.path(&format!("output-{index}.exe")),
                    Options {
                        seed: Some(seed),
                        ..JITTER_OPTIONS
                    },
                )
                .unwrap();
                if let Some(previous) = &baseline {
                    assert_eq!(&report.jitter, previous);
                }
                baseline = Some(report.jitter);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn jitter_keeps_permissions_and_symlink_targets_intact() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let (bytes, _) = jitter_fixture(true, 1);
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        let other = dir.path("other.exe");
        fs::write(&source, &bytes).unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o551)).unwrap();
        symlink(&source, &output).unwrap();
        assert!(copy_processed(&source, &output, JITTER_OPTIONS)
            .unwrap_err()
            .to_string()
            .contains("aliases"));
        fs::remove_file(&output).unwrap();
        fs::write(&other, b"keep target").unwrap();
        symlink(&other, &output).unwrap();
        let report = copy_processed(&source, &output, JITTER_OPTIONS).unwrap();
        assert!(matches!(report.jitter, Some(JitterOutcome::Padded { .. })));
        assert_eq!(
            fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o551
        );
        assert!(!fs::symlink_metadata(&output)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(other).unwrap(), b"keep target");
        assert_eq!(fs::read(source).unwrap(), bytes);
    }

    #[cfg(windows)]
    #[test]
    fn jitter_readonly_source_failed_publication_cleans_staging() {
        let (bytes, _) = jitter_fixture(true, 1);
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("existing-directory");
        fs::write(&source, &bytes).unwrap();
        fs::create_dir(&output).unwrap();
        fs::write(output.join("sentinel"), b"keep").unwrap();
        let writable = fs::metadata(&source).unwrap().permissions();
        let mut readonly = writable.clone();
        readonly.set_readonly(true);
        fs::set_permissions(&source, readonly).unwrap();
        let result = copy_processed(&source, &output, JITTER_OPTIONS);
        let still_readonly = fs::metadata(&source).unwrap().permissions().readonly();
        fs::set_permissions(&source, writable).unwrap();
        assert!(result.is_err());
        assert!(still_readonly);
        assert_eq!(fs::read(source).unwrap(), bytes);
        assert_eq!(fs::read(output.join("sentinel")).unwrap(), b"keep");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
    }

    #[test]
    fn cli_requires_operation_and_preserves_existing_output() {
        let (bytes, _) = jitter_fixture(true, 1);
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let output = dir.path("output.exe");
        fs::write(&source, &bytes).unwrap();
        fs::write(&output, b"existing").unwrap();
        let raw = vec![
            OsString::from("--input"),
            source.as_os_str().to_os_string(),
            OsString::from("--output"),
            output.as_os_str().to_os_string(),
        ];
        let err = run(&raw).unwrap_err().to_string();
        assert!(err.contains("at least one PE operation"), "{err}");
        assert_eq!(fs::read(&output).unwrap(), b"existing");
    }

    #[test]
    fn cli_processes_composed_operations_deterministically_and_rejects_alias() {
        let (bytes, _) = jitter_fixture(true, 1);
        let dir = FixtureDir::new();
        let source = dir.path("source.exe");
        let out_a = dir.path("out_a.exe");
        let out_b = dir.path("out_b.exe");
        fs::write(&source, &bytes).unwrap();

        let alias_raw = vec![
            OsString::from("--input"),
            source.as_os_str().to_os_string(),
            OsString::from("--output"),
            source.as_os_str().to_os_string(),
            OsString::from("--strip-rich-header"),
        ];
        let err = run(&alias_raw).unwrap_err().to_string();
        assert!(err.contains("aliases"), "{err}");
        assert_eq!(fs::read(&source).unwrap(), bytes);

        for out in [&out_a, &out_b] {
            let raw = vec![
                OsString::from("--input"),
                source.as_os_str().to_os_string(),
                OsString::from("--output"),
                out.as_os_str().to_os_string(),
                OsString::from("--strip-rich-header"),
                OsString::from("--randomize-section-names"),
                OsString::from("--jitter-section-sizes"),
                OsString::from("--seed"),
                OsString::from("42"),
            ];
            run(&raw).unwrap();
        }
        let processed_a = fs::read(&out_a).unwrap();
        let processed_b = fs::read(&out_b).unwrap();
        assert_eq!(processed_a, processed_b);
        assert_ne!(processed_a, bytes);
        assert!(processed_a.len() > bytes.len());
        assert_eq!(fs::read(&source).unwrap(), bytes);
    }

    #[test]
    fn cli_rejects_ir_flags_and_non_pe_without_clobbering_output() {
        let dir = FixtureDir::new();
        let source = dir.path("not_a_pe.bin");
        let output = dir.path("output.exe");
        fs::write(&source, b"\x7fELFnot-a-pe").unwrap();
        fs::write(&output, b"keep-me").unwrap();

        let bad_flag = vec![
            OsString::from("--input"),
            source.as_os_str().to_os_string(),
            OsString::from("--output"),
            output.as_os_str().to_os_string(),
            OsString::from("--strip-rich-header"),
            OsString::from("--string-enc"),
        ];
        assert!(run(&bad_flag).is_err());
        assert_eq!(fs::read(&output).unwrap(), b"keep-me");

        let non_pe = vec![
            OsString::from("--input"),
            source.as_os_str().to_os_string(),
            OsString::from("--output"),
            output.as_os_str().to_os_string(),
            OsString::from("--strip-rich-header"),
        ];
        assert!(run(&non_pe).is_err());
        assert_eq!(fs::read(&output).unwrap(), b"keep-me");
    }
}
