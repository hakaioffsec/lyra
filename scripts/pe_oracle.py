# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent stdlib byte oracles for linked PE smoke artifacts."""

import hashlib
import re
import struct


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def rotate_left(value, count):
    count %= 32
    return ((value << count) | (value >> ((32 - count) % 32))) & 0xffffffff


def pe_headers(image):
    require(len(image) >= 64 and image[:2] == b"MZ", "oracle: missing DOS header")
    pe = struct.unpack_from("<I", image, 0x3c)[0]
    require(64 <= pe <= 1024 * 1024 and pe + 24 <= len(image), "oracle: invalid PE offset")
    require(image[pe:pe + 4] == b"PE\0\0", "oracle: missing PE signature")
    optional = pe + 24
    optional_size = struct.unpack_from("<H", image, pe + 20)[0]
    require(optional_size >= 68 and optional + optional_size <= len(image),
            "oracle: truncated optional header")
    require(struct.unpack_from("<H", image, optional)[0] in (0x10b, 0x20b),
            "oracle: unsupported optional header")
    return pe, optional + 64


def pe_machine(image):
    """Return the COFF Machine field (e.g. 0x8664 AMD64, 0xAA64 ARM64)."""
    pe, _ = pe_headers(image)
    return struct.unpack_from("<H", image, pe + 4)[0]


def rich_regions(image, pe):
    """Find checksum-authenticated records, not incidental literal Rich strings."""
    regions = []
    for trailer in range(64, pe - 7, 4):
        if image[trailer:trailer + 4] != b"Rich":
            continue
        key = struct.unpack_from("<I", image, trailer + 4)[0]
        for start in range(64, trailer - 15, 4):
            if (trailer - start - 16) % 8:
                continue
            header = struct.unpack_from("<4I", image, start)
            if tuple(word ^ key for word in header) != (0x536e6144, 0, 0, 0):
                continue
            total = start
            for index, byte in enumerate(memoryview(image)[:start]):
                if not 0x3c <= index < 0x40:
                    total += rotate_left(byte, index)
            for offset in range(start + 16, trailer, 8):
                compid, count = struct.unpack_from("<2I", image, offset)
                total += rotate_left(compid ^ key, count ^ key)
            if total & 0xffffffff == key:
                regions.append((start, trailer + 8))
    return regions


def pe_checksum(image, checksum_offset):
    """Internet-style 16-bit word sum, followed by the PE byte-length addition."""
    total = 0
    for offset in range(0, len(image), 2):
        if checksum_offset <= offset < checksum_offset + 4:
            continue
        word = image[offset]
        if offset + 1 < len(image):
            word |= image[offset + 1] << 8
        total += word
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (total + len(image)) & 0xffffffff


def compare_stripped(source, delivered, *, checksum_required):
    """Require a genuine positive transform and exact preservation everywhere else."""
    require(len(source) == len(delivered), "Rich stripping changed the file size")
    pe, checksum_offset = pe_headers(source)
    require(pe_headers(delivered) == (pe, checksum_offset), "Rich stripping moved PE headers")
    regions = rich_regions(source, pe)
    require(len(regions) == 1,
            f"positive MSVC fixture needs exactly one genuine Rich record, found {len(regions)}")
    start, end = regions[0]
    require(not rich_regions(delivered, pe), "delivered image still has a valid Rich record")
    require(not any(memoryview(delivered)[start:end]), "Rich record was not completely zeroed")
    original_checksum = struct.unpack_from("<I", source, checksum_offset)[0]
    actual_checksum = struct.unpack_from("<I", delivered, checksum_offset)[0]
    require(bool(original_checksum) == checksum_required,
            "MSVC fixture did not exercise the requested zero/nonzero checksum profile")
    if original_checksum:
        require(original_checksum == pe_checksum(source, checksum_offset), "source PE checksum is invalid")
        require(actual_checksum == pe_checksum(delivered, checksum_offset), "stripped PE checksum is invalid")
    else:
        require(actual_checksum == 0, "stripping changed a zero PE checksum")
    original, result = memoryview(source), memoryview(delivered)
    for first, last in ((0, start), (end, checksum_offset), (checksum_offset + 4, len(source))):
        require(original[first:last] == result[first:last],
                f"Rich stripping changed bytes outside its record/checksum in [{first}, {last})")
    return {"bytes": len(source), "rich_offset": start, "rich_bytes": end - start,
            "checksum_offset": checksum_offset, "source_checksum": original_checksum,
            "delivered_checksum": actual_checksum,
            "source_sha256": hashlib.sha256(source).hexdigest(),
            "delivered_sha256": hashlib.sha256(delivered).hexdigest()}


CANONICAL_NAMES = frozenset(name.encode("ascii").ljust(8, b"\0") for name in (
    ".text", ".rdata", ".data", ".bss", ".pdata", ".xdata", ".rsrc", ".reloc",
    ".idata", ".edata"))


def pe_sections(image):
    pe, _ = pe_headers(image)
    count = struct.unpack_from("<H", image, pe + 6)[0]
    optional_size = struct.unpack_from("<H", image, pe + 20)[0]
    table = pe + 24 + optional_size
    require(0 < count <= 96 and table + count * 40 <= len(image),
            "oracle: invalid section table")
    return table, tuple(bytes(image[offset:offset + 8])
                        for offset in range(table, table + count * 40, 40))


def compare_section_names(source, delivered, *, strip_rich=False, checksum_required=False):
    """Allow only eligible names, a selected Rich record and an existing checksum."""
    require(len(source) == len(delivered), "section renaming changed the file size")
    return _compare_metadata(source, delivered, randomize_names=True, strip_rich=strip_rich,
                             checksum_required=checksum_required)


def _compare_metadata(source, delivered, *, randomize_names, strip_rich, checksum_required,
                      allowed=(), changed=False):
    """Validate selected metadata and every original byte outside explicit fields."""
    allowed = list(allowed)
    pe, checksum_offset = pe_headers(source)
    require(pe_headers(delivered) == (pe, checksum_offset), "section renaming moved PE headers")
    table, original_names = pe_sections(source)
    actual_table, names = pe_sections(delivered)
    require(actual_table == table and len(names) == len(original_names),
            "section renaming moved or resized the section table")
    require(randomize_names or names == original_names, "unselected section names changed")
    generated = set()
    for index, (original, name) in enumerate(zip(original_names, names)):
        if not randomize_names or original not in CANONICAL_NAMES:
            require(name == original, f"noncanonical section name {index} changed")
            continue
        require(re.fullmatch(rb"\.[a-z0-9]{7}", name) is not None,
                f"section {index} does not have an eight-byte generated name")
        require(name not in original_names and name not in generated,
                f"section {index} reused an original or generated name")
        generated.add(name)
        allowed.append((table + index * 40, table + index * 40 + 8))
    rich_offset, rich_bytes = None, 0
    if strip_rich:
        regions = rich_regions(source, pe)
        require(len(regions) <= 1, "oracle: ambiguous original Rich records")
        if regions:
            start, end = regions[0]
            require(not any(memoryview(delivered)[start:end]), "Rich record was not completely zeroed")
            rich_offset, rich_bytes = start, end - start
            allowed.append((start, end))
        require(not rich_regions(delivered, pe), "delivered image still has a valid Rich record")
    original_checksum = struct.unpack_from("<I", source, checksum_offset)[0]
    actual_checksum = struct.unpack_from("<I", delivered, checksum_offset)[0]
    require(bool(original_checksum) == checksum_required,
            "fixture did not exercise the requested zero/nonzero checksum profile")
    changed = changed or bool(generated or rich_bytes)
    if original_checksum:
        require(original_checksum == pe_checksum(source, checksum_offset), "source PE checksum is invalid")
        require(actual_checksum == pe_checksum(delivered, checksum_offset), "delivered PE checksum is invalid")
        if changed:
            allowed.append((checksum_offset, checksum_offset + 4))
    else:
        require(actual_checksum == 0, "section renaming changed a zero PE checksum")
    cursor = 0
    original_view, actual_view = memoryview(source), memoryview(delivered)
    for first, last in sorted(allowed):
        require(first >= cursor, "oracle: overlapping permitted mutation regions")
        require(original_view[cursor:first] == actual_view[cursor:first],
                f"PE processing changed forbidden bytes in [{cursor}, {first})")
        cursor = last
    require(original_view[cursor:] == actual_view[cursor:len(source)],
            "PE processing changed forbidden trailing bytes")
    return {"bytes": len(source), "considered": len(names), "renamed": len(generated),
            "preserved": len(names) - len(generated),
            "original_names": [name.hex() for name in original_names],
            "names": [name.hex() for name in names],
            "original_section_table": source[table:table + len(names) * 40].hex(),
            "rich_offset": rich_offset, "rich_bytes": rich_bytes,
            "checksum_offset": checksum_offset, "source_checksum": original_checksum,
            "delivered_checksum": actual_checksum,
            "checksum_updated": bool(original_checksum and changed),
            "source_sha256": hashlib.sha256(source).hexdigest(),
            "delivered_sha256": hashlib.sha256(delivered).hexdigest()}


ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
PE_LOG_PREFIX_RE = re.compile(
    r"^(?:\[lyra\] |lyra::pe\s+(?:info|ok|skip|warn|error|done|debug|trace)\s+)"
)


def _pe_report_lines(summary):
    lines = []
    for raw in summary.splitlines():
        clean = ANSI_RE.sub("", raw)
        match = PE_LOG_PREFIX_RE.match(clean)
        if match:
            lines.append(clean[match.end():].lower())
    return lines


def check_section_report(summary, evidence, *, strip_rich=False):
    lines = _pe_report_lines(summary)
    outcomes = [
        match.groups()
        for line in lines
        if (match := re.fullmatch(
            r"pe section names: renamed (\d+)/(\d+) sections; "
            r"preserved (\d+) names \(pe checksum updated: (true|false)\)",
            line,
        ))
    ]
    expected = (str(evidence["renamed"]), str(evidence["considered"]),
                str(evidence["preserved"]), str(evidence["checksum_updated"]).lower())
    require(outcomes == [expected], "CLI section counters/checksum report differs from actual bytes")
    rich_lines = [line for line in lines if line.startswith("rich header:")]
    if not strip_rich:
        require(not rich_lines, "names-only profile unexpectedly reported Rich processing")
    elif evidence["rich_bytes"]:
        expected_rich = (f'rich header: stripped {evidence["rich_bytes"]} bytes at file offset '
                         f'0x{evidence["rich_offset"]:x} (pe checksum updated: {expected[3]})')
        require(rich_lines == [expected_rich], "CLI Rich report differs from actual removed bytes")
    else:
        require(rich_lines == ["rich header: absent; no rich bytes changed"],
                "CLI did not accurately report absent Rich bytes with section renaming")
    return evidence


DATA_NAMES = CANONICAL_NAMES - {b".text\0\0\0", b".bss\0\0\0\0"}


def section_size_budget(source):
    """Derive the sole eligible terminal section and cumulative budget independently."""
    pe, _ = pe_headers(source)
    optional = pe + 24
    optional_size = struct.unpack_from("<H", source, pe + 20)[0]
    magic = struct.unpack_from("<H", source, optional)[0]
    directory = optional + (96 if magic == 0x10b else 112)
    require(optional_size >= directory - optional + 16 * 8,
            "oracle: incomplete native optional header")
    require(struct.unpack_from("<H", source, optional + 68)[0] in (2, 3)
            and not struct.unpack_from("<H", source, pe + 22)[0] & 0x1000,
            "oracle: unsupported native subsystem or system image")
    directory_count = struct.unpack_from("<I", source, directory - 4)[0]
    require(directory_count <= 16, "oracle: unsupported directory count")
    for index in (4, 14):
        require(directory_count <= index or
                struct.unpack_from("<2I", source, directory + index * 8) == (0, 0),
                "oracle: signed or managed image")
    section_alignment, file_alignment = struct.unpack_from("<2I", source, optional + 32)
    require(512 <= file_alignment <= 65536 and file_alignment & (file_alignment - 1) == 0,
            "oracle: invalid FileAlignment")
    require(section_alignment >= max(4096, file_alignment)
            and section_alignment & (section_alignment - 1) == 0,
            "oracle: invalid SectionAlignment")
    image_size, header_size = struct.unpack_from("<2I", source, optional + 56)
    table, names = pe_sections(source)
    require(table + len(names) * 40 <= header_size <= len(source)
            and header_size % file_alignment == 0
            and image_size >= header_size and image_size % section_alignment == 0,
            "oracle: invalid image/header bounds")
    require(len(source) <= 0xffffffff, "oracle: source exceeds PE size limit")
    raw_extents, virtual_extents, sections = [], [], []
    for index in range(len(names)):
        offset = table + index * 40
        virtual_size, rva, raw_size, raw_offset = struct.unpack_from("<4I", source, offset + 8)
        flags = struct.unpack_from("<I", source, offset + 36)[0]
        span = (max(virtual_size, raw_size) + section_alignment - 1) // section_alignment * section_alignment
        if span:
            require(rva >= header_size and rva % section_alignment == 0
                    and rva + span <= min(image_size, 0xffffffff),
                    "oracle: invalid virtual allocation")
            virtual_extents.append((rva, rva + span, index))
        if raw_size:
            require(raw_offset >= header_size and raw_offset % file_alignment == 0
                    and raw_size % file_alignment == 0 and raw_offset + raw_size <= len(source),
                    "oracle: invalid raw extent")
            raw_extents.append((raw_offset, raw_offset + raw_size, index))
        sections.append((virtual_size, rva, raw_size, raw_offset, flags, span))
    for extents in (raw_extents, virtual_extents):
        ordered = sorted(extents)
        require(all(first[1] <= second[0] for first, second in zip(ordered, ordered[1:])),
                "oracle: overlapping section extents")
    require(raw_extents and virtual_extents, "positive fixture has no terminal data section")
    raw_tail, virtual_tail = max(raw_extents), max(virtual_extents)
    require(raw_tail[1] == len(source), "positive fixture has an overlay")
    require(raw_tail[2] == virtual_tail[2], "positive fixture has no common raw/virtual tail")
    index = raw_tail[2]
    virtual_size, _, old_raw, _, flags, span = sections[index]
    require(names[index] in DATA_NAMES and flags & 0x40 and not flags & (0x20 | 0x80 | 0x20000000)
            and 0 < virtual_size <= old_raw,
            "positive fixture lacks an eligible terminal initialized-data section")
    canonical_raw = (virtual_size + file_alignment - 1) // file_alignment * file_alignment
    raw_backed_span = (old_raw + 4095) // 4096 * 4096
    max_raw = min(span, raw_backed_span, canonical_raw + 4096,
                  old_raw + 0xffffffff - len(source))
    capacity = max(0, (max_raw - old_raw) // file_alignment) * file_alignment
    require(capacity > 0, "positive fixture has no terminal padding room")
    return {"section": index, "old_raw_size": old_raw, "capacity": capacity,
            "file_alignment": file_alignment, "section_alignment": section_alignment,
            "mapped_span": span, "raw_backed_span": raw_backed_span, "canonical_raw": canonical_raw}


def compare_section_sizes(source, delivered, *, randomize_names=False, strip_rich=False,
                          checksum_required=False):
    """Require positive bounded zero padding without moving any old byte or mapped span."""
    budget = section_size_budget(source)
    delta = len(delivered) - len(source)
    require(0 < delta <= budget["capacity"] and delta % budget["file_alignment"] == 0,
            "section padding is absent, misaligned or exceeds its original budget")
    require(not any(memoryview(delivered)[len(source):]), "appended section padding is not zero")
    pe, _ = pe_headers(source)
    table, _ = pe_sections(source)
    raw_field = table + budget["section"] * 40 + 16
    initialized_field = pe + 24 + 8
    new_raw = struct.unpack_from("<I", delivered, raw_field)[0]
    require(new_raw == budget["old_raw_size"] + delta, "terminal raw size does not match appended bytes")
    old_initialized = struct.unpack_from("<I", source, initialized_field)[0]
    new_initialized = struct.unpack_from("<I", delivered, initialized_field)[0]
    require(old_initialized + delta <= 0xffffffff and new_initialized == old_initialized + delta,
            "SizeOfInitializedData does not match appended bytes")
    alignment = budget["section_alignment"]
    require((new_raw + alignment - 1) // alignment * alignment == budget["mapped_span"],
            "section padding changed the mapped allocation")
    require((new_raw + 4095) // 4096 * 4096 == budget["raw_backed_span"],
            "section padding added a raw-backed page")
    evidence = _compare_metadata(
        source, delivered, randomize_names=randomize_names, strip_rich=strip_rich,
        checksum_required=checksum_required, changed=True,
        allowed=((raw_field, raw_field + 4), (initialized_field, initialized_field + 4)))
    evidence.update(budget, new_raw_size=new_raw, bytes_added=delta, delivered_bytes=len(delivered))
    return evidence


def check_section_size_report(summary, evidence, *, randomize_names=False, strip_rich=False):
    lines = _pe_report_lines(summary)
    outcomes = [line for line in lines if line.startswith("pe section-size jitter:")]
    updated = str(evidence["checksum_updated"]).lower()
    expected = (f'pe section-size jitter: added {evidence["bytes_added"]} bytes to section '
                f'{evidence["section"]} (raw size {evidence["old_raw_size"]} -> '
                f'{evidence["new_raw_size"]}; pe checksum updated: {updated})')
    require(outcomes == [expected], "CLI section-size/checksum report differs from actual bytes")
    if randomize_names:
        check_section_report(summary, evidence, strip_rich=strip_rich)
    else:
        require(not any(line.startswith("pe section names:") for line in lines),
                "size-only profile unexpectedly reported section renaming")
        rich_lines = [line for line in lines if line.startswith("rich header:")]
        if not strip_rich:
            require(not rich_lines, "size-only profile unexpectedly reported Rich processing")
        elif evidence["rich_bytes"]:
            require(rich_lines == [
                f'rich header: stripped {evidence["rich_bytes"]} bytes at file offset '
                f'0x{evidence["rich_offset"]:x} (pe checksum updated: {updated})'],
                "CLI Rich report differs from actual removed bytes")
        else:
            require(rich_lines == ["rich header: absent; no rich bytes changed"],
                    "CLI did not accurately report absent Rich bytes with section padding")
    return evidence
