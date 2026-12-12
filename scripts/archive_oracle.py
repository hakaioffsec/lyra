# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent GNU/BSD/COFF ar member-byte oracle (does not invoke llvm-ar)."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Member:
    name: str
    metadata: bytes
    payload: bytes


def members(data):
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("expected a regular native archive, not a thin archive")
    cursor, names, result = 8, b"", []
    while cursor < len(data):
        header = data[cursor:cursor + 60]
        if len(header) != 60 or header[58:60] != b"`\n":
            raise ValueError("truncated/invalid ar member header")
        size = int(header[48:58])
        if size < 0 or cursor + 60 + size > len(data):
            raise ValueError("ar member extends past EOF")
        payload = data[cursor + 60:cursor + 60 + size]
        name = header[:16].decode("ascii").rstrip()
        if name == "//":
            names = payload
        elif name.startswith("#1/"):
            length = int(name[3:])
            if not 0 <= length <= len(payload):
                raise ValueError("invalid BSD extended member name")
            name = payload[:length].rstrip(b"\0").decode("utf-8")
            payload = payload[length:]
        elif name.startswith("/") and name[1:].isdigit():
            offset = int(name[1:])
            if offset >= len(names):
                raise ValueError("invalid GNU/COFF long-name offset")
            tail = names[offset:]
            ends = [end for delimiter in (b"/\n", b"\0") if (end := tail.find(delimiter)) >= 0]
            if not ends:
                raise ValueError("unterminated long member name")
            name = tail[:min(ends)].decode("utf-8")
        elif name not in ("/", "/SYM64/"):
            name = name.removesuffix("/")
        result.append(Member(name, header[16:48], payload))
        cursor += 60 + size + size % 2
        if cursor > len(data):
            raise ValueError("missing ar member padding")
    return result


def special(name):
    return name in ("/", "//", "/SYM64/") or name.startswith("__.SYMDEF")


def compare(before, after, replacements):
    """Permit only supplied exact member payloads and regenerated archive indices."""
    old_all, new_all = members(before), members(after)
    old = [member for member in old_all if not special(member.name)]
    new = [member for member in new_all if not special(member.name)]
    if [m.name for m in old] != [m.name for m in new]:
        raise ValueError("archive member names/order changed")
    old_indices = [m.name for m in old_all if special(m.name) and m.name != "//"]
    new_indices = [m.name for m in new_all if special(m.name) and m.name != "//"]
    if not old_indices or old_indices != new_indices:
        raise ValueError("native archive symbol index was lost or changed format")
    for name in replacements:
        if sum(m.name == name for m in old) != 1:
            raise ValueError("replacement must identify exactly one member")
    for left, right in zip(old, new):
        if left.metadata != right.metadata:
            raise ValueError(f"member metadata changed: {left.name}")
        expected = replacements.get(left.name, left.payload)
        if right.payload != expected:
            raise ValueError(f"unexpected member bytes: {left.name}")
    return {"members": len(old), "replaced": sorted(replacements),
            "preserved": len(old) - len(replacements), "indices": new_indices}
