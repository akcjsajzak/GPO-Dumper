"""Parser for the ``Registry.pol`` (PReg) binary format.

Layout (all strings UTF-16LE, NUL-terminated):

    "PReg" (4 bytes) + version DWORD (=1)
    then repeated records:
        '[' key ';' value ';' type(DWORD) ';' size(DWORD) ';' data(size) ']'

``data`` is raw bytes; we decode it per registry type. A value name of
``**del.*`` / ``**delvals`` etc. is a policy delete directive, surfaced as-is.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

SIGNATURE = b"PReg"

REG_TYPES = {
    0: "REG_NONE",
    1: "REG_SZ",
    2: "REG_EXPAND_SZ",
    3: "REG_BINARY",
    4: "REG_DWORD",
    5: "REG_DWORD_BIG_ENDIAN",
    6: "REG_LINK",
    7: "REG_MULTI_SZ",
    11: "REG_QWORD",
}


@dataclass
class RegEntry:
    key: str
    value: str
    type: int
    data: object

    @property
    def type_name(self) -> str:
        return REG_TYPES.get(self.type, f"0x{self.type:x}")


class PRegError(ValueError):
    pass


def parse(data: bytes) -> list[RegEntry]:
    if len(data) < 8 or data[:4] != SIGNATURE:
        raise PRegError("not a Registry.pol file (bad signature)")
    (version,) = struct.unpack("<I", data[4:8])
    pos = 8
    out: list[RegEntry] = []
    n = len(data)
    while pos < n:
        # expect '['
        if data[pos:pos + 2] != b"[\x00":
            # tolerate trailing padding / alignment
            pos += 2
            continue
        pos += 2
        key, pos = _read_sz(data, pos)
        pos = _expect_sep(data, pos)
        value, pos = _read_sz(data, pos)
        pos = _expect_sep(data, pos)
        if pos + 4 > n:
            break
        (rtype,) = struct.unpack("<I", data[pos:pos + 4])
        pos += 4
        pos = _expect_sep(data, pos)
        (size,) = struct.unpack("<I", data[pos:pos + 4])
        pos += 4
        pos = _expect_sep(data, pos)
        raw = data[pos:pos + size]
        pos += size
        # closing ']'
        if data[pos:pos + 2] == b"]\x00":
            pos += 2
        out.append(RegEntry(key, value, rtype, _decode(rtype, raw)))
    return out


def _read_sz(data: bytes, pos: int) -> tuple[str, int]:
    start = pos
    n = len(data)
    while pos + 1 < n:
        if data[pos:pos + 2] == b"\x00\x00":
            s = data[start:pos].decode("utf-16-le", errors="replace")
            return s, pos + 2
        pos += 2
    return data[start:].decode("utf-16-le", errors="replace"), n


def _expect_sep(data: bytes, pos: int) -> int:
    # fields are separated by ';' (UTF-16LE); skip one if present
    if data[pos:pos + 2] == b";\x00":
        return pos + 2
    return pos


def _decode(rtype: int, raw: bytes):
    try:
        if rtype in (1, 2):  # REG_SZ / REG_EXPAND_SZ
            return raw.decode("utf-16-le", errors="replace").rstrip("\x00")
        if rtype == 4:  # DWORD
            return struct.unpack("<I", raw[:4])[0] if len(raw) >= 4 else 0
        if rtype == 5:  # DWORD big-endian
            return struct.unpack(">I", raw[:4])[0] if len(raw) >= 4 else 0
        if rtype == 11:  # QWORD
            return struct.unpack("<Q", raw[:8])[0] if len(raw) >= 8 else 0
        if rtype == 7:  # MULTI_SZ
            s = raw.decode("utf-16-le", errors="replace").rstrip("\x00")
            return [p for p in s.split("\x00") if p]
    except struct.error:
        pass
    return raw.hex()
