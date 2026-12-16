"""Parser for ``GPT.INI`` (the SYSVOL-side version stamp)."""
from __future__ import annotations


def parse_version(text: str) -> int | None:
    for raw in text.splitlines():
        line = raw.strip().lstrip("\ufeff")
        if "=" in line:
            k, _, v = line.partition("=")
            if k.strip().lower() == "version":
                try:
                    return int(v.strip())
                except ValueError:
                    return None
    return None


def split_version(version: int) -> tuple[int, int]:
    """GPO version packs user version in the high word, computer in the low."""
    user = (version >> 16) & 0xFFFF
    computer = version & 0xFFFF
    return user, computer
