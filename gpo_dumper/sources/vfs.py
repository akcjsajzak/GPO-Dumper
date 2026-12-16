"""A tiny virtual filesystem abstraction over SYSVOL.

Both the local-directory backend and the SMB backend implement this interface
so the parsers never need to know where the bytes come from. Paths inside the
VFS are always forward-slash, relative to the SYSVOL *domain* root
(the directory that contains ``Policies/`` and ``scripts/``).
"""
from __future__ import annotations

import abc


class SysvolFS(abc.ABC):
    """Read-only view of one domain's SYSVOL tree."""

    #: human description of where this data lives, used in the report header
    description: str = "sysvol"

    @abc.abstractmethod
    def list_dir(self, path: str) -> list[str]:
        """Return the entry names directly under ``path`` (files and dirs)."""

    @abc.abstractmethod
    def is_dir(self, path: str) -> bool:
        ...

    @abc.abstractmethod
    def exists(self, path: str) -> bool:
        ...

    @abc.abstractmethod
    def read_bytes(self, path: str) -> bytes:
        ...

    # ---- convenience ----------------------------------------------------
    def read_text(self, path: str) -> str:
        """Decode a SYSVOL text file. GptTmpl.inf and friends are UTF-16LE
        with a BOM; GPP XML is UTF-8. We sniff the BOM and fall back."""
        data = self.read_bytes(path)
        return decode_text(data)

    def join(self, *parts: str) -> str:
        cleaned = [p.strip("/") for p in parts if p not in ("", None)]
        return "/".join(cleaned)

    def policies_root(self) -> str:
        return "Policies"

    def list_policy_guids(self) -> list[str]:
        """Return the ``{GUID}`` folder names under Policies/."""
        root = self.policies_root()
        if not self.exists(root):
            return []
        out = []
        for name in self.list_dir(root):
            if name.startswith("{") and name.endswith("}"):
                out.append(name)
        return out


def decode_text(data: bytes) -> str:
    if data.startswith(b"\xff\xfe"):
        return data.decode("utf-16-le", errors="replace")
    if data.startswith(b"\xfe\xff"):
        return data.decode("utf-16-be", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig", errors="replace")
    # Heuristic: lots of NULs => UTF-16 without BOM.
    if data[:64].count(b"\x00") > 8:
        return data.decode("utf-16-le", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1", errors="replace")
