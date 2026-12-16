"""Local / already-mounted SYSVOL directory backend.

Point it at either the domain root (``.../sysvol/example.com``) or at a
plain ``Policies`` parent; we locate the Policies directory underneath.
"""
from __future__ import annotations

import os

from .vfs import SysvolFS


class LocalSysvol(SysvolFS):
    def __init__(self, root: str):
        root = os.path.abspath(root)
        self.root = _find_domain_root(root)
        self.description = f"local directory {self.root}"

    def _abs(self, path: str) -> str:
        path = path.replace("\\", "/").strip("/")
        return os.path.join(self.root, *path.split("/")) if path else self.root

    def list_dir(self, path: str) -> list[str]:
        p = self._abs(path)
        try:
            return sorted(os.listdir(p))
        except (FileNotFoundError, NotADirectoryError):
            return []

    def is_dir(self, path: str) -> bool:
        return os.path.isdir(self._abs(path))

    def exists(self, path: str) -> bool:
        return os.path.exists(self._abs(path))

    def read_bytes(self, path: str) -> bytes:
        with open(self._abs(path), "rb") as fh:
            return fh.read()


def _find_domain_root(root: str) -> str:
    """Accept a variety of pointings and return the dir that has Policies/."""
    if os.path.isdir(os.path.join(root, "Policies")):
        return root
    # user pointed at the SYSVOL share root -> one domain dir inside
    candidates = []
    try:
        for name in os.listdir(root):
            sub = os.path.join(root, name)
            if os.path.isdir(os.path.join(sub, "Policies")):
                candidates.append(sub)
    except OSError:
        pass
    if len(candidates) == 1:
        return candidates[0]
    # user pointed straight at a Policies dir
    if os.path.basename(root) == "Policies":
        return os.path.dirname(root)
    return root
