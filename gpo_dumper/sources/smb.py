"""Remote SYSVOL over SMB via impacket.

Supports password, NTLM pass-the-hash (``-H lm:nt`` or ``:nt``) and Kerberos
(``-k`` using a ccache in ``KRB5CCNAME``). Read-only: we only ever list and
GET files under the SYSVOL share.
"""
from __future__ import annotations

import logging

from .vfs import SysvolFS

log = logging.getLogger("gpo_dumper.smb")

try:
    from impacket.smbconnection import SMBConnection
    from impacket.smb3structs import FILE_READ_DATA
    _HAVE_IMPACKET = True
except Exception:  # pragma: no cover - import guard
    _HAVE_IMPACKET = False


class SMBError(RuntimeError):
    pass


class SmbSysvol(SysvolFS):
    SHARE = "SYSVOL"

    def __init__(
        self,
        dc_host: str,
        domain: str,
        username: str = "",
        password: str = "",
        lmhash: str = "",
        nthash: str = "",
        aes_key: str = "",
        kerberos: bool = False,
        dc_ip: str | None = None,
        port: int = 445,
    ):
        if not _HAVE_IMPACKET:
            raise SMBError("impacket is required for SMB access (pip install impacket)")
        self.domain = domain
        self.dc_host = dc_host
        self._conn = SMBConnection(dc_host, dc_ip or dc_host, sess_port=port)
        try:
            if kerberos:
                self._conn.kerberosLogin(
                    username, password, domain, lmhash, nthash, aes_key, dc_ip or dc_host
                )
            else:
                self._conn.login(username, password, domain, lmhash, nthash)
        except Exception as exc:  # noqa: BLE001
            raise SMBError(f"SMB authentication failed: {exc}") from exc

        log.debug("SMB login OK: //%s/%s as %s\\%s (kerberos=%s)",
                  dc_host, self.SHARE, domain, username or "<none>", kerberos)
        # SYSVOL always exposes one dir per domain FQDN; pick the configured one.
        self._domain_dir = self._resolve_domain_dir(domain)
        self.description = f"\\\\{dc_host}\\{self.SHARE}\\{self._domain_dir}"
        log.debug("SYSVOL domain dir resolved to: %s", self._domain_dir)

    # ---- share path helpers --------------------------------------------
    def _share_path(self, path: str) -> str:
        path = path.replace("/", "\\").strip("\\")
        base = self._domain_dir
        return f"{base}\\{path}" if path else base

    def _resolve_domain_dir(self, domain: str) -> str:
        names = self._raw_list("")
        dirs = [n for n in names if n not in (".", "..")]
        if domain in dirs:
            return domain
        # case-insensitive match, else single candidate
        low = {d.lower(): d for d in dirs}
        if domain.lower() in low:
            return low[domain.lower()]
        real = [d for d in dirs if "." in d]
        if len(real) == 1:
            return real[0]
        return domain

    def _raw_list(self, path: str) -> list[str]:
        pattern = (self._share_or_root(path) + "\\*").replace("\\\\", "\\")
        out = []
        for f in self._conn.listPath(self.SHARE, pattern):
            name = f.get_longname()
            if name in (".", ".."):
                continue
            out.append(name)
        return out

    def _share_or_root(self, path: str) -> str:
        # Used before _domain_dir is known (path="") and after.
        if getattr(self, "_domain_dir", None) is None:
            return path.replace("/", "\\").strip("\\")
        return self._share_path(path)

    # ---- SysvolFS interface --------------------------------------------
    def list_dir(self, path: str) -> list[str]:
        try:
            return sorted(self._raw_list(path))
        except Exception:  # noqa: BLE001
            return []

    def is_dir(self, path: str) -> bool:
        p = self._share_path(path)
        parent, _, leaf = p.rpartition("\\")
        try:
            for f in self._conn.listPath(self.SHARE, (parent or ".") + "\\*"):
                if f.get_longname() == leaf:
                    return bool(f.is_directory())
        except Exception:  # noqa: BLE001
            return False
        return False

    def exists(self, path: str) -> bool:
        p = self._share_path(path)
        parent, _, leaf = p.rpartition("\\")
        try:
            for f in self._conn.listPath(self.SHARE, (parent or ".") + "\\*"):
                if f.get_longname() == leaf:
                    return True
        except Exception:  # noqa: BLE001
            return False
        return False

    def read_bytes(self, path: str) -> bytes:
        chunks: list[bytes] = []
        self._conn.getFile(self.SHARE, self._share_path(path), chunks.append)
        return b"".join(chunks)

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:  # noqa: BLE001
            pass
