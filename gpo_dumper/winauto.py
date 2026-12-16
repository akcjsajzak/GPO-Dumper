"""Windows auto-configuration.

When gpo-dumper runs on a domain-joined Windows host, it should "just work"
with no arguments: discover the domain and a DC from the environment, read
SYSVOL through the UNC path (the OS SMB redirector uses the logged-on user's
credentials), and enrich over LDAP with integrated Kerberos SSO.

Every function here is best-effort and import-safe on non-Windows so the
module can be unit-tested anywhere.
"""
from __future__ import annotations

import os
import platform


def is_windows() -> bool:
    return platform.system() == "Windows"


def detect_domain() -> str | None:
    """FQDN of the current AD domain, e.g. ``corp.local`` (lower-cased)."""
    dom = os.environ.get("USERDNSDOMAIN")
    if dom:
        return dom.lower()
    # Fall back to the DNS suffix of the local FQDN.
    try:
        import socket
        fqdn = socket.getfqdn()
        if "." in fqdn:
            return fqdn.split(".", 1)[1].lower()
    except Exception:  # noqa: BLE001
        pass
    return None


def detect_dc(domain: str | None) -> str | None:
    """A reachable DC FQDN. Prefer %LOGONSERVER%, then a DNS SRV lookup."""
    logon = os.environ.get("LOGONSERVER", "").lstrip("\\")  # e.g. "DC01"
    if logon and domain:
        return f"{logon}.{domain}".lower()
    if logon and "." in logon:
        return logon.lower()
    if domain:
        srv = _srv_lookup(f"_ldap._tcp.dc._msdcs.{domain}")
        if srv:
            return srv
    return logon.lower() or None


def sysvol_unc(domain: str | None) -> str | None:
    """The domain SYSVOL DFS path, read via the OS with current creds."""
    if domain:
        return rf"\\{domain}\sysvol"
    return None


def _srv_lookup(name: str) -> str | None:
    """Resolve an SRV record to a target host (dnspython ships with impacket)."""
    try:
        import dns.resolver  # type: ignore
    except Exception:  # noqa: BLE001
        return None
    try:
        answers = dns.resolver.resolve(name, "SRV")
        # lowest priority first
        best = sorted(answers, key=lambda r: (r.priority, -r.weight))
        if best:
            return str(best[0].target).rstrip(".").lower()
    except Exception:  # noqa: BLE001
        return None
    return None
