"""Pentest-oriented finding detection, run over already-collected GPOs.

Each detector reads a GPO's settings (and optionally its LDAP-derived editors)
and appends :class:`Finding` objects. Detectors are deliberately independent so
new ones can be dropped in without touching the collector.
"""
from __future__ import annotations

from .model import GPO, Finding, Severity
from .parsers.gpttmpl import DANGEROUS_PRIVILEGES, PRIVILEGE_NAMES
from .sids import resolve_well_known

# RIDs/SIDs whose membership in a privileged local group is notable.
_LOW_PRIV_SIDS = {
    "S-1-5-11": "Authenticated Users",
    "S-1-1-0": "Everyone",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-7": "Anonymous",
}
_PRIV_LOCAL_GROUPS = {"S-1-5-32-544", "S-1-5-32-555", "S-1-5-32-562"}


def analyze(gpo: GPO) -> None:
    _gpp_cpassword(gpo)
    _dangerous_user_rights(gpo)
    _restricted_groups(gpo)
    _gpp_privileged_members(gpo)
    _weak_password_policy(gpo)
    _gpp_autologon(gpo)
    _writable_editors(gpo)


def _add(gpo: GPO, sev: Severity, title: str, detail: str, evidence=None) -> None:
    gpo.findings.append(
        Finding(sev, title, detail, gpo.guid, gpo.name, evidence)
    )


def _gpp_cpassword(gpo: GPO) -> None:
    for s in gpo.settings:
        if not s.category.startswith("GPP"):
            continue
        val = s.value if isinstance(s.value, dict) else {}
        if val.get("cpassword"):
            pw = val.get("decrypted_password")
            who = val.get("attrs", {}).get("userName") or val.get("attrs", {}).get("name")
            _add(
                gpo,
                Severity.CRITICAL,
                "GPP cpassword (MS14-025) - decryptable credential",
                f"{s.category} item '{s.name}' stores a cpassword readable by any "
                f"domain user. Account: {who or 'unknown'}.",
                evidence={"account": who, "password": pw, "file": s.source_file},
            )


def _dangerous_user_rights(gpo: GPO) -> None:
    for s in gpo.settings:
        if s.category != "User Rights":
            continue
        priv = s.raw  # the Se* constant
        if priv not in DANGEROUS_PRIVILEGES:
            continue
        members = s.value if isinstance(s.value, list) else [s.value]
        named = [_fmt(m) for m in members]
        sev = Severity.HIGH
        # granting to low-priv principals is worse
        if any(_bare(m) in _LOW_PRIV_SIDS for m in members):
            sev = Severity.CRITICAL
        _add(
            gpo,
            sev,
            f"Sensitive privilege assigned: {PRIVILEGE_NAMES.get(priv, priv)}",
            f"{priv} granted to: {', '.join(named)}. This is a local-privilege / "
            f"token-abuse primitive on every machine the GPO applies to.",
            evidence={"privilege": priv, "members": named, "side": s.side},
        )


def _restricted_groups(gpo: GPO) -> None:
    for s in gpo.settings:
        if s.category != "Restricted Groups":
            continue
        key = s.name
        members = s.value if isinstance(s.value, list) else [s.value]
        # "<SID>__Members" means these principals become members of <SID>.
        if key.endswith("__Members"):
            group_sid = _bare(key[: -len("__Members")])
            if group_sid in _PRIV_LOCAL_GROUPS:
                named = [_fmt(m) for m in members]
                _add(
                    gpo,
                    Severity.HIGH,
                    f"Restricted Groups grants local admin: {_fmt('*' + group_sid)}",
                    f"Principals forced into {resolve_well_known(group_sid) or group_sid}: "
                    f"{', '.join(named)}.",
                    evidence={"group": group_sid, "members": named},
                )


def _gpp_privileged_members(gpo: GPO) -> None:
    for s in gpo.settings:
        if s.category != "GPP Groups":
            continue
        val = s.value if isinstance(s.value, dict) else {}
        attrs = val.get("attrs", {})
        group_hint = (attrs.get("groupSid") or attrs.get("name") or "").lower()
        is_admins = (
            attrs.get("groupSid") == "S-1-5-32-544"
            or "administrators" in group_hint
        )
        if not is_admins:
            continue
        adds = [m for m in val.get("members", []) if m.get("action", "").upper() in ("ADD", "")]
        if adds:
            named = [m.get("name") or m.get("sid") for m in adds]
            _add(
                gpo,
                Severity.HIGH,
                "GPP Group adds members to local Administrators",
                f"'{s.name}' adds: {', '.join(str(n) for n in named)}.",
                evidence={"members": adds},
            )


def _weak_password_policy(gpo: GPO) -> None:
    for s in gpo.settings:
        if s.category != "Account Policy":
            continue
        key = s.name.lower()
        try:
            num = int(str(s.value))
        except (TypeError, ValueError):
            continue
        if key == "minimumpasswordlength" and num < 8:
            _add(gpo, Severity.MEDIUM, "Weak minimum password length",
                 f"MinimumPasswordLength = {num} (recommend >= 14).")
        if key == "passwordcomplexity" and num == 0:
            _add(gpo, Severity.MEDIUM, "Password complexity disabled",
                 "PasswordComplexity = 0.")
        if key == "cleartextpassword" and num == 1:
            _add(gpo, Severity.HIGH, "Reversible (cleartext) password storage enabled",
                 "ClearTextPassword = 1.")
        if key == "lockoutbadcount" and num == 0:
            _add(gpo, Severity.LOW, "Account lockout disabled",
                 "LockoutBadCount = 0 (password spraying is unthrottled).")


def _gpp_autologon(gpo: GPO) -> None:
    for s in gpo.settings:
        if s.category == "Registry" and "DefaultPassword" in str(s.name):
            _add(gpo, Severity.HIGH, "Autologon password in registry policy",
                 f"{s.name} = {s.value}", evidence={"file": s.source_file})


def _writable_editors(gpo: GPO) -> None:
    """Flag non-default principals that can edit the GPO (needs LDAP)."""
    for ed in gpo.editors:
        name = ed.name or ed.sid
        _add(
            gpo,
            Severity.HIGH,
            "Non-default principal can modify this GPO",
            f"{name} holds '{ed.right}' over the GPO. If controllable, this is a "
            f"full GPO-abuse primitive (pyGPOAbuse / SharpGPOAbuse).",
            evidence={"sid": ed.sid, "name": name, "right": ed.right},
        )


def _bare(sid: str) -> str:
    return sid.strip().lstrip("*")


def _fmt(sid_or_name: str) -> str:
    sid = _bare(str(sid_or_name))
    if sid.startswith("S-1-"):
        name = resolve_well_known(sid)
        return f"{name} ({sid})" if name else sid
    return str(sid_or_name)
