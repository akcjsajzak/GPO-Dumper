"""Core data model for the SYSVOL / GPO analyzer.

Everything the parsers, enrichers and reporters pass around is one of these
dataclasses. Keeping them dumb and JSON-serialisable (via :func:`to_dict`)
keeps the report layer trivial.
"""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        order = ["info", "low", "medium", "high", "critical"]
        return order.index(self.value)


@dataclass
class Setting:
    """A single decoded policy setting.

    ``category`` groups it for display (e.g. "Password Policy",
    "User Rights", "Registry", "GPP Groups"). ``name`` and ``value`` are the
    human-facing pair. ``raw`` keeps the untranslated source where relevant.
    """

    category: str
    name: str
    value: Any
    side: str = "machine"  # "machine" or "user"
    source_file: str | None = None
    raw: Any = None

    def to_dict(self) -> dict:
        d = {
            "category": self.category,
            "name": self.name,
            "value": self.value,
            "side": self.side,
        }
        if self.source_file:
            d["source_file"] = self.source_file
        if self.raw is not None and self.raw != self.value:
            d["raw"] = self.raw
        return d


@dataclass
class Finding:
    """A pentest-relevant observation attached to a GPO."""

    severity: Severity
    title: str
    detail: str
    gpo_guid: str | None = None
    gpo_name: str | None = None
    evidence: Any = None

    def to_dict(self) -> dict:
        d = {
            "severity": self.severity.value,
            "title": self.title,
            "detail": self.detail,
        }
        if self.gpo_guid:
            d["gpo_guid"] = self.gpo_guid
        if self.gpo_name:
            d["gpo_name"] = self.gpo_name
        if self.evidence is not None:
            d["evidence"] = self.evidence
        return d


@dataclass
class Link:
    """A gPLink: a container (domain / OU / site) a GPO is linked to."""

    target_dn: str
    enforced: bool = False
    enabled: bool = True
    order: int = 0

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class Trustee:
    """A security principal that appears in filtering or delegation."""

    sid: str
    name: str | None = None
    right: str = ""  # e.g. "Apply Group Policy", "Write"

    def to_dict(self) -> dict:
        return {"sid": self.sid, "name": self.name, "right": self.right}


@dataclass
class ScopedObject:
    """A user or computer computed to be in scope of a GPO (needs LDAP)."""

    dn: str
    sam: str | None = None
    sid: str | None = None
    object_class: str = ""  # "user" | "computer" | "group"
    via_ou: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclass
class GPO:
    guid: str  # "{....}" form, upper-case
    name: str | None = None  # displayName from AD, None if SYSVOL-only
    sysvol_path: str = ""
    gpc_dn: str | None = None

    # versions, to detect SYSVOL/AD drift
    sysvol_version: int | None = None
    ad_version: int | None = None
    computer_enabled: bool = True
    user_enabled: bool = True

    settings: list[Setting] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    security_filters: list[Trustee] = field(default_factory=list)
    editors: list[Trustee] = field(default_factory=list)  # who can write the GPO
    wmi_filter: str | None = None
    scoped_objects: list[ScopedObject] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    # bookkeeping
    present_in_sysvol: bool = True
    present_in_ad: bool = False
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "guid": self.guid,
            "name": self.name,
            "gpc_dn": self.gpc_dn,
            "sysvol_path": self.sysvol_path,
            "sysvol_version": self.sysvol_version,
            "ad_version": self.ad_version,
            "computer_enabled": self.computer_enabled,
            "user_enabled": self.user_enabled,
            "present_in_sysvol": self.present_in_sysvol,
            "present_in_ad": self.present_in_ad,
            "links": [l.to_dict() for l in self.links],
            "security_filters": [t.to_dict() for t in self.security_filters],
            "editors": [t.to_dict() for t in self.editors],
            "wmi_filter": self.wmi_filter,
            "scoped_objects": [s.to_dict() for s in self.scoped_objects],
            "settings": [s.to_dict() for s in self.settings],
            "findings": [f.to_dict() for f in self.findings],
            "notes": self.notes,
        }


@dataclass
class Report:
    domain: str | None = None
    source: str = ""  # description of where data came from
    ldap_used: bool = False
    gpos: list[GPO] = field(default_factory=list)
    global_findings: list[Finding] = field(default_factory=list)

    def all_findings(self) -> list[Finding]:
        out = list(self.global_findings)
        for g in self.gpos:
            out.extend(g.findings)
        return out

    def to_dict(self) -> dict:
        return {
            "domain": self.domain,
            "source": self.source,
            "ldap_used": self.ldap_used,
            "gpos": [g.to_dict() for g in self.gpos],
            "global_findings": [f.to_dict() for f in self.global_findings],
        }
