"""Glue: build a Report from a SYSVOL source + optional LDAP enrichment."""
from __future__ import annotations

import logging

from .collector import collect_gpo
from . import findings as findings_mod
from .ldap_enrich import LdapConfig, LdapEnricher, _norm_guid
from .model import GPO, Report
from .sids import resolve_well_known
from .sources.vfs import SysvolFS

log = logging.getLogger("gpo_dumper.engine")


def build_report(
    fs: SysvolFS,
    domain: str | None = None,
    ldap_cfg: LdapConfig | None = None,
    run_findings: bool = True,
) -> tuple[Report, callable]:
    """Returns the Report plus a SID resolver (for the console renderer)."""
    report = Report(domain=domain, source=fs.description)
    resolver = resolve_well_known
    enricher: LdapEnricher | None = None

    if ldap_cfg is not None:
        try:
            log.debug("connecting LDAP: server=%s domain=%s integrated=%s",
                      ldap_cfg.dc_host, ldap_cfg.domain, ldap_cfg.integrated)
            enricher = LdapEnricher(ldap_cfg)
            enricher.load()
            report.ldap_used = True
            resolver = _make_resolver(enricher)
        except Exception as exc:  # noqa: BLE001
            log.debug("LDAP enrichment failed: %s", exc, exc_info=True)
            report.global_findings.append(_ldap_warning(str(exc)))
            enricher = None

    guids = {g.upper() for g in fs.list_policy_guids()}
    log.debug("source=%s: %d GPO folders in SYSVOL", fs.description, len(guids))

    # 1. SYSVOL-present GPOs
    for guid in sorted(guids):
        gpo = collect_gpo(fs, guid)
        if enricher:
            enricher.enrich(gpo)
        if run_findings:
            findings_mod.analyze(gpo)
        report.gpos.append(gpo)

    # 2. AD GPOs with no SYSVOL folder (orphan the other way)
    if enricher:
        sysvol_norm = {_norm_guid(g) for g in guids}
        for guid, meta in enricher.gpos_in_ad().items():
            if guid in sysvol_norm:
                continue
            gpo = GPO(
                guid=guid,
                present_in_sysvol=False,
                present_in_ad=True,
                name=meta.get("displayName"),
            )
            enricher.enrich(gpo)
            gpo.notes.append("GPC object exists in AD but no SYSVOL folder found")
            report.gpos.append(gpo)

    return report, resolver


def _make_resolver(enricher: LdapEnricher):
    def _r(sid: str):
        return enricher.resolve_sid(sid)
    return _r


def _ldap_warning(msg: str):
    from .model import Finding, Severity
    return Finding(
        Severity.INFO,
        "LDAP enrichment unavailable",
        f"Continued with SYSVOL only. Reason: {msg}",
    )
