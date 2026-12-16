"""Human-readable console tree renderer.

Colour is used when stdout is a TTY (and never when ``--no-color``). Each GPO
prints a header (name, GUID, status), its links / security filtering / scope,
then its settings grouped by category, then its findings.
"""
from __future__ import annotations

import sys
from typing import Callable

from ..model import GPO, Report, Severity
from ..sids import resolve_well_known

Resolver = Callable[[str], "str | None"]


class _C:
    def __init__(self, enabled: bool):
        self.on = enabled

    def _w(self, code, s):
        return f"\033[{code}m{s}\033[0m" if self.on else s

    def bold(self, s): return self._w("1", s)
    def dim(self, s): return self._w("2", s)
    def red(self, s): return self._w("31", s)
    def green(self, s): return self._w("32", s)
    def yellow(self, s): return self._w("33", s)
    def blue(self, s): return self._w("34", s)
    def magenta(self, s): return self._w("35", s)
    def cyan(self, s): return self._w("36", s)


_SEV_STYLE = {
    Severity.CRITICAL: ("red", "CRIT"),
    Severity.HIGH: ("red", "HIGH"),
    Severity.MEDIUM: ("yellow", "MED "),
    Severity.LOW: ("cyan", "LOW "),
    Severity.INFO: ("dim", "INFO"),
}


def render(
    report: Report,
    use_color: bool | None = None,
    resolver: Resolver | None = None,
    show_settings: bool = True,
    max_scope: int = 20,
) -> str:
    if use_color is None:
        use_color = sys.stdout.isatty()
    c = _C(use_color)
    r = resolver or resolve_well_known
    out: list[str] = []
    w = out.append

    # ---- header ----
    w(c.bold("=" * 78))
    w(c.bold(f" SYSVOL / GPO analysis  domain={report.domain or '?'}"))
    w(c.dim(f" source: {report.source}"))
    w(c.dim(f" LDAP enrichment: {'on' if report.ldap_used else 'OFF (SYSVOL-only)'}"))
    w(c.bold("=" * 78))

    if not report.ldap_used:
        w(c.yellow(
            " ! No LDAP: GPO names, link targets and affected objects are "
            "unknown.\n   Only GPO *contents* and in-file references are shown."
        ))

    for gpo in report.gpos:
        _render_gpo(w, c, r, gpo, show_settings, max_scope, report.ldap_used)

    # ---- findings summary ----
    findings = sorted(report.all_findings(), key=lambda f: -f.severity.rank)
    w("")
    w(c.bold("-" * 78))
    w(c.bold(f" FINDINGS ({len(findings)})"))
    w(c.bold("-" * 78))
    if not findings:
        w(c.green(" none"))
    for f in findings:
        colname, label = _SEV_STYLE[f.severity]
        tag = getattr(c, colname)(f"[{label}]")
        where = f" {c.dim('(' + (f.gpo_name or f.gpo_guid or '') + ')')}" if (f.gpo_name or f.gpo_guid) else ""
        w(f" {tag} {c.bold(f.title)}{where}")
        w(f"        {f.detail}")
        if isinstance(f.evidence, dict) and f.evidence.get("password"):
            w(f"        {c.red('password: ' + str(f.evidence['password']))}")
    return "\n".join(out)


def _render_gpo(w, c, r, gpo: GPO, show_settings: bool, max_scope: int,
                ldap_used: bool = False) -> None:
    w("")
    name = gpo.name or c.dim("<name unknown - no LDAP>")
    w(c.blue("┌─ GPO ") + c.bold(str(name)))
    w(c.blue("│  ") + c.dim(f"guid={gpo.guid}"))

    status = []
    # "orphan" only means something if we actually looked at AD.
    if ldap_used and not gpo.present_in_ad and gpo.present_in_sysvol:
        status.append(c.yellow("ORPHAN (in SYSVOL, not AD)"))
    if gpo.present_in_ad and not gpo.present_in_sysvol:
        status.append(c.yellow("MISSING SYSVOL (in AD only)"))
    if not gpo.computer_enabled:
        status.append(c.dim("computer-side disabled"))
    if not gpo.user_enabled:
        status.append(c.dim("user-side disabled"))
    if (gpo.ad_version is not None and gpo.sysvol_version is not None
            and gpo.ad_version != gpo.sysvol_version):
        status.append(c.yellow(
            f"version drift (AD={gpo.ad_version} SYSVOL={gpo.sysvol_version})"
        ))
    if status:
        w(c.blue("│  ") + "status: " + ", ".join(status))

    # links
    if gpo.links:
        w(c.blue("│  ") + c.bold("linked to:"))
        for l in gpo.links:
            flags = []
            if l.enforced:
                flags.append(c.magenta("ENFORCED"))
            if not l.enabled:
                flags.append(c.dim("link-disabled"))
            suffix = ("  " + " ".join(flags)) if flags else ""
            w(c.blue("│    ") + f"{l.target_dn}{suffix}")
    elif gpo.present_in_ad:
        w(c.blue("│  ") + c.dim("linked to: (nowhere - unlinked GPO)"))

    # security filtering
    if gpo.security_filters:
        w(c.blue("│  ") + c.bold("applies to (Apply Group Policy):"))
        for t in gpo.security_filters:
            w(c.blue("│    ") + f"{t.name or t.sid}")

    # wmi
    if gpo.wmi_filter:
        w(c.blue("│  ") + f"WMI filter: {gpo.wmi_filter} " + c.dim("(not evaluated)"))

    # scope
    if gpo.scoped_objects:
        users = [o for o in gpo.scoped_objects if o.object_class == "user"]
        comps = [o for o in gpo.scoped_objects if o.object_class == "computer"]
        w(c.blue("│  ") + c.bold(
            f"affected objects: {len(users)} users, {len(comps)} computers"
        ))
        for o in gpo.scoped_objects[:max_scope]:
            w(c.blue("│    ") + f"{o.object_class}: {o.sam or o.dn}")
        if len(gpo.scoped_objects) > max_scope:
            w(c.blue("│    ") + c.dim(
                f"... and {len(gpo.scoped_objects) - max_scope} more"
            ))

    # settings
    if show_settings and gpo.settings:
        w(c.blue("│  ") + c.bold("settings:"))
        by_cat: dict[str, list] = {}
        for s in gpo.settings:
            by_cat.setdefault(s.category, []).append(s)
        for cat, items in by_cat.items():
            w(c.blue("│    ") + c.cyan(cat) + c.dim(f"  ({len(items)})"))
            for s in items:
                w(c.blue("│      ") + _fmt_setting(c, r, s))

    if gpo.findings:
        crit = sum(1 for f in gpo.findings if f.severity in (Severity.CRITICAL, Severity.HIGH))
        w(c.blue("│  ") + c.red(f"findings: {len(gpo.findings)} ({crit} high/critical)"))
    w(c.blue("└" + "─" * 40))


def _fmt_setting(c, r, s) -> str:
    val = s.value
    if isinstance(val, list):
        val = ", ".join(_resolve_token(r, x) for x in val)
    elif isinstance(val, dict):
        val = _fmt_gpp(val) if "attrs" in val else _fmt_dict(val)
    name = s.name
    if name.startswith("*S-1-") or "__Member" in name:
        name = _resolve_token(r, name)
    side = c.dim(f"[{s.side[0]}]")
    return f"{side} {name} = {val}"


def _fmt_gpp(val: dict) -> str:
    attrs = val.get("attrs", {})
    bits = [f"{k}={v}" for k, v in attrs.items() if k != "cpassword" and v]
    if val.get("cpassword"):
        bits.append(f"cpassword->'{val.get('decrypted_password')}'")
    if val.get("members"):
        mem = ", ".join(m.get("name") or m.get("sid", "?") for m in val["members"])
        bits.append(f"members=[{mem}]")
    return "; ".join(bits)


def _fmt_dict(val: dict) -> str:
    return "; ".join(f"{k}={v}" for k, v in val.items() if v != "")


def _resolve_token(r, token) -> str:
    s = str(token)
    bare = s.strip().lstrip("*")
    if "__Member" in s:
        sidpart, _, suffix = bare.partition("__")
        name = r(sidpart) or sidpart
        return f"{name}__{suffix}"
    if bare.startswith("S-1-"):
        name = r(bare)
        return f"{name} ({bare})" if name else bare
    return s
