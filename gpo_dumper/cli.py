"""Command-line entry point for the SYSVOL / GPO analyzer."""
from __future__ import annotations

import argparse
import logging
import sys

from . import winauto
from .engine import build_report
from .ldap_enrich import LdapConfig
from .model import Severity
from .report import console as console_report
from .report import jsonout
from .sources.local import LocalSysvol
from .sources.smb import SmbSysvol, SMBError

_SEV_ORDER = [s.value for s in Severity]


def _parse_hashes(h: str | None) -> tuple[str, str]:
    if not h:
        return "", ""
    if ":" in h:
        lm, nt = h.split(":", 1)
        return lm or "aad3b435b51404eeaad3b435b51404ee", nt
    return "aad3b435b51404eeaad3b435b51404ee", h


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gpo-dumper",
        description="Analyze a local or remote SYSVOL: dump every GPO, its "
                    "effect, and (with LDAP) what it is linked to and who it "
                    "affects.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=_EPILOG,
    )
    from . import __version__
    p.add_argument("--version", action="version",
                   version=f"gpo-dumper {__version__}")

    src = p.add_argument_group("SYSVOL source (pick one)")
    src.add_argument("--sysvol-path", metavar="DIR",
                     help="local or mounted SYSVOL directory")
    src.add_argument("--dc", metavar="HOST",
                     help="domain controller hostname/FQDN for SMB SYSVOL")
    src.add_argument("--dc-ip", metavar="IP", help="DC IP (if name won't resolve)")

    auth = p.add_argument_group("authentication (SMB / LDAP)")
    auth.add_argument("-d", "--domain", help="AD domain FQDN, e.g. corp.local")
    auth.add_argument("-u", "--username", default="")
    auth.add_argument("-p", "--password", default="")
    auth.add_argument("-H", "--hashes", metavar="[LM:]NT",
                      help="NTLM hash for pass-the-hash")
    auth.add_argument("-k", "--kerberos", action="store_true",
                      help="use Kerberos (ccache via KRB5CCNAME)")
    auth.add_argument("--aes", metavar="KEY", default="",
                      help="AES key for Kerberos")

    ldapg = p.add_argument_group("LDAP enrichment (optional but recommended)")
    ldapg.add_argument("--ldap", action="store_true",
                       help="enrich with AD: names, links, filtering, scope "
                            "(auto-enabled on domain-joined Windows)")
    ldapg.add_argument("--no-ldap", action="store_true",
                       help="never enable LDAP, even the Windows auto-connect")
    ldapg.add_argument("--integrated", action="store_true",
                       help="use Windows integrated (Kerberos SSO) LDAP auth; "
                            "no credentials needed (Windows only)")
    ldapg.add_argument("--ldap-server", metavar="HOST",
                       help="LDAP server (defaults to --dc / auto-detected DC)")
    ldapg.add_argument("--ldaps", action="store_true", help="use LDAPS (636)")
    ldapg.add_argument("--no-scope", action="store_true",
                       help="skip expanding OU membership to objects")
    ldapg.add_argument("--scope-cap", type=int, default=500,
                       help="max affected objects per GPO (default 500)")

    out = p.add_argument_group("output & filtering")
    out.add_argument("--json", action="store_true", help="emit JSON")
    out.add_argument("-o", "--output", metavar="FILE", help="write to FILE")
    out.add_argument("--gpo", action="append", default=[],
                     help="only GPOs matching name/GUID substring (repeatable)")
    out.add_argument("--only-interesting", action="store_true",
                     help="only GPOs that have findings")
    out.add_argument("--min-severity", choices=_SEV_ORDER, default="info",
                     help="hide findings below this severity")
    out.add_argument("--no-findings", action="store_true",
                     help="skip the findings engine")
    out.add_argument("--no-settings", action="store_true",
                     help="hide per-GPO settings (links/scope/findings only)")
    out.add_argument("--no-color", action="store_true")
    out.add_argument("--max-scope", type=int, default=20,
                     help="affected objects to print per GPO (default 20)")
    out.add_argument("--debug", action="store_true",
                     help="verbose debug logging to stderr: LDAP bind, every "
                          "LDAP/SMB query and result counts")
    return p


def _make_source(args):
    if args.sysvol_path:
        return LocalSysvol(args.sysvol_path)
    if args.dc:
        lm, nt = _parse_hashes(args.hashes)
        if not args.domain:
            raise SystemExit("error: --domain is required with --dc")
        return SmbSysvol(
            dc_host=args.dc, domain=args.domain,
            username=args.username, password=args.password,
            lmhash=lm, nthash=nt, aes_key=args.aes,
            kerberos=args.kerberos, dc_ip=args.dc_ip,
        )
    raise SystemExit("error: provide --sysvol-path or --dc (see --help)")


def apply_windows_auto(args, notes: list[str]) -> None:
    """On domain-joined Windows, fill in source + LDAP so the tool runs with
    no arguments. Explicit flags always win; ``--no-ldap`` opts out entirely.

    ``notes`` collects human-readable lines describing what was auto-chosen.
    """
    if args.no_ldap or not winauto.is_windows():
        return

    domain = args.domain or winauto.detect_domain()
    if domain and not args.domain:
        args.domain = domain
        notes.append(f"auto-detected domain: {domain}")

    dc = args.ldap_server or args.dc or winauto.detect_dc(domain)
    if dc and not args.ldap_server:
        args.ldap_server = dc
        notes.append(f"auto-detected DC: {dc}")

    # No SYSVOL source given -> read it via the UNC DFS path with current creds.
    if not args.sysvol_path and not args.dc:
        unc = winauto.sysvol_unc(domain)
        if unc:
            args.sysvol_path = unc
            notes.append(f"reading SYSVOL from {unc} (integrated SMB)")

    # Turn on LDAP enrichment (unless already off), and pick integrated auth
    # when the user supplied no credentials.
    if domain and dc:
        args.ldap = True
        if not (args.username or args.hashes or args.kerberos):
            args.integrated = True
            notes.append("LDAP: integrated Kerberos SSO (no credentials)")


def _make_ldap_cfg(args) -> LdapConfig | None:
    if not args.ldap:
        return None
    server = args.ldap_server or args.dc
    if not server:
        raise SystemExit("error: --ldap needs --dc or --ldap-server")
    if not args.domain:
        raise SystemExit("error: --ldap needs --domain")
    lm, nt = _parse_hashes(args.hashes)
    return LdapConfig(
        dc_host=server, domain=args.domain,
        username=args.username, password=args.password,
        lmhash=lm, nthash=nt, aes_key=args.aes, kerberos=args.kerberos,
        dc_ip=args.dc_ip, use_ssl=args.ldaps,
        scope_expand=not args.no_scope, scope_cap=args.scope_cap,
        integrated=args.integrated,
    )


def _filter_report(report, args):
    min_rank = Severity(args.min_severity).rank
    for gpo in report.gpos:
        gpo.findings = [f for f in gpo.findings if f.severity.rank >= min_rank]
    report.global_findings = [
        f for f in report.global_findings if f.severity.rank >= min_rank
    ]

    if args.gpo:
        needles = [n.lower() for n in args.gpo]
        def match(g):
            hay = f"{g.name or ''} {g.guid}".lower()
            return any(n in hay for n in needles)
        report.gpos = [g for g in report.gpos if match(g)]

    if args.only_interesting:
        report.gpos = [g for g in report.gpos if g.findings]
    return report


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.WARNING,
        format="[%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
    )
    log = logging.getLogger("gpo_dumper.cli")
    log.debug("args: %s", vars(args))

    auto_notes: list[str] = []
    apply_windows_auto(args, auto_notes)
    for line in auto_notes:
        print(f"[auto] {line}", file=sys.stderr)

    try:
        fs = _make_source(args)
    except SMBError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    ldap_cfg = _make_ldap_cfg(args)
    report, resolver = build_report(
        fs, domain=args.domain, ldap_cfg=ldap_cfg,
        run_findings=not args.no_findings,
    )
    report = _filter_report(report, args)

    if args.json:
        text = jsonout.render(report)
    else:
        text = console_report.render(
            report,
            use_color=False if args.no_color else None,
            resolver=resolver,
            show_settings=not args.no_settings,
            max_scope=args.max_scope,
        )

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"[+] written to {args.output}", file=sys.stderr)
    else:
        print(text)

    # exit code reflects worst finding, handy for CI / pipelines
    worst = max((f.severity.rank for f in report.all_findings()), default=-1)
    if worst >= Severity.HIGH.rank:
        return 1
    return 0


_EPILOG = """\
examples:
  # local/mounted copy, no AD
  gpo-dumper --sysvol-path /mnt/sysvol/corp.local

  # remote SYSVOL over SMB + full AD enrichment, pass-the-hash
  gpo-dumper --dc dc01.corp.local -d corp.local -u svc -H :<nthash> --ldap

  # only GPOs with findings, JSON, to a file
  gpo-dumper --sysvol-path ./sysvol --only-interesting --json -o report.json
"""


if __name__ == "__main__":
    raise SystemExit(main())
