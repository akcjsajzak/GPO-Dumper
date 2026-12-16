import pytest

from gpo_dumper.engine import build_report
from gpo_dumper.model import Severity
from gpo_dumper.report import console as console_report
from gpo_dumper.report import jsonout
from gpo_dumper.sources.local import LocalSysvol

from .make_sysvol import GPO1, GPO2, build


@pytest.fixture()
def sysvol(tmp_path):
    dom = build(str(tmp_path))
    return LocalSysvol(str(tmp_path))  # point at share root -> auto-find domain


def test_discovers_both_gpos(sysvol):
    report, _ = build_report(sysvol, domain="corp.local")
    guids = {g.guid for g in report.gpos}
    assert GPO1 in guids
    assert GPO2 in guids
    assert report.ldap_used is False


def test_settings_collected(sysvol):
    report, _ = build_report(sysvol, domain="corp.local")
    by_guid = {g.guid: g for g in report.gpos}
    g1 = by_guid[GPO1]
    cats = {s.category for s in g1.settings}
    assert "Account Policy" in cats
    assert "User Rights" in cats
    assert "Registry" in cats
    # registry.pol decoded
    reg = [s for s in g1.settings if s.category == "Registry"]
    assert any("NoAutoUpdate" in s.name for s in reg)


def test_findings_cpassword_and_privs(sysvol):
    report, _ = build_report(sysvol, domain="corp.local")
    titles = [f.title for f in report.all_findings()]
    assert any("cpassword" in t for t in titles)
    assert any("Debug programs" in t for t in titles)
    assert any("Weak minimum password length" in t for t in titles)
    assert any("Restricted Groups grants local admin" in t for t in titles)
    # the critical cpassword carries the cleartext
    cpw = [f for f in report.all_findings() if "cpassword" in f.title][0]
    assert cpw.severity == Severity.CRITICAL
    assert cpw.evidence["password"] == "Summer2021!"


def test_json_render(sysvol):
    report, _ = build_report(sysvol, domain="corp.local")
    import json
    data = json.loads(jsonout.render(report))
    assert data["domain"] == "corp.local"
    assert len(data["gpos"]) == 2


def test_console_render_no_crash(sysvol):
    report, resolver = build_report(sysvol, domain="corp.local")
    text = console_report.render(report, use_color=False, resolver=resolver)
    assert "SYSVOL / GPO analysis" in text
    assert "FINDINGS" in text
    # SID should be resolved via well-known table
    assert "BUILTIN\\Administrators" in text


def test_sid_resolution_offline():
    from gpo_dumper.sids import resolve_well_known
    assert resolve_well_known("S-1-5-32-544") == "BUILTIN\\Administrators"
    assert resolve_well_known("*S-1-5-18") == "Local System"
    assert resolve_well_known("S-1-5-21-1-2-3-512") == "Domain Admins"
    assert resolve_well_known("S-1-5-21-1-2-3-9999") is None
