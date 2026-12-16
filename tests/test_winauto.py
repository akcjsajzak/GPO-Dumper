from gpo_dumper import winauto
from gpo_dumper.cli import apply_windows_auto, build_parser


def test_detect_domain_from_env(monkeypatch):
    monkeypatch.setenv("USERDNSDOMAIN", "CORP.LOCAL")
    assert winauto.detect_domain() == "corp.local"


def test_detect_dc_from_logonserver(monkeypatch):
    monkeypatch.setenv("LOGONSERVER", "\\\\DC01")
    assert winauto.detect_dc("corp.local") == "dc01.corp.local"


def test_sysvol_unc():
    assert winauto.sysvol_unc("corp.local") == r"\\corp.local\sysvol"
    assert winauto.sysvol_unc(None) is None


def _args(argv):
    return build_parser().parse_args(argv)


def test_auto_noop_off_windows(monkeypatch):
    monkeypatch.setattr(winauto, "is_windows", lambda: False)
    args = _args([])
    apply_windows_auto(args, [])
    assert args.ldap is False
    assert args.sysvol_path is None


def test_auto_full_zero_arg_windows(monkeypatch):
    monkeypatch.setattr(winauto, "is_windows", lambda: True)
    monkeypatch.setattr(winauto, "detect_domain", lambda: "corp.local")
    monkeypatch.setattr(winauto, "detect_dc", lambda d: "dc01.corp.local")
    args = _args([])  # no arguments at all
    notes = []
    apply_windows_auto(args, notes)
    assert args.domain == "corp.local"
    assert args.ldap_server == "dc01.corp.local"
    assert args.sysvol_path == r"\\corp.local\sysvol"
    assert args.ldap is True
    assert args.integrated is True
    assert any("integrated" in n for n in notes)


def test_auto_respects_no_ldap(monkeypatch):
    monkeypatch.setattr(winauto, "is_windows", lambda: True)
    monkeypatch.setattr(winauto, "detect_domain", lambda: "corp.local")
    monkeypatch.setattr(winauto, "detect_dc", lambda d: "dc01.corp.local")
    args = _args(["--no-ldap"])
    apply_windows_auto(args, [])
    assert args.ldap is False
    assert args.integrated is False


def test_auto_uses_supplied_creds(monkeypatch):
    monkeypatch.setattr(winauto, "is_windows", lambda: True)
    monkeypatch.setattr(winauto, "detect_domain", lambda: "corp.local")
    monkeypatch.setattr(winauto, "detect_dc", lambda d: "dc01.corp.local")
    args = _args(["-u", "svc", "-p", "pw"])
    apply_windows_auto(args, [])
    assert args.ldap is True
    assert args.integrated is False  # creds supplied -> not integrated


def test_debug_flag_parses():
    assert _args(["--debug"]).debug is True
    assert _args([]).debug is False


def test_auto_keeps_explicit_sysvol(monkeypatch):
    monkeypatch.setattr(winauto, "is_windows", lambda: True)
    monkeypatch.setattr(winauto, "detect_domain", lambda: "corp.local")
    monkeypatch.setattr(winauto, "detect_dc", lambda d: "dc01.corp.local")
    args = _args(["--sysvol-path", "C:/sv"])
    apply_windows_auto(args, [])
    assert args.sysvol_path == "C:/sv"  # not overwritten by UNC
    assert args.ldap is True
