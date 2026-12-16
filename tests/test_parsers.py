import struct

from gpo_dumper.parsers import gpp, gpttmpl, gptini, registrypol, scripts


def test_registrypol_roundtrip():
    sep = b";\x00"
    body = b"PReg" + struct.pack("<I", 1)
    body += b"[\x00" + "HKLM\\X".encode("utf-16-le") + b"\x00\x00" + sep
    body += "Val".encode("utf-16-le") + b"\x00\x00" + sep
    body += struct.pack("<I", 4) + sep
    body += struct.pack("<I", 4) + sep
    body += struct.pack("<I", 1) + b"]\x00"
    entries = registrypol.parse(body)
    assert len(entries) == 1
    assert entries[0].key == "HKLM\\X"
    assert entries[0].value == "Val"
    assert entries[0].data == 1
    assert entries[0].type_name == "REG_DWORD"


def test_registrypol_rejects_garbage():
    import pytest
    with pytest.raises(registrypol.PRegError):
        registrypol.parse(b"not a preg file")


def test_gpttmpl_sections():
    text = (
        "[System Access]\n"
        "MinimumPasswordLength = 6\n"
        "[Privilege Rights]\n"
        "SeDebugPrivilege = *S-1-5-32-544,*S-1-5-21-1-2-3-1105\n"
        "[Group Membership]\n"
        "*S-1-5-32-544__Members = *S-1-5-21-1-2-3-1107\n"
    )
    t = gpttmpl.parse(text)
    assert t.system_access()["MinimumPasswordLength"] == "6"
    pr = t.privilege_rights()
    assert pr["SeDebugPrivilege"] == ["*S-1-5-32-544", "*S-1-5-21-1-2-3-1105"]
    gm = t.group_membership()
    assert gm["*S-1-5-32-544__Members"] == ["*S-1-5-21-1-2-3-1107"]


def test_gpp_cpassword_decrypt():
    assert gpp.decrypt_cpassword("DFo58CwlYMizGqNu0IyQQAj99VfeU4HcWYCOs1R+b4g") == "Summer2021!"


def test_gpp_parse_groups():
    xml = (
        '<?xml version="1.0"?>'
        '<Groups>'
        '<User name="svc"><Properties action="C" userName="svc" '
        'cpassword="DFo58CwlYMizGqNu0IyQQAj99VfeU4HcWYCOs1R+b4g"/></User>'
        '</Groups>'
    )
    items = gpp.parse_file("Groups.xml", xml)
    assert len(items) == 1
    assert items[0].cpassword
    assert items[0].decrypted_password == "Summer2021!"
    assert items[0].attrs["action"] == "Create"


def test_scripts_ini():
    text = "[Startup]\n0CmdLine=a.bat\n0Parameters=/x\n1CmdLine=b.ps1\n"
    out = scripts.parse(text, "cmd")
    assert len(out) == 2
    assert out[0].cmdline == "a.bat"
    assert out[0].parameters == "/x"
    assert out[0].phase == "Startup"


def test_gptini_version_split():
    assert gptini.parse_version("[General]\nVersion=65540\n") == 65540
    user, comp = gptini.split_version(65540)
    assert (user, comp) == (1, 4)
