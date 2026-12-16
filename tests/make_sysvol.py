"""Generate a synthetic SYSVOL tree for tests and demos.

Produces two GPOs under ``<root>/<domain>/Policies``:
  * {31B2...} "Default Domain Policy" - weak password policy, SeDebug grant
  * {AAAA...} "Deploy Local Admin"   - GPP cpassword, Restricted Groups,
                                        a startup script

Also builds a PReg (Registry.pol) binary by hand so the binary parser is
exercised end to end.
"""
from __future__ import annotations

import os
import struct

DOMAIN = "corp.local"
GPO1 = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
GPO2 = "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"


def _w16(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(b"\xff\xfe" + text.encode("utf-16-le"))


def _w8(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _wb(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


def _preg(entries) -> bytes:
    """entries: list of (key, value, type, data_bytes)."""
    out = b"PReg" + struct.pack("<I", 1)
    sep = b";\x00"
    for key, value, rtype, data in entries:
        out += b"[\x00"
        out += key.encode("utf-16-le") + b"\x00\x00" + sep
        out += value.encode("utf-16-le") + b"\x00\x00" + sep
        out += struct.pack("<I", rtype) + sep
        out += struct.pack("<I", len(data)) + sep
        out += data
        out += b"]\x00"
    return out


def build(root: str) -> str:
    """Create the tree under ``root``; return the domain root path."""
    dom = os.path.join(root, DOMAIN)
    pol = os.path.join(dom, "Policies")

    # ---- GPO1: Default Domain Policy ----
    g1 = os.path.join(pol, GPO1)
    _w8(os.path.join(g1, "GPT.INI"), "[General]\r\nVersion=4\r\n")
    _w16(
        os.path.join(g1, "Machine", "Microsoft", "Windows NT", "SecEdit", "GptTmpl.inf"),
        "[Unicode]\r\nUnicode=yes\r\n"
        "[System Access]\r\n"
        "MinimumPasswordLength = 6\r\n"
        "PasswordComplexity = 0\r\n"
        "ClearTextPassword = 0\r\n"
        "LockoutBadCount = 0\r\n"
        "[Kerberos Policy]\r\n"
        "MaxTicketAge = 10\r\n"
        "[Privilege Rights]\r\n"
        "SeDebugPrivilege = *S-1-5-32-544,*S-1-5-21-111-222-333-1105\r\n"
        "SeInteractiveLogonRight = *S-1-5-32-545\r\n"
        "[Version]\r\nsignature=\"$CHICAGO$\"\r\n",
    )
    # a Registry.pol on the machine side
    _wb(
        os.path.join(g1, "Machine", "Registry.pol"),
        _preg([
            ("Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU",
             "NoAutoUpdate", 4, struct.pack("<I", 1)),
            ("Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
             "EnableLUA", 4, struct.pack("<I", 0)),
        ]),
    )

    # ---- GPO2: Deploy Local Admin ----
    g2 = os.path.join(pol, GPO2)
    _w8(os.path.join(g2, "GPT.INI"), "[General]\r\nVersion=8\r\n")
    # GPP Groups.xml with a cpassword (classic MS14-025)
    groups_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\r\n'
        '<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">\r\n'
        '  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="helpdesk" '
        'image="2" changed="2021-01-01 00:00:00" uid="{A}">\r\n'
        '    <Properties action="U" newName="" fullName="" description="" '
        'cpassword="DFo58CwlYMizGqNu0IyQQAj99VfeU4HcWYCOs1R+b4g" '
        'changeLogon="0" noChange="1" neverExpires="1" acctDisabled="0" '
        'userName="helpdesk"/>\r\n'
        '  </User>\r\n'
        '  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" '
        'name="Administrators (built-in)" image="2" changed="2021-01-01" uid="{B}">\r\n'
        '    <Properties action="U" newName="" description="" '
        'groupSid="S-1-5-32-544" groupName="Administrators (built-in)">\r\n'
        '      <Members>\r\n'
        '        <Member name="CORP\\helpdesk" action="ADD" sid="S-1-5-21-111-222-333-1106"/>\r\n'
        '      </Members>\r\n'
        '    </Properties>\r\n'
        '  </Group>\r\n'
        '</Groups>\r\n'
    )
    _w8(os.path.join(g2, "Machine", "Preferences", "Groups", "Groups.xml"), groups_xml)
    # Restricted Groups too (via GptTmpl)
    _w16(
        os.path.join(g2, "Machine", "Microsoft", "Windows NT", "SecEdit", "GptTmpl.inf"),
        "[Unicode]\r\nUnicode=yes\r\n"
        "[Group Membership]\r\n"
        "*S-1-5-32-544__Members = *S-1-5-21-111-222-333-1107\r\n"
        "*S-1-5-32-544__Memberof =\r\n"
        "[Version]\r\nsignature=\"$CHICAGO$\"\r\n",
    )
    # startup script
    _w16(
        os.path.join(g2, "Machine", "Scripts", "scripts.ini"),
        "[Startup]\r\n0CmdLine=install.bat\r\n0Parameters=/silent\r\n",
    )
    _w8(os.path.join(g2, "Machine", "Scripts", "Startup", "install.bat"),
        "@echo off\r\nnet localgroup administrators corp\\helpdesk /add\r\n")

    return dom


if __name__ == "__main__":
    import sys
    out = sys.argv[1] if len(sys.argv) > 1 else "./sysvol_demo"
    path = build(out)
    print(f"built synthetic SYSVOL at: {path}")
