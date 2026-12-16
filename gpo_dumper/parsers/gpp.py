"""Group Policy Preferences parsers, including cpassword decryption.

Covers the files under ``{Machine,User}\\Preferences\\``:
Groups, Users, Services, ScheduledTasks, Drives, Files, Registry, DataSources,
Printers. We decode each item's action + key attributes generically and pull
out every ``cpassword`` we can find, decrypting it with the public AES key.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from xml.etree import ElementTree as ET

from ..sids import GPP_AES_KEY

try:
    from Cryptodome.Cipher import AES  # pycryptodomex (impacket dep)
    _HAVE_AES = True
except Exception:  # pragma: no cover
    try:
        from Crypto.Cipher import AES
        _HAVE_AES = True
    except Exception:
        _HAVE_AES = False


# Which GPP file maps to which XML element + the attributes worth showing.
GPP_FILES = {
    "Groups.xml": ("Group/User", ["name", "action", "newName", "description"]),
    "Services.xml": ("NTService", ["name", "serviceName", "startupType", "accountName"]),
    "ScheduledTasks.xml": ("Task/TaskV2/ImmediateTaskV2",
                           ["name", "runAs", "action", "appName", "command", "arguments"]),
    "Drives.xml": ("Drive", ["name", "path", "letter", "action", "userName"]),
    "Files.xml": ("File", ["fromPath", "targetPath", "action"]),
    "Registry.xml": ("Registry", ["name", "key", "hive", "action"]),
    "DataSources.xml": ("DataSource", ["name", "dsn", "username", "action"]),
    "Printers.xml": ("SharedPrinter/Printer", ["name", "path", "action"]),
    "EnvironmentVariables.xml": ("EnvironmentVariable", ["name", "value", "action"]),
    "NetworkShares.xml": ("NetShare", ["name", "path", "action"]),
}

_ACTION_MAP = {"C": "Create", "R": "Replace", "U": "Update", "D": "Delete"}


@dataclass
class GppItem:
    kind: str  # the file/category, e.g. "Groups"
    attrs: dict
    cpassword: str | None = None
    decrypted_password: str | None = None
    members: list[dict] = field(default_factory=list)  # for Groups
    raw_tag: str = ""

    def to_dict(self) -> dict:
        d = {"kind": self.kind, "attrs": self.attrs}
        if self.cpassword:
            d["cpassword"] = self.cpassword
            d["decrypted_password"] = self.decrypted_password
        if self.members:
            d["members"] = self.members
        return d


def decrypt_cpassword(cpassword: str) -> str | None:
    """Decrypt a GPP cpassword blob. Returns None if crypto is unavailable
    or the blob is malformed."""
    if not cpassword:
        return None
    if not _HAVE_AES:
        return None
    s = cpassword.strip()
    s += "=" * (-len(s) % 4)  # fix base64 padding (MS strips it)
    try:
        enc = base64.b64decode(s)
        cipher = AES.new(GPP_AES_KEY, AES.MODE_CBC, iv=b"\x00" * 16)
        dec = cipher.decrypt(enc)
        pad = dec[-1]
        if 1 <= pad <= 16:
            dec = dec[:-pad]
        return dec.decode("utf-16-le", errors="replace")
    except Exception:  # noqa: BLE001
        return None


def normalize_action(value: str | None) -> str:
    if value is None:
        return ""
    return _ACTION_MAP.get(value, value)


def parse_file(filename: str, text: str) -> list[GppItem]:
    """Parse one GPP XML document into a list of items."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return []

    kind = filename.replace(".xml", "")
    items: list[GppItem] = []

    # Walk every element; anything carrying a Properties child (or cpassword)
    # is an actionable item. This is resilient to the many element names.
    for elem in root.iter():
        props = elem.find("Properties")
        if props is None:
            continue
        attrs = dict(props.attrib)
        # friendly action
        if "action" in attrs:
            attrs["action"] = normalize_action(attrs["action"])
        # the item's display name usually lives on the parent element
        if "name" in elem.attrib and "name" not in attrs:
            attrs["name"] = elem.attrib["name"]

        cpw = attrs.get("cpassword") or props.attrib.get("cpassword")
        item = GppItem(kind=kind, attrs=attrs, raw_tag=elem.tag)
        if cpw:
            item.cpassword = cpw
            item.decrypted_password = decrypt_cpassword(cpw)

        # Group membership
        members_el = props.find("Members")
        if members_el is not None:
            for m in members_el.findall("Member"):
                item.members.append(dict(m.attrib))
        items.append(item)
    return items
