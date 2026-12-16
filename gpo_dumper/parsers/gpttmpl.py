"""Parser for ``GptTmpl.inf`` (the Security template, UTF-16LE INI).

We keep a tolerant hand-rolled INI reader because real-world templates have
duplicate keys, bare values, and ``=`` inside values. The result is a plain
section -> list-of-(key, value) structure plus a few typed convenience views.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# Human names for privilege constants (the ones pentesters care about first).
PRIVILEGE_NAMES = {
    "SeDebugPrivilege": "Debug programs",
    "SeImpersonatePrivilege": "Impersonate a client after authentication",
    "SeAssignPrimaryTokenPrivilege": "Replace a process level token",
    "SeTcbPrivilege": "Act as part of the operating system",
    "SeBackupPrivilege": "Back up files and directories",
    "SeRestorePrivilege": "Restore files and directories",
    "SeTakeOwnershipPrivilege": "Take ownership of files or other objects",
    "SeLoadDriverPrivilege": "Load and unload device drivers",
    "SeCreateTokenPrivilege": "Create a token object",
    "SeManageVolumePrivilege": "Perform volume maintenance tasks",
    "SeRemoteInteractiveLogonRight": "Allow log on through Remote Desktop",
    "SeInteractiveLogonRight": "Allow log on locally",
    "SeDenyInteractiveLogonRight": "Deny log on locally",
    "SeNetworkLogonRight": "Access this computer from the network",
    "SeDenyNetworkLogonRight": "Deny access from the network",
    "SeServiceLogonRight": "Log on as a service",
    "SeBatchLogonRight": "Log on as a batch job",
}

# Privileges whose assignment is a direct path to SYSTEM / DA.
DANGEROUS_PRIVILEGES = {
    "SeDebugPrivilege",
    "SeImpersonatePrivilege",
    "SeAssignPrimaryTokenPrivilege",
    "SeTcbPrivilege",
    "SeBackupPrivilege",
    "SeRestorePrivilege",
    "SeTakeOwnershipPrivilege",
    "SeLoadDriverPrivilege",
    "SeCreateTokenPrivilege",
}


@dataclass
class GptTmpl:
    sections: dict[str, list[tuple[str, str]]] = field(default_factory=dict)

    def section(self, name: str) -> list[tuple[str, str]]:
        return self.sections.get(name, [])

    def system_access(self) -> dict[str, str]:
        return {k: v for k, v in self.section("System Access")}

    def kerberos_policy(self) -> dict[str, str]:
        return {k: v for k, v in self.section("Kerberos Policy")}

    def privilege_rights(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for k, v in self.section("Privilege Rights"):
            members = [m.strip() for m in v.split(",") if m.strip()]
            out.setdefault(k, []).extend(members)
        return out

    def group_membership(self) -> dict[str, list[str]]:
        """Restricted Groups: ``<group>__Members`` / ``__Memberof``."""
        out: dict[str, list[str]] = {}
        for k, v in self.section("Group Membership"):
            members = [m.strip() for m in v.split(",") if m.strip()]
            out.setdefault(k, []).extend(members)
        return out

    def registry_values(self) -> list[tuple[str, str]]:
        return self.section("Registry Values")


def parse(text: str) -> GptTmpl:
    sections: dict[str, list[tuple[str, str]]] = {}
    current = None
    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("\ufeff")
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            sections.setdefault(current, [])
            continue
        if current is None:
            continue
        if "=" in line:
            key, _, value = line.partition("=")
            sections[current].append((key.strip(), value.strip()))
        else:
            sections[current].append((line, ""))
    return GptTmpl(sections)
