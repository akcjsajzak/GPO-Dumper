"""Parser for ``scripts.ini`` / ``psscripts.ini`` (logon/logoff/startup/shutdown).

Format is an INI with ``[Startup]`` / ``[Shutdown]`` / ``[Logon]`` / ``[Logoff]``
sections and numbered ``0CmdLine`` / ``0Parameters`` pairs.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ScriptEntry:
    phase: str          # Startup | Shutdown | Logon | Logoff
    engine: str         # "cmd" or "powershell"
    cmdline: str
    parameters: str = ""


def parse(text: str, engine: str = "cmd") -> list[ScriptEntry]:
    sections: dict[str, dict[str, str]] = {}
    current = None
    for raw in text.splitlines():
        line = raw.strip().lstrip("\ufeff")
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            sections.setdefault(current, {})
            continue
        if current is None or "=" not in line:
            continue
        k, _, v = line.partition("=")
        sections[current][k.strip()] = v.strip()

    out: list[ScriptEntry] = []
    for phase, kv in sections.items():
        # collect indices from NCmdLine keys
        indices = sorted(
            {k[:-len("CmdLine")] for k in kv if k.endswith("CmdLine")},
            key=lambda x: (len(x), x),
        )
        for idx in indices:
            cmd = kv.get(f"{idx}CmdLine", "")
            params = kv.get(f"{idx}Parameters", "")
            if cmd:
                out.append(ScriptEntry(phase, engine, cmd, params))
    return out
