"""Turn a SYSVOL GPO folder into a populated :class:`GPO` (settings only).

LDAP enrichment and scope/finding computation happen in later stages; this
module is purely about decoding the on-disk contents of one ``{GUID}`` folder.
"""
from __future__ import annotations

from .model import GPO, Setting
from .parsers import gpp, gpttmpl, gptini, registrypol, scripts
from .parsers.gpttmpl import PRIVILEGE_NAMES
from .sources.vfs import SysvolFS

_SIDES = {"Machine": "machine", "User": "user"}


def collect_gpo(fs: SysvolFS, guid: str) -> GPO:
    base = fs.join(fs.policies_root(), guid)
    gpo = GPO(guid=guid.upper(), sysvol_path=base, present_in_sysvol=True)

    _read_gptini(fs, gpo, base)
    for side_dir, side in _SIDES.items():
        _collect_gpttmpl(fs, gpo, base, side_dir, side)
        _collect_registry_pol(fs, gpo, base, side_dir, side)
        _collect_gpp(fs, gpo, base, side_dir, side)
        _collect_scripts(fs, gpo, base, side_dir, side)
    return gpo


def _read_gptini(fs: SysvolFS, gpo: GPO, base: str) -> None:
    p = fs.join(base, "GPT.INI")
    if fs.exists(p):
        try:
            gpo.sysvol_version = gptini.parse_version(fs.read_text(p))
        except Exception:  # noqa: BLE001
            pass


def _collect_gpttmpl(fs: SysvolFS, gpo: GPO, base: str, side_dir: str, side: str) -> None:
    path = fs.join(base, side_dir, "Microsoft/Windows NT/SecEdit/GptTmpl.inf")
    if not fs.exists(path):
        return
    try:
        tmpl = gpttmpl.parse(fs.read_text(path))
    except Exception:  # noqa: BLE001
        return
    src = f"{side_dir}/.../GptTmpl.inf"

    for k, v in tmpl.system_access().items():
        gpo.settings.append(Setting("Account Policy", k, v, side, src))
    for k, v in tmpl.kerberos_policy().items():
        gpo.settings.append(Setting("Kerberos Policy", k, v, side, src))
    for priv, members in tmpl.privilege_rights().items():
        name = PRIVILEGE_NAMES.get(priv, priv)
        gpo.settings.append(
            Setting("User Rights", name, members, side, src, raw=priv)
        )
    for grp, members in tmpl.group_membership().items():
        gpo.settings.append(
            Setting("Restricted Groups", grp, members, side, src)
        )
    for k, v in tmpl.registry_values():
        gpo.settings.append(Setting("Security Options (Registry)", k, v, side, src))


def _collect_registry_pol(fs: SysvolFS, gpo: GPO, base: str, side_dir: str, side: str) -> None:
    path = fs.join(base, side_dir, "registry.pol")
    # SYSVOL is case-insensitive on Windows; our local FS may not be.
    if not fs.exists(path):
        path = fs.join(base, side_dir, "Registry.pol")
    if not fs.exists(path):
        return
    try:
        entries = registrypol.parse(fs.read_bytes(path))
    except Exception:  # noqa: BLE001
        return
    for e in entries:
        gpo.settings.append(
            Setting(
                "Registry",
                f"{e.key}\\{e.value}",
                e.data,
                side,
                f"{side_dir}/Registry.pol",
                raw=e.type_name,
            )
        )


def _collect_gpp(fs: SysvolFS, gpo: GPO, base: str, side_dir: str, side: str) -> None:
    pref_dir = fs.join(base, side_dir, "Preferences")
    if not fs.exists(pref_dir):
        return
    for sub in fs.list_dir(pref_dir):
        subdir = fs.join(pref_dir, sub)
        if not fs.is_dir(subdir):
            continue
        for name in fs.list_dir(subdir):
            if not name.lower().endswith(".xml"):
                continue
            fpath = fs.join(subdir, name)
            try:
                items = gpp.parse_file(name, fs.read_text(fpath))
            except Exception:  # noqa: BLE001
                continue
            for item in items:
                gpo.settings.append(
                    Setting(
                        f"GPP {item.kind}",
                        item.attrs.get("name") or item.raw_tag,
                        item.to_dict(),
                        side,
                        f"{side_dir}/Preferences/{sub}/{name}",
                    )
                )


def _collect_scripts(fs: SysvolFS, gpo: GPO, base: str, side_dir: str, side: str) -> None:
    for fname, engine in (("scripts.ini", "cmd"), ("psscripts.ini", "powershell")):
        path = fs.join(base, side_dir, "Scripts", fname)
        if not fs.exists(path):
            continue
        try:
            entries = scripts.parse(fs.read_text(path), engine)
        except Exception:  # noqa: BLE001
            continue
        for e in entries:
            gpo.settings.append(
                Setting(
                    "Scripts",
                    f"{e.phase} ({e.engine})",
                    {"cmdline": e.cmdline, "parameters": e.parameters},
                    side,
                    f"{side_dir}/Scripts/{fname}",
                )
            )
