"""Optional LDAP enrichment.

SYSVOL tells us *what* a GPO does; AD tells us its name, where it is linked,
who it applies to (security filtering) and who can edit it. This module is the
only place that talks LDAP, and every method degrades gracefully: if the bind
or a query fails, enrichment is skipped and the SYSVOL-only report still stands.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field

from .model import GPO, Link, ScopedObject, Trustee
from .sids import resolve_well_known

log = logging.getLogger("gpo_dumper.ldap")

try:
    from impacket.ldap import ldap, ldapasn1
    from impacket.ldap.ldaptypes import SR_SECURITY_DESCRIPTOR
    from impacket.uuid import bin_to_string
    _HAVE_LDAP = True
except Exception:  # pragma: no cover
    _HAVE_LDAP = False

# Extended-right GUID for "Apply Group Policy".
APPLY_GP_GUID = "edacfd8f-ffb3-11d1-b41d-00a0c968f939"

# Access-mask bits that amount to "can modify this GPO".
WRITE_MASKS = {
    0x10000000: "GenericAll",
    0x40000000: "GenericWrite",
    0x00040000: "WriteDacl",
    0x00080000: "WriteOwner",
    0x00000020: "WriteProperty",
    0x00000002: "AddChild",
}
CONTROL_ACCESS = 0x00000100

# Default principals we do NOT flag as suspicious GPO editors (by RID or SID).
_DEFAULT_EDITOR_RIDS = {512, 519, 520, 518}
_DEFAULT_EDITOR_SIDS = {
    "S-1-5-18", "S-1-5-32-544", "S-1-3-0", "S-1-5-9", "S-1-5-10",
}

_GUID_RE = re.compile(r"\{[0-9A-Fa-f-]{36}\}")


@dataclass
class LdapConfig:
    dc_host: str
    domain: str
    username: str = ""
    password: str = ""
    lmhash: str = ""
    nthash: str = ""
    aes_key: str = ""
    kerberos: bool = False
    dc_ip: str | None = None
    use_ssl: bool = False
    scope_expand: bool = True
    scope_cap: int = 500
    #: Windows integrated (SSO) auth via ldap3 + SASL/GSSAPI; set by the CLI
    #: when running domain-joined with no explicit credentials.
    integrated: bool = False


class LdapEnricher:
    def __init__(self, cfg: LdapConfig, client: "LdapClient | None" = None):
        self.cfg = cfg
        self.base_dn = _domain_to_dn(cfg.domain)
        # The client owns the connection and returns normalised dict rows.
        self.client = client or build_client(cfg)
        self._sid_cache: dict[str, str] = {}
        self._gpo_meta: dict[str, dict] = {}
        self._links_by_guid: dict[str, list[Link]] = {}
        self._dn_by_guid: dict[str, str] = {}

    # ---- public entry ---------------------------------------------------
    def load(self) -> None:
        self._load_sid_map()
        self._load_gpos()
        self._load_links()
        log.debug("loaded %d SID mappings, %d GPOs in AD, links for %d GPOs",
                  len(self._sid_cache), len(self._gpo_meta),
                  len(self._links_by_guid))

    def enrich(self, gpo: GPO) -> None:
        guid = _norm_guid(gpo.guid)
        meta = self._gpo_meta.get(guid)
        if meta:
            gpo.present_in_ad = True
            gpo.name = meta.get("displayName") or gpo.name
            gpo.gpc_dn = meta.get("dn")
            gpo.ad_version = meta.get("version")
            gpo.wmi_filter = meta.get("wmi")
            flags = meta.get("flags", 0)
            gpo.user_enabled = not (flags & 1)
            gpo.computer_enabled = not (flags & 2)
            gpo.security_filters = meta.get("apply_filters", [])
            gpo.editors = meta.get("editors", [])
        gpo.links = self._links_by_guid.get(guid, [])
        if self.cfg.scope_expand and gpo.links:
            self._expand_scope(gpo)

    def gpos_in_ad(self) -> dict[str, dict]:
        return self._gpo_meta

    def resolve_sid(self, sid: str) -> str | None:
        sid = sid.strip().lstrip("*")
        if sid in self._sid_cache:
            return self._sid_cache[sid]
        return resolve_well_known(sid)

    # ---- loaders --------------------------------------------------------
    def _search(self, base, filt, attrs):
        """Delegate to the backend client; always returns a list of dicts
        shaped ``{"dn": str, <attr>: [bytes, ...]}``."""
        return self.client.search(base, filt, attrs)

    def _load_sid_map(self) -> None:
        res = self._search(
            self.base_dn,
            "(|(objectClass=user)(objectClass=group)(objectClass=computer))",
            ["sAMAccountName", "objectSid"],
        )
        for d in res:
            sid = _decode_sid(d.get("objectSid"))
            sam = _first_str(d.get("sAMAccountName"))
            if sid and sam:
                self._sid_cache[sid] = f"{self.cfg.domain.split('.')[0]}\\{sam}"

    def _load_gpos(self) -> None:
        res = self._search(
            f"CN=Policies,CN=System,{self.base_dn}",
            "(objectClass=groupPolicyContainer)",
            ["cn", "displayName", "gPCFileSysPath", "versionNumber",
             "flags", "gPCWQLFilter", "nTSecurityDescriptor"],
        )
        for d in res:
            cn = _first_str(d.get("cn"))
            if not cn:
                continue
            guid = _norm_guid(cn)
            apply_filters, editors = self._parse_sd(d.get("nTSecurityDescriptor"))
            self._gpo_meta[guid] = {
                "dn": d.get("dn"),
                "displayName": _first_str(d.get("displayName")),
                "version": _first_int(d.get("versionNumber")),
                "flags": _first_int(d.get("flags")) or 0,
                "wmi": _wmi_name(_first_str(d.get("gPCWQLFilter"))),
                "apply_filters": apply_filters,
                "editors": editors,
            }
            self._dn_by_guid[guid] = d.get("dn")

    def _load_links(self) -> None:
        # Domain root + all OUs + sites carry gPLink.
        targets = []
        targets += self._search(
            self.base_dn, "(objectClass=domainDNS)", ["gPLink", "distinguishedName"]
        )
        targets += self._search(
            self.base_dn, "(objectClass=organizationalUnit)",
            ["gPLink", "distinguishedName"],
        )
        # sites live in the configuration NC
        cfg_nc = f"CN=Configuration,{self.base_dn}"
        targets += self._search(
            f"CN=Sites,{cfg_nc}", "(objectClass=site)",
            ["gPLink", "distinguishedName"],
        )
        for d in targets:
            dn = d.get("dn") or _first_str(d.get("distinguishedName"))
            gplink = _first_str(d.get("gPLink"))
            if not dn or not gplink:
                continue
            for order, (gpo_dn, flags) in enumerate(_parse_gplink(gplink)):
                guid = _guid_from_dn(gpo_dn)
                if not guid:
                    continue
                link = Link(
                    target_dn=dn,
                    enforced=bool(flags & 2),
                    enabled=not (flags & 1),
                    order=order,
                )
                self._links_by_guid.setdefault(guid, []).append(link)

    # ---- scope expansion ------------------------------------------------
    def _expand_scope(self, gpo: GPO) -> None:
        seen: set[str] = set()
        for link in gpo.links:
            if not link.enabled:
                continue
            res = self._search(
                link.target_dn,
                "(|(objectClass=user)(objectClass=computer))",
                ["sAMAccountName", "objectSid", "objectClass"],
            )
            for d in res:
                if len(gpo.scoped_objects) >= self.cfg.scope_cap:
                    gpo.notes.append(
                        f"scope truncated at {self.cfg.scope_cap} objects"
                    )
                    return
                dn = d.get("dn")
                if not dn or dn in seen:
                    continue
                seen.add(dn)
                classes = [_bytes_str(v) for v in (d.get("objectClass") or [])]
                oc = "computer" if "computer" in classes else "user"
                gpo.scoped_objects.append(
                    ScopedObject(
                        dn=dn,
                        sam=_first_str(d.get("sAMAccountName")),
                        sid=_decode_sid(d.get("objectSid")),
                        object_class=oc,
                        via_ou=link.target_dn,
                    )
                )

    # ---- security descriptor --------------------------------------------
    def _parse_sd(self, raw_vals):
        apply_filters: list[Trustee] = []
        editors: list[Trustee] = []
        raw = _first_bytes(raw_vals)
        if not raw:
            return apply_filters, editors
        try:
            sd = SR_SECURITY_DESCRIPTOR(data=raw)
        except Exception:  # noqa: BLE001
            return apply_filters, editors
        if not sd["Dacl"]:
            return apply_filters, editors
        for ace in sd["Dacl"].aces:
            atype = ace["AceType"]
            if atype not in (0x00, 0x05):  # allowed / allowed-object
                continue
            body = ace["Ace"]
            try:
                sid = body["Sid"].formatCanonical()
                mask = body["Mask"]["Mask"]
            except Exception:  # noqa: BLE001
                continue
            name = self.resolve_sid(sid)

            # Apply Group Policy?
            if atype == 0x05 and (mask & CONTROL_ACCESS):
                obj_guid = _ace_object_guid(body)
                if obj_guid and obj_guid.lower() == APPLY_GP_GUID:
                    apply_filters.append(Trustee(sid, name, "Apply Group Policy"))

            # Editable by a non-default principal?
            granted = [lbl for bit, lbl in WRITE_MASKS.items() if mask & bit]
            if granted and not _is_default_editor(sid):
                editors.append(Trustee(sid, name, "+".join(granted)))
        return apply_filters, editors


# ===================== LDAP backend clients ==============================
# A client owns one connection and exposes a single search() that returns
# rows as dicts: {"dn": str, <attr>: [bytes, ...]}. The enricher is backend
# agnostic; security-descriptor and SID bytes are parsed the same way for both.

class LdapClient:
    """Interface. ``search`` never raises: it returns [] on error."""

    description = "ldap"

    def search(self, base: str, filt: str, attrs: list[str]) -> list[dict]:
        raise NotImplementedError


class ImpacketClient(LdapClient):
    """impacket backend: password, NTLM pass-the-hash, Kerberos (ccache)."""

    def __init__(self, cfg: LdapConfig):
        if not _HAVE_LDAP:
            raise RuntimeError("impacket is required for LDAP enrichment")
        self.base_dn = _domain_to_dn(cfg.domain)
        proto = "ldaps" if cfg.use_ssl else "ldap"
        self.conn = ldap.LDAPConnection(
            f"{proto}://{cfg.dc_host}", self.base_dn, cfg.dc_ip or cfg.dc_host
        )
        if cfg.kerberos:
            self.conn.kerberosLogin(
                cfg.username, cfg.password, cfg.domain,
                cfg.lmhash, cfg.nthash, cfg.aes_key, cfg.dc_ip or cfg.dc_host,
            )
        else:
            self.conn.login(
                cfg.username, cfg.password, cfg.domain, cfg.lmhash, cfg.nthash
            )
        method = "kerberos" if cfg.kerberos else (
            "pass-the-hash" if cfg.nthash else "password")
        self.description = f"impacket ldap://{cfg.dc_host}"
        log.debug("LDAP bind OK: %s as %s\\%s (%s), base=%s",
                  self.description, cfg.domain, cfg.username or "<none>",
                  method, self.base_dn)

    def search(self, base, filt, attrs):
        try:
            raw = self.conn.search(
                searchBase=base, searchFilter=filt, attributes=attrs, sizeLimit=0
            )
        except ldap.LDAPSearchError as exc:
            if "sizeLimit" in str(exc) and getattr(exc, "answers", None):
                log.debug("search hit size limit (partial): base=%s filter=%s", base, filt)
                raw = exc.answers
            else:
                log.debug("search error: base=%s filter=%s err=%s", base, filt, exc)
                return []
        except Exception as exc:  # noqa: BLE001
            log.debug("search exception: base=%s filter=%s err=%s", base, filt, exc)
            return []
        out = []
        for item in raw:
            d = _entry_to_dict(item)
            if d:
                out.append(d)
        log.debug("search: base=%s filter=%s attrs=%d -> %d rows",
                  base, filt, len(attrs), len(out))
        return out


class Ldap3Client(LdapClient):
    """ldap3 backend, used for Windows integrated (SSO) auth via SASL/GSSAPI.

    Also handles plaintext simple/NTLM binds if ever needed, but the CLI only
    routes the integrated case here; impacket remains the default elsewhere.
    """

    def __init__(self, cfg: LdapConfig):
        try:
            import ldap3
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(
                "ldap3 is required for Windows integrated LDAP auth"
            ) from exc
        self._ldap3 = ldap3
        self.base_dn = _domain_to_dn(cfg.domain)
        port = 636 if cfg.use_ssl else 389
        server = ldap3.Server(
            cfg.dc_host, port=port, use_ssl=cfg.use_ssl, get_info=ldap3.NONE
        )
        if cfg.integrated:
            # Kerberos SSO: on Windows this uses the logged-on user's TGT via
            # winkerberos/SSPI; no password is supplied.
            self.conn = ldap3.Connection(
                server, authentication=ldap3.SASL, sasl_mechanism=ldap3.KERBEROS,
                auto_bind=True,
            )
            self.description = f"ldap3 (integrated/Kerberos) ldap://{cfg.dc_host}"
        elif cfg.username:
            user = f"{cfg.domain}\\{cfg.username}"
            self.conn = ldap3.Connection(
                server, user=user, password=cfg.password,
                authentication=ldap3.NTLM, auto_bind=True,
            )
            self.description = f"ldap3 (NTLM) ldap://{cfg.dc_host}"
        else:
            self.conn = ldap3.Connection(server, auto_bind=True)  # anonymous
            self.description = f"ldap3 (anonymous) ldap://{cfg.dc_host}"
        log.debug("LDAP bind OK: %s, whoami=%s, base=%s",
                  self.description, _safe_whoami(self.conn), self.base_dn)

    def search(self, base, filt, attrs):
        ldap3 = self._ldap3
        try:
            self.conn.search(
                search_base=base, search_filter=filt,
                search_scope=ldap3.SUBTREE, attributes=attrs,
            )
        except Exception as exc:  # noqa: BLE001
            log.debug("search exception: base=%s filter=%s err=%s", base, filt, exc)
            return []
        out = []
        for entry in self.conn.response or []:
            if entry.get("type") != "searchResEntry":
                continue
            d = {"dn": entry.get("dn", "")}
            for key, vals in (entry.get("raw_attributes") or {}).items():
                d[key] = list(vals)  # list of bytes
            out.append(d)
        log.debug("search: base=%s filter=%s attrs=%d -> %d rows",
                  base, filt, len(attrs), len(out))
        return out


def build_client(cfg: LdapConfig) -> LdapClient:
    """Pick a backend. Windows integrated SSO -> ldap3; everything else ->
    impacket (keeps pass-the-hash and Kerberos-ccache behaviour)."""
    if cfg.integrated:
        return Ldap3Client(cfg)
    return ImpacketClient(cfg)


# ===================== module-level helpers ==============================
def _safe_whoami(conn) -> str:
    try:
        return conn.extend.standard.who_am_i() or "?"
    except Exception:  # noqa: BLE001
        return "?"


def _domain_to_dn(domain: str) -> str:
    return ",".join(f"DC={p}" for p in domain.split("."))


def _norm_guid(cn: str) -> str:
    cn = cn.strip()
    if not cn.startswith("{"):
        cn = "{" + cn
    if not cn.endswith("}"):
        cn = cn + "}"
    return cn.upper()


def _guid_from_dn(dn: str) -> str | None:
    m = _GUID_RE.search(dn)
    return _norm_guid(m.group(0)) if m else None


def _parse_gplink(gplink: str) -> list[tuple[str, int]]:
    """gPLink is ``[LDAP://cn=...;0][LDAP://cn=...;2]`` (flags: 1=disabled,2=enforced)."""
    out = []
    for m in re.finditer(r"\[LDAP://([^;]+);(\d+)\]", gplink):
        out.append((m.group(1), int(m.group(2))))
    return out


def _wmi_name(val: str | None) -> str | None:
    if not val:
        return None
    # format: [domain;{GUID};0]
    m = re.search(r"\{[0-9A-Fa-f-]{36}\}", val)
    return m.group(0) if m else val


def _is_default_editor(sid: str) -> bool:
    if sid in _DEFAULT_EDITOR_SIDS:
        return True
    if sid.startswith("S-1-5-21-"):
        try:
            rid = int(sid.split("-")[-1])
        except ValueError:
            return False
        return rid in _DEFAULT_EDITOR_RIDS
    return False


def _ace_object_guid(body) -> str | None:
    try:
        if body["ObjectTypeLen"] and body["ObjectType"]:
            return bin_to_string(body["ObjectType"]).lower()
    except Exception:  # noqa: BLE001
        pass
    return None


# ---- impacket result decoding ------------------------------------------
def _entry_to_dict(item) -> dict | None:
    if not isinstance(item, ldapasn1.SearchResultEntry):
        return None
    d: dict = {"dn": str(item["objectName"])}
    for attr in item["attributes"]:
        key = str(attr["type"])
        vals = [bytes(v) for v in attr["vals"]]
        d[key] = vals
    return d


def _bytes_str(v) -> str:
    return v.decode(errors="replace") if isinstance(v, (bytes, bytearray)) else str(v)


def _first_str(vals) -> str | None:
    if not vals:
        return None
    return _bytes_str(vals[0])


def _first_int(vals) -> int | None:
    s = _first_str(vals)
    try:
        return int(s) if s is not None else None
    except ValueError:
        return None


def _first_bytes(vals) -> bytes | None:
    if not vals:
        return None
    v = vals[0]
    return v if isinstance(v, (bytes, bytearray)) else str(v).encode()


def _decode_sid(vals) -> str | None:
    raw = _first_bytes(vals)
    if not raw:
        return None
    try:
        from impacket.ldap.ldaptypes import LDAP_SID
        return LDAP_SID(data=raw).formatCanonical()
    except Exception:  # noqa: BLE001
        return None
