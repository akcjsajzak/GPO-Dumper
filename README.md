# gpo-dumper

A SYSVOL / Group Policy analyzer for pentesters. Point it at a local, mounted
or remote SYSVOL and it dumps **every GPO**, decodes **what each one does**, and
— when you also give it LDAP — resolves **what each GPO is linked to and which
users/computers it affects**, flagging the abusable bits along the way.

## What SYSVOL can and cannot tell you (read this first)

SYSVOL only stores the *contents* of each GPO: `GptTmpl.inf`, `Registry.pol`,
the GPP `Preferences/*.xml`, scripts and `GPT.INI`. It does **not** store:

| Question | Where the answer actually lives |
|---|---|
| The GPO's **display name** | `CN={GUID},CN=Policies,CN=System` in AD |
| **Where it is linked** (domain/OU/site) | `gPLink` on those containers (AD) |
| **Security filtering** (who gets *Apply Group Policy*) | ACL on the GPC object (AD) |
| **Who can edit** the GPO | ACL on the GPC object (AD) |
| **Which objects are in an OU** | the OU's members (AD) |
| **WMI filters** | `gPCWQLFilter` + `CN=SOM,CN=WMIPolicy` (AD) |

So with **SYSVOL alone** the tool reports each GPO's *settings* and the
principals *referenced inside* it (User Rights, Restricted Groups, GPP members).
To answer *"what object on the domain is affected"* it needs **LDAP** (`--ldap`),
which it uses to add names, link targets, security filtering, editor ACLs and
OU-membership expansion. This is a deliberate design point, not a missing
feature — if someone promises you per-object scope from a bare SYSVOL copy,
they are inferring it from AD somewhere.

## Install

```bash
pip install .            # from this repo
# or run in place:
pip install impacket
python -m gpo_dumper --help
```

### Standalone binary (PyInstaller)

```bash
pip install pyinstaller impacket
pyinstaller gpo-dumper.spec
```
- **Linux/macOS**: a single file, `dist/gpo-dumper`.
- **Windows**: a one-**folder** build, `dist/gpo-dumper/gpo-dumper.exe` plus an
  `_internal/` directory of DLLs. **Keep the exe and `_internal/` together** —
  `gpo-dumper.exe` is only the launcher; run it alone (or from inside a zip
  preview) and Windows fails with error 193, *"n'est pas une application valide
  pour votre environnement"*. Extract the whole folder to disk and run it from
  there. On Windows also `pip install winkerberos` for integrated LDAP auth.

> **Why one-folder on Windows (AppLocker).** A PyInstaller *one-file* exe
> unpacks Python and its DLLs into `%TEMP%\_MEIxxxxxx` at startup and loads them
> from there. On hosts with AppLocker DLL rules that temp path is user-writable
> and therefore blocked, so the exe dies before it runs. The one-folder build
> extracts **nothing**: the DLLs sit beside the exe and load from the same
> directory you launched it from (already an allowed path, or the exe itself
> wouldn't run). Force one-folder on any OS with `GPO_DUMPER_ONEDIR=1`.

### Pre-built binaries (GitHub Actions)

`.github/workflows/build.yml` runs the tests, then builds on both Linux and
Windows and uploads the results as workflow artifacts: `gpo-dumper-linux-x64`
(single file) and `gpo-dumper-windows-x64.zip` (the one-folder bundle). Pushing
a `vX.Y.Z` tag additionally publishes them to a GitHub Release:

```bash
git tag v1.0.0 && git push origin v1.0.0
```

## Running on Windows (zero-config)

On a domain-joined Windows host you can run the tool **with no arguments**:

```powershell
gpo-dumper
```

It auto-detects the domain (`%USERDNSDOMAIN%`) and a DC (`%LOGONSERVER%`, else a
DNS SRV lookup), reads SYSVOL via the UNC path `\\<domain>\sysvol` (the OS SMB
redirector uses your logged-on credentials), and enriches over LDAP using
**integrated Kerberos SSO** — no credentials typed. Each auto-choice is printed
as an `[auto] ...` line. Override any of it with the normal flags, supply
`-u/-p/-H/-k` to use specific credentials instead of SSO, or pass `--no-ldap` to
stay SYSVOL-only.

## Usage

```bash
# A local or already-mounted SYSVOL copy, no AD:
gpo-dumper --sysvol-path /mnt/sysvol/corp.local

# Remote SYSVOL over SMB + full AD enrichment (password):
gpo-dumper --dc dc01.corp.local -d corp.local -u svc -p 'Passw0rd' --ldap

# Pass-the-hash:
gpo-dumper --dc dc01.corp.local -d corp.local -u svc -H :<nthash> --ldap

# Kerberos (ccache in KRB5CCNAME):
gpo-dumper --dc dc01.corp.local -d corp.local -u svc -k --ldap

# Only GPOs with high/critical findings, as JSON, to a file:
gpo-dumper --sysvol-path ./sysvol -d corp.local \
           --only-interesting --min-severity high --json -o report.json
```

### Source selection
- `--sysvol-path DIR` — local or mounted dir (points at the domain root, the
  SYSVOL share root, or a `Policies` dir; it finds its way).
- `--dc HOST` + `-d DOMAIN` — read `\\DC\SYSVOL` over SMB.

### Auth (shared by SMB and LDAP)
`-u/--username`, `-p/--password`, `-H/--hashes [LM:]NT`, `-k/--kerberos`,
`--aes KEY`, `--dc-ip IP`.

### LDAP enrichment
`--ldap` turns it on (needs `--dc`/`--ldap-server` and `-d`). `--ldaps` for 636,
`--no-scope` to skip OU-membership expansion, `--scope-cap N` to bound it.

### Output / filtering
`--json`, `-o FILE`, `--gpo SUBSTR` (repeatable, matches name or GUID),
`--only-interesting`, `--min-severity {info,low,medium,high,critical}`,
`--no-findings`, `--no-settings`, `--no-color`, `--max-scope N`, `--debug`
(verbose stderr logging: LDAP bind/whoami, every LDAP & SMB query and its result
count — the first thing to reach for when an enrichment run misbehaves).

Exit code is `1` when any high/critical finding is present (handy in CI).

## What it decodes
- **`GptTmpl.inf`**: account & Kerberos policy, User Rights, Restricted Groups,
  Security Options.
- **`Registry.pol`**: the binary PReg format, typed values.
- **GPP** (`Groups/Users/Services/ScheduledTasks/Drives/Files/Registry/
  DataSources/Printers/...`) including **`cpassword` decryption** (MS14-025).
- **Scripts** (`scripts.ini` / `psscripts.ini`).
- **`GPT.INI`** version, cross-checked against the AD version for drift.
- SIDs resolved via a well-known table + LDAP.

## Findings it raises
GPP `cpassword`; sensitive User Rights (`SeDebug`, `SeImpersonate`,
`SeBackup`, `SeTakeOwnership`, `SeLoadDriver`, …); Restricted Groups / GPP that
grant local admin; weak password/lockout policy; reversible password storage;
autologon passwords; and — with LDAP — **non-default principals who can edit
the GPO** (a direct pyGPOAbuse/SharpGPOAbuse primitive).

## Limitations (v1)
- No RSoP "winning GPO" precedence engine (reports per-GPO).
- WMI filters and GPP item-level targeting are reported, not evaluated.
- Single domain; forest-root site links are read only if the account can read
  the Configuration NC.
- ADMX/ADML translation of raw registry values is not yet wired in (values are
  shown raw).

## Tests
```bash
pip install pytest
pytest
```
`tests/make_sysvol.py` builds a synthetic SYSVOL (including a real GPP
`cpassword` blob and a hand-assembled `Registry.pol`) used by the suite; run it
directly to get a tree to experiment against:
```bash
python tests/make_sysvol.py ./sysvol_demo
gpo-dumper --sysvol-path ./sysvol_demo/corp.local -d corp.local
```

## Legal
For authorized security assessments and administration only. You are
responsible for having permission to read the SYSVOL and query the directory.
