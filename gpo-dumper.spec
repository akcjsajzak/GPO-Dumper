# PyInstaller spec for gpo-dumper.
#   pip install pyinstaller impacket
#   pyinstaller gpo-dumper.spec
#
# Build mode:
#   * Windows            -> ONE-FOLDER build (dist/gpo-dumper/gpo-dumper.exe)
#   * Linux / macOS      -> single-file build (dist/gpo-dumper)
#   * set GPO_DUMPER_ONEDIR=1 to force one-folder on any OS
#
# Why one-folder on Windows: a PyInstaller one-FILE exe unpacks Python and all
# its DLLs into %TEMP%\_MEIxxxxxx at startup and loads them from there. On hosts
# with AppLocker DLL rules that temp path is user-writable and therefore
# forbidden, so the exe dies before main() runs. A one-folder build extracts
# nothing: the DLLs live beside the exe and load from the same directory the exe
# is launched from (which must already be an allowed path for the exe to run),
# so AppLocker is satisfied.
#
# impacket pulls in pycryptodomex and pyasn1 modules that PyInstaller's static
# analysis misses, so we collect them (and the LDAP/DNS deps) explicitly.
import os
import sys

from PyInstaller.utils.hooks import collect_submodules

ONEDIR = sys.platform == "win32" or os.environ.get("GPO_DUMPER_ONEDIR") == "1"

hidden = (
    collect_submodules("impacket")
    + collect_submodules("Cryptodome")
    + collect_submodules("pyasn1")
    + collect_submodules("pyasn1_modules")
    + collect_submodules("ldap3")       # Windows integrated LDAP backend
    + collect_submodules("dns")         # SRV-based DC discovery
)

# Windows integrated (Kerberos SSO) auth needs winkerberos; bundle it there.
if sys.platform == "win32":
    hidden += collect_submodules("winkerberos")

a = Analysis(
    ["pyinstaller_entry.py"],
    pathex=["."],
    binaries=[],
    datas=[],
    hiddenimports=hidden,
    hookspath=[],
    runtime_hooks=[],
    excludes=["flask", "werkzeug", "ldapdomaindump"],
    noarchive=False,
)
pyz = PYZ(a.pure)

if ONEDIR:
    # No runtime extraction: binaries/datas are collected into the output
    # folder next to the exe (AppLocker-safe).
    exe = EXE(
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name="gpo-dumper",
        console=True,
        upx=False,
        strip=False,
    )
    coll = COLLECT(
        exe,
        a.binaries,
        a.datas,
        strip=False,
        upx=False,
        name="gpo-dumper",
    )
else:
    exe = EXE(
        pyz,
        a.scripts,
        a.binaries,
        a.datas,
        [],
        name="gpo-dumper",
        console=True,
        upx=False,
        strip=False,
    )
