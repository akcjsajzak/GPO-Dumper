# PyInstaller spec for a single-file gpo-dumper binary.
#   pip install pyinstaller impacket
#   pyinstaller gpo-dumper.spec
# Output: dist/gpo-dumper (Linux/macOS) or dist/gpo-dumper.exe (Windows)
#
# impacket pulls in pycryptodomex and pyasn1 modules that PyInstaller's
# static analysis misses, so we collect them explicitly.
import sys

from PyInstaller.utils.hooks import collect_submodules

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
