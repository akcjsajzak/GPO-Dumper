# PyInstaller spec for a single-file gpo-dumper binary.
#   pip install pyinstaller impacket
#   pyinstaller gpo-dumper.spec
# Output: dist/gpo-dumper (Linux/macOS) or dist/gpo-dumper.exe (Windows)
#
# impacket pulls in pycryptodomex and pyasn1 modules that PyInstaller's
# static analysis misses, so we collect them explicitly.
from PyInstaller.utils.hooks import collect_submodules

hidden = (
    collect_submodules("impacket")
    + collect_submodules("Cryptodome")
    + collect_submodules("pyasn1")
    + collect_submodules("pyasn1_modules")
)

a = Analysis(
    ["pyinstaller_entry.py"],
    pathex=["."],
    binaries=[],
    datas=[],
    hiddenimports=hidden,
    hookspath=[],
    runtime_hooks=[],
    excludes=["flask", "werkzeug", "ldap3", "ldapdomaindump"],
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
