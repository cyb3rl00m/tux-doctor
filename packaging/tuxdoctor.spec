# PyInstaller spec for TuxDoctor — used by packaging/build-release.sh.
# Builds a one-folder bundle: <distpath>/tuxdoctor/tuxdoctor
import os

ROOT = os.path.dirname(SPECPATH)

a = Analysis(
    [os.path.join(SPECPATH, "launcher.py")],
    pathex=[ROOT],
    datas=[(os.path.join(ROOT, "tuxdoctor", "assets"), os.path.join("tuxdoctor", "assets"))],
    excludes=["tkinter", "unittest", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="tuxdoctor",
    console=False,
    strip=False,
    upx=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name="tuxdoctor", strip=False, upx=False)
