# PyInstaller spec for TuxDoctor — used by packaging/build-release.sh.
# Builds a one-folder bundle: <distpath>/tuxdoctor/tuxdoctor
#
# The bundle keeps Qt, PySide and Python, but NOT the build machine's system
# libraries (X11, GL, fontconfig, glib, GTK, D-Bus, libstdc++ ...). Every Linux
# desktop already has those, and copies from a new build machine would raise the
# glibc requirement (e.g. to 2.38) and lock out Debian 12 / Ubuntu 22.04.
import os
import re

ROOT = os.path.dirname(SPECPATH)

# Top-level shared libraries we DO ship (everything else comes from the user's system).
# libxkbcommon-x11 is NOT shipped: it uses libxkbcommon internals, so it must match the
# system libxkbcommon version exactly (a mismatch segfaults at start, issue #1).
KEEP_TOP_LEVEL = re.compile(
    r"^(libQt6|libicu|libpyside6|libshiboken6|libpython3|"
    r"libxcb-(icccm|image|keysyms|render-util|util|xkb)\.)"
)
# Qt plugins TuxDoctor never uses; they drag in GTK, OpenSSL, GBM and friends.
DROP = re.compile(
    r"plugins/(platformthemes/libqgtk3|tls/|networkinformation/|egldeviceintegrations/|generic/|"
    r"platforms/libq(eglfs|linuxfb|minimalegl|vkkhrdisplay|vnc))|libQt6EglF[Ss]|libQt6Network"
)


def keep(dest: str) -> bool:
    if DROP.search(dest):
        return False
    if "/" not in dest and ".so" in dest:
        return bool(KEEP_TOP_LEVEL.match(dest))
    return True


a = Analysis(
    [os.path.join(SPECPATH, "launcher.py")],
    pathex=[ROOT],
    datas=[(os.path.join(ROOT, "tuxdoctor", "assets"), os.path.join("tuxdoctor", "assets"))],
    excludes=["tkinter", "unittest", "pytest"],
    noarchive=False,
)
a.binaries = [b for b in a.binaries if keep(b[0])]
a.datas = [d for d in a.datas if keep(d[0])]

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
