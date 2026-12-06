"""Which Linux distribution and init system TuxDoctor is running on."""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

# distro id → (package-owner command, support forum)
_FAMILIES = {
    "arch": (["pacman", "-Qoq"], "https://bbs.archlinux.org"),
    "debian": (["dpkg", "-S"], "https://forums.debian.net"),
    "ubuntu": (["dpkg", "-S"], "https://askubuntu.com"),
    "fedora": (["rpm", "-qf", "--qf", "%{NAME}\\n"], "https://discussion.fedoraproject.org"),
    "rhel": (["rpm", "-qf", "--qf", "%{NAME}\\n"], "https://access.redhat.com/discussions"),
    "suse": (["rpm", "-qf", "--qf", "%{NAME}\\n"], "https://forums.opensuse.org"),
    "gentoo": (["qfile", "-qC"], "https://forums.gentoo.org"),
    "void": (["xbps-query", "-o"], "https://www.reddit.com/r/voidlinux"),
    "alpine": (["apk", "info", "--who-owns"], "https://gitlab.alpinelinux.org/alpine/aports/-/issues"),
    "nixos": ([], "https://discourse.nixos.org"),
}
# Derivatives with their own forum (distro id → forum); they keep their family's package tools.
_DISTRO_FORUMS = {
    "cachyos": "https://discuss.cachyos.org",
    "endeavouros": "https://forum.endeavouros.com",
    "manjaro": "https://forum.manjaro.org",
    "garuda": "https://forum.garudalinux.org",
    "linuxmint": "https://forums.linuxmint.com",
    "pop": "https://github.com/pop-os/pop/discussions",
    "zorin": "https://forum.zorin.com",
}


@dataclass
class SystemInfo:
    name: str = "Linux"
    distro_id: str = "linux"
    family: str = ""
    has_systemd: bool = False

    @property
    def owner_command(self) -> list[str]:
        cmd = _FAMILIES.get(self.family, ([], ""))[0]
        return cmd if cmd and shutil.which(cmd[0]) else []

    @property
    def forum(self) -> str:
        if self.distro_id in _DISTRO_FORUMS:
            return _DISTRO_FORUMS[self.distro_id]
        return _FAMILIES.get(self.family, ([], "https://unix.stackexchange.com"))[1]


def parse_os_release(text: str) -> dict[str, str]:
    data = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            data[key.strip()] = value.strip().strip('"').strip("'")
    return data


def detect(os_release: str | None = None) -> SystemInfo:
    if os_release is None:
        for path in ("/etc/os-release", "/usr/lib/os-release"):
            try:
                os_release = Path(path).read_text()
                break
            except OSError:
                continue
    data = parse_os_release(os_release or "")
    distro_id = data.get("ID", "linux").lower()
    candidates = [distro_id] + data.get("ID_LIKE", "").lower().split()
    family = next((c for c in candidates if c in _FAMILIES), "")
    # openSUSE ids: opensuse-tumbleweed, opensuse-leap, sles
    if not family and any(c.startswith(("opensuse", "sles", "suse")) for c in candidates):
        family = "suse"
    if not family and any(c in ("centos", "rocky", "almalinux") for c in candidates):
        family = "rhel"
    return SystemInfo(
        name=data.get("PRETTY_NAME") or data.get("NAME") or "Linux",
        distro_id=distro_id,
        family=family,
        # /run/systemd/system exists only when systemd is PID 1 (sd_booted()).
        has_systemd=os.path.isdir("/run/systemd/system") and bool(shutil.which("journalctl")),
    )
