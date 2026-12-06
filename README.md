<p align="center">
  <img src="docs/tuxdoctor-logo.png" alt="TuxDoctor logo" width="180">
</p>

<h1 align="center">TuxDoctor</h1>

<p align="center">
  <b>Find out why your Linux system crashed, froze or misbehaved — explained in plain words.</b>
</p>

<p align="center">
  <img alt="Version 1.1.2" src="https://img.shields.io/badge/version-1.1.2-3B6EA5">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-41C99A">
  <img alt="Platform: Linux" src="https://img.shields.io/badge/platform-Linux-F0B44C?logo=linux&logoColor=white">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-55B6FF">
</p>

---

Linux already records almost everything that goes wrong — but it is spread over the
system journal, kernel messages, crash dumps and service logs, in a language only
experts read. **TuxDoctor reads all of it for you** and turns it into a short list of
problems. For each one it tells you:

- **What happened** — in plain language, not log-speak
- **Where it came from** — which program, driver, library or piece of hardware
- **How serious it is** — Critical, Error, Warning or Info
- **What you can do** — ready-to-copy commands to look deeper
- **Share it** — one click copies a full text report to the clipboard, or saves it as a
  `.txt` file in `~/TuxDoc reports` (handy for forum posts and bug reports)

TuxDoctor is **read-only**: it never changes your system, needs **no root password**,
and **never connects to the internet**.

<p align="center">
  <img src="docs/screenshot-overview.png" alt="TuxDoctor overview" width="800">
</p>
<p align="center">
  <img src="docs/screenshot-incident.png" alt="An explained crash" width="800">
</p>

## What it detects

| Category | Examples |
|---|---|
| **Application crashes** | Segmentation faults, aborts, crashed desktop shells (KWin, GNOME Shell, Xorg) — including *which library or driver* the crash happened in, read from the stack trace |
| **GPU / Graphics** | AMD ring timeouts and GPU resets, NVIDIA Xid errors (with the meaning of each code), Intel GPU hangs, nouveau faults, display flip timeouts |
| **Kernel / Hardware** | Kernel panics (even ones saved from a previous boot via pstore), Oops, kernel BUG/WARNING with the responsible driver, CPU machine-check errors, RAM (EDAC) errors, PCIe AER errors, overheating, missing firmware, flaky USB devices |
| **Memory** | Out-of-memory kills (kernel OOM killer, systemd-oomd, earlyoom), container memory limits |
| **Storage / Filesystem** | Disk I/O errors, SATA link resets, NVMe SSD timeouts, ext4/Btrfs/XFS damage, read-only remounts, failing SMART health, full disks, failed mounts |
| **Timeouts / Hangs** | CPU soft/hard lockups, RCU stalls, tasks blocked for minutes, services that time out |
| **Services** | Failed system *and* user services, services that crashed or kept restarting — with their last log lines |
| **Boot / Shutdown** | Sessions that ended without a proper shutdown (freezes, power loss), emergency mode, missing disks at boot |
| **Network** | Wi-Fi firmware crashes (Intel, Atheros, MediaTek, Realtek), network card watchdog resets, DHCP failures |
| **Security / Permissions** | AppArmor and SELinux denials, failed logins |

Lines TuxDoctor has no specific rule for are still shown (if they are real errors), marked
with *Low* confidence, together with the program that logged them. Known harmless noise —
like the very common ACPI firmware warnings — is labelled as such instead of scaring you.

## Compatibility

**TuxDoctor runs on Linux only** (x86_64).

| | Distributions | Support |
|---|---|---|
| **systemd distros** | Arch, CachyOS, Manjaro, EndeavourOS · Debian 12+, Ubuntu 22.04+, Linux Mint 21+, Pop!_OS, Zorin · Fedora, Nobara · openSUSE Tumbleweed/Leap · RHEL 9, Rocky, AlmaLinux · and their derivatives | **Full** — journal, crash dumps, services, boot history |
| **Ubuntu crash reports** | Ubuntu and derivatives using *apport* instead of systemd-coredump | **Full** — reads `/var/crash` too |
| **non-systemd distros** | Void, Gentoo (OpenRC), Artix, Devuan, Slackware | **Basic** — reads `/var/log` syslog files and `dmesg` (no services or boot history) |

Release builds need **glibc 2.34 or newer** (2021+) and a desktop with **X11 or Wayland**.
They do not work on musl-based systems such as Alpine — run from source there.

## Install

### AppImage (any distribution)

Download `TuxDoctor-1.1.2-x86_64.AppImage` from the
[Releases page](https://github.com/cyb3rl00m/tux-doctor/releases), then:

```fish
chmod +x TuxDoctor-1.1.2-x86_64.AppImage
./TuxDoctor-1.1.2-x86_64.AppImage
```

> On an **X11** session, Qt needs the `xcb-cursor` library. Most desktops already have it;
> if the app does not start, install `libxcb-cursor0` (Debian/Ubuntu) or `xcb-util-cursor`
> (Arch, Fedora, openSUSE). Wayland sessions don't need it.

### .deb (Debian, Ubuntu, Mint, Pop!_OS …)

Download `tuxdoctor_1.1.2_amd64.deb` from the
[Releases page](https://github.com/cyb3rl00m/tux-doctor/releases), then:

```fish
sudo apt install ./tuxdoctor_1.1.2_amd64.deb
```

TuxDoctor then appears in your application menu. Remove it with `sudo apt remove tuxdoctor`.

### From source

Needs Python 3.10+.

```fish
git clone https://github.com/cyb3rl00m/tux-doctor.git
cd tux-doctor
python -m venv .venv
source .venv/bin/activate.fish     # bash/zsh: source .venv/bin/activate
pip install .
tuxdoctor
```

## Seeing all problems (permissions)

TuxDoctor never asks for root. To read **system-wide** logs, your user must be allowed to
read the journal. On most distributions the first user already is (groups `wheel`, `adm` or
`systemd-journal`). If TuxDoctor shows a yellow note saying *"Only your own logs are
visible"*, add yourself to the group and log out and back in:

```fish
sudo usermod -aG systemd-journal $USER
```

## Sharing a report

After a scan, two buttons appear active in the sidebar:

- **Copy Report** — copies every problem found (with explanation, origin, evidence and
  suggested commands) as plain text to the clipboard, ready to paste into a forum post.
- **Save Report (.txt)** — saves the same text to
  `~/TuxDoc reports/tuxdoctor-report-<date>_<time>.txt` and offers to open the folder.

Reports contain log lines from your system (program names, device names, sometimes your
user name). Have a quick look before posting one publicly.

## How it works

```
tuxdoctor/
├── __main__.py            Starts the app; runs the scan in a background thread
├── models.py              Data types: log entries, crashes, services, boots, incidents
├── report.py              Plain-text report for the clipboard / ~/TuxDoc reports
├── collectors/            Read-only data sources
│   ├── system.py          Detects the distribution and init system (/etc/os-release)
│   ├── journal.py         systemd journal, or syslog files + dmesg without systemd
│   ├── crash.py           systemd-coredump (with stack traces) and Ubuntu apport
│   ├── service.py         Failed system and user services, with their last log lines
│   ├── boot.py            Boot history and how each session ended
│   └── pstore.py          Kernel panics saved across a reboot
├── analysis/              Turns raw data into explained incidents
│   ├── rules.py           The error knowledge base: patterns + plain-language explanations
│   ├── knowledge.py       What programs, drivers, libraries and signals are
│   └── __init__.py        Classifier: matching, call-trace attribution, de-duplication
└── ui/                    PySide6 (Qt 6) interface
```

Every rule in `analysis/rules.py` is tested against log lines in the exact format Linux
prints them (`tests/`). Contributions of new rules — with a real example log line — are
very welcome.

## Development

```fish
pip install -e ".[dev]"
pytest
```

Build the release files (AppImage + .deb) into `dist/`:

```fish
bash packaging/build-release.sh
```

## License

TuxDoctor **v1.1.2** is released under the [MIT License](LICENSE).
© 2026 [cyb3rl00m](https://github.com/cyb3rl00m)

The TuxDoctor mascot is based on Tux, the Linux penguin, originally drawn by
Larry Ewing (lewing@isc.tamu.edu) with The GIMP.
