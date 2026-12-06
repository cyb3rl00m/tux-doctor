"""Collector tests, using output in the exact format the real tools print."""
from __future__ import annotations

import io
from datetime import datetime
from unittest.mock import MagicMock, patch

from tuxdoctor.collectors import JournalCollector
from tuxdoctor.collectors.boot import BootCollector, classify_boot_tail, parse_list_boots_text
from tuxdoctor.collectors.crash import (
    CrashCollector,
    clean_owner_output,
    parse_apport,
    parse_coredump_info,
    parse_coredump_line,
    signal_name,
)
from tuxdoctor.collectors.journal import parse_dmesg_line, parse_syslog_line
from tuxdoctor.collectors.pstore import parse_pstore
from tuxdoctor.collectors.service import ServiceCollector
from tuxdoctor.collectors.system import detect
from tuxdoctor.models import Priority, ShutdownStatus


def proc(stdout="", returncode=0, stderr=""):
    return MagicMock(stdout=stdout, returncode=returncode, stderr=stderr)


# ── distro detection ──

def test_detect_derivatives():
    cachy = detect('NAME="CachyOS Linux"\nPRETTY_NAME="CachyOS"\nID=cachyos\nID_LIKE=arch\n')
    assert cachy.family == "arch" and cachy.name == "CachyOS"
    mint = detect('PRETTY_NAME="Linux Mint 22"\nID=linuxmint\nID_LIKE="ubuntu debian"\n')
    assert mint.family == "ubuntu"
    assert detect('ID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\n').family == "suse"
    assert detect('ID=rocky\nID_LIKE="rhel centos fedora"\n').family == "rhel"
    assert detect("ID=fedora\n").family == "fedora"
    assert detect("").name == "Linux"


# ── journal ──

@patch("tuxdoctor.collectors.journal.shutil.which", return_value="/usr/bin/journalctl")
@patch("tuxdoctor.collectors.journal.subprocess.run")
def test_journal_merges_warnings_and_grep_matches(run, _which):
    warn = '{"MESSAGE":"a","PRIORITY":"4","__CURSOR":"c1","__REALTIME_TIMESTAMP":"1"}\n'
    grep = ('{"MESSAGE":"a","PRIORITY":"4","__CURSOR":"c1","__REALTIME_TIMESTAMP":"1"}\n'
            '{"MESSAGE":"Main process exited","PRIORITY":"5","__CURSOR":"c2","__REALTIME_TIMESTAMP":"2"}\n')
    run.side_effect = [proc(warn), proc(grep)]
    entries = JournalCollector(grep="Main process").collect()
    assert [e.cursor for e in entries] == ["c1", "c2"]


@patch("tuxdoctor.collectors.journal.shutil.which", return_value="/usr/bin/journalctl")
@patch("tuxdoctor.collectors.journal.subprocess.run")
def test_journal_notes_limited_access(run, _which):
    run.return_value = proc("", stderr="Hint: You are currently not seeing messages from other users and the system.")
    c = JournalCollector()
    c.collect()
    assert c.notes and "systemd-journal" in c.notes[0]


def test_syslog_line_formats():
    bsd = parse_syslog_line("Dec  6 11:18:38 host kernel: Out of memory: Killed process 1 (x)")
    assert bsd.is_kernel and bsd.priority == Priority.ERROR and bsd.realtime.hour == 11
    iso = parse_syslog_line("2026-12-06T11:18:38.123456+01:00 host NetworkManager[812]: <warn> dhcp4 timeout")
    assert iso.syslog_identifier == "NetworkManager" and iso.pid == 812 and iso.realtime.day == 6
    assert parse_syslog_line("garbage") is None


def test_dmesg_line():
    e = parse_dmesg_line("kern  :err   : 2026-12-06T11:18:38,123456+01:00 nvme nvme0: I/O 1 QID 2 timeout")
    assert e.priority == Priority.ERROR and e.is_kernel and e.message.startswith("nvme")
    assert parse_dmesg_line("user  :info  : 2026-12-06T11:18:38,1+01:00 hello") is None


# ── crashes ──

@patch("tuxdoctor.collectors.crash.subprocess.run")
def test_coredumpctl_json(run):
    listing = ('[{"time":1735730400000000,"pid":1234,"uid":1000,"gid":1000,"sig":11,'
               '"corefile":"present","exe":"/usr/bin/firefox","size":123456}]')
    info = """           PID: 1234 (firefox)
        Signal: 11 (SEGV)
  Command Line: /usr/bin/firefox --new-window
       Package: firefox/133.0-1
       Message: Process 1234 (firefox) of user 1000 dumped core.

                Stack trace of thread 1234:
                #0  0x00007f8e9a2b4e2c __pthread_kill_implementation (libc.so.6 + 0x8e8ec)
                #1  0x00007f8e9a0a10f2 n/a (libxul.so + 0x10a5f)

                Stack trace of thread 1240:
                #0  0x00007f8e9a2b4e2c other_thread (libc.so.6 + 0x1)
"""
    run.side_effect = lambda cmd, **_: proc(listing if cmd[1] == "list" else info)
    c = CrashCollector()
    crashes = c.collect()
    assert c.coredumpctl_available
    assert crashes[0].signal == "SIGSEGV" and crashes[0].package == "firefox"
    assert crashes[0].stack == ["__pthread_kill_implementation (libc.so.6)", "n/a (libxul.so)"]
    assert crashes[0].command_line == "/usr/bin/firefox --new-window"


@patch("tuxdoctor.collectors.crash.subprocess.run", side_effect=FileNotFoundError)
def test_no_coredumpctl(_run):
    c = CrashCollector()
    assert c.collect() == [] and not c.coredumpctl_available


def test_coredump_text_fallback():
    r = parse_coredump_line("Sun 2026-12-06 11:18:38 CET  5151 1000 1000 SIGSEGV present /usr/bin/kwin 9.9M")
    assert r.pid == 5151 and r.signal == "SIGSEGV" and r.executable == "/usr/bin/kwin"
    old = parse_coredump_line("Sun 2026-12-06 11:18:38 CET  5151 1000 1000 11 present /usr/bin/kwin")
    assert old.signal == "SIGSEGV"


def test_apport_report_skips_coredump_blob():
    text = """ProblemType: Crash
CoreDump: base64
 H4sICAAAAAAC/0NvcmVEdW1wAA==
 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
Date: Sun Dec  6 11:18:38 2026
ExecutablePath: /usr/bin/gnome-text-editor
Package: gnome-text-editor 46.1-1
ProcCmdline: gnome-text-editor
Signal: 6
StacktraceTop:
 g_assertion_message () from /lib/x86_64-linux-gnu/libglib-2.0.so.0
 editor_save () from /usr/bin/gnome-text-editor
"""
    r = parse_apport(io.StringIO(text))
    assert r.source == "apport" and r.signal == "SIGABRT" and r.package == "gnome-text-editor"
    assert r.timestamp == datetime(2026, 12, 6, 11, 18, 38) and len(r.stack) == 2
    assert parse_apport(io.StringIO("ProblemType: Package\n")) is None


def test_small_crash_helpers():
    assert signal_name("SEGV") == "SIGSEGV" and signal_name(6) == "SIGABRT"
    assert clean_owner_output("firefox: /usr/bin/firefox\n") == "firefox"
    assert clean_owner_output("firefox 133.0-1\n") == "firefox"
    assert parse_coredump_info("")["stack"] == []


# ── services ──

@patch("tuxdoctor.collectors.service.subprocess.run")
def test_failed_services_system_and_user(run):
    def fake(cmd, **_):
        if "list-units" in cmd:
            return proc("● bluetooth.service loaded failed failed Bluetooth service\n" if "--user" not in cmd
                        else "pipewire.service loaded failed failed PipeWire\n")
        return proc("-- Boot abc --\nbluetoothd: Failed to set mode\n")
    run.side_effect = fake
    services = ServiceCollector().collect()
    assert [s.unit for s in services] == ["bluetooth.service", "pipewire.service"]
    assert services[1].raw["scope"] == "user"
    assert services[0].recent_log == ["bluetoothd: Failed to set mode"]


# ── boots ──

@patch("tuxdoctor.collectors.boot.subprocess.run")
def test_boots_json(run):
    list_boots = ('[{"index":-1,"boot_id":"aaaa1a4cf8e840858ce7095baf577ad4",'
                  '"first_entry":1735730400000000,"last_entry":1735737600000000},'
                  '{"index":0,"boot_id":"d0741a4cf8e840858ce7095baf577ad4",'
                  '"first_entry":1735740000000000,"last_entry":1735743600000000}]')

    def fake(cmd, **_):
        if "--list-boots" in cmd:
            return proc(list_boots)
        prev = cmd[cmd.index("--boot") + 1] == "-1"
        return proc('{"MESSAGE": "amdgpu 0000:0a:00.0: ring gfx timeout"}\n' if prev
                    else '{"MESSAGE": "Started foo.service"}\n')

    run.side_effect = fake
    boots = BootCollector().collect()
    assert boots[0].shutdown_status == ShutdownStatus.INTERRUPTED
    assert "ring gfx timeout" in boots[0].last_event_message
    assert boots[1].shutdown_status == ShutdownStatus.RUNNING


def test_boots_text_fallback():
    text = """IDX BOOT ID                          FIRST ENTRY                 LAST ENTRY
 -1 aaaa1a4cf8e840858ce7095baf577ad4 Sat 2026-12-05 09:00:00 CET Sat 2026-12-05 23:10:00 CET
  0 d0741a4cf8e840858ce7095baf577ad4 Sun 2026-12-06 08:00:00 CET—Sun 2026-12-06 11:00:00 CET
"""
    boots = parse_list_boots_text(text)
    assert [b["index"] for b in boots] == [-1, 0]


def test_clean_shutdown_detected():
    tail = ["Stopping foo...", "systemd-journald[300]: Journal stopped"]
    assert classify_boot_tail(tail, is_current=False) == ShutdownStatus.CLEAN


# ── pstore ──

def test_pstore_panic():
    text = "<6>[  12.3] normal line\n<0>[  99.1] Kernel panic - not syncing: Fatal exception\n"
    e = parse_pstore(text, datetime(2026, 12, 6))
    assert e.message == "Kernel panic - not syncing: Fatal exception" and e.raw["evidence"]
    assert parse_pstore("<6>[1.0] all fine\n", None) is None


def test_boot_tail_ending_mid_shutdown_is_clean():
    tail = ["Stopped target Local File Systems.", "Unmounting srv.mount - /srv...", "Unmounted /srv."]
    assert classify_boot_tail(tail, is_current=False) == ShutdownStatus.CLEAN
    assert classify_boot_tail(["kernel: something", "Unmounted /run/media/usb."],
                              is_current=False) == ShutdownStatus.INTERRUPTED


def test_boot_clock_jump_flag():
    from datetime import datetime
    from tuxdoctor.models import BootRecord
    assert BootRecord(index=-11, start_time=datetime(2026, 12, 4, 16, 26),
                      last_time=datetime(2026, 12, 4, 15, 28)).clock_jumped
    assert not BootRecord(index=-1, start_time=datetime(2026, 12, 4, 15, 0),
                          last_time=datetime(2026, 12, 4, 16, 0)).clock_jumped
