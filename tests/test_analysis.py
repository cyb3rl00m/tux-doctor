"""Classifier tests. Log lines are copied in the exact format Linux prints them."""
from __future__ import annotations

import re
from datetime import datetime, timedelta

import pytest

from tuxdoctor.analysis import (
    GREP_PATTERN,
    Category,
    Classifier,
    Confidence,
    Severity,
    classify_journal_entry,
    deduplicate_incidents,
)
from tuxdoctor.collectors.system import SystemInfo
from tuxdoctor.models import (
    BootRecord,
    CrashRecord,
    JournalEntry,
    Priority,
    ServiceRecord,
    ShutdownStatus,
)


def kernel(msg: str, pri: Priority = Priority.ERROR, ts: datetime | None = None) -> JournalEntry:
    return JournalEntry(message=msg, priority=pri, syslog_identifier="kernel", transport="kernel", realtime=ts)


def user(msg: str, ident: str, pri: Priority = Priority.NOTICE, unit: str = "") -> JournalEntry:
    return JournalEntry(message=msg, priority=pri, syslog_identifier=ident, comm=ident, unit=unit,
                        transport="journal")


# (log line, is kernel, expected category, expected severity, words the title must contain)
REAL_LINES = [
    ("Kernel panic - not syncing: Fatal exception in interrupt", True,
     Category.KERNEL_HARDWARE, Severity.CRITICAL, "Kernel panic"),
    ("watchdog: BUG: soft lockup - CPU#3 stuck for 22s! [kworker/3:1:123]", True,
     Category.TIMEOUTS_HANGS, Severity.CRITICAL, "CPU 3 stuck for 22s"),
    ("INFO: task jbd2/sda1-8:345 blocked for more than 120 seconds.", True,
     Category.TIMEOUTS_HANGS, Severity.ERROR, "jbd2/sda1-8"),
    ("BUG: kernel NULL pointer dereference, address: 0000000000000008", True,
     Category.KERNEL_HARDWARE, Severity.CRITICAL, "Kernel bug"),
    ("Out of memory: Killed process 4242 (firefox) total-vm:9123456kB, anon-rss:4000000kB", True,
     Category.MEMORY_OOM, Severity.ERROR, "'firefox' was killed"),
    ("firefox[4242]: segfault at 0 ip 00007f1a2b3c sp 00007ffd1234 error 4 in libxul.so[7f12+5000000] "
     "likely on CPU 3", True, Category.APPLICATION_CRASH, Severity.ERROR, "'firefox' crashed"),
    ("amdgpu 0000:0a:00.0: [drm:amdgpu_job_timedout [amdgpu]] *ERROR* ring gfx_0.0.0 timeout, "
     "signaled seq=1234, emitted seq=1236", True, Category.GPU_GRAPHICS, Severity.CRITICAL, "gfx_0.0.0"),
    ("NVRM: Xid (PCI:0000:01:00): 79, pid='<unknown>', name=<unknown>, GPU has fallen off the bus.", True,
     Category.GPU_GRAPHICS, Severity.CRITICAL, "Xid 79"),
    ("i915 0000:00:02.0: [drm] GPU HANG: ecode 12:1:85dffffb, in Xorg [1234]", True,
     Category.GPU_GRAPHICS, Severity.ERROR, "'Xorg'"),
    ("mce: [Hardware Error]: Machine check events logged", True,
     Category.KERNEL_HARDWARE, Severity.WARNING, "machine check"),
    ("mce: [Hardware Error]: CPU 2: Machine Check: 0 Bank 5: bea0000000000108", True,
     Category.KERNEL_HARDWARE, Severity.CRITICAL, "hardware error"),
    ("pcieport 0000:00:01.1: AER: Corrected error message received from 0000:01:00.0", True,
     Category.KERNEL_HARDWARE, Severity.INFO, "Corrected"),
    ("blk_update_request: I/O error, dev sda, sector 123456 op 0x0:(READ) flags 0x0", True,
     Category.STORAGE_FILESYSTEM, Severity.ERROR, "sda"),
    ("I/O error, dev nvme0n1, sector 99 op 0x1:(WRITE) flags 0x800", True,
     Category.STORAGE_FILESYSTEM, Severity.ERROR, "nvme0n1"),
    ("ata1.00: exception Emask 0x0 SAct 0x0 SErr 0x0 action 0x6 frozen", True,
     Category.STORAGE_FILESYSTEM, Severity.ERROR, "ata1.00"),
    ("nvme nvme0: I/O 123 QID 4 timeout, aborting", True,
     Category.STORAGE_FILESYSTEM, Severity.CRITICAL, "NVMe"),
    ("EXT4-fs error (device sda2): ext4_find_entry:1234: inode #2: comm ls: reading directory lblock 0", True,
     Category.STORAGE_FILESYSTEM, Severity.ERROR, "sda2"),
    ("BTRFS warning (device dm-0): csum failed root 5 ino 123 off 0 csum 0x1 expected csum 0x2 mirror 1", True,
     Category.STORAGE_FILESYSTEM, Severity.ERROR, "corrupted"),
    ("CPU0: Core temperature above threshold, cpu clock throttled (total events = 1)", True,
     Category.KERNEL_HARDWARE, Severity.WARNING, "overheated"),
    ("ACPI BIOS Error (bug): Could not resolve symbol [\\_SB.PCI0.GPP0], AE_NOT_FOUND (20240827/dswload2-162)",
     True, Category.KERNEL_HARDWARE, Severity.INFO, "Firmware"),
    ("Direct firmware load for amdgpu/xyz.bin failed with error -2", True,
     Category.KERNEL_HARDWARE, Severity.WARNING, "amdgpu/xyz.bin"),
    ("usb 1-2: device descriptor read/64, error -71", True,
     Category.KERNEL_HARDWARE, Severity.WARNING, "1-2"),
    ("iwlwifi 0000:00:14.3: Microcode SW error detected. Restarting 0x0.", True,
     Category.NETWORK, Severity.ERROR, "Wi-Fi"),
    ("audit: type=1400 audit(1.2:3): apparmor=\"DENIED\" operation=\"open\" class=\"file\" "
     "profile=\"snap.firefox.firefox\" name=\"/proc/1/x\" pid=1 comm=\"firefox\"", True,
     Category.SECURITY, Severity.WARNING, "snap.firefox.firefox"),
]

REAL_USER_LINES = [
    ("bluetooth.service: Main process exited, code=dumped, status=11/SEGV", "systemd",
     Category.APPLICATION_CRASH, "bluetooth.service crashed (Segmentation fault)"),
    ("foo.service: Failed with result 'exit-code'.", "systemd", Category.SERVICES, "foo.service failed"),
    ("Failed to start bluetooth.service - Bluetooth service.", "systemd", Category.SERVICES, "Failed to start"),
    ("Timed out waiting for device /dev/disk/by-uuid/1234.", "systemd", Category.BOOT_SHUTDOWN, "missing disk"),
    ("Dependency failed for /mnt/data.", "systemd", Category.BOOT_SHUTDOWN, "/mnt/data"),
    ("Killed /user.slice/user-1000.slice/app-firefox.scope due to memory pressure for /user.slice being "
     "60.00% > 50.00% for > 20s", "systemd-oomd", Category.MEMORY_OOM, "app-firefox.scope"),
    ('sending SIGTERM to process 4242 uid 1000 "firefox": oom_score 600, VmRSS 4000 MiB', "earlyoom",
     Category.MEMORY_OOM, "'firefox'"),
]


@pytest.mark.parametrize("line,is_kernel,category,severity,title_part", REAL_LINES)
def test_kernel_lines_are_recognised(line, is_kernel, category, severity, title_part):
    inc = classify_journal_entry(kernel(line))
    assert inc is not None
    assert inc.category == category
    assert inc.severity == severity
    assert title_part.lower() in inc.title.lower()
    assert inc.confidence == Confidence.HIGH
    assert inc.explanation and "{" not in inc.explanation  # every placeholder filled
    assert inc.origin and "{" not in inc.origin


@pytest.mark.parametrize("line,ident,category,title_part", REAL_USER_LINES)
def test_userspace_lines_are_recognised(line, ident, category, title_part):
    inc = classify_journal_entry(user(line, ident))
    assert inc is not None and inc.category == category
    assert title_part.lower() in inc.title.lower()
    assert "{" not in inc.explanation + inc.origin + "".join(inc.suggestions)


def test_every_test_line_is_caught_by_journal_grep():
    # Lines logged at notice/info are only collected if GREP_PATTERN matches them.
    pattern = re.compile(GREP_PATTERN, re.IGNORECASE)
    for line, *_ in REAL_LINES + REAL_USER_LINES:
        assert pattern.search(line), line


def test_noise_and_normal_stops_are_ignored():
    assert classify_journal_entry(kernel("Xorg invoked oom-killer: gfp_mask=0x140cca")) is None
    assert classify_journal_entry(user("foo.service: Main process exited, code=killed, status=15/TERM",
                                       "systemd")) is None
    assert classify_journal_entry(user("Started foo.service.", "systemd", Priority.INFO)) is None


def test_kernel_only_rules_ignore_userspace_programs():
    # A program printing "Kernel panic" in its own log is not a kernel panic.
    inc = classify_journal_entry(user("test string: Kernel panic - not syncing", "myapp", Priority.INFO))
    assert inc is None


def test_word_boundaries_avoid_false_matches():
    inc = classify_journal_entry(user("error during string change", "pipewire", Priority.ERROR))
    assert inc.category == Category.OTHER and inc.confidence == Confidence.LOW
    assert "PipeWire" in inc.origin
    assert classify_journal_entry(kernel("usb 1-1: reset high-speed USB device", Priority.INFO)) is None


def test_call_trace_is_attached_and_names_the_driver():
    t = datetime(2026, 12, 6, 10, 0, 0)
    lines = [
        kernel("WARNING: CPU: 5 PID: 1234 at drivers/gpu/drm/amd/display/dc/core/dc.c:123 "
               "dc_commit+0x1/0x2 [amdgpu]", Priority.WARNING, t),
        kernel("Modules linked in: amdgpu drm_kms_helper", Priority.WARNING, t),
        kernel("CPU: 5 PID: 1234 Comm: kwin_wayland Tainted: G        W", Priority.WARNING, t),
        kernel("RIP: 0010:dc_commit_state+0x2a/0x3b0 [amdgpu]", Priority.WARNING, t),
        kernel(" ? __schedule+0x10/0x20", Priority.WARNING, t + timedelta(seconds=1)),
    ]
    incidents = Classifier().classify_journal(lines)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.category == Category.GPU_GRAPHICS
    assert "AMD graphics driver" in inc.origin and "dc_commit_state" in inc.origin
    assert "kwin_wayland" in inc.origin
    assert len(inc.evidence) == 5


def test_pstore_panic_is_marked_previous_boot():
    e = JournalEntry(message="Kernel panic - not syncing: Fatal exception", priority=Priority.EMERG,
                     syslog_identifier="pstore", transport="kernel", raw={"evidence": ["a", "b"]})
    inc = classify_journal_entry(e)
    assert inc.title.startswith("Previous boot") and inc.evidence == ["a", "b"]


def test_crash_explains_signal_and_origin():
    r = CrashRecord(executable="/usr/bin/kwin_wayland", pid=5151, signal="SIGSEGV", package="kwin",
                    stack=["__pthread_kill_implementation (libc.so.6)", "n/a (libnvidia-glcore.so.565.77)"])
    inc = Classifier().classify_crashes([r])[0]
    assert inc.severity == Severity.CRITICAL  # it draws the desktop
    assert "memory it was not allowed" in inc.explanation
    assert "NVIDIA graphics driver" in inc.origin and "kwin" in inc.origin
    assert any("coredumpctl info 5151" in s for s in inc.suggestions)


def test_crash_in_own_code():
    r = CrashRecord(executable="/usr/bin/myapp", signal="SIGABRT",
                    stack=["abort (libc.so.6)", "do_work (myapp)"])
    inc = Classifier().classify_crashes([r])[0]
    assert "program's own code" in inc.origin
    assert "stopped itself on purpose" in inc.explanation


def test_failed_service_uses_recent_log():
    s = ServiceRecord(unit="foo.service", description="Foo", recent_log=["foo: config missing"],
                      raw={"scope": "user"})
    inc = Classifier().classify_services([s])[0]
    assert "foo: config missing" in "\n".join(inc.evidence)
    assert any("systemctl --user status foo.service" in x for x in inc.suggestions)


def test_interrupted_boot_becomes_incident():
    b = BootRecord(index=-1, boot_id="c" * 32, start_time=datetime(2026, 12, 5, 9),
                   last_time=datetime(2026, 12, 5, 23), shutdown_status=ShutdownStatus.INTERRUPTED,
                   last_event_message="amdgpu: ring gfx timeout")
    current = BootRecord(index=0, shutdown_status=ShutdownStatus.RUNNING)
    incidents = Classifier().classify_boots([b, current])
    assert len(incidents) == 1 and incidents[0].category == Category.BOOT_SHUTDOWN


def test_dedup_ignores_pids_and_merges_counts():
    a = classify_journal_entry(user("foo[123]: failed with 0xdead", "foo", Priority.ERROR))
    b = classify_journal_entry(user("foo[456]: failed with 0xbeef", "foo", Priority.ERROR))
    result = deduplicate_incidents([a, b])
    assert len(result) == 1 and result[0].occurrence_count == 2


def test_coredump_journal_messages_skipped_when_coredumpctl_works():
    e = user("Process 4242 (firefox) of user 1000 dumped core.", "systemd-coredump", Priority.CRIT)
    assert Classifier().classify_journal([e], skip_coredump_messages=True) == []
    assert len(Classifier().classify_journal([e])) == 1


def test_non_systemd_suggestions_and_forum():
    c = Classifier(SystemInfo(name="Void Linux", family="void", has_systemd=False))
    inc = c.classify_all([kernel("Out of memory: Killed process 1 (x)")], [], [])[0]
    assert not any("journalctl" in s for s in inc.suggestions)
    assert "Void Linux forum" in inc.suggestions[-1]


def test_derivative_distro_gets_its_own_forum():
    assert SystemInfo(name="CachyOS", distro_id="cachyos", family="arch").forum == "https://discuss.cachyos.org"
    assert SystemInfo(name="Arch", distro_id="arch", family="arch").forum == "https://bbs.archlinux.org"


def test_fallback_explanation_uses_right_article():
    inc = classify_journal_entry(user("something odd happened", "foo", Priority.ERROR))
    assert "as an error." in inc.explanation


# Remaining rules: (line, logger — None means kernel, expected category, expected rule-specific title word)
MORE_LINES = [
    ("WARNING: CPU: 5 PID: 1234 at fs/btrfs/inode.c:123 btrfs_foo+0x1/0x2 [btrfs]", None,
     Category.STORAGE_FILESYSTEM, "Kernel warning"),
    ("watchdog: Watchdog detected hard LOCKUP on cpu 3", None, Category.TIMEOUTS_HANGS, "locked up"),
    ("rcu: INFO: rcu_preempt self-detected stall on CPU", None, Category.TIMEOUTS_HANGS, "stall"),
    ("Oops: general protection fault, probably for non-canonical address 0xdead: 0000 [#1] PREEMPT SMP",
     None, Category.KERNEL_HARDWARE, "Oops"),
    ("Memory cgroup out of memory: Killed process 1234 (java) total-vm:9000kB", None,
     Category.MEMORY_OOM, "Memory limit"),
    ("traps: chrome[1234] trap invalid opcode ip:55d sp:7ffe error:0 in chrome[55d+100]", None,
     Category.APPLICATION_CRASH, "'chrome' crashed"),
    ("amdgpu 0000:0a:00.0: amdgpu: GPU reset begin!", None, Category.GPU_GRAPHICS, "GPU was reset"),
    ("nouveau 0000:01:00.0: fifo: fault 00 [READ] at 0000000000a00000 engine 00 [GR] client 0f", None,
     Category.GPU_GRAPHICS, "nouveau"),
    ("[drm:drm_atomic_helper_wait_for_flip_done [drm_kms_helper]] *ERROR* [CRTC:82:crtc-0] flip_done timed out",
     None, Category.GPU_GRAPHICS, "Display update"),
    ("(EE) Fatal server error:", "Xorg", Category.GPU_GRAPHICS, "X server crashed"),
    ("thermal thermal_zone0: critical temperature reached, shutting down", None, Category.KERNEL_HARDWARE,
     "Critical temperature"),
    ("EDAC MC0: 1 CE memory read error on CPU_SrcID#0_Ha#0_Chan#0_DIMM#0", None, Category.KERNEL_HARDWARE,
     "Memory (RAM)"),
    ("Buffer I/O error on dev sdb1, logical block 0, async page read", None, Category.STORAGE_FILESYSTEM, "sdb1"),
    ("EXT4-fs (sda2): Remounting filesystem read-only", None, Category.STORAGE_FILESYSTEM, "read-only"),
    ("BTRFS error (device nvme0n1p2): bdev /dev/nvme0n1p2 errs: wr 0, rd 0, flush 0, corrupt 1, gen 0", None,
     Category.STORAGE_FILESYSTEM, "nvme0n1p2"),
    ("XFS (dm-0): Metadata corruption detected at xfs_buf_ioend+0x1/0x2", None, Category.STORAGE_FILESYSTEM, "dm-0"),
    ("Device: /dev/sda [SAT], 8 Currently unreadable (pending) sectors", "smartd", Category.STORAGE_FILESYSTEM,
     "/dev/sda"),
    ("Failed to write settings: No space left on device", "dconf", Category.STORAGE_FILESYSTEM, "Disk full"),
    ("/dev/sda2: recovering journal", "systemd-fsck", Category.BOOT_SHUTDOWN, "unclean shutdown"),
    ("foo.service: Start request repeated too quickly.", "systemd", Category.SERVICES, "given up"),
    ("foo.service: start operation timed out. Terminating.", "systemd", Category.TIMEOUTS_HANGS, "timed out"),
    ("Reached target Emergency Mode.", "systemd", Category.BOOT_SHUTDOWN, "emergency mode"),
    ("Failed to mount /home.", "systemd", Category.STORAGE_FILESYSTEM, "/home"),
    ("NETDEV WATCHDOG: enp3s0 (r8169): transmit queue 0 timed out 5000 ms", None, Category.NETWORK, "enp3s0"),
    ("<info>  [1733.2] dhcp4 (wlan0): request timed out", "NetworkManager", Category.NETWORK, "DHCP"),
    ('audit: type=1400 audit(1.2:3): avc:  denied  { read } for  pid=1 comm="httpd" name="x"', "audit",
     Category.SECURITY, "'httpd'"),
    ("Failed password for invalid user admin from 1.2.3.4 port 22 ssh2", "sshd", Category.SECURITY, "admin"),
    ("Process 4242 (firefox) of user 1000 dumped core.", "systemd-coredump", Category.APPLICATION_CRASH,
     "'firefox' crashed"),
    ("kswapd0: page allocation failure: order:0, mode:0xc0de0(GFP_KERNEL|__GFP_HIGH), nodemask=(null)", None,
     Category.MEMORY_OOM, "'kswapd0'"),
    ("amdgpu: Overdrive is enabled, please disable it before reporting any bugs unrelated to overdrive.", None,
     Category.GPU_GRAPHICS, "Overdrive"),
]

KVM_LINE = "kvm_amd: SVM not supported by CPU 1"


@pytest.mark.parametrize("cpu,shown", [("amd", True), ("intel", False), ("", True)])
def test_kvm_message_depends_on_cpu_vendor(monkeypatch, cpu, shown):
    from tuxdoctor.analysis import rules
    monkeypatch.setattr(rules, "_cpu_vendor", lambda: cpu)
    inc = classify_journal_entry(kernel(KVM_LINE))
    assert (inc is not None) == shown
    if inc:
        assert inc.severity == Severity.INFO and "AMD-V" in inc.explanation
    if cpu == "amd":  # Intel module on an AMD CPU: always noise
        assert classify_journal_entry(kernel("kvm_intel: VMX not supported by CPU 0")) is None


@pytest.mark.parametrize("line", [
    "amdgpu 0000:08:00.0: VM memory stats for proc firefox(2004) task firefox:cs0(1944) is non-zero when fini",
    "virt/tdx: TDX not supported by the host platform",
])
def test_known_harmless_kernel_lines_hidden(line):
    assert classify_journal_entry(kernel(line)) is None


@pytest.mark.parametrize("line,ident", [
    ("wlan0: nl80211: kernel reports: multicast RX registrations are not supported", "wpa_supplicant"),
    ("gkr-pam: unable to locate daemon control file", "plasmalogin-helper"),
])
def test_known_harmless_user_lines_hidden(line, ident):
    assert classify_journal_entry(user(line, ident, Priority.ERROR)) is None


def test_memory_report_attaches_to_allocation_failure():
    t = datetime(2026, 12, 6, 15, 15, 57)
    lines = [
        "kswapd0: page allocation failure: order:0, mode:0xc0de0(GFP_KERNEL), nodemask=(null)",
        "CPU: 10 UID: 0 PID: 120 Comm: kswapd0 Tainted: G S OE 7.3.7-2-cachyos #1",
        "Mem-Info:",
        "active_anon:1955447 inactive_anon:921145 isolated_anon:0\n active_file:645079",
        "Node 0 active_anon:7821788kB inactive_anon:3684580kB",
        "Node 0 DMA free:11260kB boost:0kB min:28kB",
        "lowmem_reserve[]: 0 3170 31979 31979 31979",
        "Node 0 DMA: 1*4kB (U) 1*8kB (U) = 11260kB",
        "Node 0 hugepages_total=0 hugepages_free=0 hugepages_surp=0 hugepages_size=1048576kB",
        "4186176 total pagecache pages", "1909 pages in swap cache",
        "Free swap  = 30369772kB", "Total swap = 32761852kB", "8365715 pages RAM",
        "0 pages HighMem/MovableOnly", "175005 pages reserved", "0 pages cma reserved", "0 pages hwpoisoned",
    ]
    incs = Classifier().classify_journal([kernel(l, Priority.WARNING, t) for l in lines])
    assert len(incs) == 1
    assert incs[0].category == Category.MEMORY_OOM
    assert any("Total swap" in e for e in incs[0].evidence)


@pytest.mark.parametrize("line,ident,category,title_part", MORE_LINES)
def test_more_rules(line, ident, category, title_part):
    entry = kernel(line) if ident is None else user(line, ident, Priority.ERROR)
    inc = classify_journal_entry(entry)
    assert inc is not None and inc.confidence == Confidence.HIGH, "no rule matched"
    assert inc.category == category
    assert title_part.lower() in inc.title.lower(), inc.title
    assert "{" not in inc.explanation + inc.origin + inc.title + "".join(inc.suggestions)
    assert re.search(GREP_PATTERN, line, re.IGNORECASE), "journalctl --grep would miss it"


def test_every_rule_has_a_test_line():
    from tuxdoctor.analysis import match_rule
    from tuxdoctor.analysis.rules import RULES
    lines = [(l, True) for l, *_ in REAL_LINES] + [(l, i is None) for l, i, *_ in MORE_LINES] + \
            [(l, False) for l, *_ in REAL_USER_LINES] + [(KVM_LINE, True)]
    hit = set()
    for line, is_kernel in lines:
        rule, _ = match_rule(kernel(line) if is_kernel else user(line, "x"))
        if rule:
            hit.add(rule.id)
    untested = {r.id for r in RULES if r.category is not None} - hit
    assert not untested, f"rules without a real example line: {sorted(untested)}"
