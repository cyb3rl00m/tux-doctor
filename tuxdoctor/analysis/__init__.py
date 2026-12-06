"""Turn raw log entries, crashes, failed services and boots into explained incidents."""
from __future__ import annotations

import logging
import re
import uuid
from datetime import datetime, timedelta
from typing import Iterable, Optional

from ..collectors.system import SystemInfo
from ..models import (
    BootRecord,
    Category,
    Confidence,
    CrashRecord,
    Incident,
    JournalEntry,
    Priority,
    ServiceRecord,
    Severity,
    ShutdownStatus,
    severity_from_priority,
)
from .knowledge import describe_module, describe_program, describe_signal, stack_origin
from .rules import GREP_PATTERN, RULES, Rule

logger = logging.getLogger(__name__)

__all__ = ["Category", "Classifier", "Confidence", "Severity", "GREP_PATTERN",
           "classify_journal_entry", "deduplicate_incidents"]

# ── fallback keyword categories (only for lines no rule recognises) ──────────

_KEYWORDS = [
    (Category.APPLICATION_CRASH, ["segfault", "core dumped", "aborted", "fatal signal", "sigabrt",
                                  "sigsegv", "sigbus", "crashed"]),
    (Category.MEMORY_OOM, ["oom", "out of memory", "cannot allocate", "page allocation failure"]),
    (Category.GPU_GRAPHICS, ["amdgpu", "radeon", "nvidia", "nouveau", "i915", "drm", "gpu", "vulkan",
                             "mesa", "egl", "glx", "kwin_wayland", "mutter", "xwayland"]),
    (Category.KERNEL_HARDWARE, ["kernel panic", "call trace", "mce", "edac", "acpi", "pcie", "firmware"]),
    (Category.STORAGE_FILESYSTEM, ["i/o error", "ext4", "btrfs", "xfs", "mount", "nvme", "ata",
                                   "superblock", r"sd[a-z]\d*"]),
    (Category.NETWORK, ["link down", "carrier", "dhcp", "dns", "networkmanager", "wlan", "wifi", "wpa",
                        "bluetooth"]),
    (Category.TIMEOUTS_HANGS, ["timeout", "timed out", "hung", "stuck", "not responding", "watchdog",
                               "lockup"]),
    (Category.SECURITY, ["denied", "permission", "authentication", "polkit", "apparmor", "selinux"]),
]
_KEYWORD_RES = [
    (cat, re.compile(r"(?<!\w)(?:" + "|".join(w if "\\" in w else re.escape(w) for w in words) + r")(?!\w)"))
    for cat, words in _KEYWORDS
]
_VOLATILE_RE = re.compile(r"0x[0-9a-f]+|\b[0-9a-f]{8,}\b|\d+")

# Lines that belong to a kernel call trace printed after a BUG/WARNING/Oops.
_TRACE_LINE = re.compile(
    r"^\s*(?:\? )?[\w.]+\+0x[0-9a-f]+/0x[0-9a-f]+|^\s*(?:RIP|RSP|RAX|RBX|RCX|RDX|RSI|RDI|RBP|R\d+|FS|GS|CS|"
    r"CR2|DR\d|PKRU|Code|Modules linked in|Hardware name|Call Trace|CPU: \d+ (?:PID|UID)|Workqueue|"
    r"Tainted|irq event stamp|hardirqs|softirqs|Sched_ext|Comm:)|^\s*</?(?:TASK|IRQ|NMI)>|---\[ end trace|"
    # Memory report (show_mem) printed after an allocation failure or OOM kill.
    r"^\s*(?:Mem-Info:|active_anon:\d|Node \d+ |lowmem_reserve\[\]|Swap cache stats|Free swap\s+=|"
    r"Total swap\s+=|\d+ total pagecache pages|\d+ pages (?:in swap cache|RAM|HighMem|reserved|cma reserved|"
    r"hwpoisoned))"
)
_RIP = re.compile(r"RIP: \w+:(?P<func>[\w.]+)\+0x\w+/0x\w+(?: \[(?P<mod>\w+)\])?")
_COMM = re.compile(r"CPU: \d+ (?:UID: \d+ )?PID: \d+ Comm: (?P<comm>\S+)")
_DESKTOP_PROGRAMS = {"kwin_wayland", "kwin_x11", "gnome-shell", "Xorg", "Xwayland", "plasmashell",
                     "sway", "Hyprland", "cosmic-comp", "mutter", "weston", "labwc", "niri"}
_SEVERITY_ORDER = {Severity.CRITICAL: 0, Severity.ERROR: 1, Severity.WARNING: 2, Severity.INFO: 3}


def _classify_from_message(message: str) -> Category:
    msg = message.lower()
    for category, pattern in _KEYWORD_RES:
        if pattern.search(msg):
            return category
    return Category.OTHER


class _Ctx(dict):
    """format_map helper: unknown placeholders become empty instead of crashing."""

    def __missing__(self, key):
        return ""


def _fmt(text: str, ctx: dict) -> str:
    try:
        return text.format_map(ctx)
    except (ValueError, IndexError):
        return text


def _new_id() -> str:
    return uuid.uuid4().hex[:12]


def match_rule(entry: JournalEntry) -> tuple[Optional[Rule], Optional[re.Match]]:
    kernel = entry.is_kernel or entry.syslog_identifier in ("kernel", "pstore")
    for rule in RULES:
        if rule.kernel_only and not kernel:
            continue
        m = rule.pattern.search(entry.message)
        if m:
            return rule, m
    return None, None


def classify_journal_entry(entry: JournalEntry) -> Optional[Incident]:
    """Explain one log line. Returns None for noise and lines not worth showing."""
    rule, m = match_rule(entry)
    ident = entry.syslog_identifier or entry.comm or ("kernel" if entry.is_kernel else "")
    program = describe_program(ident)
    evidence = list(entry.raw.get("evidence") or [entry.message])

    if rule is not None:
        if rule.category is None:
            return None
        # Defaults first; names captured from the message itself take priority.
        ctx = _Ctx(proc=entry.comm or ident, pid=entry.pid or "", unit=entry.unit, program=program)
        ctx.update({k: v for k, v in m.groupdict().items() if v})
        ctx["_message"] = entry.message
        if rule.refine:
            rule.refine(ctx)
        if ctx.get("_ignore"):
            return None
        severity = ctx.get("_severity") or rule.severity or severity_from_priority(entry.priority)
        prefix = "Previous boot — " if ident == "pstore" else ""
        return Incident(
            id=_new_id(),
            category=ctx.get("_category") or rule.category,
            severity=severity,
            title=prefix + _fmt(rule.title, ctx)[:160],
            timestamp=entry.realtime,
            source=ident or "system",
            process=entry.comm or ident,
            evidence=evidence,
            explanation=_fmt(rule.explanation, ctx),
            origin=_fmt(rule.origin, ctx),
            suggestions=[_fmt(s, ctx) for s in rule.suggestions],
            confidence=Confidence.HIGH,
            boot_id=entry.boot_id,
        )

    # No rule: only real errors (or kernel warnings that look relevant) are worth showing.
    category = _classify_from_message(entry.message)
    if entry.priority.value > Priority.ERROR.value and not (
        entry.is_kernel and entry.priority == Priority.WARNING and category != Category.OTHER
    ):
        return None
    severity = severity_from_priority(entry.priority)
    who = program or "A program"
    return Incident(
        id=_new_id(),
        category=category,
        severity=severity,
        title=entry.message[:160],
        timestamp=entry.realtime,
        source=ident or "system",
        process=entry.comm or ident,
        evidence=evidence,
        explanation=(
            f"{who[0].upper() + who[1:]} logged this as "
            f"{'an' if severity.value[0] in 'AEIOU' else 'a'} {severity.value.lower()}. "
            "TuxDoctor has no specific explanation for this exact message. One-off messages like this "
            "are often harmless; if it repeats, or happened when something went wrong, search for the "
            "exact text (without numbers) together with the program name."
        ),
        origin=program + (f" (service {entry.unit})" if entry.unit else ""),
        suggestions=_generic_suggestions(category, entry),
        confidence=Confidence.LOW,
        boot_id=entry.boot_id,
    )


def _generic_suggestions(category: Category, entry: JournalEntry) -> list[str]:
    s = []
    if entry.unit:
        s.append(f"Show this service's log: journalctl -b -u {entry.unit}")
    elif entry.syslog_identifier and not entry.is_kernel:
        s.append(f"Show this program's messages: journalctl -b -t {entry.syslog_identifier}")
    if entry.is_kernel:
        s.append("Show kernel errors from this boot: journalctl -k -b -p warning")
    extra = {
        Category.GPU_GRAPHICS: "Check which GPU driver is in use: lspci -k | grep -A3 -iE 'vga|3d'",
        Category.MEMORY_OOM: "See memory and swap right now: free -h",
        Category.STORAGE_FILESYSTEM: "See disks and free space: df -h",
        Category.NETWORK: "Show connection status: nmcli device status",
        Category.TIMEOUTS_HANGS: "Find slow boot steps: systemd-analyze blame",
    }.get(category)
    if extra:
        s.append(extra)
    return s


def deduplicate_incidents(incidents: Iterable[Incident]) -> list[Incident]:
    """Group repeats (same source, category and message once numbers are removed)."""
    groups: dict[tuple, Incident] = {}
    for inc in incidents:
        key = (inc.source, inc.category, _VOLATILE_RE.sub("#", inc.title.lower().strip())[:100])
        first = groups.get(key)
        if first is None:
            groups[key] = inc
            continue
        first.occurrence_count += inc.occurrence_count
        if inc.timestamp and (not first.timestamp or inc.timestamp > first.timestamp):
            first.timestamp = inc.timestamp
        if _SEVERITY_ORDER[inc.severity] < _SEVERITY_ORDER[first.severity]:
            first.severity = inc.severity
    return list(groups.values())


class Classifier:
    def __init__(self, system: Optional[SystemInfo] = None) -> None:
        self.system = system or SystemInfo(has_systemd=True)

    # ── journal ──

    def classify_journal(self, entries: list[JournalEntry], skip_coredump_messages: bool = False) -> list[Incident]:
        incidents: list[Incident] = []
        last: Optional[Incident] = None
        last_time: Optional[datetime] = None
        for entry in sorted(entries, key=lambda e: e.realtime or datetime.min):
            if entry.is_kernel and _TRACE_LINE.search(entry.message):
                # Part of the call trace of the previous kernel report: attach it there.
                if last is not None and _same_report(last_time, entry.realtime):
                    _attach_trace(last, entry.message)
                continue
            if skip_coredump_messages and entry.syslog_identifier == "systemd-coredump":
                continue  # the crash collector reports these with more detail
            inc = classify_journal_entry(entry)
            if inc is None:
                continue
            incidents.append(inc)
            if entry.is_kernel:
                last, last_time = inc, entry.realtime
        return incidents

    # ── crashes ──

    def classify_crashes(self, records: list[CrashRecord]) -> list[Incident]:
        incidents = []
        for r in records:
            name = r.executable.rsplit("/", 1)[-1] or "unknown program"
            sig_title, meaning = describe_signal(r.signal)
            explanation = f"The program '{name}' stopped unexpectedly ({sig_title}, {r.signal or 'no signal'}): {meaning}"
            if name in _DESKTOP_PROGRAMS:
                explanation += (" This program draws your desktop, so the screen probably went black, "
                                "flickered, or you were logged out.")
            if r.package:
                explanation += f" It comes from the package '{r.package}'."
            origin = stack_origin(r.stack, r.executable)
            if not origin or "own code" in origin:
                origin = origin or f"the program '{name}'"
            else:
                origin += f", while running '{name}'"
            if r.package:
                origin += f" (package: {r.package})"
            evidence = [f"{r.executable} (PID {r.pid}) — {r.signal or 'unknown signal'}, crash dump: {r.status or 'unknown'}"]
            if r.command_line:
                evidence.append(f"Command line: {r.command_line}")
            if r.stack:
                evidence.append("Top of the stack trace (where it crashed):")
                evidence += [f"  {frame}" for frame in r.stack]
            if r.source == "apport":
                suggestions = ["List Ubuntu crash reports: ls -l /var/crash",
                               f"Report it to Ubuntu (opens a form): ubuntu-bug {r.executable}"]
            else:
                suggestions = [f"Show the full crash report: coredumpctl info {r.pid}",
                               f"Open it in a debugger (needs gdb): coredumpctl debug {r.pid}",
                               f"Show what it logged before crashing: journalctl -b _PID={r.pid}"]
            incidents.append(Incident(
                id=_new_id(), category=Category.APPLICATION_CRASH,
                severity=Severity.CRITICAL if name in _DESKTOP_PROGRAMS else Severity.ERROR,
                title=f"'{name}' crashed ({sig_title})", timestamp=r.timestamp,
                source=r.source, process=name, evidence=evidence, explanation=explanation,
                origin=origin, suggestions=suggestions, confidence=Confidence.HIGH,
            ))
        return incidents

    # ── services ──

    def classify_services(self, records: list[ServiceRecord]) -> list[Incident]:
        incidents = []
        for r in records:
            user = r.raw.get("scope") == "user"
            flag = "--user " if user else ""
            unit_flag = "--user-unit" if user else "-u"
            evidence = [f"{r.unit}: {r.load_state} / {r.active_state} / {r.sub_state}"]
            if r.recent_log:
                evidence += ["Last messages from this unit:"] + [f"  {line}" for line in r.recent_log]
            incidents.append(Incident(
                id=_new_id(), category=Category.SERVICES, severity=Severity.ERROR,
                title=f"{r.unit} failed", timestamp=None, source="systemd",
                process=r.unit, evidence=evidence,
                explanation=(
                    f"systemd tried to run {'your user service' if user else 'the service'} "
                    f"'{r.description or r.unit}' and it is now in a failed state, so whatever it "
                    f"provides is not running. The last messages it wrote (below) usually say why."
                ),
                origin=f"the {'user ' if user else ''}service {r.unit}" + (f" ({r.description})" if r.description else ""),
                suggestions=[f"See its status: systemctl {flag}status {r.unit}",
                             f"Show its log: journalctl -b {unit_flag} {r.unit}",
                             f"Try starting it again: systemctl {flag}restart {r.unit}"],
                confidence=Confidence.HIGH,
            ))
        return incidents

    # ── boots ──

    def classify_boots(self, boots: list[BootRecord]) -> list[Incident]:
        incidents = []
        for b in boots:
            if b.index >= 0 or b.shutdown_status != ShutdownStatus.INTERRUPTED:
                continue
            when = b.last_time.strftime("%Y-%m-%d %H:%M") if b.last_time else "an unknown time"
            incidents.append(Incident(
                id=_new_id(), category=Category.BOOT_SHUTDOWN, severity=Severity.ERROR,
                title=f"Session ended without a proper shutdown ({when})",
                timestamp=b.last_time, source="boot history", process="",
                evidence=[f"Boot {b.index} ({b.boot_id[:12]}…) — last log line:", f"  {b.last_event_message}"],
                explanation=(
                    f"The session that started {b.start_time:%Y-%m-%d %H:%M} " if b.start_time else "A session "
                ) + (
                    f"ended at {when} without the normal shutdown steps — the log just stops. The PC froze, "
                    "crashed, lost power, or was switched off with the power button. Check the incidents "
                    "just before that time: they usually show the cause."
                ),
                origin="boot history (systemd journal)",
                suggestions=[f"Read the end of that boot's log: journalctl -b {b.index} -e",
                             f"Show only errors from that boot: journalctl -b {b.index} -p err"],
                confidence=Confidence.MEDIUM, boot_id=b.boot_id,
            ))
        return incidents

    # ── everything ──

    def classify_all(self, journal_entries: list[JournalEntry], crash_records: list[CrashRecord],
                     service_records: list[ServiceRecord], boots: list[BootRecord] = (),
                     coredumps_recorded: bool = False) -> list[Incident]:
        incidents = (
            self.classify_services(service_records)  # first, so its richer evidence wins in dedup
            + self.classify_crashes(crash_records)
            + self.classify_journal(journal_entries, skip_coredump_messages=coredumps_recorded)
            + self.classify_boots(list(boots))
        )
        incidents = deduplicate_incidents(incidents)
        for inc in incidents:
            inc.suggestions = self._adapt_suggestions(inc.suggestions)
        return incidents

    def _adapt_suggestions(self, suggestions: list[str]) -> list[str]:
        """Drop systemd-only commands on systemd-free systems; always end with a forum link."""
        out = suggestions
        if not self.system.has_systemd:
            out = [s for s in out if not re.search(r"\b(journalctl|coredumpctl|systemctl|systemd-analyze|oomctl)\b", s)]
            out.append("Look through the system log: less /var/log/messages /var/log/syslog")
        forum = f"Ask for help or search for the message on the {self.system.name} forum: {self.system.forum}"
        return out + [forum]


def _same_report(last_time: Optional[datetime], now: Optional[datetime]) -> bool:
    if last_time is None or now is None:
        return True
    return abs((now - last_time)) <= timedelta(seconds=5)


def _attach_trace(incident: Incident, line: str) -> None:
    if len(incident.evidence) < 60:
        incident.evidence.append(line)
    rip = _RIP.search(line)
    if rip:
        name = describe_module(rip["mod"]) if rip["mod"] else "the core kernel code"
        place = f"{name} (function {rip['func']})"
        old = incident.origin
        running = old[old.find(", while running"):] if ", while running" in old else ""
        incident.origin = (place + running) if (not old or name in old) else f"{place} — {old}"
    comm = _COMM.search(line)
    if comm and "while running" not in incident.origin:
        incident.origin += f", while running '{comm['comm']}'"
