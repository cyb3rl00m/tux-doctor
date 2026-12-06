"""Read system logs: the systemd journal, or classic syslog files + dmesg without systemd."""
from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
from datetime import datetime, timedelta
from pathlib import Path

from ..models import JournalEntry, Priority

logger = logging.getLogger(__name__)

# shortcut: hard caps keep huge, noisy journals fast; raise if users report missed events.
MAX_WARNINGS = 30000
MAX_MATCHES = 10000
SYSLOG_FILES = ["/var/log/syslog", "/var/log/messages", "/var/log/kern.log", "/var/log/everything.log"]
SYSLOG_TAIL_BYTES = 8 * 1024 * 1024


class JournalCollector:
    """Collect warnings and above, plus any entry matching `grep` at any priority.

    Important events are often logged at notice/info level (e.g. systemd's
    "Main process exited, code=dumped"), so `grep` catches those too.
    """

    def __init__(self, days: int = 7, grep: str = "", use_journal: bool = True) -> None:
        self.days = days
        self.grep = grep
        self.use_journal = use_journal
        self.notes: list[str] = []
        self.backend = ""

    def collect(self) -> list[JournalEntry]:
        if self.use_journal and shutil.which("journalctl"):
            entries = self._from_journal()
            if entries is not None:
                self.backend = "systemd journal"
                return entries
        self.backend = "syslog files / dmesg"
        return self._from_syslog()

    # ── systemd journal ──────────────────────────────────────────────────

    def _from_journal(self) -> list[JournalEntry] | None:
        since = (datetime.now() - timedelta(days=self.days)).strftime("%Y-%m-%d")
        base = ["journalctl", "--no-pager", "--output=json", "--since", since]

        out, err, ok = _run(base + ["--priority", "4", "--lines", str(MAX_WARNINGS)], 90)
        if not ok:
            return None
        if "not seeing messages from other users" in err or "not seeing messages from" in err:
            self.notes.append(
                "Only your own logs are visible. Add your user to the 'systemd-journal' "
                "(or 'adm'/'wheel') group and log in again to see system-wide problems."
            )
        entries = {e.cursor or id(e): e for e in _parse_json_lines(out)}

        if self.grep:
            out, err, ok = _run(
                base + ["--grep", self.grep, "--case-sensitive=false", "--lines", str(MAX_MATCHES)], 90
            )
            if ok:
                for e in _parse_json_lines(out):
                    entries.setdefault(e.cursor or id(e), e)
            else:
                # journalctl built without PCRE2 (rare): warnings-only mode still works.
                logger.info("journalctl --grep unavailable: %s", err.strip()[:200])

        return sorted(entries.values(), key=lambda e: e.realtime or datetime.min)

    # ── syslog + dmesg (non-systemd distros) ─────────────────────────────

    def _from_syslog(self) -> list[JournalEntry]:
        grep = re.compile(self.grep, re.IGNORECASE) if self.grep else None
        cutoff = datetime.now() - timedelta(days=self.days)
        entries: list[JournalEntry] = []

        readable = False
        for path in SYSLOG_FILES:
            try:
                lines = _tail(Path(path))
            except OSError:
                continue
            readable = True
            for line in lines:
                e = parse_syslog_line(line)
                if e and (e.realtime is None or e.realtime >= cutoff) and _keep(e, grep):
                    entries.append(e)

        out, err, ok = _run(["dmesg", "--decode", "--time-format", "iso", "--nopager"], 20)
        if ok:
            readable = True
            entries.extend(e for e in map(parse_dmesg_line, out.splitlines()) if e and _keep(e, grep))
        elif "Operation not permitted" in err:
            self.notes.append(
                "Kernel messages are restricted (kernel.dmesg_restrict=1). "
                "Kernel problems from older boots are read from log files only."
            )
        if not readable:
            self.notes.append(
                "No readable system log found. Make sure a syslog daemon writes to /var/log "
                "and that your user may read it (usually the 'adm' or 'wheel' group)."
            )
        return entries


# ── parsing helpers (module level so tests can use them) ─────────────────────


def _parse_json_lines(text: str) -> list[JournalEntry]:
    entries = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            e = JournalEntry.from_dict(json.loads(line))
        except (json.JSONDecodeError, TypeError, ValueError):
            continue
        if e.message:
            entries.append(e)
    return entries


# "Dec  6 11:18:38 host ident[123]: msg"  or  "2026-12-06T11:18:38.1+01:00 host ident: msg"
_SYSLOG_RE = re.compile(
    r"^(?:(?P<iso>\d{4}-\d\d-\d\dT[\d:.]+)\S*|(?P<bsd>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d))"
    r"\s+\S+\s+(?P<ident>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)
_LEVEL_WORDS = [
    (Priority.CRIT, re.compile(r"\b(panic|emerg|critical|fatal)\b", re.I)),
    (Priority.ERROR, re.compile(r"\b(error|err|fail(ed|ure)?|segfault|killed)\b", re.I)),
    (Priority.WARNING, re.compile(r"\b(warn(ing)?|timed? ?out|denied)\b", re.I)),
]


def _guess_priority(msg: str) -> Priority:
    """Syslog files lose the priority; guess it from the wording."""
    for pri, pattern in _LEVEL_WORDS:
        if pattern.search(msg):
            return pri
    return Priority.INFO


def parse_syslog_line(line: str) -> JournalEntry | None:
    m = _SYSLOG_RE.match(line.strip())
    if not m:
        return None
    if m["iso"]:
        try:
            ts = datetime.fromisoformat(m["iso"][:19])
        except ValueError:
            ts = None
    else:
        try:
            ts = datetime.strptime(f"{datetime.now().year} {m['bsd']}", "%Y %b %d %H:%M:%S")
            if ts > datetime.now() + timedelta(days=1):  # December line read in January
                ts = ts.replace(year=ts.year - 1)
        except ValueError:
            ts = None
    ident = m["ident"]
    return JournalEntry(
        message=m["msg"],
        priority=_guess_priority(m["msg"]),
        syslog_identifier=ident,
        comm=ident,
        pid=int(m["pid"] or 0),
        realtime=ts,
        transport="kernel" if ident == "kernel" else "syslog",
    )


# "kern  :err   : 2026-12-06T11:18:38,123456+01:00 message"
_DMESG_RE = re.compile(r"^(?P<fac>\w+)\s*:(?P<lvl>\w+)\s*:\s*(?P<ts>\S+)\s(?P<msg>.*)$")
_DMESG_LEVELS = {"emerg": 0, "alert": 1, "crit": 2, "err": 3, "warn": 4, "notice": 5, "info": 6, "debug": 7}


def parse_dmesg_line(line: str) -> JournalEntry | None:
    m = _DMESG_RE.match(line)
    if not m or m["fac"] != "kern":
        return None
    try:
        ts = datetime.fromisoformat(m["ts"].replace(",", ".")[:26])
    except ValueError:
        ts = None
    return JournalEntry(
        message=m["msg"].strip(),
        priority=Priority.from_int(_DMESG_LEVELS.get(m["lvl"], 6)),
        syslog_identifier="kernel",
        realtime=ts.replace(tzinfo=None) if ts else None,
        transport="kernel",
    )


def _keep(e: JournalEntry, grep: re.Pattern | None) -> bool:
    return e.priority.value <= Priority.WARNING.value or bool(grep and grep.search(e.message))


def _tail(path: Path) -> list[str]:
    with path.open("rb") as f:
        f.seek(0, 2)
        size = f.tell()
        f.seek(max(0, size - SYSLOG_TAIL_BYTES))
        data = f.read()
    lines = data.decode("utf-8", errors="replace").splitlines()
    return lines[1:] if size > SYSLOG_TAIL_BYTES else lines  # first line may be cut


def _run(cmd: list[str], timeout: int) -> tuple[str, str, bool]:
    """Returns (stdout, stderr, ok). ok=False if the tool is missing or failed outright."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
    except (FileNotFoundError, PermissionError):
        return "", "", False
    except subprocess.TimeoutExpired:
        logger.error("%s timed out after %ss", cmd[0], timeout)
        return "", "timeout", False
    ok = r.returncode == 0 or bool(r.stdout.strip())
    return r.stdout, r.stderr, ok
