from __future__ import annotations

import json
import logging
import re
import subprocess
from datetime import datetime

from ..models import BootRecord, JournalEntry, ShutdownStatus, realtime_to_datetime

logger = logging.getLogger(__name__)

# Messages that only appear when systemd finishes a deliberate shutdown/reboot.
SHUTDOWN_MARKERS = [
    "journal stopped",
    "reached target system power off",
    "reached target system reboot",
    "reached target final step",
    "reached target shutdown",
    "systemd-shutdown",
    "reboot: power down",
    "reboot: restarting system",
    "system is powering down",
    "system is rebooting",
    # journald often stops before the final step, so the saved log ends mid-shutdown.
    # These only happen once PID 1 is shutting the system down.
    "reached target system shutdown",
    "reached target late shutdown services",
    "reached target unmount all filesystems",
    "stopped target graphical interface",
    "stopped target multi-user system",
    "stopped target basic system",
    "stopped target local file systems",
    "stopped target swaps",
]

CRASH_MARKERS = [
    "kernel panic", "bug:", "oops", "hardware error", "mce:",
    "soft lockup", "hard lockup", "rcu_sched self-detected stall",
    "gpu hang", "ring timeout", "fence timeout", "gpu reset",
    "out of memory", "oom-killer",
]

TAIL_LINES = 40


class BootCollector:
    """Collect boot history using journalctl --list-boots."""

    def __init__(self, max_boots: int = 20) -> None:
        self.max_boots = max_boots

    def collect(self) -> list[BootRecord]:
        out = _run(["journalctl", "--no-pager", "--list-boots", "--output=json"], 15)
        if not out:
            return []
        try:
            boots = json.loads(out)
        except json.JSONDecodeError:
            # systemd < 251 ignores --output for --list-boots and prints a table.
            boots = parse_list_boots_text(out)

        records: list[BootRecord] = []
        for b in boots[-self.max_boots:]:
            idx = int(b.get("index", b.get("idx", 0)))  # key name differs across systemd versions
            status, last_msg = self._analyze(idx)
            records.append(BootRecord(
                index=idx,
                boot_id=b.get("boot_id", ""),
                start_time=realtime_to_datetime(b.get("first_entry")),
                last_time=realtime_to_datetime(b.get("last_entry")),
                shutdown_status=status,
                last_event_message=last_msg,
                raw=b,
            ))
        return records

    def _analyze(self, idx: int) -> tuple[ShutdownStatus, str]:
        """Read only the last lines of a boot and decide how it ended."""
        out = _run(
            ["journalctl", "--no-pager", "--output=json",
             "--boot", str(idx), "--lines", str(TAIL_LINES)],
            20,
        )
        messages = []
        for line in (out or "").splitlines():
            try:
                msg = JournalEntry.from_dict(json.loads(line)).message
            except (json.JSONDecodeError, TypeError, ValueError):
                continue
            if msg:
                messages.append(msg)
        if not messages:
            return ShutdownStatus.UNKNOWN, ""
        status = classify_boot_tail(messages, is_current=(idx == 0))
        if status == ShutdownStatus.INTERRUPTED:
            # Prefer the last crash-looking line as the evidence shown to the user.
            for msg in reversed(messages):
                if any(m in msg.lower() for m in CRASH_MARKERS):
                    return status, msg
        return status, messages[-1]


def classify_boot_tail(messages: list[str], is_current: bool) -> ShutdownStatus:
    if is_current:
        return ShutdownStatus.RUNNING
    tail = " ".join(messages).lower()
    if any(m in tail for m in SHUTDOWN_MARKERS):
        return ShutdownStatus.CLEAN
    # No shutdown record: the journal just stopped (crash, freeze, power loss).
    return ShutdownStatus.INTERRUPTED


# " -1 c0ffee…(32 hex) Sat 2026-12-05 09:00:00 CET—Sat 2026-12-05 23:10:00 CET" (dash or spaces)
_BOOT_LINE = re.compile(
    r"^\s*(-?\d+)\s+([0-9a-f]{32})\s+\w{3} (\S+ \S+) \S+\s*\S*?\s*\w{3} (\S+ \S+) \S+\s*$"
)


def parse_list_boots_text(text: str) -> list[dict]:
    boots = []
    for line in text.splitlines():
        m = _BOOT_LINE.match(line.replace("—", " "))
        if not m:
            continue
        try:
            first, last = (datetime.strptime(x, "%Y-%m-%d %H:%M:%S") for x in (m[3], m[4]))
        except ValueError:
            continue
        boots.append({
            "index": int(m[1]), "boot_id": m[2],
            "first_entry": int(first.timestamp() * 1_000_000),
            "last_entry": int(last.timestamp() * 1_000_000),
        })
    return boots


def _run(cmd: list[str], timeout: int) -> str:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        logger.warning("%s not found", cmd[0])
        return ""
    except subprocess.TimeoutExpired:
        logger.error("%s timed out after %ss", " ".join(cmd), timeout)
        return ""
    if result.returncode != 0 and not result.stdout.strip():
        logger.warning("%s failed: %s", " ".join(cmd), result.stderr.strip()[:200])
        return ""
    return result.stdout
