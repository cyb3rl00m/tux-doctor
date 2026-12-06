"""Kernel crash logs saved across a reboot (pstore).

When the kernel panics, the normal log dies with it. If the firmware supports
pstore (most UEFI PCs do), the last kernel messages are kept and systemd-pstore
copies them to /var/lib/systemd/pstore on the next boot.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta
from pathlib import Path

from ..models import JournalEntry, Priority

logger = logging.getLogger(__name__)

PSTORE_DIRS = [Path("/var/lib/systemd/pstore"), Path("/sys/fs/pstore")]
_HEADLINE = re.compile(r"(Kernel panic - not syncing.*|BUG: .*|Oops.*|general protection fault.*|"
                       r"watchdog: .*lockup.*|Unable to handle kernel .*)")


def collect_pstore(days: int = 30) -> list[JournalEntry]:
    cutoff = datetime.now() - timedelta(days=days)
    entries = []
    for base in PSTORE_DIRS:
        try:
            files = [p for p in base.rglob("dmesg*") if p.is_file()]
        except OSError:
            continue  # usually root-only; that's fine
        for path in files:
            try:
                mtime = datetime.fromtimestamp(path.stat().st_mtime)
                if mtime < cutoff:
                    continue
                text = path.read_text(errors="replace")
            except OSError:
                continue
            entry = parse_pstore(text, mtime)
            if entry:
                entries.append(entry)
    return entries


def parse_pstore(text: str, when: datetime | None) -> JournalEntry | None:
    lines = [re.sub(r"^<\d>\[\s*[\d.]+\]\s*|^\[\s*[\d.]+\]\s*", "", ln) for ln in text.splitlines()]
    headline = next((m.group(1) for ln in lines if (m := _HEADLINE.search(ln))), "")
    if not headline:
        return None
    return JournalEntry(
        message=headline.strip(),
        priority=Priority.EMERG,
        syslog_identifier="pstore",
        realtime=when,
        transport="kernel",
        raw={"evidence": [ln for ln in lines if ln.strip()][-40:]},
    )
