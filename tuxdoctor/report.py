"""Plain-text report of a scan, for the clipboard or a .txt file."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from . import PROJECT_URL, __version__
from .models import BootRecord, Incident, Severity

REPORTS_DIR = Path.home() / "TuxDoc reports"
_ORDER = {Severity.CRITICAL: 0, Severity.ERROR: 1, Severity.WARNING: 2, Severity.INFO: 3}


def build_report(incidents: list[Incident], boots: list[BootRecord], system: str,
                 scan_time: datetime | None) -> str:
    when = scan_time.strftime("%Y-%m-%d %H:%M:%S") if scan_time else "unknown"
    counts = {s: sum(1 for i in incidents if i.severity == s) for s in _ORDER}
    lines = [
        f"TuxDoctor {__version__} report — {PROJECT_URL}",
        f"System:  {system}",
        f"Scanned: {when}",
        "Summary: " + ", ".join(f"{n} {s.value}" for s, n in counts.items()),
        "",
    ]
    for n, inc in enumerate(sorted(incidents, key=lambda i: _ORDER[i.severity]), 1):
        ts = inc.timestamp.strftime("%Y-%m-%d %H:%M:%S") if inc.timestamp else "time unknown"
        repeat = f" (x{inc.occurrence_count})" if inc.occurrence_count > 1 else ""
        lines += [
            "=" * 78,
            f"#{n} [{inc.severity.value.upper()}] {inc.title}{repeat}",
            f"Category: {inc.category.value} | When: {ts} | Source: {inc.source} | Confidence: {inc.confidence.value}",
            "",
            f"What happened: {inc.explanation}",
            f"Where it came from: {inc.origin or 'unknown'}",
            "",
            "Evidence:",
            *(f"  {e}" for e in inc.evidence),
        ]
        if inc.suggestions:
            lines += ["", "What you can do:", *(f"  - {s}" for s in inc.suggestions)]
        lines.append("")
    if boots:
        lines += ["=" * 78, "Boot history:"]
        for b in sorted(boots, key=lambda b: b.index, reverse=True):
            start = b.start_time.strftime("%Y-%m-%d %H:%M") if b.start_time else "?"
            end = b.last_time.strftime("%Y-%m-%d %H:%M") if b.last_time else "?"
            note = "  (clock was changed during this boot)" if b.clock_jumped else ""
            lines.append(f"  Boot {b.index:>3}: {start} -> {end}  {b.shutdown_status.value}{note}")
    return "\n".join(lines) + "\n"


def save_report(text: str, when: datetime | None = None, folder: Path = REPORTS_DIR) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"tuxdoctor-report-{(when or datetime.now()):%Y-%m-%d_%H-%M-%S}.txt"
    path.write_text(text, encoding="utf-8")
    return path
