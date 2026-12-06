from datetime import datetime

from tuxdoctor.models import BootRecord, Category, Incident, Severity, ShutdownStatus
from tuxdoctor.report import build_report, save_report


def test_report_contains_everything_and_sorts_by_severity(tmp_path):
    incidents = [
        Incident(title="minor thing", severity=Severity.WARNING, category=Category.OTHER),
        Incident(title="kwin crashed", severity=Severity.CRITICAL, category=Category.APPLICATION_CRASH,
                 explanation="it crashed", origin="the NVIDIA driver", evidence=["#0 frame"],
                 suggestions=["Show it: coredumpctl info 1"], occurrence_count=3),
    ]
    boots = [BootRecord(index=-1, shutdown_status=ShutdownStatus.INTERRUPTED)]
    text = build_report(incidents, boots, "CachyOS", datetime(2026, 12, 6, 19, 0))
    assert text.index("kwin crashed (x3)") < text.index("minor thing")
    for part in ("CachyOS", "1 Critical", "What happened: it crashed", "the NVIDIA driver",
                 "#0 frame", "coredumpctl info 1", "Possibly interrupted"):
        assert part in text

    path = save_report(text, datetime(2026, 12, 6, 19, 0, 5), folder=tmp_path / "TuxDoc reports")
    assert path.name == "tuxdoctor-report-2026-12-06_19-00-05.txt"
    assert path.read_text(encoding="utf-8") == text
