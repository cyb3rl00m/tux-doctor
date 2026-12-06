from __future__ import annotations

from datetime import datetime

from tuxdoctor.models import (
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
)


class TestEnums:
    def test_priority_values(self):
        assert Priority.EMERG.value == 0
        assert Priority.INFO.value == 6
        assert Priority.DEBUG.value == 7

    def test_severity_values(self):
        assert Severity.CRITICAL.value == "Critical"
        assert Severity.ERROR.value == "Error"
        assert Severity.WARNING.value == "Warning"
        assert Severity.INFO.value == "Info"

    def test_category_values(self):
        assert Category.KERNEL_HARDWARE.value == "Kernel / Hardware"
        assert Category.APPLICATION_CRASH.value == "Application crashes"
        assert Category.SERVICES.value == "Services"
        assert Category.NETWORK.value == "Network"
        assert Category.STORAGE_FILESYSTEM.value == "Storage / Filesystem"
        assert Category.GPU_GRAPHICS.value == "GPU / Graphics"

    def test_confidence_values(self):
        assert Confidence.HIGH.value == "High"
        assert Confidence.MEDIUM.value == "Medium"
        assert Confidence.LOW.value == "Low"

    def test_shutdown_status_values(self):
        assert ShutdownStatus.CLEAN.value == "Clean shutdown"
        assert ShutdownStatus.INTERRUPTED.value == "Possibly interrupted"
        assert ShutdownStatus.UNKNOWN.value == "Unknown"


class TestDataclasses:
    def test_journal_entry(self):
        ts = datetime(2025, 1, 1, 12, 0, 0)
        entry = JournalEntry(
            priority=Priority.ERROR,
            realtime=ts,
            message="Test error message",
            syslog_identifier="kernel",
            unit=None,
            comm=None,
            exe=None,
        )
        assert entry.priority == Priority.ERROR
        assert entry.message == "Test error message"
        assert entry.syslog_identifier == "kernel"

    def test_crash_record(self):
        ts = datetime(2025, 1, 1, 12, 0, 0)
        record = CrashRecord(
            timestamp=ts,
            signal="11",
            executable="/usr/bin/firefox",
        )
        assert record.signal == "11"
        assert record.executable == "/usr/bin/firefox"

    def test_service_record(self):
        record = ServiceRecord(
            unit="my-service.service",
            load_state="loaded",
            active_state="failed",
            sub_state="failed",
            description="My Service",
        )
        assert record.unit == "my-service.service"
        assert record.active_state == "failed"

    def test_boot_record(self):
        ts = datetime(2025, 1, 1, 12, 0, 0)
        record = BootRecord(
            index=0,
            boot_id="abc123def456",
            start_time=ts,
            last_time=ts,
            shutdown_status=ShutdownStatus.CLEAN,
            last_event_message="System shutdown",
        )
        assert record.index == 0
        assert record.shutdown_status == ShutdownStatus.CLEAN

    def test_incident(self):
        ts = datetime(2025, 1, 1, 12, 0, 0)
        incident = Incident(
            title="Test Incident",
            severity=Severity.ERROR,
            category=Category.KERNEL_HARDWARE,
            confidence=Confidence.HIGH,
            timestamp=ts,
            source="journal",
            explanation="This is a test explanation.",
            suggestions=["Run journalctl -xe"],
            evidence=["Raw evidence line 1"],
            process="test-process",
            occurrence_count=1,
        )
        assert incident.title == "Test Incident"
        assert incident.severity == Severity.ERROR
        assert incident.category == Category.KERNEL_HARDWARE
        assert incident.confidence == Confidence.HIGH
        assert incident.suggestions == ["Run journalctl -xe"]


def test_non_utf8_message_is_decoded():
    # journalctl -o json encodes non-UTF-8 MESSAGE as a list of byte values.
    from tuxdoctor.models import JournalEntry
    e = JournalEntry.from_dict({"MESSAGE": [104, 105, 255]})
    assert isinstance(e.message, str) and e.message.startswith("hi")
