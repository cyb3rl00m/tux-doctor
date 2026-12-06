from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional


# ── Enums ────────────────────────────────────────────────────────────────────


class Priority(Enum):
    """systemd journal priority (0=emerg … 7=debug). Lower = more severe."""
    EMERG = 0
    ALERT = 1
    CRIT = 2
    ERROR = 3
    WARNING = 4
    NOTICE = 5
    INFO = 6
    DEBUG = 7

    @classmethod
    def from_int(cls, n: int) -> Priority:
        try:
            return cls(n)
        except ValueError:
            return cls.INFO


class Severity(Enum):
    """User-facing severity for incidents."""
    CRITICAL = "Critical"
    ERROR = "Error"
    WARNING = "Warning"
    INFO = "Info"


class Confidence(Enum):
    """How certain the classification is."""
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class Category(Enum):
    GPU_GRAPHICS = "GPU / Graphics"
    APPLICATION_CRASH = "Application crashes"
    KERNEL_HARDWARE = "Kernel / Hardware"
    MEMORY_OOM = "Memory / OOM"
    SERVICES = "Services"
    TIMEOUTS_HANGS = "Timeouts / Hangs"
    STORAGE_FILESYSTEM = "Storage / Filesystem"
    BOOT_SHUTDOWN = "Boot / Shutdown"
    NETWORK = "Network"
    SECURITY = "Security / Permissions"
    OTHER = "Other"


class ShutdownStatus(Enum):
    RUNNING = "Current boot"
    CLEAN = "Clean shutdown"
    INTERRUPTED = "Possibly interrupted"
    UNKNOWN = "Unknown"


# ── Helpers ──────────────────────────────────────────────────────────────────


def priority_from_string(s: Optional[str]) -> Priority:
    """Convert a string priority (e.g. '3') to a Priority enum."""
    if s is None:
        return Priority.INFO
    try:
        return Priority.from_int(int(s))
    except (ValueError, TypeError):
        return Priority.INFO


def severity_from_priority(p: Priority) -> Severity:
    """Map systemd Priority → user-facing Severity."""
    mapping = {
        Priority.EMERG: Severity.CRITICAL,
        Priority.ALERT: Severity.CRITICAL,
        Priority.CRIT: Severity.CRITICAL,
        Priority.ERROR: Severity.ERROR,
        Priority.WARNING: Severity.WARNING,
        Priority.NOTICE: Severity.INFO,
        Priority.INFO: Severity.INFO,
        Priority.DEBUG: Severity.INFO,
    }
    return mapping.get(p, Severity.INFO)


def realtime_to_datetime(ts_ms: Optional[str]) -> Optional[datetime]:
    """Convert __REALTIME_TIMESTAMP (microseconds) to datetime."""
    if ts_ms is None:
        return None
    try:
        return datetime.fromtimestamp(int(ts_ms) / 1_000_000)
    except (ValueError, TypeError, OSError):
        return None


def journal_text(value: Any) -> str:
    """journalctl JSON encodes non-UTF-8 fields as a list of byte values."""
    if isinstance(value, list):
        try:
            return bytes(value).decode("utf-8", errors="replace")
        except (TypeError, ValueError):
            return ""
    return value if isinstance(value, str) else ""


# ── Journal entry ────────────────────────────────────────────────────────────


@dataclass
class JournalEntry:
    """A single parsed journal record from JSON output."""
    message: str = ""
    priority: Priority = Priority.INFO
    syslog_identifier: str = ""
    comm: str = ""
    exe: str = ""
    pid: int = 0
    unit: str = ""
    boot_id: str = ""
    realtime: Optional[datetime] = None
    cursor: str = ""
    transport: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def is_kernel(self) -> bool:
        return self.transport == "kernel"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> JournalEntry:
        ts = data.get("__REALTIME_TIMESTAMP")
        pri_str = data.get("PRIORITY")
        return cls(
            message=journal_text(data.get("MESSAGE")),
            priority=priority_from_string(pri_str),
            syslog_identifier=data.get("SYSLOG_IDENTIFIER", ""),
            comm=data.get("_COMM", ""),
            exe=data.get("_EXE", ""),
            pid=int(data.get("_PID", 0) or 0),
            unit=data.get("_SYSTEMD_UNIT", ""),
            boot_id=data.get("_BOOT_ID", ""),
            realtime=realtime_to_datetime(ts),
            cursor=data.get("__CURSOR", ""),
            transport=data.get("_TRANSPORT", ""),
            raw=data,
        )


# ── Crash record ─────────────────────────────────────────────────────────────


@dataclass
class CrashRecord:
    """One crashed program (systemd-coredump or Ubuntu apport)."""
    timestamp: Optional[datetime] = None
    pid: int = 0
    user: str = ""
    uid: int = 0
    gid: int = 0
    executable: str = ""
    signal: str = ""
    has_core_dump: bool = False
    status: str = ""
    command_line: str = ""
    source: str = "systemd-coredump"
    package: str = ""           # distro package that owns the executable
    stack: list[str] = field(default_factory=list)  # top stack frames, if available
    raw: dict[str, Any] = field(default_factory=dict)


# ── Service record ───────────────────────────────────────────────────────────


@dataclass
class ServiceRecord:
    """A failed systemd unit."""
    unit: str = ""
    description: str = ""
    load_state: str = "loaded"
    active_state: str = "failed"
    sub_state: str = "failed"
    recent_log: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


# ── Boot record ──────────────────────────────────────────────────────────────


@dataclass
class BootRecord:
    """Information about a single boot session."""
    index: int = 0
    boot_id: str = ""
    start_time: Optional[datetime] = None
    last_time: Optional[datetime] = None
    shutdown_status: ShutdownStatus = ShutdownStatus.UNKNOWN
    last_event_message: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def clock_jumped(self) -> bool:
        """End before start: the clock was corrected during the boot (wrong RTC, dual boot, NTP)."""
        return bool(self.start_time and self.last_time and self.last_time < self.start_time)


# ── Incident ─────────────────────────────────────────────────────────────────


@dataclass
class Incident:
    """A classified, deduplicated diagnostic incident."""
    id: str = ""
    category: Category = Category.OTHER
    severity: Severity = Severity.INFO
    title: str = ""
    timestamp: Optional[datetime] = None
    source: str = ""
    process: str = ""
    evidence: list[str] = field(default_factory=list)
    explanation: str = ""
    suggestions: list[str] = field(default_factory=list)
    confidence: Confidence = Confidence.MEDIUM
    occurrence_count: int = 1
    origin: str = ""            # plain words: which component produced this
    boot_id: str = ""
