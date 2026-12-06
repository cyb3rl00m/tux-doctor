"""Crashed programs: systemd-coredump (most distros) and apport (Ubuntu and derivatives)."""
from __future__ import annotations

import json
import logging
import re
import signal as _signal
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path

from ..models import CrashRecord, realtime_to_datetime

logger = logging.getLogger(__name__)

MAX_DETAILED = 15   # `coredumpctl info` is slow-ish; only the newest crashes get stack traces
APPORT_DIR = Path("/var/crash")


class CrashCollector:
    def __init__(self, days: int = 7, owner_command: list[str] | None = None) -> None:
        self.days = days
        self.owner_command = owner_command or []
        self.coredumpctl_available = False

    def collect(self) -> list[CrashRecord]:
        records = self._coredumpctl() + self._apport()
        records.sort(key=lambda r: r.timestamp or datetime.min, reverse=True)
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(self._enrich, records[:MAX_DETAILED]))
        return records

    # ── systemd-coredump ─────────────────────────────────────────────────

    def _coredumpctl(self) -> list[CrashRecord]:
        since = (datetime.now() - timedelta(days=self.days)).strftime("%Y-%m-%d")
        base = ["coredumpctl", "list", "--no-pager", "--since", since]
        out = _run(base + ["--json=short"], 30)
        if out is None:
            return []
        self.coredumpctl_available = True
        if out.strip().startswith("["):
            try:
                return [parse_coredump(i) for i in json.loads(out) if isinstance(i, dict)]
            except json.JSONDecodeError:
                logger.warning("Could not parse coredumpctl JSON")
        # systemd < 248 has no --json: parse the table instead.
        out = _run(base + ["--no-legend"], 30) or ""
        return [r for r in map(parse_coredump_line, out.splitlines()) if r]

    def _enrich(self, record: CrashRecord) -> None:
        """Add stack trace and owning package. Failures just leave fields empty."""
        if record.source == "systemd-coredump" and record.pid:
            info = _run(["coredumpctl", "info", "--no-pager", str(record.pid)], 20) or ""
            parsed = parse_coredump_info(info)
            record.stack = parsed["stack"]
            record.command_line = record.command_line or parsed["command_line"]
            record.package = record.package or parsed["package"]
        if not record.package and record.executable and self.owner_command:
            out = _run(self.owner_command + [record.executable], 5) or ""
            record.package = clean_owner_output(out)

    # ── apport (Ubuntu) ──────────────────────────────────────────────────

    def _apport(self) -> list[CrashRecord]:
        cutoff = datetime.now() - timedelta(days=self.days)
        records = []
        try:
            files = list(APPORT_DIR.glob("*.crash"))
        except OSError:
            return []
        for path in files:
            try:
                if datetime.fromtimestamp(path.stat().st_mtime) < cutoff:
                    continue
                with path.open(encoding="utf-8", errors="replace") as f:
                    record = parse_apport(f)
            except OSError:
                continue  # system crash files are often root-only
            if record:
                records.append(record)
        return records


# ── parsers ──────────────────────────────────────────────────────────────────


def signal_name(num) -> str:
    """11 -> SIGSEGV. Accepts numbers, "SEGV" or "SIGSEGV"."""
    text = str(num or "").strip()
    if text.isdigit():
        try:
            return _signal.Signals(int(text)).name
        except ValueError:
            return f"signal {text}"
    if text and not text.startswith("SIG"):
        text = "SIG" + text
    return text.upper()


def parse_coredump(item: dict) -> CrashRecord:
    """One entry of `coredumpctl list --json=short`."""
    return CrashRecord(
        timestamp=realtime_to_datetime(item.get("time")),
        pid=int(item.get("pid") or 0),
        uid=int(item.get("uid") or 0),
        gid=int(item.get("gid") or 0),
        executable=item.get("exe") or "",
        signal=signal_name(item.get("sig")),
        has_core_dump=item.get("corefile") == "present",
        status=item.get("corefile") or "",
    )


# "Sun 2026-12-06 11:18:38 CET  5151 1000 1000 SIGSEGV present /usr/bin/kwin 9.9M"
_LIST_LINE = re.compile(
    r"^\w{3} (?P<ts>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \S+\s+(?P<pid>\d+)\s+(?P<uid>\d+)\s+(?P<gid>\d+)\s+"
    r"(?P<sig>\S+)\s+(?P<core>\S+)\s+(?P<exe>\S+)"
)


def parse_coredump_line(line: str) -> CrashRecord | None:
    m = _LIST_LINE.match(line.strip())
    if not m:
        return None
    return CrashRecord(
        timestamp=datetime.strptime(m["ts"], "%Y-%m-%d %H:%M:%S"),
        pid=int(m["pid"]),
        uid=int(m["uid"]),
        gid=int(m["gid"]),
        executable=m["exe"],
        signal=signal_name(m["sig"]),
        has_core_dump=m["core"] == "present",
        status=m["core"],
    )


_FRAME = re.compile(r"#\d+\s+0x[0-9a-f]+\s+in\s+(\S+)|#\d+\s+0x[0-9a-f]+\s+(\S+)\s+\((\S+?)\s*\+", re.I)


def parse_coredump_info(text: str) -> dict:
    """Pull command line, package and the first stack frames out of `coredumpctl info`."""
    result = {"command_line": "", "package": "", "stack": []}
    for line in text.splitlines():
        key, sep, value = line.strip().partition(": ")
        if sep and key == "Command Line" and not result["command_line"]:
            result["command_line"] = value.strip()
        elif sep and key == "Package" and not result["package"]:
            result["package"] = value.strip().split("/")[0]
        if "Stack trace of thread" in line and result["stack"]:
            break  # only the crashing (first) thread
        m = _FRAME.search(line)
        if m and len(result["stack"]) < 12:
            func = m[2] or m[1]
            lib = m[3] or ""
            result["stack"].append(f"{func} ({lib})" if lib else func)
    return result


def parse_apport(lines) -> CrashRecord | None:
    """Read the key: value header of an apport .crash file, skipping the huge CoreDump blob."""
    fields: dict[str, str] = {}
    key = None
    for line in lines:
        if line.startswith(" "):
            if key == "StacktraceTop":
                fields[key] += line.strip() + "\n"
            continue
        key, sep, value = line.partition(":")
        if not sep:
            key = None
            continue
        fields[key] = value.strip() + ("\n" if key == "StacktraceTop" else "")
    if fields.get("ProblemType") not in ("Crash", "KernelOops"):
        return None
    try:
        ts = datetime.strptime(" ".join(fields.get("Date", "").split()), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        ts = None
    return CrashRecord(
        timestamp=ts,
        pid=int(fields.get("Pid", "0") or 0) if fields.get("Pid", "").isdigit() else 0,
        executable=fields.get("ExecutablePath", "kernel" if fields["ProblemType"] == "KernelOops" else ""),
        signal=signal_name(fields.get("Signal")),
        command_line=fields.get("ProcCmdline", ""),
        package=fields.get("Package", "").split(" ")[0],
        stack=[s for s in fields.get("StacktraceTop", "").splitlines() if s][:12],
        has_core_dump="CoreDump" in fields,
        status="apport report",
        source="apport",
    )


def clean_owner_output(out: str) -> str:
    """dpkg prints 'pkg: /path', others print just the name. Return the bare name."""
    line = out.strip().splitlines()[0] if out.strip() else ""
    if ":" in line:  # dpkg-style "pkg[:arch]: /usr/bin/x"
        line = line.split(":")[0]
    return line.split()[0] if line.split() else ""


def _run(cmd: list[str], timeout: int) -> str | None:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
    except (FileNotFoundError, PermissionError):
        return None
    except subprocess.TimeoutExpired:
        logger.warning("%s timed out", " ".join(cmd[:3]))
        return ""
    # coredumpctl exits 1 with "No coredumps found." — that's an empty result, not an error.
    return r.stdout
