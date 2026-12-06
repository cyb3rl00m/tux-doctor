from __future__ import annotations

import logging
import subprocess
from typing import Optional

from ..models import ServiceRecord

logger = logging.getLogger(__name__)


class ServiceCollector:
    """Collect failed systemd services using systemctl."""

    def collect(self) -> list[ServiceRecord]:
        """Failed system units and failed units of the logged-in user."""
        records: list[ServiceRecord] = []
        for scope in ([], ["--user"]):
            for line in self._list_failed(scope).splitlines():
                record = self._parse_line(line)
                if record:
                    record.raw["scope"] = "user" if scope else "system"
                    record.recent_log = self._recent_log(record.unit, scope)
                    records.append(record)
        return records

    def _list_failed(self, scope: list[str]) -> str:
        cmd = ["systemctl", *scope, "list-units", "--state=failed",
               "--no-pager", "--no-legend", "--plain", "--all"]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        except (FileNotFoundError, PermissionError):
            return ""
        except subprocess.TimeoutExpired:
            logger.error("systemctl timed out after 15s")
            return ""
        return result.stdout

    def _recent_log(self, unit: str, scope: list[str]) -> list[str]:
        """Last lines the unit logged this boot — usually says why it failed."""
        flag = "--user-unit" if scope else "--unit"
        cmd = ["journalctl", "--no-pager", "--output=cat", "--boot", "--lines", "8", flag, unit]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=10, errors="replace").stdout
        except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired):
            return []
        return [line for line in out.splitlines() if line.strip() and not line.startswith("-- ")]

    def _parse_line(self, line: str) -> Optional[ServiceRecord]:
        """Parse a systemctl list-units output line."""
        line = line.strip().lstrip("●").strip()
        if not line:
            return None

        # Format: UNIT  LOAD   ACTIVE   SUB     DESCRIPTION
        # Example: foo.service  loaded  inactive  dead    Foo Service
        parts = line.split(None, 4)
        if len(parts) < 5:
            # Might be a failed unit with different formatting
            if len(parts) >= 3:
                return ServiceRecord(
                    unit=parts[0],
                    load_state=parts[1],
                    active_state=parts[2],
                    description=parts[3] if len(parts) > 3 else "",
                    raw={"line": line},
                )
            return None

        return ServiceRecord(
            unit=parts[0],
            load_state=parts[1],
            active_state=parts[2],
            sub_state=parts[3],
            description=parts[4],
            raw={"line": line},
        )
