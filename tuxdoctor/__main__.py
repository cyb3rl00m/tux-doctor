from __future__ import annotations

import logging
import sys
from datetime import datetime

from PySide6.QtCore import QObject, Signal, Slot
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

from .analysis import GREP_PATTERN, Classifier
from .collectors import JournalCollector
from .collectors.boot import BootCollector
from .collectors.crash import CrashCollector
from .collectors.pstore import collect_pstore
from .collectors.service import ServiceCollector
from .collectors.system import detect as detect_system
from .ui.main_window import MainWindow

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("tuxdoctor.__main__")


class ScanWorker(QObject):
    """Runs all collectors. Lives in a QThread owned by MainWindow."""

    scan_started = Signal()
    scan_progress = Signal(str)
    scan_completed = Signal(object, object, object, object, object)
    scan_failed = Signal(str)
    finished = Signal()

    @Slot()
    def run(self) -> None:
        self.scan_started.emit()
        try:
            self._scan()
        except Exception as exc:  # never leave the UI stuck on "Scanning…"
            logger.exception("Scan failed")
            self.scan_failed.emit(f"{type(exc).__name__}: {exc}")
        finally:
            self.finished.emit()

    def _scan(self) -> None:
        system = detect_system()
        logger.info("System: %s (systemd: %s)", system.name, system.has_systemd)

        self.scan_progress.emit("Reading system logs…")
        journal = JournalCollector(grep=GREP_PATTERN, use_journal=system.has_systemd)
        journal_entries = journal.collect() + collect_pstore()
        logger.info("Collected %d log entries from %s", len(journal_entries), journal.backend)

        self.scan_progress.emit("Checking crashed programs…")
        crashes = CrashCollector(owner_command=system.owner_command)
        crash_records = crashes.collect()
        logger.info("Collected %d crash records", len(crash_records))

        service_records, boots = [], []
        if system.has_systemd:
            self.scan_progress.emit("Checking services…")
            service_records = ServiceCollector().collect()
            logger.info("Collected %d failed units", len(service_records))

            self.scan_progress.emit("Reading boot history…")
            boots = BootCollector().collect()
            logger.info("Collected %d boot records", len(boots))

        self.scan_progress.emit("Explaining what was found…")
        incidents = Classifier(system).classify_all(
            journal_entries=journal_entries,
            crash_records=crash_records,
            service_records=service_records,
            boots=boots,
            coredumps_recorded=crashes.coredumpctl_available,
        )
        logger.info("Scan complete: %d incidents", len(incidents))
        info = {"system": system.name, "backend": journal.backend, "notes": journal.notes}
        self.scan_completed.emit(incidents, datetime.now(), journal_entries, boots, info)


def main() -> int:
    app = QApplication(sys.argv)
    app.setStyle("Fusion")

    palette = QPalette()
    from .ui.styles import COLORS, apply_dark_theme

    palette.setColor(QPalette.ColorRole.Window, QColor(COLORS["bg_main"]))
    palette.setColor(QPalette.ColorRole.WindowText, QColor(COLORS["text_main"]))
    palette.setColor(QPalette.ColorRole.Base, QColor(COLORS["bg_surface"]))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor(COLORS["bg_elevated"]))
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor(COLORS["bg_elevated"]))
    palette.setColor(QPalette.ColorRole.ToolTipText, QColor(COLORS["text_main"]))
    palette.setColor(QPalette.ColorRole.Text, QColor(COLORS["text_main"]))
    palette.setColor(QPalette.ColorRole.Button, QColor(COLORS["bg_elevated"]))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor(COLORS["text_main"]))
    app.setPalette(palette)
    apply_dark_theme(app)

    window = MainWindow(worker_factory=ScanWorker)
    window.show()
    window.start_scan()

    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
