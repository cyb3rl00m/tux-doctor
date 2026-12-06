from __future__ import annotations

import logging

from PySide6.QtCore import QThread, QUrl, Slot
from PySide6.QtGui import QDesktopServices, QIcon
from PySide6.QtWidgets import QApplication, QHBoxLayout, QMainWindow, QMessageBox, QStackedWidget, QWidget

from .. import ICON_PATH, __version__
from ..report import build_report, save_report
from .boot_history import BootHistoryPage
from .incident_detail import IncidentDetailWidget
from .incidents import IncidentsPage
from .logs import LogsPage
from .overview import OverviewPage
from .sidebar import Sidebar
from .styles import COLORS

logger = logging.getLogger(__name__)


class MainWindow(QMainWindow):
    """Main application window with sidebar navigation and content pages."""

    def __init__(self, worker_factory=None) -> None:
        super().__init__()
        self._worker_factory = worker_factory
        self._thread: QThread | None = None
        self._worker = None
        self.setWindowTitle(f"TuxDoctor {__version__} — Linux System Diagnostics")
        self.setWindowIcon(QIcon(str(ICON_PATH)))
        self.resize(1200, 800)
        self.setMinimumSize(900, 600)

        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QHBoxLayout(central)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        self._sidebar = Sidebar()
        self._sidebar.navigation_requested.connect(self._navigate_to)
        self._sidebar.scan_requested.connect(self.start_scan)
        self._sidebar.copy_report_requested.connect(self._copy_report)
        self._sidebar.save_report_requested.connect(self._save_report)
        self._last_scan = None  # (incidents, boots, system name, scan time)
        main_layout.addWidget(self._sidebar)

        self._content = QWidget()
        content_layout = QHBoxLayout(self._content)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(0)

        self._stack = QStackedWidget()
        self._stack.setStyleSheet(f"""
            QStackedWidget {{
                background-color: {COLORS["bg_main"]};
            }}
        """)

        self._overview = OverviewPage()
        self._incidents = IncidentsPage()
        self._logs = LogsPage()
        self._boot_history = BootHistoryPage()
        self._incident_detail = IncidentDetailWidget()

        self._stack.addWidget(self._overview)
        self._stack.addWidget(self._incidents)
        self._stack.addWidget(self._logs)
        self._stack.addWidget(self._boot_history)
        self._stack.addWidget(self._incident_detail)

        content_layout.addWidget(self._stack)
        main_layout.addWidget(self._content, 1)

        self._navigate_to("overview")

        self._overview.incident_clicked.connect(self._show_incident_detail)
        self._incidents.incident_clicked.connect(self._show_incident_detail)

        self._scanning = False

    def _navigate_to(self, page_id: str) -> None:
        if page_id == "overview":
            self._stack.setCurrentWidget(self._overview)
        elif page_id == "incidents":
            self._stack.setCurrentWidget(self._incidents)
        elif page_id == "logs":
            self._stack.setCurrentWidget(self._logs)
        elif page_id == "boot_history":
            self._stack.setCurrentWidget(self._boot_history)
        elif page_id == "incident_detail":
            self._stack.setCurrentWidget(self._incident_detail)

    def _show_incident_detail(self, incident) -> None:
        self._incident_detail.show_incident(incident)
        self._sidebar.select_page("incident_detail")
        self._stack.setCurrentWidget(self._incident_detail)

    def start_scan(self) -> None:
        """Run a scan in a fresh background thread (startup and "Scan Now")."""
        if self._scanning or self._worker_factory is None:
            return
        self._scanning = True
        self._thread = QThread(self)
        self._worker = self._worker_factory()
        self._worker.moveToThread(self._thread)

        self._worker.scan_started.connect(self.on_scan_started)
        self._worker.scan_progress.connect(self.on_scan_progress)
        self._worker.scan_completed.connect(self.on_scan_completed)
        self._worker.scan_failed.connect(self.on_scan_failed)
        self._thread.started.connect(self._worker.run)
        self._worker.finished.connect(self._thread.quit)
        self._worker.finished.connect(self._worker.deleteLater)
        self._thread.finished.connect(self._thread.deleteLater)
        self._thread.finished.connect(self._on_thread_finished)
        self._thread.start()

    def _report_text(self) -> str:
        return build_report(*self._last_scan)

    def _copy_report(self) -> None:
        if self._last_scan is None:
            return
        QApplication.clipboard().setText(self._report_text())
        self.statusBar().showMessage(f"Report with {len(self._last_scan[0])} problems copied to the clipboard.", 6000)

    def _save_report(self) -> None:
        if self._last_scan is None:
            return
        try:
            path = save_report(self._report_text())
        except OSError as exc:
            QMessageBox.warning(self, "Could not save report", f"Saving failed:\n{exc}")
            return
        self.statusBar().showMessage(f"Report saved to {path}", 10000)
        box = QMessageBox(QMessageBox.Icon.Information, "Report saved", f"The report was saved to:\n{path}",
                          QMessageBox.StandardButton.Ok, self)
        open_btn = box.addButton("Open Folder", QMessageBox.ButtonRole.ActionRole)
        box.exec()
        if box.clickedButton() is open_btn:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(path.parent)))

    def _on_thread_finished(self) -> None:
        self._thread = None
        self._worker = None
        self._scanning = False
        self._sidebar.set_scanning(False)

    def closeEvent(self, event) -> None:
        # Don't destroy a running QThread: wait for the current command to finish.
        if self._thread is not None:
            self.statusBar().showMessage("Waiting for scan to stop…")
            self._thread.quit()
            self._thread.wait(5000)
        super().closeEvent(event)

    @Slot(str)
    def on_scan_failed(self, error: str) -> None:
        self._overview.show_loading(False)
        self._incidents.show_loading(False)
        self._boot_history.show_loading(False)
        self.statusBar().showMessage(f"Scan failed: {error}")

    @Slot()
    def on_scan_started(self) -> None:
        self._sidebar.set_scanning(True)
        self._overview.show_loading(True)
        self._incidents.show_loading(True)
        self._boot_history.show_loading(True)

    @Slot(str)
    def on_scan_progress(self, message: str) -> None:
        self.statusBar().showMessage(message, 3000)

    @Slot(object, object, object, object, object)
    def on_scan_completed(self, incidents, scan_time, journal_entries, boots, info) -> None:
        self._overview.show_loading(False)
        self._incidents.show_loading(False)
        self._boot_history.show_loading(False)

        self._overview.update_data(incidents, scan_time)
        self._incidents.update_data(incidents)
        self._logs.update_data(journal_entries)
        self._boot_history.update_data(boots)

        self._sidebar.set_system(info["system"])
        self._last_scan = (incidents, boots, info["system"], scan_time)
        self._sidebar.set_report_ready(True)
        self._overview.set_notes(info["notes"])
        self.statusBar().showMessage(
            f"Scan complete: {len(incidents)} incidents from {len(journal_entries)} log entries "
            f"({info['backend']}), {len(boots)} boots."
        )
