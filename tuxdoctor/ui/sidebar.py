from __future__ import annotations

import logging

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QFrame,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from .. import ICON_PATH, __version__
from .about import AboutDialog
from .styles import COLORS, font_bold, font_light, font_regular

logger = logging.getLogger(__name__)

NAV_ITEMS = [
    ("Overview", "overview"),
    ("Incidents", "incidents"),
    ("Logs", "logs"),
    ("Boot History", "boot_history"),
]

NAV_ICONS = {
    "overview": "\u2630",
    "incidents": "\u26A0",
    "logs": "\U0001F4CB",
    "boot_history": "\U0001F4C5",
}


class Sidebar(QFrame):
    """Fixed-width navigation sidebar."""

    navigation_requested = Signal(str)
    scan_requested = Signal()
    copy_report_requested = Signal()
    save_report_requested = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._current_page = "overview"

        self.setFixedWidth(215)
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setObjectName("sidebar")
        self.setStyleSheet(f"""
            #sidebar {{
                background-color: {COLORS["bg_sidebar"]};
                border-right: 1px solid {COLORS["border"]};
                border-radius: 0;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 20, 16, 16)
        layout.setSpacing(12)

        self._build_branding(layout)
        self._build_nav(layout)

        # Scan Now button
        self._scan_button = QPushButton("Scan Now")
        self._scan_button.setFont(font_regular(12))
        self._scan_button.clicked.connect(self.scan_requested.emit)
        self._scan_button.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS["button"]};
                color: {COLORS["button_text"]};
                border: none;
                border-radius: 8px;
                padding: 10px 16px;
                font-weight: bold;
            }}
            QPushButton:hover {{
                background-color: {COLORS["button_hover"]};
            }}
            QPushButton:pressed {{
                background-color: {COLORS["button_pressed"]};
            }}
            QPushButton:disabled {{
                background-color: {COLORS["border"]};
                color: {COLORS["text_secondary"]};
            }}
        """)
        layout.addWidget(self._scan_button)

        # Report export: available once a scan has finished.
        self._copy_button = QPushButton("Copy Report")
        self._copy_button.setToolTip("Copy all found problems as text to the clipboard")
        self._copy_button.clicked.connect(self.copy_report_requested.emit)
        self._save_button = QPushButton("Save Report (.txt)")
        self._save_button.setToolTip("Save all found problems to ~/TuxDoc reports")
        self._save_button.clicked.connect(self.save_report_requested.emit)
        for button in (self._copy_button, self._save_button):
            button.setFont(font_regular(11))
            button.setEnabled(False)
            layout.addWidget(button)

        layout.addStretch()

        self._system_label = QLabel("")
        self._system_label.setFont(font_light(10))
        self._system_label.setStyleSheet(f"color: {COLORS['text_secondary']};")
        self._system_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._system_label.setWordWrap(True)
        layout.addWidget(self._system_label)

        about = QPushButton(f"About TuxDoctor  ·  v{__version__}")
        about.setFont(font_light(10))
        about.setCursor(Qt.CursorShape.PointingHandCursor)
        about.setStyleSheet(f"""
            QPushButton {{ background: transparent; border: none; padding: 4px;
                           color: {COLORS["text_secondary"]}; }}
            QPushButton:hover {{ color: {COLORS["accent"]}; background: transparent; }}
        """)
        about.clicked.connect(lambda: AboutDialog(self.window()).exec())
        layout.addWidget(about)

    def _build_branding(self, layout: QVBoxLayout) -> None:
        brand_group = QWidget()
        brand_layout = QVBoxLayout(brand_group)
        brand_layout.setContentsMargins(0, 0, 0, 8)
        brand_layout.setSpacing(4)

        logo_label = QLabel()
        logo_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo_label.setFixedSize(64, 64)

        if ICON_PATH.exists():
            pixmap = QPixmap(str(ICON_PATH))
            if not pixmap.isNull():
                logo_label.setPixmap(
                    pixmap.scaled(64, 64, Qt.AspectRatioMode.KeepAspectRatio,
                                  Qt.TransformationMode.SmoothTransformation)
                )
            else:
                logo_label.setText("\U0001F427")
                logo_label.setFont(font_bold(36))
        else:
            logo_label.setText("\U0001F427")
            logo_label.setFont(font_bold(36))

        brand_layout.addWidget(logo_label, alignment=Qt.AlignmentFlag.AlignCenter)

        name_label = QLabel("TuxDoctor")
        name_label.setFont(font_bold(18))
        name_label.setStyleSheet(f"color: {COLORS['accent']};")
        name_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand_layout.addWidget(name_label)

        subtitle = QLabel("SYSTEM DIAGNOSTICS")
        subtitle.setFont(font_light(10))
        subtitle.setStyleSheet(f"color: {COLORS['text_secondary']};")
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand_layout.addWidget(subtitle)

        layout.addWidget(brand_group)

    def _build_nav(self, layout: QVBoxLayout) -> None:
        self._nav_list = QListWidget()
        self._nav_list.setFixedHeight(200)
        self._nav_list.setSpacing(4)
        self._nav_list.setStyleSheet(f"""
            QListWidget {{
                background-color: transparent;
                border: none;
                color: {COLORS["text_main"]};
                padding: 4px;
            }}
            QListWidget::item {{
                padding: 10px 12px;
                border-radius: 8px;
                margin: 2px 0;
                font-size: 13px;
            }}
            QListWidget::item:selected {{
                background-color: {COLORS["button"]};
                color: {COLORS["button_text"]};
                font-weight: bold;
            }}
            QListWidget::item:hover:!selected {{
                background-color: {COLORS["bg_elevated"]};
            }}
        """)

        for label, page_id in NAV_ITEMS:
            item = QListWidgetItem(f"  {label}")
            item.setData(Qt.ItemDataRole.UserRole, page_id)
            self._nav_list.addItem(item)

        self._nav_list.currentRowChanged.connect(self._on_selection_changed)
        # Re-clicking the current item (e.g. to leave the incident detail view) must navigate too.
        self._nav_list.itemClicked.connect(lambda item: self._on_selection_changed(self._nav_list.row(item)))
        self._nav_list.setCurrentRow(0)
        layout.addWidget(self._nav_list)

    def _on_selection_changed(self, row: int) -> None:
        item = self._nav_list.item(row)
        if item:
            page_id = item.data(Qt.ItemDataRole.UserRole)
            self._current_page = page_id
            self.navigation_requested.emit(page_id)

    def select_page(self, page_id: str) -> None:
        for i in range(self._nav_list.count()):
            item = self._nav_list.item(i)
            if item and item.data(Qt.ItemDataRole.UserRole) == page_id:
                self._nav_list.setCurrentRow(i)
                break
        else:
            self._nav_list.clearSelection()  # detail view isn't a sidebar page

    def set_system(self, name: str) -> None:
        self._system_label.setText(f"Running on {name}")

    def set_report_ready(self, ready: bool) -> None:
        self._copy_button.setEnabled(ready)
        self._save_button.setEnabled(ready)

    def set_scanning(self, scanning: bool) -> None:
        """Disable the scan button while a scan is in progress."""
        self._scan_button.setEnabled(not scanning)
        if scanning:
            self._scan_button.setText("Scanning…")
        else:
            self._scan_button.setText("Scan Now")
