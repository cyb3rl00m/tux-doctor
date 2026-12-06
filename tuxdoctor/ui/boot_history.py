from __future__ import annotations

import logging

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from ..models import BootRecord, ShutdownStatus
from .styles import rgba, COLORS, font_bold, font_light

logger = logging.getLogger(__name__)


class BootHistoryPage(QWidget):
    """Boot history display with shutdown status."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 16, 24, 16)
        layout.setSpacing(12)

        # Title
        title = QLabel("Boot History")
        title.setFont(font_bold(24))
        title.setStyleSheet(f"color: {COLORS['text_main']};")
        layout.addWidget(title)

        # Legend
        legend = QWidget()
        legend_layout = QHBoxLayout(legend)
        legend_layout.setContentsMargins(0, 0, 0, 0)
        legend_layout.setSpacing(16)

        clean_label = QLabel("● Clean shutdown")
        clean_label.setFont(font_light(11))
        clean_label.setStyleSheet(f"color: {COLORS['success']};")
        legend_layout.addWidget(clean_label)

        interrupted_label = QLabel("● Possibly interrupted")
        interrupted_label.setFont(font_light(11))
        interrupted_label.setStyleSheet(f"color: {COLORS['critical']};")
        legend_layout.addWidget(interrupted_label)

        unknown_label = QLabel("● Unknown status")
        unknown_label.setFont(font_light(11))
        unknown_label.setStyleSheet(f"color: {COLORS['text_secondary']};")
        legend_layout.addWidget(unknown_label)

        legend_layout.addStretch()
        self._legend = legend
        layout.addWidget(legend)

        # Scrollable boot list
        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)

        self._boot_widget = QWidget()
        self._boot_layout = QVBoxLayout(self._boot_widget)
        self._boot_layout.setContentsMargins(0, 0, 0, 0)
        self._boot_layout.setSpacing(8)

        self._scroll.setWidget(self._boot_widget)
        layout.addWidget(self._scroll)

        # Loading overlay
        self._loading_label = QLabel("Running system scan…")
        self._loading_label.setFont(font_bold(14))
        self._loading_label.setStyleSheet(f"""
            color: {COLORS['accent']};
            background-color: {rgba(COLORS["bg_main"], 0xdd)};
            border-radius: 12px;
            padding: 40px;
        """)
        self._loading_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._loading_label.setVisible(False)
        layout.addWidget(self._loading_label)

    def show_loading(self, show: bool) -> None:
        self._loading_label.setVisible(show)
        for w in [self._legend, self._scroll]:
            w.setVisible(not show)

    def update_data(self, boots: list[BootRecord]) -> None:
        """Update boot history display."""
        # Clear existing
        while self._boot_layout.count():
            child = self._boot_layout.takeAt(0)
            if child.widget():
                child.widget().hide()  # deleteLater alone leaves it painted until the next event loop pass
                child.widget().deleteLater()

        if not boots:
            no_data = QLabel("No boot history available.")
            no_data.setFont(font_light(12))
            no_data.setStyleSheet(f"color: {COLORS['text_secondary']};")
            self._boot_layout.addWidget(no_data)
            return

        for boot in sorted(boots, key=lambda b: b.index, reverse=True):
            card = self._make_boot_card(boot)
            self._boot_layout.addWidget(card)

        self._boot_layout.addStretch()

    def _make_boot_card(self, boot: BootRecord) -> QWidget:
        """Create a boot history card."""
        card = QFrame()
        card.setObjectName("bootCard")
        card.setStyleSheet(f"""
            #bootCard {{
                background-color: {COLORS["bg_surface"]};
                border: 1px solid {COLORS["border"]};
                border-radius: 8px;
            }}
            #bootCard:hover {{
                border: 1px solid {COLORS["accent"]};
            }}
        """)

        layout = QVBoxLayout(card)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(6)

        # Top row: boot index + boot ID + status
        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)

        idx_label = QLabel(f"Boot #{boot.index}")
        idx_label.setFont(font_bold(14))
        idx_label.setStyleSheet(f"color: {COLORS['accent']};")
        top.addWidget(idx_label)

        # Status badge
        status_color = {
            ShutdownStatus.RUNNING: COLORS["accent"],
            ShutdownStatus.CLEAN: COLORS["success"],
            ShutdownStatus.INTERRUPTED: COLORS["critical"],
            ShutdownStatus.UNKNOWN: COLORS["text_secondary"],
        }.get(boot.shutdown_status, COLORS["text_secondary"])

        status_label = QLabel(boot.shutdown_status.value)
        status_label.setFont(font_light(11))
        status_label.setStyleSheet(f"""
            QLabel {{
                color: {status_color};
                border: 1px solid {rgba(status_color, 0x44)};
                border-radius: 10px;
                padding: 3px 10px;
                background-color: {rgba(status_color, 0x15)};
            }}
        """)
        top.addWidget(status_label)
        top.addStretch()
        layout.addLayout(top)

        # Boot ID
        boot_id_short = boot.boot_id[:16] + "…" if len(boot.boot_id) > 16 else boot.boot_id
        id_label = QLabel(f"ID: {boot_id_short}")
        id_label.setFont(font_light(10))
        id_label.setStyleSheet(f"color: {COLORS['text_secondary']};")
        layout.addWidget(id_label)

        # Time range
        time_parts = []
        if boot.start_time:
            time_parts.append(f"Start: {boot.start_time.strftime('%Y-%m-%d %H:%M:%S')}")
        if boot.last_time:
            time_parts.append(f"End: {boot.last_time.strftime('%Y-%m-%d %H:%M:%S')}")
        if boot.clock_jumped:
            time_parts.append("clock was changed during this boot")

        if time_parts:
            time_label = QLabel("  ·  ".join(time_parts))
            time_label.setFont(font_light(11))
            time_label.setStyleSheet(f"color: {COLORS['text_secondary']};")
            layout.addWidget(time_label)

        # Last event
        if boot.last_event_message:
            msg_label = QLabel(f"Last event: {boot.last_event_message[:120]}")
            msg_label.setFont(font_light(10))
            msg_label.setStyleSheet(f"color: {COLORS['text_secondary']};")
            msg_label.setWordWrap(True)
            layout.addWidget(msg_label)

        return card
