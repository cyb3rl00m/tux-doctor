from __future__ import annotations

import logging
from datetime import datetime

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QHeaderView,
    QVBoxLayout,
    QWidget,
)

from ..models import JournalEntry
from .styles import COLORS, font_light, font_regular

logger = logging.getLogger(__name__)

MAX_ROWS = 3000
PRIORITY_COLORS = {
    0: "#F16D76", 1: "#F16D76", 2: "#F16D76",
    3: "#E06050", 4: "#F0B44C", 5: "#55B6FF",
    6: "#94A7BC", 7: "#6B7B8D",
}


class LogsPage(QWidget):
    """Searchable raw journal entries view."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._entries: list[JournalEntry] = []
        self._filtered_entries: list[JournalEntry] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 16, 24, 16)
        layout.setSpacing(12)

        # Title
        title = QLabel("Journal Logs")
        title.setFont(font_light(24))
        title.setStyleSheet(f"color: {COLORS['text_main']};")
        layout.addWidget(title)

        # Filters row
        filters = QWidget()
        filters_layout = QHBoxLayout(filters)
        filters_layout.setContentsMargins(0, 0, 0, 0)
        filters_layout.setSpacing(12)

        from PySide6.QtWidgets import QLineEdit, QComboBox
        self._search = QLineEdit()
        self._search.setPlaceholderText("Search logs...")
        self._search.textChanged.connect(self._apply_filters)
        filters_layout.addWidget(self._search, 1)

        self._priority_filter = QComboBox()
        self._priority_filter.addItem("All Priorities")
        self._priority_filter.addItem("Emergency (0)")
        self._priority_filter.addItem("Alert (1)")
        self._priority_filter.addItem("Critical (2)")
        self._priority_filter.addItem("Error (3)")
        self._priority_filter.addItem("Warning (4)")
        self._priority_filter.currentTextChanged.connect(self._apply_filters)
        filters_layout.addWidget(self._priority_filter)

        self._source_filter = QComboBox()
        self._source_filter.addItem("All Sources")
        self._source_filter.currentTextChanged.connect(self._apply_filters)
        filters_layout.addWidget(self._source_filter)

        layout.addWidget(filters)

        self._count_label = QLabel("No scan yet.")
        self._count_label.setFont(font_light(11))
        self._count_label.setStyleSheet(f"color: {COLORS['text_secondary']};")
        layout.addWidget(self._count_label)

        # Log table
        from PySide6.QtWidgets import QTableWidget
        self._table = QTableWidget()
        self._table.setColumnCount(5)
        self._table.setHorizontalHeaderLabels([
            "Priority", "Timestamp", "Source", "Process", "Message"
        ])
        self._table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Fixed
        )
        self._table.setColumnWidth(0, 80)
        self._table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Fixed
        )
        self._table.setColumnWidth(1, 180)
        self._table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.Fixed
        )
        self._table.setColumnWidth(2, 140)
        self._table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.Fixed
        )
        self._table.setColumnWidth(3, 140)
        self._table.horizontalHeader().setSectionResizeMode(
            4, QHeaderView.ResizeMode.Stretch
        )

        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.verticalHeader().setVisible(False)
        self._table.setAlternatingRowColors(True)

        layout.addWidget(self._table)

    def update_data(self, entries: list[JournalEntry]) -> None:
        """Update the log table."""
        self._entries = entries
        self._update_source_filter()
        self._apply_filters()

    def _update_source_filter(self) -> None:
        sources = sorted({e.syslog_identifier or e.unit or "unknown" for e in self._entries})
        current = self._source_filter.currentText()
        self._source_filter.clear()
        self._source_filter.addItem("All Sources")
        for src in sources:
            self._source_filter.addItem(src)
        idx = self._source_filter.findText(current)
        if idx >= 0:
            self._source_filter.setCurrentIndex(idx)

    def _apply_filters(self) -> None:
        search = self._search.text().lower()
        priority_text = self._priority_filter.currentText()
        source = self._source_filter.currentText()

        self._filtered_entries = []
        for entry in self._entries:
            if source != "All Sources" and (
                entry.syslog_identifier != source and entry.unit != source
            ):
                continue
            if priority_text != "All Priorities":
                try:
                    pri_num = int(priority_text.split("(")[1].rstrip(")"))
                    if entry.priority.value != pri_num:
                        continue
                except (IndexError, ValueError):
                    pass
            if search and search not in entry.message.lower() and search not in (
                entry.syslog_identifier or entry.unit
            ).lower():
                continue
            self._filtered_entries.append(entry)

        self._render_table()

    def _render_table(self) -> None:
        from PySide6.QtWidgets import QTableWidgetItem

        # Newest first; QTableWidget gets slow beyond a few thousand rows.
        # shortcut: hard cap on rows, switch to QTableView + model if users need all.
        rows = sorted(
            self._filtered_entries,
            key=lambda e: e.realtime or datetime.min,
            reverse=True,
        )[:MAX_ROWS]
        self._count_label.setText(
            f"Showing {len(rows)} of {len(self._filtered_entries)} entries (warnings, errors and known problem messages, last 7 days)"
        )

        self._table.setUpdatesEnabled(False)
        self._table.setRowCount(len(rows))
        for row, entry in enumerate(rows):
            pri_item = QTableWidgetItem(entry.priority.name.title())
            pri_item.setForeground(QColor(PRIORITY_COLORS.get(entry.priority.value, "#94A7BC")))
            pri_item.setFont(font_light(11))
            self._table.setItem(row, 0, pri_item)

            ts = entry.realtime.strftime("%Y-%m-%d %H:%M:%S") if entry.realtime else "N/A"
            src = entry.syslog_identifier or entry.unit or "kernel"
            proc = entry.comm or entry.exe or ""
            for col, text in ((1, ts), (2, src), (3, proc)):
                item = QTableWidgetItem(text)
                item.setFont(font_light(11))
                self._table.setItem(row, col, item)

            msg_item = QTableWidgetItem(entry.message)
            msg_item.setFont(font_regular(11))
            msg_item.setToolTip(entry.message[:1000])
            self._table.setItem(row, 4, msg_item)
        self._table.setUpdatesEnabled(True)
