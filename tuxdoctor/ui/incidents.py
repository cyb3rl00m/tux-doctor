from __future__ import annotations

import logging
from datetime import datetime

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QHeaderView,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..analysis import Category
from ..models import Incident, Severity
from .styles import (
    rgba,
    COLORS,
    CategoryBadge,
    SeverityBadge,
    font_bold,
    font_light,
    font_regular,
)

logger = logging.getLogger(__name__)


class IncidentsPage(QWidget):
    """Searchable, filterable incidents table."""

    incident_clicked = Signal(Incident)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._incidents: list[Incident] = []
        self._filtered_incidents: list[Incident] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 16, 24, 16)
        layout.setSpacing(12)

        # Title
        title = QLabel("Incidents")
        title.setFont(font_light(24))
        title.setStyleSheet(f"color: {COLORS['text_main']};")
        layout.addWidget(title)

        # Filters row
        filters = QWidget()
        filters_layout = QHBoxLayout(filters)
        filters_layout.setContentsMargins(0, 0, 0, 0)
        filters_layout.setSpacing(12)

        # Search
        self._search = QLabel("Search:")
        self._search.setFont(font_regular(12))
        self._search.setStyleSheet(f"color: {COLORS['text_secondary']};")
        filters_layout.addWidget(self._search)

        from PySide6.QtWidgets import QLineEdit
        self._search_input = QLineEdit()
        self._search_input.setPlaceholderText("Filter incidents...")
        self._search_input.textChanged.connect(self._apply_filters)
        filters_layout.addWidget(self._search_input)

        # Severity filter
        self._sev_filter = QLabel("Severity:")
        self._sev_filter.setFont(font_regular(12))
        self._sev_filter.setStyleSheet(f"color: {COLORS['text_secondary']};")
        filters_layout.addWidget(self._sev_filter)

        from PySide6.QtWidgets import QComboBox
        self._sev_combo = QComboBox()
        self._sev_combo.addItem("All")
        self._sev_combo.addItem("Critical")
        self._sev_combo.addItem("Error")
        self._sev_combo.addItem("Warning")
        self._sev_combo.addItem("Info")
        self._sev_combo.currentTextChanged.connect(self._apply_filters)
        filters_layout.addWidget(self._sev_combo)

        # Category filter
        self._cat_filter = QLabel("Category:")
        self._cat_filter.setFont(font_regular(12))
        self._cat_filter.setStyleSheet(f"color: {COLORS['text_secondary']};")
        filters_layout.addWidget(self._cat_filter)

        self._cat_combo = QComboBox()
        self._cat_combo.addItem("All")
        for cat in Category:
            self._cat_combo.addItem(cat.value)
        self._cat_combo.currentTextChanged.connect(self._apply_filters)
        filters_layout.addWidget(self._cat_combo)

        filters_layout.addStretch()
        layout.addWidget(filters)

        # Table
        self._table = QTableWidget()
        self._table.setColumnCount(5)
        self._table.setHorizontalHeaderLabels([
            "Severity", "Title", "Category", "Timestamp", "Source"
        ])
        self._table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Fixed
        )
        self._table.setColumnWidth(0, 100)
        self._table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )
        self._table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.Fixed
        )
        self._table.setColumnWidth(2, 160)
        self._table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.Fixed
        )
        self._table.setColumnWidth(3, 180)
        self._table.horizontalHeader().setSectionResizeMode(
            4, QHeaderView.ResizeMode.Fixed
        )
        self._table.setColumnWidth(4, 160)

        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.verticalHeader().setVisible(False)
        self._table.verticalHeader().setDefaultSectionSize(40)  # room for the pill badges
        self._table.setAlternatingRowColors(True)
        self._table.cellDoubleClicked.connect(self._on_cell_double_click)

        layout.addWidget(self._table)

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
        for w in [self._search, self._sev_filter, self._sev_combo,
                  self._cat_filter, self._cat_combo, self._table]:
            w.setVisible(not show)

    def update_data(self, incidents: list[Incident]) -> None:
        """Update the table with new incident data."""
        order = {Severity.CRITICAL: 0, Severity.ERROR: 1, Severity.WARNING: 2, Severity.INFO: 3}
        # Most severe first, newest first within a severity.
        newest = sorted(incidents, key=lambda i: i.timestamp or datetime.min, reverse=True)
        self._incidents = sorted(newest, key=lambda i: order[i.severity])
        self._apply_filters()

    def _apply_filters(self) -> None:
        """Apply search and filter criteria to the table."""
        search = self._search_input.text().lower()
        severity = self._sev_combo.currentText()
        category = self._cat_combo.currentText()

        self._filtered_incidents = []
        for inc in self._incidents:
            if severity != "All" and inc.severity.value != severity:
                continue
            if category != "All" and inc.category.value != category:
                continue
            if search and search not in inc.title.lower() and search not in inc.source.lower():
                continue
            self._filtered_incidents.append(inc)

        self._render_table()

    def _render_table(self) -> None:
        """Render the filtered incidents into the table."""
        self._table.setRowCount(len(self._filtered_incidents))

        for row, inc in enumerate(self._filtered_incidents):
            # Severity badge
            sev_badge = SeverityBadge(inc.severity.value)
            sev_item = QTableWidgetItem()
            sev_item.setData(Qt.ItemDataRole.UserRole, sev_badge)
            self._table.setItem(row, 0, sev_item)
            self._table.setCellWidget(row, 0, sev_badge)

            # Title
            title_text = inc.title
            if inc.occurrence_count > 1:
                title_text += f"  (x{inc.occurrence_count})"
            title_item = QTableWidgetItem(title_text)
            title_item.setFont(font_regular(12))
            self._table.setItem(row, 1, title_item)

            # Category badge
            cat_badge = CategoryBadge(inc.category.value)
            cat_item = QTableWidgetItem()
            cat_item.setData(Qt.ItemDataRole.UserRole, cat_badge)
            self._table.setItem(row, 2, cat_item)
            self._table.setCellWidget(row, 2, cat_badge)

            # Timestamp
            ts = inc.timestamp.strftime("%Y-%m-%d %H:%M") if inc.timestamp else "N/A"
            ts_item = QTableWidgetItem(ts)
            ts_item.setFont(font_light(11))
            self._table.setItem(row, 3, ts_item)

            # Source
            src_item = QTableWidgetItem(inc.source)
            src_item.setFont(font_light(11))
            self._table.setItem(row, 4, src_item)

    def _on_cell_double_click(self, row: int, _col: int) -> None:
        if row < len(self._filtered_incidents):
            self.incident_clicked.emit(self._filtered_incidents[row])
