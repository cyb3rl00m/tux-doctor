from __future__ import annotations

import logging
from datetime import datetime

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QScrollArea,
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
    SummaryCard,
    font_bold,
    font_light,
    font_regular,
)

logger = logging.getLogger(__name__)


class ClickableFrame(QFrame):
    """QFrame has no clicked signal; this adds one."""

    clicked = Signal()

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
        super().mouseReleaseEvent(event)


class OverviewPage(QWidget):
    """Dashboard overview with summary cards and recent incidents."""

    incident_clicked = Signal(Incident)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._incidents: list[Incident] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 16, 24, 16)
        layout.setSpacing(16)

        # Title
        title = QLabel("Overview")
        title.setFont(font_bold(24))
        title.setStyleSheet(f"color: {COLORS['text_main']};")
        layout.addWidget(title)

        # Access problems found during the scan (e.g. can't read system logs)
        self._notes_label = QLabel("")
        self._notes_label.setWordWrap(True)
        self._notes_label.setFont(font_regular(11))
        self._notes_label.setStyleSheet(
            f"color: {COLORS['warning']}; border: 1px solid {rgba(COLORS['warning'], 0x55)}; "
            f"border-radius: 8px; padding: 8px 12px;"
        )
        self._notes_label.setVisible(False)
        layout.addWidget(self._notes_label)

        # Summary cards row
        self._critical_card = SummaryCard("Critical", 0, COLORS["critical"], self)
        self._error_card = SummaryCard("Errors", 0, "#E06050", self)
        self._warning_card = SummaryCard("Warnings", 0, COLORS["warning"], self)
        self._crash_card = SummaryCard("Application Crashes", 0, COLORS["accent"], self)

        self._cards_row = QWidget(self)
        cards_layout = QHBoxLayout(self._cards_row)
        cards_layout.setContentsMargins(0, 0, 0, 0)
        cards_layout.setSpacing(16)
        for card in (self._critical_card, self._error_card, self._warning_card, self._crash_card):
            cards_layout.addWidget(card)

        layout.addWidget(self._cards_row)

        # Recent incidents
        self._recent_label = QLabel("Recent Incidents")
        self._recent_label.setFont(font_bold(16))
        self._recent_label.setStyleSheet(f"color: {COLORS['text_main']};")
        layout.addWidget(self._recent_label)

        # Scrollable incident list
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setMinimumHeight(200)

        self._recent_widget = QWidget()
        self._recent_layout = QVBoxLayout(self._recent_widget)
        self._recent_layout.setContentsMargins(0, 0, 0, 0)
        self._recent_layout.setSpacing(8)

        scroll.setWidget(self._recent_widget)
        layout.addWidget(scroll)

        # Category overview
        self._cat_label = QLabel("Incident Categories")
        self._cat_label.setFont(font_bold(16))
        self._cat_label.setStyleSheet(f"color: {COLORS['text_main']};")
        layout.addWidget(self._cat_label)

        self._cat_widget = QWidget()
        self._cat_layout = QVBoxLayout(self._cat_widget)
        self._cat_layout.setContentsMargins(0, 0, 0, 0)
        self._cat_layout.setSpacing(4)

        layout.addWidget(self._cat_widget)

        # Last scan status
        self._scan_label = QLabel("Last scan: —")
        self._scan_label.setFont(font_light(11))
        self._scan_label.setStyleSheet(f"color: {COLORS['text_secondary']};")
        layout.addWidget(self._scan_label)

        layout.addStretch()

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

    def set_notes(self, notes: list[str]) -> None:
        self._notes_label.setText("\n".join(f"⚠  {n}" for n in notes))
        self._notes_label.setVisible(bool(notes))

    def show_loading(self, show: bool) -> None:
        self._loading_label.setVisible(show)
        if show:
            for w in [self._cards_row, self._recent_label,
                      self._cat_label, self._cat_widget,
                      self._scan_label]:
                w.setVisible(False)
        else:
            for w in [self._cards_row, self._recent_label,
                      self._cat_label, self._cat_widget,
                      self._scan_label]:
                w.setVisible(True)

    def update_data(
        self,
        incidents: list[Incident],
        scan_time: datetime | None = None,
    ) -> None:
        """Update the overview with fresh data."""
        self._incidents = incidents

        # Update cards
        critical = sum(1 for i in incidents if i.severity == Severity.CRITICAL)
        errors = sum(1 for i in incidents if i.severity == Severity.ERROR)
        warnings = sum(1 for i in incidents if i.severity == Severity.WARNING)
        crashes = sum(
            1 for i in incidents
            if i.category == Category.APPLICATION_CRASH
        )

        self._critical_card.setValue(critical)
        self._error_card.setValue(errors)
        self._warning_card.setValue(warnings)
        self._crash_card.setValue(crashes)

        # Update recent incidents (last 10)
        while self._recent_layout.count():
            child = self._recent_layout.takeAt(0)
            if child.widget():
                child.widget().hide()  # deleteLater alone leaves it painted until the next event loop pass
                child.widget().deleteLater()

        recent = sorted(incidents, key=lambda i: i.timestamp or datetime.min, reverse=True)[:10]
        for incident in recent:
            card = self._make_incident_card(incident)
            self._recent_layout.addWidget(card)

        if not recent:
            no_data = QLabel("No incidents detected.")
            no_data.setFont(font_light(12))
            no_data.setStyleSheet(f"color: {COLORS['text_secondary']};")
            self._recent_layout.addWidget(no_data)

        # Update category overview
        while self._cat_layout.count():
            child = self._cat_layout.takeAt(0)
            if child.widget():
                child.widget().hide()  # deleteLater alone leaves it painted until the next event loop pass
                child.widget().deleteLater()

        cat_counts: dict[str, int] = {}
        for inc in incidents:
            cat_counts[inc.category.value] = cat_counts.get(inc.category.value, 0) + 1

        if cat_counts:
            for cat_name, count in sorted(cat_counts.items(), key=lambda kv: -kv[1]):
                row = QWidget(self._cat_widget)
                row_layout = QHBoxLayout(row)
                row_layout.setContentsMargins(0, 0, 0, 0)
                row_layout.setSpacing(8)

                count_label = QLabel(str(count))
                count_label.setFont(font_regular(12))
                count_label.setStyleSheet(f"color: {COLORS['text_secondary']};")

                row_layout.addWidget(CategoryBadge(cat_name))
                row_layout.addWidget(count_label)
                row_layout.addStretch()
                self._cat_layout.addWidget(row)
        else:
            no_cats = QLabel("No categories to display.")
            no_cats.setFont(font_light(12))
            no_cats.setStyleSheet(f"color: {COLORS['text_secondary']};")
            self._cat_layout.addWidget(no_cats)

        # Update scan time
        if scan_time:
            self._scan_label.setText(f"Last scan: {scan_time.strftime('%Y-%m-%d %H:%M:%S')}")
        else:
            self._scan_label.setText("Last scan: —")

    def _make_incident_card(self, incident: Incident) -> QFrame:
        """Create a small card for the recent incidents list."""
        card = ClickableFrame()
        card.setFrameShape(QFrame.Shape.StyledPanel)
        card.setObjectName("incidentCard")
        card.setStyleSheet(f"""
            #incidentCard {{
                background-color: {COLORS["bg_surface"]};
                border: 1px solid {COLORS["border"]};
                border-radius: 8px;
            }}
            #incidentCard:hover {{
                border: 1px solid {COLORS["accent"]};
            }}
        """)

        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(12, 10, 12, 10)
        card_layout.setSpacing(4)

        # Top row: severity badge + title
        top_row = QWidget(card)
        top_layout = QHBoxLayout(top_row)
        top_layout.setContentsMargins(0, 0, 0, 0)
        top_layout.setSpacing(8)

        badge = SeverityBadge(incident.severity.value)

        title = QLabel(incident.title)
        title.setFont(font_regular(12))
        title.setStyleSheet(f"color: {COLORS['text_main']};")
        title.setWordWrap(True)

        top_layout.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)
        top_layout.addWidget(title, 1)
        card_layout.addWidget(top_row)

        # Bottom row: source + timestamp
        info = QLabel(f"{incident.source}  ·  {incident.timestamp.strftime('%Y-%m-%d %H:%M') if incident.timestamp else 'N/A'}")
        info.setFont(font_light(10))
        info.setStyleSheet(f"color: {COLORS['text_secondary']};")
        card_layout.addWidget(info)

        card.clicked.connect(lambda inc=incident: self.incident_clicked.emit(inc))
        card.setCursor(Qt.CursorShape.PointingHandCursor)

        return card
