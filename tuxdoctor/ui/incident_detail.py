from __future__ import annotations

import logging

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from ..models import Incident
from .styles import (
    COLORS,
    CategoryBadge,
    MonoPanel,
    SeverityBadge,
    font_bold,
    font_light,
    font_regular,
)

logger = logging.getLogger(__name__)


class IncidentDetailWidget(QWidget):
    """Detailed investigation view for a single incident."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._incident: Incident | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 16, 24, 16)
        layout.setSpacing(16)

        # Title
        self._title_label = QLabel("Incident Details")
        self._title_label.setFont(font_bold(20))
        self._title_label.setStyleSheet(f"color: {COLORS['text_main']};")
        layout.addWidget(self._title_label)

        # Info row
        info_row = QWidget()
        info_layout = QHBoxLayout(info_row)
        info_layout.setContentsMargins(0, 0, 0, 0)
        info_layout.setSpacing(12)

        self._severity_badge = SeverityBadge("Info")
        self._category_badge = CategoryBadge("Other")
        self._timestamp_label = QLabel("N/A")
        self._timestamp_label.setFont(font_light(12))
        self._timestamp_label.setStyleSheet(f"color: {COLORS['text_secondary']};")
        self._confidence_label = QLabel("Confidence: —")
        self._confidence_label.setFont(font_light(12))
        self._confidence_label.setStyleSheet(f"color: {COLORS['text_secondary']};")
        self._occurrence_label = QLabel("")
        self._occurrence_label.setFont(font_light(12))
        self._occurrence_label.setStyleSheet(f"color: {COLORS['text_secondary']};")

        info_layout.addWidget(self._severity_badge)
        info_layout.addWidget(self._category_badge)
        info_layout.addWidget(self._timestamp_label)
        info_layout.addWidget(self._confidence_label)
        info_layout.addWidget(self._occurrence_label)
        info_layout.addStretch()
        layout.addWidget(info_row)

        def heading(text: str) -> QLabel:
            label = QLabel(text)
            label.setFont(font_bold(14))
            label.setStyleSheet(f"color: {COLORS['text_main']};")
            layout.addWidget(label)
            return label

        def body(font) -> QLabel:
            label = QLabel("")
            label.setFont(font)
            label.setStyleSheet(f"color: {COLORS['text_main']};")
            label.setWordWrap(True)
            label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            layout.addWidget(label)
            return label

        heading("What happened")
        self._explanation = body(font_regular(13))

        heading("Where it came from")
        self._origin = body(font_regular(12))

        # Raw evidence
        evidence_label = QLabel("Raw Evidence")
        evidence_label.setFont(font_bold(14))
        evidence_label.setStyleSheet(f"color: {COLORS['text_main']};")
        layout.addWidget(evidence_label)

        self._evidence_panel = MonoPanel()
        layout.addWidget(self._evidence_panel)

        # Suggestions
        suggestions_label = QLabel("Suggested Investigation Steps")
        suggestions_label.setFont(font_bold(14))
        suggestions_label.setStyleSheet(f"color: {COLORS['text_main']};")
        layout.addWidget(suggestions_label)

        self._suggestions_widget = QWidget()
        self._suggestions_layout = QVBoxLayout(self._suggestions_widget)
        self._suggestions_layout.setContentsMargins(0, 0, 0, 0)
        self._suggestions_layout.setSpacing(6)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(self._suggestions_widget)
        layout.addWidget(scroll)

        layout.addStretch()

    def show_incident(self, incident: Incident) -> None:
        """Display an incident's details."""
        self._incident = incident

        self._title_label.setText(incident.title)
        self._severity_badge.set_severity(incident.severity.value)
        self._category_badge.set_category(incident.category.value)

        if incident.timestamp:
            self._timestamp_label.setText(incident.timestamp.strftime("%Y-%m-%d %H:%M:%S"))
        else:
            self._timestamp_label.setText("N/A")

        self._confidence_label.setText(f"Confidence: {incident.confidence.value}")
        if incident.occurrence_count > 1:
            self._occurrence_label.setText(f"Occurrences: {incident.occurrence_count}")
        else:
            self._occurrence_label.setText("")

        self._explanation.setText(incident.explanation)

        self._origin.setText(incident.origin[:1].upper() + incident.origin[1:] if incident.origin else "Unknown")

        # Evidence
        evidence_text = "\n".join(incident.evidence) if incident.evidence else "No raw evidence available."
        self._evidence_panel.set_text(evidence_text)

        # Suggestions
        while self._suggestions_layout.count():
            child = self._suggestions_layout.takeAt(0)
            if child.widget():
                child.widget().hide()  # deleteLater alone leaves it painted until the next event loop pass
                child.widget().deleteLater()

        for i, suggestion in enumerate(incident.suggestions, 1):
            row = QWidget()
            row_layout = QHBoxLayout(row)
            row_layout.setContentsMargins(0, 0, 0, 0)
            row_layout.setSpacing(8)

            num = QLabel(f"{i}.")
            num.setFont(font_bold(12))
            num.setStyleSheet(f"color: {COLORS['accent']};")
            num.setFixedWidth(24)

            text = QLabel(suggestion)
            text.setFont(font_light(12))
            text.setStyleSheet(f"color: {COLORS['text_main']};")
            text.setWordWrap(True)
            text.setTextFormat(Qt.TextFormat.PlainText)

            row_layout.addWidget(num)
            row_layout.addWidget(text, 1)

            # Suggestions look like "Description: command". Copy just the command.
            _, sep, command = suggestion.partition(": ")
            if sep and command.strip():
                copy_btn = QPushButton("Copy")
                copy_btn.setFixedSize(60, 26)
                copy_btn.setStyleSheet("padding: 2px 6px; font-size: 11px;")
                copy_btn.setToolTip(command)
                copy_btn.clicked.connect(lambda _=False, c=command: self._copy_to_clipboard(c))
                row_layout.addWidget(copy_btn)

            self._suggestions_layout.addWidget(row)

        self._suggestions_layout.addStretch()

    def _copy_to_clipboard(self, text: str) -> None:
        """Copy text to system clipboard."""
        QApplication.clipboard().setText(text)
        self.window().statusBar().showMessage(f"Copied: {text}", 3000)
