from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QLabel,
    QVBoxLayout,
)


# ── Color palette ────────────────────────────────────────────────────────────

COLORS = {
    "bg_main": "#1E1E1E",
    "bg_sidebar": "#252526",
    "bg_surface": "#2A2A2A",
    "bg_elevated": "#333333",
    "border": "#3C3C3C",
    "accent": "#55B6FF",
    "success": "#41C99A",
    "warning": "#F0B44C",
    "critical": "#F16D76",
    # Severity badges: (fill, text)
    "sev_critical": "#8B1A1A",
    "sev_error": "#E5484D",
    "sev_warning": "#F2C230",
    "sev_info": "#3FB950",
    "text_main": "#EAF1F8",
    "text_secondary": "#94A7BC",
    # Matte blue for buttons
    "button": "#3B6EA5",
    "button_hover": "#4579B0",
    "button_pressed": "#325E8E",
    "button_text": "#FFFFFF",
}


def apply_dark_theme(app: QApplication) -> None:
    """Apply the TuxDoctor dark theme as a global QSS stylesheet."""
    app.setStyleSheet(f"""
        QMainWindow {{
            background-color: {COLORS["bg_main"]};
        }}
        QMenuBar {{
            background-color: {COLORS["bg_sidebar"]};
            color: {COLORS["text_main"]};
            border-bottom: 1px solid {COLORS["border"]};
        }}
        QMenuBar::item {{
            padding: 6px 12px;
            color: {COLORS["text_main"]};
        }}
        QMenuBar::item:selected {{
            background-color: {COLORS["bg_elevated"]};
        }}
        QMenu {{
            background-color: {COLORS["bg_surface"]};
            color: {COLORS["text_main"]};
            border: 1px solid {COLORS["border"]};
        }}
        QMenu::item:selected {{
            background-color: {COLORS["bg_elevated"]};
        }}
        QPushButton {{
            background-color: {COLORS["button"]};
            color: {COLORS["button_text"]};
            border: none;
            border-radius: 8px;
            padding: 8px 16px;
            font-size: 13px;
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
        QTableWidget {{
            background-color: {COLORS["bg_surface"]};
            color: {COLORS["text_main"]};
            border: 1px solid {COLORS["border"]};
            border-radius: 8px;
            gridline-color: {COLORS["border"]};
            alternate-background-color: {COLORS["bg_elevated"]};
            selection-background-color: {COLORS["accent"]};
            selection-color: {COLORS["bg_main"]};
        }}
        QTableWidget::item {{
            padding: 6px 8px;
        }}
        QTableWidget::item:selected {{
            background-color: {COLORS["accent"]};
            color: {COLORS["bg_main"]};
        }}
        QHeaderView::section {{
            background-color: {COLORS["bg_elevated"]};
            color: {COLORS["text_main"]};
            padding: 8px;
            border: none;
            border-right: 1px solid {COLORS["border"]};
            border-bottom: 1px solid {COLORS["border"]};
            font-weight: bold;
        }}
        QHeaderView::section:first {{
            border-left: 1px solid {COLORS["border"]};
        }}
        QComboBox {{
            background-color: {COLORS["bg_elevated"]};
            color: {COLORS["text_main"]};
            border: 1px solid {COLORS["border"]};
            border-radius: 8px;
            padding: 6px 12px;
            min-width: 120px;
        }}
        QComboBox::drop-down {{
            border: none;
            padding-right: 8px;
        }}
        QComboBox QAbstractItemView {{
            background-color: {COLORS["bg_surface"]};
            color: {COLORS["text_main"]};
            selection-background-color: {COLORS["accent"]};
            border: 1px solid {COLORS["border"]};
        }}
        QLineEdit {{
            background-color: {COLORS["bg_elevated"]};
            color: {COLORS["text_main"]};
            border: 1px solid {COLORS["border"]};
            border-radius: 8px;
            padding: 8px 12px;
        }}
        QLineEdit:focus {{
            border: 1px solid {COLORS["accent"]};
        }}
        QScrollArea {{
            border: none;
            background-color: transparent;
        }}
        QScrollArea > QWidget > QWidget {{
            background-color: transparent;
        }}
        QSplitter::handle {{
            background-color: {COLORS["border"]};
        }}
        QProgressBar {{
            border: 1px solid {COLORS["border"]};
            border-radius: 6px;
            text-align: center;
            background-color: {COLORS["bg_elevated"]};
        }}
        QProgressBar::chunk {{
            background-color: {COLORS["accent"]};
            border-radius: 5px;
        }}
        QLabel {{
            color: {COLORS["text_main"]};
        }}
        QToolTip {{
            background-color: {COLORS["bg_elevated"]};
            color: {COLORS["text_main"]};
            border: 1px solid {COLORS["border"]};
            border-radius: 6px;
            padding: 4px 8px;
        }}
        QTabWidget::pane {{
            border: 1px solid {COLORS["border"]};
            border-radius: 8px;
            background-color: {COLORS["bg_surface"]};
        }}
        QTabBar::tab {{
            background-color: {COLORS["bg_elevated"]};
            color: {COLORS["text_secondary"]};
            padding: 8px 16px;
            margin-right: 2px;
            border-top-left-radius: 6px;
            border-top-right-radius: 6px;
        }}
        QTabBar::tab:selected {{
            background-color: {COLORS["bg_surface"]};
            color: {COLORS["text_main"]};
        }}
        QListWidget {{
            outline: none;
        }}
        QDialog, QMessageBox {{
            background-color: {COLORS["bg_surface"]};
        }}
        QScrollBar:vertical, QScrollBar:horizontal {{
            background: transparent;
            width: 10px;
            height: 10px;
        }}
        QScrollBar::handle {{
            background: {COLORS["border"]};
            border-radius: 5px;
            min-height: 24px;
            min-width: 24px;
        }}
        QScrollBar::handle:hover {{
            background: {COLORS["text_secondary"]};
        }}
        QScrollBar::add-line, QScrollBar::sub-line,
        QScrollBar::add-page, QScrollBar::sub-page {{
            background: none;
            width: 0;
            height: 0;
        }}
        QStatusBar {{
            background-color: {COLORS["bg_sidebar"]};
            color: {COLORS["text_secondary"]};
            border-top: 1px solid {COLORS["border"]};
        }}
    """)


# ── Font helpers ─────────────────────────────────────────────────────────────


def font_light(size: int = 13) -> QFont:
    return QFont("Segoe UI", size, QFont.Weight.Light)


def font_regular(size: int = 13) -> QFont:
    return QFont("Segoe UI", size, QFont.Weight.Normal)


def font_bold(size: int = 13) -> QFont:
    return QFont("Segoe UI", size, QFont.Weight.Bold)


def rgba(color: str, alpha: int) -> str:
    """'#RRGGBB' + alpha 0-255 -> 'rgba(...)'. Qt reads 8-digit hex as #AARRGGBB, so never append alpha."""
    r, g, b = (int(color[i:i + 2], 16) for i in (1, 3, 5))
    return f"rgba({r}, {g}, {b}, {alpha})"


# ── Severity badge ───────────────────────────────────────────────────────────


class SeverityBadge(QLabel):
    """A colored badge showing severity."""

    # (fill, text) — solid pills: critical dark red, error red, warning yellow, info green
    _color_map = {
        "Critical": (COLORS["sev_critical"], "#FFFFFF"),
        "Error": (COLORS["sev_error"], "#FFFFFF"),
        "Warning": (COLORS["sev_warning"], "#1E1E1E"),
        "Info": (COLORS["sev_info"], "#FFFFFF"),
    }

    def __init__(self, severity: str, parent=None) -> None:
        super().__init__(severity, parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._update()

    def set_severity(self, severity: str) -> None:
        self.setText(severity)
        self._update()

    def _update(self) -> None:
        fill, text = self._color_map.get(self.text(), (COLORS["accent"], "#FFFFFF"))
        self.setStyleSheet(f"""
            QLabel {{
                background-color: {fill};
                color: {text};
                border: none;
                border-radius: 9px;  /* Qt drops rounding if radius > half the height */
                padding: 4px 12px;
                font-size: 11px;
                font-weight: bold;
            }}
        """)


# ── Category badge ───────────────────────────────────────────────────────────


class CategoryBadge(QLabel):
    """A badge showing the incident category."""

    def __init__(self, category: str, parent=None) -> None:
        super().__init__(category, parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._update()

    def set_category(self, category: str) -> None:
        self.setText(category)
        self._update()

    def _update(self) -> None:
        self.setStyleSheet(f"""
            QLabel {{
                background-color: {COLORS["bg_elevated"]};
                color: {COLORS["text_secondary"]};
                border: 1px solid {COLORS["border"]};
                border-radius: 12px;
                padding: 4px 12px;
                font-size: 11px;
            }}
        """)


# ── Summary card ─────────────────────────────────────────────────────────────


class SummaryCard(QFrame):
    """A dashboard summary card."""

    def __init__(
        self,
        title: str,
        value: int = 0,
        color: str = COLORS["accent"],
        parent=None,
    ) -> None:
        super().__init__(parent)

        self.setFixedHeight(120)
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setFrameShadow(QFrame.Shadow.Raised)

        # Id selector: a plain "QFrame {...}" rule would also hit the child QLabels.
        self.setObjectName("summaryCard")
        self.setStyleSheet(f"""
            #summaryCard {{
                background-color: {COLORS["bg_surface"]};
                border: 1px solid {COLORS["border"]};
                border-radius: 12px;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 8)
        layout.setSpacing(4)

        self._value_label = QLabel(str(value), self)
        self._value_label.setFont(font_bold(32))
        self._value_label.setStyleSheet(f"color: {color};")
        self._value_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self._title_label = QLabel(title, self)
        self._title_label.setFont(font_regular(12))
        self._title_label.setStyleSheet(f"color: {COLORS['text_secondary']};")
        self._title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        layout.addWidget(self._value_label)
        layout.addWidget(self._title_label)

    def setValue(self, value: int) -> None:
        if self._value_label and self._value_label.parent() is not None:
            self._value_label.setText(str(value))


# ── Monospace text panel ─────────────────────────────────────────────────────


class MonoPanel(QFrame):
    """A read-only monospace text display."""

    def __init__(self, text: str = "", parent=None) -> None:
        super().__init__(parent)
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setObjectName("monoPanel")
        self.setStyleSheet(f"""
            #monoPanel {{
                background-color: {COLORS["bg_main"]};
                border: 1px solid {COLORS["border"]};
                border-radius: 8px;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)

        from PySide6.QtWidgets import QTextEdit
        self._editor = QTextEdit()
        self._editor.setReadOnly(True)
        self._editor.setPlainText(text)
        self._editor.setFont(QFont("JetBrains Mono", 11, QFont.Weight.Normal))
        self._editor.setStyleSheet(f"""
            QTextEdit {{
                background-color: {COLORS["bg_main"]};
                color: {COLORS["text_secondary"]};
                border: none;
                padding: 4px;
            }}
        """)
        layout.addWidget(self._editor)

    def set_text(self, text: str) -> None:
        self._editor.setPlainText(text)
