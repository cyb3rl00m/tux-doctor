from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import QDialog, QLabel, QPushButton, QVBoxLayout

from .. import ICON_PATH, PROJECT_URL, __author__, __version__
from .styles import COLORS, font_bold, font_light, font_regular


class AboutDialog(QDialog):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("About TuxDoctor")
        self.setFixedWidth(380)
        self.setStyleSheet(f"QDialog {{ background-color: {COLORS['bg_surface']}; }}")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 20)
        layout.setSpacing(6)

        logo = QLabel()
        logo.setPixmap(QPixmap(str(ICON_PATH)).scaled(
            112, 112, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(logo)

        def add(text: str, font, color: str = COLORS["text_main"], rich: bool = False) -> QLabel:
            label = QLabel(text)
            label.setFont(font)
            label.setStyleSheet(f"color: {color};")
            label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            label.setWordWrap(True)
            if rich:
                label.setTextFormat(Qt.TextFormat.RichText)
                label.setOpenExternalLinks(True)
            layout.addWidget(label)
            return label

        add("TuxDoctor", font_bold(20), COLORS["accent"])
        add(f"Version {__version__}", font_regular(12), COLORS["text_secondary"])
        layout.addSpacing(8)
        add("Finds crashes, freezes and errors on your Linux system and explains them in plain words.",
            font_light(11))
        layout.addSpacing(8)
        add(f"Developer: <b>{__author__}</b>", font_regular(11), rich=True)
        add(f'<a style="color:{COLORS["accent"]};" href="{PROJECT_URL}">{PROJECT_URL.removeprefix("https://")}</a>',
            font_regular(11), rich=True)
        add("License: MIT  ·  Read-only: never changes your system", font_light(10), COLORS["text_secondary"])
        layout.addSpacing(12)

        close = QPushButton("Close")
        close.clicked.connect(self.accept)
        layout.addWidget(close)
