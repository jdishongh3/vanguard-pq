"""Dark Cybersecurity SOC Mission-Control QSS Theme for Vanguard-PQ (PyQt6)."""

DARK_SOC_QSS = """
QMainWindow, QWidget {
    background-color: #070b14;
    color: #e2e8f0;
    font-family: "Inter", "DejaVu Sans", "Liberation Sans", sans-serif;
    font-size: 13px;
}

QFrame#Sidebar {
    background-color: #0b1120;
    border-right: 1px solid #1e293b;
}

QLabel#BrandTitle {
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 18px;
    font-weight: 800;
    color: #f8fafc;
    letter-spacing: 1px;
}

QLabel#BrandSub {
    font-size: 11px;
    color: #64748b;
}

QLabel#NativeBadge {
    background-color: rgba(16, 185, 129, 0.14);
    border: 1px solid rgba(16, 185, 129, 0.48);
    border-radius: 6px;
    color: #34d399;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 10px;
    font-weight: 700;
    padding: 5px 8px;
}

QPushButton.navBtn {
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 8px;
    color: #94a3b8;
    text-align: left;
    padding: 10px 12px;
    font-size: 13px;
    font-weight: 600;
}

QPushButton.navBtn:hover {
    background-color: #111c33;
    color: #f1f5f9;
}

QPushButton.navBtn[active="true"] {
    background-color: #162442;
    border: 1px solid #38bdf8;
    color: #ffffff;
}

QPushButton.primaryBtn {
    background-color: #2563eb;
    border: 1px solid #3b82f6;
    border-radius: 7px;
    color: #ffffff;
    font-weight: 700;
    padding: 8px 14px;
}

QPushButton.primaryBtn:hover {
    background-color: #1d4ed8;
}

QPushButton.successBtn {
    background-color: #059669;
    border: 1px solid #10b981;
    border-radius: 7px;
    color: #ffffff;
    font-weight: 700;
    padding: 8px 14px;
}

QPushButton.successBtn:hover {
    background-color: #047857;
}

QPushButton.dangerBtn {
    background-color: rgba(244, 63, 94, 0.18);
    border: 1px solid #f43f5e;
    border-radius: 7px;
    color: #fecdd3;
    font-weight: 700;
    padding: 8px 14px;
}

QPushButton.dangerBtn:hover {
    background-color: rgba(244, 63, 94, 0.32);
}

QPushButton.ghostBtn {
    background-color: #11192c;
    border: 1px solid #263554;
    border-radius: 7px;
    color: #cbd5e1;
    font-weight: 600;
    padding: 7px 12px;
}

QPushButton.ghostBtn:hover {
    border-color: #38bdf8;
    color: #ffffff;
}

QFrame.card {
    background-color: #0d1424;
    border: 1px solid #1e2d4a;
    border-radius: 12px;
}

QFrame.kpiCard {
    background-color: #0d1424;
    border: 1px solid #1e2d4a;
    border-left: 3px solid #38bdf8;
    border-radius: 10px;
}

QLabel.sectionTitle {
    font-size: 16px;
    font-weight: 700;
    color: #f8fafc;
}

QLabel.cardHeader {
    font-size: 13px;
    font-weight: 700;
    color: #cbd5e1;
    text-transform: uppercase;
    letter-spacing: 0.6px;
}

QLabel.muted {
    color: #94a3b8;
    font-size: 12px;
}

QTableWidget {
    background-color: #090f1d;
    alternate-background-color: #0e1628;
    border: 1px solid #1e2d4a;
    border-radius: 8px;
    gridline-color: #17233b;
    color: #e2e8f0;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11px;
    selection-background-color: rgba(56, 189, 248, 0.22);
}

QHeaderView::section {
    background-color: #111b30;
    color: #94a3b8;
    border: none;
    border-bottom: 1px solid #1e2d4a;
    padding: 6px 8px;
    font-weight: 700;
    font-size: 11px;
}

QTextEdit, QPlainTextEdit, QLineEdit, QSpinBox, QComboBox {
    background-color: #080d19;
    border: 1px solid #243454;
    border-radius: 7px;
    color: #e2e8f0;
    padding: 6px 8px;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11px;
}

QCheckBox {
    color: #cbd5e1;
    spacing: 6px;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11px;
}

QCheckBox::indicator {
    width: 15px;
    height: 15px;
    border-radius: 4px;
    border: 1px solid #3b527a;
    background-color: #0b1220;
}

QCheckBox::indicator:checked {
    background-color: #10b981;
    border-color: #34d399;
}

QStatusBar {
    background-color: #090e1a;
    border-top: 1px solid #1e293b;
    color: #94a3b8;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11px;
}

QScrollBar:vertical {
    background: #090f1d;
    width: 10px;
    border-radius: 5px;
}

QScrollBar::handle:vertical {
    background: #243454;
    border-radius: 5px;
    min-height: 24px;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
"""
