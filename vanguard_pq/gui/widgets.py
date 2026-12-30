"""Custom HiDPI QPainter Data Visualizations for Vanguard-PQ (Zero External Plotting Deps)."""

from __future__ import annotations

from typing import Any

from PyQt6.QtCore import QRectF, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QMouseEvent, QPainter, QPen
from PyQt6.QtWidgets import QFrame, QLabel, QSizePolicy, QVBoxLayout, QWidget


class KpiCard(QFrame):
    """Executive KPI metric tile with crisp monospace readout and colored accent bar."""

    def __init__(self, title: str, value: str = "—", subtitle: str = "", accent: str = "#38bdf8") -> None:
        super().__init__()
        self.setProperty("class", "kpiCard")
        self.setStyleSheet(
            f"QFrame {{ background-color: #0d1424; border: 1px solid #1e2d4a; "
            f"border-left: 3px solid {accent}; border-radius: 10px; }}"
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 11, 14, 11)
        layout.setSpacing(3)

        self._title = QLabel(title.upper())
        self._title.setStyleSheet("color: #94a3b8; font-size: 10px; font-weight: 700; letter-spacing: 0.8px; border: none;")

        self._val = QLabel(value)
        self._val.setStyleSheet(
            f"color: {accent}; font-family: 'JetBrains Mono','DejaVu Sans Mono',monospace; "
            "font-size: 20px; font-weight: 800; border: none;"
        )

        self._sub = QLabel(subtitle)
        self._sub.setStyleSheet("color: #64748b; font-size: 11px; border: none;")
        self._sub.setWordWrap(True)

        layout.addWidget(self._title)
        layout.addWidget(self._val)
        layout.addWidget(self._sub)

    def set_value(self, value: str, subtitle: str | None = None) -> None:
        self._val.setText(value)
        if subtitle is not None:
            self._sub.setText(subtitle)


class ReadinessGaugeWidget(QWidget):
    """Custom QPainter circular arc telemetry gauge (0..100)."""

    def __init__(self, label: str, accent: str = "#38bdf8", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._label = label
        self._score = 0.0
        self._subtitle = ""
        self._accent = QColor(accent)
        self.setMinimumSize(156, 152)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_score(self, score: float, subtitle: str = "") -> None:
        self._score = max(0.0, min(100.0, float(score)))
        self._subtitle = subtitle
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        p.setPen(QPen(QColor("#1e2d4a"), 1))
        p.setBrush(QColor("#0d1424"))
        p.drawRoundedRect(QRectF(1, 1, w - 2, h - 2), 12, 12)

        size = min(w - 36, h - 54)
        cx = w / 2.0
        cy = 16.0 + size / 2.0
        rect = QRectF(cx - size / 2.0, cy - size / 2.0, size, size)

        # Background track (240 deg sweep)
        p.setPen(QPen(QColor("#1c2944"), 9, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawArc(rect, 210 * 16, -240 * 16)

        # Active score arc
        color = self._accent
        if self._score < 50:
            color = QColor("#f43f5e")
        elif self._score < 80:
            color = QColor("#f59e0b")
        p.setPen(QPen(color, 9, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        span = int(round(-240.0 * (self._score / 100.0) * 16.0))
        p.drawArc(rect, 210 * 16, span)

        # Score number
        p.setPen(QColor("#f8fafc"))
        p.setFont(QFont("DejaVu Sans Mono", 17, QFont.Weight.Bold))
        p.drawText(QRectF(0, cy - 16, w, 28), Qt.AlignmentFlag.AlignCenter, f"{self._score:.0f}%")

        # Label & subtitle
        p.setPen(QColor("#cbd5e1"))
        p.setFont(QFont("DejaVu Sans", 9, QFont.Weight.Bold))
        p.drawText(QRectF(6, h - 38, w - 12, 18), Qt.AlignmentFlag.AlignCenter, self._label)

        p.setPen(QColor("#64748b"))
        p.setFont(QFont("DejaVu Sans Mono", 8))
        p.drawText(QRectF(6, h - 21, w - 12, 16), Qt.AlignmentFlag.AlignCenter, self._subtitle)


class ThreatHeatmapWidget(QWidget):
    """Interactive 18-Cell MITRE ATT&CK x MITRE ATLAS x NIST PQC-HNDL Detection Heatmap."""

    ruleSelected = pyqtSignal(dict)

    PILLAR_META = (
        ("ATTACK", "MITRE ATT&CK • Linux / Host", "#38bdf8"),
        ("ATLAS", "MITRE ATLAS • Agentic AI", "#a78bfa"),
        ("PQC_HNDL", "NIST PQC • HNDL Crypto", "#10b981"),
    )

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._rules: list[dict[str, Any]] = []
        self._hit_rects: list[tuple[QRectF, dict[str, Any]]] = []
        self._selected_id: str | None = None
        self.setMinimumHeight(310)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def set_rules(self, rules: list[dict[str, Any]]) -> None:
        self._rules = list(rules)
        if not self._selected_id and self._rules:
            self._selected_id = self._rules[0]["id"]
        self.update()

    def mousePressEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        pos = event.position()
        for rect, rule in self._hit_rects:
            if rect.contains(pos):
                self._selected_id = rule["id"]
                self.ruleSelected.emit(rule)
                self.update()
                return

    def paintEvent(self, event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        self._hit_rects.clear()

        w, h = self.width(), self.height()
        p.setPen(QPen(QColor("#1e2d4a"), 1))
        p.setBrush(QColor("#0d1424"))
        p.drawRoundedRect(QRectF(1, 1, w - 2, h - 2), 12, 12)

        pad_x = 16.0
        pad_top = 42.0
        gap_col = 14.0
        col_w = max(40.0, (w - 2 * pad_x - 2 * gap_col) / 3.0)

        # Title bar + legend
        p.setPen(QColor("#f8fafc"))
        p.setFont(QFont("DejaVu Sans", 10, QFont.Weight.Bold))
        p.drawText(QRectF(pad_x, 10, 580, 22), Qt.AlignmentFlag.AlignVCenter, "LIVE 3-PILLAR DETECTION COVERAGE MATRIX (CLICK ANY CELL)")

        # Legend pills on top-right
        legend = [("#10b981", "VERIFIED HIT"), ("#38bdf8", "ARMED / IDLE"), ("#f43f5e", "BLIND SPOT")]
        lx = w - pad_x
        p.setFont(QFont("DejaVu Sans Mono", 8, QFont.Weight.Bold))
        for col_hex, txt in reversed(legend):
            tw = 96.0
            lx -= tw + 8.0
            p.setPen(QPen(QColor(col_hex), 1))
            p.setBrush(QColor(col_hex).darker(420))
            p.drawRoundedRect(QRectF(lx, 11, tw, 19), 5, 5)
            p.setPen(QColor(col_hex))
            p.drawText(QRectF(lx, 11, tw, 19), Qt.AlignmentFlag.AlignCenter, txt)

        for col_idx, (pillar_key, pillar_title, pillar_hex) in enumerate(self.PILLAR_META):
            cx = pad_x + col_idx * (col_w + gap_col)
            # Column header banner
            p.setPen(QPen(QColor(pillar_hex), 1))
            p.setBrush(QColor("#111b30"))
            p.drawRoundedRect(QRectF(cx, pad_top, col_w, 26), 6, 6)
            p.setPen(QColor(pillar_hex))
            p.setFont(QFont("DejaVu Sans", 9, QFont.Weight.Bold))
            p.drawText(QRectF(cx + 8, pad_top, col_w - 16, 26), Qt.AlignmentFlag.AlignCenter, pillar_title)

            col_rules = [r for r in self._rules if r.get("pillar") == pillar_key]
            grid_top = pad_top + 34.0
            avail_h = max(160.0, h - grid_top - 14.0)
            rows = 3
            cols_sub = 2
            gap_cell = 8.0
            cell_w = max(20.0, (col_w - gap_cell) / cols_sub)
            cell_h = max(20.0, (avail_h - (rows - 1) * gap_cell) / rows)

            for i, rule in enumerate(col_rules[:6]):
                r_idx = i // cols_sub
                c_idx = i % cols_sub
                rx = cx + c_idx * (cell_w + gap_cell)
                ry = grid_top + r_idx * (cell_h + gap_cell)
                rect = QRectF(rx, ry, cell_w, cell_h)
                self._hit_rects.append((rect, rule))

                enabled = rule.get("enabled", True)
                hits = rule.get("hits", 0)
                if not enabled:
                    border = QColor("#f43f5e")
                    fill = QColor(244, 63, 94, 34)
                    badge_txt = "BLIND SPOT"
                    badge_col = QColor("#fda4af")
                elif hits > 0:
                    border = QColor("#10b981")
                    fill = QColor(16, 185, 129, 34)
                    badge_txt = f"HIT ({hits})"
                    badge_col = QColor("#34d399")
                else:
                    border = QColor("#38bdf8")
                    fill = QColor(56, 189, 248, 22)
                    badge_txt = "ARMED"
                    badge_col = QColor("#7dd3fc")

                pen_w = 2.4 if rule["id"] == self._selected_id else 1.1
                p.setPen(QPen(border, pen_w))
                p.setBrush(fill)
                p.drawRoundedRect(rect, 8, 8)

                # Top row: Rule ID & status badge
                p.setPen(QColor("#f8fafc"))
                p.setFont(QFont("DejaVu Sans Mono", 9, QFont.Weight.Bold))
                p.drawText(QRectF(rx + 8, ry + 6, cell_w - 16, 16), Qt.AlignmentFlag.AlignLeft, f"{rule['id']} • {rule['technique']}")

                p.setPen(badge_col)
                p.setFont(QFont("DejaVu Sans Mono", 8, QFont.Weight.Bold))
                p.drawText(QRectF(rx + 8, ry + cell_h - 20, cell_w - 16, 15), Qt.AlignmentFlag.AlignLeft, badge_txt)

                # Severity tag bottom-right
                p.setPen(QColor("#94a3b8"))
                p.setFont(QFont("DejaVu Sans Mono", 7))
                p.drawText(QRectF(rx + 8, ry + cell_h - 20, cell_w - 16, 15), Qt.AlignmentFlag.AlignRight, rule["severity"])

                # Middle truncated title
                p.setPen(QColor("#cbd5e1"))
                p.setFont(QFont("DejaVu Sans", 8))
                title = rule["title"]
                if len(title) > 34:
                    title = title[:32] + ".."
                p.drawText(
                    QRectF(rx + 8, ry + 23, cell_w - 16, max(16.0, cell_h - 44)),
                    Qt.AlignmentFlag.AlignLeft | Qt.TextFlag.TextWordWrap,
                    title,
                )


class CbomBarChartWidget(QWidget):
    """Custom QPainter horizontal bar chart for local Linux X.509 CBOM algorithm distribution."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._counts: list[tuple[str, int]] = []
        self.setMinimumHeight(148)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_breakdown(self, breakdown: dict[str, int]) -> None:
        self._counts = sorted(breakdown.items(), key=lambda kv: kv[1], reverse=True)[:6]
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()

        p.setPen(QPen(QColor("#1e2d4a"), 1))
        p.setBrush(QColor("#090f1d"))
        p.drawRoundedRect(QRectF(1, 1, w - 2, h - 2), 9, 9)

        p.setPen(QColor("#cbd5e1"))
        p.setFont(QFont("DejaVu Sans", 9, QFont.Weight.Bold))
        p.drawText(QRectF(12, 8, w - 24, 18), Qt.AlignmentFlag.AlignLeft, "LOCAL X.509 CBOM ALGORITHM EXPOSURE (QUANTUM-VULNERABLE VS PQ-SAFE)")

        if not self._counts:
            p.setPen(QColor("#64748b"))
            p.drawText(QRectF(12, 34, w - 24, h - 40), Qt.AlignmentFlag.AlignCenter, "No certificates scanned yet.")
            return

        max_v = max(v for _, v in self._counts) or 1
        y = 34.0
        row_h = min(22.0, (h - 44.0) / max(len(self._counts), 1))
        label_w = 150.0
        bar_max_w = max(80.0, w - label_w - 86.0)

        for algo, cnt in self._counts:
            is_pq = any(k in algo.upper() for k in ("ML-DSA", "SLH-DSA", "MLDSA", "SLHDSA"))
            bar_col = QColor("#10b981") if is_pq else (QColor("#f43f5e") if "2048" in algo or "DSA" in algo else QColor("#f59e0b"))

            p.setPen(QColor("#cbd5e1"))
            p.setFont(QFont("DejaVu Sans Mono", 9))
            p.drawText(QRectF(12, y, label_w - 8, row_h), Qt.AlignmentFlag.AlignVCenter, algo)

            bw = max(6.0, bar_max_w * (cnt / max_v))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(bar_col)
            p.drawRoundedRect(QRectF(label_w, y + 3, bw, row_h - 6), 4, 4)

            p.setPen(QColor("#e2e8f0"))
            p.drawText(QRectF(label_w + bw + 8, y, 64, row_h), Qt.AlignmentFlag.AlignVCenter, f"{cnt} certs")
            y += row_h
