"""Vanguard-PQ: 6-Workspace Native Linux PyQt6 Post-Quantum Purple-Team Desktop Workstation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QStatusBar,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vanguard_pq import __version__
from vanguard_pq.exercises import (
    CAMPAIGNS,
    RULE_REMEDIATION,
    run_5_perturbation_robustness_qa,
    run_exercise_suite,
)
from vanguard_pq.exporters import (
    atomic_write_bytes,
    atomic_write_text,
    export_attack_navigator_layer,
    export_cyclonedx_cbom,
    export_executive_markdown,
    export_sarif_2_1_0,
)
from vanguard_pq.ffi import PQIdentity, VanguardNativeEngine
from vanguard_pq.gui.theme import DARK_SOC_QSS
from vanguard_pq.gui.widgets import (
    CbomBarChartWidget,
    KpiCard,
    ReadinessGaugeWidget,
    ThreatHeatmapWidget,
)
from vanguard_pq.linux_auditor import evaluate_mosca_theorem, run_full_linux_posture_audit


def _item(text: str, color: str | None = None, align: Qt.AlignmentFlag = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter) -> QTableWidgetItem:
    it = QTableWidgetItem(text)
    it.setTextAlignment(align)
    it.setFlags(it.flags() & ~Qt.ItemFlag.ItemIsEditable)
    if color:
        it.setForeground(QColor(color))
    return it


class VanguardMainWindow(QMainWindow):
    """Primary 6-Workspace Linux Desktop Command Window for Vanguard-PQ."""

    def __init__(self, engine: VanguardNativeEngine | None = None) -> None:
        super().__init__()
        self.setWindowTitle(f"Vanguard-PQ v{__version__} — Post-Quantum Purple-Team Linux Workstation")
        self.resize(1440, 900)
        self.setStyleSheet(DARK_SOC_QSS)

        self.engine = engine or VanguardNativeEngine()
        self.identity: PQIdentity = self.engine.generate_identity()
        self.enabled_mask: int = 0x3FFFF
        self.last_corr: dict[str, Any] = {}
        self.last_qa: dict[str, Any] = {}
        self.last_audit: dict[str, Any] = {}
        self.last_interop: dict[str, Any] = {}
        self.last_bench: dict[str, Any] = {}
        self.sealed_bundle: bytes = b""
        self._tamper_step: int = 0
        self.rule_checkboxes: dict[int, QCheckBox] = {}
        self.nav_buttons: list[QPushButton] = []

        self._build_ui()
        self._bind_shortcuts()
        self._initial_populate()

    # =========================================================================
    # Shell Layout (Left Rail + 6 Stacked Workspaces + Live Status Bar)
    # =========================================================================

    def _build_ui(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Left Navigation Rail
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(268)
        sb = QVBoxLayout(sidebar)
        sb.setContentsMargins(14, 18, 14, 14)
        sb.setSpacing(8)

        title = QLabel("VANGUARD-PQ")
        title.setObjectName("BrandTitle")
        sub = QLabel(f"v{__version__} • Linux Purple-Team Suite")
        sub.setObjectName("BrandSub")
        badge = QLabel("RUST FFI ONLINE • 0 CRATES\nFIPS 203 ML-KEM + FIPS 205 SLH")
        badge.setObjectName("NativeBadge")

        sb.addWidget(title)
        sb.addWidget(sub)
        sb.addSpacing(4)
        sb.addWidget(badge)
        sb.addSpacing(12)

        nav_specs = [
            ("1. Command && Heatmap", "Ctrl+1"),
            ("2. Purple Exercises && QA", "Ctrl+2"),
            ("3. Linux PQC && CBOM", "Ctrl+3"),
            ("4. PQ Evidence Vault", "Ctrl+4"),
            ("5. OpenSSL PQC Interop", "Ctrl+5"),
            ("6. CBOM / SARIF Export", "Ctrl+6"),
        ]
        for idx, (label, sc) in enumerate(nav_specs):
            btn = QPushButton(label)
            btn.setToolTip(f"Switch to {label.replace('&&', '&')} ({sc})")
            btn.setProperty("class", "navBtn")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _=False, i=idx: self.switch_workspace(i))
            self.nav_buttons.append(btn)
            sb.addWidget(btn)

        sb.addStretch(1)

        quick_hdr = QLabel("QUICK OPERATIONS")
        quick_hdr.setStyleSheet("color:#64748b;font-size:10px;font-weight:700;letter-spacing:0.8px;")
        sb.addWidget(quick_hdr)

        btn_run_all = QPushButton("Run All 8 Exercises")
        btn_run_all.setProperty("class", "primaryBtn")
        btn_run_all.clicked.connect(self.action_run_all_exercises)
        sb.addWidget(btn_run_all)

        btn_seal = QPushButton("Seal VPQ1 Vault")
        btn_seal.setProperty("class", "successBtn")
        btn_seal.clicked.connect(self.action_quick_seal)
        sb.addWidget(btn_seal)

        btn_rescan = QPushButton("Refresh Linux PQC Audit")
        btn_rescan.setProperty("class", "ghostBtn")
        btn_rescan.clicked.connect(self.action_run_linux_audit)
        sb.addWidget(btn_rescan)

        sb.addSpacing(8)
        foot = QLabel("@jdishongh3 • Layer 18\nPure Rust + PyQt6 Linux")
        foot.setStyleSheet("color:#475569;font-size:10px;font-family:'DejaVu Sans Mono',monospace;")
        sb.addWidget(foot)

        outer.addWidget(sidebar)

        # Right Stacked Workspace Container
        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_ws_dashboard())
        self.stack.addWidget(self._build_ws_exercises())
        self.stack.addWidget(self._build_ws_linux_audit())
        self.stack.addWidget(self._build_ws_vault())
        self.stack.addWidget(self._build_ws_interop_lab())
        self.stack.addWidget(self._build_ws_exporter())
        outer.addWidget(self.stack, 1)

        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.switch_workspace(0)

    def _bind_shortcuts(self) -> None:
        for i in range(6):
            QShortcut(QKeySequence(f"Ctrl+{i + 1}"), self).activated.connect(lambda idx=i: self.switch_workspace(idx))
        QShortcut(QKeySequence("Ctrl+R"), self).activated.connect(self.action_run_all_exercises)
        QShortcut(QKeySequence("Ctrl+S"), self).activated.connect(self.action_quick_seal)

    def switch_workspace(self, idx: int) -> None:
        self.stack.setCurrentIndex(idx)
        for i, btn in enumerate(self.nav_buttons):
            btn.setProperty("active", "true" if i == idx else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        if idx == 5:
            self.action_refresh_export_preview()

    # =========================================================================
    # Workspace 1: Command Center & Live 18-Cell Heatmap
    # =========================================================================

    def _build_ws_dashboard(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(20, 18, 20, 16)
        v.setSpacing(14)

        hdr_row = QHBoxLayout()
        hdr = QLabel("Post-Quantum Purple-Team Command Center")
        hdr.setProperty("class", "sectionTitle")
        hdr_row.addWidget(hdr)
        hdr_row.addStretch(1)
        self.lbl_host_chip = QLabel("Host: —")
        self.lbl_host_chip.setStyleSheet(
            "background:#111b30;border:1px solid #243454;border-radius:6px;padding:4px 10px;"
            "font-family:'DejaVu Sans Mono',monospace;font-size:11px;color:#7dd3fc;"
        )
        hdr_row.addWidget(self.lbl_host_chip)
        v.addLayout(hdr_row)

        # Gauges + KPI Cards
        top_grid = QHBoxLayout()
        top_grid.setSpacing(12)

        self.gauge_pq = ReadinessGaugeWidget("PQ Readiness", "#38bdf8")
        self.gauge_cov = ReadinessGaugeWidget("Detection Recall", "#10b981")
        self.gauge_kern = ReadinessGaugeWidget("Kernel Hardening", "#a78bfa")
        top_grid.addWidget(self.gauge_pq)
        top_grid.addWidget(self.gauge_cov)
        top_grid.addWidget(self.gauge_kern)

        kpi_grid = QGridLayout()
        kpi_grid.setSpacing(10)
        self.kpi_wilson = KpiCard("Wilson 95% CI", "—", "Exact binomial coverage bound", "#10b981")
        self.kpi_eps = KpiCard("Rust Correlator", "—", "18-rule native throughput", "#38bdf8")
        self.kpi_cbom = KpiCard("Local X.509 CBOM", "—", "Quantum-vulnerable certs", "#f59e0b")
        self.kpi_interop = KpiCard("OpenSSL Bilateral PQC", "—", "FIPS 203 + FIPS 205 live check", "#a78bfa")
        kpi_grid.addWidget(self.kpi_wilson, 0, 0)
        kpi_grid.addWidget(self.kpi_eps, 0, 1)
        kpi_grid.addWidget(self.kpi_cbom, 1, 0)
        kpi_grid.addWidget(self.kpi_interop, 1, 1)
        top_grid.addLayout(kpi_grid, 2)
        v.addLayout(top_grid)

        # Interactive 18-Cell Heatmap
        self.heatmap = ThreatHeatmapWidget()
        self.heatmap.ruleSelected.connect(self._on_heatmap_rule_selected)
        v.addWidget(self.heatmap, 1)

        # Bottom Rule Drill-Down Inspector
        insp = QFrame()
        insp.setProperty("class", "card")
        il = QVBoxLayout(insp)
        il.setContentsMargins(14, 10, 14, 10)
        il.setSpacing(4)
        self.lbl_rule_title = QLabel("Select any cell in the ATT&CK x ATLAS x PQC-HNDL matrix to inspect telemetry & remediation.")
        self.lbl_rule_title.setStyleSheet("color:#f8fafc;font-weight:700;font-size:13px;")
        self.lbl_rule_remed = QLabel("")
        self.lbl_rule_remed.setStyleSheet("color:#94a3b8;font-family:'DejaVu Sans Mono',monospace;font-size:11px;")
        self.lbl_rule_remed.setWordWrap(True)
        il.addWidget(self.lbl_rule_title)
        il.addWidget(self.lbl_rule_remed)
        v.addWidget(insp)
        return page

    def _on_heatmap_rule_selected(self, rule: dict[str, Any]) -> None:
        state = "ENABLED" if rule.get("enabled", True) else "DISABLED (BLIND SPOT)"
        self.lbl_rule_title.setText(
            f"[{rule['id']} • {rule['technique']}] {rule['title']}  |  Pillar: {rule['pillar']}  |  "
            f"Severity: {rule['severity']}  |  State: {state}  |  Hits: {rule.get('hits', 0)}"
        )
        self.lbl_rule_remed.setText(f"Defensive Remediation: {RULE_REMEDIATION.get(rule['id'], 'N/A')}")

    # =========================================================================
    # Workspace 2: Purple-Team Exercise Simulator & Detection QA Workbench
    # =========================================================================

    def _build_ws_exercises(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(20, 18, 20, 16)
        v.setSpacing(12)

        hdr = QLabel("Purple-Team Synthetic Exercise Simulator & 5-Perturbation Rule QA")
        hdr.setProperty("class", "sectionTitle")
        v.addWidget(hdr)

        bar = QHBoxLayout()
        self.cmb_campaign = QComboBox()
        self.cmb_campaign.addItem("ALL 8 CAMPAIGNS (Full ATT&CK + ATLAS + PQC-HNDL Suite)", None)
        for c in CAMPAIGNS:
            self.cmb_campaign.addItem(f"{c.id} [{c.pillar}] — {c.title}", c.id)
        bar.addWidget(self.cmb_campaign, 1)

        btn_run = QPushButton("Run Exercise in Native Rust")
        btn_run.setProperty("class", "primaryBtn")
        btn_run.clicked.connect(self.action_run_selected_exercise)
        bar.addWidget(btn_run)

        btn_qa = QPushButton("Run 5-Perturbation Robustness QA")
        btn_qa.setProperty("class", "successBtn")
        btn_qa.clicked.connect(self.action_run_robustness_qa)
        bar.addWidget(btn_qa)

        btn_blind = QPushButton("Simulate PQC Blind Spot")
        btn_blind.setProperty("class", "dangerBtn")
        btn_blind.clicked.connect(self.action_simulate_blind_spot)
        bar.addWidget(btn_blind)

        btn_enable_all = QPushButton("Enable All 18 Rules")
        btn_enable_all.setProperty("class", "ghostBtn")
        btn_enable_all.clicked.connect(self.action_enable_all_rules)
        bar.addWidget(btn_enable_all)
        v.addLayout(bar)

        self.lbl_ex_summary = QLabel("Ready to correlate synthetic telemetry...")
        self.lbl_ex_summary.setStyleSheet(
            "background:#0d1424;border:1px solid #1e2d4a;border-radius:8px;padding:8px 12px;"
            "font-family:'DejaVu Sans Mono',monospace;font-size:12px;color:#34d399;"
        )
        v.addWidget(self.lbl_ex_summary)

        split = QSplitter(Qt.Orientation.Horizontal)

        # Left: 18 Live Rule Toggles
        rule_card = QFrame()
        rule_card.setProperty("class", "card")
        rc_l = QVBoxLayout(rule_card)
        rc_l.setContentsMargins(12, 10, 12, 10)
        rc_hdr = QLabel("LIVE DETECTION RULES (TOGGLE TO TEST BLIND SPOTS)")
        rc_hdr.setProperty("class", "cardHeader")
        rc_l.addWidget(rc_hdr)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll_inner = QWidget()
        self.rule_toggle_layout = QVBoxLayout(scroll_inner)
        self.rule_toggle_layout.setContentsMargins(2, 2, 2, 2)
        self.rule_toggle_layout.setSpacing(6)
        scroll.setWidget(scroll_inner)
        rc_l.addWidget(scroll, 1)
        split.addWidget(rule_card)

        # Right: Correlated Alerts + 5-Perturbation QA Table
        right_split = QSplitter(Qt.Orientation.Vertical)

        self.tbl_alerts = QTableWidget(0, 7)
        self.tbl_alerts.setHorizontalHeaderLabels(["Rule", "Technique", "Pillar", "Severity", "Actor", "Label", "Synthetic Telemetry Event"])
        self.tbl_alerts.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.tbl_alerts.setAlternatingRowColors(True)
        right_split.addWidget(self.tbl_alerts)

        self.tbl_qa = QTableWidget(0, 6)
        self.tbl_qa.setHorizontalHeaderLabels(["Perturbation Stress Scenario", "Events", "TP", "FP", "F1", "QA Grade"])
        self.tbl_qa.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tbl_qa.setAlternatingRowColors(True)
        right_split.addWidget(self.tbl_qa)

        right_split.setSizes([380, 210])
        split.addWidget(right_split)
        split.setSizes([360, 820])
        v.addWidget(split, 1)
        return page

    # =========================================================================
    # Workspace 3: Live Linux Host Quantum-Readiness & CBOM Auditor
    # =========================================================================

    def _build_ws_linux_audit(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(20, 18, 20, 16)
        v.setSpacing(12)

        hdr = QLabel("Live Linux Host Quantum-Readiness, Kernel Hardening & X.509 CBOM Auditor (Read-Only)")
        hdr.setProperty("class", "sectionTitle")
        v.addWidget(hdr)

        # Controls + Mosca Theorem calculator
        ctrl = QHBoxLayout()
        ctrl.addWidget(QLabel("Cert Store:"))
        self.txt_cert_dir = QLineEdit("/etc/ssl/certs")
        ctrl.addWidget(self.txt_cert_dir, 1)
        btn_browse = QPushButton("Browse...")
        btn_browse.setProperty("class", "ghostBtn")
        btn_browse.clicked.connect(self.action_browse_cert_dir)
        ctrl.addWidget(btn_browse)

        btn_scan = QPushButton("Run Live Read-Only Linux Audit")
        btn_scan.setProperty("class", "primaryBtn")
        btn_scan.clicked.connect(self.action_run_linux_audit)
        ctrl.addWidget(btn_scan)
        v.addLayout(ctrl)

        # Mosca's Theorem Interactive Bar (X + Y > Z)
        mosca_card = QFrame()
        mosca_card.setProperty("class", "card")
        ml = QHBoxLayout(mosca_card)
        ml.setContentsMargins(12, 8, 12, 8)
        ml.addWidget(QLabel("Mosca's Theorem (X + Y > Z):"))
        ml.addWidget(QLabel("Secrecy X (yr):"))
        self.spn_x = QSpinBox()
        self.spn_x.setRange(1, 50)
        self.spn_x.setValue(10)
        self.spn_x.valueChanged.connect(self._update_mosca)
        ml.addWidget(self.spn_x)

        ml.addWidget(QLabel("Migration Y (yr):"))
        self.spn_y = QSpinBox()
        self.spn_y.setRange(1, 20)
        self.spn_y.setValue(3)
        self.spn_y.valueChanged.connect(self._update_mosca)
        ml.addWidget(self.spn_y)

        ml.addWidget(QLabel("Quantum Z (yr):"))
        self.spn_z = QSpinBox()
        self.spn_z.setRange(2, 30)
        self.spn_z.setValue(8)
        self.spn_z.valueChanged.connect(self._update_mosca)
        ml.addWidget(self.spn_z)

        self.lbl_mosca = QLabel("—")
        self.lbl_mosca.setStyleSheet("font-family:'DejaVu Sans Mono',monospace;font-weight:700;padding:4px 10px;")
        ml.addWidget(self.lbl_mosca, 1)
        v.addWidget(mosca_card)

        split = QSplitter(Qt.Orientation.Horizontal)

        # Left: OpenSSL/SSH + Kernel Hardening Tables
        left_w = QWidget()
        lw = QVBoxLayout(left_w)
        lw.setContentsMargins(0, 0, 0, 0)
        lw.setSpacing(10)

        self.tbl_crypto_posture = QTableWidget(0, 3)
        self.tbl_crypto_posture.setHorizontalHeaderLabels(["Crypto Subsystem", "PQC Status", "Observed Linux Value"])
        self.tbl_crypto_posture.setColumnWidth(0, 175)
        self.tbl_crypto_posture.setColumnWidth(1, 145)
        self.tbl_crypto_posture.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.tbl_crypto_posture.setAlternatingRowColors(True)
        lw.addWidget(self.tbl_crypto_posture, 1)

        self.tbl_kernel = QTableWidget(0, 4)
        self.tbl_kernel.setHorizontalHeaderLabels(["Linux Kernel Control", "Value", "Hardened Target", "Status"])
        self.tbl_kernel.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tbl_kernel.setColumnWidth(1, 130)
        self.tbl_kernel.setColumnWidth(2, 185)
        self.tbl_kernel.setColumnWidth(3, 72)
        self.tbl_kernel.setAlternatingRowColors(True)
        lw.addWidget(self.tbl_kernel, 1)
        split.addWidget(left_w)

        # Right: CBOM Bar Chart + Certificate Table
        right_w = QWidget()
        rw = QVBoxLayout(right_w)
        rw.setContentsMargins(0, 0, 0, 0)
        rw.setSpacing(10)

        self.cbom_chart = CbomBarChartWidget()
        rw.addWidget(self.cbom_chart)

        self.tbl_cbom = QTableWidget(0, 5)
        self.tbl_cbom.setHorizontalHeaderLabels(["Certificate Subject", "Algorithm", "Expires", "Yrs Left", "PQ Status"])
        self.tbl_cbom.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tbl_cbom.setAlternatingRowColors(True)
        rw.addWidget(self.tbl_cbom, 1)
        split.addWidget(right_w)
        split.setSizes([560, 620])
        v.addWidget(split, 1)
        return page

    # =========================================================================
    # Workspace 4: Post-Quantum Evidence Vault (.vpq)
    # =========================================================================

    def _build_ws_vault(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(20, 18, 20, 16)
        v.setSpacing(12)

        hdr = QLabel("Post-Quantum Cryptographic Evidence Vault (FIPS 203 ML-KEM-768 + FIPS 205 SLH-DSA-SHAKE-128f + ChaCha20-Poly1305)")
        hdr.setProperty("class", "sectionTitle")
        v.addWidget(hdr)

        # Identity banner
        id_card = QFrame()
        id_card.setProperty("class", "card")
        idl = QHBoxLayout(id_card)
        idl.setContentsMargins(14, 10, 14, 10)
        self.lbl_identity = QLabel("PQ Identity: —")
        self.lbl_identity.setStyleSheet("font-family:'DejaVu Sans Mono',monospace;font-size:11px;color:#7dd3fc;")
        idl.addWidget(self.lbl_identity, 1)
        btn_rot = QPushButton("Generate Fresh PQ Identity")
        btn_rot.setProperty("class", "ghostBtn")
        btn_rot.clicked.connect(self.action_rotate_identity)
        idl.addWidget(btn_rot)
        v.addWidget(id_card)

        # Action Controls
        ctrl = QHBoxLayout()
        ctrl.addWidget(QLabel("AAD Binding:"))
        self.txt_aad = QLineEdit("vanguard-pq:exercise:2026-q4")
        ctrl.addWidget(self.txt_aad, 1)

        btn_seal = QPushButton("Seal && Sign VPQ1 Bundle")
        btn_seal.setProperty("class", "primaryBtn")
        btn_seal.clicked.connect(self.action_vault_seal)
        ctrl.addWidget(btn_seal)

        btn_open = QPushButton("Verify && Decrypt VPQ1")
        btn_open.setProperty("class", "successBtn")
        btn_open.clicked.connect(self.action_vault_open)
        ctrl.addWidget(btn_open)

        btn_tamper = QPushButton("Tamper 1 Bit (Attack Test)")
        btn_tamper.setProperty("class", "dangerBtn")
        btn_tamper.clicked.connect(self.action_vault_tamper)
        ctrl.addWidget(btn_tamper)

        btn_save = QPushButton("Save .vpq File")
        btn_save.setProperty("class", "ghostBtn")
        btn_save.clicked.connect(self.action_save_vpq)
        ctrl.addWidget(btn_save)
        v.addLayout(ctrl)

        self.lbl_vault_verdict = QLabel("Click 'Seal & Sign VPQ1 Bundle' to authenticate & encrypt purple-team evidence.")
        self.lbl_vault_verdict.setStyleSheet(
            "background:#0d1424;border:1px solid #1e2d4a;border-radius:8px;padding:10px 14px;"
            "font-family:'DejaVu Sans Mono',monospace;font-size:12px;font-weight:700;color:#cbd5e1;"
        )
        v.addWidget(self.lbl_vault_verdict)

        split = QSplitter(Qt.Orientation.Horizontal)
        left_box = QWidget()
        lb = QVBoxLayout(left_box)
        lb.setContentsMargins(0, 0, 0, 0)
        lb.addWidget(QLabel("PLAINTEXT PURPLE-TEAM EVIDENCE PAYLOAD (INPUT)"))
        self.txt_vault_plain = QPlainTextEdit()
        lb.addWidget(self.txt_vault_plain, 1)
        split.addWidget(left_box)

        right_box = QWidget()
        rb = QVBoxLayout(right_box)
        rb.setContentsMargins(0, 0, 0, 0)
        rb.addWidget(QLabel("SEALED VPQ1 BINARY ENVELOPE HEX INSPECTOR & DECRYPTED OUTPUT"))
        self.txt_vault_hex = QPlainTextEdit()
        self.txt_vault_hex.setReadOnly(True)
        rb.addWidget(self.txt_vault_hex, 1)
        split.addWidget(right_box)
        split.setSizes([560, 620])
        v.addWidget(split, 1)
        return page

    # =========================================================================
    # Workspace 5: Live OpenSSL 3.6.5 Bilateral PQC Interop & Benchmark Lab
    # =========================================================================

    def _build_ws_interop_lab(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(20, 18, 20, 16)
        v.setSpacing(12)

        hdr = QLabel("Live Post-Quantum Cryptography, OpenSSL 3.6.5 Bilateral Interop & Native Rust Benchmarks")
        hdr.setProperty("class", "sectionTitle")
        v.addWidget(hdr)

        bar = QHBoxLayout()
        btn_interop = QPushButton("Run 4-Way Rust <-> OpenSSL Bilateral Interop")
        btn_interop.setProperty("class", "primaryBtn")
        btn_interop.clicked.connect(self.action_run_interop)
        bar.addWidget(btn_interop)

        btn_audit = QPushButton("Run 7-Vector Cryptographic Self-Audit")
        btn_audit.setProperty("class", "successBtn")
        btn_audit.clicked.connect(self.action_run_self_audit)
        bar.addWidget(btn_audit)

        btn_bench = QPushButton("Run Native Rust Benchmarks")
        btn_bench.setProperty("class", "ghostBtn")
        btn_bench.clicked.connect(self.action_run_benchmarks)
        bar.addWidget(btn_bench)
        bar.addStretch(1)
        v.addLayout(bar)

        kpi_row = QHBoxLayout()
        self.kpi_kem_us = KpiCard("ML-KEM-768 KeyGen", "—", "FIPS 203 (EK=1,184 B, CT=1,088 B)", "#38bdf8")
        self.kpi_slh_ms = KpiCard("SLH-DSA-128f Verify", "—", "FIPS 205 (PK=32 B, SIG=17,088 B)", "#a78bfa")
        self.kpi_aead_mbs = KpiCard("ChaCha20-Poly1305", "—", "RFC 8439 AEAD throughput", "#10b981")
        self.kpi_corr_eps = KpiCard("Rust Correlator", "—", "100k-event burst rate", "#f59e0b")
        kpi_row.addWidget(self.kpi_kem_us)
        kpi_row.addWidget(self.kpi_slh_ms)
        kpi_row.addWidget(self.kpi_aead_mbs)
        kpi_row.addWidget(self.kpi_corr_eps)
        v.addLayout(kpi_row)

        split = QSplitter(Qt.Orientation.Vertical)
        self.tbl_interop = QTableWidget(0, 5)
        self.tbl_interop.setHorizontalHeaderLabels(["Check ID", "Cross-Runtime Bilateral Verification Test", "Status", "Time (ms)", "Cryptographic Evidence"])
        self.tbl_interop.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.tbl_interop.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.tbl_interop.setAlternatingRowColors(True)
        split.addWidget(self.tbl_interop)

        self.tbl_self_audit = QTableWidget(0, 4)
        self.tbl_self_audit.setHorizontalHeaderLabels(["Audit ID", "Native Zero-Dependency Cryptographic Check", "Status", "Observed Result"])
        self.tbl_self_audit.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.tbl_self_audit.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.tbl_self_audit.setAlternatingRowColors(True)
        split.addWidget(self.tbl_self_audit)
        split.setSizes([250, 290])
        v.addWidget(split, 1)
        return page

    # =========================================================================
    # Workspace 6: Standards Compliance & Artifact Exporter
    # =========================================================================

    def _build_ws_exporter(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(20, 18, 20, 16)
        v.setSpacing(12)

        hdr = QLabel("Standards Exporter — CycloneDX 1.6 CBOM, MITRE ATT&CK Navigator v4.5, SARIF 2.1.0 & Executive Report")
        hdr.setProperty("class", "sectionTitle")
        v.addWidget(hdr)

        bar = QHBoxLayout()
        self.cmb_export_fmt = QComboBox()
        self.cmb_export_fmt.addItem("Executive Purple-Team & PQC Report (Markdown)", "markdown")
        self.cmb_export_fmt.addItem("CycloneDX 1.6 Cryptographic Bill of Materials (CBOM JSON)", "cbom")
        self.cmb_export_fmt.addItem("MITRE ATT&CK Navigator v4.5 Layer (JSON)", "navigator")
        self.cmb_export_fmt.addItem("SARIF 2.1.0 Security Findings (JSON)", "sarif")
        self.cmb_export_fmt.currentIndexChanged.connect(self.action_refresh_export_preview)
        bar.addWidget(self.cmb_export_fmt, 1)

        btn_save = QPushButton("Export Artifact to Disk")
        btn_save.setProperty("class", "primaryBtn")
        btn_save.clicked.connect(self.action_save_export)
        bar.addWidget(btn_save)

        btn_send_vault = QPushButton("Send Artifact to PQ Vault && Seal")
        btn_send_vault.setProperty("class", "successBtn")
        btn_send_vault.clicked.connect(self.action_send_export_to_vault)
        bar.addWidget(btn_send_vault)
        v.addLayout(bar)

        self.txt_export_preview = QPlainTextEdit()
        self.txt_export_preview.setReadOnly(True)
        v.addWidget(self.txt_export_preview, 1)
        return page

    # =========================================================================
    # Initial Data Population & Live Actions
    # =========================================================================

    def _initial_populate(self) -> None:
        self._update_identity_label()
        self.action_run_all_exercises()
        self.action_run_robustness_qa()
        self.action_run_linux_audit()
        self.action_run_interop()
        self.action_run_self_audit()
        self.action_run_benchmarks()

        # Pre-populate vault with live executive summary and seal once!
        summary = export_executive_markdown(self.last_corr, self.last_audit, self.last_interop, self.last_bench)
        self.txt_vault_plain.setPlainText(summary)
        self.action_vault_seal()
        self.action_refresh_export_preview()
        self.status_bar.showMessage(
            f"Vanguard-PQ v{__version__} Ready | Native Rust FFI: {self.engine.lib_path.name} | "
            f"OpenSSL Interop: {self.last_interop.get('passed', 0)}/{self.last_interop.get('total', 4)} | "
            f"18 Rules Armed"
        )

    def _rebuild_rule_checkboxes(self, rules: list[dict[str, Any]]) -> None:
        if self.rule_checkboxes:
            for r in rules:
                cb = self.rule_checkboxes.get(r["idx"])
                if cb:
                    cb.blockSignals(True)
                    cb.setChecked(bool(r["enabled"]))
                    cb.blockSignals(False)
            return

        for r in rules:
            safe_title = r["title"].replace("&", "&&")
            cb = QCheckBox(f"{r['id']} [{r['technique']}] {safe_title}")
            cb.setChecked(True)
            cb.stateChanged.connect(lambda state, idx=r["idx"]: self._on_rule_toggled(idx, state != 0))
            self.rule_checkboxes[r["idx"]] = cb
            self.rule_toggle_layout.addWidget(cb)
        self.rule_toggle_layout.addStretch(1)

    def _on_rule_toggled(self, idx: int, enabled: bool) -> None:
        if enabled:
            self.enabled_mask |= (1 << idx)
        else:
            self.enabled_mask &= ~(1 << idx)
        self.action_run_selected_exercise()

    def action_run_all_exercises(self) -> None:
        self.cmb_campaign.setCurrentIndex(0)
        self.action_run_selected_exercise()

    def action_run_selected_exercise(self) -> None:
        cid = self.cmb_campaign.currentData()
        cids = [cid] if cid else None
        self.last_corr = run_exercise_suite(self.engine, campaign_ids=cids, enabled_mask=self.enabled_mask)
        self._rebuild_rule_checkboxes(self.last_corr["rules"])
        self.heatmap.set_rules(self.last_corr["rules"])
        if self.last_corr["rules"]:
            sel_id = getattr(self.heatmap, "_selected_id", None)
            chosen = next((r for r in self.last_corr["rules"] if r["id"] == sel_id), self.last_corr["rules"][0])
            self._on_heatmap_rule_selected(chosen)

        recall_pct = self.last_corr["recall"] * 100.0
        lo_pct = self.last_corr["wilson_95_lo"] * 100.0
        hi_pct = self.last_corr["wilson_95_hi"] * 100.0
        self.gauge_cov.set_score(recall_pct, f"TP={self.last_corr['tp']} FN={self.last_corr['fn']}")
        self.kpi_wilson.set_value(f"[{lo_pct:.1f}%, {hi_pct:.1f}%]", f"Recall={recall_pct:.1f}% | F1={self.last_corr['f1']:.3f}")

        self.lbl_ex_summary.setText(
            f"Correlated {self.last_corr['total_events']} synthetic events in {self.last_corr['elapsed_us']:.1f} us  |  "
            f"TP={self.last_corr['tp']}  FP={self.last_corr['fp']}  FN={self.last_corr['fn']}  |  "
            f"Recall={recall_pct:.1f}%  Precision={self.last_corr['precision']*100:.1f}%  F1={self.last_corr['f1']:.4f}  |  "
            f"Wilson 95% CI=[{lo_pct:.1f}%, {hi_pct:.1f}%]"
        )

        alerts = self.last_corr.get("alerts", [])
        self.tbl_alerts.setRowCount(len(alerts))
        for row, a in enumerate(alerts):
            sev_col = "#f43f5e" if a["severity"] == "CRITICAL" else ("#f59e0b" if a["severity"] == "HIGH" else "#38bdf8")
            self.tbl_alerts.setItem(row, 0, _item(a["rule_id"], "#f8fafc"))
            self.tbl_alerts.setItem(row, 1, _item(a["technique"], "#7dd3fc"))
            self.tbl_alerts.setItem(row, 2, _item(a["pillar"], "#c4b5fd"))
            self.tbl_alerts.setItem(row, 3, _item(a["severity"], sev_col))
            self.tbl_alerts.setItem(row, 4, _item(a["actor"]))
            self.tbl_alerts.setItem(row, 5, _item(a["label"], "#34d399" if a["label"] == "TP" else "#f43f5e"))
            self.tbl_alerts.setItem(row, 6, _item(a["message"]))

    def action_run_robustness_qa(self) -> None:
        self.last_qa = run_5_perturbation_robustness_qa(self.engine, enabled_mask=self.enabled_mask)
        perts = self.last_qa["perturbations"]
        self.tbl_qa.setRowCount(len(perts))
        for row, pt in enumerate(perts):
            g_col = "#34d399" if pt["grade"] == "A" else ("#f59e0b" if pt["grade"] == "B" else "#f43f5e")
            self.tbl_qa.setItem(row, 0, _item(pt["perturbation"]))
            self.tbl_qa.setItem(row, 1, _item(str(pt["events"]), align=Qt.AlignmentFlag.AlignCenter))
            self.tbl_qa.setItem(row, 2, _item(str(pt["tp"]), align=Qt.AlignmentFlag.AlignCenter))
            self.tbl_qa.setItem(row, 3, _item(str(pt["fp"]), align=Qt.AlignmentFlag.AlignCenter))
            self.tbl_qa.setItem(row, 4, _item(f"{pt['f1']:.4f}", align=Qt.AlignmentFlag.AlignCenter))
            self.tbl_qa.setItem(row, 5, _item(f"GRADE {pt['grade']}", g_col, Qt.AlignmentFlag.AlignCenter))

    def action_simulate_blind_spot(self) -> None:
        # Disable PQC-01, PQC-03, and ATL-02 to visualize live blind-spot drop in coverage & heatmap!
        for idx in (7, 12, 14):
            self.enabled_mask &= ~(1 << idx)
        self.action_run_selected_exercise()
        self.status_bar.showMessage("Simulated 3 blind spots (ATL-02, PQC-01, PQC-03) — observe live Recall & Heatmap drop.")

    def action_enable_all_rules(self) -> None:
        self.enabled_mask = 0x3FFFF
        self.action_run_selected_exercise()
        self.status_bar.showMessage("All 18 ATT&CK x ATLAS x PQC-HNDL detection rules armed.")

    def action_browse_cert_dir(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "Select Local Certificate Directory (Read-Only)", self.txt_cert_dir.text())
        if chosen:
            self.txt_cert_dir.setText(chosen)
            self.action_run_linux_audit()

    def _update_mosca(self) -> None:
        m = evaluate_mosca_theorem(float(self.spn_x.value()), float(self.spn_y.value()), float(self.spn_z.value()))
        col = "#f43f5e" if m["breached"] else "#34d399"
        self.lbl_mosca.setStyleSheet(f"font-family:'DejaVu Sans Mono',monospace;font-weight:700;color:{col};padding:4px 10px;")
        self.lbl_mosca.setText(f"Margin: {m['margin_years']:+.1f} yr  ==>  {m['urgency']}")

    def action_run_linux_audit(self) -> None:
        self.last_audit = run_full_linux_posture_audit(cert_dir=self.txt_cert_dir.text().strip() or "/etc/ssl/certs")
        self._update_mosca()

        kern = self.last_audit["kernel"]
        ossl = self.last_audit["openssl"]
        ssh = self.last_audit["openssh"]
        cbom = self.last_audit["cbom"]

        self.lbl_host_chip.setText(f"Linux {kern['kernel']} ({kern['arch']}) • {kern['hostname']}")
        self.gauge_pq.set_score(self.last_audit["overall_readiness_score"], f"OpenSSL {ossl['score']} / SSH {ssh['score']}")
        self.gauge_kern.set_score(kern["score"], f"{kern['passed']}/{kern['total']} sysctl/LSM")
        self.kpi_cbom.set_value(
            f"{cbom['quantum_vulnerable']} / {cbom['scanned']} Vuln",
            f"{cbom['quantum_safe']} PQ-safe in {cbom['directory']}",
        )

        # Populate OpenSSL / OpenSSH crypto posture table
        rows = [
            ("OpenSSL Provider", "PQ READY" if ossl["score"] >= 80 else "UPGRADE", ossl["version"]),
            ("FIPS 203 ML-KEM-768", "SUPPORTED" if ossl["ml_kem_768"] else "MISSING", "Hybrid X25519MLKEM768=" + str(ossl["x25519_mlkem768"])),
            ("FIPS 204 ML-DSA-65", "SUPPORTED" if ossl["ml_dsa_65"] else "MISSING", f"{ossl.get('sig_count', 0)} PQC signature variants"),
            ("FIPS 205 SLH-DSA-128f", "SUPPORTED" if ossl["slh_dsa_128f"] else "MISSING", "Stateless hash-based signatures"),
            ("OpenSSH Posture", ssh["status"], f"{ssh['ssh_version']} | PQ KEX: {', '.join(ssh['supported_pq_kex'][:2]) or 'none'}"),
        ]
        self.tbl_crypto_posture.setRowCount(len(rows))
        for i, (subsys, st, val) in enumerate(rows):
            col = "#34d399" if any(k in st for k in ("READY", "SUPPORTED", "HYBRID")) else "#f59e0b"
            self.tbl_crypto_posture.setItem(i, 0, _item(subsys, "#f8fafc"))
            self.tbl_crypto_posture.setItem(i, 1, _item(st, col))
            self.tbl_crypto_posture.setItem(i, 2, _item(val))

        # Populate kernel hardening table
        checks = kern["checks"]
        self.tbl_kernel.setRowCount(len(checks))
        for i, c in enumerate(checks):
            self.tbl_kernel.setItem(i, 0, _item(c["name"]))
            self.tbl_kernel.setItem(i, 1, _item(c["value"], "#7dd3fc"))
            self.tbl_kernel.setItem(i, 2, _item(c["expected"], "#94a3b8"))
            self.tbl_kernel.setItem(i, 3, _item("PASS" if c["passed"] else "WARN", "#34d399" if c["passed"] else "#f59e0b"))

        # Populate CBOM chart & cert table
        self.cbom_chart.set_breakdown(cbom["algorithm_breakdown"])
        certs = cbom["certificates"]
        self.tbl_cbom.setRowCount(len(certs))
        for i, cert in enumerate(certs):
            qcol = "#34d399" if cert["quantum_status"] == "QUANTUM-SAFE" else ("#f43f5e" if "CRITICAL" in cert["quantum_status"] else "#f59e0b")
            self.tbl_cbom.setItem(i, 0, _item(cert["subject"]))
            self.tbl_cbom.setItem(i, 1, _item(cert["algorithm"], "#7dd3fc"))
            self.tbl_cbom.setItem(i, 2, _item(cert["expires"]))
            self.tbl_cbom.setItem(i, 3, _item(f"{cert['years_left']:.1f}", align=Qt.AlignmentFlag.AlignCenter))
            self.tbl_cbom.setItem(i, 4, _item(cert["quantum_status"], qcol))

    def _update_identity_label(self) -> None:
        self.lbl_identity.setText(
            f"Active PQ Identity: {self.identity.fingerprint}  |  "
            f"FIPS 203 ML-KEM-768 EK (1,184 B) + FIPS 205 SLH-DSA-SHAKE-128f PK (32 B)  |  "
            f"KeyGen: {self.identity.keygen_ms:.2f} ms"
        )

    def action_rotate_identity(self) -> None:
        self.identity = self.engine.generate_identity()
        self._update_identity_label()
        self.status_bar.showMessage(f"Rotated PQ Identity -> fingerprint {self.identity.fingerprint} ({self.identity.keygen_ms:.2f} ms)")

    def action_quick_seal(self) -> None:
        self.switch_workspace(3)
        self.action_vault_seal()

    def action_vault_seal(self) -> None:
        aad = self.txt_aad.text().encode("utf-8")
        pt = self.txt_vault_plain.toPlainText().encode("utf-8")
        bundle, dt = self.engine.vault_seal(self.identity, aad, pt)
        self.sealed_bundle = bundle
        self._tamper_step = 0
        self.lbl_vault_verdict.setStyleSheet(
            "background:rgba(16,185,129,0.14);border:1px solid #10b981;border-radius:8px;padding:10px 14px;"
            "font-family:'DejaVu Sans Mono',monospace;font-size:12px;font-weight:700;color:#34d399;"
        )
        self.lbl_vault_verdict.setText(
            f"SEALED VPQ1 BUNDLE ({len(bundle):,} bytes) in {dt:.1f} ms — "
            "ML-KEM-768 (1,088 B CT) + ChaCha20-Poly1305 + SLH-DSA-SHAKE-128f (17,088 B Sig)"
        )
        self._render_vault_hex("Sealed cleanly (untampered). Click 'Verify & Decrypt VPQ1' or 'Tamper 1 Bit'.")

    def _render_vault_hex(self, note: str) -> None:
        if not self.sealed_bundle:
            return
        head = self.sealed_bundle[:128]
        lines = [f"VPQ1 Header Dump (first {len(head)} of {len(self.sealed_bundle):,} bytes):"]
        for off in range(0, len(head), 16):
            chunk = head[off:off + 16]
            hex_s = " ".join(f"{b:02x}" for b in chunk)
            asc_s = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{off:04x}: {hex_s:<47}  |{asc_s}|")
        lines.append("")
        lines.append(f"SLH-DSA-SHAKE-128f Tail Sig (last 32 bytes): {self.sealed_bundle[-32:].hex()}")
        lines.append("")
        lines.append(note)
        self.txt_vault_hex.setPlainText("\n".join(lines))

    def action_vault_open(self) -> None:
        if not self.sealed_bundle:
            return
        aad = self.txt_aad.text().encode("utf-8")
        ok, pt, msg, dt = self.engine.vault_open(self.identity, aad, self.sealed_bundle)
        if ok:
            self.lbl_vault_verdict.setStyleSheet(
                "background:rgba(16,185,129,0.14);border:1px solid #10b981;border-radius:8px;padding:10px 14px;"
                "font-family:'DejaVu Sans Mono',monospace;font-size:12px;font-weight:700;color:#34d399;"
            )
            self.lbl_vault_verdict.setText(f"{msg} ({dt:.2f} ms)")
            preview = pt.decode("utf-8", errors="replace")[:900]
            self._render_vault_hex(f"=== AUTHENTICATED & DECRYPTED PAYLOAD ({len(pt):,} B) ===\n{preview}")
        else:
            self.lbl_vault_verdict.setStyleSheet(
                "background:rgba(244,63,94,0.16);border:1px solid #f43f5e;border-radius:8px;padding:10px 14px;"
                "font-family:'DejaVu Sans Mono',monospace;font-size:12px;font-weight:700;color:#fda4af;"
            )
            self.lbl_vault_verdict.setText(f"CRYPTOGRAPHIC REJECTION ({dt:.2f} ms): {msg}")
            self._render_vault_hex(f"=== TAMPER DETECTED ===\n{msg}\nDecapsulation aborted prior to payload release (Authenticate-Then-Decapsulate).")

    def action_vault_tamper(self) -> None:
        if len(self.sealed_bundle) < 120:
            return
        mut = bytearray(self.sealed_bundle)
        # Advance byte offset monotonically so repeated clicks never un-flip a prior tamper bit
        offset = 64 + (self._tamper_step % min(1000, len(mut) - 64))
        self._tamper_step += 1
        mut[offset] ^= 0x01
        self.sealed_bundle = bytes(mut)
        self.action_vault_open()

    def action_save_vpq(self) -> None:
        if not self.sealed_bundle:
            self.action_vault_seal()
        path, _ = QFileDialog.getSaveFileName(self, "Save Post-Quantum Evidence Bundle", "vanguard_evidence.vpq", "VPQ1 Bundles (*.vpq)")
        if path:
            try:
                atomic_write_bytes(Path(path), self.sealed_bundle, mode=0o600)
                self.status_bar.showMessage(f"Saved sealed VPQ1 bundle ({len(self.sealed_bundle):,} B) -> {path}")
            except OSError as exc:
                QMessageBox.warning(self, "Save Failed", f"Could not write VPQ1 bundle:\n{exc}")

    def action_run_interop(self) -> None:
        self.last_interop = self.engine.run_openssl_bilateral_interop()
        passed = self.last_interop.get("passed", 0)
        total = self.last_interop.get("total", 4)
        self.kpi_interop.set_value(f"{passed} / {total} PASS", self.last_interop.get("openssl_version", "N/A")[:34])

        checks = self.last_interop.get("checks", [])
        self.tbl_interop.setRowCount(len(checks))
        for i, c in enumerate(checks):
            self.tbl_interop.setItem(i, 0, _item(c["id"], "#7dd3fc"))
            self.tbl_interop.setItem(i, 1, _item(c["name"]))
            self.tbl_interop.setItem(i, 2, _item("PASS" if c["passed"] else "FAIL", "#34d399" if c["passed"] else "#f43f5e", Qt.AlignmentFlag.AlignCenter))
            self.tbl_interop.setItem(i, 3, _item(f"{c['ms']:.2f}", align=Qt.AlignmentFlag.AlignCenter))
            self.tbl_interop.setItem(i, 4, _item(c["detail"], "#cbd5e1"))

    def action_run_self_audit(self) -> None:
        res = self.engine.self_audit()
        checks = res.get("checks", [])
        self.tbl_self_audit.setRowCount(len(checks))
        for i, c in enumerate(checks):
            self.tbl_self_audit.setItem(i, 0, _item(c["id"], "#c4b5fd"))
            self.tbl_self_audit.setItem(i, 1, _item(c["name"]))
            self.tbl_self_audit.setItem(i, 2, _item("PASS" if c["passed"] else "FAIL", "#34d399" if c["passed"] else "#f43f5e", Qt.AlignmentFlag.AlignCenter))
            self.tbl_self_audit.setItem(i, 3, _item(c["detail"], "#cbd5e1"))

    def action_run_benchmarks(self) -> None:
        self.last_bench = self.engine.benchmark()
        eps_m = self.last_bench["correlator_eps"] / 1_000_000.0
        self.kpi_eps.set_value(f"{eps_m:.1f}M evt/s", "Zero-dep Rust FFI correlator")
        self.kpi_kem_us.set_value(
            f"{self.last_bench['mlkem768_keygen_us']:.1f} us",
            f"Encaps {self.last_bench['mlkem768_encaps_us']:.1f} us | Decaps {self.last_bench['mlkem768_decaps_us']:.1f} us",
        )
        self.kpi_slh_ms.set_value(
            f"{self.last_bench['slhdsa_verify_ms']:.2f} ms",
            f"KeyGen {self.last_bench['slhdsa_keygen_ms']:.2f} ms | Sign {self.last_bench['slhdsa_sign_ms']:.1f} ms",
        )
        self.kpi_aead_mbs.set_value(f"{self.last_bench['aead_mb_per_sec']:.1f} MB/s", "RFC 8439 ChaCha20-Poly1305")
        self.kpi_corr_eps.set_value(f"{eps_m:.1f}M evt/s", f"{self.last_bench['correlator_hits']:,} hits / 100k events")

    def _current_export_text(self) -> tuple[str, str]:
        fmt = self.cmb_export_fmt.currentData()
        if fmt == "cbom":
            return export_cyclonedx_cbom(self.last_audit), "vanguard_cbom_cyclonedx_1_6.json"
        if fmt == "navigator":
            return export_attack_navigator_layer(self.last_corr), "vanguard_attack_navigator_v4_5.json"
        if fmt == "sarif":
            return export_sarif_2_1_0(self.last_corr, self.last_audit), "vanguard_findings.sarif.json"
        return export_executive_markdown(self.last_corr, self.last_audit, self.last_interop, self.last_bench), "vanguard_executive_report.md"

    def action_refresh_export_preview(self) -> None:
        text, _ = self._current_export_text()
        self.txt_export_preview.setPlainText(text)

    def action_save_export(self) -> None:
        text, default_name = self._current_export_text()
        path, _ = QFileDialog.getSaveFileName(self, "Export Compliance Artifact", default_name)
        if path:
            try:
                atomic_write_text(Path(path), text)
                self.status_bar.showMessage(f"Exported artifact ({len(text):,} B) -> {path}")
            except OSError as exc:
                QMessageBox.warning(self, "Export Failed", f"Could not write artifact:\n{exc}")

    def action_send_export_to_vault(self) -> None:
        text, name = self._current_export_text()
        self.txt_aad.setText(f"vanguard-pq:artifact:{name}")
        self.txt_vault_plain.setPlainText(text)
        self.switch_workspace(3)
        self.action_vault_seal()
        if not self.isHidden():
            self.status_bar.showMessage(f"Sealed {name} inside VPQ1 post-quantum vault.")
