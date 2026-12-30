"""Unified Entry Point for Vanguard-PQ (Native Linux PyQt6 GUI + Headless Automation CLI)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vanguard_pq import __version__
from vanguard_pq.exercises import run_5_perturbation_robustness_qa, run_exercise_suite
from vanguard_pq.exporters import (
    atomic_write_text,
    export_attack_navigator_layer,
    export_cyclonedx_cbom,
    export_executive_markdown,
    export_sarif_2_1_0,
)
from vanguard_pq.ffi import VanguardNativeEngine
from vanguard_pq.linux_auditor import run_full_linux_posture_audit


def launch_gui() -> int:
    from PyQt6.QtWidgets import QApplication
    from vanguard_pq.gui.main_window import VanguardMainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("Vanguard-PQ")
    app.setApplicationVersion(__version__)
    win = VanguardMainWindow()
    win.show()
    return app.exec()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vanguard-pq",
        description="Vanguard-PQ: Post-Quantum Purple-Team Linux Desktop Workstation & CLI",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("gui", help="Launch the 6-workspace native Linux PyQt6 desktop GUI (default)")
    sub.add_parser("audit", help="Run read-only Linux host PQC, OpenSSH, kernel & X.509 CBOM audit")
    sub.add_parser("exercise", help="Run all 8 synthetic purple-team campaigns + 5-perturbation QA")
    sub.add_parser("interop", help="Run live 4-way Rust <-> OpenSSL 3.6.5 bilateral PQC verification")
    sub.add_parser("self-audit", help="Run 7-vector zero-dependency Rust cryptographic self-audit")
    sub.add_parser("bench", help="Run native Rust FIPS 203/205, AEAD & correlator benchmarks")
    exp = sub.add_parser("export", help="Export CycloneDX 1.6 CBOM, Navigator v4.5, SARIF 2.1.0, or Markdown")
    exp.add_argument("--format", choices=["cbom", "navigator", "sarif", "markdown"], default="markdown")
    exp.add_argument("--out", type=Path, default=None)

    args = parser.parse_args(argv)
    cmd = args.command or "gui"

    if cmd == "gui":
        return launch_gui()
    if cmd == "audit":
        print(json.dumps(run_full_linux_posture_audit(), indent=2))
        return 0
    if cmd == "export" and args.format == "cbom":
        text = export_cyclonedx_cbom(run_full_linux_posture_audit())
        if args.out:
            atomic_write_text(args.out, text)
            print(f"Wrote {len(text)} bytes to {args.out}")
        else:
            print(text)
        return 0

    eng = VanguardNativeEngine()
    if cmd == "exercise":
        corr = run_exercise_suite(eng)
        qa = run_5_perturbation_robustness_qa(eng)
        print(json.dumps({"correlation": corr, "robustness_qa": qa}, indent=2))
        return 0
    if cmd == "interop":
        res = eng.run_openssl_bilateral_interop()
        print(json.dumps(res, indent=2))
        return 0 if (not res.get("available") or res["passed"] == res["total"]) else 1
    if cmd == "self-audit":
        res = eng.self_audit()
        print(json.dumps(res, indent=2))
        return 0 if res["passed"] == res["total"] else 1
    if cmd == "bench":
        print(json.dumps(eng.benchmark(), indent=2))
        return 0
    if cmd == "export":
        corr = run_exercise_suite(eng)
        audit = run_full_linux_posture_audit()
        if args.format == "navigator":
            text = export_attack_navigator_layer(corr)
        elif args.format == "sarif":
            text = export_sarif_2_1_0(corr, audit)
        else:
            text = export_executive_markdown(corr, audit, eng.run_openssl_bilateral_interop(), eng.benchmark())
        if args.out:
            atomic_write_text(args.out, text)
            print(f"Wrote {len(text)} bytes to {args.out}")
        else:
            print(text)
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
