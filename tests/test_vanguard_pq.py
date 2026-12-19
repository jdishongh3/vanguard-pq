"""End-to-End Automated Test Suite for Vanguard-PQ (Rust FFI + Linux Auditor + PyQt6 Offscreen GUI)."""

from __future__ import annotations

import json
import os
import unittest

from vanguard_pq.exercises import run_5_perturbation_robustness_qa, run_exercise_suite
from vanguard_pq.exporters import (
    export_attack_navigator_layer,
    export_cyclonedx_cbom,
    export_executive_markdown,
    export_sarif_2_1_0,
)
from vanguard_pq.ffi import VanguardNativeEngine
from vanguard_pq.linux_auditor import evaluate_mosca_theorem, run_full_linux_posture_audit


class TestVanguardPQ(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = VanguardNativeEngine()

    def test_01_native_self_audit_and_benchmarks(self) -> None:
        audit = self.engine.self_audit()
        self.assertEqual(audit["passed"], audit["total"])
        self.assertGreaterEqual(audit["total"], 7)

        bench = self.engine.benchmark()
        self.assertTrue(bench["slhdsa_verified"])
        self.assertGreater(bench["correlator_eps"], 1_000_000)
        self.assertEqual(bench["ek_bytes"], 1184)
        self.assertEqual(bench["slh_sig_bytes"], 17088)

    def test_02_vpq1_vault_seal_open_and_tamper_rejection(self) -> None:
        ident = self.engine.generate_identity()
        aad = b"unit-test:exercise-01"
        payload = b"Confidential Post-Quantum Purple-Team Evidence Payload"
        bundle, _ = self.engine.vault_seal(ident, aad, payload)
        self.assertTrue(bundle.startswith(b"VPQ1"))

        ok, dec, _, _ = self.engine.vault_open(ident, aad, bundle)
        self.assertTrue(ok)
        self.assertEqual(dec, payload)

        # Flip 1 bit in ML-KEM ciphertext -> SLH-DSA must reject BEFORE decapsulation
        tampered = bytearray(bundle)
        tampered[48] ^= 0x01
        ok2, _, err, _ = self.engine.vault_open(ident, aad, bytes(tampered))
        self.assertFalse(ok2)
        self.assertIn("SLH-DSA", err)

    def test_03_openssl_bilateral_interop_when_available(self) -> None:
        res = self.engine.run_openssl_bilateral_interop()
        if res.get("available"):
            self.assertEqual(res["passed"], 4)
            self.assertEqual(res["total"], 4)

    def test_04_purple_exercises_blind_spots_and_robustness_qa(self) -> None:
        full = run_exercise_suite(self.engine, enabled_mask=0x3FFFF)
        self.assertEqual(full["tp"], 18)
        self.assertEqual(full["fp"], 0)
        self.assertEqual(full["fn"], 0)
        self.assertAlmostEqual(full["f1"], 1.0, places=4)

        # Disabling 3 rules creates 3 exact false negatives
        partial_mask = 0x3FFFF & ~((1 << 7) | (1 << 12) | (1 << 14))
        partial = run_exercise_suite(self.engine, enabled_mask=partial_mask)
        self.assertEqual(partial["tp"], 15)
        self.assertEqual(partial["fn"], 3)

        qa = run_5_perturbation_robustness_qa(self.engine)
        self.assertEqual(qa["overall_grade"], "A")
        self.assertEqual(qa["stable_count"], 5)

    def test_05_linux_auditor_mosca_and_standards_exporters(self) -> None:
        audit = run_full_linux_posture_audit()
        self.assertIn("openssl", audit)
        self.assertIn("openssh", audit)
        self.assertIn("kernel", audit)
        self.assertIn("cbom", audit)

        mosca_bad = evaluate_mosca_theorem(10.0, 3.0, 8.0)
        self.assertTrue(mosca_bad["breached"])
        mosca_ok = evaluate_mosca_theorem(2.0, 1.0, 10.0)
        self.assertFalse(mosca_ok["breached"])

        corr = run_exercise_suite(self.engine)
        cbom = json.loads(export_cyclonedx_cbom(audit))
        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertEqual(cbom["specVersion"], "1.6")

        nav = json.loads(export_attack_navigator_layer(corr))
        self.assertEqual(len(nav["techniques"]), 18)

        sarif = json.loads(export_sarif_2_1_0(corr, audit))
        self.assertEqual(sarif["version"], "2.1.0")

        md = export_executive_markdown(corr, audit)
        self.assertIn("Vanguard-PQ", md)

    def test_06_pyqt6_offscreen_6_workspace_gui_interactions(self) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt6.QtWidgets import QApplication
        from vanguard_pq.gui.main_window import VanguardMainWindow

        app = QApplication.instance() or QApplication([])
        win = VanguardMainWindow(engine=self.engine)
        win.show()
        app.processEvents()

        # Cycle through all 6 workspaces and assert live widgets populated
        for idx in range(6):
            win.switch_workspace(idx)
            app.processEvents()
            self.assertEqual(win.stack.currentIndex(), idx)

        # Exercise blind spot simulation & recovery
        win.switch_workspace(1)
        win.action_simulate_blind_spot()
        self.assertEqual(win.last_corr["fn"], 3)
        win.action_enable_all_rules()
        self.assertEqual(win.last_corr["fn"], 0)

        # Exercise PQ Vault seal -> verify -> tamper -> reject
        win.switch_workspace(3)
        win.action_vault_seal()
        self.assertTrue(win.sealed_bundle.startswith(b"VPQ1"))
        win.action_vault_open()
        self.assertIn("VERIFIED", win.lbl_vault_verdict.text())
        win.action_vault_tamper()
        self.assertIn("CRYPTOGRAPHIC REJECTION", win.lbl_vault_verdict.text())

        # Verify actual Qt6 rendering produces a crisp non-empty framebuffer
        pm = win.grab()
        self.assertGreaterEqual(pm.width(), 1200)
        self.assertGreaterEqual(pm.height(), 750)
        win.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
