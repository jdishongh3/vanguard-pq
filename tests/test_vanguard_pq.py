"""End-to-End Automated Test Suite for Vanguard-PQ (Rust FFI + Linux Auditor + PyQt6 Offscreen GUI)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from vanguard_pq.cli import main as cli_main
from vanguard_pq.exercises import (
    build_tsv_from_campaigns,
    run_5_perturbation_robustness_qa,
    run_exercise_suite,
)
from vanguard_pq.exporters import (
    atomic_write_bytes,
    export_attack_navigator_layer,
    export_cyclonedx_cbom,
    export_executive_markdown,
    export_sarif_2_1_0,
)
from vanguard_pq.ffi import PQIdentity, VanguardNativeEngine
from vanguard_pq.linux_auditor import (
    audit_openssh_posture,
    evaluate_mosca_theorem,
    run_full_linux_posture_audit,
    scan_local_cbom,
)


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

        # Exercise PQ Vault seal -> verify -> repeated tamper -> always rejects
        win.switch_workspace(3)
        win.action_vault_seal()
        self.assertTrue(win.sealed_bundle.startswith(b"VPQ1"))
        win.action_vault_open()
        self.assertIn("VERIFIED", win.lbl_vault_verdict.text())
        win.action_vault_tamper()
        self.assertIn("CRYPTOGRAPHIC REJECTION", win.lbl_vault_verdict.text())
        win.action_vault_tamper()
        self.assertIn("CRYPTOGRAPHIC REJECTION", win.lbl_vault_verdict.text())

        # Verify actual Qt6 rendering produces a crisp non-empty framebuffer
        pm = win.grab()
        self.assertGreaterEqual(pm.width(), 1200)
        self.assertGreaterEqual(pm.height(), 750)
        win.close()

    def test_07_ffi_bounds_empty_payload_control_chars_and_malformed_dk(self) -> None:
        ident = self.engine.generate_identity()

        # Truncated identity buffers must raise ValueError before crossing FFI
        bad_ident = PQIdentity(b"short", ident.kem_dk, ident.slh_pk, ident.slh_sk, 0, 0.0)
        with self.assertRaises(ValueError):
            self.engine.vault_seal(bad_ident, b"aad", b"payload")
        bad_ident_dk = PQIdentity(ident.kem_ek, b"short", ident.slh_pk, ident.slh_sk, 0, 0.0)
        with self.assertRaises(ValueError):
            self.engine.vault_open(bad_ident_dk, b"aad", b"VPQ1")

        # Empty plaintext, empty AAD, and embedded NUL bytes must round-trip cleanly
        for aad, pt in [(b"", b""), (b"a\x00d", b"\x00\x01\x00\xff\x00")]:
            bundle, _ = self.engine.vault_seal(ident, aad, pt)
            ok, dec, _, _ = self.engine.vault_open(ident, aad, bundle)
            self.assertTrue(ok)
            self.assertEqual(dec, pt)

        # Invalid VPQ1 flags must be rejected explicitly
        bundle, _ = self.engine.vault_seal(ident, b"aad", b"data")
        bad_flags = bytearray(bundle)
        bad_flags[6] = 0x00
        ok_f, _, err_f, _ = self.engine.vault_open(ident, b"aad", bytes(bad_flags))
        self.assertFalse(ok_f)
        self.assertIn("flags", err_f.lower())

        # Corrupted ML-KEM-768 DK (H(ek) mismatch) rejected by both decaps and vault_open
        bad_dk = bytearray(ident.kem_dk)
        bad_dk[2336] ^= 0x01
        ct, _ = self.engine.mlkem768_encaps(ident.kem_ek)
        with self.assertRaises(ValueError):
            self.engine.mlkem768_decaps(bytes(bad_dk), ct)
        corrupt_ident = PQIdentity(ident.kem_ek, bytes(bad_dk), ident.slh_pk, ident.slh_sk, 0, 0.0)
        ok_dk, _, err_dk, _ = self.engine.vault_open(corrupt_ident, b"aad", bundle)
        self.assertFalse(ok_dk)
        self.assertIn("decapsulation key", err_dk.lower())

        # Correlator RFC 8259 control-char escaping + empty leading ts_ms + embedded message tab
        tsv = "\tCRYPTO_TLS\tclassical_tls_hndl\t1\t1\tact\x08or\x1b\tmsg\x00with\x0ctab\there\n"
        res = self.engine.correlate_tsv(tsv)
        self.assertEqual(res["tp"], 1)
        self.assertEqual(len(res["alerts"]), 1)
        self.assertIn("\t", res["alerts"][0]["message"])

    def test_08_cbom_pqc_x509_dedup_and_cyclonedx_security_levels(self) -> None:
        openssl_bin = shutil.which("openssl")
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            if openssl_bin:
                sig_list = subprocess.run(
                    [openssl_bin, "list", "-signature-algorithms"],
                    capture_output=True, text=True, check=False, timeout=15,
                ).stdout
                if "ML-DSA-65" in sig_list and "SLH-DSA-SHAKE-128f" in sig_list:
                    for alg, fname in [("ML-DSA-65", "mldsa65.pem"), ("SLH-DSA-SHAKE-128f", "slhdsa128f.pem"), ("RSA", "rsa2048.pem")]:
                        cmd = [
                            openssl_bin, "req", "-x509", "-nodes", "-days", "3650",
                            "-keyout", str(td / f"{fname}.key"),
                            "-out", str(td / fname),
                            "-subj", f"/CN=Test {alg}",
                        ]
                        if alg == "RSA":
                            cmd.extend(["-newkey", "rsa:2048"])
                        else:
                            cmd.extend(["-newkey", alg])
                        subprocess.run(cmd, check=True, capture_output=True, timeout=30)

                    # Create a multi-cert bundle duplicating both PQC certs + a DER copy of RSA
                    (td / "bundle.pem").write_bytes(
                        (td / "mldsa65.pem").read_bytes() + (td / "slhdsa128f.pem").read_bytes()
                    )
                    subprocess.run(
                        [openssl_bin, "x509", "-in", str(td / "rsa2048.pem"), "-outform", "DER", "-out", str(td / "rsa2048.der")],
                        check=True, capture_output=True, timeout=15,
                    )

                    cbom = scan_local_cbom(str(td), max_certs=20)
                    # Exactly 3 unique certs despite bundle.pem and rsa2048.der duplicates!
                    self.assertEqual(cbom["scanned"], 3)
                    self.assertEqual(cbom["quantum_safe"], 2)
                    self.assertEqual(cbom["quantum_vulnerable"], 1)
                    algos = {c["algorithm"]: c for c in cbom["certificates"]}
                    self.assertIn("ML-DSA-65", algos)
                    self.assertIn("SLH-DSA-SHAKE-128f", algos)
                    self.assertIn("RSA-2048", algos)

                    cdx = json.loads(export_cyclonedx_cbom({"cbom": cbom, "kernel": {"hostname": "test", "kernel": "6"}}))
                    by_param = {c["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"]: c["cryptoProperties"]["algorithmProperties"] for c in cdx["components"]}
                    self.assertEqual(by_param["ML-DSA-65"]["nistQuantumSecurityLevel"], 3)
                    self.assertEqual(by_param["SLH-DSA-SHAKE-128f"]["nistQuantumSecurityLevel"], 1)
                    self.assertEqual(by_param["RSA-2048"]["classicalSecurityLevel"], 112)
                    self.assertEqual(by_param["RSA-2048"]["nistQuantumSecurityLevel"], 0)

        # Verify NIST SP 800-57 levels for RSA-1024 and Ed25519 (previously misclassified as 192!)
        synth_audit = {
            "kernel": {"hostname": "test", "kernel": "6"},
            "cbom": {
                "certificates": [
                    {"file": "a.pem", "subject": "Legacy RSA 1024", "algorithm": "RSA-1024", "expires": "2030-01-01", "quantum_status": "MIGRATE"},
                    {"file": "b.pem", "subject": "Ed25519 Cert", "algorithm": "Ed25519", "expires": "2030-01-01", "quantum_status": "MIGRATE"},
                ]
            },
        }
        cdx_synth = json.loads(export_cyclonedx_cbom(synth_audit))
        levels = {c["name"]: c["cryptoProperties"]["algorithmProperties"]["classicalSecurityLevel"] for c in cdx_synth["components"]}
        self.assertEqual(levels["Legacy RSA 1024"], 80)
        self.assertEqual(levels["Ed25519 Cert"], 128)

    def test_09_openssh_parser_mixed_kex_and_negation_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)

            # 1. Mixed PQ + weak SHA-1 KEX must NOT fail-open as clean PQ
            cfg_mixed = td / "mixed.conf"
            cfg_mixed.write_text("KexAlgorithms mlkem768x25519-sha256,diffie-hellman-group14-sha1\n", encoding="utf-8")
            r_mixed = audit_openssh_posture(config_files=[str(cfg_mixed)])
            self.assertTrue(r_mixed["explicit_pq_config"])
            self.assertTrue(r_mixed["legacy_kex_found"])
            self.assertEqual(r_mixed["findings"][0]["status"], "MIXED_WEAK")

            # 2. Negation `-` removing weak algorithms is hardening, NOT a legacy weakness
            cfg_harden = td / "harden.conf"
            cfg_harden.write_text(
                "KexAlgorithms -diffie-hellman-group1-sha1,diffie-hellman-group14-sha1\n"
                "HostKeyAlgorithms -ssh-rsa\n",
                encoding="utf-8",
            )
            r_harden = audit_openssh_posture(config_files=[str(cfg_harden)])
            self.assertFalse(r_harden["legacy_kex_found"])
            self.assertFalse(r_harden["explicit_pq_config"])

            # 3. Negation `-` removing PQ KEX must be flagged as downgrade, NOT explicit PQ
            cfg_strip = td / "strip.conf"
            cfg_strip.write_text("KexAlgorithms -mlkem768x25519-sha256\n", encoding="utf-8")
            r_strip = audit_openssh_posture(config_files=[str(cfg_strip)])
            self.assertFalse(r_strip["explicit_pq_config"])
            self.assertTrue(r_strip["legacy_kex_found"])
            self.assertEqual(r_strip["findings"][0]["status"], "PQ_KEX_DISABLED")

            # 4. Clean PQ KEX with `=` delimiter
            cfg_clean = td / "clean.conf"
            cfg_clean.write_text("KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n", encoding="utf-8")
            r_clean = audit_openssh_posture(config_files=[str(cfg_clean)])
            self.assertTrue(r_clean["explicit_pq_config"])
            self.assertFalse(r_clean["legacy_kex_found"])

    def test_10_sarif_rules_descriptors_and_mosca_validation(self) -> None:
        with self.assertRaises(ValueError):
            evaluate_mosca_theorem(float("nan"), 3.0, 8.0)

        partial_mask = 0x3FFFF & ~(1 << 12)
        corr = run_exercise_suite(self.engine, enabled_mask=partial_mask)
        audit = {
            "cbom": {"directory": "/etc/ssl/certs", "quantum_vulnerable": 5},
            "mosca": evaluate_mosca_theorem(10.0, 3.0, 8.0),
            "openssh": {"legacy_kex_found": True, "findings": [{"file": "/etc/ssh/sshd_config", "status": "MIXED_WEAK", "detail": "KexAlgorithms mlkem768x25519-sha256,diffie-hellman-group14-sha1"}]},
        }
        sarif = json.loads(export_sarif_2_1_0(corr, audit))
        run0 = sarif["runs"][0]
        result_rule_ids = {r["ruleId"] for r in run0["results"]}
        driver_rule_ids = {r["id"] for r in run0["tool"]["driver"]["rules"]}
        self.assertEqual(result_rule_ids, driver_rule_ids)
        self.assertTrue({"PQC-01", "PQC-CBOM-001", "PQC-MOSCA-001", "PQC-SSH-001"}.issubset(result_rule_ids))

    def test_11_pass2_negative_space_comments_campaigns_and_atomic_io(self) -> None:
        # Bool-as-int and out-of-range enabled_mask must fail closed
        for bad_mask in (True, False, -1, 0x1_0000_0000):
            with self.assertRaises(ValueError):
                self.engine.correlate_tsv("", enabled_mask=bad_mask)
        with self.assertRaises(TypeError):
            self.engine.correlate_tsv(b"not-a-str")  # type: ignore[arg-type]

        # Empty stream & disabled mask must report 0.0 precision/recall/f1 (fail-closed)
        empty = self.engine.correlate_tsv("")
        self.assertEqual(empty["precision"], 0.0)
        self.assertEqual(empty["recall"], 0.0)
        self.assertEqual(empty["f1"], 0.0)

        disabled = run_exercise_suite(self.engine, enabled_mask=0)
        self.assertEqual(disabled["tp"], 0)
        self.assertEqual(disabled["fn"], 18)
        self.assertEqual(disabled["precision"], 0.0)
        self.assertEqual(disabled["recall"], 0.0)

        # Campaign selection edge cases: [] -> empty (not all 8), unknown ID -> ValueError
        self.assertEqual(build_tsv_from_campaigns([]), "")
        with self.assertRaises(ValueError):
            build_tsv_from_campaigns(["EX-99"])
        with self.assertRaises(ValueError):
            run_exercise_suite(self.engine, campaign_ids=["EX-DOES-NOT-EXIST"])

        # Mosca & CBOM negative-space argument guards
        for bad_arg in (True, False, -1.0, float("inf")):
            with self.assertRaises(ValueError):
                evaluate_mosca_theorem(bad_arg, 2.0, 8.0)  # type: ignore[arg-type]
        for bad_max in (True, -5):
            with self.assertRaises(ValueError):
                scan_local_cbom("/etc/ssl/certs", max_certs=bad_max)  # type: ignore[arg-type]

        # OpenSSH inline comment injection must NOT bypass weak-KEX detection
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            cfg_comment = td / "comment_bypass.conf"
            cfg_comment.write_text(
                "KexAlgorithms diffie-hellman-group14-sha1 # TODO migrate to mlkem768x25519-sha256\n",
                encoding="utf-8",
            )
            r_comment = audit_openssh_posture(config_files=[str(cfg_comment)])
            self.assertFalse(r_comment["explicit_pq_config"])
            self.assertTrue(r_comment["legacy_kex_found"])
            self.assertEqual(r_comment["findings"][0]["status"], "LEGACY_WEAK")

            # Atomic write creates exact content with 0o600 permissions and no leftover .tmp files
            vpq_out = td / "nested" / "sealed.vpq"
            atomic_write_bytes(vpq_out, b"VPQ1-ATOMIC-TEST", mode=0o600)
            self.assertEqual(vpq_out.read_bytes(), b"VPQ1-ATOMIC-TEST")
            self.assertEqual(vpq_out.stat().st_mode & 0o777, 0o600)
            self.assertEqual([p.name for p in vpq_out.parent.iterdir()], ["sealed.vpq"])

            # CLI export + CycloneDX serialNumber + SARIF KERN-HARDEN-001
            sarif_out = td / "out.sarif.json"
            cbom_out = td / "out.cbom.json"
            self.assertEqual(cli_main(["export", "--format", "cbom", "--out", str(cbom_out)]), 0)
            self.assertEqual(cli_main(["export", "--format", "sarif", "--out", str(sarif_out)]), 0)
            cdx = json.loads(cbom_out.read_text(encoding="utf-8"))
            self.assertTrue(cdx["serialNumber"].startswith("urn:uuid:"))

        # SARIF emits KERN-HARDEN-001 on failed mandatory kernel check
        corr = run_exercise_suite(self.engine)
        sarif_kern = json.loads(export_sarif_2_1_0(corr, {
            "cbom": {"quantum_vulnerable": 0},
            "mosca": {"breached": False},
            "openssh": {"legacy_kex_found": False},
            "openssl": {"ml_kem_768": True, "slh_dsa_128f": True},
            "kernel": {
                "checks": [
                    {"name": "ASLR (randomize_va_space)", "path": "/proc/sys/kernel/randomize_va_space", "value": "0", "expected": "2", "passed": False},
                    {"name": "Kernel FIPS Crypto Mode", "path": "/proc/sys/crypto/fips_enabled", "value": "0", "expected": "1", "passed": False},
                ]
            },
        }))
        kern_rules = [r["ruleId"] for r in sarif_kern["runs"][0]["results"]]
        self.assertEqual(kern_rules, ["KERN-HARDEN-001"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
