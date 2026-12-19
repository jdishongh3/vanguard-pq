"""Read-Only Local Linux Host Quantum-Readiness, Kernel Hardening & X.509 CBOM Auditor.

Strictly passive and read-only: inspects local OpenSSL PQC providers, local OpenSSH config
algorithms, local kernel sysctl/LSM security settings, and local X.509 certificate stores
to build a live Cryptographic Bill of Materials (CBOM) and Mosca's Theorem urgency score.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa


def _read_sysctl(path: str) -> str | None:
    p = Path(path)
    try:
        return p.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return None


def audit_openssl_pqc() -> dict[str, Any]:
    openssl = shutil.which("openssl")
    if not openssl:
        return {
            "installed": False,
            "version": "not installed",
            "kem_algorithms": [],
            "sig_algorithms": [],
            "ml_kem_768": False,
            "x25519_mlkem768": False,
            "ml_dsa_65": False,
            "slh_dsa_128f": False,
            "score": 0,
        }

    ver = subprocess.run([openssl, "version"], capture_output=True, text=True, check=False).stdout.strip()
    kems_raw = subprocess.run([openssl, "list", "-kem-algorithms"], capture_output=True, text=True, check=False).stdout
    sigs_raw = subprocess.run([openssl, "list", "-signature-algorithms"], capture_output=True, text=True, check=False).stdout

    pq_kems = [ln.strip() for ln in kems_raw.splitlines() if re.search(r"ML-KEM|MLKEM", ln, re.I)]
    pq_sigs = [ln.strip() for ln in sigs_raw.splitlines() if re.search(r"ML-DSA|MLDSA|SLH-DSA|SLHDSA", ln, re.I)]

    ml_kem_768 = any("ML-KEM-768" in s for s in pq_kems)
    x25519_mlkem768 = any("X25519MLKEM768" in s for s in pq_kems)
    ml_dsa_65 = any("ML-DSA-65" in s for s in pq_sigs)
    slh_dsa_128f = any("SLH-DSA-SHAKE-128f" in s for s in pq_sigs)

    score = 0
    if ml_kem_768:
        score += 30
    if x25519_mlkem768:
        score += 25
    if ml_dsa_65:
        score += 25
    if slh_dsa_128f:
        score += 20

    return {
        "installed": True,
        "version": ver,
        "kem_count": len(pq_kems),
        "sig_count": len(pq_sigs),
        "kem_algorithms": pq_kems[:12],
        "sig_algorithms": pq_sigs[:16],
        "ml_kem_768": ml_kem_768,
        "x25519_mlkem768": x25519_mlkem768,
        "ml_dsa_65": ml_dsa_65,
        "slh_dsa_128f": slh_dsa_128f,
        "score": score,
    }


def audit_openssh_posture() -> dict[str, Any]:
    ssh_bin = shutil.which("ssh")
    ssh_ver = ""
    supported_pq_kex: list[str] = []
    if ssh_bin:
        v = subprocess.run([ssh_bin, "-V"], capture_output=True, text=True, check=False)
        ssh_ver = (v.stderr or v.stdout).strip()
        kex_out = subprocess.run([ssh_bin, "-Q", "kex"], capture_output=True, text=True, check=False).stdout
        for line in kex_out.splitlines():
            s = line.strip()
            if any(tok in s.lower() for tok in ("mlkem", "sntrup761")):
                supported_pq_kex.append(s)

    config_files = ["/etc/ssh/sshd_config", "/etc/ssh/ssh_config", str(Path.home() / ".ssh" / "config")]
    findings: list[dict[str, str]] = []
    explicit_pq_kex = False
    legacy_kex_found = False

    for cfg in config_files:
        p = Path(cfg)
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            low = line.lower()
            if low.startswith("kexalgorithms"):
                if "mlkem" in low or "sntrup761" in low:
                    explicit_pq_kex = True
                    findings.append({"file": cfg, "status": "PQ_HYBRID", "detail": line})
                else:
                    legacy_kex_found = True
                    findings.append({"file": cfg, "status": "CLASSICAL_ONLY", "detail": line})
            elif "ssh-rsa" in low or "diffie-hellman-group1" in low:
                legacy_kex_found = True
                findings.append({"file": cfg, "status": "LEGACY_WEAK", "detail": line})

    if supported_pq_kex and not legacy_kex_found:
        status = "HYBRID_PQ_CAPABLE"
        score = 95 if explicit_pq_kex else 80
    elif supported_pq_kex and legacy_kex_found:
        status = "MIXED_NEEDS_HARDENING"
        score = 55
    else:
        status = "CLASSICAL_ONLY"
        score = 25

    return {
        "ssh_version": ssh_ver or "not detected",
        "supported_pq_kex": supported_pq_kex,
        "explicit_pq_config": explicit_pq_kex,
        "legacy_kex_found": legacy_kex_found,
        "status": status,
        "score": score,
        "findings": findings,
    }


def audit_linux_kernel_hardening() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add_check(name: str, path: str, expected_desc: str, ok_fn) -> None:
        val = _read_sysctl(path)
        if val is None:
            checks.append({"name": name, "path": path, "value": "unreadable/N/A", "expected": expected_desc, "passed": False})
        else:
            checks.append({"name": name, "path": path, "value": val, "expected": expected_desc, "passed": bool(ok_fn(val))})

    add_check("ASLR (randomize_va_space)", "/proc/sys/kernel/randomize_va_space", "2 (Full ASLR)", lambda v: v == "2")
    add_check("Yama ptrace_scope", "/proc/sys/kernel/yama/ptrace_scope", ">= 1 (Restricted ptrace)", lambda v: v.isdigit() and int(v) >= 1)
    add_check("Kernel Pointer Restriction", "/proc/sys/kernel/kptr_restrict", ">= 1", lambda v: v.isdigit() and int(v) >= 1)
    add_check("Unprivileged eBPF Disabled", "/proc/sys/kernel/unprivileged_bpf_disabled", ">= 1", lambda v: v.isdigit() and int(v) >= 1)
    add_check("Linux Security Modules (LSM)", "/sys/kernel/security/lsm", "landlock / apparmor / selinux", lambda v: any(m in v for m in ("landlock", "apparmor", "selinux")))
    add_check("Kernel FIPS Crypto Mode", "/proc/sys/crypto/fips_enabled", "1 (or PQC user-space)", lambda v: v == "1")

    passed = sum(1 for c in checks if c["passed"])
    score = int(round((passed / max(len(checks), 1)) * 100))
    return {
        "hostname": platform.node(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "passed": passed,
        "total": len(checks),
        "score": score,
        "checks": checks,
    }


def scan_local_cbom(cert_dir: str = "/etc/ssl/certs", max_certs: int = 120) -> dict[str, Any]:
    """Scan local X.509 certificates (read-only) to produce a live Quantum-Migration CBOM."""
    root = Path(cert_dir)
    entries: list[dict[str, Any]] = []
    algo_counts: dict[str, int] = {}
    quantum_vulnerable = 0
    quantum_safe = 0
    now = datetime.now(timezone.utc)

    if root.is_dir():
        files = sorted(
            [p for p in root.iterdir() if p.is_file() and p.suffix.lower() in (".pem", ".crt", ".cer")],
            key=lambda p: p.name,
        )
        for path in files:
            if len(entries) >= max_certs:
                break
            try:
                raw = path.read_bytes()
                if b"BEGIN CERTIFICATE" not in raw:
                    continue
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    cert = x509.load_pem_x509_certificate(raw)
                pub = cert.public_key()
                if isinstance(pub, rsa.RSAPublicKey):
                    algo = f"RSA-{pub.key_size}"
                    q_safe = False
                elif isinstance(pub, ec.EllipticCurvePublicKey):
                    algo = f"ECDSA-{pub.curve.name}"
                    q_safe = False
                elif isinstance(pub, ed25519.Ed25519PublicKey):
                    algo = "Ed25519"
                    q_safe = False
                elif isinstance(pub, ed448.Ed448PublicKey):
                    algo = "Ed448"
                    q_safe = False
                elif isinstance(pub, dsa.DSAPublicKey):
                    algo = f"DSA-{pub.key_size}"
                    q_safe = False
                else:
                    algo = type(pub).__name__
                    q_safe = "MLDSA" in algo.upper() or "SLHDSA" in algo.upper()

                expiry = getattr(cert, "not_valid_after_utc", None)
                if expiry is None:
                    expiry = cert.not_valid_after.replace(tzinfo=timezone.utc)
                years_left = max(0.0, (expiry - now).days / 365.25)

                subject_cn = ""
                try:
                    attrs = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
                    subject_cn = attrs[0].value if attrs else cert.subject.rfc4514_string()[:48]
                except Exception:
                    subject_cn = path.name

                if q_safe:
                    quantum_safe += 1
                else:
                    quantum_vulnerable += 1
                algo_counts[algo] = algo_counts.get(algo, 0) + 1

                entries.append({
                    "file": path.name,
                    "subject": str(subject_cn)[:56],
                    "algorithm": algo,
                    "expires": expiry.strftime("%Y-%m-%d"),
                    "years_left": round(years_left, 1),
                    "quantum_status": "QUANTUM-SAFE" if q_safe else ("HNDL-CRITICAL" if years_left >= 5.0 else "MIGRATE"),
                })
            except Exception:
                continue

    return {
        "directory": str(root),
        "scanned": len(entries),
        "quantum_vulnerable": quantum_vulnerable,
        "quantum_safe": quantum_safe,
        "algorithm_breakdown": algo_counts,
        "certificates": entries,
    }


def evaluate_mosca_theorem(shelf_life_x: float, migration_y: float, quantum_horizon_z: float) -> dict[str, Any]:
    """Mosca's Theorem: If X (data secrecy shelf life) + Y (migration time) > Z (CRQC arrival), HNDL risk is ACTIVE NOW."""
    margin = quantum_horizon_z - (shelf_life_x + migration_y)
    breached = margin < 0
    if margin <= -3.0:
        urgency = "CRITICAL (HNDL ACTIVE NOW)"
    elif margin < 0.0:
        urgency = "HIGH (START MIGRATION IMMEDIATELY)"
    elif margin <= 2.0:
        urgency = "ELEVATED (NARROW WINDOW)"
    else:
        urgency = "MANAGED (ON TRACK)"
    return {
        "x_shelf_life_years": shelf_life_x,
        "y_migration_years": migration_y,
        "z_quantum_horizon_years": quantum_horizon_z,
        "margin_years": round(margin, 1),
        "breached": breached,
        "urgency": urgency,
    }


def run_full_linux_posture_audit(cert_dir: str = "/etc/ssl/certs", max_certs: int = 80) -> dict[str, Any]:
    ossl = audit_openssl_pqc()
    ssh = audit_openssh_posture()
    kern = audit_linux_kernel_hardening()
    cbom = scan_local_cbom(cert_dir=cert_dir, max_certs=max_certs)
    mosca = evaluate_mosca_theorem(shelf_life_x=10.0, migration_y=3.0, quantum_horizon_z=8.0)

    overall_pq_score = int(round(0.45 * ossl["score"] + 0.30 * ssh["score"] + 0.25 * kern["score"]))
    return {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "overall_readiness_score": overall_pq_score,
        "openssl": ossl,
        "openssh": ssh,
        "kernel": kern,
        "cbom": cbom,
        "mosca": mosca,
        "uid": os.getuid(),
    }
