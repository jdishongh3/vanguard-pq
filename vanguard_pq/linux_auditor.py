"""Read-Only Local Linux Host Quantum-Readiness, Kernel Hardening & X.509 CBOM Auditor.

Strictly passive and read-only: inspects local OpenSSL PQC providers, local OpenSSH config
algorithms (including `.d/*.conf` drop-ins), local kernel sysctl/LSM security settings, and
local X.509 certificate stores (PEM bundles & DER, including NIST FIPS 204 ML-DSA & FIPS 205
SLH-DSA OIDs) to build a live Cryptographic Bill of Materials (CBOM) and Mosca's Theorem score.
"""

from __future__ import annotations

import math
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
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

# Official NIST FIPS 203 / 204 / 205 ASN.1 Object Identifiers (2.16.840.1.101.3.4.*)
NIST_PQC_OID_MAP: dict[str, str] = {
    # FIPS 204 ML-DSA
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    # FIPS 205 SLH-DSA (SHA2 & SHAKE)
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
    # FIPS 203 ML-KEM
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}

_MAX_SSH_CONFIG_BYTES = 1_048_576       # 1 MiB cap per SSH config file
_MAX_CERT_FILE_BYTES = 10_485_760       # 10 MiB cap per X.509 certificate / bundle file

_WEAK_SSH_KEX_RE = re.compile(
    r"^(?:diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)$",
    re.I,
)
_WEAK_SSH_SIG_RE = re.compile(r"^(?:ssh-rsa|ssh-dss)$", re.I)
_WEAK_SSH_CIPHER_RE = re.compile(r"^(?:3des-cbc|arcfour(?:128|256)?|aes128-cbc|aes192-cbc|aes256-cbc)$", re.I)
_WEAK_SSH_MAC_RE = re.compile(r"^(?:hmac-sha1(?:-96)?|hmac-md5(?:-96)?)$", re.I)


def _scrubbed_env() -> dict[str, str]:
    """Build a minimal deterministic environment for read-only system probes."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "LC_ALL": "C",
        "LANG": "C",
    }
    home = os.environ.get("HOME")
    if home:
        env["HOME"] = home
    return env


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

    env = _scrubbed_env()
    try:
        ver = subprocess.run([openssl, "version"], capture_output=True, text=True, check=False, timeout=15, env=env).stdout.strip()
        kems_raw = subprocess.run([openssl, "list", "-kem-algorithms"], capture_output=True, text=True, check=False, timeout=15, env=env).stdout
        sigs_raw = subprocess.run([openssl, "list", "-signature-algorithms"], capture_output=True, text=True, check=False, timeout=15, env=env).stdout
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {
            "installed": True,
            "version": f"probe error ({type(exc).__name__})",
            "kem_count": 0,
            "sig_count": 0,
            "kem_algorithms": [],
            "sig_algorithms": [],
            "ml_kem_768": False,
            "x25519_mlkem768": False,
            "ml_dsa_65": False,
            "slh_dsa_128f": False,
            "score": 0,
        }

    pq_kems = [ln.strip() for ln in kems_raw.splitlines() if re.search(r"ML-?KEM", ln, re.I)]
    pq_sigs = [ln.strip() for ln in sigs_raw.splitlines() if re.search(r"ML-?DSA|SLH-?DSA", ln, re.I)]

    ml_kem_768 = any(re.search(r"\bML-?KEM-?768\b", s, re.I) for s in pq_kems)
    x25519_mlkem768 = any(re.search(r"\bX25519MLKEM768\b", s, re.I) for s in pq_kems)
    ml_dsa_65 = any(re.search(r"\bML-?DSA-?65\b", s, re.I) for s in pq_sigs)
    slh_dsa_128f = any(re.search(r"\bSLH-?DSA-?SHAKE-?128f\b", s, re.I) for s in pq_sigs)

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


def _default_ssh_config_files() -> tuple[list[str], list[str]]:
    files: list[str] = ["/etc/ssh/sshd_config"]
    unreadable: list[str] = []
    for dropin_dir in (Path("/etc/ssh/sshd_config.d"), Path("/etc/ssh/ssh_config.d")):
        if dropin_dir.is_dir():
            try:
                files.extend(str(p) for p in sorted(dropin_dir.glob("*.conf")) if p.is_file())
            except OSError as exc:
                unreadable.append(f"{dropin_dir}: {exc.strerror or type(exc).__name__}")
    files.extend(["/etc/ssh/ssh_config", str(Path.home() / ".ssh" / "config")])
    return files, unreadable


def _strip_unquoted_comment(text: str) -> str:
    """Strip inline `#...` comments outside single/double quotes."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return text[:idx].rstrip()
    return text.rstrip()


def _parse_ssh_directive(line: str) -> tuple[str, str] | None:
    """Split an OpenSSH config line into `(directive_lower, value)` supporting whitespace, `=`, and inline comments."""
    cleaned = _strip_unquoted_comment(line).strip()
    if not cleaned:
        return None
    m = re.match(r"^([A-Za-z][A-Za-z0-9_-]*)(?:\s*=\s*|\s+)(.+)$", cleaned)
    if not m:
        return None
    return m.group(1).lower(), m.group(2).strip().strip('"').strip("'")


def audit_openssh_posture(config_files: list[str] | None = None) -> dict[str, Any]:
    ssh_bin = shutil.which("ssh")
    ssh_ver = ""
    supported_pq_kex: list[str] = []
    probe_errors: list[str] = []
    if ssh_bin:
        env = _scrubbed_env()
        try:
            v = subprocess.run([ssh_bin, "-V"], capture_output=True, text=True, check=False, timeout=15, env=env)
            ssh_ver = (v.stderr or v.stdout).strip()
            kex_out = subprocess.run([ssh_bin, "-Q", "kex"], capture_output=True, text=True, check=False, timeout=15, env=env).stdout
            for line in kex_out.splitlines():
                s = line.strip()
                if any(tok in s.lower() for tok in ("mlkem", "sntrup761")):
                    supported_pq_kex.append(s)
        except (subprocess.TimeoutExpired, OSError) as exc:
            err_msg = f"ssh probe failed ({type(exc).__name__})"
            ssh_ver = err_msg
            probe_errors.append(err_msg)

    if config_files is None:
        files_to_scan, unreadable_sources = _default_ssh_config_files()
    else:
        files_to_scan, unreadable_sources = list(config_files), []

    findings: list[dict[str, str]] = []
    explicit_pq_kex = False
    legacy_kex_found = False

    for cfg in files_to_scan:
        p = Path(cfg)
        if not p.is_file():
            continue
        try:
            if p.stat().st_size > _MAX_SSH_CONFIG_BYTES:
                unreadable_sources.append(f"{cfg}: exceeds {_MAX_SSH_CONFIG_BYTES} byte limit")
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            unreadable_sources.append(f"{cfg}: {exc.strerror or type(exc).__name__}")
            continue
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parsed = _parse_ssh_directive(line)
            if not parsed:
                continue
            key, val = parsed
            # OpenSSH list modifier: `-` removes algorithms (hardening), `+`/`^` append/prepend
            op = val[0] if val and val[0] in ("-", "+", "^") else ""
            raw_algos = val[1:] if op else val
            tokens = [tok.strip().lower() for tok in raw_algos.split(",") if tok.strip()]
            if not tokens:
                continue

            if key == "kexalgorithms":
                if op == "-":
                    # Removing PQ KEX explicitly is a downgrade risk; removing weak KEX is hardening!
                    if any("mlkem" in t or "sntrup761" in t for t in tokens):
                        legacy_kex_found = True
                        findings.append({"file": cfg, "status": "PQ_KEX_DISABLED", "detail": line})
                    continue

                has_pq = any("mlkem" in t or "sntrup761" in t for t in tokens)
                has_weak = any(_WEAK_SSH_KEX_RE.match(t) for t in tokens)
                if has_pq and has_weak:
                    explicit_pq_kex = True
                    legacy_kex_found = True
                    findings.append({"file": cfg, "status": "MIXED_WEAK", "detail": line})
                elif has_pq:
                    explicit_pq_kex = True
                    findings.append({"file": cfg, "status": "PQ_HYBRID", "detail": line})
                elif has_weak:
                    legacy_kex_found = True
                    findings.append({"file": cfg, "status": "LEGACY_WEAK", "detail": line})
                elif op == "":
                    # Explicit full KEX replacement with zero PQ algorithms
                    legacy_kex_found = True
                    findings.append({"file": cfg, "status": "CLASSICAL_ONLY", "detail": line})
            elif key in ("hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes"):
                if op == "-":
                    continue
                if any(_WEAK_SSH_SIG_RE.match(t) for t in tokens):
                    legacy_kex_found = True
                    findings.append({"file": cfg, "status": "LEGACY_WEAK", "detail": line})
            elif key == "ciphers":
                if op == "-":
                    continue
                if any(_WEAK_SSH_CIPHER_RE.match(t) for t in tokens):
                    legacy_kex_found = True
                    findings.append({"file": cfg, "status": "LEGACY_WEAK", "detail": line})
            elif key == "macs":
                if op == "-":
                    continue
                if any(_WEAK_SSH_MAC_RE.match(t) for t in tokens):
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
        "unreadable_configs": unreadable_sources,
        "probe_errors": probe_errors,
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


def _classify_cert_algorithm(cert: x509.Certificate) -> tuple[str, bool]:
    """Return `(canonical_algorithm_name, is_quantum_safe)` for any classical or NIST PQC X.509 cert."""
    pk_oid = getattr(cert, "public_key_algorithm_oid", None)
    oid_str = pk_oid.dotted_string if pk_oid is not None else ""
    if oid_str in NIST_PQC_OID_MAP:
        return NIST_PQC_OID_MAP[oid_str], True

    try:
        pub = cert.public_key()
    except UnsupportedAlgorithm:
        if oid_str:
            return f"OID:{oid_str}", False
        return "UNKNOWN", False

    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA-{pub.key_size}", False
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA-{pub.curve.name}", False
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", False
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", False
    if isinstance(pub, dsa.DSAPublicKey):
        return f"DSA-{pub.key_size}", False

    cls_name = type(pub).__name__
    up = cls_name.upper()
    if "MLDSA44" in up:
        return "ML-DSA-44", True
    if "MLDSA65" in up:
        return "ML-DSA-65", True
    if "MLDSA87" in up:
        return "ML-DSA-87", True
    if "MLDSA" in up or "SLHDSA" in up or "MLKEM" in up:
        return cls_name, True
    return cls_name, False


def _load_certs_from_bytes(raw: bytes) -> list[x509.Certificate]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        if b"BEGIN CERTIFICATE" in raw:
            loader = getattr(x509, "load_pem_x509_certificates", None)
            if loader is not None:
                return list(loader(raw))
            return [x509.load_pem_x509_certificate(raw)]
        return [x509.load_der_x509_certificate(raw)]


def scan_local_cbom(cert_dir: str = "/etc/ssl/certs", max_certs: int = 120) -> dict[str, Any]:
    """Scan local X.509 certificates (read-only, deduplicated by SHA-256) to produce a live CBOM."""
    if isinstance(max_certs, bool) or not isinstance(max_certs, int) or max_certs < 0:
        raise ValueError(f"max_certs must be a non-negative int, got {max_certs!r}")

    root = Path(cert_dir)
    entries: list[dict[str, Any]] = []
    algo_counts: dict[str, int] = {}
    seen_fps: set[bytes] = set()
    quantum_vulnerable = 0
    quantum_safe = 0
    skipped_files = 0
    now = datetime.now(timezone.utc)
    exists = root.is_dir()

    if exists and max_certs > 0:
        try:
            files = sorted(
                [p for p in root.iterdir() if p.is_file() and p.suffix.lower() in (".pem", ".crt", ".cer", ".der")],
                key=lambda p: p.name,
            )
        except OSError:
            files = []
        for path in files:
            if len(entries) >= max_certs:
                break
            try:
                if path.stat().st_size > _MAX_CERT_FILE_BYTES:
                    skipped_files += 1
                    continue
                raw = path.read_bytes()
                certs = _load_certs_from_bytes(raw)
            except Exception:
                skipped_files += 1
                continue

            for cert in certs:
                if len(entries) >= max_certs:
                    break
                try:
                    fp = cert.fingerprint(hashes.SHA256())
                    if fp in seen_fps:
                        continue
                    seen_fps.add(fp)

                    algo, q_safe = _classify_cert_algorithm(cert)

                    expiry = getattr(cert, "not_valid_after_utc", None)
                    if expiry is None:
                        expiry = cert.not_valid_after.replace(tzinfo=timezone.utc)
                    expired = expiry < now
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
                        "expired": expired,
                        "years_left": round(years_left, 1),
                        "quantum_status": "QUANTUM-SAFE" if q_safe else ("HNDL-CRITICAL" if years_left >= 5.0 else "MIGRATE"),
                    })
                except Exception:
                    skipped_files += 1
                    continue

    return {
        "directory": str(root),
        "exists": exists,
        "scanned": len(entries),
        "skipped_files": skipped_files,
        "quantum_vulnerable": quantum_vulnerable,
        "quantum_safe": quantum_safe,
        "algorithm_breakdown": algo_counts,
        "certificates": entries,
    }


def evaluate_mosca_theorem(shelf_life_x: float, migration_y: float, quantum_horizon_z: float) -> dict[str, Any]:
    """Mosca's Theorem: If X (data secrecy shelf life) + Y (migration time) > Z (CRQC arrival), HNDL risk is ACTIVE NOW."""
    vals: list[float] = []
    for name, val in (("shelf_life_x", shelf_life_x), ("migration_y", migration_y), ("quantum_horizon_z", quantum_horizon_z)):
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ValueError(f"{name} must be a non-negative real number, got {val!r}")
        fval = float(val)
        if not math.isfinite(fval) or fval < 0.0:
            raise ValueError(f"{name} must be finite and >= 0, got {val!r}")
        vals.append(fval)
    x_val, y_val, z_val = vals
    margin = z_val - (x_val + y_val)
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
        "x_shelf_life_years": x_val,
        "y_migration_years": y_val,
        "z_quantum_horizon_years": z_val,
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
