"""Standards-Compliant Exporters: CycloneDX 1.6 CBOM, MITRE ATT&CK Navigator v4.5, SARIF 2.1.0 & Markdown."""

from __future__ import annotations

import contextlib
import json
import os
import re
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vanguard_pq import __version__
from vanguard_pq.exercises import RULE_REMEDIATION


def atomic_write_bytes(path: Path, data: bytes, mode: int | None = None) -> None:
    """Crash-safe atomic write via sibling temp file, fsync, and os.replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_text(path: Path, text: str, mode: int | None = None) -> None:
    atomic_write_bytes(path, text.encode("utf-8"), mode=mode)


def _security_levels(algorithm: str, quantum_status: str) -> tuple[int, int]:
    """Return `(classical_bits, nist_quantum_level)` per NIST SP 800-57 & FIPS 203/204/205."""
    up = algorithm.upper()
    # Post-Quantum NIST standards
    if "ML-DSA-44" in up or "MLDSA44" in up:
        return (128, 2)
    if "ML-DSA-65" in up or "MLDSA65" in up:
        return (192, 3)
    if "ML-DSA-87" in up or "MLDSA87" in up:
        return (256, 5)
    if "SLH-DSA" in up or "SLHDSA" in up:
        if "256" in up:
            return (256, 5)
        if "192" in up:
            return (192, 3)
        return (128, 1)
    if "ML-KEM-512" in up or "MLKEM512" in up:
        return (128, 1)
    if "ML-KEM-768" in up or "MLKEM768" in up:
        return (192, 3)
    if "ML-KEM-1024" in up or "MLKEM1024" in up:
        return (256, 5)

    # Classical algorithms (NIST SP 800-57 Part 1 Rev. 5)
    q_lvl = 1 if quantum_status == "QUANTUM-SAFE" else 0
    if up.startswith("RSA-") or up.startswith("DSA-"):
        m = re.search(r"(\d+)", up)
        bits = int(m.group(1)) if m else 2048
        if bits >= 15360:
            return (256, q_lvl)
        if bits >= 7680:
            return (192, q_lvl)
        if bits >= 4096:
            return (152, q_lvl)
        if bits >= 3072:
            return (128, q_lvl)
        if bits >= 2048:
            return (112, q_lvl)
        return (80, q_lvl)
    if "ED25519" in up or "SECP256" in up or "PRIME256" in up or "P-256" in up:
        return (128, q_lvl)
    if "SECP384" in up or "P-384" in up:
        return (192, q_lvl)
    if "ED448" in up:
        return (224, q_lvl)
    if "SECP521" in up or "P-521" in up:
        return (256, q_lvl)
    return (128, q_lvl)


def _md_cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def export_cyclonedx_cbom(audit: dict[str, Any]) -> str:
    cbom = audit.get("cbom", {})
    components = []
    for idx, cert in enumerate(cbom.get("certificates", []), start=1):
        classical_bits, quantum_level = _security_levels(cert["algorithm"], cert["quantum_status"])
        primitive = "kem" if "ML-KEM" in cert["algorithm"].upper() else "signature"
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"cert-{idx:04d}",
            "name": cert["subject"],
            "properties": [
                {"name": "vanguard:file", "value": cert["file"]},
                {"name": "vanguard:expires", "value": cert["expires"]},
                {"name": "vanguard:quantum_status", "value": cert["quantum_status"]},
            ],
            "cryptoProperties": {
                "assetType": "certificate",
                "algorithmProperties": {
                    "primitive": primitive,
                    "parameterSetIdentifier": cert["algorithm"],
                    "classicalSecurityLevel": classical_bits,
                    "nistQuantumSecurityLevel": quantum_level,
                },
            },
        })

    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{"vendor": "jdishongh3", "name": "Vanguard-PQ", "version": __version__}],
            "component": {
                "type": "operating-system",
                "name": f"{audit.get('kernel', {}).get('hostname', 'linux')} ({audit.get('kernel', {}).get('kernel', '')})",
            },
        },
        "components": components,
    }
    return json.dumps(doc, indent=2)


def export_attack_navigator_layer(corr: dict[str, Any]) -> str:
    techniques = []
    for r in corr.get("rules", []):
        hits = r.get("hits", 0)
        enabled = r.get("enabled", True)
        score = 100 if (enabled and hits > 0) else (50 if enabled else 0)
        color = "#10b981" if (enabled and hits > 0) else ("#f59e0b" if enabled else "#ef4444")
        techniques.append({
            "techniqueID": r["technique"],
            "score": score,
            "color": color,
            "comment": f"{r['id']} ({r['pillar']}): {r['title']} | hits={hits} | enabled={enabled}",
            "enabled": enabled,
        })

    layer = {
        "name": "Vanguard-PQ Purple-Team ATT&CK x ATLAS x PQC-HNDL Coverage",
        "versions": {"attack": "15", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            f"Recall={corr.get('recall', 0)*100:.1f}%, Precision={corr.get('precision', 0)*100:.1f}%, "
            f"Wilson 95% CI=[{corr.get('wilson_95_lo', 0)*100:.1f}%, {corr.get('wilson_95_hi', 0)*100:.1f}%]"
        ),
        "techniques": techniques,
    }
    return json.dumps(layer, indent=2)


def export_sarif_2_1_0(corr: dict[str, Any], audit: dict[str, Any]) -> str:
    results: list[dict[str, Any]] = []
    rule_defs: dict[str, dict[str, Any]] = {}

    def register_rule(rule_id: str, short_desc: str, help_text: str) -> None:
        if rule_id not in rule_defs:
            rule_defs[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": short_desc},
                "help": {"text": help_text},
            }

    # 1. Report disabled/missed detection rules as purple-team coverage gaps
    for r in corr.get("rules", []):
        if not r.get("enabled", True):
            remed = RULE_REMEDIATION.get(r["id"], "Enable detection rule.")
            register_rule(r["id"], f"{r['title']} ({r['technique']})", remed)
            results.append({
                "ruleId": r["id"],
                "level": "error" if r["severity"] == "CRITICAL" else "warning",
                "message": {
                    "text": f"Purple-Team Blind Spot: {r['title']} ({r['technique']}) is DISABLED. "
                            f"Remediation: {remed}"
                },
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "detection-policy/rules.json"}}}],
            })

    # 2. Report quantum-vulnerable CBOM summary if present
    vuln = audit.get("cbom", {}).get("quantum_vulnerable", 0)
    if vuln > 0:
        cert_dir = audit.get("cbom", {}).get("directory", "/etc/ssl/certs")
        register_rule(
            "PQC-CBOM-001",
            "Quantum-Vulnerable Classical X.509 Certificates Detected",
            "Schedule PKI migration to NIST FIPS 204 ML-DSA or FIPS 205 SLH-DSA.",
        )
        results.append({
            "ruleId": "PQC-CBOM-001",
            "level": "warning",
            "message": {
                "text": f"Detected {vuln} quantum-vulnerable classical X.509 certificates in "
                        f"{cert_dir}. Schedule migration to NIST FIPS 204 ML-DSA / FIPS 205 SLH-DSA."
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": cert_dir}}}],
        })

    # 3. Report Mosca's Theorem breach if active
    mosca = audit.get("mosca", {})
    if mosca.get("breached"):
        register_rule(
            "PQC-MOSCA-001",
            "Mosca's Theorem (X + Y > Z) Harvest-Now-Decrypt-Later Horizon Breached",
            "Deploy hybrid ML-KEM-768 key exchange and shorten classical credential lifetimes immediately.",
        )
        results.append({
            "ruleId": "PQC-MOSCA-001",
            "level": "error" if mosca.get("margin_years", 0) <= -3.0 else "warning",
            "message": {
                "text": f"Mosca's Theorem breached (margin={mosca.get('margin_years')} yr): {mosca.get('urgency', 'HNDL ACTIVE')}."
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "crypto-policy/mosca-horizon.json"}}}],
        })

    # 4. Report legacy/weak OpenSSH configurations if discovered
    ssh = audit.get("openssh", {})
    if ssh.get("legacy_kex_found"):
        register_rule(
            "PQC-SSH-001",
            "Legacy or Weak OpenSSH Cryptographic Configuration Detected",
            "Enforce KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com and remove SHA-1/ssh-rsa.",
        )
        for fnd in ssh.get("findings", []):
            if fnd.get("status") != "PQ_HYBRID":
                results.append({
                    "ruleId": "PQC-SSH-001",
                    "level": "error" if fnd.get("status") in ("LEGACY_WEAK", "MIXED_WEAK", "PQ_KEX_DISABLED") else "warning",
                    "message": {"text": f"OpenSSH {fnd.get('status')}: {fnd.get('detail')}"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": fnd.get("file", "/etc/ssh/sshd_config")}}}],
                })

    # 5. Report failed mandatory Linux kernel hardening controls (excluding optional FIPS when user-space PQC active)
    kern = audit.get("kernel", {})
    ossl_pq_ready = bool(audit.get("openssl", {}).get("ml_kem_768") and audit.get("openssl", {}).get("slh_dsa_128f"))
    for chk in kern.get("checks", []):
        if chk.get("passed", True):
            continue
        if "FIPS" in chk.get("name", "") and ossl_pq_ready:
            continue
        register_rule(
            "KERN-HARDEN-001",
            "Linux Kernel Hardening Control Below Recommended Target",
            "Enforce ASLR=2, ptrace_scope>=1, kptr_restrict>=1, unprivileged_bpf_disabled>=1, and active LSM.",
        )
        results.append({
            "ruleId": "KERN-HARDEN-001",
            "level": "warning",
            "message": {
                "text": f"Kernel hardening gap: {chk.get('name')} observed={chk.get('value')} (expected {chk.get('expected')})."
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": chk.get("path", "/proc/sys/kernel")}}}],
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Vanguard-PQ",
                    "version": __version__,
                    "informationUri": "https://github.com/jdishongh3/vanguard-pq",
                    "rules": list(rule_defs.values()),
                }
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


def export_executive_markdown(
    corr: dict[str, Any],
    audit: dict[str, Any],
    interop: dict[str, Any] | None = None,
    bench: dict[str, Any] | None = None,
) -> str:
    lines = [
        "# Vanguard-PQ — Post-Quantum Purple-Team Executive Report",
        "",
        f"- **Generated (UTC):** `{audit.get('timestamp_utc', '')}`",
        f"- **Host:** `{audit.get('kernel', {}).get('hostname', 'linux')}` (`Linux {audit.get('kernel', {}).get('kernel', '')}`)",
        f"- **Overall PQ Readiness Score:** **{audit.get('overall_readiness_score', 0)} / 100**",
        f"- **Detection Coverage (Recall):** **{corr.get('recall', 0)*100:.1f}%** "
        f"(Wilson 95% CI: `[{corr.get('wilson_95_lo', 0)*100:.1f}%, {corr.get('wilson_95_hi', 0)*100:.1f}%]`, F1=`{corr.get('f1', 0):.4f}`)",
        f"- **CBOM Inventory:** `{audit.get('cbom', {}).get('scanned', 0)}` certificates scanned "
        f"(`{audit.get('cbom', {}).get('quantum_vulnerable', 0)}` classical vulnerable, `{audit.get('cbom', {}).get('quantum_safe', 0)}` PQ-safe)",
        "",
        "## Detection Rule Coverage Matrix (ATT&CK x ATLAS x PQC-HNDL)",
        "",
        "| Rule | Technique | Pillar | Severity | Enabled | Hits | Remediation |",
        "| :--- | :--- | :--- | :--- | :---: | ---: | :--- |",
    ]
    for r in corr.get("rules", []):
        lines.append(
            f"| `{_md_cell(r['id'])}` | `{_md_cell(r['technique'])}` | {_md_cell(r['pillar'])} | {_md_cell(r['severity'])} | "
            f"{'YES' if r['enabled'] else 'NO'} | {r['hits']} | {_md_cell(RULE_REMEDIATION.get(r['id'], ''))} |"
        )
    if interop:
        lines.extend([
            "",
            f"## OpenSSL Bilateral PQC Interop ({interop.get('openssl_version', 'N/A')})",
            "",
            f"- **Score:** `{interop.get('passed', 0)} / {interop.get('total', 4)}` bilateral checks passed",
        ])
        for c in interop.get("checks", []):
            lines.append(f"- **{'PASS' if c['passed'] else 'FAIL'}** `{c['id']}`: {c['name']} ({c['ms']} ms) — {c['detail']}")
    if bench:
        lines.extend([
            "",
            "## Native Zero-Dependency Rust Benchmarks",
            "",
            f"- **FIPS 203 ML-KEM-768:** KeyGen `{bench['mlkem768_keygen_us']} us` | Encaps `{bench['mlkem768_encaps_us']} us` | Decaps `{bench['mlkem768_decaps_us']} us`",
            f"- **FIPS 205 SLH-DSA-SHAKE-128f:** KeyGen `{bench['slhdsa_keygen_ms']} ms` | Sign `{bench['slhdsa_sign_ms']} ms` | Verify `{bench['slhdsa_verify_ms']} ms`",
            f"- **RFC 8439 ChaCha20-Poly1305 AEAD:** `{bench['aead_mb_per_sec']} MB/s`",
            f"- **18-Rule Stateful Correlator:** `{bench['correlator_eps']:,.0f} events/sec`",
        ])
    return "\n".join(lines) + "\n"
