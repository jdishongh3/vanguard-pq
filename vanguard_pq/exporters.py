"""Standards-Compliant Exporters: CycloneDX 1.6 CBOM, MITRE ATT&CK Navigator v4.5, SARIF 2.1.0 & Markdown."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from vanguard_pq import __version__
from vanguard_pq.exercises import RULE_REMEDIATION


def export_cyclonedx_cbom(audit: dict[str, Any]) -> str:
    cbom = audit.get("cbom", {})
    components = []
    for idx, cert in enumerate(cbom.get("certificates", [])[:100], start=1):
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
                    "primitive": "signature",
                    "parameterSetIdentifier": cert["algorithm"],
                    "classicalSecurityLevel": 128 if "256" in cert["algorithm"] or "2048" in cert["algorithm"] else 192,
                    "nistQuantumSecurityLevel": 0 if cert["quantum_status"] != "QUANTUM-SAFE" else 1,
                },
            },
        })

    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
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
    results = []
    # Report disabled/missed detection rules as purple-team coverage gaps
    for r in corr.get("rules", []):
        if not r.get("enabled", True):
            results.append({
                "ruleId": r["id"],
                "level": "error" if r["severity"] == "CRITICAL" else "warning",
                "message": {
                    "text": f"Purple-Team Blind Spot: {r['title']} ({r['technique']}) is DISABLED. "
                            f"Remediation: {RULE_REMEDIATION.get(r['id'], 'Enable detection rule.')}"
                },
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "detection-policy/rules.json"}}}],
            })

    # Report quantum-vulnerable CBOM summary if present
    vuln = audit.get("cbom", {}).get("quantum_vulnerable", 0)
    if vuln > 0:
        results.append({
            "ruleId": "PQC-CBOM-001",
            "level": "warning",
            "message": {
                "text": f"Detected {vuln} quantum-vulnerable classical X.509 certificates in "
                        f"{audit.get('cbom', {}).get('directory', '/etc/ssl/certs')}. "
                        "Schedule migration to NIST FIPS 204 ML-DSA / FIPS 205 SLH-DSA."
            },
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": audit.get("cbom", {}).get("directory", "/etc/ssl/certs")}}}],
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
            f"| `{r['id']}` | `{r['technique']}` | {r['pillar']} | {r['severity']} | "
            f"{'YES' if r['enabled'] else 'NO'} | {r['hits']} | {RULE_REMEDIATION.get(r['id'], '')} |"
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
