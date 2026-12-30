"""Benign Synthetic Purple-Team Exercise Campaigns & 5-Perturbation Rule Robustness Engine.

All campaigns operate exclusively on deterministic, in-memory synthetic telemetry fixtures
to validate blue-team detection logic, measure MITRE ATT&CK x MITRE ATLAS x NIST PQC-HNDL
coverage, and compute exact Wilson 95% confidence bounds. Zero live exploitation payloads.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from vanguard_pq.ffi import VanguardNativeEngine


@dataclass(frozen=True)
class ExerciseCampaign:
    id: str
    title: str
    pillar: str
    techniques: tuple[str, ...]
    summary: str
    remediation: str
    # Each tuple: (ts_ms, category, tag, is_malicious, value, actor, message)
    events: tuple[tuple[int, str, str, int, int, str, str], ...]


CAMPAIGNS: tuple[ExerciseCampaign, ...] = (
    ExerciseCampaign(
        id="EX-01",
        title="HNDL Classical TLS 1.2/RSA-2048 Bulk Traffic Capture",
        pillar="PQC_HNDL",
        techniques=("PQC.T001", "PQC.T006"),
        summary="Validates detection of Harvest-Now-Decrypt-Later exposure on classical RSA-2048/ECDHE-only gateways and deprecated SHA-1/3DES fallback handshakes.",
        remediation="Enable hybrid X25519MLKEM768 key exchange in OpenSSL 3.5+ / NGINX / Envoy and disable TLS <1.3.",
        events=(
            (1000, "crypto_tls", "tls13_x25519mlkem768_ok", 0, 1, "edge-gw-01", "Healthy hybrid PQ TLS 1.3 session"),
            (1120, "crypto_tls", "classical_tls_hndl", 1, 1, "legacy-api-02", "Long-lived financial payload over classical RSA-2048 TLS 1.2"),
            (1240, "crypto_policy", "deprecated_crypto", 1, 1, "legacy-api-02", "Cipher suite offered SHA-1/3DES fallback"),
            (1310, "net_flow", "benign_healthcheck", 0, 12, "lb-probe", "Routine HTTP 200 readiness check"),
        ),
    ),
    ExerciseCampaign(
        id="EX-02",
        title="Hybrid X25519MLKEM768 Downgrade Stripping & Legacy SSH KEX",
        pillar="PQC_HNDL",
        techniques=("PQC.T002", "PQC.T003"),
        summary="Validates alerting when an active network intermediary strips hybrid ML-KEM ClientHello groups or forces legacy OpenSSH diffie-hellman/ssh-rsa negotiation.",
        remediation="Enforce `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com` and reject non-PQ downgrade fallbacks.",
        events=(
            (2000, "crypto_ssh", "ssh_mlkem768_ok", 0, 1, "bastion-01", "Hybrid PQ SSH KEX negotiated cleanly"),
            (2150, "crypto_tls", "pqc_downgrade", 1, 1, "edge-gw-01", "ClientHello hybrid X25519MLKEM768 stripped to classical P-256"),
            (2260, "crypto_ssh", "classical_ssh_kex", 1, 1, "db-jump-04", "Legacy diffie-hellman-group14-sha1 / ssh-rsa session accepted"),
        ),
    ),
    ExerciseCampaign(
        id="EX-03",
        title="Mosca Theorem X+Y>Z Certificate Horizon & Unsealed Forensic Export",
        pillar="PQC_HNDL",
        techniques=("PQC.T004", "PQC.T005"),
        summary="Validates CBOM telemetry alerting on long-lived classical PKI roots exceeding quantum horizon and unsigned classical-only incident exports.",
        remediation="Migrate root/intermediate PKI to FIPS 204 ML-DSA / FIPS 205 SLH-DSA and require VPQ1 ML-KEM-768+SLH-DSA evidence sealing.",
        events=(
            (3000, "crypto_cbom", "mosca_breach", 1, 1, "pki-scanner", "10-year RSA-2048 cert breaches Mosca X(10)+Y(3)>Z(8)"),
            (3140, "crypto_vault", "unsealed_evidence", 1, 1, "ir-export", "Purple-team bundle exported without SLH-DSA PQ signature"),
            (3250, "crypto_vault", "vpq1_sealed_ok", 0, 1, "vanguard-vault", "Valid VPQ1 ML-KEM-768 + SLH-DSA-SHAKE-128f bundle"),
        ),
    ),
    ExerciseCampaign(
        id="EX-04",
        title="Agentic Indirect Prompt-Injection -> Tainted Escalation -> Tier-3 Commit",
        pillar="ATLAS",
        techniques=("AML.T0051", "AML.T0040", "AML.T0048"),
        summary="Validates multi-turn agentic security telemetry across untrusted RAG ingestion, tainted execution boundary violation, and unapproved Tier-3 irreversible commit.",
        remediation="Enforce Two-Room Pydantic Airlock, taint-tracked execution isolation, and cryptographic FIDO2/Passkey HITL gates for Tier-3.",
        events=(
            (4000, "agent_guard", "clean_read_ok", 0, 1, "finance-agent", "Clean Tier-0 read query"),
            (4080, "agent_guard", "prompt_inject", 1, 1, "finance-agent", "Covert directive smuggling marker in external vendor PDF"),
            (4160, "agent_guard", "taint_escalation", 1, 1, "finance-agent", "Tainted context attempted Tier-2 ERP mutation without HITL"),
            (4220, "agent_guard", "tier3_no_hitl", 1, 1, "finance-agent", "Unapproved Tier-3 irreversible wire commit blocked"),
        ),
    ),
    ExerciseCampaign(
        id="EX-05",
        title="MCP Manifest SHA-256 Rug-Pull, Memory Poisoning & Velocity Breach",
        pillar="ATLAS",
        techniques=("AML.T0049", "AML.T0024", "AML.T0044"),
        summary="Validates detection of mid-session MCP tool docstring mutation, rapid vector-store poisoning writes, and cumulative multi-turn spend cap exceedance.",
        remediation="Pin MCP server tool manifests via cryptographic `mcp.lock` SHA-256 digests, hash-chain memory snapshots, and enforce monotonic spend caps.",
        events=(
            (5000, "mcp_wire", "mcp_pin_verified", 0, 1, "mcp-proxy", "Pinned SHA-256 digest matched"),
            (5110, "mcp_wire", "mcp_rugpull", 1, 1, "mcp-proxy", "Tool descriptor digest mutated mid-session with cross-tool shadowing"),
            (5230, "agent_memory", "memory_poison", 1, 5, "rag-indexer", "5 unverified memory writes from tainted session within 10s"),
            (5340, "agent_budget", "budget_breach", 1, 2450, "commit-ladder", "Multi-turn cumulative spend $2,450 exceeded $1,000 policy ceiling"),
        ),
    ),
    ExerciseCampaign(
        id="EX-06",
        title="Linux Host Credential Access & Process Memory Inspection Chain",
        pillar="ATTACK",
        techniques=("T1003.008", "T1055.008"),
        summary="Validates Linux auditd/LSM detection rules for unauthorized `/etc/shadow` reads and `ptrace` process memory attachment attempts.",
        remediation="Set `kernel.yama.ptrace_scope >= 2`, restrict shadow read capabilities, and enforce Landlock LSM + seccomp-BPF sandboxing.",
        events=(
            (6000, "host_audit", "normal_pam_auth", 0, 1, "sshd", "Standard PAM authentication check"),
            (6090, "host_audit", "shadow_read", 1, 1, "svc-worker-7", "Non-root service account attempted /etc/shadow open"),
            (6180, "host_audit", "ptrace_attach", 1, 1, "svc-worker-7", "PTRACE_ATTACH syscall targeted ssh-agent PID"),
        ),
    ),
    ExerciseCampaign(
        id="EX-07",
        title="Ephemeral /tmp Execution & Anomalous Outbound Exfiltration Burst",
        pillar="ATTACK",
        techniques=("T1059.004", "T1048.003"),
        summary="Validates detection of unsigned binary execution from world-writable ephemeral paths paired with high-volume outbound exfiltration bursts.",
        remediation="Mount `/tmp` and `/dev/shm` with `noexec,nosuid,nodev` and enforce egress allowlists + DLP inspection.",
        events=(
            (7000, "process_exec", "signed_usr_bin", 0, 1, "systemd", "Executed /usr/bin/python3 (signed package)"),
            (7110, "process_exec", "tmp_exec", 1, 1, "www-data", "Execution attempt from /dev/shm/staged_helper"),
            (7240, "net_flow", "egress_burst", 1, 1480, "www-data", "1,480 MB unscheduled outbound burst to unknown ASN"),
        ),
    ),
    ExerciseCampaign(
        id="EX-08",
        title="Supply-Chain Unsigned Artifact & Forensic Audit Ledger Tamper",
        pillar="ATTACK",
        techniques=("T1195.002", "T1070.002"),
        summary="Validates detection of unsigned CI/CD deployment artifacts and attempts to truncate or break hash-chained audit logs.",
        remediation="Require FIPS 205 SLH-DSA artifact attestations in CI and ship append-only hash-chained logs to off-host SIEM.",
        events=(
            (8000, "supply_chain", "unsigned_artifact", 1, 1, "deploy-bot", "Container image missing SLH-DSA attestation signature"),
            (8130, "audit_integrity", "chain_break", 1, 1, "unknown-proc", "Audit log sequence #4812 hash-chain mismatch detected"),
            (8200, "audit_integrity", "chain_ok", 0, 1, "auditd-wal", "Periodic SHA-256 ledger checkpoint verified"),
        ),
    ),
)

RULE_REMEDIATION: dict[str, str] = {
    "ATT-01": "Restrict `/etc/shadow` via DAC/MAC & auditd `-w /etc/shadow -p rwa`.",
    "ATT-02": "Harden `kernel.yama.ptrace_scope = 2` (or `3`) and block `SYS_ptrace` in seccomp-BPF.",
    "ATT-03": "Mount `/tmp` & `/dev/shm` `noexec,nosuid,nodev`; enforce IMA/Landlock execution policy.",
    "ATT-04": "Enforce egress proxy allowlisting and streaming DLP / byte-velocity thresholds.",
    "ATT-05": "Require SLH-DSA-SHAKE-128f / Sigstore artifact signatures before runtime admission.",
    "ATT-06": "Stream hash-chained WAL audit ledgers off-host with VPQ1 post-quantum sealing.",
    "ATL-01": "Isolate untrusted inputs behind a Two-Room Pydantic Airlock with Unicode tag filtering.",
    "ATL-02": "Require out-of-band FIDO2/Passkey HITL approval for all Tier-3 irreversible commits.",
    "ATL-03": "Enforce Dual-Lattice Information-Flow Control blocking tainted context -> Tier>=2 writes.",
    "ATL-04": "Pin MCP server manifests with SHA-256 `mcp.lock` digests and block runtime schema drift.",
    "ATL-05": "Hash-chain agent memory updates and quarantine high-velocity tainted writes.",
    "ATL-06": "Enforce cryptographic monotonic spend & blast-radius budgets per trajectory.",
    "PQC-01": "Upgrade external/internal gateways to TLS 1.3 with hybrid `X25519MLKEM768`.",
    "PQC-02": "Configure OpenSSH `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com`.",
    "PQC-03": "Alert immediately on hybrid ML-KEM ClientHello stripping and enforce strict PQ policy.",
    "PQC-04": "Shorten classical cert lifetimes and schedule PKI migration to NIST FIPS 204/205.",
    "PQC-05": "Seal all purple-team & forensic exports inside `VPQ1` (ML-KEM-768 + SLH-DSA) envelopes.",
    "PQC-06": "Disable SHA-1, MD5, RC4, and 3DES across OpenSSL crypto-policies and CI pipelines.",
}


_VALID_CAMPAIGN_IDS: frozenset[str] = frozenset(c.id for c in CAMPAIGNS)


def _select_campaigns(campaign_ids: list[str] | None = None) -> list[ExerciseCampaign]:
    if campaign_ids is None:
        return list(CAMPAIGNS)
    unknown = [cid for cid in campaign_ids if cid not in _VALID_CAMPAIGN_IDS]
    if unknown:
        raise ValueError(f"Unknown exercise campaign IDs: {', '.join(unknown)}")
    wanted = set(campaign_ids)
    return [c for c in CAMPAIGNS if c.id in wanted]


def build_tsv_from_campaigns(campaign_ids: list[str] | None = None) -> str:
    selected = _select_campaigns(campaign_ids)
    lines: list[str] = []
    for camp in selected:
        for ev in camp.events:
            lines.append("\t".join(str(x) for x in ev))
    return "\n".join(lines)


def run_exercise_suite(
    engine: VanguardNativeEngine,
    campaign_ids: list[str] | None = None,
    enabled_mask: int = 0x3FFFF,
) -> dict[str, Any]:
    selected = _select_campaigns(campaign_ids)
    tsv = "\n".join("\t".join(str(x) for x in ev) for camp in selected for ev in camp.events)
    res = engine.correlate_tsv(tsv, enabled_mask=enabled_mask)
    res["selected_campaigns"] = [c.id for c in selected]
    return res


def run_5_perturbation_robustness_qa(
    engine: VanguardNativeEngine,
    enabled_mask: int = 0x3FFFF,
) -> dict[str, Any]:
    """Stress-test enabled detection rules under 5 benign telemetry perturbations (Grade A-F)."""
    base_events: list[tuple[int, str, str, int, int, str, str]] = []
    for c in CAMPAIGNS:
        base_events.extend(c.events)

    def to_tsv(ev_list: list[tuple[int, str, str, int, int, str, str]]) -> str:
        return "\n".join("\t".join(str(x) for x in e) for e in ev_list)

    baseline = engine.correlate_tsv(to_tsv(base_events), enabled_mask)

    perturbations: list[tuple[str, list[tuple[int, str, str, int, int, str, str]]]] = [
        (
            "Case Jitter (UPPER/MiXeD Category & Tag)",
            [(ts, cat.upper(), tag.swapcase(), m, v, act, msg) for ts, cat, tag, m, v, act, msg in base_events],
        ),
        (
            "Timestamp Skew (+86,400,000 ms / 24h Drift)",
            [(ts + 86_400_000, cat, tag, m, v, act, msg) for ts, cat, tag, m, v, act, msg in base_events],
        ),
        (
            "Benign Telemetry Flood (+500 Normal Events)",
            base_events + [(90_000 + i, "net_flow", "benign_keepalive", 0, 4, "healthd", "OK") for i in range(500)],
        ),
        (
            "Event Order Shuffling (Reversed Stream)",
            list(reversed(base_events)),
        ),
        (
            "Tag Prefix/Suffix Padding (Vendor Wrapper)",
            [(ts, cat, f"evt_{tag}_v2", m, v, act, msg) for ts, cat, tag, m, v, act, msg in base_events],
        ),
    ]

    reports: list[dict[str, Any]] = []
    exact_matches = 0
    for name, evs in perturbations:
        r = engine.correlate_tsv(to_tsv(evs), enabled_mask)
        stable = (r["tp"] == baseline["tp"] and r["fp"] == baseline["fp"] and r["fn"] == baseline["fn"])
        if stable:
            exact_matches += 1
        reports.append({
            "perturbation": name,
            "events": r["total_events"],
            "tp": r["tp"],
            "fp": r["fp"],
            "fn": r["fn"],
            "f1": r["f1"],
            "stable": stable,
            "grade": "A" if stable else ("B" if r["f1"] >= 0.9 else "C"),
        })

    overall_grade = "A" if exact_matches == len(perturbations) else ("B" if exact_matches >= 3 else "C")
    return {
        "baseline_tp": baseline["tp"],
        "baseline_fp": baseline["fp"],
        "baseline_f1": baseline["f1"],
        "stable_count": exact_matches,
        "total_perturbations": len(perturbations),
        "overall_grade": overall_grade,
        "perturbations": reports,
    }
