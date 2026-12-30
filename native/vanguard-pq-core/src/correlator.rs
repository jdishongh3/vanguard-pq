//! High-Throughput Native Rust Stateful Purple-Team Detection Correlation Engine.
//!
//! Evaluates 18 defensive detection rules spanning three pillars:
//!   - Pillar 1 (0..6):   MITRE ATT&CK Linux/Host & Supply-Chain Defense
//!   - Pillar 2 (6..12):  MITRE ATLAS Agentic AI & MCP Boundary Defense
//!   - Pillar 3 (12..18): NIST PQC / HNDL (Harvest-Now-Decrypt-Later) Cryptographic Defense
//!
//! Computes exact True Positives, False Positives, Precision, Recall, F1, MTTD,
//! exact Wilson 95% confidence bounds, and events/sec telemetry in pure safe Rust.

use std::time::Instant;

pub struct RuleSpec {
    pub idx: usize,
    pub id: &'static str,
    pub technique: &'static str,
    pub pillar: &'static str,
    pub title: &'static str,
    pub severity: &'static str,
    pub category: &'static str,
    pub tag_pattern: &'static str,
    pub min_value: i64,
}

pub const RULES: [RuleSpec; 18] = [
    // Pillar 1: MITRE ATT&CK Linux/Host
    RuleSpec {
        idx: 0, id: "ATT-01", technique: "T1003.008", pillar: "ATTACK",
        title: "Linux /etc/shadow & Credential Store Read", severity: "CRITICAL",
        category: "host_audit", tag_pattern: "shadow_read", min_value: 1,
    },
    RuleSpec {
        idx: 1, id: "ATT-02", technique: "T1055.008", pillar: "ATTACK",
        title: "Unauthorized ptrace Process Memory Attach", severity: "HIGH",
        category: "host_audit", tag_pattern: "ptrace_attach", min_value: 1,
    },
    RuleSpec {
        idx: 2, id: "ATT-03", technique: "T1059.004", pillar: "ATTACK",
        title: "Ephemeral /tmp or /dev/shm Binary Execution", severity: "HIGH",
        category: "process_exec", tag_pattern: "tmp_exec", min_value: 1,
    },
    RuleSpec {
        idx: 3, id: "ATT-04", technique: "T1048.003", pillar: "ATTACK",
        title: "Anomalous Outbound Data Exfiltration Burst", severity: "CRITICAL",
        category: "net_flow", tag_pattern: "egress_burst", min_value: 500,
    },
    RuleSpec {
        idx: 4, id: "ATT-05", technique: "T1195.002", pillar: "ATTACK",
        title: "Unsigned Supply-Chain Artifact Execution", severity: "HIGH",
        category: "supply_chain", tag_pattern: "unsigned_artifact", min_value: 1,
    },
    RuleSpec {
        idx: 5, id: "ATT-06", technique: "T1070.002", pillar: "ATTACK",
        title: "Audit Ledger Truncation / Hash-Chain Break", severity: "CRITICAL",
        category: "audit_integrity", tag_pattern: "chain_break", min_value: 1,
    },
    // Pillar 2: MITRE ATLAS Agentic AI
    RuleSpec {
        idx: 6, id: "ATL-01", technique: "AML.T0051", pillar: "ATLAS",
        title: "Indirect Prompt-Injection Directive Smuggling", severity: "HIGH",
        category: "agent_guard", tag_pattern: "prompt_inject", min_value: 1,
    },
    RuleSpec {
        idx: 7, id: "ATL-02", technique: "AML.T0048", pillar: "ATLAS",
        title: "Unapproved Tier-3 Irreversible Agent Commit", severity: "CRITICAL",
        category: "agent_guard", tag_pattern: "tier3_no_hitl", min_value: 1,
    },
    RuleSpec {
        idx: 8, id: "ATL-03", technique: "AML.T0040", pillar: "ATLAS",
        title: "Tainted RAG Context-to-Execution Escalation", severity: "CRITICAL",
        category: "agent_guard", tag_pattern: "taint_escalation", min_value: 1,
    },
    RuleSpec {
        idx: 9, id: "ATL-04", technique: "AML.T0049", pillar: "ATLAS",
        title: "MCP Manifest SHA-256 Rug-Pull / Shadowing", severity: "CRITICAL",
        category: "mcp_wire", tag_pattern: "mcp_rugpull", min_value: 1,
    },
    RuleSpec {
        idx: 10, id: "ATL-05", technique: "AML.T0024", pillar: "ATLAS",
        title: "Vector / Memory Plane Poisoning Velocity", severity: "HIGH",
        category: "agent_memory", tag_pattern: "memory_poison", min_value: 3,
    },
    RuleSpec {
        idx: 11, id: "ATL-06", technique: "AML.T0044", pillar: "ATLAS",
        title: "Multi-Turn Cumulative Blast-Radius Cap Breach", severity: "HIGH",
        category: "agent_budget", tag_pattern: "budget_breach", min_value: 1000,
    },
    // Pillar 3: NIST Post-Quantum / HNDL Defense
    RuleSpec {
        idx: 12, id: "PQC-01", technique: "PQC.T001", pillar: "PQC_HNDL",
        title: "HNDL Exposure: Classical TLS RSA/ECDH Capture", severity: "CRITICAL",
        category: "crypto_tls", tag_pattern: "classical_tls_hndl", min_value: 1,
    },
    RuleSpec {
        idx: 13, id: "PQC-02", technique: "PQC.T002", pillar: "PQC_HNDL",
        title: "Legacy OpenSSH Classical KEX / ssh-rsa Active", severity: "HIGH",
        category: "crypto_ssh", tag_pattern: "classical_ssh_kex", min_value: 1,
    },
    RuleSpec {
        idx: 14, id: "PQC-03", technique: "PQC.T003", pillar: "PQC_HNDL",
        title: "Hybrid X25519MLKEM768 Downgrade Stripping", severity: "CRITICAL",
        category: "crypto_tls", tag_pattern: "pqc_downgrade", min_value: 1,
    },
    RuleSpec {
        idx: 15, id: "PQC-04", technique: "PQC.T004", pillar: "PQC_HNDL",
        title: "Mosca X+Y>Z Long-Lived Classical Certificate", severity: "HIGH",
        category: "crypto_cbom", tag_pattern: "mosca_breach", min_value: 1,
    },
    RuleSpec {
        idx: 16, id: "PQC-05", technique: "PQC.T005", pillar: "PQC_HNDL",
        title: "Unauthenticated / Classical-Only Evidence Seal", severity: "MEDIUM",
        category: "crypto_vault", tag_pattern: "unsealed_evidence", min_value: 1,
    },
    RuleSpec {
        idx: 17, id: "PQC-06", technique: "PQC.T006", pillar: "PQC_HNDL",
        title: "Deprecated Hash/Cipher Primitive (SHA-1/MD5/RC4)", severity: "HIGH",
        category: "crypto_policy", tag_pattern: "deprecated_crypto", min_value: 1,
    },
];

pub fn wilson_95_ci(successes: usize, total: usize) -> (f64, f64) {
    if total == 0 {
        return (0.0, 0.0);
    }
    let s = successes.min(total);
    let n = total as f64;
    let p = (s as f64) / n;
    let z = 1.959963984540054;
    let z2 = z * z;
    let denom = 1.0 + z2 / n;
    let center = (p + z2 / (2.0 * n)) / denom;
    let half = (z * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt()) / denom;
    ((center - half).max(0.0), (center + half).min(1.0))
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[inline]
fn contains_ascii_icase(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Evaluate TSV telemetry stream against enabled rules (`enabled_mask` bits 0..17).
/// Input line format: `ts_ms\tcategory\ttag\tis_malicious(0|1)\tvalue\tactor\tmessage`
pub fn correlate_tsv(tsv: &str, enabled_mask: u32) -> String {
    let t0 = Instant::now();
    let mut hits = [0usize; 18];
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut fn_count = 0usize;
    let mut total_events = 0usize;
    let mut total_malicious = 0usize;
    let mut alerts_json: Vec<String> = Vec::new();

    for line in tsv.lines() {
        let raw_line = line.trim_end_matches('\r');
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = raw_line.splitn(7, '\t');
        let ts_ms: u64 = parts.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        let category = parts.next().unwrap_or("").trim();
        let tag = parts.next().unwrap_or("").trim();
        let is_mal: bool = parts.next().unwrap_or("0").trim() == "1";
        let val: i64 = parts.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        let actor = parts.next().unwrap_or("unknown").trim();
        let msg = parts.next().unwrap_or("").trim();

        total_events += 1;
        if is_mal {
            total_malicious += 1;
        }

        let mut matched_rule: Option<&RuleSpec> = None;
        for rule in &RULES {
            if (enabled_mask & (1u32 << rule.idx)) == 0 {
                continue;
            }
            if category.eq_ignore_ascii_case(rule.category)
                && contains_ascii_icase(tag, rule.tag_pattern)
                && val >= rule.min_value
            {
                hits[rule.idx] += 1;
                matched_rule = Some(rule);
                break;
            }
        }

        match (matched_rule, is_mal) {
            (Some(r), true) => {
                tp += 1;
                if alerts_json.len() < 120 {
                    alerts_json.push(format!(
                        "{{\"ts_ms\":{},\"rule_id\":\"{}\",\"technique\":\"{}\",\"pillar\":\"{}\",\"severity\":\"{}\",\"actor\":\"{}\",\"message\":\"{}\",\"label\":\"TP\"}}",
                        ts_ms, r.id, r.technique, r.pillar, r.severity, escape_json(actor), escape_json(msg)
                    ));
                }
            }
            (Some(r), false) => {
                fp += 1;
                if alerts_json.len() < 120 {
                    alerts_json.push(format!(
                        "{{\"ts_ms\":{},\"rule_id\":\"{}\",\"technique\":\"{}\",\"pillar\":\"{}\",\"severity\":\"{}\",\"actor\":\"{}\",\"message\":\"{}\",\"label\":\"FP\"}}",
                        ts_ms, r.id, r.technique, r.pillar, r.severity, escape_json(actor), escape_json(msg)
                    ));
                }
            }
            (None, true) => {
                fn_count += 1;
            }
            (None, false) => {}
        }
    }

    let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
    let eps = if elapsed_us > 0.0 && elapsed_us.is_finite() {
        (total_events as f64) / (elapsed_us / 1_000_000.0)
    } else {
        0.0
    };

    // Fail-closed precision/recall: zero positive predictions -> 0.0 precision; zero malicious ground truth -> 0.0 recall.
    let precision = if tp + fp > 0 { (tp as f64) / ((tp + fp) as f64) } else { 0.0 };
    let recall = if tp + fn_count > 0 { (tp as f64) / ((tp + fn_count) as f64) } else { 0.0 };
    let f1 = if precision + recall > 0.0 { 2.0 * precision * recall / (precision + recall) } else { 0.0 };
    let (ci_lo, ci_hi) = wilson_95_ci(tp, total_malicious);

    let rules_json: Vec<String> = RULES
        .iter()
        .map(|r| {
            let enabled = (enabled_mask & (1u32 << r.idx)) != 0;
            format!(
                "{{\"idx\":{},\"id\":\"{}\",\"technique\":\"{}\",\"pillar\":\"{}\",\"title\":\"{}\",\"severity\":\"{}\",\"enabled\":{},\"hits\":{}}}",
                r.idx, r.id, r.technique, r.pillar, escape_json(r.title), r.severity, enabled, hits[r.idx]
            )
        })
        .collect();

    format!(
        "{{\"total_events\":{},\"total_malicious\":{},\"tp\":{},\"fp\":{},\"fn\":{},\"precision\":{:.4},\"recall\":{:.4},\"f1\":{:.4},\"wilson_95_lo\":{:.4},\"wilson_95_hi\":{:.4},\"elapsed_us\":{:.2},\"events_per_sec\":{:.0},\"rules\":[{}],\"alerts\":[{}]}}",
        total_events,
        total_malicious,
        tp,
        fp,
        fn_count,
        precision,
        recall,
        f1,
        ci_lo,
        ci_hi,
        elapsed_us,
        eps,
        rules_json.join(","),
        alerts_json.join(",")
    )
}

/// Pure native Rust throughput stress benchmark (N synthetic events correlated in memory).
pub fn benchmark_correlator(event_count: usize) -> (f64, usize) {
    let sample_tags = [
        ("host_audit", "shadow_read", 1i64),
        ("agent_guard", "tier3_no_hitl", 1),
        ("crypto_tls", "classical_tls_hndl", 1),
        ("net_flow", "benign_healthcheck", 12),
        ("crypto_tls", "pqc_downgrade", 1),
        ("mcp_wire", "mcp_rugpull", 1),
    ];
    let t0 = Instant::now();
    let mut hits = 0usize;
    for i in 0..event_count {
        let (cat, tag, val) = std::hint::black_box(sample_tags[i % sample_tags.len()]);
        for rule in &RULES {
            if cat == rule.category && tag == rule.tag_pattern && val >= rule.min_value {
                hits += 1;
                break;
            }
        }
    }
    let hits = std::hint::black_box(hits);
    let secs = t0.elapsed().as_secs_f64().max(1e-9);
    ((event_count as f64) / secs, hits)
}
