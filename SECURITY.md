# Security Policy & Defensive Purple-Team Scope

## Strictly Defensive Design

`vanguard-pq` (`https://github.com/jdishongh3/vanguard-pq`) is a **strictly defensive Linux purple-team workstation** for detection engineering, post-quantum cryptographic migration auditing (HNDL readiness & CycloneDX 1.6 CBOM generation), and quantum-resistant forensic evidence sealing (`VPQ1` envelopes).

By design, this toolkit:
- **Contains zero offensive exploit payloads, shellcode, C2 tooling, or active network scanners.**
- Executes all 8 purple-team exercise campaigns against **deterministic, in-memory synthetic telemetry fixtures** to validate blue-team detection rules, Wilson 95% confidence bounds, and 5-perturbation robustness.
- Performs all Linux host checks (OpenSSL providers, OpenSSH config, `/proc/sys/...` kernel controls, and local X.509 certificate stores) strictly **read-only**.

## Reporting a Vulnerability

If you discover a defect in any cryptographic implementation (`keccak.rs`, `aead.rs`, `mlkem768.rs`, `slhdsa.rs`, `vault.rs`) or FFI boundary (`ffi.rs`), please open a private GitHub Security Advisory at `https://github.com/jdishongh3/vanguard-pq/security/advisories/new`.
