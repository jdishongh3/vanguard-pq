# `vanguard-pq` — Post-Quantum Purple-Team Linux Desktop Workstation

[![CI](https://github.com/jdishongh3/vanguard-pq/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/vanguard-pq/actions/workflows/ci.yml)
![Platform](https://img.shields.io/badge/Linux-Native%20PyQt6%20Desktop%20GUI-38bdf8?logo=linux)
![Crypto](https://img.shields.io/badge/Rust%20Core-0%20External%20Crates-dea584?logo=rust)
![NIST PQC](https://img.shields.io/badge/NIST-FIPS%20203%20%2B%20FIPS%20205%20Verified-10b981)
![OpenSSL](https://img.shields.io/badge/OpenSSL%203.6.5-4%2F4%20Bilateral%20Interop-a78bfa)
![License](https://img.shields.io/badge/license-MIT-blue)

> **A complete, 6-workspace native Linux `PyQt6` desktop GUI toolkit for Post-Quantum Purple-Team Detection Engineering, Live Linux Quantum-Readiness & X.509 CBOM Auditing, and Quantum-Resistant Forensic Evidence Sealing — powered by a zero-dependency Rust native FFI engine (`libvanguard_pq.so`) implementing NIST FIPS 203 `ML-KEM-768`, NIST FIPS 205 `SLH-DSA-SHAKE-128f`, RFC 8439 `ChaCha20-Poly1305`, and a `69–81M events/sec` 18-rule ATT&CK × ATLAS × PQC-HNDL correlator.**

![Vanguard-PQ Linux Desktop GUI — Command Center & Live 18-Cell ATT&CK x ATLAS x PQC-HNDL Heatmap](docs/screenshots/ws1_command_heatmap.png)

| Interactive Portal | Description |
| :--- | :--- |
| **[Linux Desktop Showcase & Architecture](https://jdishongh3.github.io/vanguard-pq/)** | Interactive gallery of all 5 live-captured Linux `PyQt6` workspaces, dual-core Rust FFI architecture, and installation |
| **[Interactive Browser Heatmap & Mosca Lab](https://jdishongh3.github.io/vanguard-pq/workbench.html)** | Clickable 18-cell ATT&CK × ATLAS × PQC-HNDL coverage matrix, blind-spot simulator, Wilson 95% CI, and Mosca's Theorem ($X + Y > Z$) calculator |
| **[PQC Interop, Self-Audit & CBOM Report](https://jdishongh3.github.io/vanguard-pq/report.html)** | Live 4-way Rust ↔ OpenSSL 3.6.5 bilateral interop evidence, 7-vector self-audit, benchmarks, and live Kali Linux `/etc/ssl/certs` CBOM findings |

---

## Why `vanguard-pq` Is Different From Every Existing Purple-Team Tool

1. **True Dual-Standard Post-Quantum Cryptography From Scratch (Zero External Rust Crates!):**
   - Implements **NIST FIPS 203 `ML-KEM-768`** (lattice KEM, IND-CCA2 Fujisaki-Okamoto implicit rejection) **AND** **NIST FIPS 205 `SLH-DSA-SHAKE-128f`** (stateless hash-based signatures: WOTS+ + FORS + 22-layer Hypertree — zero lattice assumption!) **AND** **NIST FIPS 202 `SHA3/SHAKE`** **AND** **RFC 8439 `ChaCha20-Poly1305`** in `0`-dependency Rust (`native/vanguard-pq-core`).
   - **Verified Bit-Exact Bilaterally (`4 / 4 PASS`) Against System `OpenSSL 3.6.5`** across both directions of `ML-KEM-768` (`encap`/`decap`) and both directions of `SLH-DSA-SHAKE-128f` (`17,088 B` `sign`/`verify`)!
2. **6-Workspace Native Linux `PyQt6` Mission-Control GUI (Real Desktop App + `.desktop` Launcher):**
   - Custom HiDPI `QPainter` visualizations: circular arc telemetry gauges, interactive clickable **18-cell MITRE ATT&CK × MITRE ATLAS × NIST PQC-HNDL Heatmap**, and live **X.509 CBOM algorithm bar charts**.
   - Keyboard-driven (`Ctrl+1`..`Ctrl+6`, `Ctrl+R`, `Ctrl+S`), headless-testable (`QT_QPA_PLATFORM=offscreen`), plus unified CLI (`vanguard-pq gui|audit|exercise|interop|self-audit|bench|export`).
3. **Authenticate-Then-Decapsulate `.vpq` Post-Quantum Evidence Vault (`VPQ1`):**
   - Seals purple-team findings, CBOMs, and SARIF outputs using `ML-KEM-768` key encapsulation + `SHAKE256` KDF + `ChaCha20-Poly1305` AEAD + `SLH-DSA-SHAKE-128f` signature over header, AAD, KEM CT, and payload — verifying the stateless PQ signature *before* decapsulation!
4. **Live Read-Only Linux Quantum-Readiness & CycloneDX 1.6 CBOM Auditor:**
   - Passively audits local OpenSSL PQC providers (`ML-KEM-768`, `X25519MLKEM768`, `ML-DSA-65`, `SLH-DSA`), OpenSSH PQ KEX algorithms, Linux kernel controls (`ASLR`, `ptrace_scope`, `kptr_restrict`, `unprivileged_bpf_disabled`, `LSM`, `FIPS`), Mosca's Theorem ($X + Y > Z$), and local X.509 certificate stores (`/etc/ssl/certs`).

---

## Live Linux `PyQt6` Desktop GUI Gallery

### Workspace 3 — Read-Only Linux Host Quantum-Readiness, Kernel Hardening & X.509 CBOM Auditor
![Vanguard-PQ Workspace 3 — Linux PQC & CBOM Auditor](docs/screenshots/ws3_linux_cbom.png)

### Workspace 4 — Post-Quantum Evidence Vault (`VPQ1`: ML-KEM-768 + SLH-DSA-SHAKE-128f + ChaCha20-Poly1305)
![Vanguard-PQ Workspace 4 — Post-Quantum Evidence Vault](docs/screenshots/ws4_pq_vault.png)

### Workspace 5 — Live 4-Way Rust ↔ OpenSSL 3.6.5 Bilateral PQC Interop & Benchmark Lab
![Vanguard-PQ Workspace 5 — OpenSSL 3.6.5 Bilateral Interop](docs/screenshots/ws5_openssl_interop.png)

---

## Verified 4-Way Rust ↔ OpenSSL 3.6.5 Bilateral Interop (`4 / 4 PASS`)

| Check ID | Cross-Runtime Bilateral Verification | Measured Time | Verified Outcome |
| :--- | :--- | ---: | :--- |
| `OSSL-01` | **FIPS 203 `ML-KEM-768`:** Rust KeyGen → OpenSSL 3.6.5 Encaps → Rust Decaps | `4.86 ms` | **PASS** — Bit-exact 32B Shared Secret (`CT = 1,088 B`) |
| `OSSL-02` | **FIPS 203 `ML-KEM-768`:** OpenSSL 3.6.5 KeyGen → Rust Encaps → OpenSSL Decaps | `14.12 ms` | **PASS** — Bit-exact 32B Shared Secret (`EK = 1,184 B`) |
| `OSSL-03` | **FIPS 205 `SLH-DSA-SHAKE-128f`:** Rust Sign (`17,088 B`) → OpenSSL 3.6.5 Verify | `49.79 ms` | **PASS** — `Signature Verified Successfully` |
| `OSSL-04` | **FIPS 205 `SLH-DSA-SHAKE-128f`:** OpenSSL 3.6.5 Sign (`17,088 B`) → Rust Verify | `58.90 ms` | **PASS** — Rust FIPS 205 verifier accepted OpenSSL signature |

## Native Zero-Dependency Rust Benchmarks (`libvanguard_pq.so`, Linux x86_64)

| Primitive / Subsystem | Measured Performance | Artifact / Wire Size |
| :--- | ---: | :--- |
| **NIST FIPS 203 `ML-KEM-768` KeyGen / Encaps / Decaps** | `59.0 µs` / `59.3 µs` / `74.9 µs` | `EK = 1,184 B`, `DK = 2,400 B`, `CT = 1,088 B`, `SS = 32 B` |
| **NIST FIPS 205 `SLH-DSA-SHAKE-128f` KeyGen / Sign / Verify** | `1.71 ms` / `39.7 ms` / `2.35 ms` | `PK = 32 B`, `SK = 64 B`, `SIG = 17,088 B` (stateless) |
| **RFC 8439 `ChaCha20-Poly1305` AEAD** | `266.3 MB/s` | `12 B` nonce + `16 B` Poly1305 tag |
| **18-Rule ATT&CK × ATLAS × PQC-HNDL Stateful Correlator** | `69.6M – 81.3M events/sec` | `18/18` detections (`F1 = 1.000`, 5-Perturbation **Grade A**) |

---

## Linux Quickstart & Desktop Installation

```bash
# 1. Clone and install (builds zero-dep Rust libvanguard_pq.so & registers .desktop launcher, zero sudo!)
git clone https://github.com/jdishongh3/vanguard-pq.git
cd vanguard-pq
./install.sh

# 2. Launch the 6-workspace native Linux PyQt6 desktop GUI
vanguard-pq gui

# 3. Or run headless / CI / SOC automation CLI subcommands
./bin/vanguard-pq self-audit                    # 7-vector Rust cryptographic self-audit
./bin/vanguard-pq interop                       # 4-way live Rust <-> OpenSSL 3.6.5 bilateral PQC interop
./bin/vanguard-pq audit                         # Read-only Linux PQC, OpenSSH, kernel & X.509 CBOM audit
./bin/vanguard-pq exercise                      # All 8 synthetic purple-team campaigns + 5-perturbation QA
./bin/vanguard-pq bench                         # Native Rust PQC & correlator benchmarks
./bin/vanguard-pq export --format cbom          # Export CycloneDX 1.6 CBOM JSON
./bin/vanguard-pq export --format navigator     # Export MITRE ATT&CK Navigator v4.5 Layer JSON
./bin/vanguard-pq export --format sarif         # Export SARIF 2.1.0 security findings

# 4. Run full automated Rust + Headless PyQt6 GUI test suite
(cd native/vanguard-pq-core && cargo test --release)
QT_QPA_PLATFORM=offscreen PYTHONPATH=. python3 -m unittest discover -s tests -v
```

---

## Layer 18 in the 19-Layer Enterprise AI & Post-Quantum Security Architecture

`vanguard-pq` crowns Jacob William Dishongh's (**[@jdishongh3](https://github.com/jdishongh3)**) open-source vertical security stack accompanying *The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security* (149 pp., ISBN `979-8-1541-3749-9`), unifying **bare-metal assembly crypto (`sigil-asm`, `lattice-asm`)**, **kernel & VM sandboxes (`agentcage`, `ironvm-c`, `laminar-cpp`)**, **post-quantum zk-STARKs (`zk-trajectory`)**, **blind FHE (`blindgate-fhe`)**, and **NIST PQC Trinity (`trinity-pqc`)** into a **native Linux Post-Quantum Purple-Team Desktop Workstation (`vanguard-pq`)**.
