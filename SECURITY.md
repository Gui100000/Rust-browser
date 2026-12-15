# Security Policy

This document defines the vulnerability disclosure policy, response SLAs, and supported scope for **Rust-browser** (`Gui100000/Rust-browser`). For the technical architecture of our runtime defenses (taint firewall, anti-loop circuit breaker, Zero-Token Sleep, and supply-chain rules), see [`docs/security.md`](./docs/security.md).

---

## 1. Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

To report a security vulnerability privately:

1. Use **GitHub Private Vulnerability Reporting** (Security Advisories) on this repository:
   - Navigate to `https://github.com/Gui100000/Rust-browser/security/advisories/new`
   - Select **Report a vulnerability** and provide the details listed below.
2. If Private Vulnerability Reporting is temporarily unavailable, contact the repository maintainers privately via GitHub (`@Gui100000`) to establish an encrypted channel before sharing exploit details.

### What to Include in Your Report

- Affected crate(s), module(s), or Cargo feature flags (e.g., `browser-core::taint`, `web-engine --features adblock`, `agent-mcp`).
- Steps to reproduce, minimal proof-of-concept input (HTML, TOML, URL, or MCP payload), and observed vs. expected behavior.
- Potential security impact (e.g., taint firewall bypass, Zero-Token Sleep bypass, SSRF/URL policy bypass, resource exhaustion, or supply-chain/FFI violation).
- Suggested remediation or patch, if available.

---

## 2. Response SLAs & Disclosure Process

We commit to the following target response timelines for valid security reports:

| Stage | Target SLA |
| --- | --- |
| **Initial Acknowledgment** | Within **3 business days** of report receipt. |
| **Triage & Severity Assessment** | Within **7 business days** (confirming reproducibility and severity). |
| **Status Updates** | At least every **14 days** while a fix is under active development. |
| **Fix & Coordinated Disclosure** | Target remediation within **30 days** for Critical/High issues and **60 days** for Medium/Low issues, coordinated with the reporter before public advisory publication. |

We follow **coordinated vulnerability disclosure**: we will not pursue legal action against researchers conducting good-faith security testing on local copies of the repository, and we will credit reporters in the published GitHub Security Advisory unless anonymity is requested.

---

## 3. Supported Versions & Phase Scope

Rust-browser is currently in pre-release development (**Phases 1–2 implemented on `main`; Phases 3–6 planned** — see [`docs/roadmap.md`](./docs/roadmap.md)):

| Branch / Phase | Supported | Security Scope |
| --- | :---: | --- |
| `main` (Phases 1–2) | **Yes** | `browser-core` (`DefaultTaintFirewall`, `TaintedValue<T>`, `NavigationPolicy`, `HandoffController` Zero-Token Sleep, `MerkleCircuitBreaker`), `web-engine` (`PureRustWebEngine`, `boa_engine` runtime limits, optional `adblock`), `file-normalizer`, `agent-mcp` (`SharedStateOrchestrator` bounds & URI validation), `browser-migrator`, `deny.toml` supply-chain rules. |
| Planned Phases 3–6 | **Not yet shipped** | Concrete `rmcp` network transports, live CDP/HTTP endpoints, GUI shell (`iced`/`egui`), OS keyring password decryption (`zeroize`), and local ML (`candle`/`symphonia`) are not yet implemented on `main`. |

---

## 4. Automated Supply-Chain & Security Controls

Every pull request and push to `main` is verified in [`.github/workflows/ci.yml`](./.github/workflows/ci.yml), and daily scheduled scans run in [`.github/workflows/security-watch.yml`](./.github/workflows/security-watch.yml) (`06:00 UTC` + `workflow_dispatch`):

- **`cargo-deny` (`deny.toml` — `cargo deny check advisories licenses bans sources`):** Denies RustSec security vulnerabilities, yanked crates, and transitive `unmaintained` crates (with explicit reason-documented transitive `unmaintained` exceptions and upstream upgrade triggers tracked for `rustls-rustcrypto`, `accesskit_unix`/`atspi`/`keyring` -> `zbus 6.0.0+`, and `egui-wgpu` -> `wgpu 31.0.1+`), enforces zero C/C++ `-sys` build/library traps, permissive licensing, isolated `MPL-2.0` exceptions, and `crates.io-index`-only dependency sources.
- **`cargo-audit`:** Independent second layer scanning `Cargo.lock` against the RustSec Advisory Database on every PR, push to `main`, and daily scheduled run.
- **Compliance, License Freshness & CI Parity Gate:** Verifies [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md), compliance documentation presence, `PrivacyConfig::default()` alignment, and `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state --self-test` opt-in feature/minimal-graph parity.

---

## 5. Related Documentation

- [`docs/security.md`](./docs/security.md) — Detailed technical security model (taint firewall, circuit breaker, Zero-Token Sleep, multi-tab isolation, and supply-chain governance).
- [`PRIVACY.md`](./PRIVACY.md) — Privacy policy, GDPR/CCPA notice, and external LLM data-sharing boundaries.
- [`ACCESSIBILITY.md`](./ACCESSIBILITY.md) — WCAG 2.2 accessibility status and Phase 4 `AccessKit` roadmap.
- [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md) — Complete third-party crate inventory and MPL-2.0 source-availability notices.
