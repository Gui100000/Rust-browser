# Security Policy

This document defines the vulnerability disclosure policy, response SLAs, and supported security scope for **Rust-browser** (`Gui100000/Rust-browser`). For the technical architecture of our runtime defenses (taint firewall, circuit breaker, Zero-Token Sleep, and supply-chain rules), see [`docs/security.md`](./docs/security.md).

---

## 1. Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

To report a security vulnerability privately:

1. Use **GitHub Private Vulnerability Reporting** (Security Advisories) on this repository:
   - Navigate to `https://github.com/Gui100000/Rust-browser/security/advisories/new`
   - Select **Report a vulnerability** and provide the details listed below.
2. If Private Vulnerability Reporting is temporarily unavailable, contact the repository maintainers privately via GitHub (`@Gui100000`) to establish an encrypted channel before sharing exploit details.

### What to Include in Your Report

- Affected crate(s), platform host (`android/`), module(s), or Cargo feature flags (e.g., `browser-core::secure_fs`, `web-engine --features net`, `agent-mcp`, `browser-app-ffi`).
- Steps to reproduce, minimal proof-of-concept input (HTML, TOML, URL, CLI args, or MCP/CDP payload), and observed vs. expected behavior.
- Potential security impact (e.g., taint firewall bypass, Zero-Token Sleep bypass, SSRF/redirect/cookie bypass, path traversal, resource exhaustion, or FFI/supply-chain violation).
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

## 3. Supported Versions & Scope

Rust-browser is in active pre-release development (Phases 1–2 and Phases 3–5 core foundations are implemented on `main`; remaining Phases 3–6 milestones are planned — see [`docs/roadmap.md`](./docs/roadmap.md) and [`CHANGELOG.md`](./CHANGELOG.md)).

### Implemented (Verified on `main` — Supported)

All **9 workspace crates** declared in [`Cargo.toml`](./Cargo.toml) plus the **Android host shell** (`android/`) are in supported security scope on `main`:

| Component | Shipped Security Scope on `main` |
| --- | --- |
| `browser-core` | `DefaultTaintFirewall`, immutable `TaintedValue<T>`, IPv6 SSRF `NavigationPolicy`, `HandoffController` Zero-Token Sleep, `MerkleCircuitBreaker`, `TabContextRegistry` (`DualIsolated` default), `secure_fs` (`0o700`/`0o600` owner-only dirs/files, symlink/traversal guards, atomic writes), `redb` persistence (`tabs.redb`, `audit.redb`), opt-in `desktop-keyring` (`OsKeyringVault` via `keyring`/`oo7` + `zeroize`), and Ed25519 `updater` manifest verification. |
| `web-engine` | `PureRustWebEngine` (`html5ever`, `taffy`, worker-thread `boa_engine` limits, `wasmi 2.0` fuel/memory budgets), opt-in `net` Pure-Rust TLS (`rustls 0.23` + `rustls-rustcrypto` + `webpki-roots`, SSRF/DNS-rebinding/redirect hardening, RFC 6265bis cookie isolation, bounded decompression), optional `adblock` (`MPL-2.0` isolated), and `vector-render` (`vello_cpu`/`parley`). |
| `file-normalizer` | 4-channel normalization, `exact_copy` confinement, `metadata` magic-byte spoofing detection, opt-in `media` (`symphonia` audio decoding), and optional `documents`/`pdf`/`search`/`ocr` parsers. |
| `media-describer` | Async `MediaDescriber`, `MetadataFallbackDescriber`, taint provenance propagation, and opt-in local ML seams `ocr` (`ocrs`) and `candle` (`candle-core`). |
| `agent-mcp` | Sans-I/O `GovernanceCore`, sync/async orchestrators, `StdioMcpServer` fail-closed trust ceiling, loopback Streamable-HTTP MCP and RFC 6455 CDP WebSocket servers, `WasmiWasiSandbox`, `MultiAgentBridge` moderation/secret-redaction/bidi hardening, and `SessionHandoffWorkspace` trust bounds. |
| `browser-migrator` | `JsonPortableMigrator`, Argon2id + XChaCha20Poly1305 encrypted exports (`zeroize`), read-only SQLite 3 B-tree/WAL parser with cell-span budgets, `sqlparser` DDL, and `desktop-profiles` path-policy/TOCTOU hardening. |
| `browser-ui` | Fail-closed `SafetyPromptLayout` confirmation dialogs with bidi/control sanitization, `AccessKitBridge` (`0.25.2`), and opt-in `gui-wgpu` desktop shell (`WgpuEguiUiHost` using `egui`/`wgpu`/`winit` with tiered GPU adapter fallback). |
| `browser-app` | Embeddable `BrowserApp`, CLI flag/path/bidi validation, `--mcp-stdio`, `--mcp-http`, `--remote-debugging-port`, desktop HITL `--terminal-workdir`, `FileAuditSink`, TLS policy (ADR 0005), and signed HTTPS `updater` with atomic swap and rollback. |
| `browser-app-ffi` | Panic-safe `catch_unwind` C-ABI bridge (`rlib`, `staticlib`, `cdylib`) and C99 header (`include/browser_app_ffi.h`) with UTF-8/NUL validation and bounded assistive/navigation entrypoints. |
| `android/` | Android `.apk` host shell ([`android/build.gradle.kts`](./android/build.gradle.kts)), JNI bridge (`browser_jni.c`) bounds/exception/UTF-8 hardening, and `AccessibleViewportView.kt` RGBA sizing and TalkBack virtual tree. |

### Planned (Remaining Phases 3–6 — Not Yet Shipped)

- `anyrender_vello`/`blitz-dom` GPU web viewport composition in `browser-ui` / `web-engine`.
- Concrete `rmcp` transport crate integration alongside the shipped Pure-Rust MCP `2026-07-28` stdio and loopback HTTP servers.
- Concrete iOS VoiceOver (`UIAccessibility`) host shell wrapper consuming `browser-app-ffi`.
- Full Phase 6 offline ML model weights and end-to-end multimodal inference pipelines beyond the shipped `ocr` (`ocrs`) and `candle` (`candle-core`) feature seams.

---

## 4. Automated Supply-Chain & Security Controls

Every pull request and push to `main` is verified in [`.github/workflows/ci.yml`](./.github/workflows/ci.yml), daily scans run in [`.github/workflows/security-watch.yml`](./.github/workflows/security-watch.yml), and static analysis runs in [`.github/workflows/codeql.yml`](./.github/workflows/codeql.yml):

- **`cargo-deny` (`deny.toml`):** Runs `cargo deny check advisories licenses bans sources` to block RustSec advisories, yanked crates, C/C++ `-sys` build traps, non-allowlisted licenses, and non-`crates.io` sources (with reason-documented transitive `unmaintained` exceptions).
- **`cargo-audit`:** Independent second layer scanning `Cargo.lock` against the RustSec Advisory Database on PRs, pushes to `main`, and daily scheduled runs.
- **Compliance & Repo-State Sync (`tools/repo-tool`):** Runs unit tests, `generate-licenses --check`, `check-docs-sync` (enforcing 9-crate + `android/` scope parity, stale-claim rejection, `PrivacyConfig::default()` alignment, and line-length hygiene), and `audit-repo-state --self-test`.

---

## 5. Code Signing & Release Verification Policy

- **Reproducible CI Build Provenance:** Official prerelease and tagged release binaries are built directly from this public GitHub repository via GitHub Actions ([`.github/workflows/prerelease-windows-android.yml`](./.github/workflows/prerelease-windows-android.yml) and [`.github/workflows/release.yml`](./.github/workflows/release.yml)) and published alongside `SHA256SUMS.txt` checksums and Ed25519-signed `update-manifest.json` manifests (`updater` feature).
- **Windows Authenticode Code Signing (SignPath Foundation Onboarding):** Current Windows prerelease builds are **unsigned** while onboarding is in progress; verify `SHA256SUMS.txt` before running. Once active, official Windows releases will be signed via SignPath Foundation under maintainer approval. Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).
- **Android APK Signing Transparency:** Release Android APKs publish their signing certificate SHA-256 fingerprint in the release notes when signed with the release keystore, or are explicitly labeled as debug-signed or unsigned fallback builds.

---

## 6. Related Documentation

- [`docs/security.md`](./docs/security.md) — Detailed technical security model (taint firewall, circuit breaker, Zero-Token Sleep, multi-tab isolation, and supply-chain governance).
- [`PRIVACY.md`](./PRIVACY.md) — Privacy policy, telemetry disclosure, GDPR/CCPA notice, and external LLM data-sharing boundaries.
- [`ACCESSIBILITY.md`](./ACCESSIBILITY.md) — WCAG 2.2 accessibility status across desktop, web, FFI, and Android.
- [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md) — Auto-generated third-party crate inventory and MPL-2.0 source-availability notices.
