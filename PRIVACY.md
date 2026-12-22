# Privacy Policy & Data Flow Disclosure

This document describes how **Rust-browser** (`Gui100000/Rust-browser`) handles local data, network and update traffic, external AI/LLM payloads, telemetry, privacy flags, and regulatory rights under **GDPR** (EU/UK) and **CCPA/CPRA** (California).

> **Implemented (Verified on `main`):** Rust-browser ships zero built-in telemetry, opt-in Pure-Rust HTTP/HTTPS fetching (`net`, overridable via `--offline`), signed HTTPS updates (`updater` + `net`), loopback MCP/CDP servers, `redb` profile persistence (`tabs.redb`, `audit.redb`), `secure_fs` owner-only storage, opt-in OS keyring storage (`desktop-keyring`), `SafetyPromptLayout` consent dialogs, and default `desktop-profiles` migration.
>
> **Planned (Remaining Phases 3–6):** Enabling `DNT: 1` header emission by default, GPU web viewport composition (`anyrender_vello`/`blitz-dom`), concrete `rmcp` transport integration, an iOS host shell wrapper, and full Phase 6 offline ML model pipelines remain planned (see [`docs/roadmap.md`](./docs/roadmap.md) and [`CHANGELOG.md`](./CHANGELOG.md)).

---

## 1. Telemetry & Analytics

- **Zero Built-In Telemetry:** Rust-browser collects **no** usage analytics, crash reports, behavioral tracking, or remote diagnostics.
- **No Remote Phone-Home:** Neither the 9 workspace crates nor the `browser-app` CLI transmit telemetry to project maintainers or third-party analytics endpoints.
- **User-Initiated Network Transfers Only:** Rust-browser does not transfer telemetry or user data to third-party networked systems unless explicitly requested or configured by the user or operator (such as navigating to a URL with `--features net`, invoking `--check-update`/`--apply-update`, or connecting an external MCP/CDP/LLM client).

---

## 2. Network, Transport & Local Storage Surfaces (Implemented on `main`)

Rust-browser orchestrates three operating modes (`HumanGui`, `AutonomousAgent`, and `HeadlessGrounding`) over shared browser state. The table below separates local processing from outbound or loopback data flows:

| Surface | Implemented Behavior on `main` | Data Boundary & Controls |
| --- | --- | --- |
| **Live HTTP/HTTPS (`net`)** | Opt-in Pure-Rust HTTP/1.1 & HTTPS client (`rustls 0.23`, `rustls-rustcrypto`, `webpki-roots`) in `web-engine` with SSRF/DNS-rebinding guards, redirect hardening, bounded decompression, and RFC 6265bis cookie isolation. | Disabled unless compiled with `--features net`; live fetching can be disabled at runtime via `--offline` in [`crates/browser-app/src/main.rs`](./crates/browser-app/src/main.rs). |
| **Signed HTTPS Updater (`updater`, `net`)** | `--check-update`, `--apply-update`, `--rollback-update`, and `--update-channel <stable\|prerelease>` fetch Ed25519-signed manifests and binaries over HTTPS from GitHub Releases ([`crates/browser-app/src/updater/mod.rs`](./crates/browser-app/src/updater/mod.rs)). | Runs only on explicit CLI invocation; verifies Ed25519 signatures, SHA-256 digests, and HTTPS URLs before staging atomic swaps. |
| **Loopback MCP & CDP Servers** | `--mcp-stdio` (stdin/stdout JSON-RPC 2.0), `--mcp-http <ADDR>` (loopback Streamable-HTTP MCP `2026-07-28`), and `--remote-debugging-port <PORT>` (loopback CDP WebSocket) in [`crates/browser-app/src/main.rs`](./crates/browser-app/src/main.rs). | Bound to local stdio or loopback (`127.0.0.1`); DOM/ARIA snapshots, 4-channel normalized bundles, and SoM overlays are shared only with the connected local agent/client. |
| **Profile Persistence (`persistence`)** | Stores `config.toml`, `tabs.redb`, and `audit.redb` under the user profile directory or `--profile-dir <PATH>`. | Hardened by [`crates/browser-core/src/secure_fs.rs`](./crates/browser-core/src/secure_fs.rs) (`0o700`/`0o600` owner-only Unix permissions, symlink/traversal guards, atomic writes). |
| **OS Credential Store (`desktop-keyring`)** | Opt-in `OsKeyringVault` ([`crates/browser-core/src/os_keyring.rs`](./crates/browser-core/src/os_keyring.rs)) stores BYOK API keys in platform keyrings (`keyring` v4, Linux `oo7` Secret Portal fallback). | Secrets are never written to plaintext files or `redb` tables and are zeroized in memory (`zeroize`). |
| **Consent & Safety Dialogs (`browser-ui`)** | Blocking `SafetyPromptLayout` dialogs ([`crates/browser-ui/src/safety_prompt/mod.rs`](./crates/browser-ui/src/safety_prompt/mod.rs)) gate `RequireHumanApproval` taint decisions and `HandoffReason` interventions. | Default focus is fail-closed `Deny`; supports Escape dismissal and sanitized 1,000-character bidirectional authorization messages. |
| **Browser Profile Migration (`browser-migrator`)** | `desktop-profiles` is enabled by default in [`crates/browser-migrator/Cargo.toml`](./crates/browser-migrator/Cargo.toml) alongside `JsonPortableMigrator`, Argon2id + XChaCha20Poly1305 encrypted exports, Netscape HTML/CSV, and read-only SQLite/WAL parsing. | Runs only when invoked by the user; disable desktop scraping on mobile builds with `--no-default-features`. |
| **Offline Media & ML (`media-describer`)** | `MetadataFallbackDescriber` runs locally by default; opt-in `ocr` (`ocrs`) and `candle` (`candle-core`) features provide local Pure-Rust seams. | Keeps media analysis on-device without uploading media to cloud APIs; full Phase 6 offline model pipelines remain planned. |

### Zero-Token Sleep Privacy Guarantee

When `HandoffController` enters `HandoffState::WaitingForHuman` (via CAPTCHA/2FA detection, circuit-breaker trip, or manual `emergency_stop()`), `can_emit_agent_updates()` unconditionally returns `false`. `SharedStateOrchestrator` rejects `handle_tool_call()`, `subscribe_resource()`, `dispatch_cdp()`, and `ground()` with `AgentError::ZeroTokenSleepActive`. No DOM updates, keystrokes, or page content leave the browser until the human explicitly calls `resume_from_human()`.

---

## 3. `PrivacyConfig` Flags & Enforcement Status

[`crates/browser-core/src/config.rs`](./crates/browser-core/src/config.rs) defines `PrivacyConfig` in `BrowserConfig`. Its defaults reflect active default-build behavior so configuration never advertises inactive protections:

| Flag | Default Value | Current Status on `main` |
| --- | --- | --- |
| `strict_taint_firewall` | `true` | **Implemented & Enforced.** `BrowserConfig::validate()` rejects `false`; `DefaultTaintFirewall` fails closed for untrusted mutating or sensitive actions. |
| `adblock_enabled` | `false` | **Implemented (Opt-In Feature).** Content blocking via `adblock` (`MPL-2.0` isolated) is disabled in `web-engine` default features. Enabling it filters requests when compiled with `--features adblock`. |
| `send_do_not_track` | `false` | **Default `false` (Not Enabled by Default).** `DNT: 1` header emission is not yet enabled by default while live outbound HTTP (`net`) remains an opt-in Cargo feature. |

---

## 4. GDPR & CCPA/CPRA Compliance Notice

Rust-browser is open-source software distributed under the MIT License ([`LICENSE`](./LICENSE)) that runs locally on user-controlled hardware:

- **No Maintainer Data Processing:** Project maintainers do not operate a hosted backend, do not collect personal data, and do not sell or share personal information under CCPA/CPRA.
- **Operator / Deployer Responsibility (GDPR Controller):** If you deploy Rust-browser in an organization or connect `agent-mcp` / `GroundingEndpoint` to a third-party LLM API or hosted MCP server, **you** are the data controller responsible for:
  1. Establishing a lawful basis (GDPR Art. 6) and Data Processing Agreements (DPAs) with your chosen LLM provider.
  2. Avoiding transmission of special-category personal data (GDPR Art. 9), credentials, or regulated PII to external LLM endpoints (use local models or Zero-Token Sleep handoff).
  3. Honoring data subject access, deletion, and opt-out requests for any local `tabs.redb`, `audit.redb`, `tantivy` search indices, or migration bundles retained on disk.
- **Data Minimization & Local Deletion:** All profile stores, normalized 4-channel bundles, and portable migration exports remain under user filesystem control and can be cleared via `clear_browsing_data` or direct deletion at any time.

---

## 5. Related Documentation

- [`SECURITY.md`](./SECURITY.md) — Vulnerability disclosure policy, response SLAs, and 9-crate + Android security scope.
- [`docs/security.md`](./docs/security.md) — Taint firewall, anti-loop circuit breaker, Zero-Token Sleep, and supply-chain security model.
- [`ACCESSIBILITY.md`](./ACCESSIBILITY.md) — WCAG 2.2 readiness, desktop AccessKit, web readability, and Android accessibility support.
- [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md) — Auto-generated third-party crate inventory and MPL-2.0 notices.
- [`CHANGELOG.md`](./CHANGELOG.md) — Full PR-by-PR history of shipped privacy and security capabilities.
