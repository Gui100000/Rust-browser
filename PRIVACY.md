# Privacy Policy & Data Flow Disclosure

This document describes how **Rust-browser** (`Gui100000/Rust-browser`) handles local data, external AI/LLM payloads, telemetry, privacy configuration flags, and regulatory rights under **GDPR** (EU/UK) and **CCPA/CPRA** (California).

> **Current Implementation Status (Phases 1–2 Implemented, Phases 3–6 Planned):** Rust-browser is currently a local-only Pure-Rust workspace library and CLI prototype. In Phases 1–2, no live outbound network client, telemetry reporter, or external LLM transport is active by default. Concrete MCP/CDP/grounding network transports (Phase 3), native GUI consent dialogs (Phase 4), and desktop browser profile migration (Phase 5) remain planned.

---

## 1. Telemetry & Analytics

- **Zero Built-In Telemetry:** Rust-browser collects **no** usage analytics, crash reports, behavioral tracking, or remote diagnostics.
- **No Remote Phone-Home:** Neither the workspace crates nor the `browser-app` CLI transmit data to project maintainers or third-party analytics endpoints.

---

## 2. Local-Only Defaults vs. External LLM Data-Sharing Boundaries

Rust-browser is designed to orchestrate three operating modes (`HumanGui`, `AutonomousAgent`, and `HeadlessGrounding`) over shared browser state. Understanding what stays local versus what may leave the device is critical for enterprise and individual deployments:

| Data Category | Local-Only Default (Phases 1–2) | When Connected to an External LLM / MCP Client (Phase 3+) |
| --- | --- | --- |
| **DOM / ARIA Semantic Graphs** (`web-engine`) | Processed strictly in local process memory. | Transmitted to the configured external MCP/CDP/grounding client (and any upstream LLM provider it calls) when the agent requests page snapshots or incremental `SemanticDiff` updates. |
| **4-Channel Normalized Documents** (`file-normalizer`) | Normalized and indexed locally (`content.md`, media manifests, `tantivy` BM25 chunks). | Returned to the connected AI client/LLM when requested through grounding or tool calls. |
| **Set-of-Mark Overlays & Layout Metadata** | Computed locally by `taffy` / `SetOfMarkOverlay`. | May be included in grounding or visual-agent payloads sent to external multimodal LLMs. |
| **User Credentials, Cookies & Local Files** | Not fetched over the network in Phases 1–2; `DefaultTaintFirewall` denies `CredentialAccess` and `PaymentOrDestructive` from `UntrustedWebContent`. | Protected by `DefaultTaintFirewall` (fail-closed) and `HandoffController` **Zero-Token Sleep** (`WaitingForHuman`), which unconditionally halts all agent emissions while the human handles CAPTCHAs, 2FA, logins, or payments. |
| **Offline Multimodal ML (`media-describer`)** | `MetadataFallbackDescriber` (local metadata only). | Planned for **Phase 6** using local Pure-Rust `candle` / `ocrs` / `symphonia` so media descriptions can run offline without sending media to cloud APIs. |

### Zero-Token Sleep Privacy Guarantee

When `HandoffController` enters `HandoffState::WaitingForHuman` (via CAPTCHA/2FA detection, circuit-breaker trip, or manual `emergency_stop()`), `can_emit_agent_updates()` unconditionally returns `false` and `SharedStateOrchestrator` rejects `handle_tool_call()`, `subscribe_resource()`, `dispatch_cdp()`, and `ground()` with `AgentError::ZeroTokenSleepActive`. No DOM updates, keystrokes, or page content are emitted to the connected agent until the human explicitly calls `resume_from_human()`.

---

## 3. `PrivacyConfig` Flags & Enforcement Status

[`crates/browser-core/src/config.rs`](./crates/browser-core/src/config.rs) defines `PrivacyConfig` in `BrowserConfig`. Its defaults are intentionally aligned with **actually implemented default features** so configuration does not advertise inactive protections:

| Flag | Default Value | Current Status (Phases 1–2) |
| --- | --- | --- |
| `strict_taint_firewall` | `true` | **Implemented & Enforced.** `BrowserConfig::validate()` rejects `false`; `DefaultTaintFirewall` fails closed for untrusted mutating/sensitive actions. |
| `adblock_enabled` | `false` | **Opt-In (Optional Feature).** Content blocking via `adblock` (`adblock-rust`, `MPL-2.0` isolated) is disabled in `web-engine` default features (`default = ["js", "layout"]`). Enabling `adblock_enabled = true` only filters requests when compiled with `--features adblock` and wired to a live fetcher. |
| `send_do_not_track` | `false` | **Planned (Phase 3).** Live outbound HTTP request transport and `DNT: 1` header emission are not yet wired in Phases 1–2. |

> **Important:** Full interactive runtime consent dialogs and GUI privacy dashboards are out of scope until Phases 3–4 implement live transports and the native GUI shell (`browser-ui`).

---

## 4. GDPR & CCPA/CPRA Compliance Notice

Rust-browser is open-source software distributed under the MIT License ([`LICENSE`](./LICENSE)) that runs locally on user-controlled hardware:

- **No Maintainer Data Processing:** Project maintainers do not operate a hosted backend, do not collect personal data, and do not sell or share personal information as defined under the California Consumer Privacy Act / California Privacy Rights Act (CCPA/CPRA).
- **Operator / Deployer Responsibility (GDPR Controller):** If you deploy Rust-browser in an organization or connect `agent-mcp` / `GroundingEndpoint` to a third-party LLM API (such as OpenAI, Anthropic, Google, or a hosted MCP server), **you** are the data controller responsible for:
  1. Establishing a lawful basis (GDPR Art. 6) and Data Processing Agreements (DPAs) with your chosen LLM provider.
  2. Avoiding transmission of special-category personal data (GDPR Art. 9), credentials, or regulated PII to external LLM endpoints (use local-only models or Zero-Token Sleep handoff).
  3. Honoring data subject access, deletion, and opt-out requests for any local logs, `tantivy` search indices, or migration bundles (`PortableMigrationBundle`) you retain on disk.
- **Data Minimization & Local Deletion:** All local configuration files, normalized 4-channel bundles, and portable JSON migration exports remain under the user's filesystem control and can be deleted directly at any time.

---

## 5. Related Documentation

- [`SECURITY.md`](./SECURITY.md) — Vulnerability disclosure policy, response SLAs, and supported phase scope.
- [`docs/security.md`](./docs/security.md) — Taint firewall, anti-loop circuit breaker, Zero-Token Sleep, and supply-chain security model.
- [`ACCESSIBILITY.md`](./ACCESSIBILITY.md) — WCAG 2.2 settings and Phase 4 `AccessKit` accessibility roadmap.
- [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md) — Auto-generated third-party crate inventory and MPL-2.0 notices.
- [`crates/agent-mcp/README.md`](./crates/agent-mcp/README.md) — Shared-state MCP/CDP/grounding orchestration and LLM data-sharing boundaries.
