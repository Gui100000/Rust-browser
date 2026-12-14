# AGENTS.md — Repository Rules for AI Coding Agents

This file defines mandatory navigation rules, workspace DAG boundaries, Pure-Rust governance constraints, and phase-gated development rules for AI coding agents working on `Gui100000/Rust-browser`.

---

## 1. Mandatory Reading Order Before Editing

Before planning or modifying code, inspect the relevant authoritative documents:

1. [`README.md`](./README.md) — Current workspace status, crate table, and CLI smoke commands.
2. [`docs/architecture.md`](./docs/architecture.md) — Verified 8-crate DAG, trait boundaries, and triple-mode orchestration.
3. [`docs/roadmap.md`](./docs/roadmap.md) — 6-phase roadmap with entry/exit gates (Phases 1–2 implemented on `main`; Phases 3–6 planned).
4. [`docs/security.md`](./docs/security.md) — Fail-closed `TaintFirewall`, `MerkleCircuitBreaker`, `WaitingForHuman` Zero-Token Sleep, and `deny.toml` supply-chain rules.
5. [`docs/cross-device.md`](./docs/cross-device.md) — `DeviceFormFactor` breakpoints, embeddable `BrowserApp` boundary, and `--no-default-features` mobile portability.
6. The target crate's `crates/<crate>/README.md` and `Cargo.toml`.

---

## 2. Verified 8-Crate Workspace DAG Boundaries

The Cargo workspace in [`Cargo.toml`](./Cargo.toml) enforces a strict **Directed Acyclic Graph (DAG)** with **zero circular dependencies**:

| Crate | Allowed Internal Workspace Deps | Strict Boundary Rules |
| --- | --- | --- |
| [`crates/browser-core`](./crates/browser-core/README.md) | `none` | Domain types, TOML `BrowserConfig`, `TabManager`, `HandoffController`, `MerkleCircuitBreaker`, `DefaultTaintFirewall`, `DeviceFormFactor`. **Must never** depend on GUI toolkits, concrete web engines, or desktop-only filesystem/process APIs. |
| [`crates/web-engine`](./crates/web-engine/README.md) | `none` | `WebEngineBackend`, `PureRustWebEngine`, `MockWebEngine`, `html5ever` DOM, `taffy` layout (`layout`), `boa_engine` JS (`js`), optional `adblock` (`adblock`), `SemanticGraph`, `SemanticDiff`, `SetOfMarkOverlay`, `CompatibilityAnalyzer`. Must compile with `--no-default-features`. |
| [`crates/media-describer`](./crates/media-describer/README.md) | `none` | Object-safe async `MediaDescriber` trait and `MetadataFallbackDescriber`. Keep free of heavy ML dependencies until Phase 6. |
| [`crates/file-normalizer`](./crates/file-normalizer/README.md) | `web-engine` | `DocumentNormalizer`, `PlainTextNormalizer`, `HtmlNormalizer`, 4-channel `NormalizedBundle` / `FourChannelBundle`, optional `yolowdoc`/`yolowpdf`/`ocrs`, `Bm25ChunkIndex` (`tantivy`). Must preserve 100% code indentation and compile with `--no-default-features`. |
| [`crates/browser-migrator`](./crates/browser-migrator/README.md) | `browser-core` | Portable JSON bundles (`JsonPortableMigrator`, always enabled) and desktop scraping (`feature = "desktop-profiles"`). Must compile and pass tests with `--no-default-features`. |
| [`crates/browser-ui`](./crates/browser-ui/README.md) | `browser-core` | `ResponsiveLayout`, `InputEvent`, `HandoffSwitchState`, `GranularSettingsModel`, `UiShell`, `HeadlessUiShell`. Keep decoupled from concrete GUI frameworks until Phase 4. |
| [`crates/agent-mcp`](./crates/agent-mcp/README.md) | `browser-core`, `file-normalizer`, `web-engine` | `SharedStateOrchestrator`, `McpServerInterface`, `CdpBridge`, `GroundingEndpoint`. Must enforce Zero-Token Sleep, 3-action circuit breaker, and bounded/validated `browser://` subscriptions. |
| [`crates/browser-app`](./crates/browser-app/README.md) | All 7 other workspace crates | Embeddable library (`BrowserApp`, `AppHostTarget`) + thin CLI binary (`src/main.rs`). Must compile and pass tests with `--no-default-features`. |

---

## 3. Pure-Rust & `deny.toml` Non-Negotiable Constraints

Every change must preserve [`deny.toml`](./deny.toml):

- **Zero C/C++ `-sys` crates:** Never introduce `openssl-sys`, `native-tls`, `zstd-sys`, `deno_core`, `v8`, `tesseract-sys`, or any other C/C++ FFI wrapper.
- **Minimal features:** Declare workspace dependencies with `default-features = false` and opt into explicit Pure-Rust features only.
- **Permissive licenses only:** Global allowed licenses are `MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, and `Unlicense`.
- **Isolated `MPL-2.0`:** Allowed **only** for `adblock` (behind the optional `web-engine/adblock` feature) and future `symphonia*` crates. Never widen `MPL-2.0` globally.
- **Never commit `vendor_reference/`:** The 13 reference repositories are study references ignored by [`.gitignore`](./.gitignore).

---

## 4. Phase-Gated Development & Truthfulness Rules

1. **Respect Phase Gates:** Follow [`docs/roadmap.md`](./docs/roadmap.md). Phases 1 and 2 are **Implemented & Merged on `main`**. Do not pull Phase 4 GUI toolkits (`iced`/`egui`) or Phase 6 ML runtimes (`candle`/`symphonia`) into earlier-phase PRs unless the task explicitly targets that phase.
2. **Truthfulness Rule:** Never document unimplemented features as if they already exist in production. Always separate **Implemented (Verified on `main`)** from **Planned (Phases 3–6)**.
3. **Security Invariants Cannot Be Weakened:**
   - `TaintedValue<T>` fields remain private and immutable after construction.
   - `DefaultTaintFirewall` fails closed for `UntrustedWebContent` and `ExternalToolOutput` on mutating or sensitive actions, even when `strict = false`.
   - `HandoffController::can_emit_agent_updates()` unconditionally returns `false` in `HandoffState::WaitingForHuman` and `ControlMode::HumanGui`.
   - `HandoffController::switch_mode()` must never bypass `WaitingForHuman`; callers must use `resume_from_human()`.
   - `SharedStateOrchestrator` enforces `MAX_SUBSCRIPTIONS` (`64`), `MAX_RESOURCE_URI_LEN` (`256`), and the `browser://` URI scheme.
4. **GitHub Actions Compatibility:** This repository uses Git **SHA-256** object format. Any workflow file under `.github/workflows/` **must** use `actions/checkout@v7` (earlier versions fail on SHA-256 repositories).

---

## 5. Required Verification Before Completing Any Task

Run the relevant checks before committing and opening a PR:

```bash
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p web-engine --features adblock
cargo test -p browser-migrator --no-default-features
cargo test -p web-engine --no-default-features
cargo test -p file-normalizer --no-default-features
cargo test -p browser-app --no-default-features
./scripts/check_docs_sync.sh
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

If you modify `Cargo.toml`, `Cargo.lock`, or `deny.toml`, also run:

```bash
cargo deny check licenses bans sources
```
