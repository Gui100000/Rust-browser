# AGENTS.md — Repository Rules for AI Coding Agents

This file defines mandatory navigation rules, workspace DAG boundaries, Pure-Rust governance constraints, and phase-gated development rules for AI coding agents working on `Gui100000/Rust-browser`.

---

## 1. Mandatory Reading Order Before Editing

Before planning or modifying code, inspect the relevant authoritative documents:

1. [`README.md`](./README.md) — Current workspace status, 9-crate table, Quickstart, and CLI smoke commands.
2. [`docs/architecture.md`](./docs/architecture.md) — Verified 9-crate DAG, trait boundaries, and triple-mode orchestration.
3. [`docs/roadmap.md`](./docs/roadmap.md) — 6-phase roadmap with entry/exit gates (Phases 1–2 implemented and Phases 3–5 foundations merged on `main`; remaining Phases 3–6 work planned; see [`CHANGELOG.md`](./CHANGELOG.md) for PR history).
4. [`docs/security.md`](./docs/security.md) — Fail-closed `TaintFirewall`, `MerkleCircuitBreaker`, `WaitingForHuman` Zero-Token Sleep, BYOK vault, granular pre-auth/OAuth, rollback journal, WASI/terminal HITL boundaries, and `deny.toml` supply-chain rules.
5. [`docs/cross-device.md`](./docs/cross-device.md) — `DeviceFormFactor` breakpoints, embeddable `BrowserApp` / `browser-app-ffi` C-ABI boundary, and `--no-default-features` mobile portability.
6. [`docs/github-automation.md`](./docs/github-automation.md) & [`tools/repo-tool/README.md`](./tools/repo-tool/README.md) — Active GitHub Actions workflows, `CI Required Gate` upstream jobs, and `tools/repo-tool` local governance CLI reference.
7. The target crate's `crates/<crate>/README.md` and `Cargo.toml`.

---

## 2. Verified 9-Crate Workspace DAG Boundaries

The Cargo workspace in [`Cargo.toml`](./Cargo.toml) (Rust 2024 edition, pinned toolchain `1.100.1`) enforces a strict **Directed Acyclic Graph (DAG)** with **zero circular dependencies**:

| Crate | Allowed Internal Workspace Deps | Strict Boundary Rules |
| --- | --- | --- |
| [`crates/browser-core`](./crates/browser-core/README.md) | `none` | Domain types, config, tab/dual-context isolation, hardened browsing stores, IPv6 SSRF policy, Handoff/Zero-Token Sleep, circuit breaker, taint firewall, audit, vault, sandbox, rights, pre-auth/OAuth, action logs, guidance skills, `DeviceFormFactor`. `#![forbid(unsafe_code)]`; `<1,000` prod lines/module; zero prod panics; no GUI/engine/desktop FS deps. |
| [`crates/web-engine`](./crates/web-engine/README.md) | `none` | `WebEngineBackend`, `AsyncWebEngineBackend`, `PureRustWebEngine` (`html5ever`, CSS `@media`, `taffy`, worker-thread `boa_engine`, `wasmi 2.0`, opt-in `net`/`adblock`), CPU PNG/SoM capture, video recorder, translation, Merkle semantic diffing, diagnostics. `#![forbid(unsafe_code)]`; `<1,000` prod lines/module; zero prod panics; `--no-default-features` clean. |
| [`crates/media-describer`](./crates/media-describer/README.md) | `browser-core` | Object-safe async `MediaDescriber` trait, `MetadataFallbackDescriber`, and modularized functional/visual `site_description/` with taint provenance (`<1,000` prod lines/module & zero prod panics). Keep heavy ML runtimes behind opt-in features. |
| [`crates/file-normalizer`](./crates/file-normalizer/README.md) | `browser-core`, `web-engine` | 4-channel `NormalizedBundle`, `PlainTextNormalizer`, `HtmlNormalizer`, `exact_copy.rs`, `video/`, bidirectional `converter/`, `media_editor/`, `metadata/` inspector, optional `yolowdoc`/`yolowpdf`/`ocrs`, and `tantivy` BM25. Must preserve 100% code indentation, stay `<1,000` prod lines/module with zero prod panics, and compile with `--no-default-features`. |
| [`crates/browser-migrator`](./crates/browser-migrator/README.md) | `browser-core` | Portable JSON bundles (`JsonPortableMigrator`), Argon2id+XChaCha20Poly1305 encrypted exports (`portable/`), Netscape HTML/CSV, zero-dep SQLite 3 B-tree reader (`sqlite_reader/`), and desktop scraping (`desktop/`, `feature = "desktop-profiles"`). `#![forbid(unsafe_code)]`; `<1,000` prod lines/module; zero prod panics; `--no-default-features` clean. |
| [`crates/browser-ui`](./crates/browser-ui/README.md) | `browser-core` | Modularized `layout/`, `shell/`, `host/` (ADR 0004), `browsing`, `safety_prompt/`, `tab_context_ui.rs`, `translation_ui.rs`, `ai_inspector`, `action_log_ui`, `AccessKitBridge` (`0.25.2`), and opt-in `gui-wgpu` `WgpuEguiUiHost`. `#![forbid(unsafe_code)]`; `<1,000` prod lines/module; zero prod panics; default build (`default = []`) stays toolkit-free. |
| [`crates/agent-mcp`](./crates/agent-mcp/README.md) | `browser-core`, `file-normalizer`, `web-engine` | Sans-I/O `governance_core/`, sync/async orchestrators, `multi_agent_bridge/` (chat controls, trust clamping, secret/bidi hardening), `protocol/` & `stdio_transport.rs`, `WasmiWasiSandbox`, handoff tickets, `HandoffWaitGate`, `rollback`, `session_handoff`. `#![forbid(unsafe_code)]`; `<1,000` prod lines/module; zero prod panics; enforce Zero-Token Sleep & circuit breaker. |
| [`crates/browser-app`](./crates/browser-app/README.md) | `agent-mcp`, `browser-core`, `browser-migrator`, `browser-ui`, `file-normalizer`, `media-describer`, `web-engine` | Embeddable `BrowserApp` (`SharedStateOrchestrator` & `HostBridgeState`), `desktop_host`, `gui-wgpu`, `--mcp-stdio`, WASI/terminal, `FileAuditSink`, versioned profile persistence, Ed25519 self-updater, TLS (ADR 0005). `#![forbid(unsafe_code)]`; `<1,000` LOC/mod; zero prod panics; `--no-default-features` clean. |
| [`crates/browser-app-ffi`](./crates/browser-app-ffi/README.md) | `browser-app`, `browser-core`, `browser-ui` | Modularized panic-safe C-ABI FFI bridge (`rlib`, `staticlib`, `cdylib`) and checked-in C99 header (`include/browser_app_ffi.h`) for Desktop, Android (`android/` APK shell), and iOS host shells. `<1,000` prod lines/module; zero prod panics; `unsafe` strictly confined to validated `extern "C"` entrypoints wrapped in `catch_unwind`; `default = []`. |

---

## 3. Pure-Rust & `deny.toml` Non-Negotiable Constraints

Every change must preserve [`deny.toml`](./deny.toml):

- **Zero C/C++ `-sys` crates & No `wasmtime`:** Never introduce `openssl-sys`, `native-tls`, `zstd-sys`, `deno_core`, `v8`, `tesseract-sys`, `cc`, `cmake`, `bindgen`, `aws-lc-sys`, `ring`, `libsqlite3-sys`, `yeslogic-fontconfig-sys`, `wasmtime`, or `wasmtime-wasi`. Standardize on Pure-Rust `wasmi 2.0` for WebAssembly execution.
- **Minimal features:** Declare workspace dependencies with `default-features = false` and opt into explicit Pure-Rust features only.
- **Permissive licenses only:** Global allowed licenses are `MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, and `Unlicense`.
- **Isolated license exceptions:** Scope `MPL-2.0` strictly to `adblock`, `cssparser`, `dtoa-short`, and the 15 active `symphonia*` crates (never widen `MPL-2.0` globally); scope `CDLA-Permissive-2.0` to `webpki-roots`; scope `OFL-1.1` / `Ubuntu-font-1.0` to `epaint_default_fonts`.
- **Never commit `vendor_reference/`:** The 13 reference repositories are study references ignored by [`.gitignore`](./.gitignore).

---

## 4. Phase-Gated Development & Truthfulness Rules

1. **Respect Phase Gates:** Follow [`docs/roadmap.md`](./docs/roadmap.md). Phases 1–2 and Phases 3–5 core foundations are **Implemented & Merged on `main`** (see [`CHANGELOG.md`](./CHANGELOG.md) for PR history). Keep GUI toolkits behind `gui-wgpu` and Pure-Rust HTTP/HTTPS behind `net` so default/mobile builds stay lightweight, keep production modules `<1,000` lines with zero production panics across all 9 workspace crates, and keep Phase 6 ML runtimes behind opt-in features.
2. **Truthfulness Rule:** Never document unimplemented features as if they already exist in production. Always separate **Implemented (Verified on `main`)** from **Planned (Remaining Phases 3–6)**.
3. **Security & Reliability Invariants Cannot Be Weakened:**
   - `TaintedValue<T>` fields remain private and immutable after construction; `DefaultTaintFirewall` fails closed for untrusted sources on sensitive actions even when `strict = false`.
   - `HandoffController::can_emit_agent_updates()` unconditionally returns `false` in `WaitingForHuman` and `HumanGui`; `switch_mode()` must never bypass `WaitingForHuman` (callers must use `resume_from_human()`).
   - `GovernanceCore` / sync & async orchestrators enforce `MAX_SUBSCRIPTIONS` (`64`), `MAX_RESOURCE_URI_LEN` (`256`), and `browser://` URIs, with zero production `.expect()` panics and non-panicking `BrowserApp` startup.
   - `sanitize_download_filename` strips bidi overrides, zero-width chars, and dotfile/traversal payloads; `BrowsingHistoryStore` redacts sensitive query parameters.
   - `TabContextRegistry` defaults to `TabContextMode::DualIsolated` (requiring explicit `UnifiedSharedRiskAck` for shared mode); `authorization::messages` bounds/sanitizes messages to `1,000` chars; `MultiAgentBridge` enforces text-only chat, `10,000`-char cap, 1 msg/sec rate limit, spam bans, trust clamping, `ActorIdentity` binding, and secret/bidi hardening.
   - `StdioMcpServer` enforces a fail-closed `max_trust_level` ceiling (default `UntrustedWebContent`) and strips spoofed `ActorIdentity::Human`; `SessionHandoffWorkspace::save_packet` blocks lower-trust overwrites and eviction floods.
   - IPv6 SSRF classifiers in `browser-core/src/url_policy.rs`, `web-engine/src/backend/policy.rs`, and `web-engine/src/net/` block reserved/transitional ranges, DNS rebinding, and unbounded decompression.
4. **GitHub Actions Compatibility:** This repository uses Git **SHA-256** object format. Any workflow file under `.github/workflows/` **must** use `actions/checkout@v7` (earlier versions fail on SHA-256 repositories).

---

## 5. Human-Centric Quality & Documentation Hygiene

Every PR must satisfy these human-centric quality standards alongside technical builds:

- **Documentation Hygiene:** Keep prose bullets and table rows in `README.md`, `AGENTS.md`, `docs/roadmap.md`, and `CONTRIBUTING.md` at or below **500 characters** (outside fenced code blocks and badge lines). Put granular PR-by-PR citations in [`CHANGELOG.md`](./CHANGELOG.md), keeping at most **2** milestone `PR #NNN` references per core guide.
- **Plain-Language CLI & UI Copy:** User-facing CLI startup banners, help text, and errors in `crates/browser-app/src/main.rs` and UI prompts must use clear, plain language—never raw `{:?}` Debug output or stale `"Phase 1"` banners.
- **End-to-End Desktop Control Wiring:** Every `ChromeRenderAction` variant in `crates/browser-ui/src/wgpu_host/chrome.rs` must be explicitly handled in `crates/browser-app/src/desktop_host.rs` without silent wildcard drops.

---

## 6. Required Verification Before Completing Any Task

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
cargo test -p browser-app-ffi --no-default-features
cargo test --manifest-path tools/repo-tool/Cargo.toml
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state --self-test
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-workflows
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-hotsurface --check-labeler
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-module-size
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-gate
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-sync
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- stage-wiki
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

See [`tools/repo-tool/README.md`](./tools/repo-tool/README.md) for all `repo-tool` flags and [`docs/github-automation.md`](./docs/github-automation.md) for CI workflow expectations.

If you modify `Cargo.toml`, `Cargo.lock`, or `deny.toml`, also run:

```bash
cargo deny check licenses bans sources
cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- generate-licenses --check
```
