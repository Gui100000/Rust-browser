# ADR 0007: Opt-In Pure-Rust Ed25519 Self-Updater & Default `redb` Persistence

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** Gui100000 / Rust-browser Architecture Team (`[META: OK] [HUMAN: OK]`)

---

## Context

Desktop and embedded builds of **Rust-browser** require two foundational runtime capabilities without weakening the workspace's 100% Pure-Rust, `#![forbid(unsafe_code)]`, and `--no-default-features` mobile portability guarantees from [ADR 0001](./0001-pure-rust-workspace-boundaries.md) and [ADR 0003](./0003-pure-rust-policy-and-exception-registry.md):

1. **Cryptographically Verified Self-Updates:** Desktop releases need deterministic signature verification, anti-downgrade protection, and atomic binary swap/rollback without introducing OpenSSL, `ring`, `aws-lc-sys`, or external C updater frameworks.
2. **Single-File ACID Local Persistence:** Desktop profiles, tabs, and audit logs need crash-safe local storage without linking `libsqlite3-sys` or any C/C++ database engine.

At the same time, minimal and mobile builds (`browser-core` default features, `browser-app-ffi` default features, and `--no-default-features`) must stay lightweight and free of unnecessary persistence or updater dependencies.

## Decision

### 1. Opt-In Pure-Rust Ed25519 Self-Updater (`updater` Feature)

- **Cryptographic Verification (`crates/browser-core`):** [`crates/browser-core/src/updater.rs`](../../crates/browser-core/src/updater.rs) implements an opt-in Pure-Rust update manifest verifier and streaming SHA-256 artifact checker behind `feature = "updater"` (`ed25519-dalek 3.0.0`, `sha2 0.11.3`, `semver 1.0.28`, `serde_json`), accompanied by the offline signing utility [`crates/browser-core/src/bin/sign-update-manifest.rs`](../../crates/browser-core/src/bin/sign-update-manifest.rs).
- **Fail-Closed Cryptographic Invariants:**
  - `PINNED_UPDATE_KEYS` is intentionally empty by default so unprovisioned builds fail closed until maintainers embed an offline-generated Ed25519 verifying key with `key_id` rotation support.
  - Known-weak compressed Ed25519 basepoint keys (`ED25519_BASEPOINT_COMPRESSED`) are unconditionally rejected.
  - Payloads are strictly bounded (`MAX_UPDATE_MANIFEST_BYTES = 256 KiB`, `MAX_UPDATE_SIGNATURE_BYTES = 16 KiB`, `MAX_UPDATE_MANIFEST_VALIDITY_MS = 365 days`), enforce monotonic `semver` anti-downgrade checks, require HTTPS-only artifact URLs via `NavigationPolicy`, and verify downloaded artifacts with streaming SHA-256 and exact `size_bytes` matching.
- **Host Execution & Rollback (`crates/browser-app`):** [`crates/browser-app/src/updater/mod.rs`](../../crates/browser-app/src/updater/mod.rs) wires the opt-in `browser-app/updater` feature (`browser-core/updater` + `dep:serde_json`), enforces the [ADR 0005](./0005-tls-crypto-provider-policy.md) fail-closed runtime TLS guard (`evaluate_live_tls_guard`), and supports atomic binary swaps with early boot rollback (`--check-update`, `--apply-update`, `--rollback-update`, `--update-channel`).
- **Feature Posture:** `updater` remains **opt-in** (excluded from `default` features) across [`crates/browser-core/Cargo.toml`](../../crates/browser-core/Cargo.toml), [`crates/browser-app/Cargo.toml`](../../crates/browser-app/Cargo.toml), and [`crates/browser-app-ffi/Cargo.toml`](../../crates/browser-app-ffi/Cargo.toml).

### 2. Pure-Rust `redb 5.0.1` Persistence (`persistence` Feature)

- **Workspace Dependency:** Root [`Cargo.toml`](../../Cargo.toml) pins Pure-Rust `redb = { version = "5.0.1", default-features = false, features = ["std"] }` (permissive `MIT OR Apache-2.0`, zero C/C++ `-sys` crates).
- **Layered Feature Matrix:**
  - `crates/browser-core`: `persistence = ["dep:redb", "dep:serde_json"]` is **opt-in** (`default = []`), exposing versioned ACID stores (`RedbTabManager`, `RedbAuditSink`, profile persistence) under [`crates/browser-core/src/persistence/mod.rs`](../../crates/browser-core/src/persistence/mod.rs).
  - `crates/browser-app`: `persistence = ["browser-core/persistence"]` is **enabled in `default` features** so desktop builds persist tabs, config, and audit state out of the box, while compiling cleanly without `redb` under `--no-default-features`.
  - `crates/browser-app-ffi`: `persistence = ["browser-app/persistence"]` is **opt-in** (`default = []`) so minimal mobile/embedded FFI hosts opt in only when needed.

### 3. Implementation Status (Truthfulness Separation)

- **Implemented Now:** Opt-in `updater` across `browser-core`, `browser-app`, and `browser-app-ffi`; `sign-update-manifest` CLI binary; default-enabled `browser-app/persistence` backed by `redb 5.0.1`; atomic desktop swap and boot rollback; full unit and integration test coverage.
- **Planned:** Provisioning production offline-generated Ed25519 release signing keys into `PINNED_UPDATE_KEYS` when tagged production desktop releases ship.

## Consequences

### Positive
- Delivers fail-closed Ed25519 update verification and ACID local persistence with 100% Pure Rust, `#![forbid(unsafe_code)]`, and zero `libsqlite3-sys`/`ring`/`openssl-sys` exposure under [`deny.toml`](../../deny.toml).
- Keeps `browser-core`, `browser-app-ffi`, and `--no-default-features` builds free of `redb` and updater crypto crates.
- Prevents unprovisioned builds from silently trusting placeholder or basepoint signing keys.

### Negative / Trade-offs
- Desktop release automation must maintain offline Ed25519 key rotation procedures and populate `PINNED_UPDATE_KEYS` before production auto-updates can activate.
- `redb` schema migrations must remain versioned and backward-compatible across profile upgrades.

## Verification

- `cargo test -p browser-core --features updater,persistence`
- `cargo test -p browser-app --features updater`
- `cargo test -p browser-app --no-default-features`
- `cargo test -p browser-app-ffi --no-default-features`
- `cargo deny check advisories licenses bans sources`
