# ADR 0005: Pure-Rust TLS Crypto Provider Policy & Post-Quantum (`X25519MLKEM768`) Governance

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** Gui100000 / Rust-browser Architecture Team (`JZkj9YHKRYk`)

---

## Context

**Rust-browser** enforces a **100% Pure Rust** workspace policy across Desktop, Android, and iOS targets via [`deny.toml`](../../deny.toml) and [ADR 0003](./0003-pure-rust-policy-and-exception-registry.md). Specifically, `deny.toml` bans C/C++ build toolchains (`cc`, `cmake`, `bindgen`) and C/assembly TLS/crypto bindings (`aws-lc-sys`, `ring`, `openssl-sys`, `native-tls`).

As of **December 2026**, outbound HTTPS/TLS architecture faces a concrete ecosystem tension between Pure-Rust purity and Post-Quantum Cryptography (PQC):

1. **Modern TLS & Post-Quantum Key Exchange (`X25519MLKEM768`):**
   - `rustls` (0.23+) supports hybrid post-quantum key exchange (`X25519MLKEM768`) via its default `aws-lc-rs` crypto provider.
   - However, `aws-lc-rs` compiles `aws-lc-sys` (C/assembly + `cc`/`cmake`), which violates the workspace's zero-`-sys` Pure-Rust invariant and complicates cross-compilation for Android (`aarch64-linux-android`, `armv7-linux-androideabi`) and iOS (`aarch64-apple-ios`).
   - Similarly, `ring` relies on C and platform-specific assembly and is banned in `deny.toml`.
2. **Pure-Rust `rustls` Crypto Provider Maturity:**
   - Opt-in `web-engine/net` migrated from the unaudited classical `rustls-rustcrypto 0.1.0-pre.0` prerelease to Pure-Rust post-quantum `rustls-pq-rustcrypto` (`MIT OR Apache-2.0`, zero C/assembly FFI, supporting hybrid `X25519MLKEM768` and TLS 1.2 fallback, and dropping the unmaintained `paste 1.0.15` edge). However, `rustls-pq-rustcrypto` remains **experimental / unaudited** for production TLS until an independent third-party cryptographic audit satisfies Section 4 criterion 3.
3. **Current Workspace State:**
   - Default workspace and `--no-default-features` mobile builds operate with an offline/local Pure-Rust runtime baseline (`TlsProviderProfile::PureRustOfflineDefault`) and zero TLS `-sys` crates in `Cargo.lock`.
   - `crates/web-engine` provides an **opt-in** `net` feature (`rustls` with `default-features = false`, `rustls-pq-rustcrypto`, and `webpki-roots` under ADR 0003 `EXC-0003`), kept strictly disabled in default features.
   - Opt-in `browser-app/net = ["web-engine/net"]` ([`crates/browser-app/Cargo.toml`](../../crates/browser-app/Cargo.toml)) and `browser-app-ffi/net = ["browser-app/net"]` ([`crates/browser-app-ffi/Cargo.toml`](../../crates/browser-app-ffi/Cargo.toml)) are wired off by default, and Wave 12 PR `#441` landed the fail-closed runtime TLS guard (`TlsBuildChannel`, `ExperimentalTlsOptIn`, `TlsGuardError`, `evaluate_live_tls_guard`) enforcing `is_production_release_allowed()`.

Without an explicit architectural policy and fail-closed runtime governance surface in `crates/browser-app/`, future networking PRs risk either silently pulling in `aws-lc-sys`/`ring` via default Cargo features or prematurely shipping an unaudited experimental Pure-Rust crypto provider in production releases.

## Decision

### 1. Preserve `deny.toml` Bans on `aws-lc-sys`, `ring`, `openssl-sys`, and `native-tls` by Default

- [`deny.toml`](../../deny.toml) continues to ban `aws-lc-sys`, `ring`, `openssl-sys`, `native-tls`, `cc`, `cmake`, and `bindgen` across all default workspace builds and `--no-default-features` mobile builds.
- No C/assembly TLS provider may be enabled by default. Any future opt-in exception for an audited external post-quantum provider must satisfy all four admission criteria in [ADR 0003](./0003-pure-rust-policy-and-exception-registry.md) (feature-gated off by default, Architecture ADR sign-off, documented Pure-Rust exit criterion, and automated `cargo-deny` verification).
- `web-engine/net`, `browser-app/net = ["web-engine/net"]`, and `browser-app-ffi/net = ["browser-app/net"]` (all wired) **must** remain opt-in and excluded from `default` Cargo features so default desktop builds and `--no-default-features` mobile builds stay offline and zero-`-sys`.

### 2. Runtime Policy Governance & Fail-Closed Enforcement Contract in `browser-app`

- `crates/browser-app/src/tls_policy.rs` (re-exported from `crates/browser-app/src/lib.rs`) defines [`TlsProviderProfile`](../../crates/browser-app/src/tls_policy.rs) with three explicit governance profiles:

| Profile | `is_pure_rust()` | `supports_post_quantum_x25519mlkem768()` | `is_production_release_allowed()` | `provider_name()` | Policy Posture |
| --- | --- | --- | --- | --- | --- |
| `PureRustOfflineDefault` | `true` | `false` | `true` | `"pure-rust-offline-default"` | Default baseline: zero `-sys` crates, offline/local only, full `deny.toml` compliance across Desktop/Android/iOS. |
| `PureRustRustCryptoExperimental` | `true` | `true` | `false` | `"pure-rust-rustcrypto-experimental"` | Experimental Pure-Rust post-quantum `rustls-pq-rustcrypto` (`X25519MLKEM768` + TLS 1.2 fallback) testing only; forbidden in production releases until an independent security audit satisfies Section 4 criterion 3. |
| `AuditedPostQuantumExternal` | `false` | `true` | `false` | `"audited-post-quantum-external"` | External C/assembly PQ provider (e.g. `aws-lc-rs` / `X25519MLKEM768`); banned in default builds without an ADR 0003 exception. |

- `BrowserApp` defaults to `TlsProviderProfile::PureRustOfflineDefault` and exposes:
  - `BrowserApp::tls_provider_profile(&self) -> TlsProviderProfile`
  - `BrowserApp::tls_policy_diagnostic(&self) -> String`
- **Fail-Closed Runtime Enforcement Contract (Implemented in Wave 12 PR `#441` across `browser-app` and `browser-app-ffi`):**
  - Under `TlsProviderProfile::PureRustOfflineDefault`, `BrowserApp` refuses to attach `PureRustHttpFetcher` and remains strictly offline even if compiled with `--features net`.
  - When compiled with `browser-app/net` (or `browser-app-ffi/net`), `BrowserApp` attaches `PureRustHttpFetcher` with an explicitly injected `rustls::crypto::CryptoProvider` **only** when the caller selects `TlsProviderProfile::PureRustRustCryptoExperimental` with explicit non-production opt-in (`ExperimentalTlsOptIn`) on `TlsBuildChannel::NonProduction`, and emits a structured audit record to `AuditSink`.
  - The fail-closed guard (`evaluate_live_tls_guard` in [`crates/browser-app/src/tls_policy.rs`](../../crates/browser-app/src/tls_policy.rs), enforced in `bootstrap.rs`, `updater.rs`, `main.rs`, and `browser-app-ffi/src/lifecycle.rs`) rejects live HTTPS on `TlsBuildChannel::Production` whenever `is_production_release_allowed()` is `false`. `rustls-pq-rustcrypto` remains experimental/non-production until an independent third-party security audit satisfies Section 4 criterion 3.

### 3. Decoupled `rustls-no-provider` / `custom-provider` Seam for Opt-In Outbound Networking

For `web-engine/net` and any future networking crate:

- `rustls` **must** be declared with `default-features = false` (the `rustls-no-provider` / `custom-provider` seam, enabling only `std`, `tls12`, and `logging` as needed — **never** `aws_lc_rs` or `ring` by default).
- `crates/web-engine/src/net/` **must** support explicit `rustls::crypto::CryptoProvider` injection configured by the host application according to `TlsProviderProfile`, keeping protocol logic strictly decoupled from cryptographic backend selection without weakening SSRF or DNS-rebinding protections.

### 4. Review Trigger for Adopting an Audited Pure-Rust `X25519MLKEM768` Provider

This ADR shall be reviewed and superseded when a Pure-Rust `rustls::crypto::CryptoProvider` satisfies **all** of the following criteria:

1. **100% Pure Rust:** Zero C/C++ `-sys` crates and zero `cc`, `cmake`, or `bindgen` build dependencies across all `deny.toml` targets (Linux, macOS, Windows, Android, iOS).
2. **Hybrid Post-Quantum `X25519MLKEM768` Support:** Implements IETF/TLS 1.3 `X25519MLKEM768` hybrid key exchange (e.g., audited Pure-Rust `ml-kem` + `x25519-dalek` / `RustCrypto` provider) with interoperability verified against major TLS 1.3 servers.
3. **Independent Security Audit:** Completed a public, independent third-party cryptographic and side-channel/constant-time audit with no unresolved critical or high findings.
4. **Permissive Licensing:** Licensed under `MIT` or `Apache-2.0` (compatible with `deny.toml` `[licenses].allow` without new license exceptions).
5. **Cross-Device CI Parity:** Compiles and passes tests cleanly under `cargo check --workspace`, `--no-default-features`, and all mobile/ARM64 cross-check targets in `.github/workflows/ci.yml`.
6. **Advisory Hygiene (`RUSTSEC-2024-0436`):** Migrating `web-engine/net` from `rustls-rustcrypto 0.1.0-pre.0` to `rustls-pq-rustcrypto` eliminated the TLS dependency edge to unmaintained `paste 1.0.15` (`cargo tree -p web-engine --features net -i paste` returns zero matches). `RUSTSEC-2024-0436` remains in [`deny.toml`](../../deny.toml) strictly for opt-in `media-describer/candle` (`candle-core`) until upstream drops `paste`.

### 5. Release Workflow Enforcement, Serialized Cargo PR Gate & Canonical Merge Sequence

- **Stable Release Workflow Guard (`.github/workflows/release.yml`):**
  - Tagged stable builds (`v*`) set `RUST_BROWSER_BUILD_CHANNEL: "production"`, omit `net` from `DESKTOP_FEATURES`, `DESKTOP_FFI_FEATURES`, and `MOBILE_FFI_FEATURES`, and fail the CycloneDX SBOM compliance step if either `rustls-rustcrypto` or `rustls-pq-rustcrypto` appears in any offline/production build while `TlsProviderProfile::PureRustRustCryptoExperimental.is_production_release_allowed()` is `false`.
  - Experimental live-networking builds remain strictly isolated to explicitly labeled `preview-net` / prerelease lanes (`RUST_BROWSER_BUILD_CHANNEL: "non-production"`), which still reject `aws-lc-sys`, `ring`, `openssl-sys`, and `native-tls`.
- **Automated `tools/repo-tool` Audit:**
  - `audit-repo-state`, `audit-workflows`, and `audit-repo-state --self-test` enforce ADR 0005 release parity against `crates/browser-app/src/tls_policy.rs` and `.github/workflows/release.yml`, and `SPEC_RULES` blocks specs that propose shipping unaudited TLS providers in stable releases.
- **Serialized Cargo PR Gate & Canonical Merge Sequence:**
  - Any PR modifying `Cargo.toml`, `Cargo.lock`, or `deny.toml` is serialized in `.github/workflows/pr-automation.yml` (queuing concurrent Cargo PRs with `cargo-lock-queue` until the active PR merges or closes) and must follow the 4-stage canonical merge sequence defined in [ADR 0003](./0003-pure-rust-policy-and-exception-registry.md) Section 5 (Policy/Registry -> Core Pins -> Opt-In Features -> Lockfile/License Sync).

## Consequences

### Positive
- Preserves 100% Pure-Rust builds with zero C/C++ `-sys` crates across Desktop, Android, and iOS.
- Prevents accidental inclusion of `aws-lc-sys` or `ring` via transitive default features.
- Prevents premature production reliance on unaudited experimental Pure-Rust TLS crypto.
- Establishes a clear, auditable runtime diagnostic (`BrowserApp::tls_policy_diagnostic()`) and objective criteria for adopting Pure-Rust `X25519MLKEM768` when ready.

### Negative / Trade-offs
- Outbound post-quantum `X25519MLKEM768` TLS is not enabled in default Pure-Rust builds until an audited Pure-Rust provider matures (or an explicit opt-in ADR 0003 exception is approved for specialized deployments).
- Future networking crates must explicitly configure `rustls` with `default-features = false` and wire a `CryptoProvider` seam rather than relying on `rustls` default features.

## Verification

- `cargo deny check advisories licenses bans sources`
- `RUSTDOCFLAGS="-D warnings" cargo doc -p browser-app --no-deps`
- `cargo test -p browser-app`
- `cargo test -p browser-app --no-default-features`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-sync`
