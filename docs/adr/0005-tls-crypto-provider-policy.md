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
   - Pure-Rust `rustls` custom providers backed by `RustCrypto` (`rustls-rustcrypto`) eliminate C/assembly FFI, but as of December 2026 remain explicitly marked **experimental / unaudited** for production TLS and do not yet provide a formally audited Pure-Rust `X25519MLKEM768` provider.
3. **Current Workspace State:**
   - The workspace currently operates with an offline/local Pure-Rust runtime baseline (`PureRustOfflineDefault`) and zero TLS `-sys` crates in `Cargo.lock`.

Without an explicit architectural policy and runtime governance surface in `crates/browser-app/`, future networking PRs risk either silently pulling in `aws-lc-sys`/`ring` via default Cargo features or prematurely shipping an unaudited experimental Pure-Rust crypto provider in production releases.

## Decision

### 1. Preserve `deny.toml` Bans on `aws-lc-sys`, `ring`, `openssl-sys`, and `native-tls` by Default

- [`deny.toml`](../../deny.toml) continues to ban `aws-lc-sys`, `ring`, `openssl-sys`, `native-tls`, `cc`, `cmake`, and `bindgen` across all default workspace builds and `--no-default-features` mobile builds.
- No C/assembly TLS provider may be enabled by default. Any future opt-in exception for an audited external post-quantum provider must satisfy all four admission criteria in [ADR 0003](./0003-pure-rust-policy-and-exception-registry.md) (feature-gated off by default, Architecture ADR sign-off, documented Pure-Rust exit criterion, and automated `cargo-deny` verification).

### 2. Runtime Policy Governance via `TlsProviderProfile` in `browser-app`

- `crates/browser-app/src/tls_policy.rs` (re-exported from `crates/browser-app/src/lib.rs`) defines [`TlsProviderProfile`](../../crates/browser-app/src/tls_policy.rs) with three explicit governance profiles:

| Profile | `is_pure_rust()` | `supports_post_quantum_x25519mlkem768()` | `is_production_release_allowed()` | `provider_name()` | Policy Posture |
| --- | --- | --- | --- | --- | --- |
| `PureRustOfflineDefault` | `true` | `false` | `true` | `"pure-rust-offline-default"` | Default baseline: zero `-sys` crates, full `deny.toml` compliance across Desktop/Android/iOS. |
| `PureRustRustCryptoExperimental` | `true` | `false` | `false` | `"pure-rust-rustcrypto-experimental"` | Experimental Pure-Rust `rustls-rustcrypto` testing only; forbidden in production releases until audited. |
| `AuditedPostQuantumExternal` | `false` | `true` | `false` | `"audited-post-quantum-external"` | External C/assembly PQ provider (e.g. `aws-lc-rs` / `X25519MLKEM768`); banned in default builds without an ADR 0003 exception. |

- `BrowserApp` defaults to `TlsProviderProfile::PureRustOfflineDefault` and exposes:
  - `BrowserApp::tls_provider_profile(&self) -> TlsProviderProfile`
  - `BrowserApp::tls_policy_diagnostic(&self) -> String`

### 3. Decoupled `rustls-no-provider` / `custom-provider` Seam for Future Outbound Networking

When outbound HTTPS transport is wired into `web-engine` or a future networking crate:

- `rustls` **must** be declared with `default-features = false` (the `rustls-no-provider` / `custom-provider` seam, enabling only `std`, `tls12`, and `logging` as needed — **never** `aws_lc_rs` or `ring` by default).
- The transport layer **must** accept an injected `rustls::crypto::CryptoProvider` configured by the host application according to `TlsProviderProfile`, keeping protocol logic strictly decoupled from cryptographic backend selection.

### 4. Review Trigger for Adopting an Audited Pure-Rust `X25519MLKEM768` Provider

This ADR shall be reviewed and superseded when a Pure-Rust `rustls::crypto::CryptoProvider` satisfies **all** of the following criteria:

1. **100% Pure Rust:** Zero C/C++ `-sys` crates and zero `cc`, `cmake`, or `bindgen` build dependencies across all `deny.toml` targets (Linux, macOS, Windows, Android, iOS).
2. **Hybrid Post-Quantum `X25519MLKEM768` Support:** Implements IETF/TLS 1.3 `X25519MLKEM768` hybrid key exchange (e.g., audited Pure-Rust `ml-kem` + `x25519-dalek` / `RustCrypto` provider) with interoperability verified against major TLS 1.3 servers.
3. **Independent Security Audit:** Completed a public, independent third-party cryptographic and side-channel/constant-time audit with no unresolved critical or high findings.
4. **Permissive Licensing:** Licensed under `MIT` or `Apache-2.0` (compatible with `deny.toml` `[licenses].allow` without new license exceptions).
5. **Cross-Device CI Parity:** Compiles and passes tests cleanly under `cargo check --workspace`, `--no-default-features`, and all mobile/ARM64 cross-check targets in `.github/workflows/ci.yml`.
6. **Advisory Hygiene (`RUSTSEC-2024-0436`):** Until `rustls-rustcrypto` drops its unmaintained `paste 1.0.15` transitive dependency (or is replaced under criteria 1–5 above), `RUSTSEC-2024-0436` is tracked as a triaged `unmaintained` exception in [`deny.toml`](../../deny.toml) and must be removed as soon as the dependency edge is eliminated.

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
- `./scripts/check_docs_sync.sh`
