# ADR 0003: Pure-Rust Dependency Policy, Canonical Ownership & Exception Registry

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** Gui100000 / Rust-browser Architecture Team (`JZkj9YHKRYk`)

---

## Context

**Rust-browser** enforces a **100% Pure Rust** runtime and strict permissive licensing via [`deny.toml`](../../deny.toml) and [`README.md`](../../README.md). As Phase 2–4 work expanded across web rendering, document normalization, profile migration, and TLS/WASI planning, conflicting proposals emerged across planning loops:

- Rejected proposals to add global `MPL-2.0` approval in `deny.toml` `[licenses].allow`.
- Rejected proposals for uncoordinated C/C++ FFI exceptions (such as `rusqlite`, `ring`, `aws-lc-sys`, `libsqlite3-sys`, or `yeslogic-fontconfig-sys`) without feature gating or exit criteria.
- Rejected proposals for out-of-process external C++ browser engine fallbacks (Blink/Chromium/V8/Gecko IPC adapters).
- Maintaining divergent crate lists for potential future Servo/`blitz-dom` license exceptions across separate governance specs.

Without a single canonical policy owner and a formal exception registry, parallel PRs and loop assessments risk silently eroding the Pure-Rust and permissive-licensing invariants established in [ADR 0001](./0001-pure-rust-workspace-boundaries.md).

## Decision

### 1. Single Canonical Policy Owner

- **Architecture (`JZkj9YHKRYk`)** is the **single canonical owner** of [`deny.toml`](../../deny.toml) policy rules, `[licenses].allow`, `[licenses].exceptions`, and `[bans].deny`.
- All other engineering loops and contributor PRs must reference [`deny.toml`](../../deny.toml), [`repo-state.json`](../../repo-state.json), and this ADR rather than introducing separate or conflicting dependency policies.

### 2. Authoritative Rules Enforced in `deny.toml`

The following rules are authoritative and currently enforced in [`deny.toml`](../../deny.toml):

1. **Zero C/C++ `-sys` Crates in Default Builds:**
   - `deny.toml` scans the workspace with `[graph] all-features = true` and `no-default-features = false`.
   - Workspace dependencies in [`Cargo.toml`](../../Cargo.toml) use `default-features = false` with explicit Pure-Rust feature flags.
   - Default workspace builds and mobile portable builds (`--no-default-features`) must resolve with **zero** C/C++ `-sys`, `cc`, `cmake`, or `bindgen` crates.
   - Currently banned in `deny.toml` `[bans].deny`:
     - Build toolchains & header generators: `cc` (with scoped unreachable cross-target phantom wrapper `android-activity`; see `EXC-0004`), `cmake`, `bindgen`
     - TLS & crypto C/assembly FFI: `openssl-sys`, `native-tls`, `aws-lc-sys`, `ring`
     - C++ JS/OCR runtimes & JIT Wasm runtimes: `deno_core`, `v8`, `tesseract-sys`, `wasmtime`, `wasmtime-wasi`
     - Native system-library FFI: `zstd-sys`, `libsqlite3-sys`, `yeslogic-fontconfig-sys`
2. **Permissive Global Licenses (No Global `MPL-2.0` or `CDLA-Permissive-2.0`):**
   - `deny.toml` `[licenses].allow` permits only permissive licenses: `MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, and `Unlicense`.
   - Additional permissive SPDX licenses (such as `BSL-1.0` or `CDLA-Permissive-2.0`) are **not** globally enabled in `[licenses].allow` and may only be added via an explicit Architecture-reviewed PR updating `deny.toml` and this ADR.
   - Copyleft licenses (`GPL`, `AGPL`, `LGPL`) and **global `MPL-2.0` approval** in `[licenses].allow` are strictly prohibited.
3. **Crate-Scoped License Exceptions Only:**
   - Non-global licenses are permitted **only** via explicit crate-scoped entries in `deny.toml` `[licenses].exceptions`, mirrored in [`repo-state.json`](../../repo-state.json) (`pure_rust_policy.scoped_license_exceptions`) and registered in the table below:
     - `MPL-2.0`: `adblock` (`EXC-0001`, optional `web-engine/adblock`), the `symphonia` 0.6 crate family (`EXC-0002`, `file-normalizer/media`, enabled in `file-normalizer` default features and disabled under `--no-default-features` and `browser-app` defaults), and `cssparser`/`dtoa-short` (`EXC-0005`, unconditional Pure-Rust transitive dependencies via `ammonia` in `file-normalizer`).
     - `CDLA-Permissive-2.0`: `webpki-roots` (`EXC-0003`, optional `web-engine/net`).
     - `OFL-1.1` (`EXC-0006`) and `Ubuntu-font-1.0` (`EXC-0007`): `epaint_default_fonts` (optional `browser-ui/gui-wgpu` via `egui/default_fonts` embedded TTF fonts).
   - Any future verified crate-scoped license exceptions (for example, an audited set of `blitz-dom`/Servo crates) must be added as one single canonical list via an ADR update, never via global `MPL-2.0` approval.
4. **Explicit Rejections:**
   - **External C++ browser engine fallbacks** (out-of-process Blink/Chromium, V8, or Gecko IPC adapters) are explicitly rejected to preserve the 100% Pure-Rust runtime architecture.
   - **Uncoordinated C/C++ FFI exceptions** (`rusqlite`, `ring`, `aws-lc-sys`, `libsqlite3-sys`, `yeslogic-fontconfig-sys`) are explicitly rejected.

### 3. Formal ADR Exception Registry

Any future exception to the default Pure-Rust or permissive-license rules (for example, if an opt-in exception were ever proposed for post-quantum TLS, Wasmtime, legacy SQLite C migration, or Servo crates) **must** satisfy all four admission criteria before merging into `deny.toml`:

1. **Feature-Gated Off by Default (for New Exceptions):** Any new exception must be isolated behind an opt-in Cargo feature that is **disabled** in default workspace builds and in `--no-default-features` mobile/portable builds. Existing grandfathered Pure-Rust `file-normalizer` exceptions (`EXC-0002` enabled in `file-normalizer` defaults / off in `--no-default-features` and `browser-app` defaults; `EXC-0005` unconditional via `ammonia`) are explicitly documented below.
2. **Architecture Sign-Off via ADR:** Must be registered in the table below through a PR approved by Architecture (`JZkj9YHKRYk`).
3. **Documented Pure-Rust Exit Criterion:** Must define a concrete, measurable replacement trigger for removing the exception when a Pure-Rust or permissive-licensed alternative matures.
4. **Automated Verification:** Must pass `cargo deny check advisories licenses bans sources` and `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state`.

| Exception ID | Crate(s) | Scope / Category | Feature Gate (Off by Default?) | Pure-Rust / Permissive Exit Criterion | Status |
| --- | --- | --- | --- | --- | --- |
| `EXC-0001` | `adblock` | Crate-scoped `MPL-2.0` (`deny.toml`) | `web-engine/adblock` (Yes — opt-in) | Replace if a comparable `MIT`/`Apache-2.0` Pure-Rust EasyList engine matures | Active (Pure Rust) |
| `EXC-0002` | `symphonia` `symphonia-bundle-flac` `symphonia-bundle-mp3` `symphonia-codec-aac` `symphonia-codec-adpcm` `symphonia-codec-alac` `symphonia-codec-pcm` `symphonia-codec-vorbis` `symphonia-common` `symphonia-core` `symphonia-format-isomp4` `symphonia-format-mkv` `symphonia-format-ogg` `symphonia-format-riff` `symphonia-metadata` | Crate-scoped `MPL-2.0` | `file-normalizer/media` (off in `--no-default-features`/`browser-app`) | Replace if MIT/Apache-2.0 decoder matures | Active |
| `EXC-0003` | `webpki-roots` | Crate-scoped `CDLA-Permissive-2.0` (`deny.toml`) | `web-engine/net` (Yes — opt-in) | Replace if an audited `MIT`/`Apache-2.0` Pure-Rust CA root bundle or zero-`-sys` trust-store seam matures | Active (Pure Rust) |
| `EXC-0004` | `android-activity` | Scoped `[bans].deny` `wrappers` on `cc` (`deny.toml`) | `browser-ui/gui-wgpu` (Yes — opt-in; unreachable cross-target phantom edge from `winit`, cfg-gated out of Android/iOS) | Remove wrapper once `winit` or `krates`/`cargo-deny` stops resolving the unreachable `cfg(target_os = "android")` `android-activity -> cc` edge on non-Android hosts | Active (Phantom Cross-Target Edge) |
| `EXC-0005` | `cssparser`, `dtoa-short` | Crate-scoped `MPL-2.0` (`deny.toml`) | Unconditional in `file-normalizer` (No — transitive via Pure-Rust `ammonia` HTML sanitizer) | Replace if `ammonia` drops `cssparser`/`dtoa-short` or a comparable `MIT`/`Apache-2.0` Pure-Rust HTML sanitizer matures | Active (Pure Rust) |
| `EXC-0006` | `epaint_default_fonts` | Crate-scoped `OFL-1.1` (`deny.toml`) | `browser-ui/gui-wgpu` (Yes — opt-in via `egui/default_fonts` embedded Hack/Emoji TTF fonts) | Replace if a comparable `MIT`/`Apache-2.0`-licensed embedded Pure-Rust UI font bundle replaces `epaint_default_fonts` | Active (Pure Rust) |
| `EXC-0007` | `epaint_default_fonts` | Crate-scoped `Ubuntu-font-1.0` (`deny.toml`) | `browser-ui/gui-wgpu` (Yes — opt-in via `egui/default_fonts` embedded Ubuntu Light TTF font) | Replace if a comparable `MIT`/`Apache-2.0`-licensed embedded Pure-Rust UI font bundle replaces `epaint_default_fonts` | Active (Pure Rust) |
| _Template_ | _Future PQ TLS / Wasmtime / Servo / Legacy C FFI_ | _Must be crate-scoped & justified_ | _Mandatory opt-in Cargo feature (never default)_ | _Explicit Pure-Rust crate/version replacement trigger required before approval_ | _None Approved_ |

### 4. Triaged Transitive `unmaintained` Advisory Exceptions & Upstream Upgrade Triggers

`deny.toml` (mirrored in `.cargo/audit.toml`) enforces `cargo deny check advisories licenses bans sources` with `[advisories] unmaintained = "all"` and `yanked = "deny"`. Security vulnerabilities (CVEs) are **never** ignored. Only verified low-risk transitive `unmaintained` notices with concrete upstream exit criteria may be temporarily listed in `[advisories].ignore`:

- **`RUSTSEC-2024-0436` (`paste 1.0.15`):** Re-scoped strictly to `candle-core 0.11.1` via `gemm 0.19.0`/`pulp 0.22.3`/`tokenizers 0.23.2` (opt-in `media-describer/candle`). `web-engine/net` removed its `paste 1.0.15` dependency edge by migrating from `rustls-rustcrypto 0.1.0-pre.0` to `rustls-pq-rustcrypto` under [ADR 0005](./0005-tls-crypto-provider-policy.md). **Upgrade trigger:** Remove once `candle-core` (`gemm`/`pulp`/`tokenizers`) drops `paste`.
- **`RUSTSEC-2026-0370` (`zvariant 5.15.1`), `RUSTSEC-2026-0371` (`zbus_names 4.3.5`), `RUSTSEC-2026-0372` (`zvariant_derive 5.15.1`):** Pulled transitively via `zbus 5.19.0` on Linux/Unix by `accesskit_winit 0.34.3`/`accesskit_unix 0.24.2`/`atspi 0.29.0` (`browser-ui/gui-wgpu`). **Upgrade trigger:** Remove once `accesskit_unix`/`atspi` migrate to `zbus 6.0.0+`.
- **`egui-wgpu` / `wgpu 31.0.1+` tracking:** `wgpu` remains pinned at `30.0` in `Cargo.toml` because `egui-wgpu 0.38` requires `wgpu 30`. **Upgrade trigger:** Upgrade `wgpu` to `31.0.1+` as soon as `egui-wgpu` releases `wgpu 31` support.

### 5. Serialized Cargo PR Gate & Canonical Dependency Merge Sequence

To prevent concurrent dependency PRs from causing `Cargo.lock` merge conflicts, bypassing `deny.toml` bans on `cc`, or introducing uncoordinated Wayland `cc` wrappers:

1. **Serialized Cargo PR Merge Gate (`.github/workflows/pr-automation.yml`):**
   - Any PR touching `Cargo.toml`, `Cargo.lock`, or `deny.toml` is serialized through the `hot-surface:cargo-manifests` gate so **at most one** open Cargo PR holds GitHub auto-merge at a time.
   - Additional concurrent Cargo PRs are deferred, labeled `cargo-lock-queue`, and automatically re-evaluated by `auto-merge-sweep` as soon as the active Cargo PR merges or closes.
2. **Canonical Dependency Merge Sequence:**
   - **Stage 1 (Policy & Registry):** `deny.toml`, `.cargo/audit.toml`, and ADR 0003 / ADR 0005 exception updates.
   - **Stage 2 (Toolchain & Core Pins):** Workspace MSRV (`rust-toolchain.toml`, root `Cargo.toml`) and core runtime dependency updates.
   - **Stage 3 (Opt-In Features & Platform Crates):** Feature-gated crate upgrades (including any future Wayland `cc` wrapper exception after explicit ADR 0003 approval).
   - **Stage 4 (Lockfile & Compliance Sync):** `Cargo.lock` refresh and `THIRD_PARTY_LICENSES.md` regeneration via `tools/repo-tool generate-licenses`.
3. **Automated Enforcement:** `tools/repo-tool` (`audit-repo-state`, `audit-workflows`, and `SPEC_RULES`) enforces `deny.toml` <-> ADR 0003 parity, flags unregistered Wayland `cc` wrapper proposals, and verifies the `pr-automation.yml` `cargo-lock-queue` serialization gate.

## Consequences

### Positive
- Eliminates cross-loop contradictions by establishing Architecture (`JZkj9YHKRYk`) as the single canonical owner of `deny.toml` policy.
- Keeps default workspace builds and mobile portable builds 100% Pure Rust with zero C/C++ `-sys` crates and zero global `MPL-2.0` exposure.
- Gives contributors and governance agents a deterministic, auditable admission process (plus automated verification via [`tools/repo-tool`](../../tools/repo-tool/Cargo.toml) and [`repo-state.json`](../../repo-state.json)).

### Negative / Trade-offs
- Evaluating any future crate that requires a scoped license exception or temporary opt-in C FFI bridge requires an explicit ADR update before modifying `deny.toml`.
- Contributors must keep `repo-state.json` and this registry synchronized whenever `deny.toml` exceptions change.

## Verification

- `cargo deny check advisories licenses bans sources`
- `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state`
- `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- audit-repo-state --self-test`
- `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-sync`
- `cargo check --workspace && cargo test --workspace`
- `cargo check -p browser-migrator --no-default-features`
