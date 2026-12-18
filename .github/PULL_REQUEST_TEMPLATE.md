## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Issues

Closes #

<!-- Use Closes #123, Fixes #123, or Resolves #123 to auto-link tracked issues and update triage labels. Remove if not applicable. -->

## Checklist

- [ ] **Issue Linkage:** Linked any tracked issue using `Closes #N`, `Fixes #N`, or `Resolves #N` (or confirmed no tracked issue applies).
- [ ] **100% Pure Rust Compliance:** No C/C++ `-sys` crates or FFI traps (`openssl-sys`, `native-tls`, `zstd-sys`, `deno_core`, `v8`, `tesseract-sys`) introduced.
- [ ] **License & `deny.toml` Governance:** Dependencies use `default-features = false` where applicable and satisfy `deny.toml` permissive license rules (`MIT`/`Apache-2.0`/etc.).
- [ ] **Cross-Device Portability:** `--no-default-features` checks pass for `browser-migrator`, `web-engine`, `file-normalizer`, and `browser-app`.
- [ ] **Tests & Lints:** `cargo check --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `cargo test -p web-engine --features adblock` pass cleanly.
- [ ] **Doc Readability & Hygiene:** Core guides (`README.md`, `AGENTS.md`, `docs/roadmap.md`, `CONTRIBUTING.md`) stay concise (`<= 500`-char lines outside code blocks/badges, `<= 2` milestone PR citations per core guide) with granular PR history placed in `CHANGELOG.md`.
- [ ] **Plain-Language CLI & UI Copy:** User-facing CLI banners, errors, and UI prompts use clear, plain-language copy without raw `{:?}` Debug formatting or stale phase labels.
- [ ] **End-to-End UX Wiring:** Any new or modified desktop `ChromeRenderAction` / UI controls are wired end-to-end into `BrowserApp` and verified by `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-sync`.

## Verification

<!-- Describe the commands run or evidence confirming the change works as expected. -->
