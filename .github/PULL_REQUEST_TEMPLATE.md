## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Issues

<!-- Link related issues, e.g., Closes #123 -->

## Checklist

- [ ] **100% Pure Rust Compliance:** No C/C++ `-sys` crates or FFI traps (`openssl-sys`, `native-tls`, `zstd-sys`, `deno_core`, `v8`, `tesseract-sys`) introduced.
- [ ] **License & `deny.toml` Governance:** Dependencies use `default-features = false` where applicable and satisfy `deny.toml` permissive license rules (`MIT`/`Apache-2.0`/etc.).
- [ ] **Cross-Device Portability:** `--no-default-features` checks pass for `browser-migrator`, `web-engine`, `file-normalizer`, and `browser-app`.
- [ ] **Tests & Lints:** `cargo check --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `cargo test -p web-engine --features adblock` pass cleanly.

## Verification

<!-- Describe the commands run or evidence confirming the change works as expected. -->
