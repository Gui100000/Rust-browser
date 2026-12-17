# Support & Q&A

Thank you for using and contributing to **Rust-browser** (`Gui100000/Rust-browser`). Use the routing guide below so your question, bug report, or security disclosure reaches the right place quickly.

---

## 1. Documentation First

Before opening an issue or question, check our core documentation:

- [**README.md**](./README.md) — Current workspace status, 9-crate overview, and local verification commands.
- [**docs/architecture.md**](./docs/architecture.md) — Workspace DAG, trait boundaries, and triple-mode orchestration.
- [**docs/roadmap.md**](./docs/roadmap.md) — 6-phase roadmap distinguishing implemented functionality on `main` from planned phases.
- [**docs/cross-device.md**](./docs/cross-device.md) — Desktop, Tablet, and Phone form factors, `browser-app-ffi`, and `--no-default-features` builds.
- [**docs/security.md**](./docs/security.md) — Taint firewall, Zero-Token Sleep, circuit breaker, WASI/terminal HITL boundaries, and Pure-Rust supply-chain rules.
- [**CONTRIBUTING.md**](./CONTRIBUTING.md) — Toolchain setup, `deny.toml` governance, and pull request workflow.

---

## 2. Where to Ask Questions & Report Issues

| Topic | Where to Go |
| --- | --- |
| **Security vulnerabilities** | **Do NOT open a public issue.** Follow [`SECURITY.md`](./SECURITY.md) and submit a report via [GitHub Private Vulnerability Reporting](https://github.com/Gui100000/Rust-browser/security/advisories/new). |
| **Bugs** | Open a structured [Bug Report](https://github.com/Gui100000/Rust-browser/issues/new?template=bug_report.yml) specifying the affected crate, platform/form factor, and minimal reproduction steps. |
| **Platform & website compatibility** | Open a [Platform & Website Compatibility Report](https://github.com/Gui100000/Rust-browser/issues/new?template=platform_compatibility.yml) for website rendering, CSS/JS/TLS, font, or OS/device-specific issues. |
| **Non-embargoed security hardening & regressions** | Open a [Security Hardening or Compatibility Regression](https://github.com/Gui100000/Rust-browser/issues/new?template=security_or_compat_regression.yml) report for public invariant/policy gaps or cross-platform regressions (never for exploitable vulnerabilities). |
| **Feature & architecture proposals** | Open a structured [Feature Request](https://github.com/Gui100000/Rust-browser/issues/new?template=feature_request.yml) noting Pure-Rust (`deny.toml`) and cross-device considerations. |
| **General questions, usage help & design Q&A** | Search existing [issues](https://github.com/Gui100000/Rust-browser/issues) or ask in [GitHub Discussions](https://github.com/Gui100000/Rust-browser/discussions), or review crate-level `README.md` guides under `crates/*/README.md`. |
| **Privacy & accessibility inquiries** | Review [`PRIVACY.md`](./PRIVACY.md) and [`ACCESSIBILITY.md`](./ACCESSIBILITY.md) before opening a non-security issue. |

---

## 3. Helpful Information to Include

When asking for help or reporting a problem, please include:

1. Output of `rustc --version` and `cargo --version`.
2. Target platform/triple and feature flags used (e.g., default vs. `--no-default-features` or `--features adblock`).
3. The affected workspace crate(s) (`browser-core`, `web-engine`, `file-normalizer`, `agent-mcp`, `browser-migrator`, `media-describer`, `browser-ui`, `browser-app`, or `browser-app-ffi`).
4. Minimal reproduction commands or error logs.

All community interactions are governed by our [Code of Conduct](./CODE_OF_CONDUCT.md).
