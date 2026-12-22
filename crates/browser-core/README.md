# `browser-core`

Core Pure-Rust domain types, TOML configuration, tab/dual-context isolation, hardened browsing stores, IPv6 SSRF URL policy, triple-mode Handoff state machine (Zero-Token Sleep), 3-action anti-loop circuit breaker, fail-closed taint firewall, audit/action logs, BYOK vault, sandbox/rights policies, guidance skills, and cross-device form-factor abstractions.

`browser-core` enforces `#![forbid(unsafe_code)]` and is free of GUI toolkits (`egui`, `wgpu`, `winit`) and web engines (`html5ever`, `boa_engine`) so it runs identically on Desktop, Tablet, and Phone targets.

## Allowed Internal Workspace Dependencies

- `none` (leaf crate in the workspace DAG — see [`docs/architecture.md`](../../docs/architecture.md))

## Cargo Features

`default = []` (all features are opt-in so mobile and minimal builds stay lightweight).

| Feature | Default | Description |
| --- | --- | --- |
| `persistence` | No | Enables `persistence` (`RedbTabManager`, `RedbAuditSink`) backed by Pure-Rust `redb` + `serde_json`. |
| `desktop-keyring` | No | Enables `os_keyring` (`OsKeyringVault`) backed by desktop OS keyring crates (`keyring`, `oo7`, `futures-lite`). |
| `updater` | No | Enables `updater` for Ed25519 signed self-update manifest/artifact verification (`ed25519-dalek`, `semver`, `serde_json`, `sha2`). |
| `webauthn` | No | Enables `PasskeyWebAuthnProvider` backed by Pure-Rust `passkey` (`rust-crypto`) with `XChaCha20Poly1305`-encrypted `redb` storage. |

## Key Public Modules, Traits & Types

| Module | Key Exports | Responsibility |
| --- | --- | --- |
| `action_log` | `BrowserActionLogStore`, `ActionLogAnalyzer`, `BrowserActionLogEntry`, `ActionActorSegment` | Segmented human/AI/LLM action log storage, redaction, import/export, and diagnostics. |
| `audit` | `AuditSink`, `InMemoryAuditSink`, `AuditRecord`, `ActorIdentity`, `redact_sensitive_text` | Structured audit logging with secret redaction and actor provenance. |
| `authorization` | `PreAuthorizationStore`, `ZeroizingOAuthCookieVault`, `HumanAuthorizationDecision`, `assess_action_risk` | Granular pre-authorization grants, OAuth/cookie vault, and sanitized 1,000-char human messages. |
| `browsing` | `BookmarkStore`, `BrowsingHistoryStore`, `DownloadRegistry`, `sanitize_download_filename`, `redact_url_query_secrets` | Hardened bookmarks, history (query-secret redaction), and download filename sanitization. |
| `builtin_skills` | `builtin_modern_web_guidance_skills`, `register_builtin_modern_web_guidance` | Built-in modern web guidance skill definitions for humans, agents, and LLMs. |
| `circuit_breaker` | `AntiLoopCircuitBreaker`, `MerkleCircuitBreaker`, `CircuitBreakerStatus`, `ActionSignature` | 3-action anti-loop circuit breaker tracking consecutive identical semantic Merkle hashes. |
| `config` | `BrowserConfig`, `ExecutionMode`, `PrivacyConfig`, `AgentConfig`, `AccessibilityConfig`, `ThemePreference` | Granular TOML-serializable browser, privacy, accessibility, and agent configuration. |
| `config_store` | `ConfigLoadReport`, `backup_path_for`, `create_atomic_backup` | Bounded, atomic `config.toml` loading and backup management. |
| `device` | `DeviceFormFactor`, `ViewportSize`, `DeviceCapabilities`, `DeviceProfile` | Cross-device breakpoints (`< 600px` Phone, `600..1024px` Tablet, `>= 1024px` Desktop). |
| `error` | `CoreError` | Structured domain error type. |
| `handoff` | `HandoffController`, `HandoffState`, `ControlMode`, `HandoffReason`, `HandoffResolution` | Triple-mode Human <-> AI handoff state machine enforcing Zero-Token Sleep and `emergency_stop()`. |
| `hooks` | `LifecycleHook`, `InMemoryHookBus`, `LifecycleEvent`, `HookDecision` | Synchronous lifecycle hook bus for policy inspection and interception. |
| `os_keyring` (`desktop-keyring`) | `OsKeyringVault`, `OsKeyringBackendKind`, `DEFAULT_KEYRING_SERVICE` | Feature-gated desktop OS keyring storage for BYOK credentials. |
| `path_guard` | `ensure_safe_output_dir`, `validate_output_file_path`, `write_safe_output_file` | Safe output-path canonicalization, symlink/traversal rejection, and private file creation. |
| `persistence` (`persistence`) | `RedbTabManager`, `RedbAuditSink`, `TAB_STORE_SCHEMA_VERSION`, `AUDIT_STORE_SCHEMA_VERSION` | Feature-gated `redb`-backed persistent tab and audit stores with schema versioning. |
| `rights` | `RightsPolicyEvaluator`, `RobotsTxt`, `TdmRep`, `RightsDecision`, `RightsMetadata` | `robots.txt` and `tdmrep.json` origin rights evaluation and caching. |
| `sandbox` | `SandboxExecutionPolicy`, `WasiSandbox`, `TerminalBackend`, `TerminalApprovalToken` | WASI resource limits and HITL-approved desktop terminal execution policies. |
| `secure_fs` | `open_private_file`, `write_private_file_atomic` | Cross-platform owner-only (`0600`/DACL) atomic file writing helpers. |
| `skills` | `SkillRegistry`, `SkillDocument`, `validate_skill_directory` | Validated local skill loading and registration with directory permission checks. |
| `tab` | `TabManager`, `InMemoryTabManager`, `TabId`, `SessionId`, `TabState`, `TabSummary` | Platform-agnostic shared-session tab lifecycle management. |
| `tab_context` | `TabContextRegistry`, `TabContextMode`, `UnifiedSharedRiskAck`, `SelectiveCopyRequest` | Dual/isolated-by-default Human vs. AI per-tab context isolation and audited selective copy. |
| `taint` | `TaintFirewall`, `DefaultTaintFirewall`, `TaintedValue<T>`, `TrustLevel`, `ActionSensitivity`, `TaintDecision` | Fail-closed anti-prompt-injection firewall with immutable taint provenance. |
| `updater` (`updater`) | `UpdateManifest`, `verify_manifest_signature`, `UpdateChannel`, `PendingUpgradeState` | Feature-gated Ed25519 signed update verification, channel selection, and rollback state. |
| `url_policy` | `NavigationPolicy`, `is_private_or_reserved_ip`, `validate_navigation_url` | Scheme validation and IPv4/IPv6 SSRF classifier blocking private/reserved/transitional ranges. |
| `vault` | `CredentialVault`, `TaintGuardedVault`, `InMemoryVault`, `SecretBytes` | Zeroizing BYOK credential vault with taint-guarded access enforcement. |

## Verification Commands

```bash
cargo check -p browser-core
cargo test -p browser-core
cargo test -p browser-core --all-features
cargo clippy -p browser-core --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p browser-core --no-deps
```

## Related Documentation

- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/security.md`](../../docs/security.md)
- [`docs/cross-device.md`](../../docs/cross-device.md)
