use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use browser_core::{
    ActionClass, ActionSensitivity, ActionSignature, AntiLoopCircuitBreaker, BrowserConfig,
    ByokProviderRef, CircuitBreakerStatus, CompositeProgressFingerprint, ControlMode, CoreError,
    DefaultTaintFirewall, DeviceFormFactor, DeviceProfile, DisabledTerminalBackend, ExecutionMode,
    HandoffController, HandoffReason, HandoffResolution, HandoffState, InMemoryTabManager,
    LlmProviderId, MerkleCircuitBreaker, MutationOrigin, NavigationPolicy,
    PolicyCheckingTerminalBackend, PolicyCheckingWasiSandbox, SandboxDecision,
    SandboxExecutionPolicy, SandboxTarget, SecretApiKey, TabId, TabManager, TabState,
    TaintDecision, TaintFirewall, TaintGuardedVault, TaintedValue, TerminalApprovalToken,
    TerminalBackend, TerminalCommandRequest, TerminalCommandResult, TrustLevel, UrlPolicy,
    VaultAccessOutcome, VaultKeyHandle, ViewportSize, WasiExecutionRequest, WasiResourceLimits,
    WasiSandbox, ZeroizingMemoryVault, mint_terminal_approval_from_human,
};

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn gen_ascii_string(&mut self, max_len: usize) -> String {
        const ALPHABET: &[u8] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:/?#[]@!$&'()*+,;=-._~%\\ \t\r\n\0";
        let len = self.gen_range(max_len + 1);
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let b = ALPHABET[self.gen_range(ALPHABET.len())];
            out.push(b as char);
        }
        out
    }
}

#[test]
fn integration_config_tabs_handoff_and_device_profiles() {
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        default_homepage: "https://www.rust-lang.org".to_owned(),
        form_factor_override: Some(DeviceFormFactor::Tablet),
        ..BrowserConfig::default()
    };
    let toml_text = config.to_toml().expect("config should serialize");
    let parsed = BrowserConfig::from_toml(&toml_text).expect("config should round-trip");
    assert_eq!(parsed, config);

    let mut tabs =
        InMemoryTabManager::new("integration-session").with_navigation_policy(parsed.navigation);
    let root = tabs
        .create_tab(&parsed.default_homepage)
        .expect("validated homepage should open");
    let child = tabs
        .create_child_tab(root, "https://docs.rs/browser-core")
        .expect("child tab should open");
    tabs.set_tab_state(child, TabState::WaitingForHuman)
        .expect("tab state update should succeed");
    assert_eq!(
        tabs.get_tab(child).expect("child exists").state,
        TabState::WaitingForHuman
    );
    tabs.set_tab_expanded(root, false)
        .expect("collapse should succeed");
    assert!(!tabs.get_tab(root).expect("root exists").expanded);
    tabs.close_tab(root).expect("closing root should reparent");
    assert_eq!(tabs.get_tab(child).expect("child exists").parent_id, None);
    assert_eq!(tabs.active_tab().map(|t| t.id), Some(child));

    let mut handoff = HandoffController::new(ControlMode::HeadlessGrounding, true);
    assert!(handoff.can_emit_agent_updates());
    handoff.request_human_intervention(HandoffReason::TwoFactorAuth);
    assert!(!handoff.can_emit_agent_updates());
    assert!(matches!(
        handoff.switch_mode(ControlMode::AutonomousAgent),
        Err(CoreError::InvalidTransition(_))
    ));
    let resumed = handoff
        .resume_from_human(Some(ControlMode::Collaborative))
        .expect("resume should exit WaitingForHuman");
    assert_eq!(resumed, ControlMode::Collaborative);
    assert_eq!(
        handoff.state(),
        HandoffState::Active {
            mode: ControlMode::Collaborative
        }
    );

    let phone = DeviceProfile::from_viewport(ViewportSize::new(390, 844, 3.0));
    let tablet = DeviceProfile::from_viewport(ViewportSize::new(768, 1024, 2.0));
    let desktop = DeviceProfile::from_viewport(ViewportSize::new(1440, 900, 1.0));
    assert_eq!(phone.form_factor, DeviceFormFactor::Phone);
    assert_eq!(tablet.form_factor, DeviceFormFactor::Tablet);
    assert_eq!(desktop.form_factor, DeviceFormFactor::Desktop);
}

#[test]
fn integration_url_policy_trait_validates_urls_and_resolved_ips() {
    let policy: Box<dyn UrlPolicy> = Box::new(NavigationPolicy::default());
    let validated = policy
        .validate_url("  https://example.org/docs?q=1  ")
        .expect("public https URL should validate");
    assert_eq!(validated.as_str(), "https://example.org/docs?q=1");
    assert!(
        policy
            .validate_resolved_ip(&IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
            .is_ok()
    );
    assert!(matches!(
        policy.validate_resolved_ip(&IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))),
        Err(CoreError::NavigationBlocked(_))
    ));
    assert!(matches!(
        policy.validate_resolved_ip(&IpAddr::V6(Ipv6Addr::LOCALHOST)),
        Err(CoreError::NavigationBlocked(_))
    ));
}

#[test]
fn fuzz_merkle_circuit_breaker_invariants() {
    let mut rng = SplitMix64::new(0xC1BC_0001_5EED_CAFE);
    let mut saw_repeat_trip = false;
    let mut saw_oscillation_trip = false;

    for threshold in 0..=6u32 {
        let effective = threshold.max(1);
        let max_history = (effective as usize).saturating_add(1).max(4);
        let mut breaker = MerkleCircuitBreaker::new(threshold);
        let mut expected_history: VecDeque<u64> = VecDeque::with_capacity(max_history);
        let mut expected_last: Option<u64> = None;
        let mut expected_repeats: u32 = 0;
        let mut expected_tripped = false;

        for step in 0usize..300 {
            if step.is_multiple_of(47) && expected_tripped {
                breaker.reset();
                expected_history.clear();
                expected_last = None;
                expected_repeats = 0;
                expected_tripped = false;
                assert!(!breaker.is_tripped());
            }

            // Pick from a small pool so repeats and 2-state oscillations occur frequently
            // alongside random hashes.
            let hash = if rng.gen_range(4) == 0 {
                rng.next_u64()
            } else {
                (rng.next_u64() % 3) + 1
            };

            let status = breaker.record_action_hash(hash);
            if expected_tripped {
                assert_eq!(
                    status,
                    CircuitBreakerStatus::Tripped {
                        consecutive_no_op_actions: expected_repeats
                    }
                );
                assert!(breaker.is_tripped());
                continue;
            }

            if expected_history.len() == max_history {
                expected_history.pop_front();
            }
            expected_history.push_back(hash);

            if expected_last == Some(hash) {
                expected_repeats += 1;
                if expected_repeats >= effective {
                    expected_tripped = true;
                    saw_repeat_trip = true;
                    assert_eq!(
                        status,
                        CircuitBreakerStatus::Tripped {
                            consecutive_no_op_actions: expected_repeats
                        }
                    );
                    assert!(breaker.is_tripped());
                    continue;
                }
            } else {
                expected_last = Some(hash);
                expected_repeats = 0;
            }

            let is_two_state_oscillation = expected_history.len() >= max_history
                && expected_history.len() >= 4
                && expected_history[0] != expected_history[1]
                && (2..expected_history.len())
                    .all(|idx| expected_history[idx] == expected_history[idx - 2]);

            if is_two_state_oscillation {
                expected_repeats = effective;
                expected_tripped = true;
                saw_oscillation_trip = true;
                assert_eq!(
                    status,
                    CircuitBreakerStatus::Tripped {
                        consecutive_no_op_actions: expected_repeats
                    }
                );
            } else {
                assert_eq!(
                    status,
                    CircuitBreakerStatus::Closed {
                        consecutive_no_op_actions: expected_repeats
                    }
                );
            }
            assert_eq!(breaker.is_tripped(), expected_tripped);
        }
    }

    assert!(
        saw_repeat_trip,
        "fuzz test should exercise consecutive-repeat trips"
    );
    assert!(
        saw_oscillation_trip,
        "fuzz test should exercise 2-state oscillation trips"
    );
}

#[test]
fn fuzz_default_taint_firewall_fail_closed_invariants() {
    let mut rng = SplitMix64::new(0x7A1A_7000_DEAD_BEEF);
    let trusts = [
        TrustLevel::UntrustedWebContent,
        TrustLevel::ExternalToolOutput,
        TrustLevel::UserDirect,
        TrustLevel::TrustedSystem,
    ];
    let sensitivities = [
        ActionSensitivity::ReadOnly,
        ActionSensitivity::Navigation,
        ActionSensitivity::FormSubmission,
        ActionSensitivity::LocalFileUpload,
        ActionSensitivity::CredentialAccess,
        ActionSensitivity::PaymentOrDestructive,
    ];

    for _ in 0..1_000 {
        let strict = (rng.next_u64() & 1) == 0;
        let fw = DefaultTaintFirewall::new(strict);
        let trust = trusts[rng.gen_range(trusts.len())];
        let sensitivity = sensitivities[rng.gen_range(sensitivities.len())];
        let provenance = rng.gen_ascii_string(24);
        let wrapped = TaintedValue::new(rng.next_u64(), trust, provenance.clone());
        assert_eq!(wrapped.trust(), trust);
        assert_eq!(wrapped.provenance(), provenance);

        let decision = fw.evaluate(wrapped.trust(), sensitivity);
        match (trust, sensitivity) {
            (TrustLevel::TrustedSystem | TrustLevel::UserDirect, _)
            | (_, ActionSensitivity::ReadOnly) => {
                assert_eq!(decision, TaintDecision::Allow);
            }
            (
                TrustLevel::UntrustedWebContent,
                ActionSensitivity::CredentialAccess | ActionSensitivity::PaymentOrDestructive,
            ) => {
                assert!(matches!(decision, TaintDecision::Deny { .. }));
            }
            (TrustLevel::UntrustedWebContent | TrustLevel::ExternalToolOutput, _) => {
                assert!(matches!(
                    decision,
                    TaintDecision::RequireHumanApproval { .. }
                ));
            }
        }
    }
}

#[test]
fn fuzz_navigation_policy_and_config_toml_no_panics() {
    let mut rng = SplitMix64::new(0x4A71_9011_C100_0001);
    let policy = NavigationPolicy::default();
    let prefixes = [
        "",
        "http://",
        "https://",
        "file://",
        "javascript:",
        "data:text/html,",
        "http://[::1]",
        "http://127.0.0.1:",
        "https://user:secret-token@",
        "about:",
    ];

    for _ in 0..600 {
        let prefix = prefixes[rng.gen_range(prefixes.len())];
        let suffix = rng.gen_ascii_string(48);
        let candidate = format!("{prefix}{suffix}");
        let res = policy.validate_url(&candidate);
        if let Err(err) = res {
            let msg = err.to_string();
            assert!(!msg.contains("secret-token"));
        }

        let random_toml = rng.gen_ascii_string(96);
        let _ = BrowserConfig::from_toml(&random_toml);
    }
}

#[test]
fn integration_composite_progress_circuit_breaker_end_to_end() {
    let mut breaker = MerkleCircuitBreaker::default();
    let mut progress = CompositeProgressFingerprint {
        filtered_dom_hash: 0x1000,
        url_hash: 0x2000,
        scroll_offset_px: (0, 0),
        canvas_perceptual_hash: None,
    };

    // Varied read-only tools stay closed without touching the DOM mutation state.
    for idx in 0..5 {
        let sig = ActionSignature::from_parts("tantivy_search", None, &format!("q=topic_{idx}"));
        assert_eq!(
            breaker.record_classified_action(ActionClass::ReadOnly, &sig, &progress),
            CircuitBreakerStatus::Closed {
                consecutive_no_op_actions: 0
            }
        );
    }

    // VisualMutating actions on a <canvas> progress via perceptual hash changes.
    let canvas_sig = ActionSignature::from_parts("canvas_zoom", Some("canvas#graph"), "delta=10");
    for frame in [0xA1u64, 0xA2, 0xA3] {
        progress.canvas_perceptual_hash = Some(frame);
        assert_eq!(
            breaker.record_classified_action(ActionClass::VisualMutating, &canvas_sig, &progress),
            CircuitBreakerStatus::Closed {
                consecutive_no_op_actions: 0
            }
        );
    }

    // Two stalls + PageTimer drift + Human collaborative edit + final stall -> trips.
    let click_sig = ActionSignature::from_parts("click", Some("#submit"), "");
    assert_eq!(
        breaker.record_classified_action(ActionClass::DomMutating, &click_sig, &progress),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 1
        }
    );
    assert_eq!(
        breaker.record_classified_action(ActionClass::DomMutating, &click_sig, &progress),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 2
        }
    );
    let timer_state = CompositeProgressFingerprint {
        filtered_dom_hash: 0xFFFF,
        ..progress
    };
    breaker.record_origin_mutation(MutationOrigin::PageTimer, &timer_state);

    let human_state = CompositeProgressFingerprint {
        filtered_dom_hash: 0x3000,
        ..progress
    };
    breaker.record_origin_mutation(MutationOrigin::Human, &human_state);
    assert!(!breaker.is_tripped());

    assert_eq!(
        breaker.record_classified_action(ActionClass::DomMutating, &click_sig, &human_state),
        CircuitBreakerStatus::Tripped {
            consecutive_no_op_actions: 3
        }
    );
    assert!(breaker.is_tripped());

    breaker.reset();
    assert!(!breaker.is_tripped());
}

#[test]
fn integration_byok_vault_config_and_taint_guarded_access() {
    let provider = LlmProviderId::new("openai").expect("valid provider slug");
    let handle = VaultKeyHandle::for_provider(&provider, "default").expect("valid handle");
    let raw_secret = "sk-live-integration-secret-do-not-serialize";

    let mut cfg = BrowserConfig::default();
    cfg.vault.providers.push(
        ByokProviderRef::new(
            provider.clone(),
            Some("https://api.openai.com/v1".to_owned()),
            handle.clone(),
        )
        .expect("valid provider ref"),
    );

    let toml_text = cfg.to_toml().expect("config serializes");
    assert!(toml_text.contains(handle.as_str()));
    assert!(!toml_text.contains(raw_secret));
    let parsed_cfg = BrowserConfig::from_toml(&toml_text).expect("config round-trips");
    assert_eq!(parsed_cfg, cfg);

    let resolved_handle = &parsed_cfg
        .vault
        .find_by_provider(&provider)
        .expect("provider exists")
        .key_handle;

    let guarded =
        TaintGuardedVault::new(ZeroizingMemoryVault::new(), DefaultTaintFirewall::default());

    // User directly stores the BYOK key.
    assert_eq!(
        guarded
            .store_key(
                TrustLevel::UserDirect,
                resolved_handle,
                SecretApiKey::new(raw_secret).expect("valid key"),
            )
            .expect("store allowed"),
        VaultAccessOutcome::Allowed(())
    );

    // Untrusted web prompt injection attempting to read or delete the key is denied.
    assert!(matches!(
        guarded.get_key(TrustLevel::UntrustedWebContent, resolved_handle),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        guarded.delete_key(TrustLevel::UntrustedWebContent, resolved_handle),
        Err(CoreError::TaintBlocked(_))
    ));

    // External tool output must pause for human approval rather than exposing the key.
    let pending = guarded
        .get_key(TrustLevel::ExternalToolOutput, resolved_handle)
        .expect("approval required outcome");
    assert!(pending.requires_human_approval());

    // Trusted system runtime resolves the key inside a short-lived scope and redacts Debug.
    let secret = guarded
        .get_key(TrustLevel::TrustedSystem, resolved_handle)
        .expect("trusted read succeeds")
        .into_allowed()
        .expect("outcome allowed")
        .expect("key present");
    assert_eq!(format!("{secret:?}"), "SecretApiKey(\"[REDACTED]\")");
    assert_eq!(secret.expose_secret(), raw_secret);
}

struct StubDesktopTerminalBackend;

impl TerminalBackend for StubDesktopTerminalBackend {
    fn execute_command(
        &self,
        request: &TerminalCommandRequest,
        approval: &TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        approval.verify(approval.tab_id(), request)?;
        Ok(TerminalCommandResult::with_bounded_output(
            format!("ok:{}", request.program),
            String::new(),
            0,
            request.max_output_bytes,
        ))
    }
}

#[test]
fn integration_wasi_sandbox_and_desktop_gated_terminal_handoff() {
    let policy = SandboxExecutionPolicy::default();
    let limits = WasiResourceLimits::new(
        500_000,
        8 * 1024 * 1024,
        2_000,
        vec!["/workspace/project".to_owned()],
    )
    .expect("valid WASI limits");

    // 1. WASI sandbox executes uniformly across Desktop, Tablet, and Phone.
    let wasi_req = WasiExecutionRequest::new("markdown-formatter", TrustLevel::ExternalToolOutput);
    for form_factor in [
        DeviceFormFactor::Desktop,
        DeviceFormFactor::Tablet,
        DeviceFormFactor::Phone,
    ] {
        let sandbox = PolicyCheckingWasiSandbox::with_noop(form_factor, policy);
        let result = sandbox
            .execute_wasi(&wasi_req, &limits)
            .expect("WASI sandbox must work across all device form factors");
        assert_eq!(result.exit_code, 0);
        assert!(result.fuel_consumed <= limits.fuel_budget);
    }

    // 2. TerminalCommand is unconditionally denied on Tablet and Phone (directs to WasiSandbox).
    let term_req = TerminalCommandRequest::new(
        "cargo",
        vec!["check".to_owned()],
        TrustLevel::ExternalToolOutput,
    );
    for mobile in [DeviceFormFactor::Tablet, DeviceFormFactor::Phone] {
        match policy
            .evaluate_terminal(mobile, &term_req)
            .expect("valid request")
        {
            SandboxDecision::Deny { reason } => assert!(reason.contains("WasiSandbox")),
            other => panic!("expected Deny on {mobile:?}, got {other:?}"),
        }
    }

    // 3. UntrustedWebContent is always denied for TerminalCommand even when strict = false.
    let relaxed = SandboxExecutionPolicy::new(false);
    let untrusted_cmd = TerminalCommandRequest::new(
        "sh",
        vec!["-c".to_owned(), "echo pwned".to_owned()],
        TrustLevel::UntrustedWebContent,
    );
    assert!(matches!(
        relaxed.evaluate(
            DeviceFormFactor::Desktop,
            SandboxTarget::TerminalCommand,
            TrustLevel::UntrustedWebContent,
        ),
        SandboxDecision::Deny { .. }
    ));
    assert!(matches!(
        mint_terminal_approval_from_human(&HandoffResolution::Approved, TabId(1), &untrusted_cmd,),
        Err(CoreError::TaintBlocked(_))
    ));

    // 4. ExternalToolOutput on Desktop pauses in WaitingForHuman (Zero-Token Sleep),
    //    then mints a non-forgeable TerminalApprovalToken only upon HandoffResolution::Approved.
    assert!(matches!(
        policy
            .evaluate_terminal(DeviceFormFactor::Desktop, &term_req)
            .expect("valid request"),
        SandboxDecision::RequireHumanApproval { .. }
    ));

    let mut handoff = HandoffController::new(ControlMode::AutonomousAgent, true);
    handoff.request_human_intervention(HandoffReason::UserRequested);
    assert!(!handoff.can_emit_agent_updates());

    // Denied human resolution cannot mint a token.
    handoff
        .resolve_from_human(
            HandoffResolution::Denied {
                reason: Some("operator declined".to_owned()),
            },
            ControlMode::HumanGui,
        )
        .expect("resolve denied");
    assert!(matches!(
        mint_terminal_approval_from_human(
            handoff.last_resolution().expect("resolution recorded"),
            TabId(42),
            &term_req,
        ),
        Err(CoreError::TaintBlocked(_))
    ));

    // Approved human resolution mints a TabId- and command-hash-bound token.
    handoff.request_human_intervention(HandoffReason::UserRequested);
    assert!(!handoff.can_emit_agent_updates());
    handoff
        .resolve_from_human(HandoffResolution::Approved, ControlMode::AutonomousAgent)
        .expect("resolve approved");
    assert!(handoff.can_emit_agent_updates());

    let token = policy
        .authorize_terminal_with_human(
            DeviceFormFactor::Desktop,
            handoff.last_resolution().expect("resolution recorded"),
            TabId(42),
            &term_req,
        )
        .expect("approved desktop resolution should mint token");

    let desktop_backend = PolicyCheckingTerminalBackend::new(
        DeviceFormFactor::Desktop,
        policy,
        StubDesktopTerminalBackend,
    );
    let output = desktop_backend
        .execute_for_tab(TabId(42), &term_req, &token)
        .expect("desktop execution with verified token should succeed");
    assert_eq!(output.exit_code, 0);
    assert_eq!(output.stdout, "ok:cargo");

    // Reusing the same token on a different tab or on a mobile/disabled backend fails closed.
    assert!(matches!(
        desktop_backend.execute_for_tab(TabId(99), &term_req, &token),
        Err(CoreError::TaintBlocked(_))
    ));
    let mobile_backend = PolicyCheckingTerminalBackend::new(
        DeviceFormFactor::Phone,
        policy,
        StubDesktopTerminalBackend,
    );
    assert!(matches!(
        mobile_backend.execute_for_tab(TabId(42), &term_req, &token),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        DisabledTerminalBackend.execute_command(&term_req, &token),
        Err(CoreError::TaintBlocked(_))
    ));
}

#[test]
fn integration_core_browsing_state_navigation_bookmarks_history_downloads() {
    use browser_core::{
        BookmarkStore, BrowsingHistoryStore, ClearBrowsingDataScope, DownloadRegistry,
        DownloadState, sanitize_download_filename,
    };

    // 1. Per-tab navigation history stack + loading + focus fallback
    let mut tabs = InMemoryTabManager::new("browsing-int").with_max_history_per_tab(4);
    let t1 = tabs
        .new_tab("https://www.rust-lang.org")
        .expect("open rust-lang");
    let t2 = tabs.new_tab("https://docs.rs").expect("open docs.rs");
    tabs.activate_tab(t1).expect("focus t1");
    tabs.set_tab_loading(t1, true).expect("loading on");
    assert!(tabs.is_tab_loading(t1));

    let nav2 = tabs
        .navigate_tab(t1, "https://doc.rust-lang.org/book/", "The Rust Book")
        .expect("nav book")
        .clone();
    tabs.set_tab_loading(t1, false).expect("loading off");
    assert!(!tabs.is_tab_loading(t1));
    assert_eq!(nav2.title, "The Rust Book");
    assert!(tabs.can_go_back(t1));
    assert!(!tabs.can_go_forward(t1));

    let back = tabs.go_back(t1).expect("go back").clone();
    assert_eq!(back.url, "https://www.rust-lang.org");
    assert!(tabs.can_go_forward(t1));

    // Navigating from back position truncates forward entry.
    tabs.navigate_tab(t1, "https://crates.io", "crates.io")
        .expect("nav crates");
    assert!(!tabs.can_go_forward(t1));

    // 2. Bookmarks + JSON export/import
    let bookmarks = BookmarkStore::new();
    let bm = bookmarks
        .add(
            "https://crates.io",
            "crates.io",
            "Rust",
            vec!["packages".to_owned()],
        )
        .expect("add bookmark");
    assert_eq!(bookmarks.search("packages").len(), 1);
    let exported = bookmarks.export_json();
    let imported_store = BookmarkStore::new();
    assert_eq!(imported_store.import_json(&exported).expect("import"), 1);
    assert_eq!(imported_store.list()[0].url, bm.url);

    // 3. Global history + GDPR/CCPA scoped erasure coordinated with TabManager
    let history = BrowsingHistoryStore::new();
    history
        .record_visit_at("https://www.rust-lang.org", "Rust", 10_000, Some(t1))
        .expect("visit 1");
    history
        .record_visit_at("https://crates.io", "crates.io", 20_000, Some(t1))
        .expect("visit 2");
    assert_eq!(history.search_by_origin("https://crates.io").len(), 1);

    let history_scope = ClearBrowsingDataScope {
        history: true,
        ..ClearBrowsingDataScope::default()
    };
    assert_eq!(history.apply_erasure_scope(history_scope), 2);
    assert!(history.is_empty());
    let _receipt = tabs.clear_session_data(history_scope);
    assert!(!tabs.can_go_back(t1));

    // Closing active tab t1 falls back to t2.
    tabs.close_tab(t1).expect("close t1");
    assert_eq!(tabs.active_tab().map(|t| t.id), Some(t2));

    // 4. Downloads + path-traversal sanitization + taint firewall check
    let downloads = DownloadRegistry::new();
    let dl = downloads
        .start(
            "https://static.rust-lang.org/dist/rust.tar.gz",
            "../../../evil/rust.tar.gz",
            Some(4096),
        )
        .expect("start download");
    assert_eq!(
        dl.filename,
        sanitize_download_filename("../../../evil/rust.tar.gz")
    );
    assert_eq!(dl.filename, "rust.tar.gz");
    assert_eq!(dl.taint, TrustLevel::UntrustedWebContent);

    let fw = DefaultTaintFirewall::default();
    assert!(matches!(
        fw.evaluate(
            dl.tainted_filename().trust(),
            ActionSensitivity::LocalFileUpload
        ),
        TaintDecision::RequireHumanApproval { .. }
    ));

    let dl = downloads.complete(dl.id).expect("complete download");
    assert_eq!(dl.state, DownloadState::Completed);
}
