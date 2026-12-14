use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use browser_core::{
    ActionClass, ActionSensitivity, ActionSignature, AntiLoopCircuitBreaker, BrowserConfig,
    ByokProviderRef, CircuitBreakerStatus, CompositeProgressFingerprint, ControlMode, CoreError,
    DefaultTaintFirewall, DeviceFormFactor, DeviceProfile, ExecutionMode, HandoffController,
    HandoffReason, HandoffState, InMemoryTabManager, LlmProviderId, MerkleCircuitBreaker,
    MutationOrigin, NavigationPolicy, SecretApiKey, TabManager, TabState, TaintDecision,
    TaintFirewall, TaintGuardedVault, TaintedValue, TrustLevel, UrlPolicy, VaultAccessOutcome,
    VaultKeyHandle, ViewportSize, ZeroizingMemoryVault,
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

    let guarded = TaintGuardedVault::new(
        ZeroizingMemoryVault::new(),
        DefaultTaintFirewall::default(),
    );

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
