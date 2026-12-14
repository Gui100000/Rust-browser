#![forbid(unsafe_code)]

//! Black-box adversarial security, Unicode fuzzing, and concurrency regression test suite
//! for per-tab dual/secondary context isolation (`tab_context`) and bidirectional 1,000-char
//! authorization messages (`authorization::messages` & `authorization::store`).

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use browser_core::{
    ActionRiskLevel, ActionSensitivity, AgentContextProfile, AuthorizationRequest, CoreError,
    DEFAULT_COPY_AUDIT_CAPACITY, GrantDuration, HumanAuthorizationDecision,
    HumanAuthorizationResponse, MAX_AUTH_MESSAGE_CHARS, PreAuthorizationDecision,
    PreAuthorizationScope, PreAuthorizationStore, SecondaryTabContext, SelectiveCopyItem,
    StoragePartitionId, TabContextMode, TabContextRegistry, TabId, TrustLevel,
    sanitize_auth_message, sanitize_optional_auth_message,
};

const ALL_TRUST: [TrustLevel; 4] = [
    TrustLevel::UserDirect,
    TrustLevel::TrustedSystem,
    TrustLevel::ExternalToolOutput,
    TrustLevel::UntrustedWebContent,
];
const NON_HUMAN: [TrustLevel; 3] = [
    TrustLevel::TrustedSystem,
    TrustLevel::ExternalToolOutput,
    TrustLevel::UntrustedWebContent,
];
const UNTRUSTED: [TrustLevel; 2] = [
    TrustLevel::UntrustedWebContent,
    TrustLevel::ExternalToolOutput,
];
const BIDI_AND_ZW: [char; 18] = [
    '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{00AD}', '\u{200B}', '\u{200C}', '\u{200D}',
    '\u{2060}', '\u{FEFF}',
];

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn is_forbidden_auth_char(ch: char) -> bool {
    ch.is_control() || BIDI_AND_ZW.contains(&ch)
}

fn form_req(origin: &str, action: &str) -> AuthorizationRequest {
    AuthorizationRequest::new(
        origin,
        action,
        ActionSensitivity::FormSubmission,
        TrustLevel::ExternalToolOutput,
    )
}

fn assert_taint_blocked<T: std::fmt::Debug>(res: Result<T, CoreError>) {
    assert!(
        matches!(res, Err(CoreError::TaintBlocked(_))),
        "expected TaintBlocked, got {res:?}"
    );
}

fn assert_config_err<T: std::fmt::Debug>(res: Result<T, CoreError>) {
    assert!(
        matches!(res, Err(CoreError::ConfigError(_))),
        "expected ConfigError, got {res:?}"
    );
}

fn apply_high(
    store: &PreAuthorizationStore,
    origin: &str,
    action: &str,
    actor: Option<&str>,
    resp: &HumanAuthorizationResponse,
) -> Option<browser_core::PreAuthorizationGrant> {
    let scope =
        PreAuthorizationScope::new(origin, action, actor.map(str::to_owned)).expect("scope");
    store
        .apply_human_response(
            TrustLevel::UserDirect,
            scope,
            ActionRiskLevel::High,
            "Human decision",
            resp,
        )
        .expect("apply_human_response ok")
}

// ============================================================================
// 1. Dual/Secondary Per-Tab Context Isolation (`tab_context`)
// ============================================================================

#[test]
fn dual_isolated_is_default_on_with_globally_distinct_per_tab_partitions() {
    assert_eq!(TabContextMode::default(), TabContextMode::DualIsolated);

    let registry = TabContextRegistry::new();
    let tab_ids: Vec<TabId> = (0u64..32)
        .chain([10_000, u64::MAX - 1, u64::MAX])
        .map(TabId)
        .collect();

    let (mut oauth_ids, mut storage_ids, mut vault_ids) =
        (HashSet::new(), HashSet::new(), HashSet::new());

    for &tab in &tab_ids {
        assert!(registry.get_tab_context(tab).expect("get ok").is_none());
        assert!(matches!(
            registry.tab_mode(tab),
            Err(CoreError::TabNotFound(id)) if id == tab
        ));

        let ctx = registry.ensure_tab_context(tab).expect("ensure ok");
        assert_eq!(ctx.tab_id, tab);
        assert_eq!(ctx.mode(), TabContextMode::DualIsolated);
        assert!(ctx.is_dual_isolated());
        assert!(ctx.unified_risk_ack().is_none());
        assert!(ctx.copy_audit_log().is_empty());
        assert!(ctx.is_terminal_sandbox_required());
        assert!(ctx.is_hitl_terminal_promotion_required());

        let p = ctx.agent_profile();
        assert_eq!(
            p.oauth_cookie_partition_id,
            format!("agent-oauth-tab-{}", tab.0)
        );
        assert_eq!(
            p.storage_partition_id,
            StoragePartitionId(format!("agent-storage-tab-{}", tab.0))
        );
        assert_eq!(p.vault_partition_id, format!("agent-vault-tab-{}", tab.0));
        assert!(oauth_ids.insert(p.oauth_cookie_partition_id.clone()));
        assert!(storage_ids.insert(p.storage_partition_id.clone()));
        assert!(vault_ids.insert(p.vault_partition_id.clone()));
    }
    assert_eq!(oauth_ids.len(), tab_ids.len());
    assert_eq!(storage_ids.len(), tab_ids.len());
    assert_eq!(vault_ids.len(), tab_ids.len());

    // Idempotent ensure preserves state; remove + re-ensure resets cleanly.
    let target = TabId(5);
    registry
        .set_agent_setting(target, TrustLevel::UserDirect, "locale", "en-US")
        .expect("set ok");
    let again = registry.ensure_tab_context(target).expect("re-ensure ok");
    assert_eq!(
        again
            .agent_profile()
            .settings
            .get("locale")
            .map(String::as_str),
        Some("en-US")
    );
    assert!(registry.remove_tab_context(target).expect("remove ok"));
    assert!(!registry.remove_tab_context(target).expect("second remove"));
    let fresh = registry.ensure_tab_context(target).expect("fresh ok");
    assert!(fresh.agent_profile().settings.is_empty());
    assert_eq!(fresh.mode(), TabContextMode::DualIsolated);
}

#[test]
fn adversarial_unified_shared_opt_in_fail_closed_and_redacts_secrets() {
    let registry = TabContextRegistry::new();
    let tab = TabId(77);
    registry.ensure_tab_context(tab).expect("tab registered");

    // Non-UserDirect callers fail closed on both registry and direct context.
    let mut direct_ctx = SecondaryTabContext::new(tab);
    for actor in NON_HUMAN {
        assert_taint_blocked(registry.opt_in_unified_shared(tab, actor, "Accept risk"));
        assert_taint_blocked(direct_ctx.opt_in_unified_shared(actor, "Accept risk"));
    }
    assert_eq!(
        registry.tab_mode(tab).expect("mode"),
        TabContextMode::DualIsolated
    );
    assert!(direct_ctx.unified_risk_ack().is_none());

    // Missing, whitespace-only, control-char, and >512-byte risk acks fail closed.
    let oversized = "a".repeat(513);
    for bad in [
        "",
        "   ",
        "\t\r\n",
        "ok\nforged: true",
        "ok\0null",
        oversized.as_str(),
    ] {
        assert_config_err(registry.opt_in_unified_shared(tab, TrustLevel::UserDirect, bad));
    }
    assert_eq!(
        registry.tab_mode(tab).expect("mode"),
        TabContextMode::DualIsolated
    );

    // Valid UserDirect opt-in redacts Bearer/Basic/API-key/password/URL secrets.
    let note = "Accept risk: Bearer sk-live-999111 api_key=sk-test-442211 \
         apikey: second-7788 password=MySuperSecretPass!99 access_token=tok_abc123 \
         https://alice:url-secret-pw@internal.example.com/admin";
    let ack = registry
        .opt_in_unified_shared(tab, TrustLevel::UserDirect, note)
        .expect("valid human opt-in");
    assert_eq!(ack.acknowledged_by, TrustLevel::UserDirect);
    for raw in [
        "sk-live-999111",
        "sk-test-442211",
        "second-7788",
        "MySuperSecretPass!99",
        "tok_abc123",
        "url-secret-pw",
    ] {
        assert!(
            !ack.acknowledgment_note.contains(raw),
            "UnifiedSharedRiskAck leaked '{raw}' in: {}",
            ack.acknowledgment_note
        );
    }
    assert!(ack.acknowledgment_note.contains("[REDACTED]"));
    assert_eq!(
        registry.tab_mode(tab).expect("mode"),
        TabContextMode::UnifiedShared
    );
    let stored = registry.get_tab_context(tab).expect("get").expect("exists");
    assert_eq!(stored.unified_risk_ack(), Some(&ack));

    // Untrusted actors cannot restore DualIsolated; TrustedSystem can, clearing ack.
    for actor in UNTRUSTED {
        assert_taint_blocked(registry.restore_dual_isolated(tab, actor));
    }
    registry
        .restore_dual_isolated(tab, TrustLevel::TrustedSystem)
        .expect("restore ok");
    let restored = registry.get_tab_context(tab).expect("get").expect("exists");
    assert_eq!(restored.mode(), TabContextMode::DualIsolated);
    assert!(restored.unified_risk_ack().is_none());
}

#[test]
fn terminal_sandbox_and_hitl_gate_are_unbypassable_across_modes_actors_and_tampered_serde() {
    let registry = TabContextRegistry::new();
    let tab = TabId(88);
    assert!(registry.is_terminal_sandbox_required(TabId(999_999)));
    assert!(registry.is_hitl_terminal_promotion_required(TabId(999_999)));

    let mut ctx = registry.ensure_tab_context(tab).expect("tab created");
    let profile = AgentContextProfile::for_tab(tab);
    assert!(profile.is_terminal_sandbox_required());
    assert!(profile.is_hitl_terminal_promotion_required());

    for opt_in_unified in [false, true] {
        if opt_in_unified {
            registry
                .opt_in_unified_shared(tab, TrustLevel::UserDirect, "Operator risk ack")
                .expect("registry opt-in");
            ctx.opt_in_unified_shared(TrustLevel::UserDirect, "Operator risk ack")
                .expect("direct opt-in");
            assert_eq!(ctx.mode(), TabContextMode::UnifiedShared);
        }
        assert!(ctx.is_terminal_sandbox_required());
        assert!(ctx.is_hitl_terminal_promotion_required());
        assert!(ctx.agent_profile().is_terminal_sandbox_required());
        assert!(ctx.agent_profile().is_hitl_terminal_promotion_required());
        assert!(registry.is_terminal_sandbox_required(tab));
        assert!(registry.is_hitl_terminal_promotion_required(tab));

        for actor in ALL_TRUST {
            assert_taint_blocked(ctx.disable_terminal_sandbox(actor));
            assert_taint_blocked(ctx.disable_hitl_terminal_gate(actor));
            assert_taint_blocked(registry.disable_terminal_sandbox(tab, actor));
            assert_taint_blocked(registry.disable_hitl_terminal_gate(tab, actor));
        }
    }

    // Tampering serialized TOML to `terminal_sandbox_enforced = false` cannot bypass invariants.
    let serialized = toml::to_string(&ctx).expect("serialize context");
    let tampered = serialized.replace(
        "terminal_sandbox_enforced = true",
        "terminal_sandbox_enforced = false",
    );
    assert!(tampered.contains("terminal_sandbox_enforced = false"));
    let parsed: SecondaryTabContext = toml::from_str(&tampered).expect("deserialize tampered");
    assert_eq!(parsed.mode(), TabContextMode::UnifiedShared);
    assert!(parsed.is_terminal_sandbox_required());
    assert!(parsed.is_hitl_terminal_promotion_required());
    assert!(parsed.agent_profile().is_terminal_sandbox_required());
    assert!(parsed.agent_profile().is_hitl_terminal_promotion_required());
}

#[test]
fn selective_copy_all_variants_blocks_escalation_redacts_secrets_and_bounds_audit() {
    let registry = TabContextRegistry::new();
    let tab = TabId(101);
    registry.ensure_tab_context(tab).expect("tab created");

    let items = [
        SelectiveCopyItem::Setting {
            key: "upstream_auth".to_owned(),
            value: "Bearer live-tok-777 password=db_pass_999 api_key=key_sec_555".to_owned(),
        },
        SelectiveCopyItem::CookiePartitionEntry {
            domain: "app.example.com".to_owned(),
            name: "__Host-session".to_owned(),
            partition_id: "human-partition-101".to_owned(),
        },
        SelectiveCopyItem::OAuthHandleRef {
            provider_id: "github".to_owned(),
            handle_id: "opaque-oauth-secret-handle-4242".to_owned(),
            scopes: vec!["read:user".to_owned(), "repo:status".to_owned()],
        },
        SelectiveCopyItem::StorageEntry {
            origin: "https://app.example.com".to_owned(),
            key: "cached_jwt".to_owned(),
            value: "eyJhbGciOiJIUzI1NiJ9.super-secret-storage-value".to_owned(),
        },
    ];
    let secrets = [
        "live-tok-777",
        "db_pass_999",
        "key_sec_555",
        "opaque-oauth-secret-handle-4242",
        "super-secret-storage-value",
    ];

    // Debug output on SelectiveCopyItem must never leak secrets.
    let all_dbg = format!("{items:?}");
    for s in secrets {
        assert!(!all_dbg.contains(s), "Debug leaked '{s}'");
    }

    // Non-UserDirect actors are fail-closed rejected for every variant and setting mutation.
    for actor in NON_HUMAN {
        for item in &items {
            assert_taint_blocked(registry.selective_copy_from_human(tab, actor, item.clone()));
        }
        assert_taint_blocked(registry.set_agent_setting(tab, actor, "theme", "dark"));
        assert_taint_blocked(registry.remove_agent_setting(tab, actor, "theme"));
    }
    assert!(registry.copy_audit_log(tab).expect("audit").is_empty());

    // Invalid fields (empty, control chars, >512 bytes) fail closed.
    let bad_items = [
        SelectiveCopyItem::Setting {
            key: "   ".to_owned(),
            value: "ok".to_owned(),
        },
        SelectiveCopyItem::Setting {
            key: "good".to_owned(),
            value: "bad\nvalue".to_owned(),
        },
        SelectiveCopyItem::Setting {
            key: "k".repeat(513),
            value: "ok".to_owned(),
        },
        SelectiveCopyItem::CookiePartitionEntry {
            domain: "example.com".to_owned(),
            name: "bad\0cookie".to_owned(),
            partition_id: "p1".to_owned(),
        },
        SelectiveCopyItem::OAuthHandleRef {
            provider_id: "github".to_owned(),
            handle_id: "h1".to_owned(),
            scopes: vec!["read:user".to_owned(), "  ".to_owned()],
        },
        SelectiveCopyItem::StorageEntry {
            origin: "https://example.com".to_owned(),
            key: "k".to_owned(),
            value: "v\r\ninjected".to_owned(),
        },
    ];
    for bad in bad_items {
        assert_config_err(registry.selective_copy_from_human(tab, TrustLevel::UserDirect, bad));
    }

    // All 4 variants succeed for UserDirect and redact secrets in SelectiveCopyRecord.
    let kinds = [
        "setting",
        "cookie_partition_entry",
        "oauth_handle_ref",
        "storage_entry",
    ];
    for (item, kind) in items.iter().zip(kinds) {
        let rec = registry
            .selective_copy_from_human(tab, TrustLevel::UserDirect, item.clone())
            .expect("UserDirect copy succeeds");
        assert_eq!(rec.tab_id, tab);
        assert_eq!(rec.item_kind, kind);
        assert_eq!(rec.copied_by, TrustLevel::UserDirect);
        for s in secrets {
            assert!(
                !rec.redacted_summary.contains(s),
                "SelectiveCopyRecord leaked '{s}' in: {}",
                rec.redacted_summary
            );
        }
    }

    let ctx = registry.get_tab_context(tab).expect("get").expect("exists");
    let profile_dbg = format!("{:?}", ctx.agent_profile());
    for s in secrets {
        assert!(!profile_dbg.contains(s), "Profile Debug leaked '{s}'");
    }

    // Bounded audit capacity retains the most recent DEFAULT_COPY_AUDIT_CAPACITY entries.
    for i in 0..(DEFAULT_COPY_AUDIT_CAPACITY + 25) {
        registry
            .selective_copy_from_human(
                tab,
                TrustLevel::UserDirect,
                SelectiveCopyItem::Setting {
                    key: format!("k_{i}"),
                    value: format!("v_{i}"),
                },
            )
            .expect("bounded copy ok");
    }
    let audit = registry.copy_audit_log(tab).expect("audit");
    assert_eq!(audit.len(), DEFAULT_COPY_AUDIT_CAPACITY);
    assert!(
        audit
            .last()
            .expect("non-empty")
            .redacted_summary
            .contains(&format!("k_{}", DEFAULT_COPY_AUDIT_CAPACITY + 24))
    );
}

#[test]
fn concurrent_tab_context_registry_stress_has_no_panics_or_cross_tab_leakage() {
    const THREADS: usize = 20;
    const OPS: usize = 25;
    let registry = TabContextRegistry::new();

    std::thread::scope(|scope| {
        for tid in 0..THREADS {
            let reg = &registry;
            scope.spawn(move || {
                let tab = TabId(tid as u64 + 1);
                let init = reg.ensure_tab_context(tab).expect("ensure ok");
                assert_eq!(init.mode(), TabContextMode::DualIsolated);

                for step in 0..OPS {
                    reg.set_agent_setting(
                        tab,
                        TrustLevel::UserDirect,
                        format!("t{tid}_k{step}"),
                        format!("t{tid}_v{step}"),
                    )
                    .expect("set ok");
                    reg.selective_copy_from_human(
                        tab,
                        TrustLevel::UserDirect,
                        SelectiveCopyItem::CookiePartitionEntry {
                            domain: format!("tab-{tid}.example.com"),
                            name: format!("c_{step}"),
                            partition_id: format!("p-{tid}"),
                        },
                    )
                    .expect("cookie ok");
                    reg.selective_copy_from_human(
                        tab,
                        TrustLevel::UserDirect,
                        SelectiveCopyItem::StorageEntry {
                            origin: format!("https://tab-{tid}.example.com"),
                            key: format!("s_{step}"),
                            value: format!("secret-{tid}-{step}"),
                        },
                    )
                    .expect("storage ok");

                    assert_taint_blocked(reg.selective_copy_from_human(
                        tab,
                        TrustLevel::UntrustedWebContent,
                        SelectiveCopyItem::Setting {
                            key: "evil".to_owned(),
                            value: "pwned".to_owned(),
                        },
                    ));
                    assert_taint_blocked(reg.disable_terminal_sandbox(tab, TrustLevel::UserDirect));
                    assert_taint_blocked(
                        reg.disable_hitl_terminal_gate(tab, TrustLevel::UserDirect),
                    );
                    assert!(reg.is_terminal_sandbox_required(tab));
                    assert!(reg.is_hitl_terminal_promotion_required(tab));

                    if tid % 2 == 0 && step % 5 == 0 {
                        reg.opt_in_unified_shared(
                            tab,
                            TrustLevel::UserDirect,
                            format!("ack-{tid}-{step} Bearer tok-{tid}-{step}"),
                        )
                        .expect("opt-in ok");
                        assert!(reg.is_terminal_sandbox_required(tab));
                        reg.restore_dual_isolated(tab, TrustLevel::UserDirect)
                            .expect("restore ok");
                    }

                    let neighbor = TabId(((tid + 1) % THREADS) as u64 + 1);
                    let _ = reg.get_tab_context(neighbor).expect("read ok");
                }
            });
        }
    });

    for tid in 0..THREADS {
        let tab = TabId(tid as u64 + 1);
        let ctx = registry.get_tab_context(tab).expect("get").expect("exists");
        assert_eq!(ctx.mode(), TabContextMode::DualIsolated);
        assert!(ctx.is_terminal_sandbox_required());
        assert!(ctx.is_hitl_terminal_promotion_required());

        let p = ctx.agent_profile();
        assert_eq!(p.settings.len(), OPS);
        assert_eq!(p.copied_cookies.len(), OPS);
        assert_eq!(p.copied_storage_entries.len(), OPS);
        assert!(
            p.settings
                .keys()
                .all(|k| k.starts_with(&format!("t{tid}_k")))
        );
        assert!(
            p.copied_cookies
                .values()
                .all(|c| c.domain == format!("tab-{tid}.example.com"))
        );
        assert!(
            p.copied_storage_entries
                .keys()
                .all(|k| k.starts_with(&format!("https://tab-{tid}.example.com::")))
        );
    }
}

// ============================================================================
// 2. Bidirectional 1,000-Char Authorization Messages (`authorization::messages` & `store`)
// ============================================================================

#[test]
fn exact_1000_char_boundary_for_ascii_and_multibyte_utf8_cjk_emoji() {
    assert_eq!(MAX_AUTH_MESSAGE_CHARS, 1_000);
    assert_eq!(sanitize_auth_message("").expect("empty ok"), "");
    assert_eq!(sanitize_optional_auth_message(None).expect("none ok"), None);

    for (ch, utf8_len) in [('A', 1), ('é', 2), ('漢', 3), ('🦀', 4)] {
        assert_eq!(ch.len_utf8(), utf8_len);
        let ok_1000: String = std::iter::repeat_n(ch, MAX_AUTH_MESSAGE_CHARS).collect();
        let bad_1001: String = std::iter::repeat_n(ch, MAX_AUTH_MESSAGE_CHARS + 1).collect();

        assert_eq!(ok_1000.len(), MAX_AUTH_MESSAGE_CHARS * utf8_len);
        assert_eq!(
            sanitize_auth_message(&ok_1000)
                .expect("1000 ok")
                .chars()
                .count(),
            MAX_AUTH_MESSAGE_CHARS
        );
        let req = form_req("https://api.example.com", "form.submit")
            .with_agent_message(&ok_1000)
            .expect("req 1000 ok");
        assert_eq!(
            req.agent_message().map(|s| s.chars().count()),
            Some(MAX_AUTH_MESSAGE_CHARS)
        );
        let resp = HumanAuthorizationResponse::with_message(
            HumanAuthorizationDecision::AllowOnce,
            &ok_1000,
        )
        .expect("resp 1000 ok");
        assert_eq!(
            resp.human_message().map(|s| s.chars().count()),
            Some(MAX_AUTH_MESSAGE_CHARS)
        );

        assert_config_err(sanitize_auth_message(&bad_1001));
        assert_config_err(sanitize_optional_auth_message(Some(&bad_1001)));
        assert_config_err(
            form_req("https://api.example.com", "form.submit").with_agent_message(&bad_1001),
        );
        assert_config_err(HumanAuthorizationResponse::with_message(
            HumanAuthorizationDecision::Deny,
            &bad_1001,
        ));
    }

    let mixed_1000 = format!(
        "{}{}{}{}",
        "a".repeat(250),
        "Ж".repeat(250),
        "語".repeat(250),
        "🔐".repeat(250)
    );
    assert_eq!(
        sanitize_auth_message(&mixed_1000)
            .expect("mixed 1000 ok")
            .chars()
            .count(),
        1_000
    );
    assert_config_err(sanitize_auth_message(&format!("{mixed_1000}!")));
}

#[test]
fn adversarial_unicode_sanitization_strips_bidi_zero_width_and_c0_c1_controls() {
    let mut payload = String::from("START");
    for ch in BIDI_AND_ZW {
        payload.push(ch);
    }
    payload.push_str("_MID_");
    for code in (0x00u32..=0x1F)
        .chain(std::iter::once(0x7F))
        .chain(0x80u32..=0x9F)
    {
        if let Some(ch) = char::from_u32(code) {
            payload.push(ch);
        }
    }
    payload.push_str("END");

    let req = form_req("https://bank.example.com", "transfer.preview")
        .with_agent_message(&payload)
        .expect("agent msg ok");
    assert_eq!(req.agent_message(), Some("START_MID_END"));

    let resp = HumanAuthorizationResponse::allow_once(Some(&payload)).expect("human msg ok");
    assert_eq!(resp.human_message(), Some("START_MID_END"));

    // >1,000 raw chars stripping to exactly 1,000 visible chars succeeds; 1,001 fails closed.
    let mut raw_1000_vis = String::new();
    for i in 0..MAX_AUTH_MESSAGE_CHARS {
        if i % 4 == 0 {
            raw_1000_vis.push_str("\u{202E}\u{200B}\u{0007}\u{009B}");
        }
        raw_1000_vis.push('x');
    }
    assert!(raw_1000_vis.chars().count() > MAX_AUTH_MESSAGE_CHARS);
    let cleaned = sanitize_auth_message(&raw_1000_vis).expect("1000 visible ok");
    assert_eq!(cleaned.chars().count(), MAX_AUTH_MESSAGE_CHARS);
    assert!(!cleaned.chars().any(is_forbidden_auth_char));

    raw_1000_vis.push('y');
    assert_config_err(sanitize_auth_message(&raw_1000_vis));

    // 2,000 purely forbidden chars strip cleanly to empty string.
    let only_forbidden: String = (0..2_000)
        .map(|i| BIDI_AND_ZW[i % BIDI_AND_ZW.len()])
        .collect();
    assert_eq!(
        sanitize_auth_message(&only_forbidden).expect("empty ok"),
        ""
    );
}

#[test]
fn deterministic_unicode_fuzz_sanitize_auth_message_never_panics_and_is_idempotent() {
    let mut rng = SplitMix64(0x5EED_CAFE_1234_ABCD);
    let safe = [
        'a', 'Z', '0', ' ', '.', '/', 'é', 'Ж', '漢', '語', '🦀', '🔐',
    ];
    let ctrls = ['\0', '\x07', '\n', '\r', '\t', '\x1B', '\x7F', '\u{0085}'];

    for _ in 0..500 {
        let len = rng.gen_range(1_400);
        let mut raw = String::with_capacity(len * 2);
        let mut visible = 0usize;

        for _ in 0..len {
            let b = rng.gen_range(10);
            let ch = if b < 6 {
                visible += 1;
                safe[rng.gen_range(safe.len())]
            } else if b < 8 {
                BIDI_AND_ZW[rng.gen_range(BIDI_AND_ZW.len())]
            } else {
                ctrls[rng.gen_range(ctrls.len())]
            };
            raw.push(ch);
        }

        match sanitize_auth_message(&raw) {
            Ok(clean) => {
                assert!(visible <= MAX_AUTH_MESSAGE_CHARS);
                assert_eq!(clean.chars().count(), visible);
                assert!(!clean.chars().any(is_forbidden_auth_char));
                assert_eq!(sanitize_auth_message(&clean).expect("idempotent"), clean);
            }
            Err(CoreError::ConfigError(_)) => assert!(visible > MAX_AUTH_MESSAGE_CHARS),
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
}

#[test]
fn end_to_end_pre_auth_store_all_five_decisions_replay_exhaustion_and_tamper_checks() {
    let store = PreAuthorizationStore::new();
    let origin = "https://shop.example.com";
    let actor = "planner-agent-1";

    // 1. AllowOnce: single consumption then exhaustion on replay.
    let r_once = HumanAuthorizationResponse::allow_once(Some("Approved once.\u{202E}\u{200B}\n"))
        .expect("ok");
    let g_once = apply_high(&store, origin, "order.place", Some(actor), &r_once).expect("grant");
    assert_eq!(g_once.human_message.as_deref(), Some("Approved once."));

    let req_once = form_req(origin, "order.place")
        .with_actor(actor)
        .with_agent_message("Submitting order; can save draft if denied.\u{2066}")
        .expect("req ok");
    assert_eq!(
        req_once.agent_message(),
        Some("Submitting order; can save draft if denied.")
    );
    assert_eq!(
        store.evaluate_request(&req_once).expect("eval 1"),
        PreAuthorizationDecision::Allowed {
            grant_id: g_once.grant_id.clone(),
            remaining_uses: Some(0),
        }
    );
    assert!(!store.is_grant_active(&g_once.grant_id).expect("active"));
    assert!(matches!(
        store.evaluate_request(&req_once).expect("eval 2"),
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));

    // 2. AllowTimes(3): 2 -> 1 -> 0 -> RequiresHumanApproval.
    let r_times = HumanAuthorizationResponse::allow_times(3, Some("Up to 3 updates")).expect("ok");
    let g_times = apply_high(&store, origin, "cart.update", Some(actor), &r_times).expect("grant");
    assert_eq!(g_times.human_message.as_deref(), Some("Up to 3 updates"));
    let req_times = form_req(origin, "cart.update").with_actor(actor);
    for rem in [2u32, 1, 0] {
        assert_eq!(
            store.evaluate_request(&req_times).expect("eval"),
            PreAuthorizationDecision::Allowed {
                grant_id: g_times.grant_id.clone(),
                remaining_uses: Some(rem),
            }
        );
    }
    assert!(matches!(
        store.evaluate_request(&req_times).expect("exhausted"),
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));

    // 3. AllowForSession: scoped to matching session_id and revocable.
    let r_sess = HumanAuthorizationResponse::allow_for_session("sess-99", None).expect("ok");
    let g_sess = apply_high(&store, origin, "coupon.apply", None, &r_sess).expect("grant");
    assert!(g_sess.human_message.is_none());
    let req_s_ok = form_req(origin, "coupon.apply").with_session_id("sess-99");
    let req_s_bad = form_req(origin, "coupon.apply").with_session_id("sess-other");
    assert_eq!(
        store.evaluate_request(&req_s_ok).expect("ok"),
        PreAuthorizationDecision::Allowed {
            grant_id: g_sess.grant_id.clone(),
            remaining_uses: None,
        }
    );
    assert!(matches!(
        store.evaluate_request(&req_s_bad).expect("wrong sess"),
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));
    assert_eq!(store.revoke_session("sess-99").expect("revoke"), 1);
    assert!(matches!(
        store.evaluate_request(&req_s_ok).expect("after revoke"),
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));

    // 4. AllowPermanently + direct grant_with_message.
    let r_perm =
        HumanAuthorizationResponse::allow_permanently(Some("Always allow wishlist")).expect("ok");
    let g_perm = apply_high(&store, origin, "wishlist.add", None, &r_perm).expect("grant");
    let req_perm = form_req(origin, "wishlist.add");
    for _ in 0..3 {
        assert_eq!(
            store.evaluate_request(&req_perm).expect("perm"),
            PreAuthorizationDecision::Allowed {
                grant_id: g_perm.grant_id.clone(),
                remaining_uses: None,
            }
        );
    }
    assert!(store.revoke(&g_perm.grant_id).expect("revoke"));
    let g_direct = store
        .grant_with_message(
            TrustLevel::TrustedSystem,
            PreAuthorizationScope::new(origin, "wishlist.add", None).expect("scope"),
            GrantDuration::AllowOnce,
            ActionRiskLevel::Medium,
            "System policy",
            Some("Check stock\u{202E}\u{FEFF}"),
        )
        .expect("grant_with_message");
    assert_eq!(g_direct.human_message.as_deref(), Some("Check stock"));

    // 5. Deny: returns Ok(None) without minting a grant.
    let s_deny = PreAuthorizationScope::new(origin, "account.delete", None).expect("scope");
    let r_deny = HumanAuthorizationResponse::deny(Some("Archive instead.")).expect("ok");
    assert!(apply_high(&store, origin, "account.delete", None, &r_deny).is_none());

    // Invalid decision parameters and post-construction field tampering fail closed.
    assert_config_err(HumanAuthorizationResponse::allow_times(0, None));
    assert_config_err(HumanAuthorizationResponse::allow_for_session("   ", None));
    assert_config_err(HumanAuthorizationResponse::allow_for_session(
        "bad session",
        None,
    ));

    let mut tampered_req = req_once;
    tampered_req.agent_message = Some("x".repeat(MAX_AUTH_MESSAGE_CHARS + 1));
    assert_config_err(store.evaluate_request(&tampered_req));

    let mut tampered_resp = r_deny;
    tampered_resp.human_message = Some("y".repeat(MAX_AUTH_MESSAGE_CHARS + 1));
    assert_config_err(store.apply_human_response(
        TrustLevel::UserDirect,
        s_deny,
        ActionRiskLevel::High,
        "Tampered",
        &tampered_resp,
    ));

    // Untrusted actors cannot mint/apply; UntrustedWebContent cannot trigger Credential/Payment.
    let wildcard = PreAuthorizationScope::new(origin, "*", None).expect("scope");
    for untrusted in UNTRUSTED {
        assert_taint_blocked(store.grant_with_message(
            untrusted,
            wildcard.clone(),
            GrantDuration::AllowOnce,
            ActionRiskLevel::Low,
            "forged",
            Some("forged"),
        ));
        assert_taint_blocked(store.apply_human_response(
            untrusted,
            wildcard.clone(),
            ActionRiskLevel::Low,
            "forged",
            &HumanAuthorizationResponse::allow_once(None).expect("ok"),
        ));
    }
    store
        .grant_with_message(
            TrustLevel::UserDirect,
            wildcard,
            GrantDuration::AllowPermanently,
            ActionRiskLevel::Critical,
            "Broad grant",
            None,
        )
        .expect("grant ok");
    for sens in [
        ActionSensitivity::CredentialAccess,
        ActionSensitivity::PaymentOrDestructive,
    ] {
        let req =
            AuthorizationRequest::new(origin, "vault.read", sens, TrustLevel::UntrustedWebContent);
        assert!(matches!(
            store.evaluate_request(&req).expect("eval"),
            PreAuthorizationDecision::Denied { .. }
        ));
    }
}

#[test]
fn concurrent_pre_auth_store_evaluation_prevents_double_spend_and_races() {
    const THREADS: usize = 20;

    // 1. Atomic AllowOnce race: exact 1 Allowed, 19 RequiresHumanApproval.
    let once_store = PreAuthorizationStore::new();
    let once_grant = apply_high(
        &once_store,
        "https://pay.example.com",
        "checkout.confirm",
        None,
        &HumanAuthorizationResponse::allow_once(Some("Single checkout")).expect("ok"),
    )
    .expect("grant");

    let (once_ok, once_wait) = (AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|scope| {
        for i in 0..THREADS {
            let (store_ref, ok_ref, wait_ref) = (&once_store, &once_ok, &once_wait);
            let gid = once_grant.grant_id.as_str();
            scope.spawn(move || {
                let req = form_req("https://pay.example.com", "checkout.confirm")
                    .with_agent_message(format!("worker-{i}\u{200B}"))
                    .expect("msg");
                match store_ref.evaluate_request(&req).expect("eval") {
                    PreAuthorizationDecision::Allowed {
                        grant_id,
                        remaining_uses,
                    } => {
                        assert_eq!(grant_id, gid);
                        assert_eq!(remaining_uses, Some(0));
                        ok_ref.fetch_add(1, Ordering::SeqCst);
                    }
                    PreAuthorizationDecision::RequiresHumanApproval { .. } => {
                        wait_ref.fetch_add(1, Ordering::SeqCst);
                    }
                    other => panic!("unexpected decision: {other:?}"),
                }
            });
        }
    });
    assert_eq!(once_ok.load(Ordering::SeqCst), 1);
    assert_eq!(once_wait.load(Ordering::SeqCst), THREADS - 1);
    assert!(
        !once_store
            .is_grant_active(&once_grant.grant_id)
            .expect("ok")
    );

    // 2. Atomic AllowTimes(5) race + concurrent Deny responses and list_grants.
    let multi_store = PreAuthorizationStore::new();
    let multi_grant = multi_store
        .grant_with_message(
            TrustLevel::UserDirect,
            PreAuthorizationScope::new("https://api.example.com", "item.create", None)
                .expect("scope"),
            GrantDuration::AllowTimes { remaining: 5 },
            ActionRiskLevel::High,
            "Allow 5 creates",
            Some("Max 5"),
        )
        .expect("grant");

    let (multi_ok, multi_wait) = (AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|scope| {
        for i in 0..THREADS {
            let (store_ref, ok_ref, wait_ref) = (&multi_store, &multi_ok, &multi_wait);
            let gid = multi_grant.grant_id.as_str();
            scope.spawn(move || {
                let req = form_req("https://api.example.com", "item.create")
                    .with_agent_message(format!("worker-{i}"))
                    .expect("msg");
                match store_ref.evaluate_request(&req).expect("eval") {
                    PreAuthorizationDecision::Allowed { grant_id, .. } => {
                        assert_eq!(grant_id, gid);
                        ok_ref.fetch_add(1, Ordering::SeqCst);
                    }
                    PreAuthorizationDecision::RequiresHumanApproval { .. } => {
                        wait_ref.fetch_add(1, Ordering::SeqCst);
                    }
                    other => panic!("unexpected decision: {other:?}"),
                }

                let deny = HumanAuthorizationResponse::deny(Some("concurrent deny")).expect("ok");
                assert!(
                    store_ref
                        .apply_human_response(
                            TrustLevel::UserDirect,
                            PreAuthorizationScope::new("https://other.example.com", "noop", None)
                                .expect("scope"),
                            ActionRiskLevel::Low,
                            "Concurrent deny",
                            &deny,
                        )
                        .expect("deny")
                        .is_none()
                );
                assert!(!store_ref.list_grants().expect("list").is_empty());
            });
        }
    });
    assert_eq!(multi_ok.load(Ordering::SeqCst), 5);
    assert_eq!(multi_wait.load(Ordering::SeqCst), THREADS - 5);
    assert!(
        !multi_store
            .is_grant_active(&multi_grant.grant_id)
            .expect("ok")
    );
}
