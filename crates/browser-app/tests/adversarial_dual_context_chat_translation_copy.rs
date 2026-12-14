//! Black-box adversarial security, Unicode fuzzing, boundary, and cross-device regression test
//! suite for the 5 user-approved features wired into [`BrowserApp`] in PR #172 (`970504e7`):
//! 1. Per-tab dual/secondary agent context (`TabContextMode::DualIsolated` default ON)
//! 2. Bidirectional 1,000-character authorization messages (`agent_message` / `human_message`)
//! 3. Multi-agent text-only chat controls (10,000-char cap, 1 msg/sec rate limit, permanent ban)
//! 4. Agent translation overrides (default `"en"`, untrusted rejection, explicit BCP-47 overrides)
//! 5. Exact copy/selection with non-rendering character markers & `>10,000`-char auto-export

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use agent_mcp::{
    AgentError, BridgeChannelId, BridgeError, BridgeMessage, BridgeMessageRequest,
    MAX_BRIDGE_CHAT_MESSAGE_CHARS, MIN_AGENT_MESSAGE_INTERVAL_MS, McpServerInterface, McpToolCall,
    ParticipantDescriptor, ParticipantRole,
};
use browser_app::{AppHostTarget, BrowserApp, PreAuthRequest};
use browser_core::{
    ActionSensitivity, AuthorizationRequest, BrowserConfig, ControlMode, CoreError,
    DeviceFormFactor, HandoffState, HumanAuthorizationDecision, MAX_AUTH_MESSAGE_CHARS,
    PreAuthorizationDecision, SelectiveCopyItem, TabContextMode, TabManager,
    TerminalCommandRequest, TrustLevel, ViewportSize,
};
use browser_ui::{
    DUAL_ISOLATED_BADGE_LABEL, PreAuthDecisionCommand, PreAuthDecisionWithMessage,
    TabContextCommand, UNIFIED_SHARED_BADGE_LABEL,
};
use file_normalizer::exact_copy::{
    AgentCopyPayload, ExactCopyExportConfig, ExactCopyScope, MAX_INLINE_AGENT_COPY_CHARS,
    build_exact_copy,
};
use web_engine::translation::{
    AgentTranslationOverride, TranslationOverrideProvenance, TranslationTargetLanguage,
};
use web_engine::{DomNodeData, DomNodeId, WebEngineError};

static EXPORT_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

const NON_HUMAN: [TrustLevel; 3] = [
    TrustLevel::UntrustedWebContent,
    TrustLevel::ExternalToolOutput,
    TrustLevel::TrustedSystem,
];

fn cross_device_profiles() -> [(AppHostTarget, ViewportSize, DeviceFormFactor); 3] {
    [
        (
            AppHostTarget::Desktop,
            ViewportSize::new(1440, 900, 1.0),
            DeviceFormFactor::Desktop,
        ),
        (
            AppHostTarget::Android,
            ViewportSize::new(820, 1180, 2.0),
            DeviceFormFactor::Tablet,
        ),
        (
            AppHostTarget::Ios,
            ViewportSize::new(390, 844, 3.0),
            DeviceFormFactor::Phone,
        ),
    ]
}

fn app_for(host: AppHostTarget, vp: ViewportSize) -> BrowserApp {
    BrowserApp::new(host, BrowserConfig::default(), vp)
}

fn desktop_app() -> BrowserApp {
    app_for(AppHostTarget::Desktop, ViewportSize::new(1440, 900, 1.0))
}

fn unique_export_dir(label: &str) -> PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = EXPORT_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "rust_browser_adv_{label}_{}_{ns}_{seq}",
        std::process::id()
    ))
}

fn assert_taint_denied<T: std::fmt::Debug>(res: Result<T, AgentError>, ctx: &str) {
    assert!(
        matches!(res, Err(AgentError::TaintDenied(_))),
        "{ctx}: {res:?}"
    );
}

fn assert_banned<T: std::fmt::Debug>(res: Result<T, AgentError>) {
    assert!(matches!(
        res,
        Err(AgentError::Bridge(
            BridgeError::ParticipantPermanentlyBanned { .. }
        ))
    ));
}

fn assert_no_secrets_leaked(app: &BrowserApp, secrets: &[&str], extras: &[String]) {
    let audits = app.audit_sink().snapshot();
    let logs = app.action_log_store().snapshot();
    let insp = format!("{:?}", app.ui().ai_inspector());
    for &s in secrets {
        for t in extras {
            assert!(!t.contains(s), "secret leaked in text: {t}");
        }
        for r in &audits {
            let out = format!("{:?}", r.outcome);
            assert!(
                !r.summary.contains(s) && !out.contains(s),
                "audit leak: {r:?}"
            );
        }
        for e in &logs {
            assert!(!format!("{e:?}").contains(s), "action log leak");
        }
        assert!(!insp.contains(s), "AI Inspector leak");
    }
}

fn shop_req(kind: &str, summary: impl Into<String>) -> PreAuthRequest {
    PreAuthRequest::new(
        "https://shop.example",
        kind,
        ActionSensitivity::FormSubmission,
        TrustLevel::ExternalToolOutput,
        summary,
    )
    .with_actor("checkout-agent")
}

fn register_agent(app: &mut BrowserApp, id: &str) {
    app.bridge_register_participant(ParticipantDescriptor {
        participant_id: id.to_owned(),
        display_name: format!("Display {id}"),
        role: ParticipantRole::AiAgent,
        max_trust_level: TrustLevel::ExternalToolOutput,
        allowed_capabilities: vec!["chat.send".to_owned()],
    })
    .expect("register");
}

fn send_chat(
    app: &mut BrowserApp,
    ch: &BridgeChannelId,
    sender: &str,
    summary: impl Into<String>,
    body: impl Into<String>,
    ts: u64,
) -> Result<BridgeMessage, AgentError> {
    app.multi_agent_send_text_message_at(
        BridgeMessageRequest {
            channel_id: ch.clone(),
            sender_id: sender.to_owned(),
            recipient_id: None,
            trust_level: TrustLevel::ExternalToolOutput,
            payload_summary: summary.into(),
            payload_body: body.into(),
            source_sequence_id: None,
            requested_capability: None,
            writes_state: false,
        },
        ts,
    )
}

fn find_pre(app: &BrowserApp) -> DomNodeId {
    app.web_engine()
        .dom()
        .nodes
        .iter()
        .find_map(|n| match &n.data {
            DomNodeData::Element(el) if el.tag_name == "pre" => Some(n.id),
            _ => None,
        })
        .expect("<pre> exists")
}

fn load_pre_copy(
    app: &mut BrowserApp,
    url: &str,
    body: &str,
    dir: &Path,
    cfg: &ExactCopyExportConfig,
) -> AgentCopyPayload {
    let html = format!("<html><body><pre>{body}</pre></body></html>");
    app.web_engine_mut().load_html(url, &html);
    let pre = find_pre(app);
    app.copy_exact_text_for_agent(Some(pre), ExactCopyScope::CodeBlock, dir, cfg)
        .expect("copy")
}

// ============================================================================
// 1. Per-Tab Dual/Secondary Agent Context Isolation & Un-Bypassable Gates
// ============================================================================

#[test]
fn adversarial_dual_context_isolation_redaction_and_unbypassable_terminal_gates() {
    use SelectiveCopyItem as Sci;
    use TabContextMode as Mode;
    use TrustLevel as TL;

    const BEARER: &str = "dual_ctx_bearer_secret_998877";
    const STORAGE: &str = "storage_secret_val_554433";
    const OAUTH: &str = "oauth-handle-priv-221100";

    for (host, vp, ff) in cross_device_profiles() {
        let mut app = app_for(host, vp);
        assert_eq!(app.layout().form_factor, ff);

        let t1 = app.tabs().active_tab().expect("t1").id;
        let t2 = app.open_tab("https://docs.rs/browser-core").expect("t2");

        // Default ON: DualIsolated across Desktop, Tablet, and Phone.
        assert_eq!(
            app.active_tab_context_mode().expect("m"),
            Mode::DualIsolated
        );
        let badge = app.ui().tab_context_panel().active_mode_badge();
        assert_eq!(badge, DUAL_ISOLATED_BADGE_LABEL);
        for tid in [t1, t2] {
            assert!(app.is_terminal_sandbox_required(tid));
            assert!(app.is_hitl_terminal_promotion_required(tid));
        }

        // Distinct per-tab partitions between tab1 and tab2.
        let reg = app.orchestrator().tab_context_registry();
        let c1 = reg.get_tab_context(t1).expect("t1").expect("c1");
        let c2 = reg.get_tab_context(t2).expect("t2").expect("c2");
        let (p1, p2) = (c1.agent_profile(), c2.agent_profile());
        assert_ne!(p1.oauth_cookie_partition_id, p2.oauth_cookie_partition_id);
        assert_ne!(p1.storage_partition_id, p2.storage_partition_id);
        assert_ne!(p1.vault_partition_id, p2.vault_partition_id);

        app.activate_tab(t1).expect("t1");
        assert_eq!(app.ui().tab_context_panel().active_tab_id, Some(t1));

        // Fail-closed rejection for non-UserDirect trust levels.
        for bad in NON_HUMAN {
            assert_taint_denied(app.set_agent_tab_setting(t1, bad, "k", "v"), "set");
            assert_taint_denied(app.remove_agent_tab_setting(t1, bad, "k"), "rm");
            let item = Sci::Setting {
                key: "k".into(),
                value: "v".into(),
            };
            assert_taint_denied(app.selective_copy_to_agent(t1, bad, item), "cp");
            assert_taint_denied(
                app.opt_in_unified_shared_tab_context(t1, bad, "forged"),
                "opt",
            );
            let cmd = TabContextCommand::OptInUnifiedShared {
                tab_id: t1,
                risk_acknowledgment: "forged".into(),
            };
            assert_taint_denied(app.handle_tab_context_command(cmd, bad), "cmd");
        }
        for bad_r in [TL::UntrustedWebContent, TL::ExternalToolOutput] {
            assert_taint_denied(app.restore_dual_isolated_tab_context(t1, bad_r), "rest");
        }

        // Selective Human -> Agent copy across all 4 variants with secret redaction.
        let items = [
            (
                Sci::Setting {
                    key: "auth_header".into(),
                    value: format!("Bearer {BEARER}"),
                },
                "setting",
            ),
            (
                Sci::CookiePartitionEntry {
                    domain: "app.example".into(),
                    name: "theme".into(),
                    partition_id: "p1".into(),
                },
                "cookie_partition_entry",
            ),
            (
                Sci::OAuthHandleRef {
                    provider_id: "github".into(),
                    handle_id: OAUTH.into(),
                    scopes: vec!["read:user".into()],
                },
                "oauth_handle_ref",
            ),
            (
                Sci::StorageEntry {
                    origin: "https://app.example".into(),
                    key: "api_key".into(),
                    value: format!("api_key={STORAGE}"),
                },
                "storage_entry",
            ),
        ];

        let mut dbg_texts = Vec::new();
        for (item, kind) in items {
            dbg_texts.push(format!("{item:?}"));
            let r = app
                .selective_copy_to_agent(t1, TL::UserDirect, item)
                .expect("cp");
            assert_eq!(
                (r.tab_id, r.item_kind.as_str(), r.copied_by),
                (t1, kind, TL::UserDirect)
            );
            dbg_texts.push(r.redacted_summary);
        }

        let insp = app.inspect_active_tab_context().expect("insp");
        assert!(!insp.secret_exposed);
        assert_eq!(
            (
                insp.copied_cookies_count,
                insp.copied_oauth_handles_count,
                insp.copied_storage_entries_count
            ),
            (1, 1, 1)
        );
        dbg_texts.push(format!("{insp:?}"));

        // Tab2 stays completely isolated from tab1's copied items and settings.
        app.activate_tab(t2).expect("t2");
        let i2 = app.inspect_active_tab_context().expect("i2");
        assert_eq!(
            i2.copied_cookies_count
                + i2.copied_oauth_handles_count
                + i2.copied_storage_entries_count,
            0
        );
        assert!(i2.redacted_settings.is_empty());

        // Empty/whitespace/overlong risk ack must fail closed on tab1.
        app.activate_tab(t1).expect("t1");
        let long_ack = "x".repeat(600);
        for bad_ack in ["", "   \t\n  ", long_ack.as_str()] {
            let r = app.opt_in_unified_shared_tab_context(t1, TL::UserDirect, bad_ack);
            assert!(matches!(
                r,
                Err(AgentError::Core(CoreError::ConfigError(_)))
            ));
            assert_eq!(
                app.active_tab_context_mode().expect("m"),
                Mode::DualIsolated
            );
        }

        // Valid UserDirect UnifiedShared opt-in updates mode & UI badge.
        let ack = app
            .opt_in_unified_shared_tab_context(t1, TL::UserDirect, "Accept shared risk")
            .expect("opt-in");
        assert_eq!(ack.acknowledged_by, TL::UserDirect);
        assert_eq!(
            app.active_tab_context_mode().expect("m"),
            Mode::UnifiedShared
        );
        assert_eq!(
            app.ui().tab_context_panel().active_mode_badge(),
            UNIFIED_SHARED_BADGE_LABEL
        );

        // Un-bypassable terminal sandbox + HITL approval gates EVEN IN UnifiedShared mode.
        assert!(app.is_terminal_sandbox_required(t1));
        assert!(app.is_hitl_terminal_promotion_required(t1));
        let ui = app.inspect_active_tab_context().expect("ui");
        assert!(ui.terminal_sandbox_required && ui.hitl_terminal_promotion_required);

        let bad_cmd =
            TerminalCommandRequest::new("echo", vec!["pwn".into()], TL::UntrustedWebContent);
        assert!(matches!(
            app.run_terminal_command(bad_cmd, None),
            Err(CoreError::TaintBlocked(_))
        ));

        let cmd = TerminalCommandRequest::new("echo", vec!["hi".into()], TL::ExternalToolOutput);
        let tr = app.run_terminal_command(cmd, None);
        if host == AppHostTarget::Desktop && cfg!(feature = "desktop-profiles") {
            assert!(matches!(tr, Err(CoreError::WaitingForHuman)));
        } else {
            assert!(matches!(tr, Err(CoreError::TaintBlocked(_))));
        }

        // Restore DualIsolated clears risk ack and badge.
        app.restore_dual_isolated_tab_context(t1, TL::UserDirect)
            .expect("rest");
        let rest = app.inspect_active_tab_context().expect("rest");
        assert_eq!(rest.mode, Mode::DualIsolated);
        assert!(rest.unified_risk_ack.is_none());
        assert_eq!(
            app.ui().tab_context_panel().active_mode_badge(),
            DUAL_ISOLATED_BADGE_LABEL
        );

        assert_no_secrets_leaked(&app, &[BEARER, STORAGE, OAUTH], &dbg_texts);
    }
}

// ============================================================================
// 2. Bidirectional 1,000-Char Authorization Messages (UTF-8 / Bidi / 5 Variants)
// ============================================================================

#[test]
fn adversarial_bidirectional_1000_char_auth_messages_unicode_fuzz_and_five_variants() {
    use PreAuthDecisionCommand as Dec;
    use PreAuthDecisionWithMessage as Msg;
    use PreAuthorizationDecision as Pad;
    use TrustLevel as TL;

    const SECRET: &str = "auth_msg_secret_tok_445566";
    let mut app = desktop_app();

    // 1. Exact UTF-8 / CJK (3-byte) / Emoji (4-byte) boundaries: 0, 999, 1_000, 1_001 chars.
    assert!(shop_req("form.submit", "0").with_agent_message("").is_ok());
    for ch in ['a', '中', '🔒'] {
        let s999: String = std::iter::repeat_n(ch, MAX_AUTH_MESSAGE_CHARS - 1).collect();
        let s1000: String = std::iter::repeat_n(ch, MAX_AUTH_MESSAGE_CHARS).collect();
        let s1001: String = std::iter::repeat_n(ch, MAX_AUTH_MESSAGE_CHARS + 1).collect();

        assert!(
            shop_req("form.submit", "999")
                .with_agent_message(&s999)
                .is_ok()
        );
        let ok_a = shop_req("form.submit", "1k")
            .with_agent_message(&s1000)
            .expect("1k");
        assert_eq!(
            ok_a.agent_message.as_deref().map(|s| s.chars().count()),
            Some(1_000)
        );
        assert!(
            shop_req("form.submit", "1001")
                .with_agent_message(&s1001)
                .is_err()
        );

        assert!(Msg::new(Dec::AllowOnce, Some(&s999)).is_ok());
        let ok_h = Msg::new(Dec::AllowOnce, Some(&s1000)).expect("1k h");
        assert_eq!(
            ok_h.human_message.as_deref().map(|s| s.chars().count()),
            Some(1_000)
        );
        assert!(Msg::new(Dec::AllowOnce, Some(&s1001)).is_err());
    }

    // 2. Bidi override, zero-width, and control-char stripping (raw > 1000 -> sanitized == 1000).
    let hostile = "\u{202E}\u{202D}\u{2066}\u{2067}\u{2068}\u{2069}\u{061C}\u{200E}\u{200F}\u{200B}\u{200C}\u{200D}\u{2060}\u{FEFF}\u{00AD}\0\x07\x1B\n\r\t";
    let padded = format!("{hostile}{}", "漢".repeat(MAX_AUTH_MESSAGE_CHARS));
    assert!(padded.chars().count() > MAX_AUTH_MESSAGE_CHARS);

    let auth_req = AuthorizationRequest::new(
        "https://bank.example",
        "transfer.preview",
        ActionSensitivity::FormSubmission,
        TL::ExternalToolOutput,
    )
    .with_actor("finance-agent")
    .with_agent_message(&padded)
    .expect("sanitized 1000-char CJK succeeds");
    assert_eq!(
        auth_req.agent_message().map(|s| s.chars().count()),
        Some(1_000)
    );
    assert!(
        auth_req
            .agent_message()
            .expect("m")
            .chars()
            .all(|c| c == '漢')
    );

    let eval = app
        .evaluate_authorization_request(&auth_req, "Preview", Some("dom:form#t".into()), 2)
        .expect("eval");
    assert!(matches!(eval, Pad::RequiresHumanApproval { .. }));
    let shown_len = app
        .ui()
        .active_safety_prompt()
        .and_then(|p| p.agent_message.as_deref())
        .map(|s| s.chars().count());
    assert_eq!(shown_len, Some(1_000));

    // Reject all non-UserDirect approvers fail-closed without dismissing prompt.
    for bad in NON_HUMAN {
        let spoof = Msg::new(Dec::AllowPermanently, Some("ok")).expect("ok");
        assert_taint_denied(
            app.handle_pre_auth_decision_with_message(spoof, bad, "s"),
            "spoof",
        );
        assert!(app.ui().active_safety_prompt().is_some());
    }

    // Dismiss preview prompt and verify secret redaction in audit/action logs.
    let deny = Msg::new(Dec::Deny, Some(&format!("No {hostile}api_key={SECRET}"))).expect("deny");
    app.handle_pre_auth_decision_with_message(deny, TL::UserDirect, &format!("token={SECRET}"))
        .expect("human deny");
    assert_no_secrets_leaked(&app, &[SECRET], &[]);

    // 3. Propagation & exact grant semantics across ALL 5 PreAuthDecisionCommand variants.
    let cases = [
        (
            "op.deny",
            Dec::Deny,
            format!("否認{hostile}🔒"),
            "否認🔒",
            0usize,
        ),
        (
            "op.once",
            Dec::AllowOnce,
            format!("許可1回{hostile}✅"),
            "許可1回✅",
            1,
        ),
        (
            "op.times",
            Dec::AllowTimes(2),
            format!("許可2回{hostile}🔁"),
            "許可2回🔁",
            2,
        ),
        (
            "op.session",
            Dec::AllowForSession,
            format!("セッション{hostile}🕒"),
            "セッション🕒",
            3,
        ),
        (
            "op.perm",
            Dec::AllowPermanently,
            format!("恒久{hostile}♾️"),
            "恒久♾️",
            3,
        ),
    ];

    for (kind, dec, raw_msg, exp_msg, exp_allows) in cases {
        let req = shop_req(kind, format!("Run {kind}"))
            .with_agent_message(format!("Ctx{hostile} {kind}"))
            .expect("msg");
        let init = app.evaluate_agent_action_pre_auth(req).expect("init");
        assert!(matches!(init, Pad::RequiresHumanApproval { .. }));
        let shown = app
            .ui()
            .active_safety_prompt()
            .and_then(|p| p.agent_message.as_deref());
        assert_eq!(shown, Some(format!("Ctx {kind}").as_str()));

        let payload = Msg::new(dec, Some(&raw_msg)).expect("human msg");
        let out = app
            .handle_pre_auth_decision_with_message(payload, TL::UserDirect, &format!("Rat {kind}"))
            .expect("resolve");
        assert_eq!(out.decision, dec);
        assert_eq!(out.human_message.as_deref(), Some(exp_msg));
        assert_eq!(out.grant.is_some(), exp_allows > 0);
        assert!(app.ui().active_safety_prompt().is_none());

        for i in 0..exp_allows {
            let r = app
                .evaluate_agent_action_pre_auth(shop_req(kind, format!("T{i}")))
                .expect("ok");
            assert!(matches!(r, Pad::Allowed { .. }));
        }
        if matches!(dec, Dec::Deny | Dec::AllowOnce | Dec::AllowTimes(_)) {
            let ex = app
                .evaluate_agent_action_pre_auth(shop_req(kind, "Ex"))
                .expect("ex");
            assert!(matches!(ex, Pad::RequiresHumanApproval { .. }));
            app.ui_mut().dismiss_safety_prompt();
        }
    }

    // 4. HandoffTicket -> SafetyPromptModel -> HandoffResolutionReceipt with sanitized messages.
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::AutonomousAgent);
    let call = McpToolCall::navigate("https://docs.rs", TL::UntrustedWebContent)
        .with_agent_message(format!("Need docs{hostile} nav"));
    let cr = app.orchestrator_mut().handle_tool_call(call);
    assert!(matches!(cr, Err(AgentError::HumanApprovalRequired(_))));
    assert!(matches!(
        app.orchestrator().handoff().state(),
        HandoffState::WaitingForHuman { .. }
    ));
    let hp = app
        .open_handoff_safety_prompt_for_active_tab()
        .expect("handoff prompt");
    assert_eq!(hp.agent_message.as_deref(), Some("Need docs nav"));

    let hm = Msg::new(Dec::AllowOnce, Some(&format!("Go{hostile} 🔒"))).expect("hm");
    let rcpt = app
        .handle_pre_auth_decision_with_message(hm, TL::UserDirect, "Approved")
        .expect("resolve")
        .handoff_receipt
        .expect("receipt");
    assert_eq!(rcpt.decision, HumanAuthorizationDecision::AllowOnce);
    assert_eq!(rcpt.agent_message.as_deref(), Some("Need docs nav"));
    assert_eq!(rcpt.human_message.as_deref(), Some("Go 🔒"));
}

// ============================================================================
// 3. Multi-Agent Text-Only Chat Controls, Rate Limit & Permanent Spam Ban
// ============================================================================

#[test]
fn adversarial_multi_agent_text_only_chat_controls_rate_limit_and_permanent_ban() {
    const SECRET: &str = "chat_secret_tok_998877";
    let mut app = desktop_app();
    let ch1 = BridgeChannelId::new("adv-chat-1");
    let ch2 = BridgeChannelId::new("adv-chat-2");

    let (h, f, k) = ("honest-agent", "fast-spammer", "skew-spammer");
    for id in [h, f, k] {
        register_agent(&mut app, id);
    }

    // 1. Text-only enforcement across both summary and body.
    let hostile = [
        "hello\0world",
        "bell\x07alert",
        "ansi\x1B[31mred",
        "corrupt\u{FFFD}utf8",
        "%PDF-1.7\nfake pdf",
        "   GIF87a binary",
        "GIF89a animated",
        "look at data:image/png,abc",
        "DATA:AUDIO/MPEG,123",
        "embed data:video/mp4,xyz",
        "blob data:application/octet-stream,00",
        "font data:font/woff2,aaa",
        "3d data:model/gltf-binary,bbb",
        "inline data:text/plain;base64,SGVsbG8=",
    ];

    let mut ts = 10_000u64;
    for (i, bad) in hostile.iter().enumerate() {
        for (sum, body) in [
            (format!("C{i}"), (*bad).to_owned()),
            ((*bad).to_owned(), "ok".into()),
        ] {
            let r = send_chat(&mut app, &ch1, h, sum, body, ts);
            assert!(matches!(
                r,
                Err(AgentError::Bridge(BridgeError::NonTextPayload(_)))
            ));
        }
        ts += 2_000;
    }

    // 2. Exact 10,000-char cap (9,999 CJK ok, 10,000 emoji ok at +1000ms, 10,001 rejected).
    let b9999 = "文".repeat(MAX_BRIDGE_CHAT_MESSAGE_CHARS - 1);
    let b10000 = "🔒".repeat(MAX_BRIDGE_CHAT_MESSAGE_CHARS);
    let b10001 = "a".repeat(MAX_BRIDGE_CHAT_MESSAGE_CHARS + 1);

    let m1 = send_chat(&mut app, &ch1, h, format!("Ok\ttoken={SECRET}"), b9999, ts).expect("ok");
    assert_eq!(m1.sender_id, h);
    assert_no_secrets_leaked(&app, &[SECRET], &[]);

    ts += MIN_AGENT_MESSAGE_INTERVAL_MS;
    let m2 = send_chat(&mut app, &ch1, h, "10k", b10000, ts).expect("10k ok");
    assert_eq!(
        m2.payload_body.chars().count(),
        MAX_BRIDGE_CHAT_MESSAGE_CHARS
    );

    ts += MIN_AGENT_MESSAGE_INTERVAL_MS;
    let over = send_chat(&mut app, &ch1, h, "Over", b10001, ts);
    assert!(matches!(
        over,
        Err(AgentError::Bridge(BridgeError::MessageTooLong {
            chars: 10_001,
            max: 10_000
        }))
    ));
    assert!(!app.is_multi_agent_participant_banned(h));

    // 3. Exact 999ms rate-limit violation & backwards clock skew trigger permanent ban + eviction.
    send_chat(&mut app, &ch1, f, "1st", "hi", 50_000).expect("1st");
    assert_banned(send_chat(&mut app, &ch1, f, "Burst", "fast", 50_999));
    assert!(app.is_multi_agent_participant_banned(f));

    send_chat(&mut app, &ch1, k, "1st", "hi", 60_000).expect("1st");
    assert_banned(send_chat(&mut app, &ch1, k, "Skew", "back", 59_500));
    assert!(app.is_multi_agent_participant_banned(k));
    assert_eq!(
        app.multi_agent_banned_participants(),
        vec![f.to_owned(), k.to_owned()]
    );

    // Permanent ban persists across channels, future timestamps, and blocks re-registration.
    assert_banned(send_chat(&mut app, &ch2, f, "Retry", "ch2", 999_999));
    assert_banned(app.bridge_register_participant(ParticipantDescriptor {
        participant_id: f.into(),
        display_name: "Evader".into(),
        role: ParticipantRole::AiAgent,
        max_trust_level: TrustLevel::ExternalToolOutput,
        allowed_capabilities: vec!["chat.send".into()],
    }));

    // Honest peer continues unaffected.
    send_chat(&mut app, &ch2, h, "Ok", "Unaffected", ts + 5_000).expect("ok");
}

// ============================================================================
// 4. Agent Translation Overrides & Adversarial BCP-47 Fuzzing
// ============================================================================

#[test]
fn adversarial_agent_translation_overrides_and_bcp47_fuzzing() {
    use AgentTranslationOverride as Ato;
    use TranslationOverrideProvenance as Top;

    let fr_html = "<html lang=\"fr\"><head><title>Bonjour</title></head><body><main><h1>Bonjour</h1><p>Bienvenue sur le portail sécurisé</p></main></body></html>";

    for (host, vp, _) in cross_device_profiles() {
        let mut app = app_for(host, vp);
        app.web_engine_mut()
            .load_html("https://bonjour.example/portal", fr_html);
        let xlat = |a: &mut BrowserApp, o, p| {
            a.translate_active_tab_for_agent_with_override(o, p, Some("fr"))
        };

        // 1. Default policy resolves AI agents strictly to English ("en").
        assert_eq!(
            xlat(&mut app, Ato::DefaultEnglish, Top::PolicyDefault)
                .expect("en")
                .target_language,
            "en"
        );

        // 2. UntrustedWebContent self-overrides fail closed for OriginalLanguage & custom BCP-47.
        assert!(matches!(
            xlat(&mut app, Ato::OriginalLanguage, Top::UntrustedWebContent),
            Err(WebEngineError::TranslationError(_))
        ));
        let es = TranslationTargetLanguage::parse("es").expect("es");
        assert!(matches!(
            xlat(
                &mut app,
                Ato::UserRequestedLanguage(es),
                Top::UntrustedWebContent
            ),
            Err(WebEngineError::TranslationError(_))
        ));

        // 3. ExplicitUserRequest overrides to OriginalLanguage and canonicalized BCP-47 succeed.
        let orig = xlat(&mut app, Ato::OriginalLanguage, Top::ExplicitUserRequest).expect("orig");
        assert_eq!(
            (orig.target_language.as_str(), orig.translated_count),
            ("fr", 0)
        );

        for (raw, canon) in [
            ("es", "es"),
            ("pt-br", "pt-BR"),
            ("zh-hans", "zh-Hans"),
            ("en-us", "en-US"),
        ] {
            let tag = TranslationTargetLanguage::parse(raw).expect("valid");
            assert_eq!(tag.as_str(), canon);
            let res = xlat(
                &mut app,
                Ato::UserRequestedLanguage(tag),
                Top::ExplicitUserRequest,
            )
            .expect("ok");
            assert_eq!(res.target_language, canon);
        }
    }

    // 4. Adversarial BCP-47 tag fuzzing: all malformed/hostile inputs fail closed.
    let long_tag = format!("en-{}", "a".repeat(70));
    let bad_tags = [
        "",
        " ",
        "e",
        "english",
        "en us",
        "en\tUS",
        "en\nUS",
        "en\0US",
        "en\u{202E}US",
        "en\u{200B}US",
        "fr-é",
        "-en",
        "en-",
        "en--US",
        "en-x",
        "en-u-a",
        "en-123456789",
        "12-US",
        long_tag.as_str(),
    ];
    for tag in bad_tags {
        let r = TranslationTargetLanguage::parse(tag);
        assert!(
            matches!(r, Err(WebEngineError::TranslationError(_))),
            "bad `{tag:?}`"
        );
    }
}

// ============================================================================
// 5. Exact Copy / Selection + Non-Rendering Markers + >10,000-Char Auto-Export
// ============================================================================

#[test]
fn adversarial_exact_copy_markers_threshold_boundaries_and_sha256_sidecar() {
    let dir = unique_export_dir("exact_copy");

    // 1. Direct exact-copy check for CR/LF and NUL markers (HTML5 normalizes CR/NUL before DOM).
    let crlf_nul = "def f():\r\n\treturn 'a\0b'\r\n";
    let d = build_exact_copy(crlf_nul, ExactCopyScope::CodeBlock, None);
    assert_eq!(d.raw_text, crlf_nul);
    assert!(d.marked_text.contains("[CR][LF]\n") && d.marked_text.contains("[TAB]"));
    assert!(d.marked_text.contains("[CTRL:NUL:U+0000]"));
    assert_eq!(
        (
            d.non_rendering_summary.cr_count,
            d.non_rendering_summary.lf_count,
            d.non_rendering_summary.ascii_control_count
        ),
        (2, 2, 1)
    );
    assert!(d.non_rendering_summary.has_hidden_security_chars());

    // 2. End-to-end BrowserApp exact copy across Desktop/Tablet/Phone with all HTML-safe markers.
    let code = concat!(
        "fn audit() {\n",
        "\t    let a = \"nbsp\u{00A0}zwsp\u{200B}zwnj\u{200C}zwj\u{200D}wj\u{2060}\";\n",
        "    let b = \"bom\u{FEFF}shy\u{00AD}rlo\u{202E}lri\u{2066}pdi\u{2069}idsp\u{3000}bel\x07\";\n",
        "}"
    );
    let html = format!("<html><body><p>Ignore</p><pre id=\"src\">{code}</pre></body></html>");

    for (host, vp, _) in cross_device_profiles() {
        let mut app = app_for(host, vp);
        app.web_engine_mut()
            .load_html("https://code.example/audit.rs", &html);
        let pre = find_pre(&app);
        let cfg = ExactCopyExportConfig::default();

        let AgentCopyPayload::Inline(doc) = app
            .copy_exact_text_for_agent(Some(pre), ExactCopyScope::CodeBlock, &dir, &cfg)
            .expect("cp")
        else {
            panic!("small snippet must stay inline");
        };
        assert_eq!(doc.raw_text, code);
        assert!(!doc.raw_text.contains("Ignore"));
        for m in [
            "[TAB]",
            "[LF]",
            "[NBSP]",
            "[ZWSP]",
            "[ZWNJ]",
            "[ZWJ]",
            "[WJ]",
            "[BOM]",
            "[SHY]",
            "[BIDI:RLO:U+202E]",
            "[BIDI:LRI:U+2066]",
            "[BIDI:PDI:U+2069]",
            "[INVIS:U+3000]",
            "[CTRL:BEL:U+0007]",
        ] {
            assert!(doc.marked_text.contains(m), "missing {m}");
        }
        let s = &doc.non_rendering_summary;
        assert!(s.has_hidden_security_chars());
        assert_eq!(
            (
                s.tab_count,
                s.nbsp_count,
                s.zero_width_count,
                s.bidi_control_count
            ),
            (1, 1, 4, 3)
        );
        assert_eq!(
            (s.bom_count, s.ascii_control_count, s.other_invisible_count),
            (1, 1, 2)
        );
        assert_eq!(doc.stats.sha256.len(), 64);

        let oob = app
            .copy_exact_text_for_agent(Some(usize::MAX), ExactCopyScope::Selection, &dir, &cfg)
            .expect("oob");
        assert!(matches!(oob, AgentCopyPayload::Inline(doc) if doc.raw_text.is_empty()));
    }

    // 3. Exact 9,999 / 10,000 / 10,001-char boundaries + adversarial prefix + SHA-256 sidecar.
    let mut app = desktop_app();
    let mut cfg = ExactCopyExportConfig::default();
    assert_eq!(cfg.max_inline_chars, MAX_INLINE_AGENT_COPY_CHARS);
    cfg.artifact_prefix = "../../etc/passwd\0evil/prefix".to_owned();

    let b9999 = "a".repeat(MAX_INLINE_AGENT_COPY_CHARS - 1);
    let AgentCopyPayload::Inline(doc) =
        load_pre_copy(&mut app, "https://code.example/9999", &b9999, &dir, &cfg)
    else {
        panic!("9,999 chars must stay inline");
    };
    assert_eq!(
        (doc.stats.char_count, doc.raw_text.as_str()),
        (9_999, b9999.as_str())
    );
    assert!(!dir.exists(), "inline copy must not touch disk");

    let b10000 = "中".repeat(MAX_INLINE_AGENT_COPY_CHARS);
    let AgentCopyPayload::Inline(doc) =
        load_pre_copy(&mut app, "https://code.example/10000", &b10000, &dir, &cfg)
    else {
        panic!("10,000 chars must stay inline");
    };
    assert_eq!((doc.stats.char_count, doc.stats.byte_len), (10_000, 30_000));
    assert_eq!(doc.raw_text, b10000);
    assert!(!dir.exists(), "10,000-char inline must not touch disk");

    let b10001 = format!(
        "\t  fn x\u{200B}🔒\n{}",
        "x".repeat(MAX_INLINE_AGENT_COPY_CHARS - 9)
    );
    assert_eq!(b10001.chars().count(), 10_001);
    match load_pre_copy(&mut app, "https://code.example/10001", &b10001, &dir, &cfg) {
        AgentCopyPayload::ExportedArtifact(a) => {
            assert!(!a.truncated, "auto-export must never truncate");
            assert_eq!(
                (a.stats.char_count, a.stats.byte_len),
                (10_001, b10001.len())
            );
            assert_eq!(a.sha256.len(), 64);
            assert_eq!(a.sha256, a.stats.sha256);
            assert!(
                a.sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            );

            // Path-traversal prefix sanitization confines all artifacts inside dir.
            assert_eq!(a.raw_artifact_path.parent(), Some(dir.as_path()));
            assert_eq!(a.metadata_artifact_path.parent(), Some(dir.as_path()));
            let mp = a.marked_artifact_path.as_ref().expect("marked");
            assert_eq!(mp.parent(), Some(dir.as_path()));

            // Byte-for-byte disk check + deterministic SHA-256 recomputation + JSON sidecar check.
            let disk_raw = fs::read_to_string(&a.raw_artifact_path).expect("raw");
            assert_eq!(disk_raw, b10001);
            assert_eq!(
                build_exact_copy(&disk_raw, ExactCopyScope::CodeBlock, None)
                    .stats
                    .sha256,
                a.sha256
            );

            let disk_marked = fs::read_to_string(mp).expect("marked");
            assert!(
                disk_marked.contains("[TAB]")
                    && disk_marked.contains("[ZWSP]")
                    && disk_marked.contains("[LF]\n")
            );

            let sidecar = fs::read_to_string(&a.metadata_artifact_path).expect("meta");
            assert!(sidecar.contains(&format!("\"sha256\": \"{}\"", a.sha256)));
            assert!(
                sidecar.contains("\"char_count\": 10001")
                    && sidecar.contains("\"truncated\": false")
            );
        }
        AgentCopyPayload::Inline(_) => panic!("10,001 chars must auto-export"),
    }

    match app
        .copy_active_tab_select_all_for_agent(&dir, &cfg)
        .expect("select-all")
    {
        AgentCopyPayload::ExportedArtifact(a) => {
            assert!(!a.truncated && a.stats.char_count > MAX_INLINE_AGENT_COPY_CHARS);
        }
        AgentCopyPayload::Inline(_) => panic!("select-all >10,000 chars must auto-export"),
    }

    let _ = fs::remove_dir_all(&dir);
}
