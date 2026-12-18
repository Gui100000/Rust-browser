use std::borrow::Cow;

use super::*;

#[test]
fn actor_identity_defaults_fail_closed_to_anonymous_untrusted() {
    let actor = ActorIdentity::default();
    assert_eq!(actor, ActorIdentity::AnonymousUntrusted);
    assert_eq!(actor.default_trust_level(), TrustLevel::UntrustedWebContent);
    assert_eq!(
        ActorIdentity::Human.default_trust_level(),
        TrustLevel::UserDirect
    );
    assert_eq!(
        ActorIdentity::AutonomousAgent {
            agent_id: "a1".to_owned(),
        }
        .default_trust_level(),
        TrustLevel::ExternalToolOutput
    );
    assert_eq!(
        ActorIdentity::HeadlessGrounding {
            client_id: "g1".to_owned(),
        }
        .default_trust_level(),
        TrustLevel::ExternalToolOutput
    );
}

#[test]
fn agent_disclosure_formats_and_sanitizes_header_values() {
    let autonomous = AgentDisclosure::new(
        "RustBrowser\r\nInjected",
        "0.1.0;evil=1",
        ActorIdentity::AutonomousAgent {
            agent_id: "agent-42\nX-Test: 1".to_owned(),
        },
    );
    let header = autonomous.disclosure_header_value();
    assert!(!header.contains('\r'));
    assert!(!header.contains('\n'));
    assert_eq!(
        header,
        "agent=RustBrowserInjected/0.1.0evil=1; mode=autonomous_agent; id=agent-42X-Test: 1"
    );

    let grounding = AgentDisclosure::new(
        "GroundingBot",
        "1.2.3",
        ActorIdentity::HeadlessGrounding {
            client_id: "client-9".to_owned(),
        },
    );
    assert_eq!(
        grounding.disclosure_header_value(),
        "agent=GroundingBot/1.2.3; mode=headless_grounding; id=client-9"
    );

    let human = AgentDisclosure::new("RustBrowser", "0.1.0", ActorIdentity::Human);
    assert_eq!(
        human.disclosure_header_value(),
        "agent=RustBrowser/0.1.0; mode=human"
    );
}

#[test]
fn redacts_tokens_passwords_cookies_and_url_userinfo() {
    let raw = "POST https://alice:supersecret@api.example/login?access_token=tok_999&keep=yes password=hunter2 Authorization: Bearer eyJabc.def.ghi\nCookie: sid=xyz123; prefs=dark";
    let redacted = redact_sensitive_text(raw);

    assert!(!redacted.contains("supersecret"));
    assert!(!redacted.contains("tok_999"));
    assert!(!redacted.contains("hunter2"));
    assert!(!redacted.contains("eyJabc"));
    assert!(!redacted.contains("xyz123"));
    assert!(redacted.contains("keep=yes"));
    assert!(redacted.contains("[REDACTED]"));
}

#[test]
fn redact_sensitive_text_cow_borrows_clean_and_owns_redacted() {
    for clean in [
        "",
        "GET https://example.com/docs?page=2&lang=en",
        "ordinary status message without credentials",
        "token_count=42 authorization_mode=strict",
    ] {
        let res = redact_sensitive_text_cow(clean);
        assert!(
            matches!(res, Cow::Borrowed(s) if std::ptr::eq(s, clean)),
            "clean input `{clean}` must borrow without allocating"
        );
    }

    let cases = [
        (
            "https://alice:s3cr3t@example.com/path",
            "s3cr3t",
            "URL userinfo",
        ),
        (
            "Authorization: Bearer tok_bearer_secret",
            "tok_bearer_secret",
            "bearer header",
        ),
        (
            "Authorization: Basic dXNlcjpwYXNz",
            "dXNlcjpwYXNz",
            "basic header",
        ),
        ("password=hunter2&keep=1", "hunter2", "password assignment"),
        ("Cookie: sid=xyz123; prefs=dark", "xyz123", "cookie header"),
    ];
    for (raw, secret, label) in cases {
        let res = redact_sensitive_text_cow(raw);
        assert!(
            matches!(res, Cow::Owned(_)),
            "{label} must return Cow::Owned"
        );
        assert!(!res.contains(secret), "{label} leaked raw credential");
        assert!(res.contains("[REDACTED]"), "{label} missing [REDACTED]");
        assert_eq!(res.as_ref(), redact_sensitive_text(raw));
    }
}

#[test]
fn audit_record_debug_is_bounded_and_redacted() {
    let mut record = AuditRecord::new(
        ActorIdentity::AutonomousAgent {
            agent_id: "agent-1".to_owned(),
        },
        TrustLevel::ExternalToolOutput,
        AuditEventKind::McpToolCall,
        AuditOutcome::Denied {
            reason: "blocked password=secret_value".to_owned(),
        },
        format!("token=my_secret {}", "a".repeat(300)),
    );
    // Even if mutated directly after construction, Debug must still redact and bound.
    record.summary = format!("password=late_secret {}", "x".repeat(300));
    let dbg = format!("{record:?}");
    assert!(!dbg.contains("late_secret"));
    assert!(!dbg.contains("secret_value"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("..."));
}

#[test]
fn in_memory_audit_sink_enforces_ring_buffer_capacity_and_monotonic_sequence() {
    let sink = InMemoryAuditSink::with_capacity(3);
    assert_eq!(sink.capacity(), 3);
    assert!(sink.is_empty());

    for idx in 1..=5 {
        sink.record(
            AuditRecord::new(
                ActorIdentity::AutonomousAgent {
                    agent_id: "bot".to_owned(),
                },
                TrustLevel::ExternalToolOutput,
                AuditEventKind::McpToolCall,
                AuditOutcome::Allowed,
                format!("call-{idx}"),
            )
            .with_correlation_id(format!("corr-{idx}"))
            .with_tab_id(TabId(idx)),
        );
    }

    let snap = sink.snapshot();
    assert_eq!(snap.len(), 3);
    assert_eq!(snap[0].sequence, 3);
    assert_eq!(snap[1].sequence, 4);
    assert_eq!(snap[2].sequence, 5);
    assert_eq!(snap[0].summary, "call-3");
    assert_eq!(snap[2].summary, "call-5");
    assert_eq!(snap[2].tab_id, Some(TabId(5)));
}

#[test]
fn zero_capacity_sink_does_not_panic_or_retain_records() {
    let sink = InMemoryAuditSink::with_capacity(0);
    sink.record(AuditRecord::new(
        ActorIdentity::default(),
        TrustLevel::UntrustedWebContent,
        AuditEventKind::HookBlock,
        AuditOutcome::Denied {
            reason: "blocked".to_owned(),
        },
        "zero-cap",
    ));
    assert!(sink.is_empty());
    assert_eq!(sink.export_jsonl().expect("export succeeds"), "");
}

#[test]
fn export_jsonl_produces_valid_escaped_lines_with_redaction() {
    let sink = InMemoryAuditSink::new();
    sink.record(
        AuditRecord::new(
            ActorIdentity::AutonomousAgent {
                agent_id: "agent-\"1\"".to_owned(),
            },
            TrustLevel::ExternalToolOutput,
            AuditEventKind::TaintDecision,
            AuditOutcome::HumanApprovalRequired,
            "line1\nline2 token=top_secret \"quoted\"",
        )
        .with_correlation_id("req-1")
        .with_tab_id(TabId(7)),
    );
    sink.record(AuditRecord::new(
        ActorIdentity::Human,
        TrustLevel::UserDirect,
        AuditEventKind::HandoffResolved,
        AuditOutcome::Approved,
        "human approved",
    ));

    let jsonl = sink.export_jsonl().expect("JSONL export should succeed");
    let lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(!jsonl.contains("top_secret"));
    assert!(lines[0].contains("\"sequence\":1"));
    assert!(lines[0].contains("\"agent_id\":\"agent-\\\"1\\\"\""));
    assert!(lines[0].contains("\"event\":\"taint_decision\""));
    assert!(lines[0].contains("\"status\":\"human_approval_required\""));
    assert!(lines[0].contains("\"tab_id\":7"));
    assert!(lines[0].contains("\\n"));
    assert!(lines[0].contains("[REDACTED]"));
    assert!(lines[1].contains("\"sequence\":2"));
    assert!(lines[1].contains("\"event\":\"handoff_resolved\""));
    assert!(lines[1].contains("\"status\":\"approved\""));
}

#[test]
fn checked_utc_timestamp_ms_succeeds_for_valid_clock_and_rejects_pre_epoch() {
    use std::time::Duration;

    let now_ms = checked_current_utc_timestamp_ms().expect("host clock should be after epoch");
    assert!(now_ms > 0);

    if let Some(pre_epoch) = UNIX_EPOCH.checked_sub(Duration::from_secs(60)) {
        let err = checked_utc_timestamp_ms_from_system_time(pre_epoch)
            .expect_err("pre-epoch system clock must fail closed");
        assert!(err.to_string().contains("precedes Unix epoch"));
    }

    // Verify u64 millisecond overflow fails closed when representable by SystemTime.
    let overflow_secs = (u64::MAX / 1000).saturating_add(10);
    if let Some(far_future) = UNIX_EPOCH.checked_add(Duration::from_secs(overflow_secs)) {
        let err = checked_utc_timestamp_ms_from_system_time(far_future)
            .expect_err("u64 millisecond overflow must fail closed");
        assert!(err.to_string().contains("overflowed"));
    }
}

#[test]
fn redacts_json_escaped_quoted_assignments_and_preserves_json_escaping() {
    let json_payload =
        r#"{"text":"password=\"super_secret_pw_999\" api_key=\"opaque_key_777\" keep=ok"}"#;
    let redacted = redact_sensitive_text(json_payload);
    assert!(!redacted.contains("super_secret_pw_999"));
    assert!(!redacted.contains("opaque_key_777"));
    assert!(redacted.contains("keep=ok"));
    assert_eq!(
        redacted,
        r#"{"text":"password=[REDACTED] api_key=[REDACTED] keep=ok"}"#
    );

    // Single-quoted escaped assignment and inner escaped quote.
    let escaped_single = r#"password=\'single_val_123\' token=\"a\\\"b\" tail=1"#;
    let redacted_single = redact_sensitive_text(escaped_single);
    assert!(!redacted_single.contains("single_val_123"));
    assert!(!redacted_single.contains(r#"a\\\"b"#));
    assert_eq!(
        redacted_single,
        "password=[REDACTED] token=[REDACTED] tail=1"
    );

    // Unterminated escaped quote must stop before unescaped outer JSON quote.
    let unterminated = r#"{"text":"password=\"unterminated_val"}"#;
    let redacted_unterminated = redact_sensitive_text(unterminated);
    assert!(!redacted_unterminated.contains("unterminated_val"));
    assert_eq!(redacted_unterminated, r#"{"text":"password=[REDACTED]"}"#);
}

#[test]
fn redaction_is_idempotent_and_borrows_already_redacted_markers() {
    let inputs = [
        "password=\"super_secret_pw_999\" api_key=\"opaque_key_777\"",
        "Bearer eyJabc.def.ghi",
        "https://alice:hunter2@example.com/path?token=tok_999&page=1",
        "Cookie: sid=xyz123; prefs=dark",
        "Set-Cookie: session=abc; HttpOnly",
        "Authorization: Bearer tok_123",
    ];
    for raw in inputs {
        let first = redact_sensitive_text(raw);
        let second = redact_sensitive_text_cow(&first);
        assert!(
            matches!(second, Cow::Borrowed(_)),
            "second redaction pass must borrow without allocating"
        );
        assert_eq!(second.as_ref(), first);
        assert!(!first.contains("[REDACTED]]"));
    }
}

#[test]
fn redaction_never_weakens_headers_or_values_prefixed_with_redacted_marker() {
    let cases = [
        ("Cookie: [REDACTED] sid=xyz123; prefs=dark", "xyz123"),
        ("Set-Cookie: [REDACTED]; session=abc123", "abc123"),
        ("Authorization: [REDACTED] Bearer tok_123", "tok_123"),
        ("password=[REDACTED]real_pw_456&keep=1", "real_pw_456"),
        ("Bearer [REDACTED]real_bearer_789", "real_bearer_789"),
        ("https://[REDACTED]:real_pass@example.com/x", "real_pass"),
    ];
    for (raw, leaked_marker) in cases {
        let redacted = redact_sensitive_text(raw);
        assert!(
            !redacted.contains(leaked_marker),
            "prefixed marker must not bypass redaction"
        );
        assert!(redacted.contains("[REDACTED]"));
    }
}

#[test]
fn audit_record_redacts_prefixes_jwts_and_oauth_keys_across_all_string_fields() {
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sigValue999";
    let sk_key = "sk-live1234567890";
    let sk_ant = "sk-ant-secret1234567890";
    let sk_proj = "sk-proj-secret1234567890";
    let ghp_key = "ghp_abcdef1234567890";
    let gh_pat = "github_pat_abcdef1234567890";
    let xoxb_key = "xoxb-1234567890-abcdef";
    let aiza_key = "AIzaSyD1234567890abcdef";
    let oauth_val = "ot_secret_987";
    let aws_val = "wJalrXUtnFEMI_secret";
    let sess_val = "php_sess_12345";

    // Verify constructor + with_correlation_id redaction for AutonomousAgent.
    let constructed = AuditRecord::new(
        ActorIdentity::AutonomousAgent {
            agent_id: format!("agent {sk_key} oauth_token={oauth_val}"),
        },
        TrustLevel::ExternalToolOutput,
        AuditEventKind::McpToolCall,
        AuditOutcome::Denied {
            reason: format!("denied {ghp_key} aws_secret_access_key={aws_val}"),
        },
        format!("summary {xoxb_key} {sk_ant} {sk_proj} {gh_pat} {jwt}"),
    )
    .with_correlation_id(format!("corr {aiza_key} phpsessid={sess_val}"));

    let constructed_json = constructed.to_json_line();
    let constructed_dbg = format!("{constructed:?}");
    for (label, value) in [
        ("jwt", jwt),
        ("jwt_header", "eyJhbGciOiJIUzI1NiJ9"),
        ("sk_key", sk_key),
        ("sk_ant", sk_ant),
        ("sk_proj", sk_proj),
        ("ghp_key", ghp_key),
        ("gh_pat", gh_pat),
        ("xoxb_key", xoxb_key),
        ("aiza_key", aiza_key),
        ("oauth_val", oauth_val),
        ("aws_val", aws_val),
        ("sess_val", sess_val),
    ] {
        assert!(
            !constructed_json.contains(value),
            "to_json_line leaked {label}"
        );
        assert!(!constructed_dbg.contains(value), "Debug leaked {label}");
    }

    // Verify post-construction mutation is still scrubbed by redacted(), to_json_line(), and Debug
    // for both AutonomousAgent and HeadlessGrounding.
    let mut mutated_grounding = AuditRecord::new(
        ActorIdentity::HeadlessGrounding {
            client_id: "clean-client".to_owned(),
        },
        TrustLevel::ExternalToolOutput,
        AuditEventKind::GroundingRequest,
        AuditOutcome::Error {
            message: "clean".to_owned(),
        },
        "clean",
    );
    mutated_grounding.actor = ActorIdentity::HeadlessGrounding {
        client_id: format!("client {aiza_key} x-api-key={oauth_val}"),
    };
    mutated_grounding.correlation_id = Some(format!("req {jwt} jsessionid={sess_val}"));
    mutated_grounding.summary = format!("late {sk_key} {ghp_key} {xoxb_key}");
    mutated_grounding.outcome = AuditOutcome::Error {
        message: format!("err oauth_secret={oauth_val} csrf_token={aws_val}"),
    };

    let raw_json = mutated_grounding.to_json_line();
    let raw_dbg = format!("{mutated_grounding:?}");
    let scrubbed = mutated_grounding.redacted();
    let scrubbed_json = scrubbed.to_json_line();

    for (output_label, output) in [
        ("raw_json", &raw_json),
        ("raw_dbg", &raw_dbg),
        ("scrubbed_json", &scrubbed_json),
    ] {
        for (label, value) in [
            ("jwt", jwt),
            ("sk_key", sk_key),
            ("ghp_key", ghp_key),
            ("xoxb_key", xoxb_key),
            ("aiza_key", aiza_key),
            ("oauth_val", oauth_val),
            ("aws_val", aws_val),
            ("sess_val", sess_val),
        ] {
            assert!(
                !output.contains(value),
                "mutated record ({output_label}) leaked {label}"
            );
        }
        assert!(output.contains("[REDACTED]"));
    }

    // Verify idempotency and zero-allocation Cow::Borrowed on second pass for new secret classes.
    for sample in [
        format!("api {sk_key}"),
        format!("gh {ghp_key}"),
        format!("slack {xoxb_key}"),
        format!("gcp {aiza_key}"),
        format!("jwt {jwt}"),
        format!("oauth_token={oauth_val}&keep=1"),
    ] {
        let first = redact_sensitive_text(&sample);
        let second = redact_sensitive_text_cow(&first);
        assert!(
            matches!(second, Cow::Borrowed(_)),
            "second pass on `{first}` must borrow without allocating"
        );
    }
}
