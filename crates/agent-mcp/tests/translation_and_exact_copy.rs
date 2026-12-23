use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AgentError, AsyncMcpServerInterface, AsyncSharedStateOrchestrator, MCP_ERR_TAINT_DENIED,
    McpJsonRpcDispatcher, McpServerInterface, McpToolCall, SharedStateOrchestrator,
    mcp_tool_catalog,
};
use browser_core::{
    ActionLogFilter, ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, StoragePartitionId,
    TabId, TrustLevel,
};
use file_normalizer::exact_copy::{
    AgentCopyPayload, ExactCopyExportConfig, ExactCopyScope, MAX_INLINE_AGENT_COPY_CHARS,
};
use serde_json::{Value, json};
use web_engine::{
    AgentTranslationOverride, AsyncMockWebEngineFactory, MockWebEngine,
    TranslationOverrideProvenance, TranslationTargetLanguage,
};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(label: &str) -> PathBuf {
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("rust_browser_agent_mcp_{label}_{pid}_{seq}"));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let mut pinned: Pin<Box<F>> = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("expected mock async future to resolve immediately"),
    }
}

fn decode_tool_payload(response_result: &Value) -> Value {
    response_result
        .get("structuredContent")
        .cloned()
        .expect("MCP tools/call response should contain structuredContent")
}

#[test]
fn sync_and_async_agent_translation_override_parity_and_taint_gating() {
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    sync_orch.register_tab(TabId(2));

    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    async_orch
        .register_tab(TabId(1), StoragePartitionId("session:tab-1".to_owned()))
        .expect("register tab 1");
    async_orch
        .register_tab(TabId(2), StoragePartitionId("session:tab-2".to_owned()))
        .expect("register tab 2");

    // 1. Default is exact English ("en") with PolicyDefault provenance.
    let sync_default = sync_orch
        .agent_translation_override(TabId(1))
        .expect("tab 1 default override");
    let async_default = async_orch
        .agent_translation_override(TabId(1))
        .expect("async tab 1 default override");
    assert_eq!(sync_default, async_default);
    assert_eq!(
        sync_default.override_mode(),
        &AgentTranslationOverride::DefaultEnglish
    );
    assert_eq!(
        sync_default.provenance(),
        TranslationOverrideProvenance::PolicyDefault
    );

    // 2. UntrustedWebContent and ExternalToolOutput fail closed with AgentError::TaintDenied.
    for untrusted in [
        TrustLevel::UntrustedWebContent,
        TrustLevel::ExternalToolOutput,
    ] {
        let sync_err = sync_orch
            .set_agent_translation_override(
                TabId(1),
                ActorIdentity::AnonymousUntrusted,
                untrusted,
                AgentTranslationOverride::OriginalLanguage,
            )
            .expect_err("non-UserDirect must be denied on sync orchestrator");
        assert!(matches!(sync_err, AgentError::TaintDenied(_)));

        let async_err = async_orch
            .set_agent_translation_override(
                TabId(1),
                ActorIdentity::AnonymousUntrusted,
                untrusted,
                AgentTranslationOverride::OriginalLanguage,
            )
            .expect_err("non-UserDirect must be denied on async orchestrator");
        assert!(matches!(async_err, AgentError::TaintDenied(_)));
    }

    // 3. UserDirect can set OriginalLanguage and validated BCP-47 languages (fr, ja, pt-br -> pt-BR).
    let sync_orig = sync_orch
        .set_agent_translation_override(
            TabId(1),
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AgentTranslationOverride::OriginalLanguage,
        )
        .expect("UserDirect OriginalLanguage should succeed");
    let async_orig = async_orch
        .set_agent_translation_override(
            TabId(1),
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AgentTranslationOverride::OriginalLanguage,
        )
        .expect("async UserDirect OriginalLanguage should succeed");
    assert_eq!(sync_orig, async_orig);
    assert_eq!(
        sync_orig.override_mode(),
        &AgentTranslationOverride::OriginalLanguage
    );
    assert_eq!(
        sync_orig.provenance(),
        TranslationOverrideProvenance::ExplicitUserRequest
    );

    // Tab 2 remains isolated at DefaultEnglish.
    assert_eq!(
        sync_orch
            .agent_translation_override(TabId(2))
            .expect("tab 2")
            .override_mode(),
        &AgentTranslationOverride::DefaultEnglish
    );
    assert_eq!(
        async_orch
            .agent_translation_override(TabId(2))
            .expect("async tab 2")
            .override_mode(),
        &AgentTranslationOverride::DefaultEnglish
    );

    for (raw_tag, expected_canonical) in [("fr", "fr"), ("ja", "ja"), ("pt-br", "pt-BR")] {
        let lang = TranslationTargetLanguage::parse(raw_tag).expect("valid BCP-47 tag");
        let sync_res = sync_orch
            .set_agent_translation_override(
                TabId(1),
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                AgentTranslationOverride::UserRequestedLanguage(lang.clone()),
            )
            .expect("sync BCP-47 override");
        let async_res = async_orch
            .set_agent_translation_override(
                TabId(1),
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                AgentTranslationOverride::UserRequestedLanguage(lang),
            )
            .expect("async BCP-47 override");
        assert_eq!(sync_res, async_res);
        assert_eq!(
            sync_res.override_mode(),
            &AgentTranslationOverride::UserRequestedLanguage(
                TranslationTargetLanguage::parse(expected_canonical).expect("canonical")
            )
        );
        assert_eq!(
            sync_res.provenance(),
            TranslationOverrideProvenance::ExplicitUserRequest
        );
    }

    // 4. Non-UserDirect cannot clear a UserDirect override; UserDirect can.
    assert!(matches!(
        sync_orch.clear_agent_translation_override(
            TabId(1),
            ActorIdentity::AnonymousUntrusted,
            TrustLevel::UntrustedWebContent,
        ),
        Err(AgentError::TaintDenied(_))
    ));
    assert!(matches!(
        async_orch.clear_agent_translation_override(
            TabId(1),
            ActorIdentity::AnonymousUntrusted,
            TrustLevel::UntrustedWebContent,
        ),
        Err(AgentError::TaintDenied(_))
    ));

    let sync_cleared = sync_orch
        .clear_agent_translation_override(TabId(1), ActorIdentity::Human, TrustLevel::UserDirect)
        .expect("sync clear should succeed");
    let async_cleared = async_orch
        .clear_agent_translation_override(TabId(1), ActorIdentity::Human, TrustLevel::UserDirect)
        .expect("async clear should succeed");
    assert_eq!(sync_cleared, async_cleared);
    assert_eq!(
        sync_cleared.override_mode(),
        &AgentTranslationOverride::DefaultEnglish
    );

    // 5. AuditSink and BrowserActionLogStore recorded both denied and allowed changes.
    for (label, audit_records, action_entries) in [
        (
            "sync",
            sync_orch.audit_records(),
            sync_orch.action_log_store().query(&ActionLogFilter::all()),
        ),
        (
            "async",
            async_orch.audit_records(),
            async_orch.action_log_store().query(&ActionLogFilter::all()),
        ),
    ] {
        let denied_audits = audit_records
            .iter()
            .filter(|r| {
                r.event == AuditEventKind::SensitiveAction
                    && matches!(r.outcome, AuditOutcome::Denied { .. })
                    && r.summary.contains("translation override")
            })
            .count();
        let allowed_audits = audit_records
            .iter()
            .filter(|r| {
                r.event == AuditEventKind::SensitiveAction
                    && r.outcome == AuditOutcome::Allowed
                    && r.summary.contains("translation override")
            })
            .count();
        assert!(
            denied_audits >= 3,
            "{label}: expected >= 3 denied translation override audit records, got {denied_audits}"
        );
        assert!(
            allowed_audits >= 5,
            "{label}: expected >= 5 allowed translation override audit records, got {allowed_audits}"
        );
        assert!(
            action_entries
                .iter()
                .any(|e| e.action_kind == "set_agent_translation_override"),
            "{label}: expected BrowserActionLogStore entries for set_agent_translation_override"
        );
    }
}

#[test]
fn mcp_jsonrpc_dispatch_for_translation_override_sync_and_async() {
    let catalog = mcp_tool_catalog();
    for required_tool in [
        "set_agent_translation_override",
        "get_agent_translation_override",
        "exact_copy_text",
    ] {
        assert!(
            catalog.iter().any(|t| t.name == required_tool),
            "mcp_tool_catalog() must advertise `{required_tool}`"
        );
    }

    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    async_orch
        .register_tab(TabId(1), StoragePartitionId("session:tab-1".to_owned()))
        .expect("register tab 1");

    let user_dispatcher = McpJsonRpcDispatcher::new().with_max_trust_level(TrustLevel::UserDirect);
    let untrusted_dispatcher = McpJsonRpcDispatcher::new();

    // Default get_agent_translation_override returns English ("en").
    let get_frame = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "get_agent_translation_override",
            "arguments": {},
            "trust_level": "user_direct"
        }
    })
    .to_string();
    let sync_get = user_dispatcher
        .handle_raw_json_sync(&mut sync_orch, &get_frame)
        .expect("sync response");
    let async_get = poll_ready(user_dispatcher.handle_raw_json_async(&async_orch, &get_frame))
        .expect("async response");
    assert_eq!(sync_get.result, async_get.result);
    let get_payload = decode_tool_payload(sync_get.result.as_ref().expect("ok result"));
    assert_eq!(get_payload["effective_target_language"], json!("en"));
    assert_eq!(get_payload["is_custom_override"], json!(false));

    // Untrusted caller attempting set_agent_translation_override fails closed with MCP_ERR_TAINT_DENIED.
    let untrusted_set_frame = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "set_agent_translation_override",
            "arguments": { "mode": "original_language" },
            "trust_level": "untrusted_web_content"
        }
    })
    .to_string();
    let sync_denied = untrusted_dispatcher
        .handle_raw_json_sync(&mut sync_orch, &untrusted_set_frame)
        .expect("sync denied response");
    let async_denied =
        poll_ready(untrusted_dispatcher.handle_raw_json_async(&async_orch, &untrusted_set_frame))
            .expect("async denied response");
    assert_eq!(
        sync_denied.error.as_ref().map(|e| e.code),
        Some(MCP_ERR_TAINT_DENIED)
    );
    assert_eq!(
        async_denied.error.as_ref().map(|e| e.code),
        Some(MCP_ERR_TAINT_DENIED)
    );

    // UserDirect caller setting Japanese ("ja") succeeds on both sync and async.
    let set_ja_frame = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "set_agent_translation_override",
            "arguments": { "mode": "user_requested_language", "language": "ja" },
            "trust_level": "user_direct"
        }
    })
    .to_string();
    let sync_ja = user_dispatcher
        .handle_raw_json_sync(&mut sync_orch, &set_ja_frame)
        .expect("sync ja response");
    let async_ja = poll_ready(user_dispatcher.handle_raw_json_async(&async_orch, &set_ja_frame))
        .expect("async ja response");
    assert_eq!(sync_ja.result, async_ja.result);
    let ja_payload = decode_tool_payload(sync_ja.result.as_ref().expect("ok result"));
    assert_eq!(ja_payload["effective_target_language"], json!("ja"));
    assert_eq!(ja_payload["provenance"], json!("explicit_user_request"));
    assert_eq!(ja_payload["is_custom_override"], json!(true));

    // Invalid BCP-47 tag is rejected.
    let bad_lang_frame = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "set_agent_translation_override",
            "arguments": { "mode": "user_requested_language", "language": "not a valid tag!" },
            "trust_level": "user_direct"
        }
    })
    .to_string();
    let sync_bad = user_dispatcher
        .handle_raw_json_sync(&mut sync_orch, &bad_lang_frame)
        .expect("sync bad lang response");
    let async_bad = poll_ready(user_dispatcher.handle_raw_json_async(&async_orch, &bad_lang_frame))
        .expect("async bad lang response");
    assert!(sync_bad.error.is_some());
    assert!(async_bad.error.is_some());

    // Verify McpToolCall builder parity.
    let call = McpToolCall::set_agent_translation_override(
        &AgentTranslationOverride::OriginalLanguage,
        TrustLevel::UserDirect,
    );
    assert_eq!(call.tool_name, "set_agent_translation_override");
    assert_eq!(call.arguments["mode"], json!("original_language"));
}

#[test]
fn sync_and_async_exact_copy_inline_and_auto_export_above_10000_chars() {
    let sync_export_dir = unique_temp_dir("sync_exact_copy");
    let async_export_dir = unique_temp_dir("async_exact_copy");

    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_exact_copy_export_dir(&sync_export_dir);
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_exact_copy_export_dir(&async_export_dir);
    async_orch
        .register_tab(TabId(1), StoragePartitionId("session:tab-1".to_owned()))
        .expect("register tab 1");

    // 1. Inline (<= 10,000 chars): preserves exact indentation + annotates invisible & bidi chars.
    let indented_sample = "fn main() {\r\n\tlet secret = \"hi\u{200B}de\u{202E}bidi\";\n    let nbsp = \"a\u{00A0}b\";\n}\n";
    let sync_inline = sync_orch
        .prepare_exact_copy_for_agent(
            indented_sample,
            ExactCopyScope::CodeBlock,
            Some("https://example.org/code".to_owned()),
            None,
            None,
        )
        .expect("sync inline exact copy");
    let async_inline = async_orch
        .prepare_exact_copy_for_agent(
            indented_sample,
            ExactCopyScope::CodeBlock,
            Some("https://example.org/code".to_owned()),
            None,
            None,
        )
        .expect("async inline exact copy");
    assert_eq!(sync_inline, async_inline);

    match sync_inline {
        AgentCopyPayload::Inline(doc) => {
            assert_eq!(doc.raw_text, indented_sample);
            assert!(doc.marked_text.contains("[TAB]"));
            assert!(doc.marked_text.contains("[CR]"));
            assert!(doc.marked_text.contains("[LF]"));
            assert!(doc.marked_text.contains("[ZWSP]"));
            assert!(doc.marked_text.contains("[BIDI:RLO:U+202E]"));
            assert!(doc.marked_text.contains("[NBSP]"));
            assert!(doc.non_rendering_summary.has_hidden_security_chars());
            assert_eq!(doc.non_rendering_summary.tab_count, 1);
            assert_eq!(doc.non_rendering_summary.zero_width_count, 1);
            assert_eq!(doc.non_rendering_summary.bidi_control_count, 1);
            assert_eq!(doc.non_rendering_summary.nbsp_count, 1);
        }
        AgentCopyPayload::ExportedArtifact(_) => panic!("expected Inline for <= 10,000 chars"),
    }

    // 2. Auto-export (> 10,000 chars): untruncated files on disk + HandoffArtifactRef registration.
    let mut large_text = String::with_capacity(14_000);
    for idx in 0..400 {
        large_text.push_str(&format!(
            "    line_{idx:03}:\tpayload_\u{200B}value_{idx:03} // exact indentation\n"
        ));
    }
    assert!(
        large_text.chars().count() > MAX_INLINE_AGENT_COPY_CHARS,
        "test fixture must exceed 10,000 chars"
    );

    let cfg = ExactCopyExportConfig::default();
    let sync_export = sync_orch
        .prepare_exact_copy_for_agent(
            large_text.clone(),
            ExactCopyScope::FullPageSelectAll,
            Some("https://example.org/large".to_owned()),
            None,
            Some(&cfg),
        )
        .expect("sync auto-export");
    let async_export = async_orch
        .prepare_exact_copy_for_agent(
            large_text.clone(),
            ExactCopyScope::FullPageSelectAll,
            Some("https://example.org/large".to_owned()),
            None,
            Some(&cfg),
        )
        .expect("async auto-export");

    for (label, payload, workspace) in [
        ("sync", sync_export, sync_orch.session_handoff_workspace()),
        (
            "async",
            async_export,
            async_orch.session_handoff_workspace(),
        ),
    ] {
        match payload {
            AgentCopyPayload::ExportedArtifact(artifact) => {
                assert!(
                    !artifact.truncated,
                    "{label}: exported artifact must never be truncated"
                );
                assert_eq!(artifact.stats.char_count, large_text.chars().count());
                assert_eq!(artifact.stats.byte_len, large_text.len());
                assert_eq!(artifact.stats.line_count, 400);
                assert_eq!(artifact.sha256.len(), 64);
                assert_eq!(artifact.non_rendering_summary.zero_width_count, 400);
                assert_eq!(artifact.non_rendering_summary.tab_count, 400);
                assert!(!artifact.preview_raw.is_empty());
                assert!(artifact.preview_marked.contains("[TAB]"));

                let disk_raw =
                    fs::read_to_string(&artifact.raw_artifact_path).expect("read raw artifact");
                assert_eq!(
                    disk_raw, large_text,
                    "{label}: raw file on disk must match 100% verbatim"
                );
                let marked_path = artifact
                    .marked_artifact_path
                    .as_ref()
                    .expect("marked artifact path");
                let disk_marked = fs::read_to_string(marked_path).expect("read marked artifact");
                assert!(disk_marked.contains("[ZWSP]"));
                assert!(artifact.metadata_artifact_path.exists());

                let registered = workspace.registered_artifacts();
                assert!(
                    registered.iter().any(|r| r.kind == "exact_copy_raw"),
                    "{label}: expected exact_copy_raw registered in SessionHandoffWorkspace"
                );
                assert!(
                    registered.iter().any(|r| r.kind == "exact_copy_marked"),
                    "{label}: expected exact_copy_marked registered in SessionHandoffWorkspace"
                );
            }
            AgentCopyPayload::Inline(_) => panic!("{label}: expected ExportedArtifact > 10k chars"),
        }
    }

    // 3. MCP JSON-RPC dispatch for exact_copy_text (inline, auto-export, and untrusted export_dir denial).
    let user_dispatcher = McpJsonRpcDispatcher::new().with_max_trust_level(TrustLevel::UserDirect);
    let untrusted_dispatcher = McpJsonRpcDispatcher::new();

    let mcp_export_frame = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "exact_copy_text",
            "arguments": {
                "raw_text": large_text,
                "scope": "full_page_select_all",
                "include_marked_artifact": true
            },
            "trust_level": "user_direct"
        }
    })
    .to_string();
    let sync_mcp = user_dispatcher
        .handle_raw_json_sync(&mut sync_orch, &mcp_export_frame)
        .expect("sync mcp exact_copy_text");
    let async_mcp =
        poll_ready(user_dispatcher.handle_raw_json_async(&async_orch, &mcp_export_frame))
            .expect("async mcp exact_copy_text");

    let sync_mcp_payload = decode_tool_payload(sync_mcp.result.as_ref().expect("sync ok"));
    let async_mcp_payload = decode_tool_payload(async_mcp.result.as_ref().expect("async ok"));
    assert_eq!(sync_mcp_payload["delivery"], json!("exported_artifact"));
    assert_eq!(async_mcp_payload["delivery"], json!("exported_artifact"));
    assert_eq!(sync_mcp_payload["truncated"], json!(false));
    assert_eq!(async_mcp_payload["truncated"], json!(false));
    assert_eq!(
        sync_mcp_payload["payload"]["sha256"],
        async_mcp_payload["payload"]["sha256"]
    );
    assert_eq!(
        sync_mcp_payload["handoff_artifacts"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );

    // Untrusted caller cannot override export_dir via MCP.
    let untrusted_override_frame = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "exact_copy_text",
            "arguments": {
                "raw_text": "hello",
                "export_dir": "/tmp/forbidden_override"
            },
            "trust_level": "untrusted_web_content"
        }
    })
    .to_string();
    let sync_untrusted_err = untrusted_dispatcher
        .handle_raw_json_sync(&mut sync_orch, &untrusted_override_frame)
        .expect("sync untrusted err");
    let async_untrusted_err = poll_ready(
        untrusted_dispatcher.handle_raw_json_async(&async_orch, &untrusted_override_frame),
    )
    .expect("async untrusted err");
    assert_eq!(
        sync_untrusted_err.error.as_ref().map(|e| e.code),
        Some(MCP_ERR_TAINT_DENIED)
    );
    assert_eq!(
        async_untrusted_err.error.as_ref().map(|e| e.code),
        Some(MCP_ERR_TAINT_DENIED)
    );

    // Clean up temporary export directories.
    let _ = fs::remove_dir_all(&sync_export_dir);
    let _ = fs::remove_dir_all(&async_export_dir);
}

#[test]
fn exact_copy_text_blocks_external_export_dir_confines_user_direct_and_gates_disk_exports() {
    let sync_root = unique_temp_dir("exact_copy_confined_sync");
    let async_root = unique_temp_dir("exact_copy_confined_async");
    fs::create_dir_all(&sync_root).expect("create sync root");
    fs::create_dir_all(&async_root).expect("create async root");

    let outside_target = unique_temp_dir("exact_copy_outside_target");
    let nested_external_target = outside_target.join("nested_attacker_dir");

    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    sync_orch.set_exact_copy_export_dir(Some(sync_root.clone()));

    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    async_orch
        .register_tab(TabId(1), StoragePartitionId("session:tab-1".to_owned()))
        .expect("register tab 1");
    async_orch.set_exact_copy_export_dir(Some(async_root.clone()));

    // 1. ExternalToolOutput with max_inline_chars: 1 and caller-supplied nested export_dir
    //    must be denied with TaintDenied and create zero directories or files on disk.
    let external_override_call = McpToolCall {
        tool_name: "exact_copy_text".to_owned(),
        arguments: json!({
            "raw_text": "attacker payload that exceeds 1 char",
            "max_inline_chars": 1,
            "export_dir": nested_external_target.to_string_lossy(),
        }),
        trust: TrustLevel::ExternalToolOutput,
        tab_id: Some(TabId(1)),
        actor: Some(ActorIdentity::AutonomousAgent {
            agent_id: "external-agent".to_owned(),
        }),
        correlation_id: None,
    };
    let sync_ext_err = sync_orch
        .handle_tool_call(external_override_call.clone())
        .expect_err("ExternalToolOutput export_dir override must be denied on sync orchestrator");
    assert!(
        matches!(sync_ext_err, AgentError::TaintDenied(_)),
        "expected TaintDenied, got {sync_ext_err:?}"
    );
    let async_ext_err = poll_ready(async_orch.handle_tool_call(external_override_call))
        .expect_err("ExternalToolOutput export_dir override must be denied on async orchestrator");
    assert!(
        matches!(async_ext_err, AgentError::TaintDenied(_)),
        "expected TaintDenied, got {async_ext_err:?}"
    );
    assert!(
        !outside_target.exists() && !nested_external_target.exists(),
        "ExternalToolOutput export_dir override must create zero directories or files on disk"
    );

    // 2. ExternalToolOutput disk export WITHOUT export_dir (max_inline_chars: 1) must trigger
    //    HumanApprovalRequired via LocalFileUpload taint policy (entering Zero-Token Sleep)
    //    and write zero files.
    let mut approval_sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    approval_sync_orch.set_exact_copy_export_dir(Some(sync_root.clone()));

    let external_disk_export_call = McpToolCall {
        tool_name: "exact_copy_text".to_owned(),
        arguments: json!({
            "raw_text": "external disk export payload",
            "max_inline_chars": 1,
        }),
        trust: TrustLevel::ExternalToolOutput,
        tab_id: Some(TabId(1)),
        actor: Some(ActorIdentity::AutonomousAgent {
            agent_id: "external-agent".to_owned(),
        }),
        correlation_id: None,
    };
    let sync_approval_err = approval_sync_orch
        .handle_tool_call(external_disk_export_call.clone())
        .expect_err("ExternalToolOutput disk export must require human approval (sync)");
    assert!(
        matches!(sync_approval_err, AgentError::HumanApprovalRequired(_)),
        "expected HumanApprovalRequired, got {sync_approval_err:?}"
    );
    let async_approval_err = poll_ready(async_orch.handle_tool_call(external_disk_export_call))
        .expect_err("ExternalToolOutput disk export must require human approval (async)");
    assert!(
        matches!(async_approval_err, AgentError::HumanApprovalRequired(_)),
        "expected HumanApprovalRequired, got {async_approval_err:?}"
    );
    assert_eq!(
        fs::read_dir(&sync_root).expect("read sync root").count(),
        0,
        "sync root must remain empty when human approval is required"
    );
    assert_eq!(
        fs::read_dir(&async_root).expect("read async root").count(),
        0,
        "async root must remain empty when human approval is required"
    );

    // 3. UserDirect export_dir with `..` traversal must fail closed with TaintDenied.
    let traversal_path = sync_root.join("..").join("escaped_traversal_dir");
    let traversal_call = McpToolCall {
        tool_name: "exact_copy_text".to_owned(),
        arguments: json!({
            "raw_text": "user direct traversal attempt",
            "max_inline_chars": 1,
            "export_dir": traversal_path.to_string_lossy(),
        }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: Some(ActorIdentity::Human),
        correlation_id: None,
    };
    let traversal_err = sync_orch
        .handle_tool_call(traversal_call)
        .expect_err("UserDirect `..` traversal must be denied");
    assert!(
        matches!(traversal_err, AgentError::TaintDenied(_)),
        "expected TaintDenied for `..` traversal, got {traversal_err:?}"
    );
    assert!(!traversal_path.exists());

    // 4. UserDirect export_dir pointing outside configured root must fail closed with TaintDenied.
    let outside_call = McpToolCall {
        tool_name: "exact_copy_text".to_owned(),
        arguments: json!({
            "raw_text": "user direct outside root attempt",
            "max_inline_chars": 1,
            "export_dir": outside_target.to_string_lossy(),
        }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: Some(ActorIdentity::Human),
        correlation_id: None,
    };
    let outside_err = sync_orch
        .handle_tool_call(outside_call)
        .expect_err("UserDirect outside export_dir must be denied");
    assert!(
        matches!(outside_err, AgentError::TaintDenied(_)),
        "expected TaintDenied for outside root, got {outside_err:?}"
    );
    assert!(!outside_target.exists());

    // 5. UserDirect export_dir pointing to or traversing a symlink must fail closed with TaintDenied.
    #[cfg(unix)]
    {
        let symlink_outside = unique_temp_dir("exact_copy_symlink_outside");
        fs::create_dir_all(&symlink_outside).expect("create symlink outside target");
        let escape_link = sync_root.join("escape_link");
        std::os::unix::fs::symlink(&symlink_outside, &escape_link).expect("create escape symlink");

        for target in [escape_link.clone(), escape_link.join("nested_subdir")] {
            let symlink_call = McpToolCall {
                tool_name: "exact_copy_text".to_owned(),
                arguments: json!({
                    "raw_text": "user direct symlink escape attempt",
                    "max_inline_chars": 1,
                    "export_dir": target.to_string_lossy(),
                }),
                trust: TrustLevel::UserDirect,
                tab_id: Some(TabId(1)),
                actor: Some(ActorIdentity::Human),
                correlation_id: None,
            };
            let symlink_err = sync_orch
                .handle_tool_call(symlink_call)
                .expect_err("UserDirect symlink escape must be denied");
            assert!(
                matches!(symlink_err, AgentError::TaintDenied(_)),
                "expected TaintDenied for symlink escape {}, got {symlink_err:?}",
                target.display()
            );
        }
        assert_eq!(
            fs::read_dir(&symlink_outside)
                .expect("read symlink outside")
                .count(),
            0,
            "symlink target directory must remain untouched"
        );
        let _ = fs::remove_dir_all(&symlink_outside);
    }

    // 6. UserDirect export_dir override with no configured export root must fail closed with TaintDenied.
    let mut unconfigured_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let missing_root_call = McpToolCall {
        tool_name: "exact_copy_text".to_owned(),
        arguments: json!({
            "raw_text": "user direct missing root attempt",
            "max_inline_chars": 1,
            "export_dir": outside_target.to_string_lossy(),
        }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: Some(ActorIdentity::Human),
        correlation_id: None,
    };
    let missing_root_err = unconfigured_orch
        .handle_tool_call(missing_root_call)
        .expect_err("UserDirect override without configured export root must be denied");
    assert!(
        matches!(missing_root_err, AgentError::TaintDenied(_)),
        "expected TaintDenied for missing root, got {missing_root_err:?}"
    );
    assert!(!outside_target.exists());

    // 7. UserDirect export_dir override to a non-existent nested subdir inside configured root succeeds.
    let allowed_nested = sync_root.join("sub").join("nested_allowed");
    let allowed_call = McpToolCall {
        tool_name: "exact_copy_text".to_owned(),
        arguments: json!({
            "raw_text": "user direct confined nested export",
            "max_inline_chars": 1,
            "export_dir": allowed_nested.to_string_lossy(),
        }),
        trust: TrustLevel::UserDirect,
        tab_id: Some(TabId(1)),
        actor: Some(ActorIdentity::Human),
        correlation_id: None,
    };
    let allowed_resp = sync_orch
        .handle_tool_call(allowed_call)
        .expect("UserDirect nested subdir inside configured root should succeed");
    assert_eq!(allowed_resp.payload["delivery"], json!("exported_artifact"));
    assert!(allowed_nested.exists());

    let _ = fs::remove_dir_all(&sync_root);
    let _ = fs::remove_dir_all(&async_root);
    let _ = fs::remove_dir_all(&outside_target);
}

#[test]
fn exact_copy_text_compact_inline_payload_opt_in_and_security_regression() {
    let catalog = mcp_tool_catalog();
    let exact_copy_def = catalog
        .iter()
        .find(|t| t.name == "exact_copy_text")
        .expect("exact_copy_text in catalog");
    assert_eq!(
        exact_copy_def.input_schema["properties"]["include_marked_text"],
        json!({ "type": "boolean", "default": false })
    );

    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    async_orch
        .register_tab(TabId(1), StoragePartitionId("session:tab-1".to_owned()))
        .expect("register tab 1");

    let run_both = |sync_orch: &mut SharedStateOrchestrator<MockWebEngine>,
                    async_orch: &AsyncSharedStateOrchestrator<AsyncMockWebEngineFactory>,
                    args: Value| {
        let call = McpToolCall {
            tool_name: "exact_copy_text".to_owned(),
            arguments: args,
            trust: TrustLevel::UserDirect,
            tab_id: Some(TabId(1)),
            actor: Some(ActorIdentity::Human),
            correlation_id: None,
        };
        let s = sync_orch.handle_tool_call(call.clone());
        let a = poll_ready(async_orch.handle_tool_call(call));
        (s, a)
    };

    // 1. Clean code snippet omits marked_text by default on both sync and async.
    let clean_code = "fn main() {\r\n\tlet x = 1;\n    let y = 2;\n}\n";
    let (sync_clean, async_clean) = run_both(
        &mut sync_orch,
        &async_orch,
        json!({ "raw_text": clean_code, "scope": "code_block" }),
    );
    let sync_clean = sync_clean.expect("sync clean inline");
    let async_clean = async_clean.expect("async clean inline");
    assert_eq!(sync_clean.payload, async_clean.payload);
    assert_eq!(sync_clean.payload["delivery"], json!("inline"));
    assert_eq!(sync_clean.payload["marked_text_omitted"], json!(true));
    assert_eq!(sync_clean.payload["payload"]["raw_text"], json!(clean_code));
    assert!(sync_clean.payload["payload"].get("marked_text").is_none());
    assert_eq!(
        sync_clean.payload["payload"]["non_rendering_summary"]["tab_count"],
        json!(1)
    );

    // 2. Explicit include_marked_text: true includes full marked_text.
    let (sync_opt_in, async_opt_in) = run_both(
        &mut sync_orch,
        &async_orch,
        json!({ "raw_text": clean_code, "scope": "code_block", "include_marked_text": true }),
    );
    let sync_opt_in = sync_opt_in.expect("sync opt-in inline");
    let async_opt_in = async_opt_in.expect("async opt-in inline");
    assert_eq!(sync_opt_in.payload, async_opt_in.payload);
    assert_eq!(sync_opt_in.payload["marked_text_omitted"], json!(false));
    let marked = sync_opt_in.payload["payload"]["marked_text"]
        .as_str()
        .expect("marked_text string present");
    assert!(marked.contains("[TAB]") && marked.contains("[CR][LF]\n"));

    // 3. Non-boolean include_marked_text is rejected with AgentError::Protocol.
    for invalid in [json!("true"), json!(1), json!(null)] {
        let (s_err, a_err) = run_both(
            &mut sync_orch,
            &async_orch,
            json!({ "raw_text": "ok", "include_marked_text": invalid }),
        );
        assert!(matches!(s_err, Err(AgentError::Protocol(_))));
        assert!(matches!(a_err, Err(AgentError::Protocol(_))));
    }

    // 4. Security regression: hidden/confusable chars ALWAYS emit marked_text even when false.
    let security_cases = [
        ("bidi", "let a = \"x\u{202E}y\";\n", "[BIDI:RLO:U+202E]"),
        ("zwsp", "let a = \"x\u{200B}y\";\n", "[ZWSP]"),
        ("bom", "\u{FEFF}fn main() {}\n", "[BOM]"),
        ("ascii_ctrl", "esc\u{001B}[31mred\n", "[CTRL:ESC:U+001B]"),
        ("nbsp", "let\u{00A0}x = 1;\n", "[NBSP]"),
        ("soft_hyphen", "soft\u{00AD}wrap\n", "[SHY]"),
        ("invis_space", "wide\u{2003}space\n", "[INVIS:U+2003]"),
    ];
    for (label, text, expected_marker) in security_cases {
        for args in [
            json!({ "raw_text": text }),
            json!({ "raw_text": text, "include_marked_text": false }),
        ] {
            let (s_res, a_res) = run_both(&mut sync_orch, &async_orch, args);
            let s_res = s_res.expect("sync security case");
            let a_res = a_res.expect("async security case");
            assert_eq!(s_res.payload, a_res.payload, "{label}: sync/async parity");
            assert_eq!(
                s_res.payload["marked_text_omitted"],
                json!(false),
                "{label}: must not omit marked_text"
            );
            let marked = s_res.payload["payload"]["marked_text"]
                .as_str()
                .expect("marked_text must be included");
            assert!(
                marked.contains(expected_marker),
                "{label}: expected marker {expected_marker} in {marked}"
            );
        }
    }

    // 5. 8 KB clean space-indented and tab-indented Rust snippets stay <= 1.15x raw bytes.
    let mut space_8k = String::with_capacity(9_000);
    let mut tab_8k = String::with_capacity(8_400);
    for i in 0..205 {
        space_8k.push_str(&format!(
            "    let value_{i:03} = compute_step({i:03}, 42);\n"
        ));
        tab_8k.push_str(&format!("\tlet value_{i:03} = compute_step({i:03}, 42);\n"));
    }
    for (label, snippet) in [("space_8k", &space_8k), ("tab_8k", &tab_8k)] {
        assert!(snippet.len() >= 8_000 && snippet.chars().count() <= MAX_INLINE_AGENT_COPY_CHARS);
        let (s_res, _) = run_both(
            &mut sync_orch,
            &async_orch,
            json!({ "raw_text": snippet, "scope": "code_block" }),
        );
        let s_res = s_res.expect("8k inline copy");
        assert_eq!(s_res.payload["marked_text_omitted"], json!(true));
        let json_bytes = serde_json::to_string(&s_res.payload)
            .expect("serialize inline payload")
            .len();
        let ratio = json_bytes as f64 / snippet.len() as f64;
        assert!(
            ratio <= 1.15,
            "{label}: expected inline JSON ratio <= 1.15x, got {ratio:.3}x ({json_bytes} / {})",
            snippet.len()
        );
    }
}
