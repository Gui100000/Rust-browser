//! Integration and security tests for:
//! 1. MCP `translate_page` tool and shared `WebPageTranslationEngine` on both
//!    `SharedStateOrchestrator` and `AsyncSharedStateOrchestrator`.
//! 2. Orchestrator-owned `MultiAgentBridge` human ban and silence moderation enforced on live
//!    MCP `bridge_send_message` calls.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AgentError, AsyncMcpServerInterface, AsyncSharedStateOrchestrator, BridgeChannelId,
    BridgeError, BridgeMessageRequest, LiveInspectionSnapshot, McpServerInterface, McpToolCall,
    MultiAgentBridge, ParticipantDescriptor, ParticipantRole, SharedStateOrchestrator,
    mcp_tool_catalog,
};
use browser_core::{
    ActionLogFilter, ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, InMemoryAuditSink,
    StoragePartitionId, TabId, TrustLevel,
};
use serde_json::{Value, json};
use web_engine::{
    AgentTranslationOverride, AriaRole, AsyncMockWebEngine, AsyncMockWebEngineFactory,
    MockWebEngine, NodeId, PageTranslator, SemanticGraph, SemanticNode, TranslatedSegment,
    TranslationSegment, TranslationTargetLanguage, WebEngineError, WebEngineFactory,
    WebPageTranslationEngine,
};

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let mut pinned: Pin<Box<F>> = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("expected mock async future to resolve immediately"),
    }
}

struct CountingTranslator {
    calls: Arc<AtomicUsize>,
    prefix: &'static str,
}

impl PageTranslator for CountingTranslator {
    fn detect_language(&self, _text: &str) -> String {
        "it".to_owned()
    }

    fn translate_batch(
        &self,
        segments: &[TranslationSegment],
        source_lang_hint: Option<&str>,
        target_language: &TranslationTargetLanguage,
    ) -> Result<Vec<TranslatedSegment>, WebEngineError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let src = source_lang_hint.unwrap_or("it").to_owned();
        let target = target_language.as_str().to_owned();
        Ok(segments
            .iter()
            .map(|seg| {
                if !seg.translatable {
                    TranslatedSegment {
                        node_id: seg.node_id,
                        source_language: src.clone(),
                        target_language: target.clone(),
                        original_text: seg.original_text.clone(),
                        translated_text: seg.original_text.clone(),
                        preserved_verbatim: true,
                    }
                } else {
                    TranslatedSegment {
                        node_id: seg.node_id,
                        source_language: src.clone(),
                        target_language: target.clone(),
                        original_text: seg.original_text.clone(),
                        translated_text: format!(
                            "[{}:{target}] {}",
                            self.prefix, seg.original_text
                        ),
                        preserved_verbatim: false,
                    }
                }
            })
            .collect())
    }
}

fn sample_italian_graph(url: &str) -> SemanticGraph {
    let mut graph = SemanticGraph::new(url, "Benvenuto");
    graph.upsert_node(SemanticNode::new(
        NodeId(1),
        AriaRole::Heading,
        "Benvenuto nel browser",
    ));
    graph.upsert_node(SemanticNode::new(
        NodeId(2),
        AriaRole::CodeBlock,
        "fn main() { println!(\"ciao\"); }",
    ));
    graph.upsert_node(SemanticNode::new(
        NodeId(3),
        AriaRole::Link,
        "https://docs.example.org/guida",
    ));
    graph
}

struct StaticGraphFactory {
    graph: SemanticGraph,
}

impl WebEngineFactory for StaticGraphFactory {
    type Engine = AsyncMockWebEngine;

    fn create_engine(&self, _tab_key: u64) -> Self::Engine {
        let mut mock = MockWebEngine::new();
        mock.set_graph(self.graph.clone());
        AsyncMockWebEngine::from_engine(mock)
    }
}

fn agent(id: &str) -> ParticipantDescriptor {
    ParticipantDescriptor::new(
        id,
        ParticipantRole::AiAgent,
        format!("AI Agent {id}"),
        TrustLevel::ExternalToolOutput,
        vec!["navigate".to_owned(), "read_dom".to_owned()],
    )
}

fn human(id: &str) -> ParticipantDescriptor {
    ParticipantDescriptor::new(
        id,
        ParticipantRole::Human,
        "Human Operator",
        TrustLevel::UserDirect,
        vec!["all".to_owned()],
    )
}

#[test]
fn translate_page_catalog_entry_has_optional_target_language() {
    let catalog = mcp_tool_catalog();
    let entry = catalog
        .iter()
        .find(|tool| tool.name == "translate_page")
        .expect("translate_page must be registered in mcp_tool_catalog");
    assert!(
        entry.input_schema.get("required").is_none(),
        "translate_page should default to English/tab override without requiring target_language"
    );
    let props = entry
        .input_schema
        .get("properties")
        .and_then(Value::as_object)
        .expect("translate_page properties must be an object");
    assert!(props.contains_key("target_language"));
    assert!(props.contains_key("source_language"));
}

#[test]
fn sync_and_async_translate_page_defaults_to_english_preserves_code_and_caches_merkle_root() {
    let url = "https://example.org/it/docs?token=sk-live-secret-9999999999";
    let graph = sample_italian_graph(url);

    // 1. Sync orchestrator with custom counting translator
    let sync_calls = Arc::new(AtomicUsize::new(0));
    let sync_engine = Arc::new(WebPageTranslationEngine::new(Box::new(
        CountingTranslator {
            calls: Arc::clone(&sync_calls),
            prefix: "sync",
        },
    )));
    let sync_audit = InMemoryAuditSink::default();
    let mut sync_mock = MockWebEngine::new();
    sync_mock.set_graph(graph.clone());
    let mut sync_orch = SharedStateOrchestrator::new(sync_mock, ControlMode::AutonomousAgent)
        .with_audit_sink(sync_audit);
    sync_orch.set_translation_engine(Arc::clone(&sync_engine));
    assert!(Arc::ptr_eq(&sync_orch.translation_engine(), &sync_engine));

    let first_sync = sync_orch
        .handle_tool_call(McpToolCall::translate_page(
            Some("it".to_owned()),
            None,
            TrustLevel::ExternalToolOutput,
        ))
        .expect("sync translate_page should succeed");
    assert!(first_sync.success);
    assert_eq!(first_sync.payload["target_language"], "en");
    assert_eq!(first_sync.payload["cache_hit"], false);
    assert_eq!(
        first_sync.payload["trust"],
        json!(TrustLevel::UntrustedWebContent)
    );
    assert_eq!(sync_calls.load(Ordering::SeqCst), 1);

    // Prose translated, code block and URL preserved verbatim.
    let segments = first_sync.payload["segments"]
        .as_array()
        .expect("segments array");
    let heading = segments.iter().find(|s| s["node_id"] == 1).unwrap();
    assert_eq!(
        heading["translated_text"],
        "[sync:en] Benvenuto nel browser"
    );
    assert_eq!(heading["preserved_verbatim"], false);

    let code = segments.iter().find(|s| s["node_id"] == 2).unwrap();
    assert_eq!(code["translated_text"], "fn main() { println!(\"ciao\"); }");
    assert_eq!(code["preserved_verbatim"], true);

    let link = segments.iter().find(|s| s["node_id"] == 3).unwrap();
    assert_eq!(link["translated_text"], "https://docs.example.org/guida");
    assert_eq!(link["preserved_verbatim"], true);

    // Second call hits Merkle cache with zero translator invocations.
    let second_sync = sync_orch
        .handle_tool_call(McpToolCall::translate_page(
            Some("it".to_owned()),
            None,
            TrustLevel::ExternalToolOutput,
        ))
        .expect("cached sync translate_page should succeed");
    assert_eq!(second_sync.payload["cache_hit"], true);
    assert_eq!(sync_calls.load(Ordering::SeqCst), 1);

    // Verify redacted AuditSink and BrowserActionLogStore recording.
    let audit_records = sync_orch.audit_records();
    assert!(audit_records.iter().any(|r| {
        r.event == AuditEventKind::McpToolCall
            && r.outcome == AuditOutcome::Allowed
            && r.summary.contains("translated page on tab 1")
            && !r.summary.contains("sk-live-secret-9999999999")
    }));
    let log_entries = sync_orch
        .action_log_store()
        .query(&ActionLogFilter::default());
    assert!(log_entries.iter().any(|e| {
        e.action_kind == "translate_page"
            && e.summary.contains("translated page on tab 1")
            && !e.summary.contains("sk-live-secret-9999999999")
    }));

    // 2. Async orchestrator with custom counting translator
    let async_calls = Arc::new(AtomicUsize::new(0));
    let async_engine = Arc::new(WebPageTranslationEngine::new(Box::new(
        CountingTranslator {
            calls: Arc::clone(&async_calls),
            prefix: "async",
        },
    )));
    let factory = StaticGraphFactory { graph };
    let async_orch = AsyncSharedStateOrchestrator::new(factory)
        .with_translation_engine(Arc::clone(&async_engine));
    assert!(Arc::ptr_eq(&async_orch.translation_engine(), &async_engine));
    async_orch
        .register_tab(TabId(1), StoragePartitionId("session:tab-1".to_owned()))
        .expect("register tab 1");

    let first_async = poll_ready(async_orch.handle_tool_call(McpToolCall::translate_page(
        Some("it".to_owned()),
        None,
        TrustLevel::ExternalToolOutput,
    )))
    .expect("async translate_page should succeed");
    assert_eq!(first_async.payload["target_language"], "en");
    assert_eq!(first_async.payload["cache_hit"], false);
    assert_eq!(
        first_async.payload["trust"],
        json!(TrustLevel::UntrustedWebContent)
    );
    assert_eq!(async_calls.load(Ordering::SeqCst), 1);

    let second_async = poll_ready(async_orch.handle_tool_call(McpToolCall::translate_page(
        Some("it".to_owned()),
        None,
        TrustLevel::ExternalToolOutput,
    )))
    .expect("cached async translate_page should succeed");
    assert_eq!(second_async.payload["cache_hit"], true);
    assert_eq!(async_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn translate_page_honors_user_direct_overrides_and_rejects_untrusted_override_attempts() {
    let url = "https://example.org/it/article";
    let graph = sample_italian_graph(url);

    let calls = Arc::new(AtomicUsize::new(0));
    let engine = Arc::new(WebPageTranslationEngine::new(Box::new(
        CountingTranslator {
            calls: Arc::clone(&calls),
            prefix: "custom",
        },
    )));

    // Sync orchestrator
    let mut sync_mock = MockWebEngine::new();
    sync_mock.set_graph(graph.clone());
    let mut sync_orch = SharedStateOrchestrator::new(sync_mock, ControlMode::AutonomousAgent)
        .with_translation_engine(Arc::clone(&engine));

    // Async orchestrator
    let factory = StaticGraphFactory { graph };
    let async_orch = AsyncSharedStateOrchestrator::new(factory).with_translation_engine(Arc::new(
        WebPageTranslationEngine::new(Box::new(CountingTranslator {
            calls: Arc::new(AtomicUsize::new(0)),
            prefix: "custom",
        })),
    ));
    async_orch
        .register_tab(TabId(1), StoragePartitionId("session:tab-1".to_owned()))
        .expect("register tab 1");

    // Untrusted and ExternalToolOutput callers cannot override target_language to "fr" or "original_language".
    for trust in [
        TrustLevel::UntrustedWebContent,
        TrustLevel::ExternalToolOutput,
    ] {
        for forbidden_target in ["fr", "original_language"] {
            let sync_err = sync_orch
                .handle_tool_call(McpToolCall::translate_page(
                    Some("it".to_owned()),
                    Some(forbidden_target.to_owned()),
                    trust,
                ))
                .expect_err("non-UserDirect target_language override must fail closed on sync");
            assert!(matches!(sync_err, AgentError::TaintDenied(_)));

            let async_err = poll_ready(async_orch.handle_tool_call(McpToolCall::translate_page(
                Some("it".to_owned()),
                Some(forbidden_target.to_owned()),
                trust,
            )))
            .expect_err("non-UserDirect target_language override must fail closed on async");
            assert!(matches!(async_err, AgentError::TaintDenied(_)));
        }
    }

    // UserDirect sets per-tab override to French ("fr") -> agent translate_page honors it.
    let fr = TranslationTargetLanguage::parse("fr").expect("valid fr tag");
    sync_orch
        .set_agent_translation_override(
            TabId(1),
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AgentTranslationOverride::UserRequestedLanguage(fr.clone()),
        )
        .expect("sync set fr override");
    async_orch
        .set_agent_translation_override(
            TabId(1),
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AgentTranslationOverride::UserRequestedLanguage(fr),
        )
        .expect("async set fr override");

    let sync_fr = sync_orch
        .handle_tool_call(McpToolCall::translate_page(
            Some("it".to_owned()),
            None,
            TrustLevel::ExternalToolOutput,
        ))
        .expect("sync translate_page with fr override");
    assert_eq!(sync_fr.payload["target_language"], "fr");

    let async_fr = poll_ready(async_orch.handle_tool_call(McpToolCall::translate_page(
        Some("it".to_owned()),
        None,
        TrustLevel::ExternalToolOutput,
    )))
    .expect("async translate_page with fr override");
    assert_eq!(async_fr.payload["target_language"], "fr");

    // UserDirect sets per-tab override to OriginalLanguage -> preserves prose verbatim.
    sync_orch
        .set_agent_translation_override(
            TabId(1),
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AgentTranslationOverride::OriginalLanguage,
        )
        .expect("sync set original_language override");
    let sync_orig = sync_orch
        .handle_tool_call(McpToolCall::translate_page(
            Some("it".to_owned()),
            None,
            TrustLevel::ExternalToolOutput,
        ))
        .expect("sync translate_page with original_language");
    assert_eq!(sync_orig.payload["translated_count"], 0);
    assert_eq!(sync_orig.payload["preserved_verbatim_count"], 3);

    // UserDirect per-call override to "ja" succeeds even when tab override is OriginalLanguage.
    let sync_ja = sync_orch
        .handle_tool_call(McpToolCall::translate_page(
            Some("it".to_owned()),
            Some("ja".to_owned()),
            TrustLevel::UserDirect,
        ))
        .expect("UserDirect per-call target_language override should succeed");
    assert_eq!(sync_ja.payload["target_language"], "ja");
}

#[test]
fn multi_agent_bridge_human_moderation_refuses_human_targets_and_gates_on_user_direct() {
    let bridge = MultiAgentBridge::default();
    bridge.register_participant(human("human-op")).unwrap();
    bridge.register_participant(agent("agent-a")).unwrap();

    // Non-UserDirect callers cannot ban, unban, silence, or unsilence.
    for untrusted in [
        TrustLevel::UntrustedWebContent,
        TrustLevel::ExternalToolOutput,
    ] {
        assert!(matches!(
            bridge.ban_participant(
                "agent-a",
                "spoof",
                ActorIdentity::AnonymousUntrusted,
                untrusted
            ),
            Err(BridgeError::HumanAuthorizationRequired(_))
        ));
        assert!(matches!(
            bridge.unban_participant("agent-a", ActorIdentity::AnonymousUntrusted, untrusted),
            Err(BridgeError::HumanAuthorizationRequired(_))
        ));
        assert!(matches!(
            bridge.silence_participant("agent-a", ActorIdentity::AnonymousUntrusted, untrusted),
            Err(BridgeError::HumanAuthorizationRequired(_))
        ));
        assert!(matches!(
            bridge.unsilence_participant("agent-a", ActorIdentity::AnonymousUntrusted, untrusted),
            Err(BridgeError::HumanAuthorizationRequired(_))
        ));
    }

    // Even UserDirect cannot ban or silence a registered Human participant.
    assert!(matches!(
        bridge.ban_participant(
            "human-op",
            "cannot ban human",
            ActorIdentity::Human,
            TrustLevel::UserDirect
        ),
        Err(BridgeError::InvalidParticipant(_))
    ));
    assert!(matches!(
        bridge.silence_participant("human-op", ActorIdentity::Human, TrustLevel::UserDirect),
        Err(BridgeError::InvalidParticipant(_))
    ));
    assert!(!bridge.is_banned("human-op"));
    assert!(!bridge.is_silenced("human-op"));
}

#[test]
fn live_mcp_bridge_send_message_enforces_human_ban_silence_and_recovery_on_sync_and_async() {
    let ch = BridgeChannelId::new("moderation-room");

    // --- 1. Synchronous SharedStateOrchestrator ---
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    sync_orch
        .multi_agent_bridge()
        .register_participant(human("human-op"))
        .unwrap();
    sync_orch
        .multi_agent_bridge()
        .register_participant(agent("agent-1"))
        .unwrap();
    sync_orch
        .multi_agent_bridge()
        .register_participant(agent("agent-2"))
        .unwrap();

    // Silence agent-1 via UserDirect moderation.
    sync_orch
        .multi_agent_bridge()
        .silence_participant("agent-1", ActorIdentity::Human, TrustLevel::UserDirect)
        .expect("silence agent-1");
    assert!(sync_orch.multi_agent_bridge().is_silenced("agent-1"));
    assert_eq!(
        sync_orch.multi_agent_bridge().silenced_participants(),
        vec!["agent-1".to_owned()]
    );

    // Live MCP bridge_send_message from silenced agent-1 is immediately blocked.
    let silenced_req = BridgeMessageRequest::new(
        ch.clone(),
        "agent-1",
        None,
        "status",
        "attempting to speak while silenced",
        TrustLevel::ExternalToolOutput,
    );
    let silenced_err = sync_orch
        .handle_tool_call(McpToolCall::bridge_send_message(&silenced_req).with_actor(
            ActorIdentity::AutonomousAgent {
                agent_id: "agent-1".to_owned(),
            },
        ))
        .expect_err("silenced agent must be blocked on MCP bridge_send_message");
    assert!(matches!(
        silenced_err,
        AgentError::Bridge(BridgeError::ParticipantSilenced(ref id)) if id == "agent-1"
    ));

    // Another agent can still send a direct message TO the silenced agent.
    let to_silenced = BridgeMessageRequest::new(
        ch.clone(),
        "agent-2",
        Some("agent-1".to_owned()),
        "directive",
        "please observe only",
        TrustLevel::ExternalToolOutput,
    );
    sync_orch
        .handle_tool_call(McpToolCall::bridge_send_message(&to_silenced).with_actor(
            ActorIdentity::AutonomousAgent {
                agent_id: "agent-2".to_owned(),
            },
        ))
        .expect("sending to a silenced participant should succeed");

    // LiveInspectionSnapshot reflects silenced_participants.
    let snap: LiveInspectionSnapshot = sync_orch.multi_agent_bridge().inspect_live_stream(0, 10);
    assert_eq!(snap.silenced_participants, vec!["agent-1".to_owned()]);

    // Unsilence agent-1 -> immediate send recovery.
    assert!(
        sync_orch
            .multi_agent_bridge()
            .unsilence_participant("agent-1", ActorIdentity::Human, TrustLevel::UserDirect)
            .expect("unsilence agent-1")
    );
    assert!(!sync_orch.multi_agent_bridge().is_silenced("agent-1"));
    sync_orch
        .handle_tool_call(McpToolCall::bridge_send_message(&silenced_req).with_actor(
            ActorIdentity::AutonomousAgent {
                agent_id: "agent-1".to_owned(),
            },
        ))
        .expect("unsilenced agent-1 should send successfully");

    // Ban agent-1 manually via UserDirect moderation.
    sync_orch
        .multi_agent_bridge()
        .ban_participant(
            "agent-1",
            "policy violation",
            ActorIdentity::Human,
            TrustLevel::UserDirect,
        )
        .expect("ban agent-1");
    assert!(sync_orch.multi_agent_bridge().is_banned("agent-1"));
    assert!(
        sync_orch
            .multi_agent_bridge()
            .is_participant_banned("agent-1")
    );
    assert_eq!(
        sync_orch.multi_agent_bridge().banned_participant_reasons(),
        vec![("agent-1".to_owned(), "policy violation".to_owned())]
    );

    // Banned agent cannot send or re-register.
    let banned_send_err = sync_orch
        .handle_tool_call(McpToolCall::bridge_send_message(&silenced_req).with_actor(
            ActorIdentity::AutonomousAgent {
                agent_id: "agent-1".to_owned(),
            },
        ))
        .expect_err("banned agent must be blocked on MCP bridge_send_message");
    assert!(matches!(
        banned_send_err,
        AgentError::Bridge(BridgeError::ParticipantPermanentlyBanned {
            ref participant_id,
            ..
        }) if participant_id == "agent-1"
    ));

    let banned_rereg_err = sync_orch
        .handle_tool_call(
            McpToolCall::bridge_register_participant(
                &agent("agent-1"),
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "agent-1".to_owned(),
            }),
        )
        .expect_err("banned agent must not re-register");
    assert!(matches!(
        banned_rereg_err,
        AgentError::Bridge(BridgeError::ParticipantPermanentlyBanned {
            ref participant_id,
            ..
        }) if participant_id == "agent-1"
    ));

    // Unban agent-1 -> can re-register and send again.
    assert!(
        sync_orch
            .multi_agent_bridge()
            .unban_participant("agent-1", ActorIdentity::Human, TrustLevel::UserDirect)
            .expect("unban agent-1")
    );
    assert!(!sync_orch.multi_agent_bridge().is_banned("agent-1"));
    sync_orch
        .handle_tool_call(
            McpToolCall::bridge_register_participant(
                &agent("agent-1"),
                TrustLevel::ExternalToolOutput,
            )
            .with_actor(ActorIdentity::AutonomousAgent {
                agent_id: "agent-1".to_owned(),
            }),
        )
        .expect("unbanned agent-1 should re-register");
    sync_orch
        .handle_tool_call(McpToolCall::bridge_send_message(&silenced_req).with_actor(
            ActorIdentity::AutonomousAgent {
                agent_id: "agent-1".to_owned(),
            },
        ))
        .expect("unbanned and re-registered agent-1 should send");

    // --- 2. Asynchronous AsyncSharedStateOrchestrator ---
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    async_orch
        .register_tab(TabId(1), StoragePartitionId("session:tab-1".to_owned()))
        .expect("register tab 1");
    async_orch
        .multi_agent_bridge()
        .register_participant(agent("async-agent"))
        .unwrap();

    async_orch
        .multi_agent_bridge()
        .silence_participant("async-agent", ActorIdentity::Human, TrustLevel::UserDirect)
        .expect("silence async-agent");

    let async_req = BridgeMessageRequest::new(
        ch,
        "async-agent",
        None,
        "hello",
        "async silenced test",
        TrustLevel::ExternalToolOutput,
    );
    let async_silenced_err = poll_ready(async_orch.handle_tool_call(
        McpToolCall::bridge_send_message(&async_req).with_actor(ActorIdentity::AutonomousAgent {
            agent_id: "async-agent".to_owned(),
        }),
    ))
    .expect_err("silenced async-agent must be blocked on async MCP bridge_send_message");
    assert!(matches!(
        async_silenced_err,
        AgentError::Bridge(BridgeError::ParticipantSilenced(ref id)) if id == "async-agent"
    ));

    async_orch
        .multi_agent_bridge()
        .unsilence_participant("async-agent", ActorIdentity::Human, TrustLevel::UserDirect)
        .expect("unsilence async-agent");
    poll_ready(async_orch.handle_tool_call(
        McpToolCall::bridge_send_message(&async_req).with_actor(ActorIdentity::AutonomousAgent {
            agent_id: "async-agent".to_owned(),
        }),
    ))
    .expect("unsilenced async-agent should send successfully");
}
