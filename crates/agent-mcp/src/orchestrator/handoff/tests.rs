use std::collections::BTreeMap;

use browser_core::{
    ActionActorSegment, ActionLogFilter, ActionOutcome, AuditEventKind, AuditOutcome, ControlMode,
    CoreError, InMemoryAuditSink, TabId,
};
use web_engine::{
    DomDocument, EngineError, FetchedPageMetadata, FetchedSubresourceBundle, HttpResponseMetadata,
    PreparedDocument, PureRustWebEngine, WebEngineBackend,
};

use crate::SharedStateOrchestrator;
use crate::protocol::AgentError;

fn sample_prepared_document(final_url: &str, html: &str) -> PreparedDocument {
    PreparedDocument {
        dom: DomDocument::parse_html_uncomputed(html),
        page_metadata: FetchedPageMetadata {
            response: HttpResponseMetadata {
                final_url: final_url.to_owned(),
                status_code: 200,
                content_type: Some("text/html; charset=utf-8".to_owned()),
                content_language: None,
                x_robots_tag: None,
                tdm_reservation: None,
                tdm_policy: None,
                headers: BTreeMap::new(),
                raw_headers: Vec::new(),
            },
            robots_txt: None,
        },
        subresources: FetchedSubresourceBundle::default(),
    }
}

#[test]
fn commit_human_fetched_page_updates_governance_action_log_and_audit_on_success() {
    let mut orch = SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::HumanGui)
        .with_audit_sink(InMemoryAuditSink::new());
    let tab_id = TabId(1);
    let prepared = sample_prepared_document(
        "https://example.org/final",
        "<html><head><title>Final</title></head><body><h1>Committed Heading</h1></body></html>",
    );

    let final_url = orch
        .commit_human_fetched_page(Some(tab_id), "https://example.org/start", prepared)
        .expect("commit_human_fetched_page should succeed");
    assert_eq!(final_url, "https://example.org/final");
    assert_eq!(orch.engine().current_url(), "https://example.org/final");

    // Governance snapshot updated for tab 1.
    let tab_snap = orch
        .tab_targets_snapshot()
        .into_iter()
        .find(|t| t.tab_id == tab_id)
        .expect("tab 1 present in orchestrator");
    assert_eq!(tab_snap.url, "https://example.org/final");
    let tab_state = orch.tabs.get(&tab_id).expect("tab 1 state");
    assert_eq!(tab_state.gov.origin_str(), "https://example.org");
    assert!(!tab_state.gov.graph_or_default().nodes.is_empty());

    // Human Action Log recorded.
    let actions = orch.action_log_store().query(&ActionLogFilter::default());
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].segment, ActionActorSegment::Human);
    assert_eq!(actions[0].action_kind, "navigate_human");
    assert_eq!(actions[0].tab_id, Some(tab_id.0));
    assert_eq!(
        actions[0].target.as_deref(),
        Some("https://example.org/final")
    );
    assert_eq!(actions[0].outcome, ActionOutcome::Succeeded);

    // AuditEventKind::Navigation recorded with AuditOutcome::Allowed.
    let audit_events = orch.audit_sink().snapshot();
    assert_eq!(audit_events.len(), 1);
    assert_eq!(audit_events[0].event, AuditEventKind::Navigation);
    assert_eq!(audit_events[0].tab_id, Some(tab_id));
    assert_eq!(audit_events[0].outcome, AuditOutcome::Allowed);
}

#[test]
fn commit_human_fetched_page_logs_failures_for_missing_tab_policy_block_and_engine_error() {
    let mut orch = SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::HumanGui)
        .with_audit_sink(InMemoryAuditSink::new());

    // 1. Missing tab ID.
    let missing_err = orch
        .commit_human_fetched_page(
            Some(TabId(99)),
            "https://example.org/missing",
            sample_prepared_document(
                "https://example.org/missing",
                "<html><body>Missing</body></html>",
            ),
        )
        .expect_err("unregistered tab must fail");
    assert!(matches!(
        missing_err,
        AgentError::Core(CoreError::TabNotFound(TabId(99)))
    ));

    // 2. Policy-blocked requested URL.
    let blocked_err = orch
        .commit_human_fetched_page(
            Some(TabId(1)),
            "javascript:alert(1)",
            sample_prepared_document("javascript:alert(1)", "<html><body>Blocked</body></html>"),
        )
        .expect_err("disallowed scheme must be blocked");
    assert!(matches!(blocked_err, AgentError::NavigationBlocked(_)));

    // 3. Commit-time engine error (HTTPS -> HTTP downgrade redirect).
    let downgrade_err = orch
        .commit_human_fetched_page(
            Some(TabId(1)),
            "https://example.org/secure",
            sample_prepared_document(
                "http://example.org/insecure",
                "<html><body>Downgrade</body></html>",
            ),
        )
        .expect_err("HTTPS->HTTP downgrade redirect must fail at commit");
    assert!(matches!(downgrade_err, AgentError::Engine(_)));

    let actions = orch.action_log_store().query(&ActionLogFilter::default());
    assert_eq!(actions.len(), 3);
    assert!(
        actions
            .iter()
            .all(|e| e.segment == ActionActorSegment::Human && e.action_kind == "navigate_human")
    );
    assert_eq!(actions[0].outcome, ActionOutcome::Failed);
    assert_eq!(actions[1].outcome, ActionOutcome::DeniedByPolicy);
    assert_eq!(actions[2].outcome, ActionOutcome::Failed);

    let audit_events = orch.audit_sink().snapshot();
    assert_eq!(audit_events.len(), 3);
    assert!(
        audit_events
            .iter()
            .all(|e| e.event == AuditEventKind::Navigation)
    );
    assert!(matches!(
        audit_events[0].outcome,
        AuditOutcome::Error { .. }
    ));
    assert!(matches!(
        audit_events[1].outcome,
        AuditOutcome::Denied { .. }
    ));
    assert!(matches!(
        audit_events[2].outcome,
        AuditOutcome::Error { .. }
    ));
}

#[test]
fn record_human_navigation_failure_logs_action_and_audit_entries() {
    let mut orch = SharedStateOrchestrator::new(PureRustWebEngine::new(), ControlMode::HumanGui)
        .with_audit_sink(InMemoryAuditSink::new());
    let engine_err = EngineError::NavigationFailed {
        url: "https://offline.example/page".to_owned(),
        reason: "DNS resolution failed: NXDOMAIN".to_owned(),
    };

    orch.record_human_navigation_failure(
        Some(TabId(1)),
        "https://offline.example/page",
        &engine_err,
    );

    let actions = orch.action_log_store().query(&ActionLogFilter::default());
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].segment, ActionActorSegment::Human);
    assert_eq!(actions[0].action_kind, "navigate_human");
    assert_eq!(actions[0].tab_id, Some(1));
    assert_eq!(
        actions[0].target.as_deref(),
        Some("https://offline.example/page")
    );
    assert_eq!(actions[0].outcome, ActionOutcome::Failed);

    let audit_events = orch.audit_sink().snapshot();
    assert_eq!(audit_events.len(), 1);
    assert_eq!(audit_events[0].event, AuditEventKind::Navigation);
    assert_eq!(audit_events[0].tab_id, Some(TabId(1)));
    assert!(matches!(
        audit_events[0].outcome,
        AuditOutcome::Error { ref message } if message.contains("DNS resolution failed")
    ));
}
