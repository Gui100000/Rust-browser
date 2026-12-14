//! Integration and invariant tests for per-tab dual/secondary browser context isolation.

use browser_core::{
    CoreError, SelectiveCopyItem, StoragePartitionId, TabContextMode, TabContextRegistry, TabId,
    TrustLevel,
};

#[test]
fn default_tab_context_is_dual_isolated_with_unique_partitions() {
    let registry = TabContextRegistry::new();
    let tab1 = TabId(1);
    let tab2 = TabId(2);

    let ctx1 = registry.ensure_tab_context(tab1).expect("tab1 created");
    let ctx2 = registry.ensure_tab_context(tab2).expect("tab2 created");

    assert_eq!(TabContextMode::default(), TabContextMode::DualIsolated);
    assert_eq!(ctx1.mode(), TabContextMode::DualIsolated);
    assert!(ctx1.is_dual_isolated());
    assert!(ctx1.unified_risk_ack().is_none());
    assert!(ctx1.is_terminal_sandbox_required());
    assert!(ctx1.is_hitl_terminal_promotion_required());

    // Partition IDs are isolated per tab.
    assert_eq!(
        ctx1.agent_profile().oauth_cookie_partition_id,
        "agent-oauth-tab-1"
    );
    assert_eq!(
        ctx1.agent_profile().storage_partition_id,
        StoragePartitionId("agent-storage-tab-1".to_owned())
    );
    assert_eq!(ctx1.agent_profile().vault_partition_id, "agent-vault-tab-1");
    assert_ne!(
        ctx1.agent_profile().oauth_cookie_partition_id,
        ctx2.agent_profile().oauth_cookie_partition_id
    );
    assert_ne!(
        ctx1.agent_profile().storage_partition_id,
        ctx2.agent_profile().storage_partition_id
    );
    assert_ne!(
        ctx1.agent_profile().vault_partition_id,
        ctx2.agent_profile().vault_partition_id
    );
}

#[test]
fn human_can_view_and_edit_agent_settings_while_untrusted_is_rejected() {
    let registry = TabContextRegistry::new();
    let tab = TabId(7);
    registry.ensure_tab_context(tab).expect("tab created");

    // Untrusted and external actors cannot edit or view settings.
    assert!(matches!(
        registry.set_agent_setting(tab, TrustLevel::UntrustedWebContent, "theme", "dark"),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        registry.set_agent_setting(tab, TrustLevel::ExternalToolOutput, "theme", "dark"),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        registry.view_agent_settings(tab, TrustLevel::UntrustedWebContent),
        Err(CoreError::TaintBlocked(_))
    ));

    // Human (UserDirect) can set, inspect, update, and remove agent settings.
    registry
        .set_agent_setting(tab, TrustLevel::UserDirect, "locale", "fr-FR")
        .expect("human set succeeds");
    registry
        .set_agent_setting(tab, TrustLevel::UserDirect, "max_steps", "12")
        .expect("human set succeeds");

    let settings = registry
        .view_agent_settings(tab, TrustLevel::UserDirect)
        .expect("human view succeeds");
    assert_eq!(settings.get("locale").map(String::as_str), Some("fr-FR"));
    assert_eq!(settings.get("max_steps").map(String::as_str), Some("12"));

    let removed = registry
        .remove_agent_setting(tab, TrustLevel::UserDirect, "max_steps")
        .expect("human remove succeeds");
    assert_eq!(removed.as_deref(), Some("12"));
    assert_eq!(
        registry
            .view_agent_settings(tab, TrustLevel::UserDirect)
            .expect("view ok")
            .len(),
        1
    );
}

#[test]
fn selective_copy_human_to_agent_records_redacted_audit_and_rejects_untrusted() {
    let registry = TabContextRegistry::new();
    let tab = TabId(9);
    registry.ensure_tab_context(tab).expect("tab created");

    // Fail-closed rejection of UntrustedWebContent, ExternalToolOutput, and TrustedSystem.
    for untrusted in [
        TrustLevel::UntrustedWebContent,
        TrustLevel::ExternalToolOutput,
        TrustLevel::TrustedSystem,
    ] {
        let err = registry
            .selective_copy_from_human(
                tab,
                untrusted,
                SelectiveCopyItem::Setting {
                    key: "api_hint".to_owned(),
                    value: "enabled".to_owned(),
                },
            )
            .expect_err("non-UserDirect selective copy must fail closed");
        assert!(matches!(err, CoreError::TaintBlocked(_)));
    }

    // Copy all four SelectiveCopyItem variants as UserDirect.
    let r1 = registry
        .selective_copy_from_human(
            tab,
            TrustLevel::UserDirect,
            SelectiveCopyItem::Setting {
                key: "auth_header".to_owned(),
                value: "Bearer super-secret-token-12345".to_owned(),
            },
        )
        .expect("setting copy succeeds");
    assert_eq!(r1.item_kind, "setting");
    assert!(!r1.redacted_summary.contains("super-secret-token-12345"));

    let r2 = registry
        .selective_copy_from_human(
            tab,
            TrustLevel::UserDirect,
            SelectiveCopyItem::CookiePartitionEntry {
                domain: "app.example.com".to_owned(),
                name: "theme_pref".to_owned(),
                partition_id: "human-tab-9".to_owned(),
            },
        )
        .expect("cookie copy succeeds");
    assert_eq!(r2.item_kind, "cookie_partition_entry");

    let r3 = registry
        .selective_copy_from_human(
            tab,
            TrustLevel::UserDirect,
            SelectiveCopyItem::OAuthHandleRef {
                provider_id: "github".to_owned(),
                handle_id: "oauth-handle-secret-999".to_owned(),
                scopes: vec!["read:user".to_owned()],
            },
        )
        .expect("oauth copy succeeds");
    assert_eq!(r3.item_kind, "oauth_handle_ref");
    assert!(!r3.redacted_summary.contains("oauth-handle-secret-999"));

    let r4 = registry
        .selective_copy_from_human(
            tab,
            TrustLevel::UserDirect,
            SelectiveCopyItem::StorageEntry {
                origin: "https://app.example.com".to_owned(),
                key: "draft_note".to_owned(),
                value: "private-storage-payload".to_owned(),
            },
        )
        .expect("storage copy succeeds");
    assert_eq!(r4.item_kind, "storage_entry");
    assert!(!r4.redacted_summary.contains("private-storage-payload"));

    let ctx = registry
        .get_tab_context(tab)
        .expect("get ok")
        .expect("tab exists");
    assert_eq!(ctx.copy_audit_log().len(), 4);
    assert_eq!(ctx.agent_profile().copied_cookies.len(), 1);
    assert_eq!(ctx.agent_profile().copied_oauth_handles.len(), 1);
    assert_eq!(ctx.agent_profile().copied_storage_entries.len(), 1);
}

#[test]
fn unified_shared_opt_in_requires_user_direct_and_risk_ack_while_enforcing_terminal_invariants() {
    let registry = TabContextRegistry::new();
    let tab = TabId(42);
    registry.ensure_tab_context(tab).expect("tab created");

    // Non-UserDirect callers cannot opt into UnifiedShared.
    for trust in [
        TrustLevel::UntrustedWebContent,
        TrustLevel::ExternalToolOutput,
        TrustLevel::TrustedSystem,
    ] {
        assert!(matches!(
            registry.opt_in_unified_shared(tab, trust, "Accept risk"),
            Err(CoreError::TaintBlocked(_))
        ));
    }

    // Empty risk acknowledgment is rejected.
    assert!(matches!(
        registry.opt_in_unified_shared(tab, TrustLevel::UserDirect, "   "),
        Err(CoreError::ConfigError(_))
    ));

    // Terminal sandbox and HITL promotion gate cannot be disabled in DualIsolated mode.
    assert!(registry.is_terminal_sandbox_required(tab));
    assert!(registry.is_hitl_terminal_promotion_required(tab));
    assert!(matches!(
        registry.disable_terminal_sandbox(tab, TrustLevel::UserDirect),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        registry.disable_hitl_terminal_gate(tab, TrustLevel::UserDirect),
        Err(CoreError::TaintBlocked(_))
    ));

    // Human explicitly opts into UnifiedShared with risk acknowledgment.
    let ack = registry
        .opt_in_unified_shared(
            tab,
            TrustLevel::UserDirect,
            "I understand the risk of sharing this tab's context with the agent.",
        )
        .expect("opt-in succeeds");
    assert_eq!(ack.acknowledged_by, TrustLevel::UserDirect);
    assert_eq!(
        registry.tab_mode(tab).expect("mode ok"),
        TabContextMode::UnifiedShared
    );

    // Even in UnifiedShared mode, terminal sandboxing and HITL promotion gate remain
    // unconditionally enforced and cannot be disabled.
    let mut ctx = registry
        .get_tab_context(tab)
        .expect("get ok")
        .expect("tab exists");
    assert_eq!(ctx.mode(), TabContextMode::UnifiedShared);
    assert!(ctx.unified_risk_ack().is_some());
    assert!(ctx.is_terminal_sandbox_required());
    assert!(ctx.is_hitl_terminal_promotion_required());
    assert!(registry.is_terminal_sandbox_required(tab));
    assert!(registry.is_hitl_terminal_promotion_required(tab));

    for trust in [
        TrustLevel::UserDirect,
        TrustLevel::TrustedSystem,
        TrustLevel::ExternalToolOutput,
        TrustLevel::UntrustedWebContent,
    ] {
        assert!(matches!(
            ctx.disable_terminal_sandbox(trust),
            Err(CoreError::TaintBlocked(_))
        ));
        assert!(matches!(
            ctx.disable_hitl_terminal_gate(trust),
            Err(CoreError::TaintBlocked(_))
        ));
        assert!(matches!(
            registry.disable_terminal_sandbox(tab, trust),
            Err(CoreError::TaintBlocked(_))
        ));
        assert!(matches!(
            registry.disable_hitl_terminal_gate(tab, trust),
            Err(CoreError::TaintBlocked(_))
        ));
    }

    // Restoring DualIsolated clears the risk ack and preserves invariants.
    registry
        .restore_dual_isolated(tab, TrustLevel::UserDirect)
        .expect("restore succeeds");
    let restored = registry
        .get_tab_context(tab)
        .expect("get ok")
        .expect("tab exists");
    assert_eq!(restored.mode(), TabContextMode::DualIsolated);
    assert!(restored.unified_risk_ack().is_none());
    assert!(restored.is_terminal_sandbox_required());
    assert!(restored.is_hitl_terminal_promotion_required());
}
