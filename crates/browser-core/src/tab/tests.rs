use super::*;
use crate::error::CoreError;

#[test]
fn creates_activates_and_closes_tabs() {
    let mut manager = InMemoryTabManager::new("session-1");
    let t1 = manager
        .create_tab("https://rust-lang.org")
        .expect("tab 1 should be created");
    let t2 = manager
        .create_tab("https://docs.rs")
        .expect("tab 2 should be created");

    assert_eq!(manager.active_tab().map(|t| t.id), Some(t2));
    manager.activate_tab(t1).expect("tab 1 should activate");
    assert_eq!(manager.active_tab().map(|t| t.id), Some(t1));

    manager.close_tab(t1).expect("tab 1 should close");
    assert_eq!(manager.active_tab().map(|t| t.id), Some(t2));
    assert_eq!(manager.list_tabs().len(), 1);
}

#[test]
fn creates_child_tabs_and_toggles_expanded_state() {
    let mut manager = InMemoryTabManager::new("session-tree");
    let root = manager
        .create_tab("https://rust-lang.org")
        .expect("root tab should be created");
    let child = manager
        .create_child_tab(root, "https://doc.rust-lang.org")
        .expect("child tab should be created under existing root");

    let root_tab = manager.get_tab(root).expect("root tab exists");
    assert_eq!(root_tab.parent_id, None);
    assert!(root_tab.expanded);

    let child_tab = manager.get_tab(child).expect("child tab exists");
    assert_eq!(child_tab.parent_id, Some(root));
    assert!(child_tab.expanded);
    assert!(child_tab.active);

    manager
        .set_tab_expanded(root, false)
        .expect("root tab should collapse");
    assert!(!manager.get_tab(root).expect("root tab exists").expanded);

    manager
        .set_tab_expanded(root, true)
        .expect("root tab should expand");
    assert!(manager.get_tab(root).expect("root tab exists").expanded);
}

#[test]
fn returns_tab_not_found_for_missing_parent_or_target() {
    let mut manager = InMemoryTabManager::new("session-errors");
    let missing = TabId(999);

    assert_eq!(
        manager.create_child_tab(missing, "https://example.org"),
        Err(CoreError::TabNotFound(missing))
    );
    assert_eq!(
        manager.set_tab_expanded(missing, false),
        Err(CoreError::TabNotFound(missing))
    );
}

#[test]
fn closing_parent_tab_reparents_direct_children_without_orphans() {
    let mut manager = InMemoryTabManager::new("session-reparent");
    let root = manager
        .create_tab("https://root.example")
        .expect("root tab should be created");
    let middle = manager
        .create_child_tab(root, "https://middle.example")
        .expect("middle child created");
    let leaf_a = manager
        .create_child_tab(middle, "https://leaf-a.example")
        .expect("leaf a created");
    let leaf_b = manager
        .create_child_tab(middle, "https://leaf-b.example")
        .expect("leaf b created");

    // Closing intermediate parent promotes its direct children to grandparent (root).
    manager.close_tab(middle).expect("middle tab should close");
    assert_eq!(
        manager.get_tab(leaf_a).expect("leaf a exists").parent_id,
        Some(root)
    );
    assert_eq!(
        manager.get_tab(leaf_b).expect("leaf b exists").parent_id,
        Some(root)
    );

    // Closing root promotes its direct children to top-level roots (None).
    manager.close_tab(root).expect("root tab should close");
    assert_eq!(
        manager.get_tab(leaf_a).expect("leaf a exists").parent_id,
        None
    );
    assert_eq!(
        manager.get_tab(leaf_b).expect("leaf b exists").parent_id,
        None
    );
}

#[test]
fn tab_summary_serde_defaults_preserve_backwards_compatibility() {
    let legacy_toml = r#"
        id = 7
        url = "https://rust-lang.org"
        title = "Rust"
        state = "ready"
        active = true
    "#;
    let summary: TabSummary =
        toml::from_str(legacy_toml).expect("legacy TabSummary TOML should deserialize");
    assert_eq!(summary.id, TabId(7));
    assert_eq!(summary.parent_id, None);
    assert!(summary.expanded);
    assert_eq!(
        summary.storage_partition,
        StoragePartitionId("default".to_owned())
    );
}

#[test]
fn creates_distinct_storage_partition_per_tab() {
    let mut manager = InMemoryTabManager::new("session-iso");
    let t1 = manager
        .create_tab("https://bank.example")
        .expect("tab 1 should be created");
    let t2 = manager
        .create_tab("https://untrusted.example")
        .expect("tab 2 should be created");
    let child = manager
        .create_child_tab(t1, "https://bank.example/accounts")
        .expect("child tab should be created");

    let p1 = &manager.get_tab(t1).expect("tab 1").storage_partition;
    let p2 = &manager.get_tab(t2).expect("tab 2").storage_partition;
    let p3 = &manager.get_tab(child).expect("child tab").storage_partition;

    assert_ne!(p1, p2);
    assert_ne!(p1, p3);
    assert_ne!(p2, p3);
    assert_eq!(p1.0, "session-iso:tab-1");
    assert_eq!(p2.0, "session-iso:tab-2");
    assert_eq!(p3.0, "session-iso:tab-3");
}

#[test]
fn tab_manager_rejects_ssrf_and_dangerous_schemes_without_mutating_state() {
    let mut manager = InMemoryTabManager::new("session-ssrf");
    let tab_id = manager
        .create_tab("about:blank")
        .expect("about:blank should be allowed");

    let forbidden_urls = [
        "http://169.254.169.254/ssrf-marker",
        "http://127.0.0.1:1/ssrf-marker",
        "http://[::1]/ssrf-marker",
        "http://[::ffff:127.0.0.1]/ssrf-marker",
        "http://10.0.0.1/ssrf-marker",
        "http://192.168.1.1/ssrf-marker",
        "http://localhost/admin",
        "file:///tmp/ssrf-marker",
        "javascript:void(0)",
        "data:text/html,test",
    ];

    for bad_url in forbidden_urls {
        assert!(
            matches!(
                manager.create_tab(bad_url),
                Err(CoreError::NavigationBlocked(_))
            ),
            "create_tab must reject '{bad_url}'"
        );
        assert!(
            matches!(
                manager.create_child_tab(tab_id, bad_url),
                Err(CoreError::NavigationBlocked(_))
            ),
            "create_child_tab must reject '{bad_url}'"
        );
        assert!(
            matches!(
                manager.update_tab_url(tab_id, bad_url),
                Err(CoreError::NavigationBlocked(_))
            ),
            "update_tab_url must reject '{bad_url}'"
        );
    }

    // State must remain completely unchanged
    assert_eq!(manager.list_tabs().len(), 1);
    assert_eq!(
        manager.get_tab(tab_id).expect("tab exists").url,
        "about:blank"
    );
}

#[test]
fn clear_session_only_preserves_open_tabs_and_rotates_session_and_partitions() {
    let mut manager = InMemoryTabManager::new("session-privacy");
    let t1 = manager
        .create_tab("https://private-bank.example/account")
        .expect("tab 1 should be created");
    let t2 = manager
        .create_child_tab(t1, "https://private-bank.example/transfers")
        .expect("tab 2 should be created");

    let old_session = manager.session_id().clone();
    let old_p1 = manager
        .get_tab(t1)
        .expect("tab 1")
        .storage_partition
        .clone();
    let old_p2 = manager
        .get_tab(t2)
        .expect("tab 2")
        .storage_partition
        .clone();

    let receipt = manager.clear_session_data(ClearBrowsingDataScope::session_only());
    assert_eq!(receipt.tabs_closed, 0);
    assert_eq!(receipt.partitions_reset, 2);
    assert!(receipt.session_rotated);
    assert_ne!(receipt.new_session_id.as_ref(), Some(&old_session));
    assert_eq!(receipt.new_session_id.as_ref(), Some(manager.session_id()));

    // Open tabs and parent hierarchy are preserved while partitions are rotated.
    assert_eq!(manager.list_tabs().len(), 2);
    assert_eq!(manager.get_tab(t2).expect("tab 2").parent_id, Some(t1));
    assert_ne!(
        manager.get_tab(t1).expect("tab 1").storage_partition,
        old_p1
    );
    assert_ne!(
        manager.get_tab(t2).expect("tab 2").storage_partition,
        old_p2
    );

    // Debug representation must never leak visited URLs or titles.
    let dbg = format!("{receipt:?}");
    assert!(!dbg.contains("private-bank.example"));
    assert!(!dbg.contains("transfers"));
}

#[test]
fn clear_all_closes_tabs_and_rotates_session() {
    let mut manager = InMemoryTabManager::new("session-wipe");
    manager
        .create_tab("https://example.org")
        .expect("tab 1 should be created");
    manager
        .create_tab("https://rust-lang.org")
        .expect("tab 2 should be created");

    let receipt = manager.clear_session_data(ClearBrowsingDataScope::all());
    assert_eq!(receipt.tabs_closed, 2);
    assert_eq!(receipt.partitions_reset, 2);
    assert!(receipt.session_rotated);
    assert_eq!(
        receipt.new_session_id,
        Some(SessionId("session-wipe-r1".to_owned()))
    );
    assert!(manager.list_tabs().is_empty());
    assert!(manager.active_tab().is_none());
}

#[test]
fn clear_history_only_preserves_tabs_and_session_id() {
    let mut manager = InMemoryTabManager::new("session-history");
    let t1 = manager
        .create_tab("https://example.org")
        .expect("tab should be created");
    let original_session = manager.session_id().clone();
    let original_partition = manager
        .get_tab(t1)
        .expect("tab exists")
        .storage_partition
        .clone();

    let scope = ClearBrowsingDataScope {
        history: true,
        ..ClearBrowsingDataScope::default()
    };
    let receipt = manager.clear_session_data(scope);
    assert_eq!(receipt.tabs_closed, 0);
    assert_eq!(receipt.partitions_reset, 0);
    assert!(!receipt.session_rotated);
    assert_eq!(receipt.new_session_id, None);
    assert_eq!(manager.session_id(), &original_session);
    assert_eq!(
        manager.get_tab(t1).expect("tab exists").storage_partition,
        original_partition
    );
}

#[test]
fn rotate_session_generates_distinct_ids() {
    let mut manager = InMemoryTabManager::new("sess");
    let r1 = manager.rotate_session();
    let r2 = manager.rotate_session();
    assert_eq!(r1, SessionId("sess-r1".to_owned()));
    assert_eq!(r2, SessionId("sess-r2".to_owned()));
    assert_ne!(r1, r2);
}

#[test]
fn navigate_tab_back_forward_and_branching_clears_forward_stack() {
    let mut manager = InMemoryTabManager::new("session-nav");
    let tab = manager
        .create_tab("https://example.org/a")
        .expect("tab created");

    assert!(!manager.can_go_back(tab));
    assert!(!manager.can_go_forward(tab));
    assert_eq!(manager.go_back(tab).expect("go_back at start"), None);
    assert_eq!(manager.go_forward(tab).expect("go_forward at end"), None);

    manager
        .navigate_tab(tab, "https://example.org/b")
        .expect("navigate to b");
    manager
        .navigate_tab(tab, "https://example.org/c")
        .expect("navigate to c");

    assert!(manager.can_go_back(tab));
    assert!(!manager.can_go_forward(tab));
    assert_eq!(
        manager.get_tab(tab).expect("tab exists").url,
        "https://example.org/c"
    );

    assert_eq!(
        manager.go_back(tab).expect("go_back to b"),
        Some("https://example.org/b".to_owned())
    );
    assert!(manager.can_go_back(tab));
    assert!(manager.can_go_forward(tab));
    assert_eq!(
        manager.get_tab(tab).expect("tab exists").url,
        "https://example.org/b"
    );

    assert_eq!(
        manager.go_back(tab).expect("go_back to a"),
        Some("https://example.org/a".to_owned())
    );
    assert!(!manager.can_go_back(tab));
    assert!(manager.can_go_forward(tab));

    assert_eq!(
        manager.go_forward(tab).expect("go_forward to b"),
        Some("https://example.org/b".to_owned())
    );

    // Branching from 'b' to 'd' must discard 'c' from the forward stack.
    manager
        .navigate_tab(tab, "https://example.org/d")
        .expect("branch to d");
    assert!(manager.can_go_back(tab));
    assert!(!manager.can_go_forward(tab));

    let snap = manager
        .tab_history_snapshot(tab)
        .expect("history snapshot exists");
    let urls: Vec<&str> = snap.entries.iter().map(|e| e.url.as_str()).collect();
    assert_eq!(
        urls,
        vec![
            "https://example.org/a",
            "https://example.org/b",
            "https://example.org/d",
        ]
    );
    assert_eq!(snap.current_index, 2);
    assert!(snap.can_go_back);
    assert!(!snap.can_go_forward);
}

#[test]
fn navigate_tab_enforces_bounded_history_cap_eviction() {
    let mut manager = InMemoryTabManager::new("session-cap").with_max_history_per_tab(3);
    assert_eq!(manager.max_history_per_tab(), 3);

    let tab = manager
        .create_tab("https://example.org/1")
        .expect("tab created");
    manager
        .navigate_tab(tab, "https://example.org/2")
        .expect("nav 2");
    manager
        .navigate_tab(tab, "https://example.org/3")
        .expect("nav 3");
    manager
        .navigate_tab(tab, "https://example.org/4")
        .expect("nav 4");

    let snap = manager.tab_history_snapshot(tab).expect("snapshot");
    let urls: Vec<&str> = snap.entries.iter().map(|e| e.url.as_str()).collect();
    assert_eq!(
        urls,
        vec![
            "https://example.org/2",
            "https://example.org/3",
            "https://example.org/4",
        ]
    );
    assert_eq!(snap.current_index, 2);
    assert!(snap.can_go_back);
    assert!(!snap.can_go_forward);
}

#[test]
fn navigate_tab_rejects_ssrf_and_invalid_urls_without_mutating_history() {
    let mut manager = InMemoryTabManager::new("session-nav-ssrf");
    let tab = manager
        .create_tab("https://example.org/start")
        .expect("tab created");
    manager
        .navigate_tab(tab, "https://example.org/next")
        .expect("nav next");
    manager.go_back(tab).expect("back to start");
    assert!(manager.can_go_forward(tab));

    for bad_url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/admin",
        "http://[::1]/secret",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "",
    ] {
        assert!(
            matches!(
                manager.navigate_tab(tab, bad_url),
                Err(CoreError::NavigationBlocked(_))
            ),
            "navigate_tab must reject '{bad_url}'"
        );
    }

    // Neither the active URL nor the forward history entry should have been mutated.
    assert_eq!(
        manager.get_tab(tab).expect("tab exists").url,
        "https://example.org/start"
    );
    assert!(manager.can_go_forward(tab));
    assert_eq!(
        manager.go_forward(tab).expect("forward preserved"),
        Some("https://example.org/next".to_owned())
    );
}

#[test]
fn loading_state_helpers_and_missing_tab_errors() {
    let mut manager = InMemoryTabManager::new("session-load");
    let missing = TabId(404);

    assert!(!manager.can_go_back(missing));
    assert!(!manager.can_go_forward(missing));
    assert!(!manager.is_tab_loading(missing));
    assert!(manager.tab_history_snapshot(missing).is_none());
    assert_eq!(
        manager.go_back(missing),
        Err(CoreError::TabNotFound(missing))
    );
    assert_eq!(
        manager.go_forward(missing),
        Err(CoreError::TabNotFound(missing))
    );
    assert_eq!(
        manager.set_tab_loading(missing, true),
        Err(CoreError::TabNotFound(missing))
    );

    let tab = manager
        .create_tab("https://example.org")
        .expect("tab created");
    assert!(!manager.is_tab_loading(tab));

    manager.set_tab_loading(tab, true).expect("set loading");
    assert!(manager.is_tab_loading(tab));
    assert_eq!(manager.get_tab(tab).expect("tab").state, TabState::Loading);

    manager.set_tab_loading(tab, false).expect("clear loading");
    assert!(!manager.is_tab_loading(tab));
    assert_eq!(manager.get_tab(tab).expect("tab").state, TabState::Ready);

    // Clearing loading must not overwrite WaitingForHuman.
    manager
        .set_tab_state(tab, TabState::WaitingForHuman)
        .expect("waiting for human");
    manager.set_tab_loading(tab, false).expect("no-op");
    assert_eq!(
        manager.get_tab(tab).expect("tab").state,
        TabState::WaitingForHuman
    );
}

#[test]
fn clear_history_scope_erases_per_tab_back_forward_stack() {
    let mut manager = InMemoryTabManager::new("session-erase-hist");
    let tab = manager
        .create_tab("https://example.org/1")
        .expect("tab created");
    manager
        .navigate_tab(tab, "https://example.org/2")
        .expect("nav 2");
    assert!(manager.can_go_back(tab));

    let scope = ClearBrowsingDataScope {
        history: true,
        ..ClearBrowsingDataScope::default()
    };
    manager.clear_session_data(scope);

    assert!(!manager.can_go_back(tab));
    assert!(!manager.can_go_forward(tab));
    let snap = manager.tab_history_snapshot(tab).expect("snapshot");
    assert_eq!(snap.entries.len(), 1);
    assert_eq!(snap.entries[0].url, "https://example.org/2");
}
