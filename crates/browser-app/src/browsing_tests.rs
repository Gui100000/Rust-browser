use std::sync::{Arc, Mutex};

#[cfg(feature = "desktop-profiles")]
use browser_core::TrustLevel;
use browser_core::{
    AuditEventKind, AuditOutcome, BrowserConfig, ClearBrowsingDataScope, CoreError, DownloadState,
    HookDecision, LifecycleEvent, LifecycleHook, MODERN_WEB_GUIDANCE_AGENT_NAME,
    MODERN_WEB_GUIDANCE_HUMAN_NAME, MODERN_WEB_GUIDANCE_LLM_NAME, SkillRegistry, TabManager,
    TabState, ViewportSize,
};
use browser_ui::browsing::{BrowserControlCommand, BrowserDrawerKind, DownloadStatus};
use browser_ui::{ChromeFocusTarget, InputEvent, PointerButton};

use crate::{AppHostTarget, BrowserApp};

type DownloadEventLog = Arc<Mutex<Vec<(String, Option<String>)>>>;

struct RecordingDownloadHook {
    events: DownloadEventLog,
}

impl LifecycleHook for RecordingDownloadHook {
    fn name(&self) -> &'static str {
        "recording-download-hook"
    }

    fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
        if let LifecycleEvent::OnDownload { url, filename, .. } = event {
            self.events
                .lock()
                .expect("hook mutex")
                .push((url.clone(), filename.clone()));
        }
        HookDecision::Continue
    }
}

fn desktop_app() -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    )
}

#[test]
fn omnibox_submission_validates_navigates_records_history_and_syncs_ui() {
    let mut app = desktop_app();
    assert!(!app.ui().navigation_state().can_go_back);
    assert!(!app.ui().navigation_state().can_go_forward);

    // Submit a valid HTTPS URL with a sensitive query parameter through the omnibox UI flow.
    app.ui_mut()
        .set_url_bar_draft("https://www.rust-lang.org/learn?access_token=top_secret_99&page=2");
    app.ui_mut().set_focus(ChromeFocusTarget::UrlBar);
    let _ = app.handle_input_command(InputEvent::ActivateFocused);

    assert_eq!(
        app.tabs().active_tab().map(|t| t.url.as_str()),
        Some("https://www.rust-lang.org/learn?access_token=top_secret_99&page=2")
    );
    assert!(app.ui().url_bar().is_secure);
    assert!(app.ui().navigation_state().can_go_back);
    assert!(!app.ui().navigation_state().can_go_forward);

    // History store and synced History drawer must redact sensitive query params.
    let history = app.browsing_history_store().list();
    assert_eq!(history.len(), 1);
    assert!(!history[0].url.contains("top_secret_99"));
    assert!(history[0].url.contains("access_token=[REDACTED]"));
    assert!(history[0].url.contains("page=2"));
    assert_eq!(app.ui().history().entries.len(), 1);
    assert!(!app.ui().history().entries[0].url.contains("top_secret_99"));

    // Policy-blocked SSRF, control-char, and javascript: URLs must be rejected and leave active tab unchanged.
    for blocked in [
        "javascript:alert(1)",
        "javascript: alert(1)",
        "data:text/html,<h1>x</h1>",
        "http://127.0.0.1/admin",
        "127.0.0.1/admin",
        "localhost",
        "localhost:8080",
        "[::1]",
        "   ",
        "https://example.org/bad\r\nheader",
    ] {
        assert!(
            matches!(
                app.submit_omnibox_url(blocked),
                Err(CoreError::NavigationBlocked(_))
            ),
            "expected '{blocked}' to be blocked by NavigationPolicy"
        );
    }
    assert_eq!(
        app.tabs().active_tab().map(|t| t.url.as_str()),
        Some("https://www.rust-lang.org/learn?access_token=top_secret_99&page=2")
    );
    assert_eq!(
        app.ui().url_bar().value,
        "https://www.rust-lang.org/learn?access_token=top_secret_99&page=2"
    );

    // Bare domains and host/path/port inputs normalize to https:// while explicit schemes stay intact.
    assert_eq!(
        app.submit_omnibox_url("google.com").expect("bare domain"),
        "https://google.com"
    );
    assert_eq!(
        app.submit_omnibox_url("example.com/docs?q=1")
            .expect("bare domain with path"),
        "https://example.com/docs?q=1"
    );
    assert_eq!(
        app.submit_omnibox_url("example.com:8443/api")
            .expect("bare domain with port"),
        "https://example.com:8443/api"
    );
    assert_eq!(
        app.submit_omnibox_url("http://example.org/plain")
            .expect("explicit http scheme preserved"),
        "http://example.org/plain"
    );
    assert_eq!(
        app.submit_omnibox_url("about:blank")
            .expect("about:blank preserved"),
        "about:blank"
    );

    // Single-word and multi-word non-URL queries resolve to percent-encoded Google Search URLs.
    assert_eq!(
        app.submit_omnibox_url("google")
            .expect("single-word search query"),
        "https://www.google.com/search?q=google"
    );
    assert_eq!(
        app.submit_omnibox_url("wikipedia")
            .expect("single-word wikipedia query"),
        "https://www.google.com/search?q=wikipedia"
    );
    assert_eq!(
        app.submit_omnibox_url("rust browser layout engine")
            .expect("multi-word search query"),
        "https://www.google.com/search?q=rust%20browser%20layout%20engine"
    );
    assert_eq!(
        app.submit_omnibox_url("c++ & rust? #1")
            .expect("special-character search query"),
        "https://www.google.com/search?q=c%2B%2B%20%26%20rust%3F%20%231"
    );
}

#[test]
fn back_forward_reload_and_stop_shortcuts_update_tab_and_ui_state() {
    let mut app = desktop_app();
    app.navigate_active_tab("https://www.rust-lang.org")
        .expect("first navigation succeeds");
    app.navigate_active_tab("https://docs.rs")
        .expect("second navigation succeeds");

    assert!(app.ui().navigation_state().can_go_back);
    assert!(!app.ui().navigation_state().can_go_forward);

    // Alt+Left navigates back.
    let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
        combo: "Alt+Left".to_owned(),
    });
    assert_eq!(
        app.tabs().active_tab().map(|t| t.url.as_str()),
        Some("https://www.rust-lang.org")
    );
    assert!(app.ui().navigation_state().can_go_back);
    assert!(app.ui().navigation_state().can_go_forward);

    // Alt+Right navigates forward.
    let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
        combo: "Alt+Right".to_owned(),
    });
    assert_eq!(
        app.tabs().active_tab().map(|t| t.url.as_str()),
        Some("https://docs.rs")
    );
    assert!(app.ui().navigation_state().can_go_back);
    assert!(!app.ui().navigation_state().can_go_forward);

    // Ctrl+R runs synchronous reload and clears TabState::Loading on completion.
    let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
        combo: "Ctrl+R".to_owned(),
    });
    assert_eq!(
        app.tabs().active_tab().map(|t| t.state.clone()),
        Some(TabState::Ready)
    );
    assert!(!app.ui().navigation_state().is_loading);

    // Ctrl+Shift+S stops loading (TabState::Loading -> TabState::Ready).
    let active_id = app.tabs().active_tab().expect("active tab").id;
    app.tabs
        .set_tab_loading(active_id, true)
        .expect("set loading");
    app.sync_active_tab_navigation_state();
    assert!(app.ui().navigation_state().is_loading);
    let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
        combo: "Ctrl+Shift+S".to_owned(),
    });
    assert_eq!(
        app.tabs().active_tab().map(|t| t.state.clone()),
        Some(TabState::Ready)
    );
    assert!(!app.ui().navigation_state().is_loading);
}

#[test]
fn new_tab_and_close_tab_shortcuts_and_pointer_controls_work() {
    let mut app = desktop_app();
    assert_eq!(app.tabs().list_tabs().len(), 1);

    // Ctrl+T opens a new tab.
    let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
        combo: "Ctrl+T".to_owned(),
    });
    assert_eq!(app.tabs().list_tabs().len(), 2);

    // Pointer click on New Tab button opens a third tab.
    let new_tab_rect = app.layout().new_tab_button_rect;
    let _ = app.handle_input_command(InputEvent::PointerClick {
        x: new_tab_rect.x as f32 + 4.0,
        y: new_tab_rect.y as f32 + 4.0,
        button: PointerButton::Primary,
    });
    assert_eq!(app.tabs().list_tabs().len(), 3);

    // Ctrl+W closes the active tab.
    let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
        combo: "Ctrl+W".to_owned(),
    });
    assert_eq!(app.tabs().list_tabs().len(), 2);
}

#[test]
fn bookmarks_history_and_downloads_drawers_sync_and_toggle() {
    let mut app = desktop_app();
    let hook_events = Arc::new(Mutex::new(Vec::new()));
    app.register_hook(RecordingDownloadHook {
        events: Arc::clone(&hook_events),
    });

    app.navigate_active_tab("https://docs.rs/browser-app")
        .expect("navigate to docs.rs");

    // Toggle bookmark on and verify Bookmarks drawer sync.
    let added = app
        .toggle_bookmark_for_active_tab("Reference")
        .expect("toggle bookmark on")
        .expect("bookmark added");
    assert_eq!(app.bookmark_store().len(), 1);
    assert_eq!(app.ui().bookmarks().entries.len(), 1);
    assert_eq!(app.ui().bookmarks().entries[0].id, added.id.0);
    assert_eq!(
        app.ui().bookmarks().entries[0].folder.as_deref(),
        Some("Reference")
    );

    // Open Bookmarks drawer via Ctrl+Shift+O.
    let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
        combo: "Ctrl+Shift+O".to_owned(),
    });
    assert_eq!(app.ui().active_drawer(), Some(BrowserDrawerKind::Bookmarks));

    // Toggle bookmark off removes it from both store and UI drawer.
    let removed = app
        .toggle_bookmark_for_active_tab("Reference")
        .expect("toggle bookmark off");
    assert!(removed.is_none());
    assert!(app.bookmark_store().is_empty());
    assert!(app.ui().bookmarks().entries.is_empty());

    // Open History drawer via Ctrl+H.
    let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
        combo: "Ctrl+H".to_owned(),
    });
    assert_eq!(app.ui().active_drawer(), Some(BrowserDrawerKind::History));
    assert_eq!(app.ui().history().entries.len(), 1);

    // Register download, verify OnDownload hook, update progress, and complete.
    assert!(
        app.register_download("https://docs.rs/a.pdf", "../evil.pdf", None)
            .is_err(),
        "path traversal filename must be rejected"
    );
    let dl = app
        .register_download(
            "https://docs.rs/guide.pdf?token=dl_secret",
            "guide.pdf",
            Some("application/pdf".to_owned()),
        )
        .expect("valid download registers");
    assert_eq!(app.download_registry().len(), 1);
    assert!(!dl.url.contains("dl_secret"));
    {
        let recorded = hook_events.lock().expect("hook mutex");
        assert_eq!(recorded.len(), 1);
        assert!(!recorded[0].0.contains("dl_secret"));
        assert_eq!(recorded[0].1.as_deref(), Some("guide.pdf"));
    }

    let _ = app
        .update_download_progress(dl.id, 512, Some(1024))
        .expect("progress updates");
    assert_eq!(
        app.ui().downloads().items[0].status,
        DownloadStatus::InProgress {
            received_bytes: 512,
            total_bytes: Some(1024),
        }
    );

    let completed = app.complete_download(dl.id, 1024).expect("completes");
    assert_eq!(
        completed.state,
        DownloadState::Completed { total_bytes: 1024 }
    );
    assert_eq!(
        app.ui().downloads().items[0].status,
        DownloadStatus::Completed
    );

    // Open Downloads drawer via Ctrl+J and close via Escape.
    let _ = app.handle_input_command(InputEvent::KeyboardShortcut {
        combo: "Ctrl+J".to_owned(),
    });
    assert_eq!(app.ui().active_drawer(), Some(BrowserDrawerKind::Downloads));
    let _ = app.handle_input_command(InputEvent::DismissOverlay);
    assert_eq!(app.ui().active_drawer(), None);
}

#[test]
fn clear_browsing_data_history_clears_global_and_per_tab_stacks_without_leaking_urls() {
    let mut app = desktop_app();
    app.navigate_active_tab("https://example.org/private-page?token=secret123")
        .expect("nav 1");
    app.navigate_active_tab("https://docs.rs/secret-crate")
        .expect("nav 2");
    assert_eq!(app.browsing_history_store().len(), 2);
    assert!(app.ui().navigation_state().can_go_back);

    let scope = ClearBrowsingDataScope {
        history: true,
        ..ClearBrowsingDataScope::default()
    };
    let receipt = app.clear_browsing_data(scope);
    assert!(receipt.cleared_scope.history);
    assert!(app.browsing_history_store().is_empty());
    assert!(app.ui().history().entries.is_empty());
    assert!(!app.ui().navigation_state().can_go_back);
    assert!(!app.ui().navigation_state().can_go_forward);

    // Audit record must not leak raw URLs or secrets.
    let records = app.audit_sink().snapshot();
    let last = records.last().expect("audit record recorded");
    assert_eq!(last.event, AuditEventKind::DataErased);
    assert!(!last.summary.contains("example.org"));
    assert!(!last.summary.contains("secret123"));
    assert!(!last.summary.contains("secret-crate"));
    assert!(last.summary.contains("history_entries_cleared=2"));
}

#[test]
fn builtin_modern_web_guidance_skills_register_when_enabled_and_respect_flag() {
    let app = desktop_app();
    assert!(
        app.skill_registry()
            .get(MODERN_WEB_GUIDANCE_HUMAN_NAME)
            .is_some()
    );
    assert!(
        app.skill_registry()
            .get(MODERN_WEB_GUIDANCE_AGENT_NAME)
            .is_some()
    );
    assert!(
        app.skill_registry()
            .get(MODERN_WEB_GUIDANCE_LLM_NAME)
            .is_some()
    );

    let mut disabled_cfg = BrowserConfig::default();
    disabled_cfg.agent.skills_enabled = false;
    let disabled_app = BrowserApp::new(
        AppHostTarget::Desktop,
        disabled_cfg,
        ViewportSize::new(1440, 900, 1.0),
    );
    assert!(
        disabled_app
            .skill_registry()
            .get(MODERN_WEB_GUIDANCE_HUMAN_NAME)
            .is_none()
    );
    assert!(disabled_app.skill_registry().list().is_empty());
}

#[cfg(feature = "desktop-profiles")]
#[test]
fn local_trusted_system_skill_directory_overrides_builtin_modern_web_guidance() {
    let temp_dir = std::env::temp_dir().join(format!(
        "rust_browser_builtin_override_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("create temp skill dir");
    std::fs::write(
        temp_dir.join("SKILL.md"),
        "---\nname: modern-web-guidance-human\ndescription: \"Custom local override\"\naudience: human\ntriggers:\n  - on_navigate\n---\n\n# Local Override Body\n",
    )
    .expect("write override SKILL.md");

    let mut cfg = BrowserConfig::default();
    cfg.agent.skills_enabled = true;
    cfg.agent.skill_directories = vec![temp_dir.to_string_lossy().into_owned()];

    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        cfg,
        ViewportSize::new(1440, 900, 1.0),
    );

    let human = app
        .skill_registry()
        .get(MODERN_WEB_GUIDANCE_HUMAN_NAME)
        .expect("human skill exists");
    assert_eq!(human.description, "Custom local override");
    assert_eq!(human.trust, TrustLevel::UserDirect);
    // Other two built-in profiles remain registered.
    assert!(
        app.skill_registry()
            .get(MODERN_WEB_GUIDANCE_AGENT_NAME)
            .is_some()
    );
    assert!(
        app.skill_registry()
            .get(MODERN_WEB_GUIDANCE_LLM_NAME)
            .is_some()
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn startup_does_not_panic_when_policy_disables_fallback_and_rejects_homepage() {
    let mut cfg = BrowserConfig::default();
    cfg.navigation.allow_about_blank = false;
    cfg.default_homepage = "http://127.0.0.1/blocked-homepage".to_owned();

    // Must NOT panic.
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        cfg,
        ViewportSize::new(1440, 900, 1.0),
    );
    assert_eq!(app.status_summary().active_tab_count, 0);
    assert!(app.tabs().active_tab().is_none());

    // Redacted audit record must be recorded without leaking the raw homepage URL.
    let records = app.audit_sink().snapshot();
    assert!(!records.is_empty());
    assert_eq!(records[0].event, AuditEventKind::Navigation);
    assert!(matches!(records[0].outcome, AuditOutcome::Denied { .. }));
    assert!(!records[0].summary.contains("127.0.0.1"));
    assert!(!records[0].summary.contains("blocked-homepage"));

    // NewTab command with disabled fallback returns Err without panicking.
    assert!(matches!(
        app.handle_browser_control_command(BrowserControlCommand::NewTab),
        Err(CoreError::NavigationBlocked(_))
    ));

    // Navigating to a valid public URL opens a tab cleanly.
    app.navigate_active_tab("https://www.rust-lang.org")
        .expect("valid URL opens tab cleanly");
    assert_eq!(app.status_summary().active_tab_count, 1);
}
