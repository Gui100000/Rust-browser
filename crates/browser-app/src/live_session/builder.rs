//! Async per-tab orchestrator construction and runtime settings synchronization for
//! [`super::BrowserAppSession`].

#[cfg(feature = "js")]
use std::path::PathBuf;
use std::sync::Arc;

use agent_mcp::AsyncSharedStateOrchestrator;
use agent_mcp::async_orchestrator::RuntimeSettingsSync;
#[cfg(feature = "desktop-profiles")]
use browser_core::TrustLevel;
use browser_core::{
    ByokCredentialVerifier, DefaultTaintFirewall, HandoffState, InMemoryHookBus,
    InMemorySkillRegistry, StoragePartitionId, TabManager, register_builtin_modern_web_guidance,
};
use browser_ui::UiShell;
use file_normalizer::UniversalNormalizer;
use web_engine::{
    AsyncPureRustWebEngineFactory, PreferredContrast, PreferredReducedMotion, WebEngineBackend,
};

#[cfg(feature = "js")]
use crate::AppHostTarget;
use crate::BrowserApp;

#[cfg(feature = "js")]
fn resolve_default_desktop_js_worker_executable() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let stem = exe.file_stem()?.to_str()?;
    (stem.eq_ignore_ascii_case("browser-app") && exe.is_file()).then_some(exe)
}

pub(super) fn apply_runtime_settings_to_async_orchestrator(
    async_orchestrator: &AsyncSharedStateOrchestrator<AsyncPureRustWebEngineFactory>,
    settings: &RuntimeSettingsSync,
) {
    async_orchestrator
        .set_taint_firewall(DefaultTaintFirewall::new(settings.strict_taint_firewall));
    async_orchestrator.set_device_form_factor(settings.device_form_factor);
    async_orchestrator.set_sandbox_policy(settings.sandbox_policy);

    let factory = async_orchestrator.factory();
    factory.set_adblock(settings.adblock_enabled);
    factory.set_viewport_metrics(
        settings.viewport_width,
        settings.viewport_height,
        settings.scale_factor,
        settings.font_scale,
    );
    factory.set_media_preferences(
        settings.color_scheme,
        settings.contrast,
        settings.reduced_motion,
    );

    let snapshot = *settings;
    async_orchestrator.for_each_tab_engine(|engine| {
        engine.apply_inner_nonblocking(move |inner| {
            inner.set_adblock_enabled(snapshot.adblock_enabled);
            inner.set_viewport_metrics(
                snapshot.viewport_width,
                snapshot.viewport_height,
                snapshot.scale_factor,
                snapshot.font_scale,
            );
            inner.set_media_preferences(
                snapshot.color_scheme,
                snapshot.contrast,
                snapshot.reduced_motion,
            );
        });
    });
}

pub(super) fn build_async_orchestrator_from_app(
    app: &BrowserApp,
) -> Arc<AsyncSharedStateOrchestrator<AsyncPureRustWebEngineFactory>> {
    let layout = app.ui.layout();
    let media = app.orchestrator.engine().media_query_context();
    let color_scheme = media.prefers_color_scheme;
    let contrast = if app.config.accessibility.high_contrast_mode {
        PreferredContrast::More
    } else {
        PreferredContrast::NoPreference
    };
    let reduced_motion = if app.config.accessibility.prefers_reduced_motion {
        PreferredReducedMotion::Reduce
    } else {
        PreferredReducedMotion::NoPreference
    };

    let mut factory = AsyncPureRustWebEngineFactory::new()
        .with_adblock(app.config.privacy.adblock_enabled)
        .with_navigation_policy(crate::bootstrap::to_engine_navigation_policy(
            &app.config.navigation,
        ))
        .with_viewport_metrics(
            layout.viewport.width,
            layout.viewport.height,
            layout.scale_metrics.scale_factor,
            layout.scale_metrics.font_scale,
        )
        .with_media_preferences(color_scheme, contrast, reduced_motion);

    if let Some(ref fetcher) = app.http_fetcher {
        factory = factory.with_http_fetcher(Arc::clone(fetcher));
    }

    #[cfg(feature = "js")]
    if app.host_target == AppHostTarget::Desktop {
        let worker_exe = app
            .js_worker_executable
            .clone()
            .or_else(resolve_default_desktop_js_worker_executable);
        factory = factory.with_js_worker_executable(worker_exe);
    }

    let initial_mode = match app.orchestrator.handoff().state() {
        HandoffState::Active { mode } => mode,
        HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
    };

    let mut skill_registry = InMemorySkillRegistry::new();
    if app.config.agent.skills_enabled {
        let _ = register_builtin_modern_web_guidance(&mut skill_registry);
        #[cfg(feature = "desktop-profiles")]
        for dir in &app.config.agent.skill_directories {
            let path = std::path::Path::new(dir);
            if path.is_dir() {
                let _ = crate::privacy_migration::load_skills_from_dir_into(
                    &mut skill_registry,
                    path,
                    TrustLevel::UserDirect,
                );
            }
        }
    }

    let byok_vault: Arc<dyn ByokCredentialVerifier> =
        Arc::clone(&app.byok_vault) as Arc<dyn ByokCredentialVerifier>;
    let orchestrator = AsyncSharedStateOrchestrator::with_config(factory, app.config.agent.clone())
        .with_initial_mode(initial_mode)
        .with_navigation_policy(app.config.navigation.clone())
        .with_taint_firewall(DefaultTaintFirewall::new(
            app.config.privacy.strict_taint_firewall,
        ))
        .with_hook_bus(InMemoryHookBus::with_enabled(
            app.config.agent.hooks_enabled,
        ))
        .with_skills_enabled(app.config.agent.skills_enabled)
        .with_skill_registry(skill_registry)
        .with_normalizer(UniversalNormalizer::new())
        .with_audit_sink_arc(app.orchestrator.audit_sink_arc())
        .with_pre_authorization_store_arc(app.orchestrator.pre_authorization_store_arc())
        .with_session_id_arc(app.orchestrator.session_id_arc())
        .with_session_id(app.tabs.session_id().0.clone())
        .with_vault_config(app.config.vault.clone())
        .with_byok_vault(byok_vault)
        .with_terminal_backend_arc(app.orchestrator.terminal_backend_arc())
        .with_translation_engine(Arc::clone(&app.translation_engine))
        .with_device_form_factor(layout.form_factor)
        .with_sandbox_policy(*app.orchestrator.sandbox_policy());

    orchestrator.set_wasi_sandbox_boxed(agent_mcp::default_wasi_sandbox());

    for tab in app.tabs.list_tabs() {
        let partition = StoragePartitionId(format!("session:tab-{}", tab.id.0));
        let _ = orchestrator.register_tab(tab.id, partition);
    }
    if let Some(active) = app.tabs.active_tab() {
        let _ = orchestrator.set_active_tab(active.id);
    }

    let async_orchestrator = Arc::new(orchestrator);
    let weak_async = Arc::downgrade(&async_orchestrator);
    app.orchestrator
        .set_runtime_settings_sync_hook(Some(Arc::new(move |settings| {
            if let Some(target) = weak_async.upgrade() {
                apply_runtime_settings_to_async_orchestrator(&target, settings);
            }
        })));
    async_orchestrator
}
