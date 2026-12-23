use crate::device::DeviceFormFactor;
use crate::url_policy::NavigationPolicy;

use super::*;

#[test]
fn privacy_config_defaults_match_implemented_features() {
    let privacy = PrivacyConfig::default();
    assert!(
        !privacy.adblock_enabled,
        "adblock_enabled must default to false while web-engine/adblock is an optional feature"
    );
    assert!(
        privacy.strict_taint_firewall,
        "strict_taint_firewall must default to true and remain enforced"
    );
    assert!(
        privacy.global_privacy_control,
        "global_privacy_control must default to true for universal privacy opt-out signaling"
    );
    assert!(
        !privacy.send_do_not_track,
        "send_do_not_track must default to false"
    );
}

#[test]
fn legacy_privacy_toml_without_gpc_defaults_global_privacy_control_to_true() {
    let legacy_toml = r#"
        execution_mode = "gui"
        default_homepage = "https://example.org"

        [privacy]
        adblock_enabled = false
        strict_taint_firewall = true
        send_do_not_track = false
    "#;
    let parsed = BrowserConfig::from_toml(legacy_toml)
        .expect("legacy TOML without global_privacy_control should parse");
    assert!(parsed.privacy.global_privacy_control);
    assert!(!parsed.privacy.send_do_not_track);

    let mut explicit_off = BrowserConfig::default();
    explicit_off.privacy.global_privacy_control = false;
    explicit_off.privacy.send_do_not_track = true;
    let serialized = explicit_off.to_toml().expect("serialize");
    let roundtripped = BrowserConfig::from_toml(&serialized).expect("deserialize");
    assert!(!roundtripped.privacy.global_privacy_control);
    assert!(roundtripped.privacy.send_do_not_track);
}

#[test]
fn toml_round_trip_preserves_config() {
    let cfg = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        form_factor_override: Some(DeviceFormFactor::Tablet),
        default_homepage: "https://example.org".to_owned(),
        ..BrowserConfig::default()
    };

    let serialized = cfg.to_toml().expect("config should serialize to TOML");
    let parsed = BrowserConfig::from_toml(&serialized).expect("config should parse from TOML");
    assert_eq!(parsed, cfg);
    assert_eq!(parsed.agent.circuit_breaker_max_repeats, 3);
}

#[test]
fn legacy_toml_without_navigation_section_deserializes_with_default_policy() {
    let legacy_toml = r#"
        execution_mode = "gui"
        default_homepage = "https://example.org"

        [privacy]
        adblock_enabled = true
        strict_taint_firewall = true
        send_do_not_track = true

        [agent]
        circuit_breaker_max_repeats = 3
        zero_token_sleep_enabled = true
        incremental_semantic_diff = true
    "#;
    let parsed = BrowserConfig::from_toml(legacy_toml)
        .expect("legacy TOML without [navigation] should parse");
    assert_eq!(parsed.navigation, NavigationPolicy::default());
    assert!(parsed.navigation.block_private_networks);
    assert!(parsed.navigation.allowed_file_roots.is_empty());
    assert!(parsed.agent.skills_enabled);
    assert!(parsed.agent.hooks_enabled);
    assert!(parsed.agent.skill_directories.is_empty());
    assert_eq!(parsed.agent.autonomy_level, AgentAutonomyLevel::Supervised);
    assert!(!parsed.accessibility.high_contrast_mode);
    assert!((parsed.accessibility.font_scale - 1.0).abs() < f32::EPSILON);
    assert!(!parsed.accessibility.prefers_reduced_motion);
    assert_eq!(parsed.accessibility.ui_language, DEFAULT_UI_LANGUAGE);
    assert_eq!(
        parsed.accessibility.theme_preference,
        ThemePreference::System
    );
    assert!(parsed.shortcuts.is_empty());
}

#[test]
fn theme_preference_round_trips_through_toml_and_resolves_deterministically() {
    assert!(!ThemePreference::System.resolves_to_dark(None));
    assert!(!ThemePreference::System.resolves_to_dark(Some(false)));
    assert!(ThemePreference::System.resolves_to_dark(Some(true)));
    assert!(!ThemePreference::Light.resolves_to_dark(Some(true)));
    assert!(ThemePreference::Dark.resolves_to_dark(None));
    assert!(ThemePreference::Dark.resolves_to_dark(Some(false)));

    for pref in [
        ThemePreference::System,
        ThemePreference::Light,
        ThemePreference::Dark,
    ] {
        let mut cfg = BrowserConfig::default();
        cfg.accessibility.theme_preference = pref;
        let toml = cfg.to_toml().expect("config should serialize");
        let parsed = BrowserConfig::from_toml(&toml).expect("config should parse");
        assert_eq!(parsed.accessibility.theme_preference, pref);
    }
}

#[test]
fn toml_round_trip_preserves_accessibility_and_autonomy_level() {
    for autonomy in [
        AgentAutonomyLevel::ReadOnly,
        AgentAutonomyLevel::Supervised,
        AgentAutonomyLevel::Autonomous,
    ] {
        let mut cfg = BrowserConfig::default();
        cfg.agent.autonomy_level = autonomy;
        cfg.accessibility.high_contrast_mode = true;
        cfg.accessibility.font_scale = 2.0;

        let serialized = cfg.to_toml().expect("config should serialize");
        let parsed = BrowserConfig::from_toml(&serialized).expect("config should parse");
        assert_eq!(parsed, cfg);
        assert_eq!(parsed.agent.autonomy_level, autonomy);
        assert!(parsed.accessibility.high_contrast_mode);
        assert!((parsed.accessibility.clamped_font_scale() - 2.0).abs() < f32::EPSILON);
    }
}

#[test]
fn partial_accessibility_table_fills_missing_fields_from_default() {
    let only_contrast = r#"
        execution_mode = "gui"
        default_homepage = "about:blank"

        [privacy]
        adblock_enabled = true
        strict_taint_firewall = true
        send_do_not_track = true

        [agent]
        circuit_breaker_max_repeats = 3
        zero_token_sleep_enabled = true
        incremental_semantic_diff = true

        [accessibility]
        high_contrast_mode = true
    "#;
    let parsed = BrowserConfig::from_toml(only_contrast)
        .expect("partial [accessibility] with only high_contrast_mode should parse");
    assert!(parsed.accessibility.high_contrast_mode);
    assert!((parsed.accessibility.font_scale - 1.0).abs() < f32::EPSILON);
    assert!(!parsed.accessibility.prefers_reduced_motion);
    assert_eq!(parsed.accessibility.ui_language, DEFAULT_UI_LANGUAGE);

    let only_scale = r#"
        execution_mode = "gui"
        default_homepage = "about:blank"

        [privacy]
        adblock_enabled = true
        strict_taint_firewall = true
        send_do_not_track = true

        [agent]
        circuit_breaker_max_repeats = 3
        zero_token_sleep_enabled = true
        incremental_semantic_diff = true

        [accessibility]
        font_scale = 2.25
    "#;
    let parsed = BrowserConfig::from_toml(only_scale)
        .expect("partial [accessibility] with only font_scale should parse");
    assert!(!parsed.accessibility.high_contrast_mode);
    assert!((parsed.accessibility.clamped_font_scale() - 2.25).abs() < f32::EPSILON);
    assert!(!parsed.accessibility.prefers_reduced_motion);
    assert_eq!(parsed.accessibility.ui_language, DEFAULT_UI_LANGUAGE);
}

#[test]
fn clamped_font_scale_handles_non_finite_and_out_of_range_values() {
    for (raw, expected) in [
        (f32::NAN, 1.0),
        (f32::INFINITY, 1.0),
        (f32::NEG_INFINITY, 1.0),
        (-2.0, 0.5),
        (0.0, 0.5),
        (0.49, 0.5),
        (0.5, 0.5),
        (2.0, 2.0),
        (3.0, 3.0),
        (10.0, 3.0),
    ] {
        let a11y = AccessibilityConfig {
            high_contrast_mode: false,
            font_scale: raw,
            ..AccessibilityConfig::default()
        };
        let clamped = a11y.clamped_font_scale();
        assert!(
            clamped.is_finite(),
            "clamped_font_scale must be finite for {raw}"
        );
        assert!(
            (clamped - expected).abs() < f32::EPSILON,
            "expected {expected} for font_scale={raw}, got {clamped}"
        );
    }
}

#[test]
fn toml_round_trip_preserves_custom_skill_and_hook_config() {
    let custom_skills_dir = std::env::current_dir()
        .expect("cwd")
        .join("custom-skills")
        .to_string_lossy()
        .into_owned();
    let mut cfg = BrowserConfig::default();
    cfg.agent.skills_enabled = false;
    cfg.agent.hooks_enabled = false;
    cfg.agent.skill_directories = vec![custom_skills_dir.clone(), "./local-skills".to_owned()];

    let serialized = cfg
        .to_toml()
        .expect("config with custom skill/hook fields should serialize");
    let parsed = BrowserConfig::from_toml(&serialized)
        .expect("config with custom skill/hook fields should deserialize");
    assert_eq!(parsed, cfg);
    assert!(!parsed.agent.skills_enabled);
    assert!(!parsed.agent.hooks_enabled);
    assert_eq!(
        parsed.agent.skill_directories,
        vec![custom_skills_dir, "./local-skills".to_owned()]
    );
}

#[test]
fn toml_round_trip_preserves_custom_and_disabled_shortcuts() {
    let mut cfg = BrowserConfig::default();
    cfg.shortcuts.insert(
        "toggle_tab_sidebar".to_owned(),
        ShortcutBindingConfig {
            key: "T".to_owned(),
            ctrl: false,
            alt: false,
            shift: false,
            meta: true,
            enabled: true,
        },
    );
    cfg.shortcuts.insert(
        "emergency_stop".to_owned(),
        ShortcutBindingConfig {
            key: "Escape".to_owned(),
            ctrl: true,
            alt: false,
            shift: true,
            meta: false,
            enabled: false,
        },
    );

    let serialized = cfg
        .to_toml()
        .expect("config with shortcuts should serialize");
    let parsed =
        BrowserConfig::from_toml(&serialized).expect("config with shortcuts should deserialize");
    assert_eq!(parsed, cfg);
    assert_eq!(parsed.shortcuts["toggle_tab_sidebar"].key, "T");
    assert!(parsed.shortcuts["toggle_tab_sidebar"].meta);
    assert!(!parsed.shortcuts["emergency_stop"].enabled);
}

#[test]
fn partial_shortcuts_table_deserializes_with_default_modifiers_and_enabled() {
    let partial_toml = r#"
        execution_mode = "gui"
        default_homepage = "about:blank"

        [privacy]
        adblock_enabled = true
        strict_taint_firewall = true
        send_do_not_track = true

        [agent]
        circuit_breaker_max_repeats = 3
        zero_token_sleep_enabled = true
        incremental_semantic_diff = true

        [shortcuts.toggle_tab_sidebar]
        key = "S"
        ctrl = true
    "#;
    let parsed = BrowserConfig::from_toml(partial_toml)
        .expect("partial [shortcuts] table should deserialize");
    assert_eq!(parsed.shortcuts.len(), 1);
    let binding = &parsed.shortcuts["toggle_tab_sidebar"];
    assert_eq!(binding.key, "S");
    assert!(binding.ctrl);
    assert!(!binding.alt);
    assert!(!binding.shift);
    assert!(!binding.meta);
    assert!(binding.enabled);
}

#[test]
fn toml_round_trip_preserves_vault_config_handles_without_secrets() {
    use crate::vault::{ByokProviderRef, LlmProviderId, VaultKeyHandle};

    let openai = LlmProviderId::new("openai").expect("valid provider");
    let anthropic = LlmProviderId::new("anthropic").expect("valid provider");
    let openai_handle = VaultKeyHandle::for_provider(&openai, "default").expect("valid handle");
    let anthropic_handle = VaultKeyHandle::for_provider(&anthropic, "work").expect("valid handle");

    let mut cfg = BrowserConfig::default();
    cfg.vault.providers.push(
        ByokProviderRef::new(
            openai.clone(),
            Some("https://api.openai.com/v1".to_owned()),
            openai_handle.clone(),
        )
        .expect("valid openai ref"),
    );
    cfg.vault.providers.push(
        ByokProviderRef::new(anthropic.clone(), None, anthropic_handle.clone())
            .expect("valid anthropic ref"),
    );

    let serialized = cfg.to_toml().expect("config with vault should serialize");
    assert!(serialized.contains("byok:openai:default"));
    assert!(serialized.contains("byok:anthropic:work"));
    assert!(serialized.contains("https://api.openai.com/v1"));

    let parsed =
        BrowserConfig::from_toml(&serialized).expect("config with vault should deserialize");
    assert_eq!(parsed, cfg);
    assert_eq!(
        parsed
            .vault
            .find_by_provider(&openai)
            .map(|p| &p.key_handle),
        Some(&openai_handle)
    );
    assert_eq!(
        parsed
            .vault
            .find_by_handle(&anthropic_handle)
            .map(|p| &p.provider),
        Some(&anthropic)
    );
}
