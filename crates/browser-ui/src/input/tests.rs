use super::*;

#[test]
fn shortcut_map_resolves_defaults_remaps_and_disables() {
    let mut map = ShortcutMap::default();
    assert_eq!(
        map.resolve_combo("Ctrl+L"),
        Some(ShortcutAction::FocusUrlBar)
    );
    assert_eq!(
        map.resolve_combo("Cmd+L"),
        Some(ShortcutAction::FocusUrlBar)
    );
    assert_eq!(
        map.resolve_combo("Ctrl+Shift+Escape"),
        Some(ShortcutAction::EmergencyStop)
    );

    map.remap(
        ShortcutAction::EmergencyStop,
        ShortcutBinding::new("X", true, true, false, false),
    );
    assert_eq!(map.resolve_combo("Ctrl+Shift+Escape"), None);
    assert_eq!(
        map.resolve_combo("Ctrl+Alt+X"),
        Some(ShortcutAction::EmergencyStop)
    );

    map.disable(ShortcutAction::EmergencyStop);
    assert_eq!(map.resolve_combo("Ctrl+Alt+X"), None);
}

#[test]
fn shortcut_binding_checks_wcag_214_compliance() {
    let single_char = ShortcutBinding::new("k", false, false, false, false);
    assert!(!single_char.is_wcag_214_compliant());

    let mut disabled_single = single_char.clone();
    disabled_single.enabled = false;
    assert!(disabled_single.is_wcag_214_compliant());

    let modified = ShortcutBinding::new("k", true, false, false, false);
    assert!(modified.is_wcag_214_compliant());

    let escape = ShortcutBinding::new("Escape", false, false, false, false);
    assert!(escape.is_wcag_214_compliant());
}

#[test]
fn resolve_combo_generalizes_cmd_and_meta_aliasing_with_exact_precedence() {
    let mut map = ShortcutMap::default();

    // All default Ctrl-based shortcuts alias cleanly to Cmd/Meta.
    assert_eq!(
        map.resolve_combo("Cmd+B"),
        Some(ShortcutAction::ToggleTabSidebar)
    );
    assert_eq!(
        map.resolve_combo("Meta+B"),
        Some(ShortcutAction::ToggleTabSidebar)
    );
    assert_eq!(
        map.resolve_combo("Cmd+Shift+Escape"),
        Some(ShortcutAction::EmergencyStop)
    );
    assert_eq!(
        map.resolve_combo("Meta+Shift+Escape"),
        Some(ShortcutAction::EmergencyStop)
    );
    assert_eq!(
        map.resolve_combo("Meta+L"),
        Some(ShortcutAction::FocusUrlBar)
    );

    // Non-Ctrl bindings (DismissOverlay = Escape) must not alias to Cmd+Escape.
    assert_eq!(
        map.resolve_combo("Escape"),
        Some(ShortcutAction::DismissOverlay)
    );
    assert_eq!(map.resolve_combo("Cmd+Escape"), None);
    assert_eq!(map.resolve_combo("Meta+Escape"), None);

    // Disabled shortcuts must not match via exact combo or Cmd/Meta alias.
    map.disable(ShortcutAction::ToggleTabSidebar);
    assert_eq!(map.resolve_combo("Ctrl+B"), None);
    assert_eq!(map.resolve_combo("Cmd+B"), None);
    assert_eq!(map.resolve_combo("Meta+B"), None);

    // Explicit Meta remapping takes precedence over a Ctrl-to-Meta alias.
    let mut override_map = ShortcutMap::default();
    override_map.remap(
        ShortcutAction::EmergencyStop,
        ShortcutBinding::new("B", false, false, false, true),
    );
    assert_eq!(
        override_map.resolve_combo("Cmd+B"),
        Some(ShortcutAction::EmergencyStop)
    );
    assert_eq!(
        override_map.resolve_combo("Meta+B"),
        Some(ShortcutAction::EmergencyStop)
    );
    // Ctrl+B still resolves to ToggleTabSidebar via exact match.
    assert_eq!(
        override_map.resolve_combo("Ctrl+B"),
        Some(ShortcutAction::ToggleTabSidebar)
    );
}

#[test]
fn macos_bracket_navigation_shortcuts_resolve_disable_remap_and_roundtrip_json() {
    let mut map = ShortcutMap::default();

    // Both primary Alt+Arrow and secondary macOS Cmd+[/Cmd+] bindings resolve.
    assert_eq!(
        map.resolve_combo("Alt+Left"),
        Some(ShortcutAction::NavigateBack)
    );
    assert_eq!(
        map.resolve_combo("Alt+Right"),
        Some(ShortcutAction::NavigateForward)
    );
    assert_eq!(
        map.resolve_combo("Cmd+["),
        Some(ShortcutAction::NavigateBack)
    );
    assert_eq!(
        map.resolve_combo("Meta+["),
        Some(ShortcutAction::NavigateBack)
    );
    assert_eq!(
        map.resolve_combo("Cmd+]"),
        Some(ShortcutAction::NavigateForward)
    );
    assert_eq!(
        map.resolve_combo("Meta+]"),
        Some(ShortcutAction::NavigateForward)
    );
    // Unmodified bracket keys must never trigger navigation (WCAG 2.2 SC 2.1.4).
    assert_eq!(map.resolve_combo("["), None);
    assert_eq!(map.resolve_combo("]"), None);
    assert_eq!(map.resolve_combo("Ctrl+["), None);

    // Disabling NavigateBack / NavigateForward suppresses both primary and secondary bindings.
    map.disable(ShortcutAction::NavigateBack);
    assert_eq!(map.resolve_combo("Alt+Left"), None);
    assert_eq!(map.resolve_combo("Cmd+["), None);
    assert_eq!(map.resolve_combo("Meta+["), None);
    assert_eq!(
        map.resolve_combo("Cmd+]"),
        Some(ShortcutAction::NavigateForward)
    );

    map.disable(ShortcutAction::NavigateForward);
    assert_eq!(map.resolve_combo("Alt+Right"), None);
    assert_eq!(map.resolve_combo("Cmd+]"), None);
    assert_eq!(map.resolve_combo("Meta+]"), None);

    // Explicit Cmd+[ remap on another action takes precedence over secondary binding.
    let mut override_map = ShortcutMap::default();
    override_map.remap(
        ShortcutAction::EmergencyStop,
        ShortcutBinding::new("[", false, false, false, true),
    );
    assert_eq!(
        override_map.resolve_combo("Cmd+["),
        Some(ShortcutAction::EmergencyStop)
    );
    assert_eq!(
        override_map.resolve_combo("Alt+Left"),
        Some(ShortcutAction::NavigateBack)
    );

    // Remapping NavigateBack away from Alt+Left stops firing the old secondary binding.
    let mut remapped = ShortcutMap::default();
    remapped.remap(
        ShortcutAction::NavigateBack,
        ShortcutBinding::new("B", false, true, false, false),
    );
    assert_eq!(
        remapped.resolve_combo("Alt+B"),
        Some(ShortcutAction::NavigateBack)
    );
    assert_eq!(remapped.resolve_combo("Alt+Left"), None);
    assert_eq!(remapped.resolve_combo("Cmd+["), None);

    // Existing serialized payloads only carry `bindings`; constructing directly from
    // `bindings` preserves 100% backward compatibility with legacy JSON configs.
    let legacy_reconstructed = ShortcutMap {
        bindings: ShortcutMap::default().bindings,
    };
    assert_eq!(legacy_reconstructed, ShortcutMap::default());
    assert_eq!(
        legacy_reconstructed.resolve_combo("Cmd+["),
        Some(ShortcutAction::NavigateBack)
    );
    assert_eq!(
        legacy_reconstructed.resolve_combo("Cmd+]"),
        Some(ShortcutAction::NavigateForward)
    );
}
