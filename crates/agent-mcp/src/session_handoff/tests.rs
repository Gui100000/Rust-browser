use browser_core::{
    InMemorySkillRegistry, SkillAudienceProfile, SkillRegistry, TrustLevel, parse_skill_markdown,
};

use super::LOOPED_AGENT_HANDOFF_SKILL_MD;

#[test]
fn looped_agent_handoff_skill_md_covers_v2_capabilities_and_trust_boundaries() {
    let skill = parse_skill_markdown(LOOPED_AGENT_HANDOFF_SKILL_MD)
        .expect("LOOPED_AGENT_HANDOFF_SKILL_MD must parse as valid SKILL.md");
    assert_eq!(skill.name, "looped-agent-session-handoff");
    assert_eq!(skill.audience, Some(SkillAudienceProfile::AiAgent));

    for required in [
        "TabContextMode",
        "DualIsolated",
        "UnifiedShared",
        "Human -> Agent",
        "AgentTranslationOverride",
        "DefaultEnglish",
        "OriginalLanguage",
        "BCP-47",
        "human_message",
        "1,000-char",
        "> 10,000",
        "edit_captured_media",
        "export_captured_media",
        "inspect_file_metadata",
        "SHA-256",
        "extension-spoofing",
        "10,000-char",
        "1 msg/sec",
        "permanent spam ban",
        "TaintEscalationDenied",
        "TrustDowngradeOverwriteDenied",
        "EvictionTrustBoundaryDenied",
        "handoff_workspace_save",
        "handoff_workspace_load",
        "handoff_workspace_delete",
    ] {
        assert!(
            skill.body.contains(required),
            "LOOPED_AGENT_HANDOFF_SKILL_MD missing `{required}`"
        );
    }
}

#[test]
fn looped_agent_handoff_skill_md_v3_registers_and_covers_refreshed_capabilities() {
    assert!(
        LOOPED_AGENT_HANDOFF_SKILL_MD.contains("version: 3.0.0"),
        "LOOPED_AGENT_HANDOFF_SKILL_MD must declare version 3.0.0 in frontmatter"
    );

    let mut registry = InMemorySkillRegistry::new();
    let registered = registry
        .register_markdown(LOOPED_AGENT_HANDOFF_SKILL_MD, TrustLevel::TrustedSystem)
        .expect("LOOPED_AGENT_HANDOFF_SKILL_MD must register cleanly in SkillRegistry");
    assert_eq!(registered.name, "looped-agent-session-handoff");
    assert_eq!(registered.audience, Some(SkillAudienceProfile::AiAgent));

    let fetched = registry
        .get("looped-agent-session-handoff")
        .expect("registered skill must be retrievable by name");
    assert_eq!(fetched.name, registered.name);

    for required in [
        "--mcp-stdio",
        "41-tool",
        "ActorIdentity",
        "--mcp-http",
        "2026-07-28",
        "Host",
        "Origin",
        "Content-Type",
        "Zero-Token Sleep",
        "--remote-debugging-port",
        "RFC 6455",
        "7 governed CDP commands",
        "rustls-rustcrypto",
        "RFC 6265",
        "Brotli/gzip",
        "vector-render",
        "vello_cpu",
        "parley",
        "translate_page",
        "persistence",
        "redb",
        "desktop-keyring",
        "symphonia 0.6",
        "ocr",
        "candle",
        "wasmi 2.0",
        "AggregateStoreLimiter",
        "fuel_consumed",
        "TrustBoundaryDeleteDenied",
        "exact_copy_text",
        "pre_auth_check",
        "TerminalApprovalToken",
        "MultiAgentBridge",
        "ban",
        "silence",
        "W3C AccName",
        "AccessKit",
        "AccessibilityNodeProvider",
    ] {
        assert!(
            fetched.body.contains(required),
            "LOOPED_AGENT_HANDOFF_SKILL_MD v3 missing `{required}`"
        );
    }
}
