use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::backend::{EngineError, WebEngineError};
use crate::semantic::{AriaRole, SemanticGraph, SemanticNode};

use super::*;
use crate::backend::{PureRustWebEngine, WebEngineBackend};
use crate::semantic::{AriaStates, BoundingBox};

struct ArcCountingTranslator {
    inner: DictionaryPageTranslator,
    calls: Arc<AtomicUsize>,
}

impl PageTranslator for ArcCountingTranslator {
    fn translate_batch(
        &self,
        segments: &[TranslationSegment],
        source_lang_hint: Option<&str>,
        target_lang: &TranslationTargetLanguage,
    ) -> Result<Vec<TranslatedSegment>, WebEngineError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner
            .translate_batch(segments, source_lang_hint, target_lang)
    }

    fn detect_language(&self, sample: &str) -> String {
        self.inner.detect_language(sample)
    }
}

fn sample_italian_graph() -> SemanticGraph {
    let mut graph = SemanticGraph::new("https://example.it/docs", "Guida");

    let mut heading = SemanticNode::new(NodeId(1), AriaRole::Heading, "Benvenuto");
    heading
        .attributes
        .insert("aria-level".to_owned(), "1".to_owned());
    heading.bounds = Some(BoundingBox {
        x: 16.0,
        y: 16.0,
        width: 300.0,
        height: 40.0,
    });

    let mut button =
        SemanticNode::new(NodeId(2), AriaRole::Button, "Accedi").with_aria_states(&AriaStates {
            required: true,
            ..AriaStates::default()
        });
    button
        .attributes
        .insert("name".to_owned(), "auth_submit_btn".to_owned());
    button.bounds = Some(BoundingBox {
        x: 16.0,
        y: 72.0,
        width: 120.0,
        height: 36.0,
    });

    let code = SemanticNode::new(
        NodeId(3),
        AriaRole::CodeBlock,
        "fn main() {\n    println!(\"Benvenuto\");\n}",
    );

    let mut link = SemanticNode::new(NodeId(4), AriaRole::Link, "https://example.it/api/v1");
    link.attributes
        .insert("href".to_owned(), "https://example.it/api/v1".to_owned());

    let identifier = SemanticNode::new(NodeId(5), AriaRole::TextBox, "user_email_address");

    let mut root = SemanticNode::new(NodeId(100), AriaRole::Document, "");
    root.children = vec![NodeId(1), NodeId(2), NodeId(3), NodeId(4), NodeId(5)];

    graph.upsert_node(root);
    graph.upsert_node(heading);
    graph.upsert_node(button);
    graph.upsert_node(code);
    graph.upsert_node(link);
    graph.upsert_node(identifier);
    graph.root_id = Some(NodeId(100));
    graph.rebuild_hash_cache();
    graph
}

#[test]
fn ai_agent_always_receives_exact_english_while_human_receives_any_bcp47() {
    let engine = WebPageTranslationEngine::with_default_dictionary();
    let italian_graph = sample_italian_graph();

    // Even if an AI agent requests Japanese, policy forces exact English (`en`).
    let ja = TranslationTargetLanguage::parse("ja").expect("valid ja");
    let ai_result = engine
        .translate_graph(
            &italian_graph,
            TranslationAudience::AiAgent,
            &ja,
            Some("it"),
        )
        .expect("AI agent translation should succeed");

    assert_eq!(ai_result.target_language, "en");
    assert_eq!(ai_result.audience, TranslationAudience::AiAgent);
    assert_eq!(ai_result.translated_graph.nodes[&NodeId(1)].text, "Welcome");
    assert_eq!(ai_result.translated_graph.nodes[&NodeId(2)].text, "Sign in");

    // NonAgenticLlm defaults to exact English when `force_english_for_ai = true`.
    let llm_result = engine
        .translate_graph(
            &italian_graph,
            TranslationAudience::NonAgenticLlm,
            &ja,
            Some("it"),
        )
        .expect("NonAgenticLlm translation should succeed");
    assert_eq!(llm_result.target_language, "en");

    // When `force_english_for_ai = false`, NonAgenticLlm honors requested target language,
    // while AiAgent STILL enforces exact English.
    let relaxed_engine =
        WebPageTranslationEngine::with_default_dictionary().with_policy(TranslationPolicy {
            force_english_for_ai: false,
            ..TranslationPolicy::default()
        });
    let english_graph = {
        let mut g = SemanticGraph::new("https://example.org", "Home");
        g.upsert_node(SemanticNode::new(NodeId(1), AriaRole::Heading, "Welcome"));
        g.upsert_node(SemanticNode::new(NodeId(2), AriaRole::Button, "Submit"));
        g.rebuild_hash_cache();
        g
    };

    let llm_ja = relaxed_engine
        .translate_graph(
            &english_graph,
            TranslationAudience::NonAgenticLlm,
            &ja,
            Some("en"),
        )
        .expect("relaxed NonAgenticLlm should translate to ja");
    assert_eq!(llm_ja.target_language, "ja");
    assert_eq!(llm_ja.translated_graph.nodes[&NodeId(1)].text, "ようこそ");

    let ai_still_en = relaxed_engine
        .translate_graph(
            &english_graph,
            TranslationAudience::AiAgent,
            &ja,
            Some("en"),
        )
        .expect("AiAgent must still force English");
    assert_eq!(ai_still_en.target_language, "en");

    // Human user can select any valid BCP-47 language (`it`, `fr`, `es`, `de`, `pt-BR`, `zh-Hans`, `ja`).
    for (tag, expected_welcome) in [
        ("it", "Benvenuto"),
        ("fr", "Bienvenue"),
        ("es", "Bienvenido"),
        ("de", "Willkommen"),
        ("pt-BR", "Bem-vindo"),
        ("zh-Hans", "欢迎"),
        ("ja", "ようこそ"),
    ] {
        let target = TranslationTargetLanguage::parse(tag).expect("valid BCP-47 tag");
        let human_res = engine
            .translate_graph(
                &english_graph,
                TranslationAudience::Human,
                &target,
                Some("en"),
            )
            .expect("human translation should succeed");
        assert_eq!(human_res.target_language, tag);
        assert_eq!(human_res.audience, TranslationAudience::Human);
        assert_eq!(
            human_res.translated_graph.nodes[&NodeId(1)].text,
            expected_welcome
        );
    }
}

#[test]
fn code_blocks_urls_and_identifiers_are_preserved_verbatim() {
    let engine = WebPageTranslationEngine::with_default_dictionary();
    let graph = sample_italian_graph();
    let en = TranslationTargetLanguage::english();

    let result = engine
        .translate_graph(&graph, TranslationAudience::AiAgent, &en, Some("it"))
        .expect("translation should succeed");

    // Code block retains exact indentation and content.
    assert_eq!(
        result.translated_graph.nodes[&NodeId(3)].text,
        "fn main() {\n    println!(\"Benvenuto\");\n}"
    );
    // Pure URL is preserved verbatim.
    assert_eq!(
        result.translated_graph.nodes[&NodeId(4)].text,
        "https://example.it/api/v1"
    );
    // Code/form identifier is preserved verbatim.
    assert_eq!(
        result.translated_graph.nodes[&NodeId(5)].text,
        "user_email_address"
    );

    let code_seg = result
        .segments
        .iter()
        .find(|s| s.node_id == 3)
        .expect("code segment");
    assert!(code_seg.preserved_verbatim);

    let url_seg = result
        .segments
        .iter()
        .find(|s| s.node_id == 4)
        .expect("url segment");
    assert!(url_seg.preserved_verbatim);

    let id_seg = result
        .segments
        .iter()
        .find(|s| s.node_id == 5)
        .expect("identifier segment");
    assert!(id_seg.preserved_verbatim);

    // 2 translated (Heading + Button), 4 preserved verbatim (CodeBlock + Link URL + Identifier + empty Document).
    assert_eq!(result.translated_count, 2);
    assert_eq!(result.preserved_verbatim_count, 4);
}

#[test]
fn reversible_segment_mapping_and_structure_preservation() {
    let engine = WebPageTranslationEngine::with_default_dictionary();
    let original = sample_italian_graph();
    let en = TranslationTargetLanguage::english();

    let result = engine
        .translate_graph(&original, TranslationAudience::Human, &en, Some("it"))
        .expect("translation should succeed");

    // Original graph is completely untouched.
    assert_eq!(original.nodes[&NodeId(1)].text, "Benvenuto");
    assert_eq!(original.nodes[&NodeId(2)].text, "Accedi");

    // Translated graph preserves node_ids, ARIA roles, attributes, children, and bounds 1-to-1.
    assert_eq!(result.translated_graph.nodes.len(), original.nodes.len());
    assert_eq!(result.translated_graph.root_id, original.root_id);
    for (&id, orig_node) in &original.nodes {
        let trans_node = &result.translated_graph.nodes[&id];
        assert_eq!(trans_node.id, orig_node.id);
        assert_eq!(trans_node.role, orig_node.role);
        assert_eq!(trans_node.attributes, orig_node.attributes);
        assert_eq!(trans_node.children, orig_node.children);
        assert_eq!(trans_node.bounds, orig_node.bounds);
    }

    // Reversible lookup helpers work for human toggle back to original language.
    assert_eq!(result.original_text_for_node(1), Some("Benvenuto"));
    assert_eq!(result.translated_text_for_node(1), Some("Welcome"));

    let restored = result.restore_original_graph();
    assert_eq!(restored, original);
    assert_eq!(restored.merkle_root_hash(), original.merkle_root_hash());
}

#[test]
fn cache_hits_on_identical_merkle_root_and_invalidates_on_dom_change() {
    let calls_ref = Arc::new(AtomicUsize::new(0));
    let engine = WebPageTranslationEngine::new(Box::new(ArcCountingTranslator {
        inner: DictionaryPageTranslator::with_builtin_glossary(),
        calls: Arc::clone(&calls_ref),
    }))
    .with_cache_capacity(2);

    let mut graph = sample_italian_graph();
    let en = TranslationTargetLanguage::english();

    // First translation -> cache miss.
    let first = engine
        .translate_graph(&graph, TranslationAudience::AiAgent, &en, Some("it"))
        .expect("first translation");
    assert!(!first.cache_hit);
    assert_eq!(calls_ref.load(Ordering::SeqCst), 1);

    // Second translation of identical graph -> cache hit (0 extra translator calls).
    let second = engine
        .translate_graph(&graph, TranslationAudience::Human, &en, Some("it"))
        .expect("second translation");
    assert!(second.cache_hit);
    assert_eq!(second.audience, TranslationAudience::Human);
    assert_eq!(calls_ref.load(Ordering::SeqCst), 1);

    // Mutating DOM changes Merkle root hash -> cache miss.
    graph.upsert_node(SemanticNode::new(NodeId(2), AriaRole::Button, "Invia"));
    let third = engine
        .translate_graph(&graph, TranslationAudience::AiAgent, &en, Some("it"))
        .expect("third translation after DOM change");
    assert!(!third.cache_hit);
    assert_eq!(third.translated_graph.nodes[&NodeId(2)].text, "Submit");
    assert_eq!(calls_ref.load(Ordering::SeqCst), 2);
    assert_eq!(engine.cache_len(), 2);

    // Third distinct entry evicts LRU entry so cache remains bounded at capacity 2.
    let fr = TranslationTargetLanguage::parse("fr").expect("valid fr");
    let _ = engine
        .translate_graph(&graph, TranslationAudience::Human, &fr, Some("it"))
        .expect("fr translation");
    assert_eq!(engine.cache_len(), 2);
}

#[test]
fn invalid_bcp47_tags_rejected_and_control_bidi_sanitized() {
    for invalid in [
        "",
        "   ",
        "en us",
        "en\n",
        "en\x00",
        "en\u{202E}",
        "-en",
        "en-",
        "en--US",
        "123",
        "e",
        "english",
        "en_US",
        "en-x",
        "en-123456789",
        "en-us-extra-subtag-making-this-way-too-long-exceeding-sixty-four-bytes-total",
    ] {
        assert!(
            TranslationTargetLanguage::parse(invalid).is_err(),
            "expected invalid BCP-47 tag {invalid:?} to be rejected"
        );
    }

    for (raw, canonical) in [
        ("EN", "en"),
        ("it", "it"),
        ("pt-br", "pt-BR"),
        ("zh-hans", "zh-Hans"),
        ("zh-hant-tw", "zh-Hant-TW"),
        ("es-419", "es-419"),
        ("en-US-x-custom", "en-US-x-custom"),
    ] {
        let parsed = TranslationTargetLanguage::parse(raw).expect("valid BCP-47 tag");
        assert_eq!(parsed.as_str(), canonical);
    }

    // Control and bidi override characters (Trojan Source) are stripped before translation.
    let mut graph = SemanticGraph::new("https://example.it", "Test");
    graph.upsert_node(SemanticNode::new(
        NodeId(1),
        AriaRole::Paragraph,
        "\u{202E}Benvenuto\x00\u{2066}",
    ));
    graph.rebuild_hash_cache();

    let engine = WebPageTranslationEngine::with_default_dictionary();
    let en = TranslationTargetLanguage::english();
    let result = engine
        .translate_graph(&graph, TranslationAudience::AiAgent, &en, Some("it"))
        .expect("sanitized translation should succeed");

    assert_eq!(result.translated_graph.nodes[&NodeId(1)].text, "Welcome");
    assert_eq!(result.segments[0].original_text, "Benvenuto");
    assert!(!result.segments[0].original_text.contains('\u{202E}'));
    assert!(!result.segments[0].original_text.contains('\x00'));
}

#[test]
fn passthrough_translator_and_policy_limits_work() {
    let mut graph = SemanticGraph::new("https://example.org", "Demo");
    graph.upsert_node(SemanticNode::new(NodeId(1), AriaRole::Heading, "Hello"));
    graph.upsert_node(SemanticNode::new(NodeId(2), AriaRole::Paragraph, "World"));
    graph.rebuild_hash_cache();

    let passthrough = WebPageTranslationEngine::new(Box::new(PassthroughPageTranslator::new()));
    let it = TranslationTargetLanguage::parse("it").expect("valid it");
    let res = passthrough
        .translate_graph(&graph, TranslationAudience::Human, &it, None)
        .expect("passthrough translation");
    assert_eq!(res.target_language, "it");
    assert_eq!(res.source_language, "en");
    assert_eq!(res.translated_count, 0);
    assert_eq!(res.preserved_verbatim_count, 2);

    // Enforce `max_segments`.
    let tight_segments =
        WebPageTranslationEngine::with_default_dictionary().with_policy(TranslationPolicy {
            max_segments: 1,
            ..TranslationPolicy::default()
        });
    assert!(matches!(
        tight_segments.translate_graph(&graph, TranslationAudience::AiAgent, &it, None),
        Err(EngineError::TranslationError(_))
    ));

    // Enforce `max_total_bytes`.
    let tight_bytes =
        WebPageTranslationEngine::with_default_dictionary().with_policy(TranslationPolicy {
            max_total_bytes: 4,
            ..TranslationPolicy::default()
        });
    assert!(matches!(
        tight_bytes.translate_graph(&graph, TranslationAudience::AiAgent, &it, None),
        Err(EngineError::TranslationError(_))
    ));
}

#[test]
fn pure_rust_web_engine_helper_translates_loaded_page() {
    let mut web_engine = PureRustWebEngine::new();
    web_engine.load_html(
        "https://example.it/login",
        r#"<html><head><title>Accesso</title></head><body>
            <h1>Benvenuto</h1>
            <button name="login_btn">Accedi</button>
            <pre><code>let x = 42;</code></pre>
        </body></html>"#,
    );

    let translator = WebPageTranslationEngine::with_default_dictionary();
    let fr = TranslationTargetLanguage::parse("fr").expect("valid fr");

    // AI Agent helper call forces English.
    let ai_res = web_engine
        .translate_semantic_graph(&translator, TranslationAudience::AiAgent, &fr, Some("it"))
        .expect("engine helper translation should succeed");
    assert_eq!(ai_res.target_language, "en");
    assert!(
        ai_res
            .translated_graph
            .nodes
            .values()
            .any(|n| n.role == AriaRole::Heading && n.text == "Welcome")
    );
    assert!(
        ai_res
            .translated_graph
            .nodes
            .values()
            .any(|n| n.role == AriaRole::Button && n.text == "Sign in")
    );
    assert!(
        ai_res
            .translated_graph
            .nodes
            .values()
            .any(|n| n.role == AriaRole::CodeBlock && n.text.contains("let x = 42;"))
    );

    // Original engine graph remains untouched in Italian.
    let orig = web_engine.extract_semantic_graph();
    assert!(
        orig.nodes
            .values()
            .any(|n| n.role == AriaRole::Heading && n.text == "Benvenuto")
    );

    // Verify `BTreeMap` attribute preservation on button.
    let orig_btn = orig
        .nodes
        .values()
        .find(|n| n.role == AriaRole::Button)
        .expect("button node");
    let trans_btn = &ai_res.translated_graph.nodes[&orig_btn.id];
    assert_eq!(trans_btn.attributes, orig_btn.attributes);
    assert_eq!(
        trans_btn.attributes.get("name").map(String::as_str),
        Some("login_btn")
    );
}

#[test]
fn custom_translator_cannot_overwrite_non_translatable_segments() {
    struct OverwritingTranslator;
    impl PageTranslator for OverwritingTranslator {
        fn translate_batch(
            &self,
            segments: &[TranslationSegment],
            _source_lang_hint: Option<&str>,
            target_lang: &TranslationTargetLanguage,
        ) -> Result<Vec<TranslatedSegment>, WebEngineError> {
            Ok(segments
                .iter()
                .map(|s| TranslatedSegment {
                    node_id: s.node_id,
                    source_language: "it".to_owned(),
                    target_language: target_lang.as_str().to_owned(),
                    original_text: s.original_text.clone(),
                    translated_text: "OVERWRITTEN".to_owned(),
                    preserved_verbatim: false,
                })
                .collect())
        }

        fn detect_language(&self, _sample: &str) -> String {
            "it".to_owned()
        }
    }

    let engine = WebPageTranslationEngine::new(Box::new(OverwritingTranslator));
    let graph = sample_italian_graph();
    let en = TranslationTargetLanguage::english();

    let res = engine
        .translate_graph(&graph, TranslationAudience::AiAgent, &en, Some("it"))
        .expect("translation should enforce verbatim guard");

    // Translatable nodes were translated.
    assert_eq!(res.translated_graph.nodes[&NodeId(1)].text, "OVERWRITTEN");
    // Non-translatable code, URL, and identifier nodes remained strictly verbatim.
    assert_eq!(
        res.translated_graph.nodes[&NodeId(3)].text,
        "fn main() {\n    println!(\"Benvenuto\");\n}"
    );
    assert_eq!(
        res.translated_graph.nodes[&NodeId(4)].text,
        "https://example.it/api/v1"
    );
    assert_eq!(
        res.translated_graph.nodes[&NodeId(5)].text,
        "user_email_address"
    );
}

#[test]
fn agent_override_defaults_to_english_and_rejects_untrusted_self_override() {
    let engine = WebPageTranslationEngine::with_default_dictionary();
    let italian_graph = sample_italian_graph();
    let fr = TranslationTargetLanguage::parse("fr").expect("valid fr");

    // 1. Default policy / DefaultEnglish keeps AI agents in exact English (`en`).
    let default_override = AuthorizedAgentTranslationOverride::default_english();
    let default_res = engine
        .translate_graph_for_agent(&italian_graph, &default_override, Some("it"))
        .expect("default agent translation should succeed");
    assert_eq!(default_res.target_language, "en");
    assert_eq!(default_res.audience, TranslationAudience::AiAgent);
    assert_eq!(
        default_res.translated_graph.nodes[&NodeId(1)].text,
        "Welcome"
    );

    // 2. PolicyDefault provenance ignores custom overrides fail-closed in policy resolution.
    let policy = TranslationPolicy::default();
    assert_eq!(
        policy.resolve_target_with_override(
            TranslationAudience::AiAgent,
            &fr,
            &AgentTranslationOverride::OriginalLanguage,
            TranslationOverrideProvenance::PolicyDefault,
        ),
        ResolvedTranslationTarget::TargetLanguage(TranslationTargetLanguage::english())
    );
    assert_eq!(
        policy.resolve_target_with_override(
            TranslationAudience::AiAgent,
            &fr,
            &AgentTranslationOverride::UserRequestedLanguage(fr.clone()),
            TranslationOverrideProvenance::UntrustedWebContent,
        ),
        ResolvedTranslationTarget::TargetLanguage(TranslationTargetLanguage::english())
    );

    // 3. UntrustedWebContent provenance cannot authorize custom overrides.
    assert!(
        AgentTranslationOverride::OriginalLanguage
            .authorize(TranslationOverrideProvenance::UntrustedWebContent)
            .is_err()
    );
    assert!(
        AgentTranslationOverride::UserRequestedLanguage(fr.clone())
            .authorize(TranslationOverrideProvenance::UntrustedWebContent)
            .is_err()
    );
    assert!(
        AgentTranslationOverride::OriginalLanguage
            .authorize(TranslationOverrideProvenance::PolicyDefault)
            .is_err()
    );

    // 4. Engine fails closed when untrusted web content attempts to self-override AI agent target.
    let untrusted_orig = engine.translate_graph_with_override(
        &italian_graph,
        TranslationAudience::AiAgent,
        &fr,
        &AgentTranslationOverride::OriginalLanguage,
        TranslationOverrideProvenance::UntrustedWebContent,
        Some("it"),
    );
    assert!(matches!(
        untrusted_orig,
        Err(EngineError::TranslationError(_))
    ));

    let untrusted_lang = engine.translate_graph_with_override(
        &italian_graph,
        TranslationAudience::AiAgent,
        &fr,
        &AgentTranslationOverride::UserRequestedLanguage(fr.clone()),
        TranslationOverrideProvenance::UntrustedWebContent,
        Some("it"),
    );
    assert!(matches!(
        untrusted_lang,
        Err(EngineError::TranslationError(_))
    ));
}

#[test]
fn agent_explicit_user_override_supports_original_language_passthrough() {
    let calls_ref = Arc::new(AtomicUsize::new(0));
    let engine = WebPageTranslationEngine::new(Box::new(ArcCountingTranslator {
        inner: DictionaryPageTranslator::with_builtin_glossary(),
        calls: Arc::clone(&calls_ref),
    }));
    let italian_graph = sample_italian_graph();

    let orig_override = AuthorizedAgentTranslationOverride::user_requested_original_language();
    let res = engine
        .translate_graph_for_agent(&italian_graph, &orig_override, Some("it"))
        .expect("explicit user original-language override should succeed");

    assert_eq!(res.audience, TranslationAudience::AiAgent);
    assert_eq!(res.source_language, "it");
    assert_eq!(res.target_language, "it");
    assert_eq!(res.translated_count, 0);
    assert_eq!(res.preserved_verbatim_count, italian_graph.nodes.len());
    assert_eq!(res.translated_graph.nodes[&NodeId(1)].text, "Benvenuto");
    assert_eq!(res.translated_graph.nodes[&NodeId(2)].text, "Accedi");
    // OriginalLanguage passthrough does not invoke translator translate_batch.
    assert_eq!(calls_ref.load(Ordering::SeqCst), 0);
}

#[test]
fn agent_explicit_user_override_supports_validated_bcp47_and_rejects_invalid() {
    let engine = WebPageTranslationEngine::with_default_dictionary();
    let english_graph = {
        let mut g = SemanticGraph::new("https://example.org", "Home");
        g.upsert_node(SemanticNode::new(NodeId(1), AriaRole::Heading, "Welcome"));
        g.upsert_node(SemanticNode::new(NodeId(2), AriaRole::Button, "Submit"));
        g.rebuild_hash_cache();
        g
    };

    for (raw_tag, canonical_tag, expected_heading, expected_button) in [
        ("fr", "fr", "Bienvenue", "Envoyer"),
        ("ja", "ja", "ようこそ", "送信"),
        ("pt-br", "pt-BR", "Bem-vindo", "Enviar"),
    ] {
        let authorized = AuthorizedAgentTranslationOverride::user_requested_language(raw_tag)
            .expect("valid BCP-47 tag should authorize");
        let res = engine
            .translate_graph_for_agent(&english_graph, &authorized, Some("en"))
            .expect("agent translation with user BCP-47 override should succeed");

        assert_eq!(res.audience, TranslationAudience::AiAgent);
        assert_eq!(res.target_language, canonical_tag);
        assert_eq!(
            res.translated_graph.nodes[&NodeId(1)].text,
            expected_heading
        );
        assert_eq!(res.translated_graph.nodes[&NodeId(2)].text, expected_button);
    }

    // Invalid BCP-47 tags are rejected fail-closed.
    for invalid in ["", "en us", "fr\u{202E}", "english", "en-x", "ja_JP"] {
        assert!(
            AgentTranslationOverride::user_requested_language(invalid).is_err(),
            "expected invalid tag {invalid:?} to fail"
        );
        assert!(
            AuthorizedAgentTranslationOverride::user_requested_language(invalid).is_err(),
            "expected invalid tag {invalid:?} to fail"
        );
    }
}

#[test]
fn agent_override_cache_keys_are_isolated_across_en_original_and_bcp47() {
    let calls_ref = Arc::new(AtomicUsize::new(0));
    let engine = WebPageTranslationEngine::new(Box::new(ArcCountingTranslator {
        inner: DictionaryPageTranslator::with_builtin_glossary(),
        calls: Arc::clone(&calls_ref),
    }))
    .with_cache_capacity(8);

    let english_graph = {
        let mut g = SemanticGraph::new("https://example.org", "Home");
        g.upsert_node(SemanticNode::new(NodeId(1), AriaRole::Heading, "Welcome"));
        g.upsert_node(SemanticNode::new(NodeId(2), AriaRole::Button, "Sign in"));
        g.rebuild_hash_cache();
        g
    };

    // 1. Default English -> miss (1 translator call).
    let en_override = AuthorizedAgentTranslationOverride::default_english();
    let res_en = engine
        .translate_graph_for_agent(&english_graph, &en_override, Some("en"))
        .expect("en");
    assert!(!res_en.cache_hit);
    assert_eq!(res_en.target_language, "en");
    assert_eq!(calls_ref.load(Ordering::SeqCst), 1);

    // 2. OriginalLanguage -> distinct cache key (miss, 0 extra translator calls).
    let orig_override = AuthorizedAgentTranslationOverride::user_requested_original_language();
    let res_orig = engine
        .translate_graph_for_agent(&english_graph, &orig_override, Some("en"))
        .expect("original");
    assert!(!res_orig.cache_hit);
    assert_eq!(res_orig.translated_graph.nodes[&NodeId(1)].text, "Welcome");
    assert_eq!(calls_ref.load(Ordering::SeqCst), 1);

    // Second OriginalLanguage call -> cache hit!
    let res_orig_hit = engine
        .translate_graph_for_agent(&english_graph, &orig_override, Some("en"))
        .expect("original hit");
    assert!(res_orig_hit.cache_hit);

    // 3. Explicit French override -> distinct cache key (miss, 2nd translator call).
    let fr_override =
        AuthorizedAgentTranslationOverride::user_requested_language("fr").expect("fr");
    let res_fr = engine
        .translate_graph_for_agent(&english_graph, &fr_override, Some("en"))
        .expect("fr");
    assert!(!res_fr.cache_hit);
    assert_eq!(res_fr.target_language, "fr");
    assert_eq!(res_fr.translated_graph.nodes[&NodeId(1)].text, "Bienvenue");
    assert_eq!(calls_ref.load(Ordering::SeqCst), 2);

    // 4. Default English again -> cache hit, unaffected by French or OriginalLanguage entries!
    let res_en_hit = engine
        .translate_graph_for_agent(&english_graph, &en_override, Some("en"))
        .expect("en hit");
    assert!(res_en_hit.cache_hit);
    assert_eq!(res_en_hit.target_language, "en");
    assert_eq!(
        res_en_hit.translated_graph.nodes[&NodeId(1)].text,
        "Welcome"
    );
    assert_eq!(calls_ref.load(Ordering::SeqCst), 2);
    assert_eq!(engine.cache_len(), 3);
}

#[cfg(feature = "js")]
#[test]
fn deserialized_semantic_graph_preserves_translate_no_notranslate_and_code_ancestors() {
    let mut graph = SemanticGraph::new("https://example.it/docs", "Guida");

    let mut root = SemanticNode::new(NodeId(1), AriaRole::Document, "");
    root.children = vec![NodeId(10), NodeId(20), NodeId(30), NodeId(40)];

    // <div translate="no"><p>Benvenuto</p></div>
    let mut translate_no_div = SemanticNode::new(NodeId(10), AriaRole::Generic, "");
    translate_no_div
        .attributes
        .insert("tag".to_owned(), "div".to_owned());
    translate_no_div
        .attributes
        .insert("translate".to_owned(), "no".to_owned());
    translate_no_div.children = vec![NodeId(11)];
    let translate_no_child = SemanticNode::new(NodeId(11), AriaRole::Paragraph, "Benvenuto");

    // <span class="badge notranslate"><p>Accedi</p></span>
    let mut notranslate_span = SemanticNode::new(NodeId(20), AriaRole::Generic, "");
    notranslate_span
        .attributes
        .insert("tag".to_owned(), "span".to_owned());
    notranslate_span
        .attributes
        .insert("class".to_owned(), "badge notranslate".to_owned());
    notranslate_span.children = vec![NodeId(21)];
    let notranslate_child = SemanticNode::new(NodeId(21), AriaRole::Paragraph, "Accedi");

    // <code><span>Benvenuto</span></code>
    let mut code_ancestor = SemanticNode::new(NodeId(30), AriaRole::Generic, "");
    code_ancestor
        .attributes
        .insert("tag".to_owned(), "code".to_owned());
    code_ancestor.children = vec![NodeId(31)];
    let code_child = SemanticNode::new(NodeId(31), AriaRole::Generic, "Benvenuto");

    // Translatable sibling control node.
    let translatable_sibling = SemanticNode::new(NodeId(40), AriaRole::Paragraph, "Benvenuto");

    graph.upsert_node(root);
    graph.upsert_node(translate_no_div);
    graph.upsert_node(translate_no_child);
    graph.upsert_node(notranslate_span);
    graph.upsert_node(notranslate_child);
    graph.upsert_node(code_ancestor);
    graph.upsert_node(code_child);
    graph.upsert_node(translatable_sibling);
    graph.root_id = Some(NodeId(1));

    let json = serde_json::to_string(&graph).expect("serialize graph");
    let deserialized: SemanticGraph = serde_json::from_str(&json).expect("deserialize graph");

    assert_eq!(deserialized.parent_of(NodeId(11)), Some(NodeId(10)));
    assert_eq!(deserialized.parent_of(NodeId(21)), Some(NodeId(20)));
    assert_eq!(deserialized.parent_of(NodeId(31)), Some(NodeId(30)));
    assert_eq!(deserialized.parent_of(NodeId(40)), Some(NodeId(1)));

    let policy = TranslationPolicy::default();
    assert!(
        !text::is_node_translatable_in_graph(&deserialized, NodeId(11), "Benvenuto", &policy),
        "descendant of translate=\"no\" must be excluded after deserialization"
    );
    assert!(
        !text::is_node_translatable_in_graph(&deserialized, NodeId(21), "Accedi", &policy),
        "descendant of .notranslate must be excluded after deserialization"
    );
    assert!(
        !text::is_node_translatable_in_graph(&deserialized, NodeId(31), "Benvenuto", &policy),
        "descendant of <code> must be excluded after deserialization"
    );
    assert!(
        text::is_node_translatable_in_graph(&deserialized, NodeId(40), "Benvenuto", &policy),
        "normal sibling text node must remain translatable after deserialization"
    );

    let engine = WebPageTranslationEngine::with_default_dictionary();
    let en = TranslationTargetLanguage::english();
    let res = engine
        .translate_graph(&deserialized, TranslationAudience::AiAgent, &en, Some("it"))
        .expect("translation of deserialized graph should succeed");
    assert_eq!(res.translated_graph.nodes[&NodeId(11)].text, "Benvenuto");
    assert_eq!(res.translated_graph.nodes[&NodeId(21)].text, "Accedi");
    assert_eq!(res.translated_graph.nodes[&NodeId(31)].text, "Benvenuto");
    assert_eq!(res.translated_graph.nodes[&NodeId(40)].text, "Welcome");
}
