use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use web_engine::{
    AriaRole, DictionaryPageTranslator, DomDocument, LayoutBoundsMap, NodeId, PageTranslator,
    ResolvedTranslationTarget, SemanticGraph, SemanticNode, TranslatedSegment, TranslationAudience,
    TranslationSegment, TranslationTargetLanguage, WebEngineError, WebPageTranslationEngine,
    extract_semantic_graph_from_dom,
};

struct CountingDictionaryTranslator {
    inner: DictionaryPageTranslator,
    calls: Arc<AtomicUsize>,
}

impl PageTranslator for CountingDictionaryTranslator {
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

#[test]
fn dom_extraction_preserves_translate_guards_across_elided_wrappers_and_html_root() {
    let html = r#"<html translate="yes"><body>
        <p id="prose">Benvenuto</p>
        <div class="hero notranslate accent"><p id="brand">Benvenuto</p><button id="cta">Accedi</button></div>
        <section id="locked" translate="NO">
            <p id="locked-p">Benvenuto</p>
            <div translate="YES"><p id="unlocked-p">Benvenuto</p></div>
            <p id="empty-yes" translate="">Accedi</p>
            <p id="invalid-inherit" translate="maybe">Accedi</p>
        </section>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let graph =
        extract_semantic_graph_from_dom("https://example.it/docs", &doc, &LayoutBoundsMap::new());

    let by_id = |id: &str| {
        graph
            .nodes
            .values()
            .find(|n| n.attributes.get("id").map(String::as_str) == Some(id))
            .expect("expected extracted node by id")
    };

    // `.notranslate` emits `translate="no"` without leaking arbitrary CSS classes.
    assert!(!by_id("brand").attributes.contains_key("class"));
    assert_eq!(
        by_id("brand")
            .attributes
            .get("translate")
            .map(String::as_str),
        Some("no")
    );
    assert_eq!(
        by_id("cta").attributes.get("translate").map(String::as_str),
        Some("no")
    );
    assert_eq!(
        by_id("locked-p")
            .attributes
            .get("translate")
            .map(String::as_str),
        Some("no")
    );
    assert_eq!(
        by_id("unlocked-p")
            .attributes
            .get("translate")
            .map(String::as_str),
        Some("yes")
    );
    assert_eq!(
        by_id("empty-yes")
            .attributes
            .get("translate")
            .map(String::as_str),
        Some("yes")
    );
    assert_eq!(
        by_id("invalid-inherit")
            .attributes
            .get("translate")
            .map(String::as_str),
        Some("no")
    );

    let engine = WebPageTranslationEngine::with_default_dictionary();
    let en = TranslationTargetLanguage::english();
    let res = engine
        .translate_graph(&graph, TranslationAudience::Human, &en, Some("it"))
        .expect("translation should succeed");

    let text_by_id = |id: &str| {
        res.translated_graph
            .nodes
            .values()
            .find(|n| n.attributes.get("id").map(String::as_str) == Some(id))
            .expect("expected translated node")
            .text
            .as_str()
    };

    assert_eq!(text_by_id("prose"), "Welcome");
    assert_eq!(text_by_id("brand"), "Benvenuto");
    assert_eq!(text_by_id("cta"), "Accedi");
    assert_eq!(text_by_id("locked-p"), "Benvenuto");
    assert_eq!(text_by_id("unlocked-p"), "Welcome");
    assert_eq!(text_by_id("empty-yes"), "Sign in");
    assert_eq!(text_by_id("invalid-inherit"), "Accedi");

    // Verify `<html translate="no">` propagates across `<body>` into descendants.
    let doc_root_no = DomDocument::parse_html(
        r#"<html translate="no"><body><p id="p1">Benvenuto</p><p id="p2" translate="yes">Benvenuto</p></body></html>"#,
    );
    let graph_root_no = extract_semantic_graph_from_dom(
        "https://example.it/root-no",
        &doc_root_no,
        &LayoutBoundsMap::new(),
    );
    let res_root_no = engine
        .translate_graph(&graph_root_no, TranslationAudience::Human, &en, Some("it"))
        .expect("root-no translation should succeed");
    let root_text = |id: &str| {
        res_root_no
            .translated_graph
            .nodes
            .values()
            .find(|n| n.attributes.get("id").map(String::as_str) == Some(id))
            .expect("node")
            .text
            .as_str()
    };
    assert_eq!(root_text("p1"), "Benvenuto");
    assert_eq!(root_text("p2"), "Welcome");
}

#[test]
fn dom_extracted_kbd_samp_var_emit_data_tag_and_stay_verbatim() {
    let html = r#"<html><body>
        <p id="prose">Benvenuto</p>
        <div><kbd id="k1">Accedi</kbd><samp id="s1">Benvenuto</samp><var id="v1">Invia</var></div>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let graph =
        extract_semantic_graph_from_dom("https://example.it/code", &doc, &LayoutBoundsMap::new());

    for (id, expected_tag) in [("k1", "kbd"), ("s1", "samp"), ("v1", "var")] {
        let node = graph
            .nodes
            .values()
            .find(|n| n.attributes.get("id").map(String::as_str) == Some(id))
            .expect("expected inline code node");
        assert_eq!(node.role, AriaRole::Generic);
        assert_eq!(
            node.attributes.get("data-tag").map(String::as_str),
            Some(expected_tag)
        );
    }

    let engine = WebPageTranslationEngine::with_default_dictionary();
    let en = TranslationTargetLanguage::english();
    let res = engine
        .translate_graph(&graph, TranslationAudience::Human, &en, Some("it"))
        .expect("translation should succeed");

    let text_by_id = |id: &str| {
        res.translated_graph
            .nodes
            .values()
            .find(|n| n.attributes.get("id").map(String::as_str) == Some(id))
            .expect("node")
            .text
            .as_str()
    };
    assert_eq!(text_by_id("prose"), "Welcome");
    assert_eq!(text_by_id("k1"), "Accedi");
    assert_eq!(text_by_id("s1"), "Benvenuto");
    assert_eq!(text_by_id("v1"), "Invia");
}

#[test]
fn manual_graph_inherits_ancestor_translate_guards_via_parent_of() {
    let mut graph = SemanticGraph::new("https://example.it/manual", "Manual");

    let mut container = SemanticNode::new(NodeId(1), AriaRole::Region, "");
    container
        .attributes
        .insert("class".to_owned(), "card notranslate".to_owned());
    container.children = vec![NodeId(2), NodeId(3)];

    let inherited_child = SemanticNode::new(NodeId(2), AriaRole::Paragraph, "Benvenuto");

    let mut override_child = SemanticNode::new(NodeId(3), AriaRole::Paragraph, "Accedi");
    override_child
        .attributes
        .insert("translate".to_owned(), "yes".to_owned());
    override_child.children = vec![NodeId(4)];

    let override_grandchild = SemanticNode::new(NodeId(4), AriaRole::Button, "Invia");

    graph.upsert_node(container);
    graph.upsert_node(inherited_child);
    graph.upsert_node(override_child);
    graph.upsert_node(override_grandchild);
    graph.root_id = Some(NodeId(1));
    graph.rebuild_hash_cache();

    let engine = WebPageTranslationEngine::with_default_dictionary();
    let en = TranslationTargetLanguage::english();
    let res = engine
        .translate_graph(&graph, TranslationAudience::Human, &en, Some("it"))
        .expect("translation should succeed");

    assert_eq!(res.translated_graph.nodes[&NodeId(2)].text, "Benvenuto");
    assert_eq!(res.translated_graph.nodes[&NodeId(3)].text, "Sign in");
    assert_eq!(res.translated_graph.nodes[&NodeId(4)].text, "Submit");
}

#[test]
fn target_language_cache_key_includes_source_hint_and_avoids_stale_hits() {
    let en = TranslationTargetLanguage::english();
    let target = ResolvedTranslationTarget::TargetLanguage(en.clone());

    assert_eq!(target.cache_key_tag(None), "en:auto");
    assert_eq!(target.cache_key_tag(Some("")), "en:auto");
    assert_eq!(target.cache_key_tag(Some("   ")), "en:auto");
    assert_eq!(target.cache_key_tag(Some("fr")), "en:fr");
    assert_eq!(target.cache_key_tag(Some("it")), "en:it");
    assert_ne!(target.cache_key_tag(None), target.cache_key_tag(Some("fr")));

    let calls = Arc::new(AtomicUsize::new(0));
    let engine = WebPageTranslationEngine::new(Box::new(CountingDictionaryTranslator {
        inner: DictionaryPageTranslator::with_builtin_glossary(),
        calls: Arc::clone(&calls),
    }))
    .with_cache_capacity(8);

    let mut graph = SemanticGraph::new("https://example.fr/docs", "Docs");
    graph.upsert_node(SemanticNode::new(NodeId(1), AriaRole::Heading, "Bonjour"));
    graph.rebuild_hash_cache();

    let res_auto = engine
        .translate_graph(&graph, TranslationAudience::Human, &en, None)
        .expect("auto hint translation");
    assert!(!res_auto.cache_hit);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Retrying with an explicit source hint must miss the `en:auto` entry.
    let res_fr = engine
        .translate_graph(&graph, TranslationAudience::Human, &en, Some("fr"))
        .expect("explicit fr hint translation");
    assert!(!res_fr.cache_hit);
    assert_eq!(res_fr.source_language, "fr");
    assert_eq!(res_fr.translated_graph.nodes[&NodeId(1)].text, "Hello");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(engine.cache_len(), 2);

    // Repeating with the same canonical hint ("FR" -> "fr") hits the cache.
    let res_fr_hit = engine
        .translate_graph(&graph, TranslationAudience::Human, &en, Some("FR"))
        .expect("canonicalized fr hint cache hit");
    assert!(res_fr_hit.cache_hit);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
