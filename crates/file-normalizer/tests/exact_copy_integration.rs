//! End-to-end integration tests for exact copy/selection, full-page select-all,
//! explicit non-rendering/invisible character markers, and automatic untruncated
//! artifact export above [`file_normalizer::MAX_INLINE_AGENT_COPY_CHARS`].

use std::fs;
use std::path::PathBuf;

use file_normalizer::{
    AgentCopyPayload, ExactCopyExportConfig, ExactCopyScope, MAX_INLINE_AGENT_COPY_CHARS,
    extract_exact_copy_from_dom, extract_exact_copy_from_html, prepare_agent_copy_payload,
    prepare_agent_copy_payload_default,
};
use web_engine::{DomNodeData, PureRustWebEngine};

fn temp_export_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "rust_browser_exact_copy_int_{label}_{}_{nanos}",
        std::process::id()
    ))
}

#[test]
fn full_page_select_all_and_subtree_selection_preserve_exact_indentation_and_invisible_chars() {
    let html = concat!(
        "<!DOCTYPE html><html><head><title>Code &amp; Hidden</title><style>.x{color:red}</style></head>",
        "<body>",
        "<h1>Report</h1>",
        "<pre id=\"py\">def parse(s):\n    if s:\n        return s\t# keep tab\n    return None</pre>",
        "<pre id=\"yaml\">root:\n  nested:\n    - item\u{00A0}one\n    - item\u{200B}two</pre>",
        "<p id=\"bidi\">safe\u{202E}txet</p>",
        "<script>var ignored = true;</script>",
        "</body></html>"
    );

    let mut engine = PureRustWebEngine::new();
    engine.load_html("https://example.org/code", html);

    // 1. Full-page select-all via PureRustWebEngine + DomDocument.
    let select_all_raw = engine.extract_select_all_exact_text();
    assert!(select_all_raw.contains("Report"));
    assert!(
        select_all_raw
            .contains("def parse(s):\n    if s:\n        return s\t# keep tab\n    return None")
    );
    assert!(
        select_all_raw.contains("root:\n  nested:\n    - item\u{00A0}one\n    - item\u{200B}two")
    );
    assert!(select_all_raw.contains("safe\u{202E}txet"));
    assert!(!select_all_raw.contains("ignored"));
    assert!(!select_all_raw.contains("color:red"));

    // 2. ExactCopyDocument from DOM full-page select-all.
    let full_doc = extract_exact_copy_from_dom(
        engine.dom(),
        ExactCopyScope::FullPageSelectAll,
        None,
        Some("https://example.org/code".to_owned()),
    );
    assert_eq!(full_doc.raw_text, select_all_raw);
    assert!(full_doc.marked_text.contains("[TAB]"));
    assert!(full_doc.marked_text.contains("[NBSP]"));
    assert!(full_doc.marked_text.contains("[ZWSP]"));
    assert!(full_doc.marked_text.contains("[BIDI:RLO:U+202E]"));
    assert_eq!(full_doc.non_rendering_summary.tab_count, 1);
    assert_eq!(full_doc.non_rendering_summary.nbsp_count, 1);
    assert_eq!(full_doc.non_rendering_summary.zero_width_count, 1);
    assert_eq!(full_doc.non_rendering_summary.bidi_control_count, 1);
    assert!(full_doc.non_rendering_summary.has_hidden_security_chars());

    // 3. Subtree selection for the Python <pre> node preserves 100% exact whitespace.
    let py_node_id = engine
        .dom()
        .nodes
        .iter()
        .find_map(|n| match &n.data {
            DomNodeData::Element(el) if el.attr("id") == Some("py") => Some(n.id),
            _ => None,
        })
        .expect("py pre node should exist");
    let py_doc = extract_exact_copy_from_dom(
        engine.dom(),
        ExactCopyScope::Selection,
        Some(py_node_id),
        Some("https://example.org/code#py".to_owned()),
    );
    assert_eq!(
        py_doc.raw_text,
        "def parse(s):\n    if s:\n        return s\t# keep tab\n    return None"
    );
    assert_eq!(
        engine.extract_selection_exact_text(py_node_id).as_deref(),
        Some(py_doc.raw_text.as_str())
    );
}

#[test]
fn large_html_select_all_over_10000_chars_auto_exports_untruncated_round_trip() {
    let dir = temp_export_dir("html_large");
    let line = "    fn step(idx: usize) -> usize {\tidx + 1 }\n";
    let repeated = line.repeat(260); // > 11,000 chars
    assert!(repeated.chars().count() > MAX_INLINE_AGENT_COPY_CHARS);

    let html = format!("<html><body><pre>{repeated}</pre></body></html>");
    let doc = extract_exact_copy_from_html(
        &html,
        ExactCopyScope::FullPageSelectAll,
        Some("https://example.org/large".to_owned()),
    );
    assert_eq!(doc.raw_text, repeated);

    let payload = prepare_agent_copy_payload_default(doc, &dir).expect("export should succeed");
    match payload {
        AgentCopyPayload::ExportedArtifact(artifact) => {
            assert!(!artifact.truncated);
            assert_eq!(artifact.stats.char_count, repeated.chars().count());
            assert_eq!(artifact.non_rendering_summary.tab_count, 260);

            let raw_on_disk =
                fs::read_to_string(&artifact.raw_artifact_path).expect("read raw file");
            assert_eq!(raw_on_disk, repeated);

            let marked_on_disk = fs::read_to_string(
                artifact
                    .marked_artifact_path
                    .as_ref()
                    .expect("marked artifact"),
            )
            .expect("read marked file");
            assert!(marked_on_disk.contains("[TAB]"));
            assert!(marked_on_disk.contains("[LF]\n"));
        }
        AgentCopyPayload::Inline(_) => panic!("expected auto-export for >10,000 char page"),
    }

    // Verify configurable export without marked file also works cleanly.
    let raw_only_dir = temp_export_dir("raw_only");
    let doc2 = extract_exact_copy_from_html(&html, ExactCopyScope::CodeBlock, None);
    let cfg = ExactCopyExportConfig {
        include_marked_artifact: false,
        artifact_prefix: "custom_agent_copy".to_owned(),
        ..ExactCopyExportConfig::default()
    };
    let payload2 = prepare_agent_copy_payload(doc2, &raw_only_dir, &cfg).expect("raw-only export");
    match payload2 {
        AgentCopyPayload::ExportedArtifact(artifact) => {
            assert!(artifact.marked_artifact_path.is_none());
            assert!(
                artifact
                    .raw_artifact_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("custom_agent_copy_"))
            );
            let raw_on_disk =
                fs::read_to_string(&artifact.raw_artifact_path).expect("read raw file");
            assert_eq!(raw_on_disk, repeated);
        }
        AgentCopyPayload::Inline(_) => panic!("expected auto-export"),
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&raw_only_dir);
}
