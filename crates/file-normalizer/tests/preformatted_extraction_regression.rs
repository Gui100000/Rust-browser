//! Regression tests for unified DOM preformatted text, editor line `<br>` handling,
//! computed `white-space` / `display` classification, `data-language` disambiguation,
//! multi-line `<code>` `<br>` detection, and nested preformatted exact copy.

use file_normalizer::{
    ChannelSelection, CodeSourceStyle, DocumentNormalizer, ExactCopyScope, HtmlNormalizer,
    NormalizationInput, extract_exact_copy_from_dom,
};
use web_engine::{DomDocument, DomNodeData};

fn html_input(html: &str) -> NormalizationInput {
    NormalizationInput {
        source_uri: "https://example.org/preformatted".to_owned(),
        mime_type: "text/html".to_owned(),
        content: html.to_owned(),
    }
}

#[test]
fn editor_fixtures_strip_single_placeholder_or_trailing_br_without_doubling_blank_lines() {
    // 1. CodeMirror 6 `.cm-line` with blank `<br>` line, trailing `<br>`, and double `<br><br>`.
    let cm_html = concat!(
        "<html><body><div class=\"cm-content\" data-language=\"python\">",
        "<div class=\"cm-line\">def f():</div>",
        "<div class=\"cm-line\"><br></div>",
        "<div class=\"cm-line\">    x = 1<br></div>",
        "<div class=\"cm-line\"><br><br></div>",
        "<div class=\"cm-line\">    return x</div>",
        "</div></body></html>"
    );
    let cm = HtmlNormalizer
        .normalize(&html_input(cm_html))
        .expect("CodeMirror HTML should normalize");
    assert_eq!(cm.code_blocks.len(), 1);
    assert_eq!(
        cm.code_blocks[0].source_style,
        CodeSourceStyle::MonospaceEditor
    );
    assert_eq!(cm.code_blocks[0].language.as_deref(), Some("python"));
    assert_eq!(
        cm.code_blocks[0].content,
        "def f():\n\n    x = 1\n\n\n    return x"
    );

    // 2. Monaco `.view-line` with nested `<span><br></span>` blank line.
    let monaco_html = concat!(
        "<html><body><div class=\"monaco-editor\" data-mode-id=\"rust\">",
        "<div class=\"view-lines\">",
        "<div class=\"view-line\"><span>fn main() {</span></div>",
        "<div class=\"view-line\"><span><br></span></div>",
        "<div class=\"view-line\"><span>&nbsp;&nbsp;&nbsp;&nbsp;println!(\"ok\");</span></div>",
        "<div class=\"view-line\"><span>}</span></div>",
        "</div></div></body></html>"
    );
    let monaco = HtmlNormalizer
        .normalize(&html_input(monaco_html))
        .expect("Monaco HTML should normalize");
    assert_eq!(monaco.code_blocks.len(), 1);
    assert_eq!(
        monaco.code_blocks[0].content,
        "fn main() {\n\n    println!(\"ok\");\n}"
    );

    // 3. GitHub `.blob-code-inner` with blank `<br>` line.
    let gh_html = concat!(
        "<html><body><div class=\"blob-wrapper\" data-language=\"yaml\"><table>",
        "<tr><td class=\"blob-num\">1</td><td class=\"blob-code-inner\">root:</td></tr>",
        "<tr><td class=\"blob-num\">2</td><td class=\"blob-code-inner\"><br></td></tr>",
        "<tr><td class=\"blob-num\">3</td><td class=\"blob-code-inner\">  key: val</td></tr>",
        "</table></div></body></html>"
    );
    let gh = HtmlNormalizer
        .normalize(&html_input(gh_html))
        .expect("GitHub HTML should normalize");
    assert_eq!(gh.code_blocks.len(), 1);
    assert_eq!(gh.code_blocks[0].content, "root:\n\n  key: val");

    // 4. Colab `<div>` line wrappers inside `white-space: pre-wrap` with `<br>` blank line.
    let colab_html = concat!(
        "<html><body><div style=\"white-space: pre-wrap; font-family: monospace\">",
        "<div>for i in range(2):</div>",
        "<div><br></div>",
        "<div>    print(i)</div>",
        "</div></body></html>"
    );
    let colab = HtmlNormalizer
        .normalize(&html_input(colab_html))
        .expect("Colab HTML should normalize");
    assert_eq!(colab.code_blocks.len(), 1);
    assert_eq!(
        colab.code_blocks[0].content,
        "for i in range(2):\n\n    print(i)"
    );

    // 5. Raw `<pre>` `<br>` breaks remain untouched (not stripped as editor wrappers).
    let raw_pre_html = "<html><body><pre>line1<br><br>  line2</pre></body></html>";
    let raw_pre = HtmlNormalizer
        .normalize(&html_input(raw_pre_html))
        .expect("raw pre should normalize");
    assert_eq!(raw_pre.code_blocks.len(), 1);
    assert_eq!(raw_pre.code_blocks[0].content, "line1\n\n  line2");
}

#[test]
fn css_white_space_pre_preserves_indentation_across_p_td_li_blockquote_and_span() {
    let html = concat!(
        "<html><body>",
        "<p style=\"white-space: pre\">  alpha\n    beta\tgamma</p>",
        "<table><tr><td style=\"white-space: pre-wrap\">  cell_a\n\tcell_b</td></tr></table>",
        "<ul><li style=\"white-space: break-spaces\">  item_1\n    item_2</li></ul>",
        "<blockquote style=\"white-space: pre\">  quoted\n    indent</blockquote>",
        "<span style=\"white-space: pre\">  multi_span_1\n    multi_span_2</span>",
        "<p>Inline prefix <span style=\"white-space: pre\">  keep   spaces\tand\ttabs  </span> suffix</p>",
        "</body></html>"
    );

    let input = html_input(html);
    let bundle = HtmlNormalizer
        .normalize(&input)
        .expect("styled preformatted HTML should normalize");

    assert_eq!(bundle.code_blocks.len(), 5);
    for block in &bundle.code_blocks {
        assert_eq!(block.source_style, CodeSourceStyle::CssWhiteSpacePre);
        assert!(block.indentation_preserved);
    }
    assert_eq!(bundle.code_blocks[0].content, "  alpha\n    beta\tgamma");
    assert_eq!(bundle.code_blocks[1].content, "  cell_a\n\tcell_b");
    assert_eq!(bundle.code_blocks[2].content, "  item_1\n    item_2");
    assert_eq!(bundle.code_blocks[3].content, "  quoted\n    indent");
    assert_eq!(
        bundle.code_blocks[4].content,
        "  multi_span_1\n    multi_span_2"
    );

    // Single-line inline preformatted `<span>` bypasses prose collapse and keeps exact spaces/tabs.
    assert!(
        bundle
            .markdown
            .contains("Inline prefix   keep   spaces\tand\ttabs  suffix"),
        "expected inline preformatted span to preserve spaces and tabs, got:\n{}",
        bundle.markdown
    );

    // Verify `normalize`, `normalize_four_channel`, and `normalize_projected` parity.
    let four_channel = HtmlNormalizer
        .normalize_four_channel(&input)
        .expect("four-channel normalize should succeed");
    assert_eq!(bundle, four_channel.bundle);
    let projected = HtmlNormalizer
        .normalize_projected(&input, ChannelSelection::all())
        .expect("projected normalize should succeed");
    assert_eq!(projected, bundle.project(ChannelSelection::all()));
}

#[test]
fn localization_data_language_wrappers_preserve_document_structure_and_media_manifests() {
    let html = concat!(
        "<html><body>",
        "<main data-language=\"en\">",
        "<h1>Global Article</h1>",
        "<p>Intro paragraph in English.</p>",
        "<img src=\"https://cdn.test/hero.png\" alt=\"Hero\" width=\"640\" height=\"360\" />",
        "<article data-language=\"fr\">",
        "<h2>Section Francaise</h2>",
        "<p>Texte avec media.</p>",
        "<video poster=\"https://cdn.test/p.jpg\"><source src=\"https://cdn.test/clip.mp4\" type=\"video/mp4\" /></video>",
        "<audio title=\"Narration\"><source src=\"https://cdn.test/voice.ogg\" type=\"audio/ogg\" /></audio>",
        "<pre data-language=\"python\">def greet():\n    return \"bonjour\"</pre>",
        "</article>",
        "</main>",
        "</body></html>"
    );

    let fc = HtmlNormalizer
        .normalize_four_channel(&html_input(html))
        .expect("localized HTML should normalize");

    assert!(fc.bundle.markdown.contains("# Global Article"));
    assert!(fc.bundle.markdown.contains("Intro paragraph in English."));
    assert!(fc.bundle.markdown.contains("## Section Francaise"));
    assert!(fc.bundle.markdown.contains("Texte avec media."));
    assert_eq!(fc.manifests.images.len(), 1);
    assert_eq!(fc.manifests.videos.len(), 1);
    assert_eq!(fc.manifests.audios.len(), 1);
    assert_eq!(fc.bundle.images.len(), 1);
    assert_eq!(fc.bundle.videos.len(), 1);
    assert_eq!(fc.bundle.audios.len(), 1);

    // Only the genuine `<pre data-language="python">` is extracted as a code block,
    // and `detect_code_language` still reads `data-language="python"`.
    assert_eq!(fc.bundle.code_blocks.len(), 1);
    assert_eq!(
        fc.bundle.code_blocks[0].source_style,
        CodeSourceStyle::PreTag
    );
    assert_eq!(fc.bundle.code_blocks[0].language.as_deref(), Some("python"));
    assert_eq!(
        fc.bundle.code_blocks[0].content,
        "def greet():\n    return \"bonjour\""
    );
}

#[test]
fn multiline_code_tag_with_br_is_detected_as_code_tag_with_exact_indentation() {
    let html = concat!(
        "<html><body>",
        "<p>Before snippet.</p>",
        "<code class=\"language-python\">def add(a, b):<br>    return a + b</code>",
        "<p>Inline <code>x + 1</code> stays inline.</p>",
        "</body></html>"
    );

    let bundle = HtmlNormalizer
        .normalize(&html_input(html))
        .expect("multiline br code should normalize");

    assert_eq!(bundle.code_blocks.len(), 1);
    assert_eq!(bundle.code_blocks[0].source_style, CodeSourceStyle::CodeTag);
    assert_eq!(bundle.code_blocks[0].language.as_deref(), Some("python"));
    assert_eq!(
        bundle.code_blocks[0].content,
        "def add(a, b):\n    return a + b"
    );
    assert!(bundle.markdown.contains("Inline `x + 1` stays inline."));
}

#[test]
fn exact_copy_preserves_nested_div_and_tr_boundaries_inside_pre_wrap_containers() {
    let html = concat!(
        "<html><body>",
        "<div id=\"editor\" style=\"white-space: pre-wrap\">",
        "<div>line_one</div>",
        "<div>    line_two</div>",
        "</div>",
        "<table id=\"code-tbl\" style=\"white-space: pre-wrap\">",
        "<tr><td>alpha</td></tr>",
        "<tr><td>\tbeta</td></tr>",
        "</table>",
        "</body></html>"
    );
    let doc = DomDocument::parse_html(html);

    let editor_id = doc
        .nodes
        .iter()
        .find_map(|n| match &n.data {
            DomNodeData::Element(el) if el.attr("id") == Some("editor") => Some(n.id),
            _ => None,
        })
        .expect("editor node should exist");
    let table_id = doc
        .nodes
        .iter()
        .find_map(|n| match &n.data {
            DomNodeData::Element(el) if el.attr("id") == Some("code-tbl") => Some(n.id),
            _ => None,
        })
        .expect("table node should exist");

    let editor_copy =
        extract_exact_copy_from_dom(&doc, ExactCopyScope::Selection, Some(editor_id), None);
    assert_eq!(editor_copy.raw_text, "line_one\n    line_two\n");

    let table_copy =
        extract_exact_copy_from_dom(&doc, ExactCopyScope::Selection, Some(table_id), None);
    assert_eq!(table_copy.raw_text, "alpha\n\tbeta\n");

    let full_copy =
        extract_exact_copy_from_dom(&doc, ExactCopyScope::FullPageSelectAll, None, None);
    assert!(full_copy.raw_text.contains("line_one\n    line_two\n"));
    assert!(full_copy.raw_text.contains("alpha\n\tbeta\n"));
}
