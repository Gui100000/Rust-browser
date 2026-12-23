use super::extract::normalize_markdown_spacing_in_place;
use super::*;
use crate::bundle::CodeSourceStyle;

fn html_input(html: &str) -> NormalizationInput {
    NormalizationInput {
        source_uri: "https://example.org/doc".to_owned(),
        mime_type: "text/html".to_owned(),
        content: html.to_owned(),
    }
}

#[test]
fn preserves_exact_python_and_yaml_indentation_in_pre_code() {
    let html = r#"<html><body>
            <h1>Config &amp; Script</h1>
            <p>Mixed prose before code.</p>
            <pre><code class="language-python">def compute(items):
    total = 0
    for x in items:
        if x &gt; 0:
            total += x  
	return total</code></pre>
            <p>YAML configuration:</p>
            <pre><code class="lang-yaml">services:
  web:
    ports:
      - "8080:80"
    env:
      DEBUG: "true"</code></pre>
        </body></html>"#;

    let normalizer = HtmlNormalizer;
    let bundle = normalizer
        .normalize(&html_input(html))
        .expect("html should normalize");

    assert_eq!(bundle.code_blocks.len(), 2);
    assert_eq!(bundle.code_blocks[0].language.as_deref(), Some("python"));
    assert_eq!(bundle.code_blocks[0].source_style, CodeSourceStyle::PreTag);
    assert_eq!(
        bundle.code_blocks[0].content,
        "def compute(items):\n    total = 0\n    for x in items:\n        if x > 0:\n            total += x  \n\treturn total"
    );

    assert_eq!(bundle.code_blocks[1].language.as_deref(), Some("yaml"));
    assert_eq!(
        bundle.code_blocks[1].content,
        "services:\n  web:\n    ports:\n      - \"8080:80\"\n    env:\n      DEBUG: \"true\""
    );
    assert!(bundle.markdown.contains("# Config & Script"));
    assert!(bundle.markdown.contains("Mixed prose before code."));
    assert!(bundle.markdown.contains("```python\ndef compute(items):"));
    assert!(bundle.markdown.contains("```yaml\nservices:"));
}

#[test]
fn preserves_indentation_in_github_monaco_codemirror_and_colab_doms() {
    // 1. GitHub-style table with line numbers and .blob-code-inner
    let github_html = r#"<html><body>
            <div class="blob-wrapper" data-language="rust">
              <table>
                <tr><td class="blob-num">1</td><td class="blob-code-inner">fn main() {</td></tr>
                <tr><td class="blob-num">2</td><td class="blob-code-inner">    if true {</td></tr>
                <tr><td class="blob-num">3</td><td class="blob-code-inner">        println!("hi");</td></tr>
                <tr><td class="blob-num">4</td><td class="blob-code-inner">    }</td></tr>
                <tr><td class="blob-num">5</td><td class="blob-code-inner">}</td></tr>
              </table>
            </div>
        </body></html>"#;

    let gh = HtmlNormalizer
        .normalize(&html_input(github_html))
        .expect("github html should normalize");
    assert_eq!(gh.code_blocks.len(), 1);
    assert_eq!(
        gh.code_blocks[0].source_style,
        CodeSourceStyle::MonospaceEditor
    );
    assert_eq!(gh.code_blocks[0].language.as_deref(), Some("rust"));
    assert_eq!(
        gh.code_blocks[0].content,
        "fn main() {\n    if true {\n        println!(\"hi\");\n    }\n}"
    );

    // 2. Monaco-style nested .view-lines / .view-line with nbsp indentation spans
    let monaco_html = r#"<html><body>
            <div class="monaco-editor" data-mode-id="python">
              <div class="view-lines">
                <div class="view-line"><span>class</span><span> </span><span>Node:</span></div>
                <div class="view-line"><span>&nbsp;&nbsp;&nbsp;&nbsp;def __init__(self):</span></div>
                <div class="view-line"><span>&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;self.ok = True</span></div>
              </div>
            </div>
        </body></html>"#;

    let monaco = HtmlNormalizer
        .normalize(&html_input(monaco_html))
        .expect("monaco html should normalize");
    assert_eq!(monaco.code_blocks.len(), 1);
    assert_eq!(
        monaco.code_blocks[0].content,
        "class Node:\n    def __init__(self):\n        self.ok = True"
    );

    // 3. CodeMirror 6 (.cm-content / .cm-line)
    let cm_html = r#"<html><body>
            <div class="cm-content" data-language="yaml">
              <div class="cm-line">root:</div>
              <div class="cm-line">  child:</div>
              <div class="cm-line">    - item1</div>
            </div>
        </body></html>"#;
    let cm = HtmlNormalizer
        .normalize(&html_input(cm_html))
        .expect("codemirror html should normalize");
    assert_eq!(cm.code_blocks.len(), 1);
    assert_eq!(cm.code_blocks[0].content, "root:\n  child:\n    - item1");

    // 4. Google Colab / CSS white-space: pre-wrap with monospace font
    let colab_html = r#"<html><head>
            <style>
              .custom-cell { white-space: pre-wrap; font-family: "Fira Code", monospace; }
            </style>
        </head><body>
            <div class="custom-cell"><div>for i in range(3):</div><div>    print(i)</div><div>        # nested comment</div></div>
        </body></html>"#;
    let colab = HtmlNormalizer
        .normalize(&html_input(colab_html))
        .expect("colab html should normalize");
    assert_eq!(colab.code_blocks.len(), 1);
    assert_eq!(
        colab.code_blocks[0].source_style,
        CodeSourceStyle::CssWhiteSpacePre
    );
    assert_eq!(
        colab.code_blocks[0].content,
        "for i in range(3):\n    print(i)\n        # nested comment"
    );
}

#[test]
fn writes_four_channel_bundle_directory_with_all_manifests() {
    let html = r#"<html><body>
            <h1>Media Demo</h1>
            <img src="https://cdn.test/diagram.png" alt="Architecture" width="800" height="600" />
            <video poster="https://cdn.test/thumb.jpg">
              <source src="https://cdn.test/demo.mp4" type="video/mp4" />
            </video>
            <audio title="Podcast Episode 1">
              <source src="https://cdn.test/ep1.ogg" type="audio/ogg" />
            </audio>
        </body></html>"#;

    let fc = HtmlNormalizer
        .normalize_four_channel(&html_input(html))
        .expect("should normalize 4 channels");
    assert_eq!(fc.manifests.images.len(), 1);
    assert_eq!(fc.manifests.images[0].width, Some(800));
    assert_eq!(fc.manifests.images[0].height, Some(600));
    assert_eq!(fc.manifests.videos.len(), 1);
    assert_eq!(fc.manifests.audios.len(), 1);

    let dir = std::env::temp_dir().join(format!("rust_browser_4ch_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let written = fc.write_to_dir(&dir).expect("should write 4-channel dir");

    assert!(written.content_md_path.is_file());
    assert!(written.images_manifest_path.is_file());
    assert!(written.video_manifest_path.is_file());
    assert!(written.audio_manifest_path.is_file());
    assert!(written.images_dir.is_dir());
    assert!(written.video_dir.is_dir());
    assert!(written.audio_dir.is_dir());

    let md = std::fs::read_to_string(&written.content_md_path).unwrap();
    assert!(md.contains("# Media Demo"));
    assert!(md.contains("![Architecture](https://cdn.test/diagram.png)"));

    let imgs_json = std::fs::read_to_string(&written.images_manifest_path).unwrap();
    assert!(imgs_json.contains("\"width\": 800"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dynamic_fences_prevent_breakout_and_sanitize_lang_tag_newlines() {
    let html = "<html><body>\
            <h1>Trusted Title</h1>\
            <pre data-language=\"python\n# Injected Lang Heading\"><code class=\"language-python\">def show():\n    print(\"```\")\n\n\n    print(\"# Injected Heading\")\n```</code></pre>\
            <p>Inline backtick snippet: <code>a``b</code> and <code>`edge`</code>.</p>\
        </body></html>";

    let bundle = HtmlNormalizer
        .normalize(&html_input(html))
        .expect("html with embedded fences should normalize");

    // Dynamic fence must use 4 backticks because content contains 3 backticks.
    assert!(
        bundle
            .markdown
            .contains("````python# injected lang heading\n"),
        "expected sanitized 4-backtick opening fence, got:\n{}",
        bundle.markdown
    );
    assert!(
        bundle.markdown.contains("\n````"),
        "expected matching 4-backtick closing fence"
    );
    // Blank lines inside the code block must remain untouched by normalize_markdown_spacing.
    assert!(
        bundle
            .markdown
            .contains("    print(\"```\")\n\n\n    print(\"# Injected Heading\")")
    );
    // Inline code spans must dynamically escape backticks.
    assert!(bundle.markdown.contains("```a``b```"));
    assert!(bundle.markdown.contains("`` `edge` ``"));

    // Round-trip through PlainTextNormalizer and slice_markdown_into_chunks must keep it as 1 code block.
    let chunks =
        crate::search::slice_markdown_into_chunks("https://example.org/doc", &bundle.markdown, 64);
    let code_chunks: Vec<_> = chunks.iter().filter(|c| c.is_code).collect();
    assert_eq!(code_chunks.len(), 1);
    assert!(
        code_chunks[0]
            .content
            .contains("    print(\"# Injected Heading\")")
    );
    assert!(
        chunks
            .iter()
            .all(|c| c.heading.as_deref() != Some("Injected Heading")),
        "embedded heading inside code must not overwrite chunk heading"
    );
}

#[test]
fn html_normalizer_handles_5000_deep_nested_html_without_stack_overflow() {
    let depth = 5000;
    let mut html = String::with_capacity(depth * 11 + 64);
    html.push_str("<html><body><h1>Deep</h1>");
    for _ in 0..depth {
        html.push_str("<div>");
    }
    html.push_str("<p>leaf</p>");
    for _ in 0..depth {
        html.push_str("</div>");
    }
    html.push_str("</body></html>");

    let bundle = HtmlNormalizer
        .normalize(&html_input(&html))
        .expect("deep html should normalize without stack overflow");
    assert!(bundle.markdown.contains("# Deep"));
}

#[test]
fn normalize_and_normalize_four_channel_produce_identical_bundles() {
    let html = r#"<html><body>
            <h1>Parity Check</h1>
            <img src="https://cdn.test/pic.png" alt="Logo" width="120" height="80" />
            <video poster="https://cdn.test/p.jpg"><source src="https://cdn.test/v.mp4" type="video/mp4" /></video>
            <audio title="Track 1"><source src="https://cdn.test/a.ogg" type="audio/ogg" /></audio>
        </body></html>"#;

    let input = html_input(html);
    let direct = HtmlNormalizer
        .normalize(&input)
        .expect("normalize should succeed");
    let four_channel = HtmlNormalizer
        .normalize_four_channel(&input)
        .expect("normalize_four_channel should succeed");

    assert_eq!(direct, four_channel.bundle);
    assert_eq!(four_channel.manifests.images.len(), 1);
    assert_eq!(four_channel.manifests.videos.len(), 1);
    assert_eq!(four_channel.manifests.audios.len(), 1);
}

#[test]
fn in_place_markdown_spacing_compacts_blank_lines_and_preserves_fences() {
    let mut s = String::from(
        "\n\n# Heading\n\n\n\nParagraph 1\n   \n\t\nParagraph 2\n\n````python\ndef f():\n\n\n    return 1\n```\n    # still inside\n````\n\n\n\nTail",
    );
    normalize_markdown_spacing_in_place(&mut s);
    assert_eq!(
        s,
        "# Heading\n\nParagraph 1\n\nParagraph 2\n\n````python\ndef f():\n\n\n    return 1\n```\n    # still inside\n````\n\nTail\n"
    );

    let mut only_blanks = String::from("   \n\n\t\n");
    normalize_markdown_spacing_in_place(&mut only_blanks);
    assert!(only_blanks.is_empty());
}

#[test]
fn html_normalizer_rejects_disallowed_schemes_and_tags_taint_provenance() {
    for bad_uri in [
        "file:///etc/hosts",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
        "",
    ] {
        let input = NormalizationInput {
            source_uri: bad_uri.to_owned(),
            mime_type: "text/html".to_owned(),
            content: "<html><body><h1>Test</h1></body></html>".to_owned(),
        };
        assert!(matches!(
            HtmlNormalizer.normalize(&input),
            Err(NormalizerError::InvalidSourceUri(_))
        ));
        assert!(matches!(
            HtmlNormalizer.normalize_four_channel(&input),
            Err(NormalizerError::InvalidSourceUri(_))
        ));
    }

    let bundle = HtmlNormalizer
        .normalize(&html_input("<html><body><h1>Safe</h1></body></html>"))
        .expect("valid https HTML should normalize");
    assert_eq!(bundle.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(bundle.provenance, "https://example.org/doc");
}

#[test]
fn html_normalizer_extracts_head_rights_tags_without_altering_body_markdown() {
    let html = r#"<html>
            <head>
                <meta name="robots" content="noai, noindex" />
                <meta name="tdm-reservation" content="1" />
                <meta name="tdm-policy" content="https://example.org/policy.json" />
                <meta name="copyright" content="2026 Example Inc." />
                <link rel="alternate license" href="https://example.org/cc-by" />
            </head>
            <body>
                <h1>Title</h1>
                <p>Visible content.</p>
            </body>
        </html>"#;

    let bundle = HtmlNormalizer
        .normalize(&html_input(html))
        .expect("HTML should normalize");
    assert_eq!(bundle.markdown, "# Title\n\nVisible content.\n");

    let rights = bundle
        .rights_metadata
        .expect("rights_metadata should be extracted from <head>");
    assert!(rights.noai);
    assert!(rights.noindex);
    assert_eq!(rights.tdm_reservation, Some(true));
    assert_eq!(
        rights.tdm_policy.as_deref(),
        Some("https://example.org/policy.json")
    );
    assert_eq!(rights.copyright.as_deref(), Some("2026 Example Inc."));
    assert_eq!(
        rights.license_url.as_deref(),
        Some("https://example.org/cc-by")
    );
}

#[test]
fn html_normalizer_redacts_image_manifests_when_noimageai_applies() {
    let html = r#"<html>
            <head><meta name="robots" content="noimageai" /></head>
            <body>
                <h1>Photos</h1>
                <img src="https://example.org/a.png" alt="A" />
            </body>
        </html>"#;

    let fc = HtmlNormalizer
        .normalize_four_channel(&html_input(html))
        .expect("four-channel normalization should succeed");
    assert!(fc.bundle.images.is_empty());
    assert!(fc.manifests.images.is_empty());
    assert!(
        fc.bundle
            .rights_metadata
            .as_ref()
            .is_some_and(|r| r.noimageai)
    );
}

#[test]
fn normalize_projected_matches_full_normalize_project_across_all_channel_combinations() {
    let html = r#"<html>
            <head>
                <meta name="robots" content="noai" />
                <meta name="tdm-reservation" content="1" />
                <link rel="license" href="https://example.org/license" />
            </head>
            <body>
                <h1>Projected Parity</h1>
                <p>Prose with <code>inline()</code> and <a href="https://example.org/a">link</a>.</p>
                <ul><li>Item one</li><li>Item two</li></ul>
                <blockquote>Quoted note</blockquote>
                <pre><code class="language-python">def compute(x):
    if x &gt; 0:
        return x * 2
	return 0</code></pre>
                <div class="monaco-editor" data-mode-id="rust">
                  <div class="view-lines">
                    <div class="view-line"><span>fn main() {</span></div>
                    <div class="view-line"><span>&nbsp;&nbsp;&nbsp;&nbsp;println!("ok");</span></div>
                    <div class="view-line"><span>}</span></div>
                  </div>
                </div>
                <img src="https://example.org/pic.png" alt="Diagram" width="320" height="240" />
                <video poster="https://example.org/poster.jpg"><source src="https://example.org/clip.mp4" type="video/mp4" /></video>
                <audio title="Voice"><source src="https://example.org/voice.ogg" type="audio/ogg" /></audio>
            </body>
        </html>"#;

    let input = html_input(html);
    let full = HtmlNormalizer
        .normalize(&input)
        .expect("full normalize should succeed");

    let mut headers = NormalizationHeaders::new();
    headers.insert("X-Robots-Tag".to_owned(), "noimageai".to_owned());
    headers.insert(
        "TDM-Policy".to_owned(),
        "https://example.org/tdm".to_owned(),
    );
    let full_with_headers = HtmlNormalizer
        .normalize_with_headers(&input, &headers)
        .expect("full normalize_with_headers should succeed");

    for mask in 0u8..32u8 {
        let selection = ChannelSelection {
            raw: (mask & 1) != 0,
            markdown: (mask & 2) != 0,
            semantic_graph: (mask & 4) != 0,
            code_blocks: (mask & 8) != 0,
            media_manifests: (mask & 16) != 0,
        };

        let fast = HtmlNormalizer
            .normalize_projected(&input, selection)
            .expect("normalize_projected should succeed");
        assert_eq!(
            fast,
            full.project(selection),
            "projected mismatch for selection {selection:?}"
        );

        let fast_hdr = HtmlNormalizer
            .normalize_projected_with_headers(&input, &headers, selection)
            .expect("normalize_projected_with_headers should succeed");
        assert_eq!(
            fast_hdr,
            full_with_headers.project(selection),
            "projected_with_headers mismatch for selection {selection:?}"
        );

        if selection.media_manifests {
            assert!(
                fast_hdr.images.as_ref().is_some_and(Vec::is_empty),
                "X-Robots-Tag: noimageai must redact images when media_manifests=true"
            );
        }
    }

    // Explicitly verify markdown=false, code_blocks=true preserves MonospaceEditor indentation.
    let code_only = HtmlNormalizer
        .normalize_projected(
            &input,
            ChannelSelection {
                raw: false,
                markdown: false,
                semantic_graph: false,
                code_blocks: true,
                media_manifests: false,
            },
        )
        .expect("code_blocks-only projection should succeed");
    assert!(code_only.markdown.is_none());
    let blocks = code_only
        .code_blocks
        .as_ref()
        .expect("code_blocks should be populated");
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[1].source_style, CodeSourceStyle::MonospaceEditor);
    assert_eq!(blocks[1].content, "fn main() {\n    println!(\"ok\");\n}");
}

#[test]
fn traverses_linked_images_and_empty_alt_badges_with_manifests() {
    let html = r#"<html><body>
            <p>
                <a href="https://ci.example.org/runs"><img src="https://img.example.org/ci.svg" alt="CI Status" width="100" height="20" /></a>
                <a href="https://example.org/logo"><img src="https://img.example.org/logo.png" alt="" /></a>
                <a href="https://example.org/empty">   </a>
                <a id="anchor-only">Plain target</a>
            </p>
        </body></html>"#;

    let fc = HtmlNormalizer
        .normalize_four_channel(&html_input(html))
        .expect("linked images HTML should normalize");

    assert!(
        fc.bundle.markdown.contains(
            "[![CI Status](https://img.example.org/ci.svg)](https://ci.example.org/runs)"
        ),
        "expected compact linked image badge markdown, got:\n{}",
        fc.bundle.markdown
    );
    assert!(
        fc.bundle
            .markdown
            .contains("[![](https://img.example.org/logo.png)](https://example.org/logo)"),
        "expected empty-alt linked image markdown, got:\n{}",
        fc.bundle.markdown
    );
    assert!(
        fc.bundle
            .markdown
            .contains("[https://example.org/empty](https://example.org/empty)"),
        "expected empty anchor fallback to [href](href), got:\n{}",
        fc.bundle.markdown
    );
    assert!(
        fc.bundle.markdown.contains("Plain target"),
        "expected anchor without href text to be preserved, got:\n{}",
        fc.bundle.markdown
    );

    assert_eq!(fc.manifests.images.len(), 2);
    assert_eq!(fc.manifests.images[0].uri, "https://img.example.org/ci.svg");
    assert_eq!(
        fc.manifests.images[0].alt_text.as_deref(),
        Some("CI Status")
    );
    assert_eq!(fc.manifests.images[0].width, Some(100));
    assert_eq!(fc.manifests.images[0].height, Some(20));
    assert_eq!(
        fc.manifests.images[1].uri,
        "https://img.example.org/logo.png"
    );
    assert_eq!(fc.manifests.images[1].alt_text, None);
    assert_eq!(fc.bundle.images.len(), 2);
}

#[test]
fn traverses_headings_containing_images_and_inline_code() {
    let html = r#"<html><body>
            <h1><img src="https://cdn.example.org/rust.png" alt="Rust" /> Using <code>HtmlNormalizer</code></h1>
            <h2><a href="https://example.org/docs"><img src="https://cdn.example.org/badge.svg" alt="Docs" /></a> API</h2>
            <h3>   </h3>
        </body></html>"#;

    let fc = HtmlNormalizer
        .normalize_four_channel(&html_input(html))
        .expect("headings with img and code should normalize");

    assert!(
        fc.bundle
            .markdown
            .contains("# ![Rust](https://cdn.example.org/rust.png) Using `HtmlNormalizer`"),
        "expected inline image and code inside h1, got:\n{}",
        fc.bundle.markdown
    );
    assert!(
        fc.bundle.markdown.contains(
            "## [![Docs](https://cdn.example.org/badge.svg)](https://example.org/docs) API"
        ),
        "expected linked image inside h2, got:\n{}",
        fc.bundle.markdown
    );
    assert!(
        !fc.bundle.markdown.contains("###"),
        "empty heading should not emit dangling hashes, got:\n{}",
        fc.bundle.markdown
    );

    assert_eq!(fc.manifests.images.len(), 2);
    assert_eq!(
        fc.manifests.images[0].uri,
        "https://cdn.example.org/rust.png"
    );
    assert_eq!(
        fc.manifests.images[1].uri,
        "https://cdn.example.org/badge.svg"
    );
}

#[test]
fn traverses_html5_flow_content_anchor_wrapping_pre_code_without_malformed_links() {
    let html = r#"<html><body>
            <a href="https://example.org/snippet">
                <pre><code class="language-rust">fn greet() {
    println!("hello");
}</code></pre>
            </a>
        </body></html>"#;

    let bundle = HtmlNormalizer
        .normalize(&html_input(html))
        .expect("flow-content anchor wrapping pre/code should normalize");

    assert_eq!(bundle.code_blocks.len(), 1);
    assert_eq!(bundle.code_blocks[0].language.as_deref(), Some("rust"));
    assert_eq!(
        bundle.code_blocks[0].content,
        "fn greet() {\n    println!(\"hello\");\n}"
    );
    assert!(
        bundle
            .markdown
            .contains("```rust\nfn greet() {\n    println!(\"hello\");\n}\n```"),
        "expected intact fenced code block in markdown, got:\n{}",
        bundle.markdown
    );
    assert!(
        bundle
            .markdown
            .contains("[https://example.org/snippet](https://example.org/snippet)"),
        "expected clean standalone link for flow-content anchor, got:\n{}",
        bundle.markdown
    );
    assert!(
        !bundle.markdown.contains("[\n") && !bundle.markdown.contains("\n]("),
        "must not emit malformed multi-line markdown link brackets, got:\n{}",
        bundle.markdown
    );
}

#[test]
fn projected_without_markdown_extracts_media_and_code_inside_headings_and_anchors() {
    let html = r#"<html><body>
            <h1>
                <img src="https://cdn.example.org/heading.png" alt="Heading Icon" />
                Title
            </h1>
            <a href="https://example.org/gallery">
                <img src="https://cdn.example.org/linked.webp" alt="Linked" />
                <video poster="https://cdn.example.org/poster.jpg">
                    <source src="https://cdn.example.org/clip.mp4" type="video/mp4" />
                </video>
                <audio title="Intro">
                    <source src="https://cdn.example.org/intro.ogg" type="audio/ogg" />
                </audio>
                <pre><code class="language-python">def run():
    return 42</code></pre>
            </a>
        </body></html>"#;

    let input = html_input(html);
    let projected = HtmlNormalizer
        .normalize_projected(
            &input,
            ChannelSelection {
                raw: false,
                markdown: false,
                semantic_graph: false,
                code_blocks: true,
                media_manifests: true,
            },
        )
        .expect("projected normalization without markdown should succeed");

    assert!(projected.markdown.is_none());
    let images = projected.images.as_ref().expect("images should be present");
    assert_eq!(images.len(), 2);
    assert_eq!(images[0].uri, "https://cdn.example.org/heading.png");
    assert_eq!(images[1].uri, "https://cdn.example.org/linked.webp");

    let videos = projected.videos.as_ref().expect("videos should be present");
    assert_eq!(videos.len(), 1);
    assert_eq!(videos[0].uri, "https://cdn.example.org/clip.mp4");

    let audios = projected.audios.as_ref().expect("audios should be present");
    assert_eq!(audios.len(), 1);
    assert_eq!(audios[0].uri, "https://cdn.example.org/intro.ogg");

    let blocks = projected
        .code_blocks
        .as_ref()
        .expect("code_blocks should be present");
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].language.as_deref(), Some("python"));
    assert_eq!(blocks[0].content, "def run():\n    return 42");

    // Verify exact parity with full.project(selection).
    let full = HtmlNormalizer
        .normalize(&input)
        .expect("full normalization should succeed");
    assert_eq!(
        projected,
        full.project(ChannelSelection {
            raw: false,
            markdown: false,
            semantic_graph: false,
            code_blocks: true,
            media_manifests: true,
        })
    );
}

#[test]
fn normalizes_html_with_multibyte_utf8_css_lengths_and_env_edge_cases_without_panicking() {
    let html = concat!(
        r#"<html><body>"#,
        r#"<div style="width: a😀">hello</div>"#,
        r#"<div style="width: env(😀)">emoji-env</div>"#,
        r#"<div style="width: ENV(safe-area-inset-top, 12px)">valid-env</div>"#,
        r#"<div style="width: env()">empty-env</div>"#,
        r#"</body></html>"#,
    );

    let fc = HtmlNormalizer
        .normalize_four_channel(&html_input(html))
        .expect("HTML with multi-byte UTF-8 CSS length values should normalize without panic");

    assert!(
        fc.bundle.markdown.contains("hello"),
        "expected markdown to preserve div text, got:\n{}",
        fc.bundle.markdown
    );
    assert!(
        fc.bundle.markdown.contains("emoji-env")
            && fc.bundle.markdown.contains("valid-env")
            && fc.bundle.markdown.contains("empty-env"),
        "expected markdown to preserve all div text, got:\n{}",
        fc.bundle.markdown
    );
}
