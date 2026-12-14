use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use browser_core::TrustLevel;
#[cfg(feature = "ocr")]
use file_normalizer::OcrsTranscriber;
#[cfg(feature = "documents")]
use file_normalizer::YolowDocNormalizer;
#[cfg(feature = "pdf")]
use file_normalizer::YolowPdfNormalizer;
use file_normalizer::{
    Bm25ChunkIndex, Bm25Slicer, ChannelSelection, CodeSourceStyle, DocumentNormalizer,
    HtmlNormalizer, NoopOcrTranscriber, NormalizationInput, NormalizerError, OcrTranscriber,
    PlainTextNormalizer, UniversalNormalizer, slice_markdown_into_chunks,
};

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn gen_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.gen_range(max_len + 1);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xff) as u8);
        }
        out
    }
}

#[test]
fn integration_html_four_channel_bundle_projection_and_bm25() {
    let html = r#"<!doctype html>
    <html>
      <head>
        <title>Pure Rust Guide</title>
        <style>.code-box { white-space: pre; font-family: "JetBrains Mono", monospace; }</style>
      </head>
      <body>
        <h1>Architecture</h1>
        <p>Zero C/C++ FFI dependencies.</p>
        <pre><code class="language-python">def compute(n):
    if n &gt; 0:
        return n * 2
	return 0</code></pre>
        <div class="monaco-editor" data-language="rust">
          <div class="view-line">fn main() {</div>
          <div class="view-line">    println!("hi");</div>
          <div class="view-line">}</div>
        </div>
        <img src="https://example.org/arch.png" alt="Architecture diagram" width="640" height="360">
        <video src="https://example.org/demo.mp4" poster="https://example.org/poster.png"></video>
        <audio src="https://example.org/intro.mp3" title="Intro"></audio>
      </body>
    </html>"#;

    let input = NormalizationInput {
        source_uri: "https://docs.example.org/guide".to_owned(),
        mime_type: "text/html".to_owned(),
        content: html.to_owned(),
    };
    let four_channel = HtmlNormalizer
        .normalize_four_channel(&input)
        .expect("HTML should normalize into 4-channel bundle");

    assert_eq!(four_channel.bundle.code_blocks.len(), 2);
    assert_eq!(
        four_channel.bundle.code_blocks[0].source_style,
        CodeSourceStyle::PreTag
    );
    assert!(
        four_channel.bundle.code_blocks[0]
            .content
            .contains("        return n * 2\n\treturn 0")
    );
    assert_eq!(
        four_channel.bundle.code_blocks[1].source_style,
        CodeSourceStyle::MonospaceEditor
    );
    assert!(
        four_channel.bundle.code_blocks[1]
            .content
            .contains("    println!(\"hi\");")
    );

    assert_eq!(four_channel.manifests.images.len(), 1);
    assert_eq!(four_channel.manifests.videos.len(), 1);
    assert_eq!(four_channel.manifests.audios.len(), 1);

    // Compact LLM projection omits raw, semantic_graph, and duplicate code_blocks.
    let projected = four_channel.bundle.project(ChannelSelection::llm_compact());
    assert!(projected.raw.is_none());
    assert!(projected.semantic_graph.is_none());
    assert!(projected.markdown.is_some());
    assert!(projected.code_blocks.is_none());

    let projected_with_code = four_channel
        .bundle
        .project(ChannelSelection::llm_compact_with_code_blocks());
    assert!(projected_with_code.markdown.is_some());
    assert!(projected_with_code.code_blocks.is_some());

    // Write 4-channel directory to a unique temp dir and verify layout.
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let out_dir = std::env::temp_dir().join(format!(
        "rust_browser_4ch_it_{}_{}",
        std::process::id(),
        unique
    ));
    let written = four_channel
        .write_to_dir(&out_dir)
        .expect("4-channel dir write should succeed");
    assert!(written.content_md_path.is_file());
    assert!(written.images_manifest_path.is_file());
    assert!(written.video_manifest_path.is_file());
    assert!(written.audio_manifest_path.is_file());
    let _ = fs::remove_dir_all(&out_dir);

    // BM25 slicer and chunk index work identically with or without `search` feature.
    let slicer = Bm25Slicer::new();
    let sliced = slicer.slice(&four_channel.bundle.markdown, "Architecture FFI", 512);
    assert!(!sliced.is_empty());

    let chunks = slice_markdown_into_chunks(
        "https://docs.example.org/guide",
        &four_channel.bundle.markdown,
        64,
    );
    let mut index = Bm25ChunkIndex::new().expect("BM25 index should initialize");
    index.index_chunks(&chunks).expect("chunks should index");
    let hits = index
        .search("Architecture", 3)
        .expect("search should succeed");
    assert!(!hits.is_empty());

    // Noop OCR transcriber always works.
    let ocr = NoopOcrTranscriber;
    assert_eq!(
        ocr.transcribe_rgb8(2, 2, &[0u8; 12])
            .expect("noop ocr should succeed"),
        ""
    );
}

#[test]
fn integration_plain_text_and_universal_normalizer_error_handling() {
    let md = "# Notes\n\n```rust\nfn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n```\n";
    let bundle = PlainTextNormalizer
        .normalize(&NormalizationInput {
            source_uri: "https://example.org/notes.md".to_owned(),
            mime_type: "text/markdown".to_owned(),
            content: md.to_owned(),
        })
        .expect("markdown should normalize");
    assert_eq!(bundle.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(bundle.provenance, "https://example.org/notes.md");
    assert_eq!(bundle.code_blocks.len(), 1);
    assert_eq!(
        bundle.code_blocks[0].content,
        "fn add(a: i32, b: i32) -> i32 {\n    a + b\n}"
    );

    let universal = UniversalNormalizer::new();
    assert!(universal.supports_mime("text/html; charset=utf-8"));
    assert!(universal.supports_mime("text/markdown"));
    let err = universal
        .normalize_bytes(
            "https://example.org/blob.bin",
            None,
            "application/x-unknown-binary",
            b"\x00\x01\x02",
        )
        .expect_err("unknown MIME type should fail cleanly");
    assert!(matches!(err, NormalizerError::UnsupportedMimeType(_)));
}

#[cfg(feature = "documents")]
#[test]
fn feature_documents_yolowdoc_normalizes_csv_and_rejects_corrupt_bytes() {
    let csv = b"crate,tier\nbrowser-core,phase1\nweb-engine,phase2\n";
    let bundle = YolowDocNormalizer
        .normalize_bytes(
            "https://example.org/crates.csv",
            Some("crates.csv"),
            "text/csv",
            csv,
        )
        .expect("CSV should convert via yolowdoc");
    assert_eq!(bundle.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(bundle.provenance, "https://example.org/crates.csv");
    assert!(bundle.markdown.contains("browser-core"));
    assert!(bundle.markdown.contains("web-engine"));
    assert_eq!(bundle.raw.mime_type, "text/csv");

    let universal = UniversalNormalizer::new();
    let fc = universal
        .normalize_bytes(
            "https://example.org/crates.csv",
            Some("crates.csv"),
            "text/csv",
            csv,
        )
        .expect("UniversalNormalizer should dispatch CSV to yolowdoc");
    assert_eq!(fc.bundle.trust, TrustLevel::UntrustedWebContent);
    assert!(fc.bundle.markdown.contains("phase2"));

    // Corrupt DOCX zip bytes must return a clean error without panicking.
    let corrupt = YolowDocNormalizer.normalize_bytes(
        "https://example.org/corrupt.docx",
        Some("corrupt.docx"),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        b"not-a-valid-docx-archive",
    );
    assert!(corrupt.is_err());
}

#[cfg(feature = "pdf")]
#[test]
fn feature_pdf_yolowpdf_handles_minimal_and_malformed_pdf_bytes() {
    // Minimal synthetic single-page PDF 1.4 with a "Hello PDF" text object.
    let minimal_pdf = b"%PDF-1.4\n\
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n\
4 0 obj << /Length 44 >> stream\nBT /F1 12 Tf 10 100 Td (Hello Pure Rust PDF) Tj ET\nendstream endobj\n\
5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n\
xref\n0 6\n\
0000000000 65535 f \n\
0000000009 00000 n \n\
0000000058 00000 n \n\
0000000115 00000 n \n\
0000000241 00000 n \n\
0000000335 00000 n \n\
trailer << /Size 6 /Root 1 0 R >>\nstartxref\n405\n%%EOF\n";

    // Whether yolowpdf extracts text or rejects synthetic xref offsets, it must never panic.
    let _ = YolowPdfNormalizer.normalize_bytes("https://example.org/minimal.pdf", minimal_pdf);
    let _ = UniversalNormalizer::new().normalize_bytes(
        "https://example.org/minimal.pdf",
        Some("minimal.pdf"),
        "application/pdf",
        minimal_pdf,
    );

    // Malformed/truncated PDF payloads must return NormalizerError::ConversionFailed cleanly.
    for bad in [b"".as_slice(), b"%PDF-1.7\ngarbage", b"not a pdf at all"] {
        let err = YolowPdfNormalizer
            .normalize_bytes("https://example.org/bad.pdf", bad)
            .expect_err("malformed PDF must fail cleanly");
        assert!(matches!(err, NormalizerError::ConversionFailed(_)));
    }
}

#[cfg(feature = "search")]
#[test]
fn feature_search_tantivy_bm25_ranks_multi_document_chunks() {
    let doc_a =
        "# Taint Firewall\n\nFail-closed prompt injection boundary protecting credentials.\n";
    let doc_b = "# Layout Engine\n\nFlexbox and block layout geometry for visual grounding.\n";
    let mut chunks = slice_markdown_into_chunks("https://docs.test/security", doc_a, 64);
    chunks.extend(slice_markdown_into_chunks(
        "https://docs.test/layout",
        doc_b,
        64,
    ));

    let mut index = Bm25ChunkIndex::new().expect("tantivy index should initialize");
    index
        .index_chunks(&chunks)
        .expect("tantivy should index chunks");

    let security_hits = index
        .search("taint firewall credentials", 2)
        .expect("tantivy search should succeed");
    assert!(!security_hits.is_empty());
    assert_eq!(security_hits[0].source_uri, "https://docs.test/security");

    assert!(index.search("   ", 5).expect("empty query").is_empty());
    assert!(index.search("layout", 0).expect("zero limit").is_empty());
}

#[cfg(feature = "ocr")]
#[test]
fn feature_ocr_ocrs_transcriber_initializes_and_validates_rgb_buffers() {
    let transcriber = OcrsTranscriber::from_params(ocrs::OcrEngineParams::default())
        .expect("OcrsTranscriber should construct with default empty params");

    // Mismatched RGB buffer length (expected 4*4*3 = 48 bytes, supplied 3) must return an error.
    let err = transcriber
        .transcribe_rgb8(4, 4, &[0u8; 3])
        .expect_err("truncated RGB buffer must fail cleanly");
    assert!(matches!(err, NormalizerError::ConversionFailed(_)));
}

#[test]
fn fuzz_html_and_universal_normalizers_no_panics() {
    let mut rng = SplitMix64::new(0xF11E_F022_1234_5678);
    let universal = UniversalNormalizer::new().with_max_bytes(64 * 1024);
    let slicer = Bm25Slicer::new();
    let mimes = [
        "text/html",
        "text/markdown",
        "text/plain",
        "application/xhtml+xml",
        "application/octet-stream",
        #[cfg(feature = "documents")]
        "text/csv",
        #[cfg(feature = "pdf")]
        "application/pdf",
    ];
    let html_snippets = [
        "<pre><code>  a\n\tb</code></pre>",
        "<div class=\"cm-content\"><div class=\"cm-line\">  x = 1</div></div>",
        "<img src=\"x.png\" width=\"abc\" height=\"-1\">",
        "```python\n  def f():\n    pass\n",
        "<h1>Title</h1><p>Para</p><video><source src=\"v.mp4\"></video>",
        "<style>/* unclosed",
        "~~~~rust\n\tlet x = 1;\n~~~~",
    ];

    for _ in 0..100 {
        let mut html = String::new();
        for _ in 0..(rng.gen_range(8) + 1) {
            html.push_str(html_snippets[rng.gen_range(html_snippets.len())]);
            html.push('\n');
        }
        let input = NormalizationInput {
            source_uri: "https://fuzz.example.org/doc".to_owned(),
            mime_type: "text/html".to_owned(),
            content: html.clone(),
        };
        let fc = HtmlNormalizer
            .normalize_four_channel(&input)
            .expect("HtmlNormalizer should never fail on text/html");
        let _ = slicer.slice(&fc.bundle.markdown, "Title python", 256);
        let _ = slice_markdown_into_chunks("https://fuzz.example.org/doc", &fc.bundle.markdown, 32);

        let raw_bytes = rng.gen_bytes(256);
        let mime = mimes[rng.gen_range(mimes.len())];
        let _ = universal.normalize_bytes("https://fuzz.example.org/raw", None, mime, &raw_bytes);
    }
}

#[test]
fn debug_formatting_is_bounded_and_implemented_for_core_types() {
    let secret_payload = "SENSITIVE_RAW_PAYLOAD_".repeat(512);
    let input = NormalizationInput {
        source_uri: "https://example.org/large.txt".to_owned(),
        mime_type: "text/plain".to_owned(),
        content: secret_payload.clone(),
    };

    let input_dbg = format!("{input:?}");
    assert!(input_dbg.contains("https://example.org/large.txt"));
    assert!(input_dbg.contains(&secret_payload.len().to_string()));
    assert!(
        !input_dbg.contains("SENSITIVE_RAW_PAYLOAD_"),
        "NormalizationInput Debug must not dump raw content"
    );

    let bundle = PlainTextNormalizer
        .normalize(&input)
        .expect("plain text should normalize");
    assert_eq!(bundle.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(bundle.provenance, "https://example.org/large.txt");
    let raw_dbg = format!("{:?}", bundle.raw);
    assert!(raw_dbg.contains("https://example.org/large.txt"));
    assert!(raw_dbg.contains(&secret_payload.len().to_string()));
    assert!(
        !raw_dbg.contains("SENSITIVE_RAW_PAYLOAD_"),
        "RawChannel Debug must not dump raw content"
    );

    let index = Bm25ChunkIndex::new().expect("BM25 index should initialize");
    let index_dbg = format!("{index:?}");
    assert!(index_dbg.contains("Bm25ChunkIndex"));

    let video = file_normalizer::VideoNormalizer::new();
    let video_dbg = format!("{video:?}");
    assert!(video_dbg.contains("VideoNormalizer"));
}
