#![forbid(unsafe_code)]
//! Black-box adversarial security, Unicode fuzzing, and regression test suite for
//! PR #163 exact copy, deterministic non-rendering character markers, >10,000-char
//! untruncated auto-export, SHA-256 integrity, and path confinement in `file-normalizer`.
//!
//! Covers:
//! 1. Exhaustive deterministic marker rendering for `\t`, `\r`, `\n`, NBSP (`\u{00A0}`),
//!    ZWSP/ZWNJ/ZWJ/WJ, all 12 bidi controls (`\u{061C}`, `\u{200E}`, `\u{200F}`,
//!    `\u{202A}..=\u{202E}`, `\u{2066}..=\u{2069}`), BOM (`\u{FEFF}`), soft hyphen (`\u{00AD}`),
//!    all ASCII controls (`\u{0000}..=\u{001F}` excluding `\t`/`\r`/`\n`, plus `\u{007F}`),
//!    and all invisible Unicode spaces (`\u{2000}..=\u{200A}`, `\u{2028}`, `\u{2029}`,
//!    `\u{202F}`, `\u{205F}`, `\u{3000}`), while keeping `raw_text` 100% byte-for-byte intact
//!    and `NonRenderingCharSummary` counts exact.
//! 2. Pure-Rust SHA-256 FIPS 180-4 test vectors via `ExactCopyDocument::stats.sha256`.
//! 3. Exact boundary behavior around `MAX_INLINE_AGENT_COPY_CHARS = 10_000`:
//!    - `9_999` and `10_000` chars (ASCII, 3-byte CJK, 4-byte emoji) -> `AgentCopyPayload::Inline`.
//!    - `10_001` chars and large multi-byte code/text payloads -> `AgentCopyPayload::ExportedArtifact`
//!      with `truncated: false`, full untruncated raw file, optional marker-annotated file, and
//!      valid JSON metadata sidecar whose SHA-256 digest matches the exported raw bytes.
//! 4. Path confinement and safe filename sanitization against traversal, dotfile, bidi, and
//!    control-character spoofing in `ExactCopyExportConfig::artifact_prefix`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use file_normalizer::{
    AgentCopyPayload, DEFAULT_EXPORT_PREVIEW_CHARS, ExactCopyExportConfig, ExactCopyScope,
    ExportedCopyArtifact, MAX_INLINE_AGENT_COPY_CHARS, NonRenderingCharKind,
    annotate_non_rendering_chars, annotate_non_rendering_chars_with_options, build_exact_copy,
    classify_non_rendering_char, extract_exact_copy_from_html, prepare_agent_copy_payload,
    prepare_agent_copy_payload_default,
};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempExportDir(PathBuf);

impl TempExportDir {
    fn new(label: &str) -> Self {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "rust_browser_adv_exact_copy_{label}_{}_{seq}_{nanos}",
            std::process::id()
        ));
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempExportDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Deterministic SplitMix64 PRNG for zero-dependency Unicode fuzzing.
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
}

// ---------------------------------------------------------------------------
// 1. Exhaustive non-rendering character classification & annotation
// ---------------------------------------------------------------------------

#[test]
fn exhaustive_non_rendering_char_classification_and_exact_summary_counts() {
    let mut payload = String::new();

    // Whitespace / line endings: \t, \r, \n, NBSP.
    payload.push('\t');
    payload.push('\r');
    payload.push('\n');
    payload.push('\u{00A0}');

    // Zero-width characters: ZWSP, ZWNJ, ZWJ, WJ (4).
    let zero_width_chars = [
        ('\u{200B}', NonRenderingCharKind::ZeroWidthSpace, "[ZWSP]"),
        (
            '\u{200C}',
            NonRenderingCharKind::ZeroWidthNonJoiner,
            "[ZWNJ]",
        ),
        ('\u{200D}', NonRenderingCharKind::ZeroWidthJoiner, "[ZWJ]"),
        ('\u{2060}', NonRenderingCharKind::WordJoiner, "[WJ]"),
    ];
    for &(ch, expected_kind, expected_marker) in &zero_width_chars {
        assert_eq!(
            classify_non_rendering_char(ch),
            Some((expected_kind, expected_marker.to_owned()))
        );
        payload.push(ch);
    }

    // All 12 bidi control characters.
    let bidi_chars = [
        ('\u{061C}', "[BIDI:ALM:U+061C]"),
        ('\u{200E}', "[BIDI:LRM:U+200E]"),
        ('\u{200F}', "[BIDI:RLM:U+200F]"),
        ('\u{202A}', "[BIDI:LRE:U+202A]"),
        ('\u{202B}', "[BIDI:RLE:U+202B]"),
        ('\u{202C}', "[BIDI:PDF:U+202C]"),
        ('\u{202D}', "[BIDI:LRO:U+202D]"),
        ('\u{202E}', "[BIDI:RLO:U+202E]"),
        ('\u{2066}', "[BIDI:LRI:U+2066]"),
        ('\u{2067}', "[BIDI:RLI:U+2067]"),
        ('\u{2068}', "[BIDI:FSI:U+2068]"),
        ('\u{2069}', "[BIDI:PDI:U+2069]"),
    ];
    for &(ch, expected_marker) in &bidi_chars {
        assert_eq!(
            classify_non_rendering_char(ch),
            Some((
                NonRenderingCharKind::BidiControl,
                expected_marker.to_owned()
            ))
        );
        payload.push(ch);
    }

    // BOM and Soft Hyphen.
    assert_eq!(
        classify_non_rendering_char('\u{FEFF}'),
        Some((NonRenderingCharKind::ByteOrderMark, "[BOM]".to_owned()))
    );
    assert_eq!(
        classify_non_rendering_char('\u{00AD}'),
        Some((NonRenderingCharKind::SoftHyphen, "[SHY]".to_owned()))
    );
    payload.push('\u{FEFF}');
    payload.push('\u{00AD}');

    // All ASCII controls: 0x00..=0x1F (excluding \t=0x09, \n=0x0A, \r=0x0D) plus 0x7F (30 total).
    let mut ascii_ctrl_count = 0usize;
    for code in (0x00u32..=0x1Fu32).chain(std::iter::once(0x7Fu32)) {
        if matches!(code, 0x09 | 0x0A | 0x0D) {
            continue;
        }
        let ch = char::from_u32(code).expect("valid ASCII scalar");
        let (kind, token) = classify_non_rendering_char(ch)
            .unwrap_or_else(|| panic!("ASCII control U+{code:04X} must be classified"));
        assert_eq!(kind, NonRenderingCharKind::AsciiControl);
        assert!(token.starts_with("[CTRL:"));
        assert!(token.ends_with(&format!(":U+{code:04X}]")));
        payload.push(ch);
        ascii_ctrl_count += 1;
    }
    assert_eq!(ascii_ctrl_count, 30);

    // All invisible Unicode spaces: U+2000..=U+200A (11) + U+2028, U+2029, U+202F, U+205F, U+3000 (5) = 16.
    let mut invis_space_count = 0usize;
    for code in (0x2000u32..=0x200Au32).chain([0x2028, 0x2029, 0x202F, 0x205F, 0x3000]) {
        let ch = char::from_u32(code).expect("valid Unicode scalar");
        let expected = format!("[INVIS:U+{code:04X}]");
        assert_eq!(
            classify_non_rendering_char(ch),
            Some((NonRenderingCharKind::UnicodeInvisibleSpace, expected))
        );
        payload.push(ch);
        invis_space_count += 1;
    }
    assert_eq!(invis_space_count, 16);

    // Printable ASCII, regular space, CJK, and emoji must NOT be classified as non-rendering.
    for printable in [' ', 'A', 'z', '0', '_', '日', '🦀'] {
        assert_eq!(classify_non_rendering_char(printable), None);
    }

    // Wrap payload with visible sentinel text and verify build_exact_copy keeps raw_text 100% intact.
    let wrapped = format!("START{payload}END");
    let doc = build_exact_copy(
        wrapped.clone(),
        ExactCopyScope::Selection,
        Some("https://example.org/hidden".to_owned()),
    );
    assert_eq!(doc.raw_text.as_bytes(), wrapped.as_bytes());
    assert_eq!(doc.stats.byte_len, wrapped.len());
    assert_eq!(doc.stats.char_count, wrapped.chars().count());

    let s = &doc.non_rendering_summary;
    assert_eq!(s.tab_count, 1);
    assert_eq!(s.cr_count, 1);
    assert_eq!(s.lf_count, 1);
    assert_eq!(s.nbsp_count, 1);
    assert_eq!(s.zero_width_count, 4);
    assert_eq!(s.bidi_control_count, 12);
    assert_eq!(s.bom_count, 1);
    assert_eq!(s.ascii_control_count, 30);
    assert_eq!(s.other_invisible_count, 1 + 16); // SHY + 16 invisible spaces
    assert_eq!(s.total_count, 1 + 1 + 1 + 1 + 4 + 12 + 1 + 30 + 17);
    assert_eq!(s.counts_by_marker.values().sum::<usize>(), s.total_count);
    assert!(s.has_hidden_security_chars());

    // Default annotate_non_rendering_chars keeps actual '\n' after [LF]; option false omits it.
    assert!(doc.marked_text.contains("[LF]\n"));
    let (single_line, single_summary) = annotate_non_rendering_chars_with_options(&wrapped, false);
    assert!(!single_line.contains('\n'));
    assert!(single_line.contains("[LF]"));
    assert_eq!(single_summary, doc.non_rendering_summary);

    // Benign whitespace-only text must report has_hidden_security_chars() == false.
    let (_, benign_summary) = annotate_non_rendering_chars("    indented\tline\r\n\u{00A0}ok");
    assert!(!benign_summary.has_hidden_security_chars());
    assert_eq!(benign_summary.total_count, 4);
}

#[test]
fn deterministic_unicode_fuzzing_preserves_raw_bytes_and_summary_invariants() {
    let mut rng = SplitMix64::new(0xEACC_0163_DEAD_BEEFu64);
    let pool: &[char] = &[
        'a', ' ', 'Z', '\t', '\r', '\n', '\u{00A0}', '\u{200B}', '\u{200C}', '\u{200D}',
        '\u{2060}', '\u{FEFF}', '\u{00AD}', '\u{061C}', '\u{200E}', '\u{200F}', '\u{202E}',
        '\u{2066}', '\u{2069}', '\u{0000}', '\u{001B}', '\u{007F}', '\u{2003}', '\u{2028}',
        '\u{3000}', '世', '🦀', 'é',
    ];

    for _ in 0..200 {
        let len = rng.gen_range(256);
        let mut input = String::with_capacity(len * 2);
        for _ in 0..len {
            input.push(pool[rng.gen_range(pool.len())]);
        }

        let doc = build_exact_copy(input.clone(), ExactCopyScope::CodeBlock, None);
        assert_eq!(doc.raw_text, input);
        assert_eq!(doc.stats.byte_len, input.len());
        assert_eq!(doc.stats.char_count, input.chars().count());
        assert_eq!(doc.stats.sha256.len(), 64);

        let s = &doc.non_rendering_summary;
        let bucket_sum = s.tab_count
            + s.cr_count
            + s.lf_count
            + s.nbsp_count
            + s.zero_width_count
            + s.bidi_control_count
            + s.bom_count
            + s.ascii_control_count
            + s.other_invisible_count;
        assert_eq!(s.total_count, bucket_sum);
        assert_eq!(s.counts_by_marker.values().sum::<usize>(), s.total_count);
    }
}

// ---------------------------------------------------------------------------
// 2. Pure-Rust SHA-256 FIPS 180-4 verification
// ---------------------------------------------------------------------------

#[test]
fn pure_rust_sha256_matches_fips_180_4_known_vectors() {
    let vectors = [
        (
            "",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        // 56-byte input (triggers extra padding block in SHA-256).
        (
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        // 112-byte multi-block input.
        (
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
        ),
    ];

    for (input, expected_hex) in vectors {
        let doc = build_exact_copy(input, ExactCopyScope::Selection, None);
        assert_eq!(doc.stats.sha256, expected_hex);
    }
}

// ---------------------------------------------------------------------------
// 3. Exact boundary around MAX_INLINE_AGENT_COPY_CHARS = 10_000
// ---------------------------------------------------------------------------

#[test]
fn boundary_9999_and_10000_chars_including_multibyte_emoji_and_cjk_stay_inline() {
    assert_eq!(MAX_INLINE_AGENT_COPY_CHARS, 10_000);
    let temp = TempExportDir::new("inline_boundary");

    // Test ASCII (1B/char), CJK (3B/char = 30KB), and Emoji (4B/char = 40KB) at 9,999 and 10,000 chars.
    for (ch, expected_bytes_per_char) in [('a', 1usize), ('世', 3usize), ('🦀', 4usize)] {
        for char_len in [MAX_INLINE_AGENT_COPY_CHARS - 1, MAX_INLINE_AGENT_COPY_CHARS] {
            let text: String = std::iter::repeat_n(ch, char_len).collect();
            assert_eq!(text.chars().count(), char_len);
            assert_eq!(text.len(), char_len * expected_bytes_per_char);

            let doc = build_exact_copy(text.clone(), ExactCopyScope::FullPageSelectAll, None);
            let payload = prepare_agent_copy_payload_default(doc, temp.path())
                .expect("<= 10,000 chars must succeed");

            match payload {
                AgentCopyPayload::Inline(returned) => {
                    assert_eq!(returned.stats.char_count, char_len);
                    assert_eq!(returned.stats.byte_len, char_len * expected_bytes_per_char);
                    assert_eq!(returned.raw_text, text);
                }
                AgentCopyPayload::ExportedArtifact(_) => {
                    panic!(
                        "{char_len} chars of '{ch}' ({} bytes) must stay Inline",
                        text.len()
                    );
                }
            }
        }
    }

    // Export directory must never have been created for inline payloads.
    assert!(!temp.path().exists());
}

#[test]
fn boundary_10001_chars_and_large_multibyte_payloads_auto_export_untruncated_with_sha256() {
    let temp = TempExportDir::new("export_boundary");

    // 1. Exactly 10,001 multi-byte chars with tabs, CRLF, NBSP, ZWSP, and bidi controls.
    let prefix = "\t🦀日本語\r\n\u{00A0}\u{200B}\u{202E}"; // 10 chars
    assert_eq!(prefix.chars().count(), 10);
    let mut payload_10001 = String::from(prefix);
    payload_10001.extend(std::iter::repeat_n(
        '世',
        MAX_INLINE_AGENT_COPY_CHARS + 1 - 10,
    ));
    assert_eq!(
        payload_10001.chars().count(),
        MAX_INLINE_AGENT_COPY_CHARS + 1
    );

    let doc = build_exact_copy(
        payload_10001.clone(),
        ExactCopyScope::CodeBlock,
        Some("https://example.org/10001".to_owned()),
    );
    let expected_sha = doc.stats.sha256.clone();

    let result = prepare_agent_copy_payload_default(doc, temp.path())
        .expect("10,001 chars must auto-export");
    match result {
        AgentCopyPayload::ExportedArtifact(artifact) => {
            assert!(!artifact.truncated);
            assert_eq!(artifact.stats.char_count, MAX_INLINE_AGENT_COPY_CHARS + 1);
            assert_eq!(artifact.stats.byte_len, payload_10001.len());
            assert_eq!(artifact.sha256, expected_sha);
            assert_eq!(
                artifact.preview_raw.chars().count(),
                DEFAULT_EXPORT_PREVIEW_CHARS
            );
            assert!(artifact.preview_marked.contains("[TAB]"));
            assert!(artifact.preview_marked.contains("[CR][LF]\n"));
            assert!(artifact.preview_marked.contains("[NBSP]"));
            assert!(artifact.preview_marked.contains("[ZWSP]"));
            assert!(artifact.preview_marked.contains("[BIDI:RLO:U+202E]"));

            // Verify raw file on disk is 100% byte-for-byte identical and its SHA-256 matches metadata.
            let disk_raw = fs::read_to_string(&artifact.raw_artifact_path)
                .expect("read exported raw artifact");
            assert_eq!(disk_raw.as_bytes(), payload_10001.as_bytes());
            let recomputed = build_exact_copy(disk_raw, ExactCopyScope::CodeBlock, None);
            assert_eq!(recomputed.stats.sha256, artifact.sha256);

            // Verify marked artifact on disk exists and is untruncated.
            let marked_path = artifact
                .marked_artifact_path
                .as_ref()
                .expect("marked artifact must be written by default");
            let disk_marked =
                fs::read_to_string(marked_path).expect("read exported marked artifact");
            assert!(
                disk_marked.starts_with("[TAB]🦀日本語[CR][LF]\n[NBSP][ZWSP][BIDI:RLO:U+202E]")
            );
            assert!(disk_marked.ends_with('世'));

            // Verify metadata JSON sidecar deserializes cleanly and matches digest.
            let meta_bytes = fs::read_to_string(&artifact.metadata_artifact_path)
                .expect("read metadata JSON sidecar");
            let sidecar: ExportedCopyArtifact =
                serde_json::from_str(&meta_bytes).expect("valid ExportedCopyArtifact JSON");
            assert!(!sidecar.truncated);
            assert_eq!(sidecar.sha256, expected_sha);
            assert_eq!(sidecar.stats.char_count, MAX_INLINE_AGENT_COPY_CHARS + 1);
            assert_eq!(sidecar.non_rendering_summary.bidi_control_count, 1);
            assert_eq!(sidecar.non_rendering_summary.zero_width_count, 1);
            assert!(sidecar.non_rendering_summary.has_hidden_security_chars());
        }
        AgentCopyPayload::Inline(_) => panic!("10,001 chars must NOT stay Inline"),
    }

    // 2. Large HTML code block (>25,000 multi-byte chars) exported without marked file.
    let temp_raw_only = TempExportDir::new("large_raw_only");
    let code_line = "    // 🦀 comment\tval = \"日本語\";\n";
    let large_code = code_line.repeat(850); // > 25,000 chars
    assert!(large_code.chars().count() > 25_000);

    let html = format!("<html><body><pre>{large_code}</pre></body></html>");
    let html_doc = extract_exact_copy_from_html(
        &html,
        ExactCopyScope::FullPageSelectAll,
        Some("https://example.org/large-code".to_owned()),
    );
    let expected_large_sha = html_doc.stats.sha256.clone();

    let cfg = ExactCopyExportConfig {
        include_marked_artifact: false,
        ..ExactCopyExportConfig::default()
    };
    let large_payload = prepare_agent_copy_payload(html_doc, temp_raw_only.path(), &cfg)
        .expect("large payload export must succeed");
    match large_payload {
        AgentCopyPayload::ExportedArtifact(artifact) => {
            assert!(!artifact.truncated);
            assert!(artifact.marked_artifact_path.is_none());
            assert_eq!(artifact.sha256, expected_large_sha);
            let disk_raw =
                fs::read_to_string(&artifact.raw_artifact_path).expect("read large raw artifact");
            assert_eq!(disk_raw, large_code);
            let recomputed = build_exact_copy(disk_raw, ExactCopyScope::FullPageSelectAll, None);
            assert_eq!(recomputed.stats.sha256, expected_large_sha);
        }
        AgentCopyPayload::Inline(_) => panic!("large >25k payload must export"),
    }
}

// ---------------------------------------------------------------------------
// 4. Path confinement & safe filename handling
// ---------------------------------------------------------------------------

#[test]
fn export_artifact_prefix_enforces_path_confinement_against_traversal_dotfile_and_bidi_spoofing() {
    let oversized_prefix = "x".repeat(200);
    let adversarial_prefixes: &[&str] = &[
        "../../etc/passwd",
        "..\\..\\Windows\\System32\\cmd",
        "/etc/shadow",
        ".hidden_dotfile",
        "...",
        "",
        "   ",
        "\u{202E}txt.exe",
        "safe\u{200B}name\u{FEFF}",
        "nul\0byte",
        "ctrl\n\r\t\x1b[31m",
        "unicode_日本語_🦀",
        &oversized_prefix,
    ];

    let text = "a".repeat(MAX_INLINE_AGENT_COPY_CHARS + 1);

    for (idx, &bad_prefix) in adversarial_prefixes.iter().enumerate() {
        let temp = TempExportDir::new(&format!("confine_{idx}"));
        let doc = build_exact_copy(text.clone(), ExactCopyScope::Selection, None);
        let cfg = ExactCopyExportConfig {
            artifact_prefix: bad_prefix.to_owned(),
            include_marked_artifact: true,
            ..ExactCopyExportConfig::default()
        };

        let payload = prepare_agent_copy_payload(doc, temp.path(), &cfg)
            .unwrap_or_else(|e| panic!("export with prefix {bad_prefix:?} failed: {e}"));

        let AgentCopyPayload::ExportedArtifact(artifact) = payload else {
            panic!("expected ExportedArtifact");
        };

        let marked_path = artifact
            .marked_artifact_path
            .as_ref()
            .expect("marked artifact expected");

        for path in [
            &artifact.raw_artifact_path,
            marked_path,
            &artifact.metadata_artifact_path,
        ] {
            // Every exported file must be a direct child of export_dir (zero path traversal).
            assert_eq!(
                path.parent(),
                Some(temp.path()),
                "artifact {} escaped export_dir {} for prefix {bad_prefix:?}",
                path.display(),
                temp.path().display()
            );

            let fname = path
                .file_name()
                .and_then(|n| n.to_str())
                .expect("UTF-8 filename");
            assert!(!fname.is_empty());
            assert!(
                !fname.starts_with('.'),
                "filename '{fname}' must not be a dotfile for prefix {bad_prefix:?}"
            );
            assert!(
                !fname.contains(".."),
                "filename '{fname}' must not contain '..' for prefix {bad_prefix:?}"
            );
            assert!(
                !fname.contains('/') && !fname.contains('\\'),
                "filename '{fname}' must not contain path separators for prefix {bad_prefix:?}"
            );
            assert!(
                fname.is_ascii()
                    && fname
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')),
                "filename '{fname}' must contain only safe ASCII chars for prefix {bad_prefix:?}"
            );
            assert!(
                fname.len() <= 48 + 1 + 16 + 12,
                "filename '{fname}' exceeded bounded length"
            );
            assert!(path.exists(), "exported file {} must exist", path.display());
        }
    }
}

#[test]
fn prepare_agent_copy_payload_rejects_parent_traversal_and_symlinks() {
    let temp = TempExportDir::new("exact_copy_traversal_symlink");
    let doc = build_exact_copy(
        "sensitive export text exceeding inline limit",
        ExactCopyScope::Selection,
        None,
    );
    let cfg = ExactCopyExportConfig {
        max_inline_chars: 1,
        preview_chars: 16,
        include_marked_artifact: true,
        artifact_prefix: "sec".to_owned(),
    };

    // Parent traversal in export_dir must be rejected without creating files.
    let traversal_dir = temp.path().join("..").join("should_not_exist_exact_copy");
    let traversal_res = prepare_agent_copy_payload(doc.clone(), &traversal_dir, &cfg);
    assert!(
        traversal_res.is_err(),
        "export_dir containing `..` must be rejected"
    );
    assert!(!traversal_dir.exists());

    // Embedded NUL byte in export_dir must be rejected.
    let nul_dir = temp.path().join("bad\0exact_copy");
    let nul_res = prepare_agent_copy_payload(doc.clone(), &nul_dir, &cfg);
    assert!(
        nul_res.is_err(),
        "export_dir containing embedded NUL byte must be rejected"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        // Symlink export_dir must be rejected.
        let outside = TempExportDir::new("exact_copy_symlink_dir_target");
        fs::create_dir_all(temp.path()).expect("create temp dir");
        fs::create_dir_all(outside.path()).expect("create outside dir");
        let link_dir = temp.path().join("link_export_dir");
        std::os::unix::fs::symlink(outside.path(), &link_dir).expect("create symlink export_dir");
        let symlink_dir_res = prepare_agent_copy_payload(doc.clone(), &link_dir, &cfg);
        assert!(
            symlink_dir_res.is_err(),
            "symlink export_dir must be rejected"
        );
        assert_eq!(
            std::fs::read_dir(outside.path()).expect("read dir").count(),
            0
        );

        // Symlinked ancestor directory must be rejected without creating anything in outside.
        let nested_under_link = link_dir.join("nested_child");
        let symlink_ancestor_res =
            prepare_agent_copy_payload(doc.clone(), &nested_under_link, &cfg);
        assert!(
            symlink_ancestor_res.is_err(),
            "export_dir under symlinked ancestor must be rejected"
        );
        assert_eq!(
            std::fs::read_dir(outside.path()).expect("read dir").count(),
            0
        );

        // Pre-existing symlink at raw artifact target must be rejected before writing.
        let safe_raw_dir = temp.path().join("safe_export_raw");
        std::fs::create_dir_all(&safe_raw_dir).expect("create safe_raw_dir");
        let raw_victim = outside.path().join("victim_raw.txt");
        std::fs::write(&raw_victim, b"original-untouched").expect("write raw victim");
        let short_hash = &doc.stats.sha256[..16];
        let raw_link = safe_raw_dir.join(format!("sec_{short_hash}_raw.txt"));
        std::os::unix::fs::symlink(&raw_victim, &raw_link).expect("create raw artifact symlink");

        let symlink_raw_res = prepare_agent_copy_payload(doc.clone(), &safe_raw_dir, &cfg);
        assert!(
            symlink_raw_res.is_err(),
            "symlink raw artifact path must be rejected"
        );
        assert_eq!(
            std::fs::read_to_string(&raw_victim).expect("read raw victim"),
            "original-untouched"
        );

        // Pre-existing symlink at marked artifact target must be rejected before writing.
        let safe_marked_dir = temp.path().join("safe_export_marked");
        std::fs::create_dir_all(&safe_marked_dir).expect("create safe_marked_dir");
        let marked_victim = outside.path().join("victim_marked.txt");
        std::fs::write(&marked_victim, b"marked-untouched").expect("write marked victim");
        let marked_link = safe_marked_dir.join(format!("sec_{short_hash}_marked.txt"));
        std::os::unix::fs::symlink(&marked_victim, &marked_link)
            .expect("create marked artifact symlink");

        let symlink_marked_res = prepare_agent_copy_payload(doc.clone(), &safe_marked_dir, &cfg);
        assert!(
            symlink_marked_res.is_err(),
            "symlink marked artifact path must be rejected"
        );
        assert_eq!(
            std::fs::read_to_string(&marked_victim).expect("read marked victim"),
            "marked-untouched"
        );

        // Pre-existing symlink at metadata artifact target must be rejected before writing.
        let safe_meta_dir = temp.path().join("safe_export_meta");
        std::fs::create_dir_all(&safe_meta_dir).expect("create safe_meta_dir");
        let meta_victim = outside.path().join("victim_meta.json");
        std::fs::write(&meta_victim, b"meta-untouched").expect("write meta victim");
        let meta_link = safe_meta_dir.join(format!("sec_{short_hash}_meta.json"));
        std::os::unix::fs::symlink(&meta_victim, &meta_link).expect("create meta artifact symlink");

        let symlink_meta_res = prepare_agent_copy_payload(doc.clone(), &safe_meta_dir, &cfg);
        assert!(
            symlink_meta_res.is_err(),
            "symlink metadata artifact path must be rejected"
        );
        assert_eq!(
            std::fs::read_to_string(&meta_victim).expect("read meta victim"),
            "meta-untouched"
        );

        // Clean export must enforce owner-only 0o700 on export_dir and 0o600 on all artifacts.
        let private_dir = temp.path().join("private_export_modes");
        let payload =
            prepare_agent_copy_payload(doc, &private_dir, &cfg).expect("clean export should work");
        let AgentCopyPayload::ExportedArtifact(artifact) = payload else {
            panic!("expected ExportedArtifact for payload exceeding max_inline_chars");
        };
        let dir_mode = std::fs::symlink_metadata(&private_dir)
            .expect("stat export_dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "export_dir must have owner-only 0o700 mode, got {dir_mode:#o}"
        );
        let marked_path = artifact
            .marked_artifact_path
            .as_ref()
            .expect("marked artifact path");
        for artifact_path in [
            &artifact.raw_artifact_path,
            marked_path,
            &artifact.metadata_artifact_path,
        ] {
            let file_mode = std::fs::symlink_metadata(artifact_path)
                .expect("stat exported artifact")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                file_mode,
                0o600,
                "artifact '{}' must have owner-only 0o600 mode, got {file_mode:#o}",
                artifact_path.display()
            );
        }
    }
}
