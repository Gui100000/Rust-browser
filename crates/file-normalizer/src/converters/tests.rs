use std::path::Path;

use browser_core::TrustLevel;

use crate::normalizer::{DocumentNormalizer, NormalizationInput, NormalizerError};

use super::mime::infer_mime_from_path;
use super::*;

#[cfg(feature = "documents")]
#[test]
fn yolowdoc_normalizes_csv_into_markdown_table() {
    let csv = b"name,status\nRust,pure\n";
    let fc = UniversalNormalizer::default()
        .normalize_bytes(
            "https://example.org/stats.csv",
            Some("stats.csv"),
            "text/csv",
            csv,
        )
        .expect("csv should normalize via yolowdoc");
    assert_eq!(fc.bundle.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(fc.bundle.provenance, "https://example.org/stats.csv");
    assert!(
        fc.bundle.markdown.contains("| name | status |"),
        "unexpected markdown: {}",
        fc.bundle.markdown
    );
    assert!(fc.bundle.markdown.contains("| Rust | pure |"));
}

#[test]
fn universal_normalizer_handles_local_file_path() {
    let path = std::env::temp_dir().join(format!(
        "rust_browser_local_doc_{}.html",
        std::process::id()
    ));
    std::fs::write(
        &path,
        "<html><body><h1>Local File</h1><pre><code>  indented()</code></pre></body></html>",
    )
    .unwrap();

    let fc = UniversalNormalizer::default()
        .normalize_file(&path)
        .expect("local html file should normalize");
    assert_eq!(fc.bundle.trust, TrustLevel::UntrustedWebContent);
    assert!(
        fc.bundle.provenance.starts_with("file://") && !fc.bundle.provenance.is_empty(),
        "local file provenance must be non-empty: {}",
        fc.bundle.provenance
    );
    assert!(fc.bundle.markdown.contains("# Local File"));
    assert_eq!(fc.bundle.code_blocks.len(), 1);
    assert_eq!(fc.bundle.code_blocks[0].content, "  indented()");

    let _ = std::fs::remove_file(&path);
}

#[test]
fn rejects_oversized_bytes_and_files() {
    let normalizer = UniversalNormalizer::default().with_max_bytes(16);
    let err = normalizer
        .normalize_bytes("https://example.org/big", None, "text/plain", &[b'a'; 17])
        .expect_err("oversized byte slice should be rejected");
    assert!(matches!(err, NormalizerError::ConversionFailed(_)));

    let path =
        std::env::temp_dir().join(format!("rust_browser_oversized_{}.txt", std::process::id()));
    std::fs::write(&path, "0123456789abcdef_extra").unwrap();
    let err = normalizer
        .normalize_file(&path)
        .expect_err("oversized file should be rejected");
    assert!(matches!(err, NormalizerError::ConversionFailed(_)));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn rejects_directories_and_enforces_allowed_root_including_symlinks() {
    let base_dir =
        std::env::temp_dir().join(format!("rust_browser_root_guard_{}", std::process::id()));
    let allowed_dir = base_dir.join("allowed");
    let outside_dir = base_dir.join("outside");
    let _ = std::fs::remove_dir_all(&base_dir);
    std::fs::create_dir_all(&allowed_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let inside_file = allowed_dir.join("ok.txt");
    let outside_file = outside_dir.join("secret.txt");
    std::fs::write(&inside_file, "hello").unwrap();
    std::fs::write(&outside_file, "secret").unwrap();

    let normalizer =
        UniversalNormalizer::with_limits(DEFAULT_MAX_INGESTION_BYTES, Some(allowed_dir.clone()));

    // Directory itself must be rejected as non-regular file.
    let dir_err = normalizer
        .normalize_file(&allowed_dir)
        .expect_err("directory should be rejected");
    assert!(matches!(dir_err, NormalizerError::ConversionFailed(_)));

    // File inside allowed root succeeds.
    let ok = normalizer
        .normalize_file(&inside_file)
        .expect("file inside allowed root should succeed");
    assert!(ok.bundle.markdown.contains("hello"));

    // File outside allowed root fails.
    let out_err = normalizer
        .normalize_file(&outside_file)
        .expect_err("file outside allowed root should be rejected");
    assert!(matches!(out_err, NormalizerError::ConversionFailed(_)));

    // Symlink inside allowed root pointing outside allowed root must fail after canonicalization.
    #[cfg(unix)]
    {
        let escape_link = allowed_dir.join("escape.txt");
        std::os::unix::fs::symlink(&outside_file, &escape_link).unwrap();
        let sym_err = normalizer
            .normalize_file(&escape_link)
            .expect_err("symlink escaping allowed root must be rejected");
        assert!(matches!(sym_err, NormalizerError::ConversionFailed(_)));
    }

    let _ = std::fs::remove_dir_all(&base_dir);
}

#[test]
fn universal_normalizer_dispatches_html_plain_and_markdown_directly() {
    let normalizer = UniversalNormalizer::default();

    // HTML dispatch (including MIME parameters).
    let html_input = NormalizationInput {
        source_uri: "https://example.org/page".to_owned(),
        mime_type: "text/html; charset=utf-8".to_owned(),
        content: "<html><body><h1>Direct HTML</h1><pre><code class=\"language-python\">def f():\n    return 42</code></pre></body></html>".to_owned(),
    };
    let html_bundle = normalizer
        .normalize(&html_input)
        .expect("HTML should dispatch directly");
    assert!(html_bundle.markdown.contains("# Direct HTML"));
    assert_eq!(html_bundle.code_blocks.len(), 1);
    assert_eq!(
        html_bundle.code_blocks[0].content,
        "def f():\n    return 42"
    );

    // Plain text dispatch (exact MIME and parameterized MIME).
    let plain_input = NormalizationInput {
        source_uri: "https://example.org/notes.txt".to_owned(),
        mime_type: "text/plain".to_owned(),
        content: "Hello plain text".to_owned(),
    };
    let plain_bundle = normalizer
        .normalize(&plain_input)
        .expect("plain text should dispatch directly");
    assert_eq!(plain_bundle.markdown, "Hello plain text");
    assert_eq!(plain_bundle.raw.mime_type, "text/plain");
    assert_eq!(plain_bundle.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(plain_bundle.provenance, "https://example.org/notes.txt");

    let plain_param_input = NormalizationInput {
        source_uri: "https://example.org/notes_utf8.txt".to_owned(),
        mime_type: "TEXT/PLAIN; charset=utf-8".to_owned(),
        content: "Hello utf8 text".to_owned(),
    };
    let plain_param_bundle = normalizer
        .normalize(&plain_param_input)
        .expect("parameterized plain text should normalize");
    assert_eq!(plain_param_bundle.markdown, "Hello utf8 text");
    assert_eq!(plain_param_bundle.raw.mime_type, "text/plain");
    assert_eq!(plain_param_bundle.trust, TrustLevel::UntrustedWebContent);

    // Markdown dispatch with preserved code indentation.
    let md_input = NormalizationInput {
        source_uri: "https://example.org/readme.md".to_owned(),
        mime_type: "text/markdown".to_owned(),
        content: "# Title\n\n```rust\nfn main() {\n    println!(\"ok\");\n}\n```\n".to_owned(),
    };
    let md_bundle = normalizer
        .normalize(&md_input)
        .expect("markdown should dispatch directly");
    assert_eq!(md_bundle.code_blocks.len(), 1);
    assert_eq!(
        md_bundle.code_blocks[0].content,
        "fn main() {\n    println!(\"ok\");\n}"
    );
    assert_eq!(md_bundle.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(md_bundle.provenance, "https://example.org/readme.md");

    // Enforce max_bytes limit on direct normalize() path as well.
    let bounded = UniversalNormalizer::default().with_max_bytes(8);
    let err = bounded
        .normalize(&plain_input)
        .expect_err("oversized NormalizationInput should be rejected");
    assert!(matches!(err, NormalizerError::ConversionFailed(_)));

    // Disallowed URI schemes must be rejected on both normalize() and normalize_bytes().
    for bad_uri in [
        "file:///etc/hosts",
        "javascript:alert(1)",
        "data:text/plain,hi",
        "",
    ] {
        let bad_input = NormalizationInput {
            source_uri: bad_uri.to_owned(),
            mime_type: "text/plain".to_owned(),
            content: "hi".to_owned(),
        };
        assert!(matches!(
            normalizer.normalize(&bad_input),
            Err(NormalizerError::InvalidSourceUri(_))
        ));
        assert!(matches!(
            normalizer.normalize_bytes(bad_uri, None, "text/plain", b"hi"),
            Err(NormalizerError::InvalidSourceUri(_))
        ));
    }
}

#[test]
fn supports_mime_matches_cargo_features() {
    let normalizer = UniversalNormalizer::default();

    // Always supported across --no-default-features and --all-features.
    for mime in [
        "text/html",
        "text/html; charset=utf-8",
        "text/plain",
        "text/markdown",
        "image/png",
        "image/jpeg",
        "image/webp",
        "image/gif",
        "image/x-portable-anymap",
        "video/mp4",
        "video/webm",
        "audio/wav",
        "audio/x-wav",
        "audio/wave",
        "AUDIO/WAV; codecs=1",
    ] {
        assert!(
            normalizer.supports_mime(mime),
            "{mime} should always be supported"
        );
    }

    // Gated on `feature = "media"`.
    for mime in ["audio/mpeg", "audio/flac", "audio/ogg", "audio/aac"] {
        assert_eq!(
            normalizer.supports_mime(mime),
            cfg!(feature = "media"),
            "{mime} support must match feature = \"media\""
        );
    }

    // Gated on `feature = "pdf"`.
    for mime in ["application/pdf", "application/pdf; version=1.7"] {
        assert_eq!(
            normalizer.supports_mime(mime),
            cfg!(feature = "pdf"),
            "{mime} support must match feature = \"pdf\""
        );
    }

    // Gated on `feature = "documents"`.
    for mime in [
        "text/csv",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.oasis.opendocument.text",
        "application/vnd.oasis.opendocument.spreadsheet",
        "application/vnd.oasis.opendocument.presentation",
        "application/vnd.oasis.opendocument.text; charset=utf-8",
        "application/rtf",
        "application/epub+zip",
    ] {
        assert_eq!(
            normalizer.supports_mime(mime),
            cfg!(feature = "documents"),
            "{mime} support must match feature = \"documents\""
        );
    }

    // Never supported.
    assert!(!normalizer.supports_mime("application/octet-stream"));
    assert!(!normalizer.supports_mime("image/bmp"));

    // Preserve existing error contract: compressed audio without `media` still yields ConversionFailed.
    #[cfg(not(feature = "media"))]
    {
        let err = normalizer
            .normalize_bytes(
                "https://example.org/track.flac",
                Some("track.flac"),
                "audio/flac",
                b"fLaC\x00\x00\x00\x22",
            )
            .expect_err("compressed audio without media feature must fail closed");
        assert!(matches!(err, NormalizerError::ConversionFailed(_)));
    }
}

#[test]
fn infers_opendocument_mime_types_from_extensions() {
    for (file, expected) in [
        ("report.odt", "application/vnd.oasis.opendocument.text"),
        (
            "BUDGET.ODS",
            "application/vnd.oasis.opendocument.spreadsheet",
        ),
        (
            "deck.odp",
            "application/vnd.oasis.opendocument.presentation",
        ),
    ] {
        assert_eq!(infer_mime_from_path(Path::new(file)), expected);
    }
}

#[test]
fn dispatches_pdf_magic_bytes_and_rejects_encrypted_pdfs_fail_closed() {
    let normalizer = UniversalNormalizer::default();
    let encrypted =
        b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Encrypt 3 0 R >>\n%%EOF";
    let enc_err = normalizer
        .normalize_bytes(
            "https://example.org/secret",
            None,
            "application/octet-stream",
            encrypted,
        )
        .expect_err("encrypted PDF must be rejected before dispatch");
    assert!(matches!(
        enc_err,
        NormalizerError::DrmOrEncryptedContent { ref format, .. } if format == "pdf"
    ));

    let mut pdf = Vec::from(&b"%PDF-1.4\n"[..]);
    let objects: [&[u8]; 5] = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        b"4 0 obj << /Length 44 >> stream\nBT /F1 12 Tf 10 100 Td (Hello Pure Rust PDF) Tj ET\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ];
    let mut offsets = Vec::with_capacity(objects.len());
    for obj in objects {
        offsets.push(pdf.len());
        pdf.extend_from_slice(obj);
    }
    let xref_pos = pdf.len();
    pdf.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
    for off in offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer << /Size 6 /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n").as_bytes(),
    );

    let octet_res = normalizer.normalize_bytes(
        "https://example.org/download",
        None,
        "application/octet-stream",
        &pdf,
    );
    let path = std::env::temp_dir().join(format!("rust_browser_pdf_{}", std::process::id()));
    std::fs::write(&path, &pdf).unwrap();
    let file_res = normalizer.normalize_file(&path);
    let _ = std::fs::remove_file(&path);

    #[cfg(feature = "pdf")]
    {
        for fc in [
            octet_res.expect("application/octet-stream PDF should dispatch to yolowpdf"),
            file_res.expect("extensionless local PDF should dispatch to yolowpdf"),
        ] {
            assert_eq!(fc.bundle.raw.mime_type, "application/pdf");
            assert!(fc.bundle.markdown.contains("Hello Pure Rust PDF"));
        }
    }
    #[cfg(not(feature = "pdf"))]
    for res in [octet_res, file_res] {
        assert!(matches!(res, Err(NormalizerError::UnsupportedMimeType(_))));
    }
}
