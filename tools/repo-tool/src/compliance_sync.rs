//! Compliance documentation sync, freshness, and readability guards.
//!
//! Enforces workspace crate + `android/` scope parity in `SECURITY.md`, rejects
//! stale prototype claims in `PRIVACY.md` / `SECURITY.md` and stale freeze
//! watermarks in `ACCESSIBILITY.md`, and checks line length (`<= 500` chars)
//! and inline `PR #NNN` citation density (`<= 2`) across compliance docs.

use std::fs;
use std::path::Path;

pub(crate) const MAX_DOC_LINE_CHARS: usize = 500;
pub(crate) const MAX_CORE_GUIDE_PR_CITATIONS: usize = 2;

const STALE_PRIVACY_PHRASES: &[&str] = &[
    "local-only pure-rust workspace library and cli prototype",
    "phases 1\u{2013}2 implemented, phases 3\u{2013}6 planned",
    "phases 1-2 implemented, phases 3-6 planned",
    "not yet wired in phases 1\u{2013}2",
    "not yet wired in phases 1-2",
    "not fetched over the network in phases 1\u{2013}2",
    "not fetched over the network in phases 1-2",
    "out of scope until phases 3\u{2013}4",
    "out of scope until phases 3-4",
    "desktop browser profile migration (phase 5) remain planned",
];

const STALE_SECURITY_PHRASES: &[&str] = &[
    "phases 1\u{2013}2 implemented on",
    "phases 1-2 implemented on",
    "gui shell (`iced`/`egui`)",
    "gui shell (iced/egui)",
    "live cdp/http endpoints, gui shell",
    "are not yet implemented on `main`",
];

const STALE_ACCESSIBILITY_MARKERS: &[&str] = &["pr #239", "8b7ca84"];

pub(crate) fn check_compliance_docs(
    repo_root: &Path,
    expected_crate_names: &[String],
    errors: &mut Vec<String>,
) {
    let privacy = read_if_present(&repo_root.join("PRIVACY.md"), "PRIVACY.md", errors);
    let security = read_if_present(&repo_root.join("SECURITY.md"), "SECURITY.md", errors);
    let accessibility = read_if_present(
        &repo_root.join("ACCESSIBILITY.md"),
        "ACCESSIBILITY.md",
        errors,
    );
    let has_android_host = repo_root.join("android/build.gradle.kts").is_file();

    validate_compliance_docs(
        privacy.as_deref(),
        security.as_deref(),
        accessibility.as_deref(),
        expected_crate_names,
        has_android_host,
        errors,
    );
}

fn read_if_present(path: &Path, label: &str, errors: &mut Vec<String>) -> Option<String> {
    if !path.is_file() {
        return None;
    }
    match fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(err) => {
            errors.push(format!("Failed to read `{label}`: {err}"));
            None
        }
    }
}

pub(crate) fn validate_compliance_docs(
    privacy_md: Option<&str>,
    security_md: Option<&str>,
    accessibility_md: Option<&str>,
    expected_crate_names: &[String],
    has_android_host: bool,
    errors: &mut Vec<String>,
) {
    if let Some(text) = privacy_md {
        check_markdown_readability("PRIVACY.md", text, true, errors);
        check_stale_phrases(
            "PRIVACY.md",
            text,
            STALE_PRIVACY_PHRASES,
            "stale prototype claim",
            errors,
        );
    }

    if let Some(text) = security_md {
        check_markdown_readability("SECURITY.md", text, true, errors);
        let missing_crates: Vec<&str> = expected_crate_names
            .iter()
            .map(String::as_str)
            .filter(|crate_name| !contains_crate_reference(text, crate_name))
            .collect();
        if !missing_crates.is_empty() {
            errors.push(format!(
                "`SECURITY.md` is missing workspace crate(s) in supported scope: {missing_crates:?}."
            ));
        }
        if has_android_host && !text.contains("android/") {
            errors.push(
                "`SECURITY.md` must reference `android/` while `android/build.gradle.kts` exists on `main`."
                    .into(),
            );
        }
        check_stale_phrases(
            "SECURITY.md",
            text,
            STALE_SECURITY_PHRASES,
            "stale prototype/scope claim",
            errors,
        );
    }

    if let Some(text) = accessibility_md {
        check_markdown_readability("ACCESSIBILITY.md", text, true, errors);
        check_stale_phrases(
            "ACCESSIBILITY.md",
            text,
            STALE_ACCESSIBILITY_MARKERS,
            "stale PR #239 freeze watermark",
            errors,
        );
    }
}

fn check_stale_phrases(
    doc_name: &str,
    doc_text: &str,
    phrases: &[&str],
    kind: &str,
    errors: &mut Vec<String>,
) {
    let mut in_code_fence = false;
    for (idx, line) in doc_text.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = line.trim();
        if stripped.starts_with("```") || stripped.starts_with("~~~") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence {
            continue;
        }
        let lower = line.to_lowercase();
        for phrase in phrases {
            if lower.contains(phrase) {
                errors.push(format!(
                    "`{doc_name}:{line_no}` contains {kind} `{phrase}`; update compliance disclosures to match `main`."
                ));
            }
        }
    }
}

fn contains_crate_reference(haystack: &str, crate_name: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(crate_name) {
        let pos = start + rel;
        let end = pos + crate_name.len();
        let prev_ok = pos == 0 || !is_crate_ident_byte(bytes[pos - 1]);
        let next_ok = end == bytes.len() || !is_crate_ident_byte(bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn is_crate_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

pub(crate) fn check_markdown_readability(
    doc_name: &str,
    doc_text: &str,
    enforce_pr_limit: bool,
    errors: &mut Vec<String>,
) {
    let mut in_code_fence = false;
    for (idx, line) in doc_text.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = line.trim();
        if stripped.starts_with("```") || stripped.starts_with("~~~") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence || is_badge_line(stripped) {
            continue;
        }
        let char_len = line.chars().count();
        if char_len > MAX_DOC_LINE_CHARS {
            errors.push(format!(
                "`{doc_name}:{line_no}` exceeds max line length ({char_len} > {MAX_DOC_LINE_CHARS} chars); \
                 keep core guides concise and move granular PR history to CHANGELOG.md."
            ));
        }
    }

    if enforce_pr_limit {
        let pr_count = count_pr_citations(doc_text);
        if pr_count > MAX_CORE_GUIDE_PR_CITATIONS {
            errors.push(format!(
                "`{doc_name}` contains {pr_count} inline `PR #NNN` citations \
                 (max allowed: {MAX_CORE_GUIDE_PR_CITATIONS}); move granular PR history to CHANGELOG.md."
            ));
        }
    }
}

pub(crate) fn is_badge_line(stripped: &str) -> bool {
    let Some(rest) = stripped.strip_prefix("[![") else {
        return false;
    };
    let Some(mid) = rest.find("](") else {
        return false;
    };
    let after_img = &rest[mid + 2..];
    let Some(end_img) = after_img.find(")](") else {
        return false;
    };
    let after_link = &after_img[end_img + 3..];
    after_link.ends_with(')') && !after_link[..after_link.len() - 1].contains(')')
}

pub(crate) fn count_pr_citations(text: &str) -> usize {
    let lower = text.to_lowercase();
    let bytes = lower.as_bytes();
    let mut count = 0;
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i] == b'p' && bytes[i + 1] == b'r' {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if prev_ok {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'#' {
                    j += 1;
                    let digit_start = j;
                    while j < bytes.len() && bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                    let next_ok =
                        j == bytes.len() || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_');
                    if j > digit_start && next_ok {
                        count += 1;
                        i = j;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_crates() -> Vec<String> {
        vec![
            "agent-mcp".into(),
            "browser-app".into(),
            "browser-app-ffi".into(),
            "browser-core".into(),
            "browser-migrator".into(),
            "browser-ui".into(),
            "file-normalizer".into(),
            "media-describer".into(),
            "web-engine".into(),
        ]
    }

    fn valid_privacy() -> &'static str {
        "# Privacy Policy\n\nImplemented on `main`: zero telemetry, opt-in `net`, `updater`, `redb`, `secure_fs`, and `SafetyPromptLayout`.\n"
    }

    fn valid_security() -> &'static str {
        "# Security Policy\n\n\
         Supported on `main`: `browser-core`, `web-engine`, `file-normalizer`, `media-describer`, \
         `agent-mcp`, `browser-migrator`, `browser-ui`, `browser-app`, `browser-app-ffi`, and `android/`.\n"
    }

    fn valid_accessibility() -> &'static str {
        "# Accessibility Statement\n\nImplemented on `main`: AccessKit 0.25.2, AriaRole::Group, lang inheritance, HiDPI text fixes, and Android TalkBack.\n"
    }

    #[test]
    fn compliance_sync_passes_for_aligned_documents() {
        let mut errors = Vec::new();
        validate_compliance_docs(
            Some(valid_privacy()),
            Some(valid_security()),
            Some(valid_accessibility()),
            &sample_crates(),
            true,
            &mut errors,
        );
        assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
    }

    #[test]
    fn compliance_sync_rejects_missing_workspace_crate_and_android_host() {
        // Deliberately omit `browser-app` (only include `browser-app-ffi` to verify boundary check)
        // and omit `android/`.
        let security = "\
            # Security Policy\n\
            `browser-core`, `web-engine`, `file-normalizer`, `media-describer`, \
            `agent-mcp`, `browser-migrator`, `browser-ui`, `browser-app-ffi`.\n";
        let mut errors = Vec::new();
        validate_compliance_docs(
            Some(valid_privacy()),
            Some(security),
            Some(valid_accessibility()),
            &sample_crates(),
            true,
            &mut errors,
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("SECURITY.md") && e.contains("browser-app")),
            "expected missing browser-app crate error, got: {errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("SECURITY.md") && e.contains("android/")),
            "expected missing android/ error, got: {errors:?}"
        );
    }

    #[test]
    fn compliance_sync_allows_omitting_android_when_host_absent() {
        let security = "\
            # Security Policy\n\
            `browser-core`, `web-engine`, `file-normalizer`, `media-describer`, \
            `agent-mcp`, `browser-migrator`, `browser-ui`, `browser-app`, `browser-app-ffi`.\n";
        let mut errors = Vec::new();
        validate_compliance_docs(
            Some(valid_privacy()),
            Some(security),
            Some(valid_accessibility()),
            &sample_crates(),
            false,
            &mut errors,
        );
        assert!(errors.is_empty(), "expected no errors, got: {errors:?}");
    }

    #[test]
    fn compliance_sync_rejects_stale_prototype_phrases_and_watermarks() {
        let stale_privacy = "# Privacy\nRust-browser is currently a local-only Pure-Rust workspace library and CLI prototype.\n";
        let stale_security = format!(
            "{}\nPhases 1\u{2013}2 implemented on `main`; GUI shell (`iced`/`egui`) are not yet implemented on `main`.\n",
            valid_security()
        );
        let stale_a11y = "# Accessibility\nMerged through PR #239 (`8b7ca84`).\n";

        let mut errors = Vec::new();
        validate_compliance_docs(
            Some(stale_privacy),
            Some(&stale_security),
            Some(stale_a11y),
            &sample_crates(),
            true,
            &mut errors,
        );
        assert!(
            errors.iter().any(|e| e.contains("PRIVACY.md")),
            "expected stale PRIVACY.md error, got: {errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("SECURITY.md")),
            "expected stale SECURITY.md error, got: {errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("ACCESSIBILITY.md") && e.contains("pr #239")),
            "expected stale PR #239 error, got: {errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("ACCESSIBILITY.md") && e.contains("8b7ca84")),
            "expected stale 8b7ca84 error, got: {errors:?}"
        );
    }

    #[test]
    fn compliance_sync_enforces_line_length_and_pr_citation_cap() {
        let overlong = "a".repeat(MAX_DOC_LINE_CHARS + 1);
        let fenced_long = format!("```text\n{overlong}\n```\n");
        let badge_long = format!(
            "[![badge](https://example.com/{})](https://example.com/target)\n",
            "b".repeat(MAX_DOC_LINE_CHARS)
        );
        let privacy_with_overlong = format!("{}\n{overlong}\n", valid_privacy());
        let a11y_with_many_prs = format!(
            "{}\nSee PR #243, PR #262, and PR #279.\n{fenced_long}{badge_long}",
            valid_accessibility()
        );

        let mut errors = Vec::new();
        validate_compliance_docs(
            Some(&privacy_with_overlong),
            Some(valid_security()),
            Some(&a11y_with_many_prs),
            &sample_crates(),
            true,
            &mut errors,
        );
        assert_eq!(
            errors.len(),
            2,
            "expected exactly 2 errors, got: {errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("PRIVACY.md") && e.contains("exceeds max line length"))
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("ACCESSIBILITY.md") && e.contains("inline `PR #NNN` citations"))
        );
    }
}
