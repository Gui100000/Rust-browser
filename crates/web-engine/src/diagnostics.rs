//! Structured web platform compatibility diagnostics for parsed HTML, CSS, and scripts.
//!
//! Ensures unsupported legacy APIs, non-standard CSS, proprietary DRM/EME calls, and
//! WebAssembly references are surfaced explicitly rather than failing silently.

use serde::{Deserialize, Serialize};

use crate::dom::{DomDocument, DomNodeData};

/// Severity of a web platform compatibility diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilitySeverity {
    /// Informational notice about an optional or notable web platform feature.
    Info,
    /// Deprecated or degraded feature that may render or behave differently.
    Warning,
    /// Unsupported feature that cannot be executed by the Pure-Rust engine.
    Unsupported,
}

/// Category of web feature that triggered a diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebFeatureCategory {
    /// Legacy or removed browser APIs and plugin elements (e.g., `document.write`, `<embed>`).
    LegacyWebApi,
    /// Vendor-prefixed or non-standard CSS syntax (e.g., `-webkit-box`, `expression(`).
    NonStandardCss,
    /// Proprietary Encrypted Media Extensions (EME) / DRM key systems (Widevine, FairPlay, PlayReady).
    ProprietaryDrm,
    /// WebAssembly module references or instantiation calls.
    WebAssembly,
}

/// Structured diagnostic emitted when a page relies on unsupported or degraded features.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityDiagnostic {
    /// High-level feature category that triggered this diagnostic.
    pub category: WebFeatureCategory,
    /// Impact severity of the detected feature.
    pub severity: CompatibilitySeverity,
    /// Specific API, CSS token, or element name that matched.
    pub feature: String,
    /// Human-readable explanation and remediation guidance.
    pub message: String,
}

/// Analyzes parsed HTML documents, CSS stylesheets, and inline scripts for unsupported
/// or non-standard web platform features so the engine never fails silently.
///
/// # Examples
///
/// ```rust
/// use web_engine::{
///     CompatibilityAnalyzer, CompatibilitySeverity, DomDocument, WebFeatureCategory,
/// };
///
/// let html = r#"<html><head>
///     <style>.legacy { display: -webkit-box; }</style>
///     <script>navigator.requestMediaKeySystemAccess("com.widevine.alpha", []);</script>
/// </head><body></body></html>"#;
///
/// let doc = DomDocument::parse_html(html);
/// let diagnostics = CompatibilityAnalyzer::analyze_document(&doc);
///
/// assert!(diagnostics.iter().any(|d| {
///     d.category == WebFeatureCategory::NonStandardCss && d.feature == "-webkit-box"
/// }));
/// assert!(diagnostics.iter().any(|d| {
///     d.category == WebFeatureCategory::ProprietaryDrm
///         && d.severity == CompatibilitySeverity::Unsupported
/// }));
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct CompatibilityAnalyzer;

impl CompatibilityAnalyzer {
    /// Inspects a parsed [`DomDocument`] (markup, inline/block CSS, and inline scripts)
    /// and returns all structured [`CompatibilityDiagnostic`] items discovered.
    #[must_use]
    pub fn analyze_document(doc: &DomDocument) -> Vec<CompatibilityDiagnostic> {
        let mut diagnostics = Vec::new();

        for css in &doc.stylesheets {
            Self::analyze_css_into(css, &mut diagnostics);
        }

        for script in &doc.scripts {
            Self::analyze_script_into(script, &mut diagnostics);
        }

        for node in &doc.nodes {
            if let DomNodeData::Element(ref el) = node.data {
                if let Some(inline_style) = el.attr("style") {
                    Self::analyze_css_into(inline_style, &mut diagnostics);
                }
                if matches!(el.tag_name.as_str(), "object" | "embed" | "applet") {
                    diagnostics.push(CompatibilityDiagnostic {
                        category: WebFeatureCategory::LegacyWebApi,
                        severity: CompatibilitySeverity::Unsupported,
                        feature: format!("<{}>", el.tag_name),
                        message: format!(
                            "Legacy plugin element <{}> is not supported in Pure-Rust WebEngine.",
                            el.tag_name
                        ),
                    });
                }
            }
        }

        // Deduplicate by (category, feature) while preserving deterministic order.
        let mut deduped: Vec<CompatibilityDiagnostic> = Vec::new();
        for diag in diagnostics {
            if !deduped
                .iter()
                .any(|d| d.category == diag.category && d.feature == diag.feature)
            {
                deduped.push(diag);
            }
        }
        deduped
    }

    /// Inspects a CSS snippet for non-standard vendor-prefixed or legacy CSS features.
    #[must_use]
    pub fn analyze_css(css: &str) -> Vec<CompatibilityDiagnostic> {
        let mut out = Vec::new();
        Self::analyze_css_into(css, &mut out);
        out
    }

    /// Inspects a JavaScript snippet for legacy Web APIs, proprietary DRM/EME, or Wasm usage.
    #[must_use]
    pub fn analyze_script(script: &str) -> Vec<CompatibilityDiagnostic> {
        let mut out = Vec::new();
        Self::analyze_script_into(script, &mut out);
        out
    }

    fn analyze_css_into(css: &str, out: &mut Vec<CompatibilityDiagnostic>) {
        let lower = css.to_ascii_lowercase();
        const NON_STANDARD_CSS: &[(&str, &str, CompatibilitySeverity)] = &[
            (
                "-webkit-box",
                "Legacy -webkit-box flexbox syntax detected; use standard CSS display: flex.",
                CompatibilitySeverity::Warning,
            ),
            (
                "-moz-box",
                "Legacy -moz-box syntax detected; use standard CSS display: flex.",
                CompatibilitySeverity::Warning,
            ),
            (
                "expression(",
                "Legacy IE CSS expression() is unsupported for security and standards compliance.",
                CompatibilitySeverity::Unsupported,
            ),
            (
                "behavior:",
                "Legacy IE CSS behavior: property is unsupported.",
                CompatibilitySeverity::Unsupported,
            ),
            (
                "-ms-filter",
                "Legacy IE -ms-filter property is unsupported; use standard CSS filter.",
                CompatibilitySeverity::Warning,
            ),
        ];

        for &(pattern, msg, severity) in NON_STANDARD_CSS {
            if lower.contains(pattern) {
                out.push(CompatibilityDiagnostic {
                    category: WebFeatureCategory::NonStandardCss,
                    severity,
                    feature: pattern.to_owned(),
                    message: msg.to_owned(),
                });
            }
        }
    }

    fn analyze_script_into(script: &str, out: &mut Vec<CompatibilityDiagnostic>) {
        const DRM_PATTERNS: &[(&str, &str)] = &[
            (
                "requestMediaKeySystemAccess",
                "Encrypted Media Extensions (EME) DRM playback is unsupported in Pure-Rust WebEngine.",
            ),
            (
                "MediaKeys",
                "Encrypted Media Extensions (MediaKeys) DRM API is unsupported.",
            ),
            (
                "com.widevine.alpha",
                "Proprietary Widevine DRM key system is unsupported.",
            ),
            (
                "com.apple.fps",
                "Proprietary FairPlay DRM key system is unsupported.",
            ),
            (
                "com.microsoft.playready",
                "Proprietary PlayReady DRM key system is unsupported.",
            ),
        ];
        for &(pattern, msg) in DRM_PATTERNS {
            if script.contains(pattern) {
                out.push(CompatibilityDiagnostic {
                    category: WebFeatureCategory::ProprietaryDrm,
                    severity: CompatibilitySeverity::Unsupported,
                    feature: pattern.to_owned(),
                    message: msg.to_owned(),
                });
            }
        }

        const LEGACY_API_PATTERNS: &[(&str, &str, CompatibilitySeverity)] = &[
            (
                "document.write",
                "Legacy document.write() streaming mutation is deprecated and not supported during post-parse execution.",
                CompatibilitySeverity::Warning,
            ),
            (
                "ActiveXObject",
                "Legacy ActiveXObject API is unsupported.",
                CompatibilitySeverity::Unsupported,
            ),
            (
                "openDatabase",
                "Deprecated WebSQL openDatabase() API is unsupported.",
                CompatibilitySeverity::Unsupported,
            ),
            (
                "webkitRequestFileSystem",
                "Non-standard webkitRequestFileSystem() API is unsupported.",
                CompatibilitySeverity::Unsupported,
            ),
            (
                "showModalDialog",
                "Removed window.showModalDialog() API is unsupported.",
                CompatibilitySeverity::Unsupported,
            ),
        ];
        for &(pattern, msg, severity) in LEGACY_API_PATTERNS {
            if script.contains(pattern) {
                out.push(CompatibilityDiagnostic {
                    category: WebFeatureCategory::LegacyWebApi,
                    severity,
                    feature: pattern.to_owned(),
                    message: msg.to_owned(),
                });
            }
        }

        if script.contains("WebAssembly.") {
            out.push(CompatibilityDiagnostic {
                category: WebFeatureCategory::WebAssembly,
                severity: CompatibilitySeverity::Info,
                feature: "WebAssembly".to_owned(),
                message: "Page references WebAssembly; ensure Pure-Rust Wasm runtime is enabled if execution is required.".to_owned(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzer_reports_drm_legacy_apis_and_non_standard_css() {
        let html = r#"<html><head>
            <style>.old { display: -webkit-box; behavior: url(ie.htc); }</style>
            <script>
                navigator.requestMediaKeySystemAccess("com.widevine.alpha", []);
                document.write("legacy");
            </script>
        </head><body><embed src="movie.swf"></body></html>"#;

        let doc = DomDocument::parse_html(html);
        let diags = CompatibilityAnalyzer::analyze_document(&doc);

        assert!(
            diags
                .iter()
                .any(|d| d.category == WebFeatureCategory::ProprietaryDrm
                    && d.severity == CompatibilitySeverity::Unsupported)
        );
        assert!(diags.iter().any(
            |d| d.category == WebFeatureCategory::NonStandardCss && d.feature == "-webkit-box"
        ));
        assert!(diags.iter().any(
            |d| d.category == WebFeatureCategory::LegacyWebApi && d.feature == "document.write"
        ));
        assert!(
            diags
                .iter()
                .any(|d| d.category == WebFeatureCategory::LegacyWebApi && d.feature == "<embed>")
        );
    }
}
