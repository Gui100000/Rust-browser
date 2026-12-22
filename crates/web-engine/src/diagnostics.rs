//! Structured web platform compatibility diagnostics for parsed HTML, CSS, and scripts.
//!
//! Ensures unsupported legacy APIs, non-standard CSS, proprietary DRM/EME calls,
//! WebAssembly references, and WebAuthn/Passkeys calls are surfaced explicitly rather
//! than failing silently.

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
    /// WebAuthn / Passkeys credential APIs (`navigator.credentials`, `PublicKeyCredential`).
    WebAuthn,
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
    ///
    /// Assumes WebAuthn / Passkeys are disabled (`webauthn_available = false`). Use
    /// [`Self::analyze_document_with_webauthn`] when a live WebAuthn provider is active.
    #[must_use]
    pub fn analyze_document(doc: &DomDocument) -> Vec<CompatibilityDiagnostic> {
        Self::analyze_document_with_webauthn(doc, false)
    }

    /// Inspects a parsed [`DomDocument`] (markup, inline/block CSS, and inline scripts)
    /// and returns all structured [`CompatibilityDiagnostic`] items discovered, reflecting
    /// whether a live WebAuthn / Passkeys provider is available (`webauthn_available`).
    #[must_use]
    pub fn analyze_document_with_webauthn(
        doc: &DomDocument,
        webauthn_available: bool,
    ) -> Vec<CompatibilityDiagnostic> {
        let mut diagnostics = Vec::new();

        for css in &doc.stylesheets {
            Self::analyze_css_into(css, &mut diagnostics);
        }

        for script in &doc.scripts {
            Self::analyze_script_into(script, webauthn_available, &mut diagnostics);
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

    /// Inspects a JavaScript snippet for legacy Web APIs, proprietary DRM/EME, Wasm, or
    /// WebAuthn/Passkeys usage, assuming WebAuthn is disabled (`webauthn_available = false`).
    #[must_use]
    pub fn analyze_script(script: &str) -> Vec<CompatibilityDiagnostic> {
        Self::analyze_script_with_webauthn(script, false)
    }

    /// Inspects a JavaScript snippet for legacy Web APIs, proprietary DRM/EME, Wasm, or
    /// WebAuthn/Passkeys usage, reflecting whether a live WebAuthn provider is available.
    #[must_use]
    pub fn analyze_script_with_webauthn(
        script: &str,
        webauthn_available: bool,
    ) -> Vec<CompatibilityDiagnostic> {
        let mut out = Vec::new();
        Self::analyze_script_into(script, webauthn_available, &mut out);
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

        const UNSUPPORTED_PAINT_CSS: &[(&str, &str)] = &[
            (
                "linear-gradient(",
                "CSS linear-gradient() paint is not yet supported by the Pure-Rust vector renderer; solid fallback colors will be used.",
            ),
            (
                "radial-gradient(",
                "CSS radial-gradient() paint is not yet supported by the Pure-Rust vector renderer; solid fallback colors will be used.",
            ),
            (
                "conic-gradient(",
                "CSS conic-gradient() paint is not yet supported by the Pure-Rust vector renderer; solid fallback colors will be used.",
            ),
            (
                "backdrop-filter",
                "CSS backdrop-filter compositing is not yet supported by the Pure-Rust vector renderer.",
            ),
            (
                "box-shadow",
                "CSS box-shadow blur/spread rendering is not yet supported by the Pure-Rust vector renderer.",
            ),
        ];

        for &(pattern, msg) in UNSUPPORTED_PAINT_CSS {
            if lower.contains(pattern) {
                let feature_name = pattern.trim_end_matches('(');
                out.push(CompatibilityDiagnostic {
                    category: WebFeatureCategory::NonStandardCss,
                    severity: CompatibilitySeverity::Warning,
                    feature: feature_name.to_owned(),
                    message: msg.to_owned(),
                });
            }
        }

        if contains_css_property_token(&lower, "filter") {
            out.push(CompatibilityDiagnostic {
                category: WebFeatureCategory::NonStandardCss,
                severity: CompatibilitySeverity::Warning,
                feature: "filter".to_owned(),
                message:
                    "CSS filter effects are not yet supported by the Pure-Rust vector renderer."
                        .to_owned(),
            });
        }
    }

    fn analyze_script_into(
        script: &str,
        webauthn_available: bool,
        out: &mut Vec<CompatibilityDiagnostic>,
    ) {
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

        const WEBAUTHN_PATTERNS: &[(&str, &str, &str)] = &[
            (
                "navigator.credentials",
                "Passkeys and WebAuthn sign-in (navigator.credentials) are enabled via the Pure-Rust provider and require human approval before credential access.",
                "Passkeys and WebAuthn sign-in (navigator.credentials) are not yet enabled in this browser. Use an alternative sign-in method (such as a password or email code) or hand off sign-in to a human.",
            ),
            (
                "PublicKeyCredential",
                "Passkeys and WebAuthn sign-in (PublicKeyCredential) are enabled via the Pure-Rust provider and require human approval before credential access.",
                "Passkeys and WebAuthn sign-in (PublicKeyCredential) are not yet enabled in this browser. Use an alternative sign-in method (such as a password or email code) or hand off sign-in to a human.",
            ),
        ];
        let (severity, use_live_msg) = if webauthn_available {
            (CompatibilitySeverity::Info, true)
        } else {
            (CompatibilitySeverity::Unsupported, false)
        };
        for &(pattern, live_msg, disabled_msg) in WEBAUTHN_PATTERNS {
            if script.contains(pattern) {
                out.push(CompatibilityDiagnostic {
                    category: WebFeatureCategory::WebAuthn,
                    severity,
                    feature: pattern.to_owned(),
                    message: if use_live_msg {
                        live_msg.to_owned()
                    } else {
                        disabled_msg.to_owned()
                    },
                });
            }
        }
    }
}

/// Returns `true` when `lower_css` contains a standalone CSS property declaration `prop:` (e.g.
/// `filter:`) without falsely matching prefixed properties like `backdrop-filter:` or `-ms-filter:`.
fn contains_css_property_token(lower_css: &str, prop: &str) -> bool {
    let bytes = lower_css.as_bytes();
    let prop_len = prop.len();
    let mut search_from = 0usize;

    while let Some(rel_idx) = lower_css[search_from..].find(prop) {
        let start = search_from + rel_idx;
        let end = start + prop_len;

        let valid_before = start == 0
            || !matches!(
                bytes[start - 1],
                b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'
            );

        if valid_before {
            let mut cursor = end;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if bytes.get(cursor) == Some(&b':') {
                return true;
            }
        }
        search_from = end;
    }

    false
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

    #[test]
    fn analyzer_emits_warnings_for_unsupported_advanced_css_paint_properties() {
        let html = r#"<html><head><style>
            .hero {
                background: linear-gradient(90deg, #ff0000, #0000ff);
                box-shadow: 0 4px 12px rgba(0, 0, 0, 0.25);
                backdrop-filter: blur(8px);
            }
            .orb {
                background-image: radial-gradient(circle, white, black);
                filter: drop-shadow(2px 4px 6px black);
            }
        </style></head><body><div class="hero">Hero</div></body></html>"#;

        let doc = DomDocument::parse_html(html);
        let diags = CompatibilityAnalyzer::analyze_document(&doc);

        for expected in [
            "linear-gradient",
            "radial-gradient",
            "backdrop-filter",
            "box-shadow",
            "filter",
        ] {
            assert!(
                diags.iter().any(|d| {
                    d.category == WebFeatureCategory::NonStandardCss
                        && d.severity == CompatibilitySeverity::Warning
                        && d.feature == expected
                }),
                "expected Warning diagnostic for {expected}, got {diags:?}"
            );
        }

        // `backdrop-filter` alone must not trigger a false-positive standalone `filter` warning.
        let backdrop_only =
            CompatibilityAnalyzer::analyze_css(".glass { backdrop-filter: blur(4px); }");
        assert!(backdrop_only.iter().any(|d| d.feature == "backdrop-filter"));
        assert!(!backdrop_only.iter().any(|d| d.feature == "filter"));
    }

    #[test]
    fn analyzer_reports_webauthn_passkey_scripts_without_false_positives() {
        let passkey_html = r#"<html><head><script>
            async function signIn() {
                if (window.PublicKeyCredential) {
                    await navigator.credentials.get({ publicKey: { challenge: new Uint8Array(16) } });
                }
            }
        </script></head><body><button>Sign in with Passkey</button></body></html>"#;

        let doc = DomDocument::parse_html(passkey_html);
        let diags = CompatibilityAnalyzer::analyze_document(&doc);

        for expected_feature in ["navigator.credentials", "PublicKeyCredential"] {
            assert!(
                diags.iter().any(|d| {
                    d.category == WebFeatureCategory::WebAuthn
                        && d.severity == CompatibilitySeverity::Unsupported
                        && d.feature == expected_feature
                        && d.message.contains("hand off")
                }),
                "expected WebAuthn Unsupported diagnostic for {expected_feature}, got {diags:?}"
            );
        }

        let ordinary_html = r#"<html><head><script>
            const user = { credentials: "none" };
            console.log(navigator.userAgent, user.credentials);
        </script></head><body><p>Hello</p></body></html>"#;

        let ordinary_doc = DomDocument::parse_html(ordinary_html);
        let ordinary_diags = CompatibilityAnalyzer::analyze_document(&ordinary_doc);
        assert!(
            !ordinary_diags
                .iter()
                .any(|d| d.category == WebFeatureCategory::WebAuthn),
            "ordinary script must not trigger WebAuthn diagnostics, got {ordinary_diags:?}"
        );
    }

    #[test]
    fn analyzer_reports_info_when_live_webauthn_provider_is_available() {
        let passkey_html = r#"<html><head><script>
            async function signIn() {
                if (window.PublicKeyCredential) {
                    await navigator.credentials.get({ publicKey: { challenge: new Uint8Array(16) } });
                }
            }
        </script></head><body><button>Sign in with Passkey</button></body></html>"#;

        let doc = DomDocument::parse_html(passkey_html);
        let live_diags = CompatibilityAnalyzer::analyze_document_with_webauthn(&doc, true);
        for expected_feature in ["navigator.credentials", "PublicKeyCredential"] {
            assert!(
                live_diags.iter().any(|d| {
                    d.category == WebFeatureCategory::WebAuthn
                        && d.severity == CompatibilitySeverity::Info
                        && d.feature == expected_feature
                        && d.message.contains("enabled")
                }),
                "expected WebAuthn Info diagnostic for {expected_feature}, got {live_diags:?}"
            );
        }

        let disabled_diags = CompatibilityAnalyzer::analyze_script_with_webauthn(
            "navigator.credentials.create({})",
            false,
        );
        assert!(disabled_diags.iter().any(|d| {
            d.category == WebFeatureCategory::WebAuthn
                && d.severity == CompatibilitySeverity::Unsupported
                && d.feature == "navigator.credentials"
        }));

        let enabled_script_diags = CompatibilityAnalyzer::analyze_script_with_webauthn(
            "PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()",
            true,
        );
        assert!(enabled_script_diags.iter().any(|d| {
            d.category == WebFeatureCategory::WebAuthn
                && d.severity == CompatibilitySeverity::Info
                && d.feature == "PublicKeyCredential"
        }));
    }
}
