use serde::{Deserialize, Serialize};

/// Severity of a web platform compatibility diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilitySeverity {
    Info,
    Warning,
    Unsupported,
}

/// Category of web feature that triggered a diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebFeatureCategory {
    LegacyWebApi,
    NonStandardCss,
    ProprietaryDrm,
    WebAssembly,
}

/// Structured diagnostic emitted when a page relies on unsupported or degraded features.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityDiagnostic {
    pub category: WebFeatureCategory,
    pub severity: CompatibilitySeverity,
    pub feature: String,
    pub message: String,
}
