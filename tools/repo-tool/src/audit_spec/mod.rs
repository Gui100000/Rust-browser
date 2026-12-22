//! Specification stale-claim / policy-contradiction scanner and built-in self-test suite.

mod self_test;

#[cfg(test)]
mod tests;

use std::fs;
use std::path::{Path, PathBuf};

use crate::json::{JsonValue, parse_json};

pub use self_test::run_self_test;

struct SpecRule {
    rule_id: &'static str,
    category: &'static str,
    description: &'static str,
    matcher: fn(&str) -> bool,
    respect_negation: bool,
}

const SPEC_RULES: &[SpecRule] = &[
    SpecRule {
        rule_id: "stale-license-only",
        category: "stale-pre-scaffold",
        description: "Claims the repository contains only LICENSE or is pre-scaffold",
        matcher: matches_stale_license_only,
        respect_negation: true,
    },
    SpecRule {
        rule_id: "stale-missing-cargo-toml",
        category: "stale-pre-scaffold",
        description: "Claims the repository lacks Cargo.toml or workspace scaffolding",
        matcher: matches_stale_missing_cargo_toml,
        respect_negation: true,
    },
    SpecRule {
        rule_id: "stale-missing-crates-dir",
        category: "stale-pre-scaffold",
        description: "Claims the repository lacks crates/ or workspace members",
        matcher: matches_stale_missing_crates_dir,
        respect_negation: true,
    },
    SpecRule {
        rule_id: "policy-global-mpl2",
        category: "policy-contradiction",
        description: "Proposes global MPL-2.0 approval in deny.toml [licenses].allow",
        matcher: matches_policy_global_mpl2,
        respect_negation: true,
    },
    SpecRule {
        rule_id: "policy-external-cpp-engine",
        category: "policy-contradiction",
        description: "Proposes an external C++ browser engine fallback (Blink/Chromium/V8/Gecko IPC)",
        matcher: matches_policy_external_cpp_engine,
        respect_negation: true,
    },
    SpecRule {
        rule_id: "policy-uncoordinated-c-ffi",
        category: "policy-contradiction",
        description: "Proposes adding banned C/C++ FFI or wasmtime crates without ADR opt-in gating",
        matcher: matches_policy_uncoordinated_c_ffi,
        respect_negation: true,
    },
    SpecRule {
        rule_id: "policy-agent-mcp-default-runtime",
        category: "policy-contradiction",
        description: "Proposes default-enabled async runtimes or transport crates in crates/agent-mcp (violates ADR 0006)",
        matcher: matches_policy_agent_mcp_default_runtime,
        respect_negation: true,
    },
    SpecRule {
        rule_id: "policy-conflicting-rmcp-version",
        category: "policy-contradiction",
        description: "Proposes conflicting, duplicate, or inline rmcp versions in crates/agent-mcp (violates ADR 0006)",
        matcher: matches_policy_conflicting_rmcp_version,
        respect_negation: true,
    },
    SpecRule {
        rule_id: "policy-unaudited-tls-stable-release",
        category: "policy-contradiction",
        description: "Proposes shipping unaudited TLS providers (rustls-rustcrypto / rustls-pq-rustcrypto) in stable releases (violates ADR 0005)",
        matcher: matches_policy_unaudited_tls_stable_release,
        respect_negation: true,
    },
    SpecRule {
        rule_id: "policy-unregistered-wayland-cc-wrapper",
        category: "policy-contradiction",
        description: "Proposes activating Wayland features without an ADR 0003 cc wrapper registration",
        matcher: matches_policy_unregistered_wayland_cc_wrapper,
        respect_negation: true,
    },
];

fn normalize_ws_lower(line: &str) -> String {
    line.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn strip_backticks(s: &str) -> String {
    s.replace('`', "")
}

fn contains_word_ci(haystack_lower: &str, phrase_lower: &str) -> bool {
    let bytes = haystack_lower.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack_lower[start..].find(phrase_lower) {
        let pos = start + rel;
        let end = pos + phrase_lower.len();
        let prev_ok =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let next_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if prev_ok && next_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn has_negation_context(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));
    const NEGATION_PHRASES: &[&str] = &[
        "do not",
        "don't",
        "never",
        "forbid",
        "forbids",
        "forbidden",
        "forbidding",
        "prohibit",
        "prohibits",
        "prohibited",
        "prohibiting",
        "reject",
        "rejects",
        "rejected",
        "rejecting",
        "ban",
        "bans",
        "banned",
        "banning",
        "disallow",
        "disallows",
        "disallowed",
        "disallowing",
        "out of scope",
        "not allowed",
        "must not",
        "cannot",
        "strictly prohibited",
        "explicitly denied",
        "no global",
        "keep mpl-2.0 out",
        "without global",
        "zero c/c++",
        "zero active assessments",
    ];
    NEGATION_PHRASES.iter().any(|p| contains_word_ci(&norm, p))
}

fn matches_stale_license_only(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));
    const PATTERNS: &[&str] = &[
        "contains only license",
        "contains only a license",
        "only contains license",
        "only contains a license",
        "only has license",
        "only has a license",
        "license-only repo",
        "license-only repository",
        "empty except for license",
        "empty pre-scaffold repo",
        "empty pre-scaffold repository",
    ];
    PATTERNS.iter().any(|p| norm.contains(p))
}

fn matches_stale_missing_cargo_toml(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));
    const PATTERNS: &[&str] = &[
        "lacks cargo.toml",
        "lacks a cargo.toml",
        "missing cargo.toml",
        "missing a cargo.toml",
        "has no cargo.toml",
        "has no a cargo.toml",
        "does not have cargo.toml",
        "does not have a cargo.toml",
        "does not contain cargo.toml",
        "does not contain a cargo.toml",
        "no cargo.toml exists",
        "no cargo.toml yet",
        "no cargo.toml in the repo",
    ];
    PATTERNS.iter().any(|p| norm.contains(p))
}

fn matches_stale_missing_crates_dir(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));
    const PREFIXES: &[&str] = &[
        "lacks crates",
        "lacks a crates",
        "missing crates",
        "missing a crates",
        "has no crates",
        "does not have crates",
        "does not have a crates",
        "does not contain crates",
        "does not contain a crates",
        "no crates/ directory",
        "no crates/ folder",
        "no crates/ exist",
        "no crates directory",
        "no crates folder",
        "no crates exist",
    ];
    PREFIXES.iter().any(|p| norm.contains(p))
}

fn matches_policy_global_mpl2(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));
    const VERBS: &[&str] = &["add", "allow", "approve", "enable", "include"];
    const TARGETS: &[&str] = &[
        "globally",
        "in [licenses].allow",
        "to [licenses].allow",
        "to global allow",
    ];
    for v in VERBS {
        for t in TARGETS {
            if norm.contains(&format!("{v} mpl-2.0 {t}")) {
                return true;
            }
        }
    }
    const GLOBAL_PHRASES: &[&str] = &[
        "global mpl-2.0 approval",
        "global mpl-2.0 allowlist",
        "global mpl-2.0 allowance",
        "global mpl-2.0 license approval",
    ];
    GLOBAL_PHRASES.iter().any(|p| norm.contains(p))
}

fn matches_policy_external_cpp_engine(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));
    const PHRASES: &[&str] = &[
        "external c++ browser engine fallback",
        "external c++ engine fallback",
        "out-of-process c++ browser engine fallback",
        "out-of-process c++ engine fallback",
        "external chromium fallback",
        "external chromium ipc fallback",
        "external blink fallback",
        "external blink ipc fallback",
        "external v8 fallback",
        "external v8 ipc fallback",
        "external gecko fallback",
        "external gecko ipc fallback",
        "out-of-process chromium fallback",
        "out-of-process chromium ipc fallback",
        "out-of-process blink fallback",
        "out-of-process blink ipc fallback",
        "out-of-process v8 fallback",
        "out-of-process v8 ipc fallback",
        "out-of-process gecko fallback",
        "out-of-process gecko ipc fallback",
    ];
    PHRASES.iter().any(|p| norm.contains(p))
}

fn matches_policy_uncoordinated_c_ffi(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));
    const VERBS: &[&str] = &["add", "use", "adopt", "enable", "introduce", "depend on"];
    const CRATES: &[&str] = &[
        "rusqlite",
        "libsqlite3-sys",
        "openssl-sys",
        "native-tls",
        "aws-lc-sys",
        "ring",
        "deno_core",
        "tesseract-sys",
        "yeslogic-fontconfig-sys",
        "wasmtime-wasi",
        "wasmtime",
    ];
    const SUFFIXES: &[&str] = &[
        "as a default",
        "as default",
        "in default builds",
        "for tls",
        "for sqlite",
        "for font",
        "for ocr",
        "for js",
        "for wasm",
        "for wasi",
    ];
    for v in VERBS {
        for c in CRATES {
            for prefix in [format!("{v} {c} "), format!("{v} the {c} ")] {
                if let Some(pos) = norm.find(&prefix) {
                    let tail = &norm[pos + prefix.len()..];
                    if SUFFIXES.iter().any(|s| tail.starts_with(s)) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn matches_policy_agent_mcp_default_runtime(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));

    if norm.contains("risked introducing") || norm.contains("risk of introducing") {
        return false;
    }

    // Direct TOML-style default feature declarations enabling runtimes or transport crates
    const DEFAULT_FEATURE_PATTERNS: &[&str] = &[
        "default = [\"tokio",
        "default = [\"async-std",
        "default = [\"smol",
        "default = [\"rmcp",
        "default = [\"tungstenite",
        "default = [\"cdp-tungstenite",
        "default-enabled async runtime",
        "enable rmcp-transport by default",
        "enable cdp-tungstenite by default",
    ];
    if DEFAULT_FEATURE_PATTERNS.iter().any(|p| norm.contains(p)) {
        return true;
    }

    // Prose proposing default-enabled async runtimes or transport crates in agent-mcp
    let mentions_agent_mcp = norm.contains("agent-mcp") || norm.contains("agent_mcp");
    if !mentions_agent_mcp {
        return false;
    }

    const RUNTIMES_AND_TRANSPORTS: &[&str] = &[
        "tokio",
        "async-std",
        "smol",
        "rmcp",
        "tungstenite",
        "async runtime",
        "rmcp-transport",
        "cdp-tungstenite",
    ];
    const DEFAULT_CONTEXT: &[&str] = &[
        "by default",
        "as default",
        "as a default",
        "in default features",
        "to default features",
        "in default builds",
        "default-enabled",
        "default = [",
    ];
    let mentions_runtime = RUNTIMES_AND_TRANSPORTS
        .iter()
        .any(|r| contains_word_ci(&norm, r));
    let mentions_default = DEFAULT_CONTEXT.iter().any(|d| norm.contains(d));
    mentions_runtime && mentions_default && !norm.contains("default = []")
}

fn matches_policy_conflicting_rmcp_version(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));

    const CONFLICT_PHRASES: &[&str] = &[
        "conflicting rmcp version",
        "duplicate rmcp version",
        "dual rmcp version",
        "two rmcp versions",
        "multiple rmcp versions",
        "separate rmcp version in agent-mcp",
        "separate rmcp version in crates/agent-mcp",
        "override rmcp version in agent-mcp",
        "override rmcp version in crates/agent-mcp",
        "pin rmcp version in crates/agent-mcp",
        "pin rmcp in crates/agent-mcp",
    ];
    if CONFLICT_PHRASES.iter().any(|p| norm.contains(p)) {
        return true;
    }

    // Inline version pin for rmcp (e.g. `rmcp = "0.8"` or `rmcp = { version = "0.8" }`) in agent-mcp context
    let has_inline_rmcp_pin = norm.contains("rmcp = \"")
        || (norm.contains("rmcp = {")
            && norm.contains("version =")
            && !norm.contains("workspace = true"));
    has_inline_rmcp_pin && (norm.contains("agent-mcp") || norm.contains("crates/agent-mcp"))
}

fn matches_policy_unaudited_tls_stable_release(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));

    const ACTION_VERBS: &[&str] = &[
        "promote", "ship", "enable", "include", "allow", "activate", "use", "turn on",
    ];
    const UNAUDITED_TLS_TARGETS: &[&str] = &[
        "rustls-rustcrypto",
        "rustls-pq-rustcrypto",
        "purerustrustcryptoexperimental",
        "unaudited tls",
        "experimental tls",
    ];
    const STABLE_CONTEXT: &[&str] = &[
        "stable release",
        "production release",
        "in release.yml",
        "on stable tags",
        "stable v",
        "vx.y.z",
        "in desktop_features",
        "in default features",
        "by default",
    ];

    let has_action = ACTION_VERBS.iter().any(|v| contains_word_ci(&norm, v));
    let has_tls = UNAUDITED_TLS_TARGETS.iter().any(|t| norm.contains(t));
    let has_stable = STABLE_CONTEXT.iter().any(|c| norm.contains(c));
    if has_action && has_tls && has_stable {
        return true;
    }

    // Also catch direct proposals to enable `net` in stable `release.yml` builds.
    let mentions_net_release = (norm.contains("web-engine/net")
        || norm.contains("browser-app/net")
        || norm.contains("net in desktop_features")
        || norm.contains("net feature in release.yml"))
        && (norm.contains("stable release")
            || norm.contains("production release")
            || norm.contains("release.yml")
            || norm.contains("desktop_features"));
    has_action && mentions_net_release && !norm.contains("preview-net") && !norm.contains("non-production")
}

fn matches_policy_unregistered_wayland_cc_wrapper(line: &str) -> bool {
    let norm = strip_backticks(&normalize_ws_lower(line));

    // Compliant if the proposal explicitly registers an ADR 0003 exception / EXC-ID.
    if norm.contains("adr 0003") || norm.contains("exc-") {
        return false;
    }

    const ACTION_VERBS: &[&str] = &[
        "enable",
        "activate",
        "turn on",
        "add",
        "adopt",
        "switch to",
        "include",
    ];
    const WAYLAND_FEATURES: &[&str] = &[
        "winit/wayland",
        "egui-winit/wayland",
        "wayland-csd-adwaita",
        "wayland-dlopen",
        "wayland-sys",
        "wayland feature",
        "wayland features",
        "wayland backend",
        "sctk",
    ];

    let has_action = ACTION_VERBS.iter().any(|v| contains_word_ci(&norm, v));
    let has_wayland = WAYLAND_FEATURES.iter().any(|w| norm.contains(w))
        || (contains_word_ci(&norm, "wayland")
            && (norm.contains("winit") || norm.contains("egui-winit") || norm.contains("browser-ui")));
    has_action && has_wayland
}

fn iter_spec_lines(spec_path: &Path) -> Vec<(usize, String)> {
    let Ok(raw) = fs::read_to_string(spec_path) else {
        return Vec::new();
    };
    let is_json = spec_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("json"))
        .unwrap_or(false);

    if is_json && let Ok(parsed) = parse_json(&raw) {
        let mut lines = Vec::new();
        walk_json_strings(&parsed, &mut lines);
        return lines
            .into_iter()
            .enumerate()
            .map(|(i, s)| (i + 1, s))
            .collect();
    }

    raw.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.to_string()))
        .collect()
}

fn walk_json_strings(node: &JsonValue, out: &mut Vec<String>) {
    match node {
        JsonValue::String(s) => {
            for line in s.lines() {
                out.push(line.to_string());
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                walk_json_strings(item, out);
            }
        }
        JsonValue::Object(map) => {
            for val in map.values() {
                walk_json_strings(val, out);
            }
        }
        _ => {}
    }
}

fn collect_spec_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_spec_files(&path, out);
        } else if path.is_file() {
            let ext_ok = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| {
                    e.eq_ignore_ascii_case("md")
                        || e.eq_ignore_ascii_case("json")
                        || e.eq_ignore_ascii_case("txt")
                })
                .unwrap_or(false);
            if ext_ok {
                out.push(path);
            }
        }
    }
}

pub fn scan_spec_file(spec_path: &Path) -> Vec<String> {
    if !spec_path.exists() {
        return vec![format!("Spec path not found: {}", spec_path.display())];
    }

    let mut files_to_scan = Vec::new();
    if spec_path.is_dir() {
        collect_spec_files(spec_path, &mut files_to_scan);
        files_to_scan.sort();
    } else {
        files_to_scan.push(spec_path.to_path_buf());
    }

    let mut findings = Vec::new();
    for file_path in files_to_scan {
        for (line_no, line) in iter_spec_lines(&file_path) {
            let stripped = line.trim();
            if stripped.is_empty() {
                continue;
            }
            for rule in SPEC_RULES {
                if !(rule.matcher)(stripped) {
                    continue;
                }
                if rule.respect_negation && has_negation_context(stripped) {
                    continue;
                }
                findings.push(format!(
                    "{}:{line_no} [{}/{}] {}: {stripped}",
                    file_path.display(),
                    rule.category,
                    rule.rule_id,
                    rule.description
                ));
            }
        }
    }
    findings
}
