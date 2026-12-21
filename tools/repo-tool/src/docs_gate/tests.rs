use super::links::{
    extract_markdown_anchors, github_heading_slug, validate_internal_markdown_links,
};
use super::pages::generate_and_validate_docs_pages;
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempFixture(PathBuf);

impl TempFixture {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "repo_tool_docs_gate_{prefix}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("create temp fixture dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.0.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(full, content).expect("write fixture file");
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn seed_minimal_docs_repo(fx: &TempFixture) {
    fx.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/browser-core\"]\n\n[workspace.package]\nrepository = \"https://github.com/Gui100000/Rust-browser\"\n",
    );
    fx.write(
        "crates/browser-core/Cargo.toml",
        "[package]\nname = \"browser-core\"\nversion = \"0.1.0\"\ndescription = \"Core types\"\n",
    );
    fx.write(
        "crates/browser-core/README.md",
        "# browser-core\n\nSee [Root](../../README.md#overview).\n",
    );
    fx.write(
        "repo-state.json",
        r#"{
  "schema_version": 1,
  "latest_merged_pr": 1,
  "milestone_phase": "Merged through PR #1 (abcdef01)",
  "workspace_crates": ["browser-core"],
  "governance_files": [
    "docs/adr/0001-pure-rust-workspace-boundaries.md"
  ]
}"#,
    );
    for &rel in REQUIRED_DOCS_FILES {
        match rel {
            "README.md" => fx.write(
                rel,
                "# Rust-browser\n\n## Overview\n\nSee [ADR 0001](./docs/adr/0001-pure-rust-workspace-boundaries.md#decision) and [Android][android-doc].\n\n[android-doc]: ./android/README.md#building-locally\n",
            ),
            "docs/architecture.md" => fx.write(
                rel,
                "# Architecture\n\nSee [ADR 0001](./adr/0001-pure-rust-workspace-boundaries.md).\n",
            ),
            "android/README.md" => fx.write(
                rel,
                "# Android Shell\n\n## Building Locally\n\nSee [Core](../crates/browser-core/README.md).\n",
            ),
            ".github/repo-metadata.json" => fx.write(
                rel,
                r#"{"description":"Pure-Rust browser","homepage":"","topics":["rust"]}"#,
            ),
            ".github/social-preview.png" => fx.write(rel, "PNGDATA"),
            ".github/social-preview.svg" => fx.write(rel, "<svg></svg>"),
            _ => fx.write(rel, &format!("# {rel}\n\nContent.\n")),
        }
    }
    fx.write(
        "docs/adr/0001-pure-rust-workspace-boundaries.md",
        "# ADR 0001\n\n## Decision\n\nWorkspace boundaries.\n",
    );
    fx.write(
        ".github/ISSUE_TEMPLATE/config.yml",
        "blank_issues_enabled: false\ncontact_links:\n  - name: Discussions\n    url: https://github.com/Gui100000/Rust-browser/discussions\n    about: Ask questions.\n",
    );
    for &tmpl in REQUIRED_ISSUE_TEMPLATE_FILES {
        if tmpl.ends_with("config.yml") {
            continue;
        }
        fx.write(
            tmpl,
            "name: Template\ndescription: Report an issue\nbody:\n  - type: textarea\n    id: details\n",
        );
    }
}

#[test]
fn github_heading_slug_matches_github_rules() {
    assert_eq!(
        github_heading_slug("1. Context & Objectives"),
        "1-context--objectives"
    );
    assert_eq!(
        github_heading_slug("Pure-Rust `browser_app_ffi` C-ABI"),
        "pure-rust-browser_app_ffi-c-abi"
    );
    assert_eq!(
        github_heading_slug("See [ADR 0001](./docs/adr/0001.md) — Status"),
        "see-adr-0001--status"
    );

    let anchors = extract_markdown_anchors(
        "# Title\n\n## Section\n\n## Section\n\n## Section\n\nSetext Heading\n---\n\n<a id=\"custom-anchor\"></a>\n",
    );
    assert!(anchors.contains("title"));
    assert!(anchors.contains("section"));
    assert!(anchors.contains("section-1"));
    assert!(anchors.contains("section-2"));
    assert!(anchors.contains("setext-heading"));
    assert!(anchors.contains("custom-anchor"));
}

#[test]
fn docs_gate_passes_on_valid_fixture_and_ignores_external_urls() {
    let fx = TempFixture::new("valid");
    seed_minimal_docs_repo(&fx);
    fx.write(
        "SUPPORT.md",
        "# Support\n\nVisit [External](https://nonexistent.invalid/path#nope) or [Overview](./README.md#overview).\n",
    );

    let report = validate_docs_gate(fx.path());
    assert!(
        report.errors.is_empty(),
        "expected valid fixture to pass docs gate, got: {:?}",
        report.errors
    );
    assert!(report.links_checked > 0);
    assert!(report.anchors_checked > 0);
}

#[test]
fn docs_gate_rejects_broken_anchor_link() {
    let fx = TempFixture::new("broken_anchor");
    seed_minimal_docs_repo(&fx);
    fx.write(
        "README.md",
        "# Rust-browser\n\n## Overview\n\nSee [Missing Section](#does-not-exist) and [ADR 0001](./docs/adr/0001-pure-rust-workspace-boundaries.md#wrong-heading).\n",
    );

    let report = validate_docs_gate(fx.path());
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("broken `#anchor`") && e.contains("#does-not-exist")),
        "expected broken self-anchor error, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("broken `#anchor`") && e.contains("#wrong-heading")),
        "expected broken cross-file anchor error, got: {:?}",
        report.errors
    );
}

#[test]
fn docs_gate_rejects_broken_reference_style_link() {
    let fx = TempFixture::new("broken_ref");
    seed_minimal_docs_repo(&fx);
    fx.write(
        "docs/roadmap.md",
        "# Roadmap\n\nSee [Missing Ref][ghost-doc].\n\n[ghost-doc]: ./no-such-file.md#section\n",
    );

    let mut errors = Vec::new();
    validate_internal_markdown_links(fx.path(), &mut errors);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("docs/roadmap.md") && e.contains("no-such-file.md")),
        "expected broken reference link error, got: {errors:?}"
    );
}

#[test]
fn docs_gate_rejects_missing_adr_file() {
    let fx = TempFixture::new("missing_adr");
    seed_minimal_docs_repo(&fx);
    fs::remove_file(
        fx.path()
            .join("docs/adr/0001-pure-rust-workspace-boundaries.md"),
    )
    .expect("remove ADR 0001");

    let report = validate_docs_gate(fx.path());
    assert!(
        report.errors.iter().any(|e| {
            e.contains("0001-pure-rust-workspace-boundaries.md")
                || e.contains("No numbered ADR files")
        }),
        "expected missing ADR file error, got: {:?}",
        report.errors
    );
}

#[test]
fn docs_gate_rejects_broken_link_in_android_readme() {
    let fx = TempFixture::new("android_broken");
    seed_minimal_docs_repo(&fx);
    fx.write(
        "android/README.md",
        "# Android Shell\n\n## Building Locally\n\nSee [Broken](../crates/missing-crate/README.md).\n",
    );

    let report = validate_docs_gate(fx.path());
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("android/README.md") && e.contains("missing-crate")),
        "expected broken link error in android/README.md, got: {:?}",
        report.errors
    );
}

#[test]
fn docs_gate_rejects_invalid_issue_template_yaml() {
    let fx = TempFixture::new("bad_yaml");
    seed_minimal_docs_repo(&fx);
    fx.write(
        ".github/ISSUE_TEMPLATE/bug_report.yml",
        "name: \"Unclosed quote\ndescription: Broken\nbody:\n\t- type: input\n",
    );

    let report = validate_docs_gate(fx.path());
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("bug_report.yml") && e.contains("unclosed")),
        "expected unclosed quote error, got: {:?}",
        report.errors
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("bug_report.yml") && e.contains("tab indentation")),
        "expected tab indentation error, got: {:?}",
        report.errors
    );
}

#[test]
fn build_docs_pages_generates_and_validates_seo_artifacts() {
    let fx = TempFixture::new("pages");
    let crates = [
        "browser-core",
        "web-engine",
        "file-normalizer",
        "agent-mcp",
        "browser-migrator",
        "media-describer",
        "browser-ui",
        "browser-app",
        "browser-app-ffi",
    ];
    let members_toml: Vec<String> = crates.iter().map(|c| format!("\"crates/{c}\"")).collect();
    fx.write(
        "Cargo.toml",
        &format!(
            "[workspace]\nmembers = [{}]\n\n[workspace.package]\nrepository = \"https://github.com/Gui100000/Rust-browser\"\n",
            members_toml.join(", ")
        ),
    );
    fx.write(
        ".github/repo-metadata.json",
        r#"{"description":"100% Pure-Rust browser & AI runtime","homepage":"","topics":["rust"]}"#,
    );
    fx.write(".github/social-preview.png", "PNG-BINARY-STUB");

    let doc_root = fx.path().join("target/doc");
    for c in crates {
        fx.write(
            &format!("crates/{c}/Cargo.toml"),
            &format!(
                "[package]\nname = \"{c}\"\nversion = \"0.1.0\"\ndescription = \"Desc for {c}\"\n"
            ),
        );
        let mod_name = c.replace('-', "_");
        fx.write(
            &format!("target/doc/{mod_name}/index.html"),
            "<html></html>",
        );
    }

    let res = generate_and_validate_docs_pages(fx.path(), &doc_root);
    assert!(
        res.is_ok(),
        "expected Pages generation to succeed, got: {res:?}"
    );
    let (count, base_url) = res.unwrap();
    assert_eq!(count, 9);
    assert_eq!(base_url, "https://gui100000.github.io/Rust-browser/");
    assert!(doc_root.join("index.html").is_file());
    assert!(doc_root.join("robots.txt").is_file());
    assert!(doc_root.join("sitemap.xml").is_file());
    assert!(doc_root.join("social-preview.png").is_file());
}
