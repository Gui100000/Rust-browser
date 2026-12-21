use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "repo-tool-wiki-test-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn parses_manifest_and_generates_deterministic_slugs() {
    let manifest_json = r#"{
            "repository": "Gui100000/Rust-browser",
            "default_branch": "main",
            "sidebar_title": "Test Wiki",
            "sidebar_sections": [
                {"id": "guides", "heading": "Guides"},
                {"id": "adrs", "heading": "ADRs"},
                {"id": "crates", "heading": "Crates"}
            ],
            "core_pages": [
                {"source": "README.md", "slug": "Home", "label": "Home", "section": "top"}
            ],
            "discovery": {
                "adrs": {
                    "dir": "docs/adr",
                    "extension": ".md",
                    "exclude": ["template.md"],
                    "slug_prefix": "ADR-",
                    "section": "adrs"
                },
                "crates": {
                    "dir": "crates",
                    "filename": "README.md",
                    "exclude": [],
                    "slug_prefix": "Crate-",
                    "section": "crates"
                }
            }
        }"#;

    let manifest = parse_wiki_manifest(manifest_json).expect("valid manifest");
    assert_eq!(manifest.repository, "Gui100000/Rust-browser");
    assert_eq!(manifest.sidebar_sections.len(), 3);

    let root = unique_temp_dir("slugs");
    fs::create_dir_all(root.join("docs/adr")).unwrap();
    fs::create_dir_all(root.join("crates/browser-core")).unwrap();
    fs::write(root.join("README.md"), "# Home\n").unwrap();
    fs::write(
        root.join("docs/adr/0001-pure-rust-workspace-boundaries.md"),
        "# ADR 0001\n",
    )
    .unwrap();
    fs::write(root.join("docs/adr/template.md"), "# Template\n").unwrap();
    fs::write(root.join("crates/browser-core/README.md"), "# Core\n").unwrap();

    let pages = resolve_all_pages(&root, &manifest).expect("resolve pages");
    assert_eq!(pages.len(), 3);
    assert_eq!(pages[0].slug, "Home");
    assert_eq!(pages[1].slug, "ADR-0001-Pure-Rust-Workspace-Boundaries");
    assert_eq!(pages[1].label, "ADR 0001: Pure Rust Workspace Boundaries");
    assert_eq!(pages[2].slug, "Crate-browser-core");
    assert_eq!(pages[2].label, "browser-core");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rejects_slug_collisions_case_insensitively() {
    let root = unique_temp_dir("collision");
    fs::write(root.join("README.md"), "# Home\n").unwrap();
    fs::write(root.join("a.md"), "# A\n").unwrap();
    fs::write(root.join("b.md"), "# B\n").unwrap();

    let manifest_path = root.join("wiki-manifest.json");
    fs::write(
        &manifest_path,
        r#"{
                "repository": "Gui100000/Rust-browser",
                "default_branch": "main",
                "sidebar_title": "Test",
                "sidebar_sections": [],
                "core_pages": [
                    {"source": "README.md", "slug": "Home", "label": "Home", "section": "top"},
                    {"source": "a.md", "slug": "Guide", "label": "Guide", "section": "top"},
                    {"source": "b.md", "slug": "guide", "label": "Guide 2", "section": "top"}
                ]
            }"#,
    )
    .unwrap();

    let out = root.join("stage");
    let errs =
        stage_wiki(&root, &manifest_path, &out, None, None).expect_err("collision should fail");
    assert!(
        errs.iter().any(|e| e.contains("collision")),
        "expected collision error, got: {errs:?}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rewrites_links_preserving_fragments_and_ignoring_code_blocks_and_spans() {
    let root = unique_temp_dir("rewrite");
    fs::create_dir_all(root.join("docs/adr")).unwrap();
    fs::create_dir_all(root.join("crates/browser-core")).unwrap();
    fs::write(root.join("LICENSE"), "MIT\n").unwrap();
    fs::write(root.join("docs/roadmap.md"), "# Roadmap\n").unwrap();
    fs::write(
        root.join("docs/adr/0001-pure-rust-workspace-boundaries.md"),
        "# ADR 0001\n",
    )
    .unwrap();
    fs::write(root.join("crates/browser-core/README.md"), "# Core\n").unwrap();

    let mut map = BTreeMap::new();
    map.insert("docs/roadmap.md".to_string(), "Roadmap".to_string());
    map.insert(
        "docs/adr/0001-pure-rust-workspace-boundaries.md".to_string(),
        "ADR-0001-Pure-Rust-Workspace-Boundaries".to_string(),
    );
    map.insert(
        "crates/browser-core/README.md".to_string(),
        "Crate-browser-core".to_string(),
    );

    let input = "\
[![License](https://img.shields.io/badge/MIT-blue.svg)](./LICENSE)
See [Roadmap](./docs/roadmap.md#phase-3) and [`browser-core`](./crates/browser-core/README.md).
Inline code `[skip](./LICENSE)` and ``[also-skip](./docs/roadmap.md)`` stay untouched.
External [site](https://example.com) and anchor [top](#intro) stay untouched.

```markdown
[fenced](./docs/roadmap.md)
```

~~~text
[tilde-fenced](./LICENSE)
~~~

[ref-adr]: ./docs/adr/0001-pure-rust-workspace-boundaries.md#decision
";

    let (rewritten, count) = rewrite_markdown_links(
        input,
        "README.md",
        &root,
        &map,
        "Gui100000/Rust-browser",
        "main",
    )
    .expect("rewrite succeeds");

    assert_eq!(count, 4);
    assert!(rewritten.contains(
            "[![License](https://img.shields.io/badge/MIT-blue.svg)](https://github.com/Gui100000/Rust-browser/blob/main/LICENSE)"
        ));
    assert!(
        rewritten
            .contains("See [Roadmap](Roadmap#phase-3) and [`browser-core`](Crate-browser-core).")
    );
    assert!(rewritten.contains(
        "Inline code `[skip](./LICENSE)` and ``[also-skip](./docs/roadmap.md)`` stay untouched."
    ));
    assert!(rewritten.contains("[fenced](./docs/roadmap.md)"));
    assert!(rewritten.contains("[tilde-fenced](./LICENSE)"));
    assert!(rewritten.contains("[ref-adr]: ADR-0001-Pure-Rust-Workspace-Boundaries#decision"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn post_stage_validation_rejects_unrewritten_relative_links() {
    let dir = unique_temp_dir("post-validate");
    fs::write(dir.join("Home.md"), "Broken [link](./docs/foo.md)\n").unwrap();
    fs::write(dir.join("_Sidebar.md"), "- [[Home]]\n").unwrap();

    let slugs = BTreeSet::from(["Home".to_string()]);
    let errs = validate_staged_directory(&dir, &slugs).expect_err("should catch relative link");
    assert!(
        errs.iter().any(|e| e.contains("unrewritten relative")),
        "expected unrewritten relative link error, got: {errs:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn detects_orphaned_markdown_pages_without_touching_git_or_assets() {
    let wiki_dir = unique_temp_dir("orphans");
    fs::create_dir_all(wiki_dir.join(".git")).unwrap();
    fs::write(wiki_dir.join(".git/HEAD"), "ref: refs/heads/master\n").unwrap();
    fs::write(wiki_dir.join("Home.md"), "# Home\n").unwrap();
    fs::write(wiki_dir.join("_Sidebar.md"), "- [[Home]]\n").unwrap();
    fs::write(wiki_dir.join("Obsolete-Guide.md"), "# Old\n").unwrap();
    fs::write(wiki_dir.join("diagram.png"), "PNG").unwrap();

    let staged = BTreeSet::from(["Home.md".to_string(), "_Sidebar.md".to_string()]);
    let orphans = find_orphaned_wiki_pages(&wiki_dir, &staged).expect("scan orphans");
    assert_eq!(orphans, vec![wiki_dir.join("Obsolete-Guide.md")]);

    let _ = fs::remove_dir_all(&wiki_dir);
}
