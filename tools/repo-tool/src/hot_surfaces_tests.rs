use std::path::Path;

use super::*;

fn sample_registry_json(updater_status: &str, owner: &str, pr: &str) -> String {
    format!(
        r#"{{
  "schema_version": 1,
  "supervisors": ["vZa1u10O19Q", "7HFVeBF7sVM"],
  "surfaces": [
    {{
      "id": "updater",
      "label": "hot-surface:updater",
      "description": "Updater modules.",
      "globs": [
        "crates/browser-app/src/updater.rs",
        "crates/browser-core/src/updater.rs"
      ],
      "lease": {{
        "status": "{updater_status}",
        "owner_loop": {owner},
        "pr_number": {pr},
        "notes": "Test lease"
      }}
    }},
    {{
      "id": "redb-persistence",
      "label": "hot-surface:persistence",
      "description": "Persistence stores.",
      "globs": [
        "crates/browser-core/src/persistence/tab_store/**"
      ],
      "lease": {{
        "status": "available",
        "owner_loop": null,
        "pr_number": null,
        "notes": "Open"
      }}
    }}
  ]
}}"#
    )
}

#[test]
fn parses_valid_registry_and_rejects_invalid_leases() {
    let valid = sample_registry_json("available", "null", "null");
    let reg = parse_registry(&valid).expect("valid registry");
    assert_eq!(reg.schema_version, 1);
    assert_eq!(reg.surfaces.len(), 2);

    let missing_owner = sample_registry_json("active", "null", "490");
    let errs = parse_registry(&missing_owner).expect_err("active without owner must fail");
    assert!(errs.iter().any(|e| e.contains("missing `owner_loop`")));

    let stale_owner = sample_registry_json("available", "\"loop-a\"", "490");
    let errs = parse_registry(&stale_owner).expect_err("available with owner must fail");
    assert!(errs.iter().any(|e| e.contains("still sets `owner_loop`")));
}

#[test]
fn rejects_duplicate_ids_labels_and_unsafe_globs() {
    let bad = r#"{
  "schema_version": 1,
  "supervisors": ["vZa1u10O19Q"],
  "surfaces": [
    {
      "id": "updater",
      "label": "hot-surface:updater",
      "description": "First.",
      "globs": ["../escape.rs", "/abs/path.rs"],
      "lease": {"status": "available", "owner_loop": null, "pr_number": null, "notes": ""}
    },
    {
      "id": "updater",
      "label": "hot-surface:updater",
      "description": "Second.",
      "globs": ["crates/browser-app/src/updater.rs"],
      "lease": {"status": "available", "owner_loop": null, "pr_number": null, "notes": ""}
    }
  ]
}"#;
    let errs = parse_registry(bad).expect_err("invalid registry must fail");
    assert!(errs.iter().any(|e| e.contains("duplicate surface id")));
    assert!(errs.iter().any(|e| e.contains("duplicate surface label")));
    assert!(errs.iter().any(|e| e.contains("safe relative POSIX glob")));
}

#[test]
fn glob_matcher_handles_double_star_single_star_and_unrelated_paths() {
    assert!(glob_matches(
        "crates/browser-core/src/persistence/tab_store/**",
        "crates/browser-core/src/persistence/tab_store/mod.rs"
    ));
    assert!(glob_matches(
        "crates/browser-core/src/persistence/tab_store/**",
        "crates/browser-core/src/persistence/tab_store/nested/codec.rs"
    ));
    assert!(glob_matches(
        "crates/*/Cargo.toml",
        "crates/browser-app/Cargo.toml"
    ));
    assert!(!glob_matches(
        "crates/*/Cargo.toml",
        "crates/browser-app/sub/Cargo.toml"
    ));
    assert!(!glob_matches(
        "crates/browser-app/src/updater.rs",
        "docs/roadmap.md"
    ));
}

#[test]
fn evaluate_changed_files_blocks_conflicts_and_allows_owner_or_unrelated() {
    let raw = sample_registry_json("active", "\"loop-updater\"", "491");
    let reg = parse_registry(&raw).expect("valid active registry");

    let unrelated = vec!["docs/roadmap.md".to_string()];
    let eval_unrelated = evaluate_changed_files(&reg, &unrelated, Some(500), Some("loop-docs"));
    assert!(eval_unrelated.matched_surfaces.is_empty());
    assert!(eval_unrelated.conflicts.is_empty());

    let updater_files = vec!["crates/browser-app/src/updater.rs".to_string()];
    let eval_conflict = evaluate_changed_files(&reg, &updater_files, Some(502), Some("loop-other"));
    assert_eq!(eval_conflict.conflicts.len(), 1);
    assert!(eval_conflict.conflicts[0].message.contains("PR #491"));
    assert!(eval_conflict.conflicts[0].message.contains("loop-updater"));

    let eval_owner_pr = evaluate_changed_files(&reg, &updater_files, Some(491), Some("loop-other"));
    assert!(eval_owner_pr.conflicts.is_empty());

    let eval_owner_loop_mismatch =
        evaluate_changed_files(&reg, &updater_files, None, Some("loop-updater"));
    assert_eq!(eval_owner_loop_mismatch.conflicts.len(), 1);

    // Pre-PR reservation (active loop with pr_number = null) allows that loop and blocks others.
    let pre_pr_raw = sample_registry_json("active", "\"loop-updater\"", "null");
    let pre_pr_reg = parse_registry(&pre_pr_raw).expect("valid pre-PR lease");
    let eval_pre_owner =
        evaluate_changed_files(&pre_pr_reg, &updater_files, None, Some("loop-updater"));
    assert!(eval_pre_owner.conflicts.is_empty());
    let eval_pre_other =
        evaluate_changed_files(&pre_pr_reg, &updater_files, None, Some("loop-other"));
    assert_eq!(eval_pre_other.conflicts.len(), 1);
}

#[test]
fn c_abi_header_uniqueness_detects_duplicates_and_conflicts() {
    let clean = r#"
/* browser_app_create() mentioned in comment */
// browser_app_destroy() mentioned in line comment
#define BROWSER_APP_OK 0
typedef struct BrowserAppHandle BrowserAppHandle;
extern "C" {
int32_t browser_app_create(uint32_t host, BrowserAppHandle **out);
int32_t browser_app_destroy(BrowserAppHandle *handle);
}
"#;
    assert_eq!(
        check_c_abi_header_uniqueness(clean).expect("clean header"),
        2
    );

    let conflicting = r#"
int32_t browser_app_create(uint32_t host, BrowserAppHandle **out);
int32_t browser_app_create(uint32_t host, uint32_t mode, BrowserAppHandle **out);
"#;
    let errs = check_c_abi_header_uniqueness(conflicting).expect_err("conflicting declaration");
    assert!(
        errs.iter()
            .any(|e| e.contains("Conflicting C-ABI declarations for `browser_app_create`"))
    );

    let identical_dup = r#"
int32_t browser_app_destroy(BrowserAppHandle *handle);
int32_t browser_app_destroy(BrowserAppHandle *handle);
"#;
    let errs = check_c_abi_header_uniqueness(identical_dup).expect_err("duplicate declaration");
    assert!(
        errs.iter()
            .any(|e| e.contains("Duplicate C-ABI declaration for `browser_app_destroy`"))
    );
}

#[test]
fn labeler_parity_detects_missing_surface_label_and_glob_drift() {
    let reg =
        parse_registry(&sample_registry_json("available", "null", "null")).expect("valid registry");
    let aligned = r#"
hot-surface:updater:
  - changed-files:
      - any-glob-to-any-file:
          - "crates/browser-core/src/updater.rs"
          - 'crates/browser-app/src/updater.rs'
hot-surface:persistence:
  - changed-files:
      - any-glob-to-any-file:
          - crates/browser-core/src/persistence/tab_store/** # inline comment
"#;
    assert!(check_labeler_parity(&reg, aligned).is_empty());

    let missing_label = r#"
hot-surface:updater:
  - changed-files:
      - any-glob-to-any-file:
          - "crates/browser-app/src/updater.rs"
          - "crates/browser-core/src/updater.rs"
"#;
    let errs = check_labeler_parity(&reg, missing_label);
    assert_eq!(errs.len(), 1);
    assert!(errs[0].contains("hot-surface:persistence"));

    let drifted = r#"
hot-surface:updater:
  - changed-files:
      - any-glob-to-any-file:
          - "crates/browser-app/src/updater/**"
          - "crates/browser-core/src/updater.rs"
hot-surface:persistence:
  - changed-files:
      - any-glob-to-any-file:
          - "crates/browser-core/src/persistence/tab_store/**"
"#;
    let drift_errs = check_labeler_parity(&reg, drifted);
    assert_eq!(drift_errs.len(), 2);
    assert!(
        drift_errs
            .iter()
            .any(|e| e.contains("crates/browser-app/src/updater.rs")
                && e.contains("hot-surfaces.json")
                && e.contains(".github/labeler.yml"))
    );
    assert!(
        drift_errs
            .iter()
            .any(|e| e.contains("crates/browser-app/src/updater/**")
                && e.contains("hot-surfaces.json")
                && e.contains(".github/labeler.yml"))
    );

    let orphan = format!(
        "{aligned}\nhot-surface:stale:\n  - changed-files:\n      - any-glob-to-any-file:\n          - \"crates/stale.rs\"\n"
    );
    let orphan_errs = check_labeler_parity(&reg, &orphan);
    assert_eq!(orphan_errs.len(), 1);
    assert!(orphan_errs[0].contains("hot-surface:stale"));
}

#[test]
fn glob_existence_accepts_valid_globs_and_rejects_stale_or_ignored_dirs() {
    let unique = format!("repo-tool-hot-surfaces-test-{}", std::process::id());
    let temp_root = std::env::temp_dir().join(unique);
    let _ = fs::remove_dir_all(&temp_root);

    let valid_files = [
        "crates/browser-app/src/updater/mod.rs",
        "crates/browser-core/src/updater.rs",
        "crates/browser-core/src/persistence/tab_store/mod.rs",
        ".git/crates/browser-app/src/updater.rs",
        "target/crates/browser-app/src/updater.rs",
    ];
    for rel in valid_files {
        let full = temp_root.join(rel);
        fs::create_dir_all(full.parent().expect("parent dir")).expect("mkdir");
        fs::write(&full, "// fixture\n").expect("write fixture");
    }

    let valid_json = sample_registry_json("available", "null", "null").replace(
        "crates/browser-app/src/updater.rs",
        "crates/browser-app/src/updater/**",
    );
    let valid_reg = parse_registry(&valid_json).expect("valid registry");
    assert!(
        check_glob_existence(&valid_reg, &temp_root).is_empty(),
        "valid globs should match fixture files"
    );

    // The stale `updater.rs` glob must fail even though `.git/` and `target/` contain it.
    let stale_reg =
        parse_registry(&sample_registry_json("available", "null", "null")).expect("stale registry");
    let errs = check_glob_existence(&stale_reg, &temp_root);
    assert_eq!(errs.len(), 1);
    assert!(errs[0].contains("crates/browser-app/src/updater.rs"));
    assert!(errs[0].contains("hot-surfaces.json"));

    let _ = fs::remove_dir_all(&temp_root);
}

#[test]
fn live_repository_hot_surfaces_labeler_and_ffi_header_pass() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("repo root");
    let reg_text =
        fs::read_to_string(repo_root.join(DEFAULT_REGISTRY_REL)).expect("hot-surfaces.json");
    let reg = parse_registry(&reg_text).expect("live hot-surfaces.json must be valid");
    let ids: BTreeSet<&str> = reg.surfaces.iter().map(|s| s.id.as_str()).collect();
    for required in [
        "updater",
        "redb-persistence",
        "ffi-viewport",
        "cargo-manifests",
    ] {
        assert!(
            ids.contains(required),
            "missing required surface `{required}`"
        );
    }

    let glob_errs = check_glob_existence(&reg, repo_root);
    assert!(
        glob_errs.is_empty(),
        "live hot-surfaces.json globs must match files on disk: {glob_errs:?}"
    );

    let labeler_text =
        fs::read_to_string(repo_root.join(DEFAULT_LABELER_REL)).expect(".github/labeler.yml");
    let labeler_errs = check_labeler_parity(&reg, &labeler_text);
    assert!(
        labeler_errs.is_empty(),
        "live .github/labeler.yml must match hot-surfaces.json: {labeler_errs:?}"
    );

    let header_text =
        fs::read_to_string(repo_root.join(DEFAULT_HEADER_REL)).expect("browser_app_ffi.h");
    let fn_count =
        check_c_abi_header_uniqueness(&header_text).expect("live C-ABI header must be unique");
    assert!(
        fn_count >= 30,
        "expected >= 30 C-ABI declarations, got {fn_count}"
    );
}
