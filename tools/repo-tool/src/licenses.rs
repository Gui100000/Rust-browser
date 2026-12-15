//! Deterministic third-party license notice generator and verifier.
//!
//! Pure-Rust, zero-dependency replacement for `scripts/generate_third_party_licenses.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::json::{JsonValue, parse_json};
use crate::toml_parser::{TomlValue, parse_toml};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageRecord {
    pub name: String,
    pub version: String,
    pub license: String,
    pub source_url: String,
}

pub fn escape_md_cell(value: &str) -> String {
    let normalized = value.split_whitespace().collect::<Vec<_>>().join(" ");
    normalized.replace('|', r"\|")
}

pub fn load_cargo_metadata(repo_root: &Path) -> Result<JsonValue, String> {
    let manifest_path = repo_root.join("Cargo.toml");
    let output = Command::new("cargo")
        .args([
            "metadata",
            "--manifest-path",
            &manifest_path.to_string_lossy(),
            "--format-version",
            "1",
            "--all-features",
            "--locked",
        ])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed to spawn `cargo metadata`: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`cargo metadata --format-version 1 --all-features --locked` failed with exit code {:?}:\n{}",
            output.status.code(),
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8(output.stdout)
        .map_err(|e| format!("Invalid UTF-8 from `cargo metadata`: {e}"))?;
    parse_json(&stdout).map_err(|e| format!("Failed to parse `cargo metadata` JSON: {e}"))
}

pub fn load_graph_targets(deny_toml_path: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(deny_toml_path) else {
        return vec!["all".to_string()];
    };
    let Ok(data) = parse_toml(&text) else {
        return vec!["all".to_string()];
    };
    let Some(raw_targets) = data
        .get("graph")
        .and_then(|g| g.get("targets"))
        .and_then(TomlValue::as_array)
    else {
        return vec!["all".to_string()];
    };

    let mut targets = Vec::new();
    for entry in raw_targets {
        if let Some(s) = entry.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                targets.push(trimmed.to_string());
            }
        } else if let Some(triple) = entry.get("triple").and_then(TomlValue::as_str) {
            let trimmed = triple.trim();
            if !trimmed.is_empty() {
                targets.push(trimmed.to_string());
            }
        }
    }

    if targets.is_empty() {
        vec!["all".to_string()]
    } else {
        targets
    }
}

pub fn parse_cargo_tree_packages(output: &str) -> BTreeSet<(String, String)> {
    let mut packages = BTreeSet::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let Some(raw_version) = parts.next() else {
            continue;
        };
        if let Some(version) = raw_version.strip_prefix('v')
            && !name.is_empty()
            && !version.is_empty()
        {
            packages.insert((name.to_string(), version.to_string()));
        }
    }
    packages
}

pub fn load_active_package_keys_with_runner<F>(
    targets: &[String],
    mut run_target: F,
) -> Result<BTreeSet<(String, String)>, String>
where
    F: FnMut(&str) -> Result<String, String>,
{
    let mut active_packages = BTreeSet::new();
    for target in targets {
        let stdout = run_target(target)?;
        active_packages.extend(parse_cargo_tree_packages(&stdout));
    }
    Ok(active_packages)
}

pub fn load_active_package_keys(
    repo_root: &Path,
    targets: &[String],
) -> Result<BTreeSet<(String, String)>, String> {
    let manifest_path = repo_root.join("Cargo.toml");
    load_active_package_keys_with_runner(targets, |target| {
        let output = Command::new("cargo")
            .args([
                "tree",
                "--manifest-path",
                &manifest_path.to_string_lossy(),
                "--workspace",
                "--all-features",
                "--locked",
                "--target",
                target,
                "--prefix",
                "none",
                "--format",
                "{p}",
            ])
            .current_dir(repo_root)
            .output()
            .map_err(|e| format!("Failed to spawn `cargo tree`: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "`cargo tree --workspace --all-features --locked --target {target} --prefix none --format {{p}}` failed with exit code {:?}:\n{}",
                output.status.code(),
                stderr.trim()
            ));
        }

        String::from_utf8(output.stdout)
            .map_err(|e| format!("Invalid UTF-8 from `cargo tree`: {e}"))
    })
}

pub fn load_mpl_exceptions(deny_toml_path: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(deny_toml_path) else {
        return Vec::new();
    };
    let Ok(data) = parse_toml(&text) else {
        return Vec::new();
    };
    let Some(exceptions) = data
        .get("licenses")
        .and_then(|l| l.get("exceptions"))
        .and_then(TomlValue::as_array)
    else {
        return Vec::new();
    };

    let mut mpl_crates = BTreeSet::new();
    for entry in exceptions {
        let Some(crate_name) = entry.get("crate").and_then(TomlValue::as_str) else {
            continue;
        };
        let Some(allowed) = entry.get("allow").and_then(TomlValue::as_array) else {
            continue;
        };
        if allowed
            .iter()
            .filter_map(TomlValue::as_str)
            .any(|lic| lic.contains("MPL-2.0"))
        {
            mpl_crates.insert(crate_name.to_string());
        }
    }
    mpl_crates.into_iter().collect()
}

pub fn extract_third_party_packages(
    metadata: &JsonValue,
    active_packages: &BTreeSet<(String, String)>,
) -> Vec<PackageRecord> {
    let workspace_members: BTreeSet<&str> = metadata
        .get("workspace_members")
        .and_then(JsonValue::as_array)
        .map(|arr| arr.iter().filter_map(JsonValue::as_str).collect())
        .unwrap_or_default();

    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut packages: Vec<PackageRecord> = Vec::new();

    let Some(raw_packages) = metadata.get("packages").and_then(JsonValue::as_array) else {
        return packages;
    };

    for pkg in raw_packages {
        if let Some(id) = pkg.get("id").and_then(JsonValue::as_str)
            && workspace_members.contains(id)
        {
            continue;
        }
        let name = pkg
            .get("name")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let version = pkg
            .get("version")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let key = (name.clone(), version.clone());
        if name.is_empty() || !active_packages.contains(&key) || !seen.insert(key) {
            continue;
        }

        let mut license_expr = pkg
            .get("license")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if license_expr.is_empty() {
            let license_file = pkg
                .get("license_file")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .trim();
            license_expr = if license_file.is_empty() {
                "UNKNOWN".to_string()
            } else {
                format!("See {license_file}")
            };
        }

        let repository = pkg
            .get("repository")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim();
        let homepage = pkg
            .get("homepage")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim();
        let source_url = if !repository.is_empty() {
            repository.to_string()
        } else if !homepage.is_empty() {
            homepage.to_string()
        } else {
            format!("https://crates.io/crates/{name}/{version}")
        };

        packages.push(PackageRecord {
            name,
            version,
            license: license_expr,
            source_url,
        });
    }

    packages.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.version.cmp(&b.version))
    });

    packages
}

pub fn render_markdown(packages: &[PackageRecord], mpl_exceptions: &[String]) -> String {
    let mut license_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for pkg in packages {
        *license_counts.entry(pkg.license.as_str()).or_insert(0) += 1;
    }
    let mut sorted_license_counts: Vec<(&str, usize)> = license_counts.into_iter().collect();
    sorted_license_counts.sort_by(|(la, ca), (lb, cb)| {
        cb.cmp(ca)
            .then_with(|| la.to_lowercase().cmp(&lb.to_lowercase()))
            .then_with(|| la.cmp(lb))
    });

    let mut present_by_name: BTreeMap<&str, Vec<&PackageRecord>> = BTreeMap::new();
    for pkg in packages {
        present_by_name
            .entry(pkg.name.as_str())
            .or_default()
            .push(pkg);
    }

    let mut lines: Vec<String> = vec![
        "# Third-Party Licenses".to_string(),
        String::new(),
        "<!--".to_string(),
        "  AUTO-GENERATED FILE — DO NOT EDIT MANUALLY.".to_string(),
        "  Regenerate with: cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- generate-licenses".to_string(),
        "  Verify freshness: cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- generate-licenses --check".to_string(),
        "-->".to_string(),
        String::new(),
        "This file lists all active third-party Rust crates resolved across `deny.toml` targets (`[graph].targets`) and all workspace features for **Rust-browser** (`Gui100000/Rust-browser`).".to_string(),
        String::new(),
        "- **Project License:** MIT ([`LICENSE`](./LICENSE))".to_string(),
        "- **License & Supply-Chain Policy:** Enforced via [`deny.toml`](./deny.toml) and [`docs/adr/0003-pure-rust-policy-and-exception-registry.md`](./docs/adr/0003-pure-rust-policy-and-exception-registry.md)".to_string(),
        format!("- **Total Third-Party Crates:** `{}`", packages.len()),
        "- **Generator Tool:** [`tools/repo-tool`](./tools/repo-tool/Cargo.toml) (deterministic `cargo metadata --format-version 1 --all-features --locked` filtered to active crates via `cargo tree` across `deny.toml` targets)".to_string(),
        String::new(),
        "---".to_string(),
        String::new(),
        "## MPL-2.0 Source-Availability Notices (Isolated Exceptions)".to_string(),
        String::new(),
        "Global workspace licensing is strictly permissive (`MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, `Unlicense`). Weak copyleft `MPL-2.0` is **never** globally allowed; it is isolated in [`deny.toml`](./deny.toml) `[licenses.exceptions]` to specific optional or planned components:".to_string(),
        String::new(),
        "| Crate | Status in `Cargo.lock` | Isolation Boundary | Upstream Source Availability (MPL-2.0 §3.2) |".to_string(),
        "| --- | --- | --- | --- |".to_string(),
    ];

    let symphonia_url = "https://github.com/pdeljanov/Symphonia";
    let adblock_fallback_url = "https://github.com/brave/adblock-rust/";

    for exc_crate in mpl_exceptions {
        if let Some(matches) = present_by_name.get(exc_crate.as_str()) {
            let versions = matches
                .iter()
                .map(|m| format!("`{}`", m.version))
                .collect::<Vec<_>>()
                .join(", ");
            let src_url = if matches[0].source_url.is_empty() {
                adblock_fallback_url
            } else {
                matches[0].source_url.as_str()
            };
            let isolation = if exc_crate == "adblock" {
                "Optional `web-engine/adblock` Cargo feature (disabled by default)"
            } else {
                "Isolated per `deny.toml` `[licenses.exceptions]`"
            };
            lines.push(format!(
                "| `{exc_crate}` | Present ({versions}) | {isolation} | [{src_url}]({src_url}) |"
            ));
        } else {
            let isolation = if exc_crate.starts_with("symphonia") {
                "Planned Phase 6 audio decoding (`media-describer`, not yet in `Cargo.lock`)"
            } else {
                "Reserved in `deny.toml` `[licenses.exceptions]` (not yet in `Cargo.lock`)"
            };
            let src_url = if exc_crate.starts_with("symphonia") {
                symphonia_url.to_string()
            } else {
                format!("https://crates.io/crates/{exc_crate}")
            };
            lines.push(format!(
                "| `{exc_crate}` | Planned / Not in `Cargo.lock` | {isolation} | [{src_url}]({src_url}) |"
            ));
        }
    }

    lines.extend([
        String::new(),
        "> **MPL-2.0 Compliance Notice:** Any binary distribution compiled with `--features adblock` (or future Phase 6 `symphonia*` crates) must preserve the `MPL-2.0` license notice and provide access to the corresponding Covered Software source code (unmodified upstream crates are available from crates.io and the upstream repositories linked above; any modifications to MPL-2.0 files must be made available under MPL-2.0). Multi-licensed crates that include `MPL-2.0` alongside permissive alternatives (such as `htmlescape`, licensed `Apache-2.0 / MIT / MPL-2.0`) are consumed under their permissive `MIT` or `Apache-2.0` license terms.".to_string(),
        String::new(),
        "---".to_string(),
        String::new(),
        "## License Distribution Summary".to_string(),
        String::new(),
        "| SPDX License Expression | Crate Count |".to_string(),
        "| --- | ---: |".to_string(),
    ]);

    for (lic, count) in sorted_license_counts {
        lines.push(format!("| `{}` | {count} |", escape_md_cell(lic)));
    }

    lines.extend([
        String::new(),
        "---".to_string(),
        String::new(),
        "## Complete Third-Party Crate Inventory".to_string(),
        String::new(),
        "| Crate | Version | License | Source / Repository |".to_string(),
        "| --- | --- | --- | --- |".to_string(),
    ]);

    for pkg in packages {
        let name = escape_md_cell(&pkg.name);
        let version = escape_md_cell(&pkg.version);
        let lic = escape_md_cell(&pkg.license);
        let url = &pkg.source_url;
        lines.push(format!(
            "| `{name}` | `{version}` | `{lic}` | [{url}]({url}) |"
        ));
    }

    lines.push(String::new());
    lines.join("\n")
}

fn diff_preview(existing: &str, expected: &str, max_lines: usize) -> String {
    let old_lines: Vec<&str> = existing.lines().collect();
    let new_lines: Vec<&str> = expected.lines().collect();
    let mut out = Vec::new();
    let max_len = old_lines.len().max(new_lines.len());
    for idx in 0..max_len {
        let old = old_lines.get(idx).copied();
        let new = new_lines.get(idx).copied();
        if old != new {
            if let Some(o) = old {
                out.push(format!("-{}: {o}", idx + 1));
            }
            if let Some(n) = new {
                out.push(format!("+{}: {n}", idx + 1));
            }
            if out.len() >= max_lines {
                break;
            }
        }
    }
    out.join("\n")
}

pub fn run_generate_licenses(repo_root: &Path, check: bool, output: Option<PathBuf>) -> i32 {
    let deny_toml_path = repo_root.join("deny.toml");
    let metadata = match load_cargo_metadata(repo_root) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 1;
        }
    };
    let targets = load_graph_targets(&deny_toml_path);
    let active_packages = match load_active_package_keys(repo_root, &targets) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 1;
        }
    };
    let packages = extract_third_party_packages(&metadata, &active_packages);
    let mpl_exceptions = load_mpl_exceptions(&deny_toml_path);
    let rendered = render_markdown(&packages, &mpl_exceptions);

    let output_path = match output {
        Some(p) if p.is_absolute() => p,
        Some(p) => repo_root.join(p),
        None => repo_root.join("THIRD_PARTY_LICENSES.md"),
    };

    if check {
        if !output_path.is_file() {
            eprintln!(
                "ERROR: {} does not exist. Run `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- generate-licenses` to generate it.",
                output_path.display()
            );
            return 1;
        }
        let existing = match fs::read_to_string(&output_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ERROR: Failed to read {}: {e}", output_path.display());
                return 1;
            }
        };
        if existing != rendered {
            let preview = diff_preview(&existing, &rendered, 40);
            eprintln!(
                "ERROR: THIRD_PARTY_LICENSES.md is out of date with Cargo.lock / deny.toml.\n\
                 Run `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- generate-licenses` and commit the updated file.\n\
                 Diff preview:\n{preview}"
            );
            return 1;
        }
        println!(
            "THIRD_PARTY_LICENSES.md is up to date ({} third-party crates, {} MPL-2.0 exception notices).",
            packages.len(),
            mpl_exceptions.len()
        );
        return 0;
    }

    if let Err(e) = fs::write(&output_path, rendered) {
        eprintln!("ERROR: Failed to write {}: {e}", output_path.display());
        return 1;
    }
    println!(
        "Wrote {} ({} third-party crates, {} MPL-2.0 exception notices).",
        output_path.display(),
        packages.len(),
        mpl_exceptions.len()
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("repo_tool_licenses_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn parse_cargo_tree_packages_handles_annotations_and_local_paths() {
        let sample = [
            "",
            "browser-app v0.1.0 (/app/Rust-browser/crates/browser-app)",
            "adblock v0.13.7",
            "zeroize_derive v1.5.0 (proc-macro)",
            "keyring-core v1.1.0 (*)",
            "syn v2.0.119 (proc-macro) (*)",
            "toml v1.2.3+spec-1.1.0",
            "rustls-rustcrypto v0.1.0-pre.0",
            "[build-dependencies]",
            "   ",
        ]
        .join("\n");

        let parsed = parse_cargo_tree_packages(&sample);
        let expected: BTreeSet<(String, String)> = [
            ("browser-app", "0.1.0"),
            ("adblock", "0.13.7"),
            ("zeroize_derive", "1.5.0"),
            ("keyring-core", "1.1.0"),
            ("syn", "2.0.119"),
            ("toml", "1.2.3+spec-1.1.0"),
            ("rustls-rustcrypto", "0.1.0-pre.0"),
        ]
        .into_iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();

        assert_eq!(parsed, expected);
    }

    #[test]
    fn load_graph_targets_reads_deny_toml_and_falls_back_to_all() {
        let tmp = temp_dir("graph_targets");

        assert_eq!(load_graph_targets(&tmp.join("missing.toml")), vec!["all"]);

        let no_targets = tmp.join("no_targets.toml");
        fs::write(&no_targets, "[licenses]\nallow = [\"MIT\"]\n").expect("write");
        assert_eq!(load_graph_targets(&no_targets), vec!["all"]);

        let empty_targets = tmp.join("empty_targets.toml");
        fs::write(&empty_targets, "[graph]\ntargets = []\n").expect("write");
        assert_eq!(load_graph_targets(&empty_targets), vec!["all"]);

        let configured = tmp.join("deny.toml");
        fs::write(
            &configured,
            "[graph]\ntargets = [\n  \"x86_64-unknown-linux-gnu\",\n  { triple = \"aarch64-apple-darwin\" },\n]\n",
        )
        .expect("write");
        assert_eq!(
            load_graph_targets(&configured),
            vec!["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn extract_excludes_unactivated_ring_and_cc_while_retaining_adblock() {
        let metadata_json = r#"{
            "workspace_members": [
                "path+file:///app/Rust-browser/crates/web-engine#0.1.0"
            ],
            "packages": [
                {
                    "id": "path+file:///app/Rust-browser/crates/web-engine#0.1.0",
                    "name": "web-engine",
                    "version": "0.1.0",
                    "license": "MIT",
                    "repository": "https://github.com/Gui100000/Rust-browser"
                },
                {
                    "id": "registry+https://github.com/rust-lang/crates.io-index#adblock@0.13.7",
                    "name": "adblock",
                    "version": "0.13.7",
                    "license": "MPL-2.0",
                    "repository": "https://github.com/brave/adblock-rust/"
                },
                {
                    "id": "registry+https://github.com/rust-lang/crates.io-index#ring@0.17.14",
                    "name": "ring",
                    "version": "0.17.14",
                    "license": "Apache-2.0 AND ISC",
                    "repository": "https://github.com/briansmith/ring"
                },
                {
                    "id": "registry+https://github.com/rust-lang/crates.io-index#cc@1.14.0",
                    "name": "cc",
                    "version": "1.14.0",
                    "license": "MIT OR Apache-2.0",
                    "repository": "https://github.com/rust-lang/cc-rs"
                },
                {
                    "id": "registry+https://github.com/rust-lang/crates.io-index#rustls-webpki@0.103.17",
                    "name": "rustls-webpki",
                    "version": "0.103.17",
                    "license": "ISC",
                    "homepage": "https://github.com/rustls/webpki"
                }
            ]
        }"#;
        let metadata = parse_json(metadata_json).expect("valid metadata json");
        let active_packages: BTreeSet<(String, String)> = [
            ("web-engine", "0.1.0"),
            ("adblock", "0.13.7"),
            ("rustls-webpki", "0.103.17"),
        ]
        .into_iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();

        let packages = extract_third_party_packages(&metadata, &active_packages);
        let names: Vec<&str> = packages.iter().map(|p| p.name.as_str()).collect();

        assert_eq!(names, vec!["adblock", "rustls-webpki"]);
        assert_eq!(packages[0].license, "MPL-2.0");
        assert_eq!(
            packages[0].source_url,
            "https://github.com/brave/adblock-rust/"
        );
        assert_eq!(packages[1].source_url, "https://github.com/rustls/webpki");
    }

    #[test]
    fn load_active_package_keys_unions_targets_and_errors_on_failure() {
        let targets = vec![
            "x86_64-unknown-linux-gnu".to_string(),
            "aarch64-apple-darwin".to_string(),
        ];
        let active = load_active_package_keys_with_runner(&targets, |target| match target {
            "x86_64-unknown-linux-gnu" => {
                Ok("web-engine v0.1.0 (/repo/crates/web-engine)\nadblock v0.13.7\n".to_string())
            }
            "aarch64-apple-darwin" => {
                Ok("adblock v0.13.7 (*)\ncore-foundation v0.10.1\n".to_string())
            }
            _ => Err("unexpected target".to_string()),
        })
        .expect("union should succeed");

        let expected: BTreeSet<(String, String)> = [
            ("web-engine", "0.1.0"),
            ("adblock", "0.13.7"),
            ("core-foundation", "0.10.1"),
        ]
        .into_iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();
        assert_eq!(active, expected);

        let err =
            load_active_package_keys_with_runner(&["x86_64-unknown-linux-gnu".to_string()], |_| {
                Err("error: failed to parse lock file".to_string())
            })
            .expect_err("should propagate runner error");
        assert!(err.contains("failed to parse lock file"));
    }

    #[test]
    fn render_markdown_mentions_active_crates_across_deny_toml_targets() {
        let packages = vec![PackageRecord {
            name: "adblock".to_string(),
            version: "0.13.7".to_string(),
            license: "MPL-2.0".to_string(),
            source_url: "https://github.com/brave/adblock-rust/".to_string(),
        }];
        let rendered = render_markdown(&packages, &["adblock".to_string()]);
        assert!(rendered.contains("active third-party Rust crates"));
        assert!(rendered.contains("`deny.toml` targets"));
        assert!(rendered.contains("| `adblock` | `0.13.7` | `MPL-2.0` |"));
    }
}
