//! Pure-Rust, zero-dependency (`std`-only) repository maintenance CLI tool.
//!
//! Replaces `scripts/audit_repo_state.py`, `scripts/check_docs_sync.sh`,
//! `scripts/generate_third_party_licenses.py`, and
//! `scripts/test_generate_third_party_licenses.py`.

#![forbid(unsafe_code)]

mod audit;
mod audit_spec;
mod compliance_bundle;
mod compliance_sync;
mod docs_gate;
mod docs_sync;
mod hot_surfaces;
mod io_cancel_lint;
mod json;
mod licenses;
mod module_size;
mod toml_parser;
mod wiki;

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use audit::{AuditOptions, DEFAULT_MAX_COMMIT_LAG, run_audit_repo_state, run_audit_workflows};
use compliance_bundle::{ComplianceBundleOptions, ManifestSpec, run_generate_compliance_bundle};
use docs_gate::pages::{DocsPagesOptions, run_build_docs_pages};
use docs_gate::{DocsGateOptions, run_check_docs_gate};
use docs_sync::{DocsSyncOptions, run_check_docs_sync};
use hot_surfaces::{CheckHotSurfaceOptions, run_check_hotsurface};
use licenses::run_generate_licenses;
use module_size::{ModuleSizeOptions, run_check_module_size};
use wiki::{StageWikiOptions, run_stage_wiki};

fn default_repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn print_usage() {
    eprintln!(
        "Usage: repo-tool <subcommand> [options]\n\
         \n\
         Subcommands:\n\
           audit-repo-state [--repo-root PATH] [--manifest PATH] [--check-spec PATH]...\n\
                            [--max-commit-lag N] [--require-git-history] [--self-test]\n\
           audit-workflows [--repo-root PATH]\n\
           build-docs-pages [--repo-root PATH] [--doc-root PATH]\n\
           check-docs-gate [--repo-root PATH] [--max-commit-lag N] [--require-git-history]\n\
                           [--skip-docs-sync]\n\
           check-docs-sync [--max-commit-lag N] [--require-git-history] [README_PATH] [MAIN_RS_PATH]\n\
           check-hotsurface [--repo-root PATH] [--registry PATH] [--header PATH]\n\
                            [--changed-file PATH]... [--changed-files-from PATH]\n\
                            [--pr-number N] [--loop-id ID] [--check-labeler] [--json]\n\
           check-module-size [--repo-root PATH]\n\
           generate-compliance-bundle [--repo-root PATH] [--target TRIPLE]\n\
                                      (--manifest PATH [--features CSV] [--no-default-features]\n\
                                       [--describe binaries|crate|all-cargo-targets])...\n\
                                      [--output-dir PATH] [--licenses-out PATH] [--notice-out PATH]\n\
                                      [--sbom-out PATH] [--about-config PATH] [--about-template PATH]\n\
                                      [--label TEXT] [--expect-crate CSV]... [--forbid-crate CSV]...\n\
           generate-licenses [--check] [--output PATH]\n\
           stage-wiki [--repo-root PATH] [--manifest PATH] [--output PATH]\n\
                      [--repo OWNER/REPO] [--branch BRANCH]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_usage();
        return if args.is_empty() {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }

    let subcommand = args[0].as_str();
    let rest = &args[1..];
    let code = match subcommand {
        "audit-repo-state" => parse_and_run_audit(rest),
        "audit-workflows" => parse_and_run_audit_workflows(rest),
        "build-docs-pages" => parse_and_run_build_docs_pages(rest),
        "check-docs-gate" => parse_and_run_docs_gate(rest),
        "check-docs-sync" => parse_and_run_docs_sync(rest),
        "check-hotsurface" => parse_and_run_check_hotsurface(rest),
        "check-module-size" => parse_and_run_check_module_size(rest),
        "generate-compliance-bundle" => parse_and_run_generate_compliance_bundle(rest),
        "generate-licenses" => parse_and_run_licenses(rest),
        "stage-wiki" => parse_and_run_stage_wiki(rest),
        other => {
            eprintln!("ERROR: unknown subcommand `{other}`");
            print_usage();
            2
        }
    };

    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn parse_and_run_audit(args: &[String]) -> i32 {
    let mut opts = AuditOptions {
        repo_root: default_repo_root(),
        manifest: None,
        check_specs: Vec::new(),
        max_commit_lag: DEFAULT_MAX_COMMIT_LAG,
        require_git_history: false,
        self_test: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "--repo-root" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --repo-root requires a path argument");
                    return 2;
                };
                opts.repo_root = PathBuf::from(val);
            }
            "--manifest" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --manifest requires a path argument");
                    return 2;
                };
                opts.manifest = Some(PathBuf::from(val));
            }
            "--check-spec" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --check-spec requires a path argument");
                    return 2;
                };
                opts.check_specs.push(PathBuf::from(val));
            }
            "--max-commit-lag" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --max-commit-lag requires an integer argument");
                    return 2;
                };
                match val.parse::<usize>() {
                    Ok(n) => opts.max_commit_lag = n,
                    Err(_) => {
                        eprintln!("ERROR: invalid integer for --max-commit-lag: `{val}`");
                        return 2;
                    }
                }
            }
            "--require-git-history" => opts.require_git_history = true,
            "--self-test" => opts.self_test = true,
            other => {
                eprintln!("ERROR: unknown argument for audit-repo-state: `{other}`");
                return 2;
            }
        }
        i += 1;
    }

    run_audit_repo_state(opts)
}

fn parse_and_run_audit_workflows(args: &[String]) -> i32 {
    let mut repo_root = default_repo_root();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "--repo-root" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --repo-root requires a path argument");
                    return 2;
                };
                repo_root = PathBuf::from(val);
            }
            other => {
                eprintln!("ERROR: unknown argument for audit-workflows: `{other}`");
                return 2;
            }
        }
        i += 1;
    }

    run_audit_workflows(repo_root)
}

fn parse_and_run_docs_gate(args: &[String]) -> i32 {
    let mut opts = DocsGateOptions {
        repo_root: default_repo_root(),
        max_commit_lag: DEFAULT_MAX_COMMIT_LAG,
        require_git_history: false,
        skip_docs_sync: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "--repo-root" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --repo-root requires a path argument");
                    return 2;
                };
                opts.repo_root = PathBuf::from(val);
            }
            "--max-commit-lag" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --max-commit-lag requires an integer argument");
                    return 2;
                };
                match val.parse::<usize>() {
                    Ok(n) => opts.max_commit_lag = n,
                    Err(_) => {
                        eprintln!("ERROR: invalid integer for --max-commit-lag: `{val}`");
                        return 2;
                    }
                }
            }
            "--require-git-history" => opts.require_git_history = true,
            "--skip-docs-sync" => opts.skip_docs_sync = true,
            other => {
                eprintln!("ERROR: unknown argument for check-docs-gate: `{other}`");
                return 2;
            }
        }
        i += 1;
    }

    run_check_docs_gate(opts)
}

fn parse_and_run_build_docs_pages(args: &[String]) -> i32 {
    let mut opts = DocsPagesOptions {
        repo_root: default_repo_root(),
        doc_root: PathBuf::from("target/doc"),
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "--repo-root" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --repo-root requires a path argument");
                    return 2;
                };
                opts.repo_root = PathBuf::from(val);
            }
            "--doc-root" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --doc-root requires a path argument");
                    return 2;
                };
                opts.doc_root = PathBuf::from(val);
            }
            other => {
                eprintln!("ERROR: unknown argument for build-docs-pages: `{other}`");
                return 2;
            }
        }
        i += 1;
    }

    run_build_docs_pages(opts)
}

fn parse_and_run_docs_sync(args: &[String]) -> i32 {
    let mut opts = DocsSyncOptions::default();
    let mut positional: Vec<PathBuf> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "--max-commit-lag" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --max-commit-lag requires an integer argument");
                    return 2;
                };
                match val.parse::<usize>() {
                    Ok(n) => opts.max_commit_lag = n,
                    Err(_) => {
                        eprintln!("ERROR: invalid integer for --max-commit-lag: `{val}`");
                        return 2;
                    }
                }
            }
            "--require-git-history" => opts.require_git_history = true,
            s if s.starts_with('-') => {
                eprintln!("ERROR: unknown flag for check-docs-sync: `{s}`");
                return 2;
            }
            path => positional.push(PathBuf::from(path)),
        }
        i += 1;
    }
    if positional.len() > 2 {
        eprintln!("ERROR: check-docs-sync accepts at most 2 positional arguments");
        return 2;
    }
    let repo_root = default_repo_root();
    run_check_docs_sync(
        &repo_root,
        positional.first().map(PathBuf::as_path),
        positional.get(1).map(PathBuf::as_path),
        opts,
    )
}

fn parse_and_run_check_hotsurface(args: &[String]) -> i32 {
    let mut opts = CheckHotSurfaceOptions {
        repo_root: default_repo_root(),
        registry: None,
        header: None,
        changed_files: Vec::new(),
        changed_files_from: None,
        pr_number: None,
        loop_id: None,
        check_labeler: false,
        json_output: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "--repo-root" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --repo-root requires a path argument");
                    return 2;
                };
                opts.repo_root = PathBuf::from(val);
            }
            "--registry" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --registry requires a path argument");
                    return 2;
                };
                opts.registry = Some(PathBuf::from(val));
            }
            "--header" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --header requires a path argument");
                    return 2;
                };
                opts.header = Some(PathBuf::from(val));
            }
            "--changed-file" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --changed-file requires a path argument");
                    return 2;
                };
                opts.changed_files.push(val.clone());
            }
            "--changed-files-from" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --changed-files-from requires a path argument");
                    return 2;
                };
                opts.changed_files_from = Some(PathBuf::from(val));
            }
            "--pr-number" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --pr-number requires an integer argument");
                    return 2;
                };
                match val.parse::<u64>() {
                    Ok(n) if n > 0 => opts.pr_number = Some(n),
                    _ => {
                        eprintln!("ERROR: invalid positive integer for --pr-number: `{val}`");
                        return 2;
                    }
                }
            }
            "--loop-id" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --loop-id requires a string argument");
                    return 2;
                };
                opts.loop_id = Some(val.clone());
            }
            "--check-labeler" => opts.check_labeler = true,
            "--json" => opts.json_output = true,
            other => {
                eprintln!("ERROR: unknown argument for check-hotsurface: `{other}`");
                return 2;
            }
        }
        i += 1;
    }

    run_check_hotsurface(opts)
}

fn parse_and_run_check_module_size(args: &[String]) -> i32 {
    let mut opts = ModuleSizeOptions {
        repo_root: default_repo_root(),
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "--repo-root" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --repo-root requires a path argument");
                    return 2;
                };
                opts.repo_root = PathBuf::from(val);
            }
            other => {
                eprintln!("ERROR: unknown argument for check-module-size: `{other}`");
                return 2;
            }
        }
        i += 1;
    }

    run_check_module_size(opts)
}

fn parse_and_run_licenses(args: &[String]) -> i32 {
    let mut check = false;
    let mut output: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "--check" => check = true,
            "--output" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --output requires a path argument");
                    return 2;
                };
                output = Some(PathBuf::from(val));
            }
            other => {
                eprintln!("ERROR: unknown argument for generate-licenses: `{other}`");
                return 2;
            }
        }
        i += 1;
    }

    let repo_root = default_repo_root();
    run_generate_licenses(&repo_root, check, output)
}

fn parse_and_run_stage_wiki(args: &[String]) -> i32 {
    let mut opts = StageWikiOptions {
        repo_root: default_repo_root(),
        manifest: None,
        output: None,
        repo_override: None,
        branch_override: None,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "--repo-root" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --repo-root requires a path argument");
                    return 2;
                };
                opts.repo_root = PathBuf::from(val);
            }
            "--manifest" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --manifest requires a path argument");
                    return 2;
                };
                opts.manifest = Some(PathBuf::from(val));
            }
            "--output" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --output requires a path argument");
                    return 2;
                };
                opts.output = Some(PathBuf::from(val));
            }
            "--repo" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --repo requires an OWNER/REPO argument");
                    return 2;
                };
                opts.repo_override = Some(val.clone());
            }
            "--branch" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --branch requires a branch name argument");
                    return 2;
                };
                opts.branch_override = Some(val.clone());
            }
            other => {
                eprintln!("ERROR: unknown argument for stage-wiki: `{other}`");
                return 2;
            }
        }
        i += 1;
    }

    run_stage_wiki(opts)
}

fn split_csv_values(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_and_run_generate_compliance_bundle(args: &[String]) -> i32 {
    let mut opts = ComplianceBundleOptions {
        repo_root: default_repo_root(),
        target: None,
        manifests: Vec::new(),
        output_dir: PathBuf::from("dist"),
        licenses_out: None,
        notice_out: None,
        sbom_out: PathBuf::from("dist/sbom.cdx.json"),
        about_config: None,
        about_template: None,
        label: "Rust-browser".to_string(),
        expected_crates: Vec::new(),
        forbidden_crates: Vec::new(),
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            "--repo-root" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --repo-root requires a path argument");
                    return 2;
                };
                opts.repo_root = PathBuf::from(val);
            }
            "--target" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --target requires a target triple argument");
                    return 2;
                };
                opts.target = Some(val.clone());
            }
            "--manifest" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --manifest requires a path argument");
                    return 2;
                };
                opts.manifests.push(ManifestSpec {
                    manifest_path: PathBuf::from(val),
                    features: None,
                    no_default_features: false,
                    describe: "crate".to_string(),
                });
            }
            "--features" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --features requires a comma-separated feature list");
                    return 2;
                };
                let Some(current) = opts.manifests.last_mut() else {
                    eprintln!("ERROR: --features must follow a --manifest flag");
                    return 2;
                };
                current.features = Some(val.clone());
            }
            "--no-default-features" => {
                let Some(current) = opts.manifests.last_mut() else {
                    eprintln!("ERROR: --no-default-features must follow a --manifest flag");
                    return 2;
                };
                current.no_default_features = true;
            }
            "--describe" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!(
                        "ERROR: --describe requires an argument (binaries|crate|all-cargo-targets)"
                    );
                    return 2;
                };
                let Some(current) = opts.manifests.last_mut() else {
                    eprintln!("ERROR: --describe must follow a --manifest flag");
                    return 2;
                };
                current.describe = val.clone();
            }
            "--output-dir" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --output-dir requires a path argument");
                    return 2;
                };
                opts.output_dir = PathBuf::from(val);
            }
            "--licenses-out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --licenses-out requires a path argument");
                    return 2;
                };
                opts.licenses_out = Some(PathBuf::from(val));
            }
            "--notice-out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --notice-out requires a path argument");
                    return 2;
                };
                opts.notice_out = Some(PathBuf::from(val));
            }
            "--sbom-out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --sbom-out requires a path argument");
                    return 2;
                };
                opts.sbom_out = PathBuf::from(val);
            }
            "--about-config" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --about-config requires a path argument");
                    return 2;
                };
                opts.about_config = Some(PathBuf::from(val));
            }
            "--about-template" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --about-template requires a path argument");
                    return 2;
                };
                opts.about_template = Some(PathBuf::from(val));
            }
            "--label" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --label requires a text argument");
                    return 2;
                };
                opts.label = val.clone();
            }
            "--expect-crate" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --expect-crate requires a crate name or CSV list");
                    return 2;
                };
                opts.expected_crates.extend(split_csv_values(val));
            }
            "--forbid-crate" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("ERROR: --forbid-crate requires a crate name or CSV list");
                    return 2;
                };
                opts.forbidden_crates.extend(split_csv_values(val));
            }
            other => {
                eprintln!("ERROR: unknown argument for generate-compliance-bundle: `{other}`");
                return 2;
            }
        }
        i += 1;
    }

    if opts.manifests.is_empty() {
        eprintln!("ERROR: generate-compliance-bundle requires at least one --manifest");
        return 2;
    }

    run_generate_compliance_bundle(opts)
}
