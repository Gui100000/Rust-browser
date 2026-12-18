//! Pure-Rust, zero-dependency (`std`-only) repository maintenance CLI tool.
//!
//! Replaces `scripts/audit_repo_state.py`, `scripts/check_docs_sync.sh`,
//! `scripts/generate_third_party_licenses.py`, and
//! `scripts/test_generate_third_party_licenses.py`.

#![forbid(unsafe_code)]

mod audit;
mod audit_spec;
mod compliance_sync;
mod docs_sync;
mod io_cancel_lint;
mod json;
mod licenses;
mod toml_parser;
mod wiki;

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use audit::{AuditOptions, DEFAULT_MAX_COMMIT_LAG, run_audit_repo_state, run_audit_workflows};
use docs_sync::{DocsSyncOptions, run_check_docs_sync};
use licenses::run_generate_licenses;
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
           check-docs-sync [--max-commit-lag N] [--require-git-history] [README_PATH] [MAIN_RS_PATH]\n\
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
        "check-docs-sync" => parse_and_run_docs_sync(rest),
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
