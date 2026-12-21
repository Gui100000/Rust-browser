//! PR-to-commit watermark accuracy verification across `repo-state.json`,
//! `CHANGELOG.md`, `docs/architecture.md`, and `docs/security.md`.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::json::JsonValue;

use super::{ValidateOptions, extract_milestone_pr_commit};

/// Returns `true` if a git commit subject references `(#<pr_num>)` or `PR #<pr_num>`
/// with a non-digit boundary immediately after `<pr_num>`.
pub fn commit_subject_matches_pr(subject: &str, pr_num: &str) -> bool {
    if pr_num.is_empty() || !pr_num.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }

    let parens_pattern = format!("(#{pr_num})");
    if subject.contains(&parens_pattern) {
        return true;
    }

    let lower = subject.to_ascii_lowercase();
    let needle = format!("pr #{pr_num}");
    let bytes = lower.as_bytes();
    let mut start = 0;
    while let Some(rel) = lower[start..].find(&needle) {
        let pos = start + rel;
        let prev_ok =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let end = pos + needle.len();
        let next_ok = end == bytes.len() || !bytes[end].is_ascii_digit();
        if prev_ok && next_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

/// Extracts a PR number from a git commit subject such as `feat: thing (#560)`
/// or `Merge pull request #560 from owner/branch`.
pub(crate) fn extract_pr_number_from_commit_subject(subject: &str) -> Option<u64> {
    // 1. Prefer the last `(#<digits>)` token (standard GitHub squash-merge suffix).
    let bytes = subject.as_bytes();
    let mut last_parens_pr: Option<u64> = None;
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i] == b'(' && bytes[i + 1] == b'#' {
            let start = i + 2;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start
                && end < bytes.len()
                && bytes[end] == b')'
                && let Ok(num) = subject[start..end].parse::<u64>()
                && num > 0
            {
                last_parens_pr = Some(num);
            }
            i = end;
        } else {
            i += 1;
        }
    }
    if last_parens_pr.is_some() {
        return last_parens_pr;
    }

    // 2. Fallback: classic GitHub merge commit `Merge pull request #<digits> ...`.
    let lower = subject.to_ascii_lowercase();
    let needle = "merge pull request #";
    if let Some(pos) = lower.find(needle) {
        let start = pos + needle.len();
        let mut end = start;
        let lbytes = lower.as_bytes();
        while end < lbytes.len() && lbytes[end].is_ascii_digit() {
            end += 1;
        }
        if end > start
            && (end == lbytes.len() || !lbytes[end].is_ascii_alphanumeric())
            && let Ok(num) = subject[start..end].parse::<u64>()
            && num > 0
        {
            return Some(num);
        }
    }

    None
}

/// Scans up to `max_scan` commits reachable from `HEAD` and returns the most recent
/// commit whose subject carries a merged PR number: `(pr_number, short_sha, subject)`.
pub(crate) fn find_latest_merged_pr_in_git_history(
    repo_root: &Path,
    max_scan: usize,
) -> Option<(u64, String, String)> {
    let repo_str = repo_root.to_string_lossy().to_string();
    let limit = max_scan.max(1).to_string();
    let out = Command::new("git")
        .args([
            "-C",
            &repo_str,
            "log",
            "-n",
            &limit,
            "--format=%h\t%s",
            "HEAD",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        let Some((sha, subject)) = line.split_once('\t') else {
            continue;
        };
        if let Some(pr_num) = extract_pr_number_from_commit_subject(subject) {
            return Some((pr_num, sha.trim().to_string(), subject.trim().to_string()));
        }
    }
    None
}

/// Validates that `repo-state.json`'s `latest_merged_pr` is a positive integer matching
/// the PR number embedded in `milestone_phase`.
pub(crate) fn validate_latest_merged_pr_field(
    manifest: &JsonValue,
    manifest_pr: &str,
    manifest_sha: &str,
    errors: &mut Vec<String>,
) -> Option<u64> {
    match manifest.get("latest_merged_pr").and_then(JsonValue::as_i64) {
        Some(latest_pr) if latest_pr > 0 => {
            if latest_pr.to_string() != manifest_pr {
                errors.push(format!(
                    "Milestone watermark drift in `repo-state.json`: `latest_merged_pr` is {latest_pr}, but `milestone_phase` references PR #{manifest_pr} (`{manifest_sha}`)."
                ));
            }
            u64::try_from(latest_pr).ok()
        }
        other => {
            errors.push(format!(
                "Milestone watermark drift in `repo-state.json`: `latest_merged_pr` must be a positive integer matching `milestone_phase` PR #{manifest_pr}, found `{other:?}`."
            ));
            None
        }
    }
}

fn extract_changelog_header(changelog_text: &str) -> &str {
    for (idx, line) in changelog_text.lines().enumerate() {
        if line.trim() == "## [Unreleased]" {
            let mut offset = 0usize;
            for prev in changelog_text.lines().take(idx) {
                offset += prev.len() + 1;
            }
            return &changelog_text[..offset.min(changelog_text.len())];
        }
    }
    changelog_text
}

pub(super) fn check_watermark_accuracy(
    repo_root: &Path,
    manifest: &JsonValue,
    opts: ValidateOptions,
) -> Vec<String> {
    let mut errors = Vec::new();

    let milestone_phase = match manifest.get("milestone_phase").and_then(JsonValue::as_str) {
        Some(mp) if !mp.trim().is_empty() => mp,
        _ => {
            errors.push("manifest.milestone_phase must be a non-empty string".into());
            return errors;
        }
    };

    let Some((manifest_pr, manifest_sha)) = extract_milestone_pr_commit(milestone_phase) else {
        errors.push(
            "Milestone metadata drift: manifest.milestone_phase must include a milestone PR number and commit SHA (e.g. 'PR #98 (46e585f6)')".into(),
        );
        return errors;
    };

    let _ = validate_latest_merged_pr_field(manifest, &manifest_pr, &manifest_sha, &mut errors);

    if !opts.check_milestone_lag {
        return errors;
    }

    verify_git_watermark(
        repo_root,
        "repo-state.json",
        &manifest_pr,
        &manifest_sha,
        opts.max_commit_lag,
        opts.require_git_history,
        &mut errors,
    );

    let changelog_path = repo_root.join("CHANGELOG.md");
    match fs::read_to_string(&changelog_path) {
        Ok(changelog_text) => {
            let header = extract_changelog_header(&changelog_text);
            match extract_milestone_pr_commit(header) {
                Some((pr_num, sha)) => {
                    verify_git_watermark(
                        repo_root,
                        "CHANGELOG.md",
                        &pr_num,
                        &sha,
                        opts.max_commit_lag,
                        opts.require_git_history,
                        &mut errors,
                    );
                }
                None => {
                    errors.push(
                        "Milestone metadata drift: `CHANGELOG.md` header above `## [Unreleased]` must include a milestone PR number and commit SHA.".into(),
                    );
                }
            }
        }
        Err(_) => {
            errors.push("Missing `CHANGELOG.md` for milestone watermark verification.".into());
        }
    }

    // `docs/architecture.md` and `docs/security.md` may delegate PR history to `CHANGELOG.md`,
    // but whenever either file embeds a `PR #NNN (sha)` watermark, verify its PR-to-commit accuracy
    // and commit lag against git history.
    for rel_doc in ["docs/architecture.md", "docs/security.md"] {
        let doc_path = repo_root.join(rel_doc);
        if let Ok(doc_text) = fs::read_to_string(&doc_path)
            && let Some((pr_num, sha)) = extract_milestone_pr_commit(&doc_text)
        {
            verify_git_watermark(
                repo_root,
                rel_doc,
                &pr_num,
                &sha,
                opts.max_commit_lag,
                opts.require_git_history,
                &mut errors,
            );
        }
    }

    errors
}

pub(crate) fn verify_git_watermark(
    repo_root: &Path,
    source_label: &str,
    pr_num: &str,
    commit_sha: &str,
    max_commit_lag: usize,
    require_git_history: bool,
    errors: &mut Vec<String>,
) {
    if !repo_root.join(".git").exists() {
        if require_git_history {
            errors.push(format!(
                "Git repository metadata not found under {} while verifying `{source_label}` watermark PR #{pr_num} ({commit_sha}).",
                repo_root.display()
            ));
        }
        return;
    }

    let repo_str = repo_root.to_string_lossy().to_string();
    let verify = Command::new("git")
        .args([
            "-C",
            &repo_str,
            "rev-parse",
            "--verify",
            &format!("{commit_sha}^{{commit}}"),
        ])
        .output();

    let verified = verify.as_ref().map(|o| o.status.success()).unwrap_or(false);
    if !verified {
        let is_shallow = Command::new("git")
            .args(["-C", &repo_str, "rev-parse", "--is-shallow-repository"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "true")
            .unwrap_or(false);
        if is_shallow && !require_git_history {
            return;
        }
        if is_shallow {
            errors.push(format!(
                "Milestone metadata drift: `{source_label}` PR #{pr_num} (`{commit_sha}`) cannot be verified in a shallow git clone; fetch full git history (`fetch-depth: 0`) when running with `--require-git-history`."
            ));
        } else {
            errors.push(format!(
                "Milestone metadata drift: `{source_label}` references PR #{pr_num} commit `{commit_sha}`, which was not found in git history."
            ));
        }
        return;
    }

    if let Ok(ancestor_out) = Command::new("git")
        .args([
            "-C",
            &repo_str,
            "merge-base",
            "--is-ancestor",
            commit_sha,
            "HEAD",
        ])
        .output()
        && ancestor_out.status.code() == Some(1)
    {
        errors.push(format!(
            "Milestone watermark drift in `{source_label}`: PR #{pr_num} commit `{commit_sha}` is not an ancestor of HEAD."
        ));
    }

    if let Ok(show_out) = Command::new("git")
        .args(["-C", &repo_str, "show", "-s", "--format=%s", commit_sha])
        .output()
        && show_out.status.success()
    {
        let subject = String::from_utf8_lossy(&show_out.stdout).trim().to_string();
        if !commit_subject_matches_pr(&subject, pr_num) {
            errors.push(format!(
                "Milestone watermark drift in `{source_label}`: PR #{pr_num} does not match commit `{commit_sha}` subject `{subject}`."
            ));
        }
    }

    let lag_proc = match Command::new("git")
        .args([
            "-C",
            &repo_str,
            "rev-list",
            "--count",
            &format!("{commit_sha}..HEAD"),
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            errors.push(format!(
                "Failed to compute commit lag for `{source_label}` watermark `{commit_sha}`: {e}"
            ));
            return;
        }
    };
    if !lag_proc.status.success() {
        errors.push(format!(
            "Failed to compute commit lag for `{source_label}` watermark `{commit_sha}`: {}",
            String::from_utf8_lossy(&lag_proc.stderr).trim()
        ));
        return;
    }

    let lag = String::from_utf8_lossy(&lag_proc.stdout)
        .trim()
        .parse::<usize>()
        .unwrap_or(0);
    if lag > max_commit_lag {
        let latest_hint = find_latest_merged_pr_in_git_history(
            repo_root,
            max_commit_lag.saturating_add(10).max(20),
        )
        .map(|(latest_pr, latest_sha, _)| {
            format!("; latest merged PR on HEAD is #{latest_pr} (`{latest_sha}`)")
        })
        .unwrap_or_default();
        errors.push(format!(
            "Milestone metadata drift: `{source_label}` references PR #{pr_num} ({commit_sha}), which lags HEAD by {lag} commits (max allowed: {max_commit_lag}{latest_hint}). Refresh repo-state.json and docs."
        ));
    }
}
