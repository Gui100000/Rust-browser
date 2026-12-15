#!/usr/bin/env python3
"""Standalone repository-state and specification governance audit script.

Stdlib-only Python 3 (3.11+) tool for Gui100000/Rust-browser that:
  1. Validates `repo-state.json` against `Cargo.toml` workspace members,
     on-disk `governance_files`, and `deny.toml` Pure-Rust / license rules.
  2. Optionally scans Markdown/JSON specification files (`--check-spec <path>`)
     for stale pre-scaffold assertions and Pure-Rust / license policy
     contradictions.
  3. Provides a built-in `--self-test` mode verifying live manifest validation,
     drift detection, stale-claim detection, and policy-contradiction detection.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


DEFAULT_MAX_COMMIT_LAG = 3

REQUIRED_BANNED_CRATES = (
    "openssl-sys",
    "native-tls",
    "zstd-sys",
    "deno_core",
    "v8",
    "tesseract-sys",
    "cc",
    "cmake",
    "bindgen",
    "aws-lc-sys",
    "ring",
    "libsqlite3-sys",
    "yeslogic-fontconfig-sys",
    "wasmtime",
    "wasmtime-wasi",
)

MILESTONE_PR_COMMIT_RE = re.compile(
    r"PR\s*#(?P<pr>\d+)\s*\((?P<commit>[0-9a-fA-F]{7,64})\b"
)
DOC_CRATE_COUNT_PATTERNS = (
    re.compile(r"\b(?P<count>\d+)-crate\b", re.IGNORECASE),
    re.compile(r"\b(?P<count>\d+)\s+workspace\s+crates?\b", re.IGNORECASE),
)
DOC_CRATE_TABLE_ROW_RE = re.compile(
    r"^\|\s*(?:\[)?`crates/([a-z0-9_-]+)`(?:\]\([^)]+\))?\s*\|",
    re.MULTILINE,
)
ADR_0001_REL_PATH = "docs/adr/0001-pure-rust-workspace-boundaries.md"
ADR_0003_REL_PATH = "docs/adr/0003-pure-rust-policy-and-exception-registry.md"
ADR_0003_BACKTICK_TOKEN_RE = re.compile(r"`([A-Za-z0-9_.-]+)`")
ADR_0003_LICENSE_SCOPE_RE = re.compile(
    r"Crate-scoped\s+`([A-Za-z0-9_.-]+)`", re.IGNORECASE
)
ADR_0003_BAN_WRAPPER_SCOPE_RE = re.compile(
    r"`?wrappers?`?\s+on\s+`([A-Za-z0-9_.-]+)`", re.IGNORECASE
)
CI_MATRIX_ENTRY_RE = re.compile(
    r"-\s+crate:\s*([A-Za-z0-9_-]+)\s*\n\s+feature:\s*([A-Za-z0-9_-]+)"
)
CI_MINIMAL_LOOP_RE = re.compile(r"for\s+pkg\s+in\s+([^;]+);\s*do")
CI_BANNED_REGEX_RE = re.compile(r"banned='\^\(([^)]+)\)\s*'")
MINIMAL_GRAPH_EXCLUDED_OPTIONAL_CRATES = frozenset({"serde_json"})

# Negation / rejection cues that indicate a line is *forbidding* or *rejecting*
# a prohibited pattern (e.g., in an ADR or governance policy) rather than
# proposing or asserting it.
NEGATION_CONTEXT_RE = re.compile(
    r"\b("
    r"do\s+not|don't|never|forbid(?:s|den|ding)?|prohibit(?:s|ed|ing)?|"
    r"reject(?:s|ed|ing)?|ban(?:s|ned|ning)?|disallow(?:s|ed|ing)?|"
    r"out\s+of\s+scope|not\s+allowed|must\s+not|cannot|strictly\s+prohibited|"
    r"explicitly\s+denied|no\s+global|keep\s+`?mpl-2\.0`?\s+out|"
    r"without\s+global|zero\s+c/c\+\+|zero\s+active\s+assessments"
    r")\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SpecRule:
    rule_id: str
    category: str
    description: str
    pattern: re.Pattern[str]
    respect_negation: bool = True


SPEC_RULES: tuple[SpecRule, ...] = (
    # --- Stale pre-scaffold assertions ---
    SpecRule(
        rule_id="stale-license-only",
        category="stale-pre-scaffold",
        description="Claims the repository contains only LICENSE or is pre-scaffold",
        pattern=re.compile(
            r"(?:"
            r"contains\s+only\s+(?:a\s+)?`?LICENSE`?|"
            r"only\s+contains\s+(?:a\s+)?`?LICENSE`?|"
            r"only\s+has\s+(?:a\s+)?`?LICENSE`?|"
            r"`?LICENSE`?-only\s+repo(?:sitory)?|"
            r"empty\s+(?:except\s+for\s+`?LICENSE`?|pre-scaffold\s+repo(?:sitory)?)"
            r")",
            re.IGNORECASE,
        ),
        respect_negation=True,
    ),
    SpecRule(
        rule_id="stale-missing-cargo-toml",
        category="stale-pre-scaffold",
        description="Claims the repository lacks Cargo.toml or workspace scaffolding",
        pattern=re.compile(
            r"(?:"
            r"(?:lacks|missing|has\s+no|does\s+not\s+(?:have|contain))\s+(?:a\s+)?`?Cargo\.toml`?|"
            r"no\s+`?Cargo\.toml`?\s+(?:exists|yet|in\s+the\s+repo)"
            r")",
            re.IGNORECASE,
        ),
        respect_negation=True,
    ),
    SpecRule(
        rule_id="stale-missing-crates-dir",
        category="stale-pre-scaffold",
        description="Claims the repository lacks crates/ or workspace members",
        pattern=re.compile(
            r"(?:"
            r"(?:lacks|missing|has\s+no|does\s+not\s+(?:have|contain))\s+(?:a\s+)?`?crates/?`?\s*(?:directory|folder|workspace)?|"
            r"no\s+`?crates/?`?\s+(?:directory|folder|exist)"
            r")",
            re.IGNORECASE,
        ),
        respect_negation=True,
    ),
    # --- Policy contradictions ---
    SpecRule(
        rule_id="policy-global-mpl2",
        category="policy-contradiction",
        description="Proposes global MPL-2.0 approval in deny.toml [licenses].allow",
        pattern=re.compile(
            r"(?:"
            r"(?:add|allow|approve|enable|include)\s+`?MPL-2\.0`?\s+(?:globally|in\s+`?\[licenses\]\.allow`?|to\s+`?\[licenses\]\.allow`?|to\s+global\s+`?allow`?)|"
            r"global\s+`?MPL-2\.0`?\s+(?:approval|allowlist|allowance|license\s+approval)"
            r")",
            re.IGNORECASE,
        ),
        respect_negation=True,
    ),
    SpecRule(
        rule_id="policy-external-cpp-engine",
        category="policy-contradiction",
        description="Proposes an external C++ browser engine fallback (Blink/Chromium/V8/Gecko IPC)",
        pattern=re.compile(
            r"(?:"
            r"(?:add|use|introduce|enable|implement|adopt|propose[sd]?)\s+(?:an?\s+)?(?:external|out-of-process)\s+C\+\+\s+(?:browser\s+)?engine\s+fallback|"
            r"(?:external|out-of-process)\s+(?:C\+\+\s+browser\s+engine|Chromium|Blink|V8|Gecko)\s+(?:IPC\s+)?fallback"
            r")",
            re.IGNORECASE,
        ),
        respect_negation=True,
    ),
    SpecRule(
        rule_id="policy-uncoordinated-c-ffi",
        category="policy-contradiction",
        description="Proposes adding banned C/C++ FFI or wasmtime crates without ADR opt-in gating",
        pattern=re.compile(
            r"(?:add|use|adopt|enable|introduce|depend\s+on)\s+(?:the\s+)?"
            r"`?(?:rusqlite|libsqlite3-sys|openssl-sys|native-tls|aws-lc-sys|ring|deno_core|tesseract-sys|yeslogic-fontconfig-sys|wasmtime-wasi|wasmtime)`?"
            r"(?:\s+as\s+(?:a\s+)?default|\s+in\s+default\s+builds|\s+for\s+(?:TLS|SQLite|font|OCR|JS|Wasm|WASI))",
            re.IGNORECASE,
        ),
        respect_negation=True,
    ),
)


def parse_workspace_crates(cargo_toml_path: Path) -> list[str]:
    """Extract workspace member crate names from root Cargo.toml."""
    data = tomllib.loads(cargo_toml_path.read_text(encoding="utf-8"))
    members = data.get("workspace", {}).get("members", [])
    if not isinstance(members, list):
        raise ValueError("Cargo.toml [workspace].members is not a list")

    crates: list[str] = []
    for member in members:
        member_path = cargo_toml_path.parent / member / "Cargo.toml"
        if member_path.is_file():
            pkg_data = tomllib.loads(member_path.read_text(encoding="utf-8"))
            pkg_name = pkg_data.get("package", {}).get("name")
            if isinstance(pkg_name, str) and pkg_name:
                crates.append(pkg_name)
                continue
        crates.append(Path(member).name)
    return crates


def _check_doc_crate_counts(repo_root: Path, actual_crates: list[str]) -> list[str]:
    """Verify README.md, AGENTS.md, CONTRIBUTING.md, and ADR 0001 match the live workspace crate count."""
    errors: list[str] = []
    expected_count = len(actual_crates)
    expected_sorted = sorted(actual_crates)

    for doc_name in ("README.md", "AGENTS.md", "CONTRIBUTING.md", ADR_0001_REL_PATH):
        doc_path = repo_root / doc_name
        if not doc_path.is_file():
            errors.append(f"Required documentation file not found at {doc_path}")
            continue

        text = doc_path.read_text(encoding="utf-8")

        for pattern in DOC_CRATE_COUNT_PATTERNS:
            for match in pattern.finditer(text):
                found_count = int(match.group("count"))
                if found_count != expected_count:
                    errors.append(
                        f"Crate count drift in {doc_name}: found `{match.group(0)}`, "
                        f"but Cargo.toml has {expected_count} workspace crates"
                    )

        if doc_name in ("README.md", "AGENTS.md"):
            table_crates = sorted(set(DOC_CRATE_TABLE_ROW_RE.findall(text)))
            if table_crates != expected_sorted:
                missing = sorted(set(expected_sorted) - set(table_crates))
                extra = sorted(set(table_crates) - set(expected_sorted))
                errors.append(
                    f"Workspace crate table drift in {doc_name}: "
                    f"found {len(table_crates)} crates (expected {expected_count}), "
                    f"missing={missing}, extra={extra}"
                )
        elif doc_name == ADR_0001_REL_PATH:
            missing_paths = [
                f"crates/{crate}"
                for crate in expected_sorted
                if f"`crates/{crate}`" not in text
            ]
            if missing_paths:
                errors.append(
                    f"Workspace crate member drift in {doc_name}: "
                    f"missing crate path(s) {missing_paths}"
                )

    return errors


def _check_human_centric_governance(repo_root: Path) -> list[str]:
    """Verify AGENTS.md, CONTRIBUTING.md, and PR template retain human-centric quality rules."""
    errors: list[str] = []

    for doc_name in ("AGENTS.md", "CONTRIBUTING.md"):
        doc_path = repo_root / doc_name
        if not doc_path.is_file():
            errors.append(f"Missing `{doc_name}` for human-centric governance check.")
            continue
        text = doc_path.read_text(encoding="utf-8")
        if "Human-Centric Quality" not in text:
            errors.append(
                f"Human-centric governance drift in {doc_name}: missing `Human-Centric Quality` section."
            )
        if "CHANGELOG.md" not in text or "ChromeRenderAction" not in text:
            errors.append(
                f"Human-centric governance drift in {doc_name}: must reference `CHANGELOG.md` doc hygiene "
                f"and `ChromeRenderAction` end-to-end wiring."
            )

    pr_template_path = repo_root / ".github" / "PULL_REQUEST_TEMPLATE.md"
    if not pr_template_path.is_file():
        errors.append("Missing `.github/PULL_REQUEST_TEMPLATE.md` for human-centric governance check.")
    else:
        pr_text = pr_template_path.read_text(encoding="utf-8")
        checkbox_lines = [
            line.strip()
            for line in pr_text.splitlines()
            if line.strip().startswith("- [ ]")
        ]
        if len(checkbox_lines) < 7:
            errors.append(
                f"Human-centric governance drift in .github/PULL_REQUEST_TEMPLATE.md: "
                f"expected >= 7 checklist items (4 technical + 3 human-centric), found {len(checkbox_lines)}."
            )
        required_markers = ("Doc Readability", "Plain-Language", "End-to-End UX Wiring")
        missing_markers = [m for m in required_markers if m not in pr_text]
        if missing_markers:
            errors.append(
                f"Human-centric governance drift in .github/PULL_REQUEST_TEMPLATE.md: "
                f"missing human-centric checklist item(s): {missing_markers}."
            )

    return errors


def _check_milestone_freshness(
    repo_root: Path,
    milestone_phase: str,
    *,
    max_commit_lag: int = DEFAULT_MAX_COMMIT_LAG,
    require_git_history: bool = False,
) -> list[str]:
    """Verify repo-state.json milestone PR/commit metadata is present and fresh."""
    match = MILESTONE_PR_COMMIT_RE.search(milestone_phase)
    if not match:
        return [
            "Milestone metadata drift: manifest.milestone_phase must include a "
            "milestone PR number and commit SHA (e.g. 'PR #98 (46e585f6)')"
        ]

    pr_num = match.group("pr")
    commit_sha = match.group("commit")

    git_marker = repo_root / ".git"
    if not git_marker.exists():
        if require_git_history:
            return [f"Git repository metadata not found under {repo_root}"]
        return []

    verify = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--verify", f"{commit_sha}^{{commit}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if verify.returncode != 0:
        shallow = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--is-shallow-repository"],
            capture_output=True,
            text=True,
            check=False,
        )
        if shallow.returncode == 0 and shallow.stdout.strip() == "true" and not require_git_history:
            return []
        return [
            f"Milestone metadata drift: repo-state.json references PR #{pr_num} "
            f"commit `{commit_sha}`, which was not found in git history"
        ]

    lag_proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-list", "--count", f"{commit_sha}..HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if lag_proc.returncode != 0:
        return [
            f"Failed to compute commit lag from `{commit_sha}` to HEAD: "
            f"{lag_proc.stderr.strip()}"
        ]

    lag = int(lag_proc.stdout.strip())
    if lag > max_commit_lag:
        return [
            f"Milestone metadata drift: repo-state.json references PR #{pr_num} "
            f"({commit_sha}), which lags HEAD by {lag} commits "
            f"(max allowed: {max_commit_lag}). Refresh repo-state.json and docs."
        ]

    return []


def _extract_ci_job_block(ci_text: str, job_id: str) -> str | None:
    """Return the indented YAML block for a top-level job under `jobs:` in ci.yml."""
    lines = ci_text.splitlines()
    start_idx: int | None = None
    target_prefix = f"  {job_id}:"
    for idx, line in enumerate(lines):
        if line == target_prefix or line.startswith(f"{target_prefix} "):
            start_idx = idx
            break
    if start_idx is None:
        return None

    end_idx = len(lines)
    for idx in range(start_idx + 1, len(lines)):
        line = lines[idx]
        if line and not line.startswith(" "):
            end_idx = idx
            break
        if re.match(r"^  [A-Za-z0-9_-]+:\s*(?:#.*)?$", line):
            end_idx = idx
            break
    return "\n".join(lines[start_idx:end_idx])


def _collect_workspace_feature_and_optional_dep_metadata(
    repo_root: Path,
) -> tuple[set[tuple[str, str]], set[str], set[str]]:
    """Inspect crates/*/Cargo.toml via tomllib for opt-in features and optional third-party deps."""
    cargo_toml_path = repo_root / "Cargo.toml"
    root_data = tomllib.loads(cargo_toml_path.read_text(encoding="utf-8"))
    members = root_data.get("workspace", {}).get("members", [])

    member_manifests: list[tuple[str, dict[str, object]]] = []
    workspace_crate_names: set[str] = set()
    for member in members:
        member_path = repo_root / member / "Cargo.toml"
        if not member_path.is_file():
            continue
        pkg_data = tomllib.loads(member_path.read_text(encoding="utf-8"))
        pkg_name = pkg_data.get("package", {}).get("name") or Path(member).name
        workspace_crate_names.add(str(pkg_name))
        member_manifests.append((str(pkg_name), pkg_data))

    opt_in_features: set[tuple[str, str]] = set()
    crates_with_optional_third_party: set[str] = set()
    optional_third_party_crates: set[str] = set()

    for pkg_name, pkg_data in member_manifests:
        features = pkg_data.get("features", {})
        if isinstance(features, dict):
            default_feats = set(features.get("default", []) or [])
            for feat_name in features:
                if feat_name != "default" and feat_name not in default_feats:
                    opt_in_features.add((pkg_name, str(feat_name)))

        dep_tables: list[dict[str, object]] = []
        base_deps = pkg_data.get("dependencies", {})
        if isinstance(base_deps, dict):
            dep_tables.append(base_deps)
        targets = pkg_data.get("target", {})
        if isinstance(targets, dict):
            for target_cfg in targets.values():
                if isinstance(target_cfg, dict):
                    t_deps = target_cfg.get("dependencies", {})
                    if isinstance(t_deps, dict):
                        dep_tables.append(t_deps)

        for dep_table in dep_tables:
            for dep_key, dep_spec in dep_table.items():
                if not isinstance(dep_spec, dict) or dep_spec.get("optional") is not True:
                    continue
                crate_name = str(dep_spec.get("package") or dep_key)
                if crate_name in workspace_crate_names:
                    continue
                if crate_name in MINIMAL_GRAPH_EXCLUDED_OPTIONAL_CRATES:
                    continue
                crates_with_optional_third_party.add(pkg_name)
                optional_third_party_crates.add(crate_name)

    return opt_in_features, crates_with_optional_third_party, optional_third_party_crates


def _check_ci_manifest_parity(repo_root: Path) -> list[str]:
    """Verify .github/workflows/ci.yml covers all opt-in features and optional third-party crates."""
    ci_path = repo_root / ".github" / "workflows" / "ci.yml"
    if not ci_path.is_file():
        return [f"CI workflow not found for manifest parity check: {ci_path}"]

    errors: list[str] = []
    (
        opt_in_features,
        crates_with_optional_third_party,
        optional_third_party_crates,
    ) = _collect_workspace_feature_and_optional_dep_metadata(repo_root)

    ci_text = ci_path.read_text(encoding="utf-8")

    # 1. single-feature-matrix parity
    matrix_block = _extract_ci_job_block(ci_text, "single-feature-matrix")
    if matrix_block is None:
        errors.append(
            "CI parity drift: `.github/workflows/ci.yml` is missing job `single-feature-matrix`"
        )
    else:
        ci_matrix_pairs = {
            (m.group(1), m.group(2)) for m in CI_MATRIX_ENTRY_RE.finditer(matrix_block)
        }
        missing_features = sorted(opt_in_features - ci_matrix_pairs)
        if missing_features:
            formatted = [f"{crate}/{feat}" for crate, feat in missing_features]
            errors.append(
                "CI parity drift: `.github/workflows/ci.yml` `single-feature-matrix` "
                f"is missing opt-in workspace feature(s): {formatted}"
            )

    # 2. minimal-dependency-graph package loop & banned regex parity
    minimal_block = _extract_ci_job_block(ci_text, "minimal-dependency-graph")
    if minimal_block is None:
        errors.append(
            "CI parity drift: `.github/workflows/ci.yml` is missing job `minimal-dependency-graph`"
        )
    else:
        loop_match = CI_MINIMAL_LOOP_RE.search(minimal_block)
        if not loop_match:
            errors.append(
                "CI parity drift: could not parse `for pkg in ...; do` loop in "
                "`minimal-dependency-graph` job of `.github/workflows/ci.yml`"
            )
        else:
            ci_minimal_pkgs = set(loop_match.group(1).split())
            missing_pkgs = sorted(crates_with_optional_third_party - ci_minimal_pkgs)
            if missing_pkgs:
                errors.append(
                    "CI parity drift: `.github/workflows/ci.yml` `minimal-dependency-graph` "
                    f"package loop is missing crate(s) with optional third-party deps: {missing_pkgs}"
                )

        banned_match = CI_BANNED_REGEX_RE.search(minimal_block)
        if not banned_match:
            errors.append(
                "CI parity drift: could not parse `banned='^(...) '` regex in "
                "`minimal-dependency-graph` job of `.github/workflows/ci.yml`"
            )
        else:
            ci_banned_crates = set(banned_match.group(1).split("|"))
            missing_banned = sorted(optional_third_party_crates - ci_banned_crates)
            if missing_banned:
                errors.append(
                    "CI parity drift: `.github/workflows/ci.yml` `minimal-dependency-graph` "
                    f"`banned` regex is missing optional third-party crate(s): {missing_banned}"
                )

    return errors


def _check_workspace_dependency_inheritance(repo_root: Path) -> list[str]:
    """Verify all external dependencies in workspace member manifests inherit `workspace = true`."""
    cargo_toml_path = repo_root / "Cargo.toml"
    root_data = tomllib.loads(cargo_toml_path.read_text(encoding="utf-8"))
    members = root_data.get("workspace", {}).get("members", [])
    if not isinstance(members, list):
        return []

    errors: list[str] = []
    dep_sections = ("dependencies", "dev-dependencies", "build-dependencies")

    for member in members:
        member_path = repo_root / member / "Cargo.toml"
        if not member_path.is_file():
            continue
        try:
            pkg_data = tomllib.loads(member_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"Failed to parse member manifest `{member}/Cargo.toml`: {exc}")
            continue

        tables: list[tuple[str, object]] = [
            (section, pkg_data.get(section)) for section in dep_sections
        ]
        targets = pkg_data.get("target", {})
        if isinstance(targets, dict):
            for target_cfg_key, target_cfg in targets.items():
                if not isinstance(target_cfg, dict):
                    continue
                for section in dep_sections:
                    tables.append(
                        (f"target.{target_cfg_key}.{section}", target_cfg.get(section))
                    )

        for section_name, dep_table in tables:
            if not isinstance(dep_table, dict):
                continue
            for dep_key, dep_spec in dep_table.items():
                if isinstance(dep_spec, dict):
                    if dep_spec.get("workspace") is True:
                        continue
                    # Allow internal workspace path dependencies that do not specify a registry/git source.
                    if (
                        isinstance(dep_spec.get("path"), str)
                        and "version" not in dep_spec
                        and "git" not in dep_spec
                    ):
                        continue
                    pkg_alias = dep_spec.get("package")
                    dep_label = (
                        f"{dep_key} (package={pkg_alias})"
                        if isinstance(pkg_alias, str) and pkg_alias != dep_key
                        else dep_key
                    )
                else:
                    dep_label = dep_key

                errors.append(
                    f"Workspace dependency inheritance drift in `{member}/Cargo.toml` "
                    f"[{section_name}]: external crate `{dep_label}` must inherit from "
                    "`[workspace.dependencies]` via `workspace = true`"
                )

    return errors


def _parse_adr_0003_active_exceptions(
    adr_path: Path,
) -> tuple[set[tuple[str, str]], set[tuple[str, str]], list[str]]:
    """Parse active license exceptions and ban wrappers from ADR 0003's registry table."""
    if not adr_path.is_file():
        return set(), set(), [f"Required ADR 0003 exception registry not found at {adr_path}"]

    active_license_pairs: set[tuple[str, str]] = set()
    active_ban_wrapper_pairs: set[tuple[str, str]] = set()

    for raw_line in adr_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped.startswith("|") or not stripped.endswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) < 6:
            continue

        exc_id_cell, crates_cell, scope_cell, _gate_cell, _exit_cell, status_cell = cells[:6]
        if not re.match(r"^`EXC-\d+`$", exc_id_cell):
            continue
        if not status_cell.lower().startswith("active"):
            continue

        crates = ADR_0003_BACKTICK_TOKEN_RE.findall(crates_cell)
        if not crates:
            continue

        wrapper_match = ADR_0003_BAN_WRAPPER_SCOPE_RE.search(scope_cell)
        if wrapper_match:
            banned_crate = wrapper_match.group(1)
            for wrapper_crate in crates:
                active_ban_wrapper_pairs.add((banned_crate, wrapper_crate))
            continue

        license_match = ADR_0003_LICENSE_SCOPE_RE.search(scope_cell)
        if license_match:
            spdx_license = license_match.group(1)
            for crate_name in crates:
                active_license_pairs.add((spdx_license, crate_name))

    return active_license_pairs, active_ban_wrapper_pairs, []


def validate_repo_state(
    repo_root: Path,
    manifest_path: Path,
    *,
    max_commit_lag: int = DEFAULT_MAX_COMMIT_LAG,
    require_git_history: bool = False,
    check_milestone_lag: bool = True,
) -> list[str]:
    """Validate repo-state.json against Cargo.toml, docs, disk files, git freshness, and deny.toml."""
    errors: list[str] = []

    if not manifest_path.is_file():
        return [f"Repository state manifest not found at {manifest_path}"]

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"Invalid JSON in {manifest_path}: {exc}"]

    if not isinstance(manifest, dict):
        return [f"{manifest_path} must contain a top-level JSON object"]

    # 1. Schema version and milestone_phase freshness
    if manifest.get("schema_version") != 1:
        errors.append(
            f"Expected schema_version == 1 in {manifest_path.name}, "
            f"found {manifest.get('schema_version')!r}"
        )

    milestone_phase = manifest.get("milestone_phase")
    if not isinstance(milestone_phase, str) or not milestone_phase.strip():
        errors.append("manifest.milestone_phase must be a non-empty string")
    elif check_milestone_lag:
        errors.extend(
            _check_milestone_freshness(
                repo_root,
                milestone_phase,
                max_commit_lag=max_commit_lag,
                require_git_history=require_git_history,
            )
        )
    elif not MILESTONE_PR_COMMIT_RE.search(milestone_phase):
        errors.append(
            "Milestone metadata drift: manifest.milestone_phase must include a "
            "milestone PR number and commit SHA (e.g. 'PR #98 (46e585f6)')"
        )

    # 2. Workspace crates vs Cargo.toml, README.md, and AGENTS.md
    cargo_toml_path = repo_root / "Cargo.toml"
    actual_crates: list[str] = []
    if not cargo_toml_path.is_file():
        errors.append(f"Root Cargo.toml not found at {cargo_toml_path}")
    else:
        try:
            actual_crates = parse_workspace_crates(cargo_toml_path)
        except Exception as exc:
            errors.append(f"Failed to parse {cargo_toml_path}: {exc}")
            actual_crates = []

        manifest_crates = manifest.get("workspace_crates")
        if not isinstance(manifest_crates, list) or not all(
            isinstance(c, str) for c in manifest_crates
        ):
            errors.append("manifest.workspace_crates must be a list of strings")
        elif sorted(manifest_crates) != sorted(actual_crates):
            missing = sorted(set(actual_crates) - set(manifest_crates))
            extra = sorted(set(manifest_crates) - set(actual_crates))
            errors.append(
                "manifest.workspace_crates drifted from Cargo.toml: "
                f"missing={missing}, extra={extra}"
            )
        elif manifest_crates != actual_crates:
            errors.append(
                "manifest.workspace_crates order drifted from Cargo.toml: "
                f"manifest={manifest_crates}, Cargo.toml={actual_crates}"
            )

        if actual_crates:
            errors.extend(_check_doc_crate_counts(repo_root, actual_crates))
            errors.extend(_check_human_centric_governance(repo_root))
            errors.extend(_check_ci_manifest_parity(repo_root))
            errors.extend(_check_workspace_dependency_inheritance(repo_root))

    # 3. Governance files exist on disk
    gov_files = manifest.get("governance_files")
    if not isinstance(gov_files, list) or not all(
        isinstance(f, str) and f.strip() for f in gov_files
    ):
        errors.append("manifest.governance_files must be a non-empty list of file paths")
    else:
        for rel_path in gov_files:
            resolved = (repo_root / rel_path).resolve()
            try:
                resolved.relative_to(repo_root.resolve())
            except ValueError:
                errors.append(
                    f"governance_files entry `{rel_path}` escapes repository root"
                )
                continue
            if not resolved.is_file():
                errors.append(
                    f"Missing governance file declared in {manifest_path.name}: `{rel_path}`"
                )

    # 4. Pure-Rust policy vs deny.toml
    policy = manifest.get("pure_rust_policy")
    if not isinstance(policy, dict):
        errors.append("manifest.pure_rust_policy must be an object")
        return errors

    required_bool_keys = (
        "zero_sys_crates_default",
        "global_mpl2_allowed",
        "external_cpp_engine_fallback_allowed",
    )
    for key in required_bool_keys:
        if not isinstance(policy.get(key), bool):
            errors.append(f"manifest.pure_rust_policy.{key} must be a boolean")

    scoped_mpl2 = policy.get("scoped_mpl2_crates")
    if not isinstance(scoped_mpl2, list) or not all(
        isinstance(c, str) for c in scoped_mpl2
    ):
        errors.append("manifest.pure_rust_policy.scoped_mpl2_crates must be a list of strings")
        scoped_mpl2 = []

    raw_scoped_license_exceptions = policy.get("scoped_license_exceptions")
    manifest_license_exceptions: dict[str, list[str]] | None = None
    if not isinstance(raw_scoped_license_exceptions, dict) or not all(
        isinstance(lic, str)
        and lic.strip()
        and isinstance(crates, list)
        and all(isinstance(c, str) and c.strip() for c in crates)
        for lic, crates in raw_scoped_license_exceptions.items()
    ):
        errors.append(
            "manifest.pure_rust_policy.scoped_license_exceptions must be an object "
            "mapping SPDX license IDs to lists of crate names"
        )
    else:
        manifest_license_exceptions = {
            lic: sorted(set(crates))
            for lic, crates in raw_scoped_license_exceptions.items()
        }

    raw_allowed_ban_wrappers = policy.get("allowed_ban_wrappers")
    manifest_ban_wrappers: dict[str, list[str]] | None = None
    if not isinstance(raw_allowed_ban_wrappers, dict) or not all(
        isinstance(crate, str)
        and crate.strip()
        and isinstance(wrappers, list)
        and all(isinstance(w, str) and w.strip() for w in wrappers)
        for crate, wrappers in raw_allowed_ban_wrappers.items()
    ):
        errors.append(
            "manifest.pure_rust_policy.allowed_ban_wrappers must be an object "
            "mapping banned crate names to lists of allowed wrapper crate names"
        )
    else:
        manifest_ban_wrappers = {
            crate: sorted(set(wrappers))
            for crate, wrappers in raw_allowed_ban_wrappers.items()
            if wrappers
        }

    deny_toml_path = repo_root / "deny.toml"
    if not deny_toml_path.is_file():
        errors.append(f"deny.toml not found at {deny_toml_path}")
    else:
        try:
            deny_data = tomllib.loads(deny_toml_path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"Failed to parse {deny_toml_path}: {exc}")
            return errors

        licenses_cfg = deny_data.get("licenses", {})
        allowed_licenses = licenses_cfg.get("allow", [])
        if policy.get("global_mpl2_allowed") is False and "MPL-2.0" in allowed_licenses:
            errors.append(
                "Policy drift: repo-state.json sets global_mpl2_allowed=false, "
                "but deny.toml [licenses].allow contains MPL-2.0"
            )

        deny_license_map: dict[str, set[str]] = {}
        for entry in licenses_cfg.get("exceptions", []):
            if not isinstance(entry, dict) or not isinstance(entry.get("crate"), str):
                continue
            crate_name = entry["crate"]
            for lic in entry.get("allow", []):
                if isinstance(lic, str) and lic.strip():
                    deny_license_map.setdefault(lic, set()).add(crate_name)
        deny_license_exceptions = {
            lic: sorted(crates) for lic, crates in sorted(deny_license_map.items())
        }

        deny_mpl2_crates = deny_license_exceptions.get("MPL-2.0", [])
        if sorted(scoped_mpl2) != deny_mpl2_crates:
            errors.append(
                "Policy drift: manifest.pure_rust_policy.scoped_mpl2_crates "
                f"{sorted(scoped_mpl2)} does not match deny.toml [licenses].exceptions "
                f"MPL-2.0 crates {deny_mpl2_crates}"
            )

        if manifest_license_exceptions is not None and manifest_license_exceptions != deny_license_exceptions:
            errors.append(
                "Policy drift: manifest.pure_rust_policy.scoped_license_exceptions "
                f"{manifest_license_exceptions} does not match deny.toml [licenses].exceptions "
                f"{deny_license_exceptions}"
            )

        deny_ban_wrapper_map: dict[str, set[str]] = {}
        for entry in deny_data.get("bans", {}).get("deny", []):
            if not isinstance(entry, dict) or not isinstance(entry.get("crate"), str):
                continue
            wrappers = entry.get("wrappers")
            if isinstance(wrappers, list) and wrappers:
                crate_name = entry["crate"]
                for wrapper in wrappers:
                    if isinstance(wrapper, str) and wrapper.strip():
                        deny_ban_wrapper_map.setdefault(crate_name, set()).add(wrapper)
        deny_ban_wrappers = {
            crate: sorted(wrappers)
            for crate, wrappers in sorted(deny_ban_wrapper_map.items())
        }

        if manifest_ban_wrappers is not None and manifest_ban_wrappers != deny_ban_wrappers:
            errors.append(
                "Policy drift: manifest.pure_rust_policy.allowed_ban_wrappers "
                f"{manifest_ban_wrappers} does not match deny.toml [bans].deny wrappers "
                f"{deny_ban_wrappers}"
            )

        adr_license_pairs, adr_wrapper_pairs, adr_errors = _parse_adr_0003_active_exceptions(
            repo_root / ADR_0003_REL_PATH
        )
        errors.extend(adr_errors)
        if not adr_errors:
            deny_license_pairs = {
                (lic, crate)
                for lic, crates in deny_license_exceptions.items()
                for crate in crates
            }
            unregistered_license_pairs = sorted(deny_license_pairs - adr_license_pairs)
            if unregistered_license_pairs:
                formatted = [f"{crate} ({lic})" for lic, crate in unregistered_license_pairs]
                errors.append(
                    f"ADR 0003 drift: deny.toml [licenses].exceptions entry(s) {formatted} "
                    f"lack a matching active row in {ADR_0003_REL_PATH}"
                )

            deny_wrapper_pairs = {
                (banned, wrapper)
                for banned, wrappers in deny_ban_wrappers.items()
                for wrapper in wrappers
            }
            unregistered_wrapper_pairs = sorted(deny_wrapper_pairs - adr_wrapper_pairs)
            if unregistered_wrapper_pairs:
                formatted = [
                    f"{wrapper} (wrapper on {banned})"
                    for banned, wrapper in unregistered_wrapper_pairs
                ]
                errors.append(
                    f"ADR 0003 drift: deny.toml [bans].deny wrapper(s) {formatted} "
                    f"lack a matching active row in {ADR_0003_REL_PATH}"
                )

        if policy.get("zero_sys_crates_default") is True:
            denied_crates = {
                entry["crate"]
                for entry in deny_data.get("bans", {}).get("deny", [])
                if isinstance(entry, dict) and isinstance(entry.get("crate"), str)
            }
            missing_bans = [c for c in REQUIRED_BANNED_CRATES if c not in denied_crates]
            if missing_bans:
                errors.append(
                    "Policy drift: deny.toml [bans].deny is missing required C/C++ FFI bans: "
                    f"{missing_bans}"
                )

    return errors


def _iter_spec_lines(spec_path: Path) -> Iterable[tuple[int, str]]:
    """Yield (line_number, text) pairs from a Markdown, JSON, or text file."""
    raw = spec_path.read_text(encoding="utf-8")
    if spec_path.suffix.lower() == ".json":
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            for idx, line in enumerate(raw.splitlines(), start=1):
                yield idx, line
            return

        def walk(node: object) -> Iterable[str]:
            if isinstance(node, str):
                yield from node.splitlines()
            elif isinstance(node, list):
                for item in node:
                    yield from walk(item)
            elif isinstance(node, dict):
                for value in node.values():
                    yield from walk(value)

        for idx, line in enumerate(walk(parsed), start=1):
            yield idx, line
    else:
        for idx, line in enumerate(raw.splitlines(), start=1):
            yield idx, line


def scan_spec_file(spec_path: Path) -> list[str]:
    """Scan a single spec/assessment file for stale claims and policy contradictions."""
    findings: list[str] = []
    if not spec_path.exists():
        return [f"Spec path not found: {spec_path}"]

    files_to_scan: list[Path]
    if spec_path.is_dir():
        files_to_scan = sorted(
            p
            for p in spec_path.rglob("*")
            if p.is_file() and p.suffix.lower() in {".md", ".json", ".txt"}
        )
    else:
        files_to_scan = [spec_path]

    for file_path in files_to_scan:
        for line_no, line in _iter_spec_lines(file_path):
            stripped = line.strip()
            if not stripped:
                continue
            for rule in SPEC_RULES:
                if not rule.pattern.search(stripped):
                    continue
                if rule.respect_negation and NEGATION_CONTEXT_RE.search(stripped):
                    continue
                findings.append(
                    f"{file_path}:{line_no} [{rule.category}/{rule.rule_id}] "
                    f"{rule.description}: {stripped}"
                )
    return findings


def _setup_temp_repo_copy(repo_root: Path, dest: Path) -> None:
    """Create a lightweight copy of governance files in a temporary directory for self-tests."""
    dest.mkdir(parents=True, exist_ok=True)
    for rel in (
        "Cargo.toml",
        "deny.toml",
        "README.md",
        "AGENTS.md",
        "CONTRIBUTING.md",
        "repo-state.json",
        ".github/PULL_REQUEST_TEMPLATE.md",
        ".github/workflows/ci.yml",
    ):
        src = repo_root / rel
        if src.is_file():
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)

    manifest = json.loads((repo_root / "repo-state.json").read_text(encoding="utf-8"))
    for rel in manifest.get("governance_files", []):
        src = repo_root / rel
        target = dest / rel
        if src.is_file() and not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)

    cargo_data = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    for member in cargo_data.get("workspace", {}).get("members", []):
        member_toml = repo_root / member / "Cargo.toml"
        if member_toml.is_file():
            target = dest / member / "Cargo.toml"
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(member_toml, target)


def run_self_test(
    repo_root: Path,
    manifest_path: Path,
    *,
    require_git_history: bool = False,
) -> int:
    """Run built-in self-tests for live validation, bans, drift, CI parity, and spec scanning."""
    failures: list[str] = []

    # 1. Live repo-state.json & CI manifest parity validation must pass
    live_errors = validate_repo_state(
        repo_root,
        manifest_path,
        require_git_history=require_git_history,
        check_milestone_lag=require_git_history,
    )
    if live_errors:
        failures.append(f"Live repo-state.json validation failed: {live_errors}")

    with tempfile.TemporaryDirectory(prefix="audit_repo_state_test_") as tmp_dir:
        tmp = Path(tmp_dir)

        # 2. Drift detection on a mutated manifest (crates, governance files, MPL-2.0, stale milestone)
        bad_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        bad_manifest["workspace_crates"] = bad_manifest["workspace_crates"][:-1]
        bad_manifest["governance_files"].append("docs/does-not-exist.md")
        bad_manifest["pure_rust_policy"]["scoped_mpl2_crates"] = ["adblock"]
        bad_manifest["milestone_phase"] = "Stale milestone PR #79 (823f5aa7)"
        bad_manifest_path = tmp / "bad-repo-state.json"
        bad_manifest_path.write_text(json.dumps(bad_manifest), encoding="utf-8")

        drift_errors = validate_repo_state(
            repo_root,
            bad_manifest_path,
            require_git_history=True,
        )
        if len(drift_errors) < 4:
            failures.append(
                f"Expected >= 4 drift diagnostics on mutated manifest (including stale milestone), "
                f"got {drift_errors}"
            )
        if not any("Milestone metadata drift" in err for err in drift_errors):
            failures.append(
                f"Expected milestone freshness drift error for PR #79 (823f5aa7), got {drift_errors}"
            )

        # 3. wasmtime / wasmtime-wasi ban enforcement check
        ban_repo = tmp / "ban_test_repo"
        _setup_temp_repo_copy(repo_root, ban_repo)
        deny_text = (ban_repo / "deny.toml").read_text(encoding="utf-8")
        mutated_deny = "\n".join(
            line for line in deny_text.splitlines() if "wasmtime" not in line
        ) + "\n"
        (ban_repo / "deny.toml").write_text(mutated_deny, encoding="utf-8")
        ban_errors = validate_repo_state(ban_repo, ban_repo / "repo-state.json")
        if not any(
            "wasmtime" in err and "wasmtime-wasi" in err for err in ban_errors
        ):
            failures.append(
                "Removing wasmtime/wasmtime-wasi from deny.toml did not trigger expected ban error: "
                f"{ban_errors}"
            )

        # 4. Stale doc crate-count drift check (README.md / AGENTS.md)
        doc_repo = tmp / "doc_count_repo"
        _setup_temp_repo_copy(repo_root, doc_repo)
        agents_text = (doc_repo / "AGENTS.md").read_text(encoding="utf-8")
        (doc_repo / "AGENTS.md").write_text(
            agents_text.replace("9-crate", "8-crate", 1), encoding="utf-8"
        )
        doc_errors = validate_repo_state(doc_repo, doc_repo / "repo-state.json")
        if not any("Crate count drift in AGENTS.md" in err for err in doc_errors):
            failures.append(
                f"Expected stale crate count error for mutated AGENTS.md, got {doc_errors}"
            )

        # 4b. ADR 0001 crate-count & workspace member-presence drift check
        adr_repo = tmp / "adr_0001_drift_repo"
        _setup_temp_repo_copy(repo_root, adr_repo)
        adr_path = adr_repo / ADR_0001_REL_PATH
        adr_text = adr_path.read_text(encoding="utf-8")
        mutated_adr = adr_text.replace("9-crate", "8-crate", 1).replace(
            "`crates/browser-app-ffi`", "`crates/removed-ffi`"
        )
        adr_path.write_text(mutated_adr, encoding="utf-8")
        adr_errors = validate_repo_state(
            adr_repo, adr_repo / "repo-state.json", check_milestone_lag=False
        )
        if not any(f"Crate count drift in {ADR_0001_REL_PATH}" in err for err in adr_errors):
            failures.append(
                f"Expected stale crate count error for mutated {ADR_0001_REL_PATH}, got {adr_errors}"
            )
        if not any(
            f"Workspace crate member drift in {ADR_0001_REL_PATH}" in err
            and "crates/browser-app-ffi" in err
            for err in adr_errors
        ):
            failures.append(
                f"Expected missing crates/browser-app-ffi error for mutated {ADR_0001_REL_PATH}, got {adr_errors}"
            )

        # 4c. CONTRIBUTING.md stale crate-count drift check
        contrib_repo = tmp / "contrib_drift_repo"
        _setup_temp_repo_copy(repo_root, contrib_repo)
        contrib_path = contrib_repo / "CONTRIBUTING.md"
        contrib_text = contrib_path.read_text(encoding="utf-8")
        contrib_path.write_text(
            contrib_text.replace("9-crate", "8-crate", 1), encoding="utf-8"
        )
        contrib_errors = validate_repo_state(
            contrib_repo, contrib_repo / "repo-state.json", check_milestone_lag=False
        )
        if not any("Crate count drift in CONTRIBUTING.md" in err for err in contrib_errors):
            failures.append(
                f"Expected stale crate count error for mutated CONTRIBUTING.md, got {contrib_errors}"
            )

        # 4d. Human-centric governance drift check on PR template
        pr_tpl_repo = tmp / "pr_tpl_drift_repo"
        _setup_temp_repo_copy(repo_root, pr_tpl_repo)
        pr_tpl_path = pr_tpl_repo / ".github" / "PULL_REQUEST_TEMPLATE.md"
        pr_tpl_path.write_text(
            "## Summary\n\n## Checklist\n\n- [ ] Technical check only\n",
            encoding="utf-8",
        )
        pr_tpl_errors = validate_repo_state(
            pr_tpl_repo, pr_tpl_repo / "repo-state.json", check_milestone_lag=False
        )
        if not any(
            "Human-centric governance drift in .github/PULL_REQUEST_TEMPLATE.md" in err
            for err in pr_tpl_errors
        ):
            failures.append(
                f"Expected human-centric governance error for mutated PR template, got {pr_tpl_errors}"
            )

        # 5. Stale pre-scaffold claim detection (Markdown)
        stale_md = tmp / "stale-spec.md"
        stale_md.write_text(
            "# Stale Proposal\n"
            "Currently the repository contains only LICENSE and lacks Cargo.toml.\n"
            "There is no crates/ directory yet.\n",
            encoding="utf-8",
        )
        stale_findings = scan_spec_file(stale_md)
        stale_rules_hit = {
            f.split("[", 1)[1].split("]", 1)[0] for f in stale_findings if "[" in f
        }
        expected_stale = {
            "stale-pre-scaffold/stale-license-only",
            "stale-pre-scaffold/stale-missing-cargo-toml",
            "stale-pre-scaffold/stale-missing-crates-dir",
        }
        if not expected_stale.issubset(stale_rules_hit):
            failures.append(
                f"Stale-claim detection missed expected rules: hit={stale_rules_hit}"
            )

        # 6. Policy contradiction detection (JSON, including wasmtime)
        contradiction_json = tmp / "contradiction.json"
        contradiction_json.write_text(
            json.dumps(
                {
                    "title": "Conflicting assessment",
                    "recommendations": [
                        "Add MPL-2.0 to [licenses].allow for global MPL-2.0 approval.",
                        "Adopt an external C++ browser engine fallback via Chromium IPC.",
                        "Use rusqlite as a default dependency for profile migration.",
                        "Adopt wasmtime for Wasm execution.",
                    ],
                }
            ),
            encoding="utf-8",
        )
        policy_findings = scan_spec_file(contradiction_json)
        policy_rules_hit = {
            f.split("[", 1)[1].split("]", 1)[0] for f in policy_findings if "[" in f
        }
        expected_policy = {
            "policy-contradiction/policy-global-mpl2",
            "policy-contradiction/policy-external-cpp-engine",
            "policy-contradiction/policy-uncoordinated-c-ffi",
        }
        if not expected_policy.issubset(policy_rules_hit):
            failures.append(
                f"Policy-contradiction detection missed expected rules: hit={policy_rules_hit}"
            )
        if not any("wasmtime" in finding for finding in policy_findings):
            failures.append(
                f"Expected wasmtime proposal to trigger policy-uncoordinated-c-ffi: {policy_findings}"
            )

        # 7. Compliant spec & governance rejection phrasing must not false-positive
        clean_md = tmp / "compliant-spec.md"
        clean_md.write_text(
            "# Compliant Architecture Spec\n"
            "Targets the 9-crate Pure-Rust workspace in Cargo.toml.\n"
            "Do not add MPL-2.0 to [licenses].allow and reject external C++ browser engine fallback proposals.\n"
            "Prohibit rusqlite in default builds and ban wasmtime for Wasm.\n",
            encoding="utf-8",
        )
        clean_findings = scan_spec_file(clean_md)
        if clean_findings:
            failures.append(
                f"Compliant spec triggered unexpected false positives: {clean_findings}"
            )

        # 8. CI manifest parity drift detection (opt-in feature, minimal-graph pkg, banned crate)
        ci_repo = tmp / "ci_parity_repo"
        _setup_temp_repo_copy(repo_root, ci_repo)
        ci_file = ci_repo / ".github" / "workflows" / "ci.yml"
        original_ci = ci_file.read_text(encoding="utf-8")

        # 8a. Missing opt-in feature in single-feature-matrix
        ci_missing_feat = original_ci.replace(
            "          - crate: web-engine\n            feature: net\n", "", 1
        )
        ci_file.write_text(ci_missing_feat, encoding="utf-8")
        feat_errors = validate_repo_state(
            ci_repo, ci_repo / "repo-state.json", check_milestone_lag=False
        )
        if not any("single-feature-matrix" in err and "web-engine/net" in err for err in feat_errors):
            failures.append(
                f"Removing web-engine/net from ci.yml did not trigger expected CI parity error: {feat_errors}"
            )

        # 8b. Missing crate with optional third-party deps in minimal-dependency-graph loop
        ci_missing_pkg = re.sub(
            r"(for pkg in [^\n]*?)\bbrowser-ui\s+", r"\1", original_ci, count=1
        )
        ci_file.write_text(ci_missing_pkg, encoding="utf-8")
        pkg_errors = validate_repo_state(
            ci_repo, ci_repo / "repo-state.json", check_milestone_lag=False
        )
        if not any("minimal-dependency-graph" in err and "browser-ui" in err for err in pkg_errors):
            failures.append(
                f"Removing browser-ui from minimal-dependency-graph loop did not trigger CI parity error: {pkg_errors}"
            )

        # 8c. Missing optional third-party crate in minimal-dependency-graph banned regex
        ci_missing_banned = original_ci.replace("|rustls|", "|", 1)
        ci_file.write_text(ci_missing_banned, encoding="utf-8")
        banned_errors = validate_repo_state(
            ci_repo, ci_repo / "repo-state.json", check_milestone_lag=False
        )
        if not any("`banned` regex" in err and "rustls" in err for err in banned_errors):
            failures.append(
                f"Removing rustls from minimal-dependency-graph banned regex did not trigger CI parity error: {banned_errors}"
            )

        # 9. Workspace dependency inheritance drift detection (inline external crate in member manifest)
        dep_repo = tmp / "dep_inheritance_repo"
        _setup_temp_repo_copy(repo_root, dep_repo)
        migrator_toml = dep_repo / "crates" / "browser-migrator" / "Cargo.toml"
        original_migrator = migrator_toml.read_text(encoding="utf-8")
        mutated_migrator = original_migrator.replace(
            "[dependencies]\n",
            '[dependencies]\ninline-audit-probe = { version = "0.1", default-features = false }\n',
            1,
        )
        migrator_toml.write_text(mutated_migrator, encoding="utf-8")
        dep_errors = validate_repo_state(
            dep_repo, dep_repo / "repo-state.json", check_milestone_lag=False
        )
        if not any(
            "Workspace dependency inheritance drift" in err
            and "crates/browser-migrator/Cargo.toml" in err
            and "inline-audit-probe" in err
            for err in dep_errors
        ):
            failures.append(
                "Injecting inline external dependency into crates/browser-migrator/Cargo.toml "
                f"did not trigger expected workspace dependency inheritance error: {dep_errors}"
            )

        mutated_migrator_target = (
            original_migrator
            + '\n[target.\'cfg(unix)\'.dev-dependencies]\n'
            + 'renamed-probe = { package = "actual-probe", version = "0.2" }\n'
        )
        migrator_toml.write_text(mutated_migrator_target, encoding="utf-8")
        target_dep_errors = validate_repo_state(
            dep_repo, dep_repo / "repo-state.json", check_milestone_lag=False
        )
        if not any(
            "Workspace dependency inheritance drift" in err
            and "renamed-probe (package=actual-probe)" in err
            for err in target_dep_errors
        ):
            failures.append(
                "Injecting target-specific renamed inline dependency did not trigger expected "
                f"workspace dependency inheritance error: {target_dep_errors}"
            )

        # 10. Unregistered license exception, ban wrapper, and ADR 0003 registry drift checks
        exc_repo = tmp / "adr_0003_exception_drift_repo"
        _setup_temp_repo_copy(repo_root, exc_repo)
        exc_deny_path = exc_repo / "deny.toml"
        original_exc_deny = exc_deny_path.read_text(encoding="utf-8")

        # 10a. Unregistered license exception in deny.toml
        mutated_lic_deny = original_exc_deny.replace(
            '{ allow = ["CDLA-Permissive-2.0"], crate = "webpki-roots" },',
            '{ allow = ["CDLA-Permissive-2.0"], crate = "webpki-roots" },\n'
            '    { allow = ["CDLA-Permissive-2.0"], crate = "unregistered-roots-probe" },',
            1,
        )
        exc_deny_path.write_text(mutated_lic_deny, encoding="utf-8")
        unreg_lic_errors = validate_repo_state(
            exc_repo, exc_repo / "repo-state.json", check_milestone_lag=False
        )
        if not any(
            "scoped_license_exceptions" in err and "unregistered-roots-probe" in err
            for err in unreg_lic_errors
        ):
            failures.append(
                "Adding unregistered license exception to deny.toml did not trigger "
                f"scoped_license_exceptions drift error: {unreg_lic_errors}"
            )
        if not any(
            "ADR 0003 drift" in err and "unregistered-roots-probe" in err
            for err in unreg_lic_errors
        ):
            failures.append(
                "Adding unregistered license exception to deny.toml did not trigger "
                f"ADR 0003 drift error: {unreg_lic_errors}"
            )

        # 10b. Unregistered ban wrapper in deny.toml
        mutated_wrap_deny = original_exc_deny.replace(
            'wrappers = ["android-activity"]',
            'wrappers = ["android-activity", "unregistered-wrapper-probe"]',
            1,
        )
        exc_deny_path.write_text(mutated_wrap_deny, encoding="utf-8")
        unreg_wrap_errors = validate_repo_state(
            exc_repo, exc_repo / "repo-state.json", check_milestone_lag=False
        )
        if not any(
            "allowed_ban_wrappers" in err and "unregistered-wrapper-probe" in err
            for err in unreg_wrap_errors
        ):
            failures.append(
                "Adding unregistered ban wrapper to deny.toml did not trigger "
                f"allowed_ban_wrappers drift error: {unreg_wrap_errors}"
            )
        if not any(
            "ADR 0003 drift" in err and "unregistered-wrapper-probe" in err
            for err in unreg_wrap_errors
        ):
            failures.append(
                "Adding unregistered ban wrapper to deny.toml did not trigger "
                f"ADR 0003 drift error: {unreg_wrap_errors}"
            )

        # 10c. Missing active ADR 0003 row for registered deny.toml exception
        exc_deny_path.write_text(original_exc_deny, encoding="utf-8")
        exc_adr_path = exc_repo / ADR_0003_REL_PATH
        original_exc_adr = exc_adr_path.read_text(encoding="utf-8")
        mutated_exc_adr = "\n".join(
            line for line in original_exc_adr.splitlines() if "`EXC-0003`" not in line
        ) + "\n"
        exc_adr_path.write_text(mutated_exc_adr, encoding="utf-8")
        missing_adr_row_errors = validate_repo_state(
            exc_repo, exc_repo / "repo-state.json", check_milestone_lag=False
        )
        if not any(
            "ADR 0003 drift" in err and "webpki-roots" in err
            for err in missing_adr_row_errors
        ):
            failures.append(
                "Removing EXC-0003 from ADR 0003 did not trigger expected ADR 0003 drift error: "
                f"{missing_adr_row_errors}"
            )

    if failures:
        print("Self-test FAILED:", file=sys.stderr)
        for item in failures:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        "Self-test PASSED "
        "(live repo-state.json & CI manifest parity validation, wasmtime/wasmtime-wasi ban enforcement, "
        "deny.toml/ADR 0003 exception & ban-wrapper parity enforcement, "
        "workspace dependency inheritance enforcement, manifest & doc crate-count drift detection, "
        "milestone freshness detection, CI parity drift detection, stale-claim detection, "
        "policy-contradiction detection, and clean-spec verification)."
    )
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    default_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Audit repo-state.json against Cargo.toml/deny.toml and scan specs for drift."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=default_root,
        help="Repository root directory (defaults to parent of scripts/).",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Path to repo-state.json (defaults to <repo-root>/repo-state.json).",
    )
    parser.add_argument(
        "--check-spec",
        action="append",
        default=[],
        metavar="PATH",
        help="Scan a Markdown/JSON spec file or directory for stale claims or policy contradictions (repeatable).",
    )
    parser.add_argument(
        "--max-commit-lag",
        type=int,
        default=DEFAULT_MAX_COMMIT_LAG,
        help=f"Maximum allowed commit lag between repo-state.json milestone commit and HEAD (default: {DEFAULT_MAX_COMMIT_LAG}).",
    )
    parser.add_argument(
        "--require-git-history",
        action="store_true",
        help="Fail if git history is shallow or missing when checking milestone freshness.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in verification tests for manifest validation, bans, drift, and spec scanning.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    manifest_path = (
        args.manifest.resolve() if args.manifest is not None else repo_root / "repo-state.json"
    )

    if args.self_test:
        return run_self_test(
            repo_root,
            manifest_path,
            require_git_history=args.require_git_history,
        )

    errors = validate_repo_state(
        repo_root,
        manifest_path,
        max_commit_lag=args.max_commit_lag,
        require_git_history=args.require_git_history,
    )
    spec_findings: list[str] = []
    for raw_spec in args.check_spec:
        spec_findings.extend(scan_spec_file(Path(raw_spec)))

    all_issues = errors + spec_findings
    if all_issues:
        print("Repository state audit FAILED:", file=sys.stderr)
        for issue in all_issues:
            print(f"  - {issue}", file=sys.stderr)
        return 1

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    print(
        "Repository state audit PASSED "
        f"(schema_version={manifest['schema_version']}, "
        f"crates={len(manifest['workspace_crates'])}, "
        f"governance_files={len(manifest['governance_files'])}, "
        f"specs_checked={len(args.check_spec)})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
