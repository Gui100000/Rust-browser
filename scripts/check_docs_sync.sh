#!/usr/bin/env bash
set -euo pipefail

# Lightweight documentation and compliance sync verification script.
# Uses `cargo metadata --no-deps --format-version 1` and Python 3 (zero new Cargo deps)
# to verify that the repository stays aligned with:
#   1. Internal workspace crate dependencies in Cargo.toml manifests
#   2. Supported CLI flags parsed by crates/browser-app/src/main.rs
#   3. browser-migrator serialization format claims vs. Cargo dependencies
#   4. Required root compliance files (PRIVACY.md, SECURITY.md, ACCESSIBILITY.md, THIRD_PARTY_LICENSES.md)
#   5. PrivacyConfig::default() alignment with crates/web-engine/Cargo.toml default features
#   6. repo-state.json, AGENTS.md, README.md, and ADR 0001 crate-count & milestone freshness alignment
#   7. Workspace crate registry discovery metadata (homepage, documentation, readme, keywords, categories)
#   8. THIRD_PARTY_LICENSES.md freshness against Cargo.lock / deny.toml
#   9. Core doc readability (<= 500-char lines outside code fences/badges) & PR-citation density (<= 2)
#  10. CLI copy hygiene in crates/browser-app/src/main.rs (no raw {:?} stdout banners or stale Phase 1)
#  11. Desktop ChromeRenderAction wiring parity between browser-ui and browser-app

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
README_PATH="${1:-$REPO_ROOT/README.md}"
MAIN_RS_PATH="${2:-$REPO_ROOT/crates/browser-app/src/main.rs}"

if [[ ! -f "$README_PATH" ]]; then
  echo "ERROR: README not found at $README_PATH" >&2
  exit 1
fi

if [[ ! -f "$MAIN_RS_PATH" ]]; then
  echo "ERROR: browser-app main.rs not found at $MAIN_RS_PATH" >&2
  exit 1
fi

METADATA_JSON="$(cd "$REPO_ROOT" && cargo metadata --no-deps --format-version 1)"

python3 - "$README_PATH" "$MAIN_RS_PATH" "$REPO_ROOT" <<'PY' "$METADATA_JSON"
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

readme_path = Path(sys.argv[1])
main_rs_path = Path(sys.argv[2])
repo_root = Path(sys.argv[3])
metadata = json.loads(sys.argv[4])

readme = readme_path.read_text(encoding="utf-8")
main_rs = main_rs_path.read_text(encoding="utf-8")

errors = []

# ---------------------------------------------------------------------------
# 1. Verify internal workspace crate dependencies in README.md table
# ---------------------------------------------------------------------------
workspace_packages = {pkg["name"]: pkg for pkg in metadata["packages"]}
actual_internal_deps = {}
for name, pkg in workspace_packages.items():
    deps = sorted(
        {
            dep["name"]
            for dep in pkg.get("dependencies", [])
            if dep["name"] in workspace_packages
        }
    )
    actual_internal_deps[name] = deps

# Parse rows of the form:
# | `crates/<crate-name>` | `dep1`, `dep2` | ... |
table_row_re = re.compile(
    r"^\|\s*`crates/([a-z0-9_-]+)`\s*\|\s*([^|]+)\|",
    re.MULTILINE,
)
documented_deps = {}
for match in table_row_re.finditer(readme):
    crate_name = match.group(1).strip()
    deps_cell = match.group(2).strip()
    if deps_cell.lower() in {"`none`", "none", "-", "—"}:
        documented_deps[crate_name] = []
    else:
        documented_deps[crate_name] = sorted(re.findall(r"`([a-z0-9_-]+)`", deps_cell))

for crate_name, expected in sorted(actual_internal_deps.items()):
    if crate_name not in documented_deps:
        errors.append(
            f"Crate `{crate_name}` is in workspace metadata but missing from README.md crate table."
        )
        continue
    if documented_deps[crate_name] != expected:
        errors.append(
            f"Dependency mismatch for `{crate_name}`: "
            f"README.md lists {documented_deps[crate_name]}, "
            f"but Cargo.toml metadata has {expected}."
        )

for crate_name in sorted(documented_deps):
    if crate_name not in actual_internal_deps:
        errors.append(
            f"README.md documents crate `{crate_name}` which is not a workspace member."
        )

# ---------------------------------------------------------------------------
# 2. Verify browser-app CLI flags in README.md match crates/browser-app/src/main.rs
# ---------------------------------------------------------------------------
# Extract string literal flags like "--headless" parsed in production main.rs (excluding #[cfg(test)])
main_rs_prod = main_rs.split("#[cfg(test)]", 1)[0]
parsed_flags = set(re.findall(r'"(--[a-z0-9][a-z0-9-]*)"', main_rs_prod))

# Extract flags passed to `cargo run -p browser-app [--features ...] -- ...` in README.md
documented_flags = set()
for line in readme.splitlines():
    cmd_match = re.search(
        r"cargo\s+run\s+-p\s+browser-app(?:\s+--features\s+\S+)?\s+--\s+(.+)",
        line,
    )
    if cmd_match:
        tail = cmd_match.group(1)
        for flag in re.findall(r"(--[a-z0-9][a-z0-9-]*)", tail):
            documented_flags.add(flag)

unknown_doc_flags = sorted(documented_flags - parsed_flags)
if unknown_doc_flags:
    errors.append(
        f"README.md documents unparsed browser-app CLI flag(s) {unknown_doc_flags}; "
        f"crates/browser-app/src/main.rs only parses {sorted(parsed_flags)}."
    )

undocumented_flags = sorted(parsed_flags - documented_flags)
if undocumented_flags:
    errors.append(
        f"crates/browser-app/src/main.rs parses CLI flag(s) {undocumented_flags} "
        f"that are not documented in README.md `cargo run -p browser-app -- ...` examples."
    )

# ---------------------------------------------------------------------------
# 3. Verify browser-migrator format claims match Cargo dependencies
# ---------------------------------------------------------------------------
migrator_pkg = workspace_packages.get("browser-migrator")
if migrator_pkg is None:
    errors.append("Workspace package `browser-migrator` not found in cargo metadata.")
else:
    migrator_dep_names = {dep["name"] for dep in migrator_pkg.get("dependencies", [])}
    has_toml_dep = "toml" in migrator_dep_names
    migrator_row_match = re.search(
        r"^\|\s*`crates/browser-migrator`\s*\|.*$",
        readme,
        re.MULTILINE,
    )
    if not migrator_row_match:
        errors.append("README.md is missing a `crates/browser-migrator` row in the crate table.")
    else:
        migrator_row = migrator_row_match.group(0)
        if not has_toml_dep:
            if re.search(r"JSON\s*/\s*TOML", migrator_row, re.IGNORECASE):
                errors.append(
                    "README.md claims `JSON/TOML` bundles for `browser-migrator`, "
                    "but `crates/browser-migrator/Cargo.toml` has no `toml` dependency."
                )
            if "JsonPortableMigrator" not in migrator_row:
                errors.append(
                    "README.md `browser-migrator` row should reference `JsonPortableMigrator` "
                    "for its implemented JSON portable bundle support."
                )

# ---------------------------------------------------------------------------
# 4. Verify required root compliance files exist and are linked in README.md
# ---------------------------------------------------------------------------
compliance_files = [
    "PRIVACY.md",
    "SECURITY.md",
    "ACCESSIBILITY.md",
    "THIRD_PARTY_LICENSES.md",
]
for rel_path in compliance_files:
    full_path = repo_root / rel_path
    if not full_path.is_file():
        errors.append(f"Missing required root compliance document `{rel_path}`.")
    link_re = re.compile(rf"\]\((?:\./)?{re.escape(rel_path)}(?:#[^)]+)?\)")
    if not link_re.search(readme):
        errors.append(
            f"README.md is missing an internal Markdown link to `{rel_path}`."
        )

# ---------------------------------------------------------------------------
# 5. Verify PrivacyConfig::default() aligns with implemented default features
# ---------------------------------------------------------------------------
config_rs_path = repo_root / "crates/browser-core/src/config.rs"
web_engine_toml_path = repo_root / "crates/web-engine/Cargo.toml"

if not config_rs_path.is_file():
    errors.append("Missing `crates/browser-core/src/config.rs` for PrivacyConfig check.")
elif not web_engine_toml_path.is_file():
    errors.append("Missing `crates/web-engine/Cargo.toml` for default feature check.")
else:
    web_engine_manifest = tomllib.loads(web_engine_toml_path.read_text(encoding="utf-8"))
    default_features = set(web_engine_manifest.get("features", {}).get("default", []))
    adblock_in_default = "adblock" in default_features

    config_rs = config_rs_path.read_text(encoding="utf-8")
    privacy_default_match = re.search(
        r"impl\s+Default\s+for\s+PrivacyConfig\s*\{(?P<body>.*?)\n\}",
        config_rs,
        re.DOTALL,
    )
    if not privacy_default_match:
        errors.append(
            "Could not locate `impl Default for PrivacyConfig` in `crates/browser-core/src/config.rs`."
        )
    else:
        body = privacy_default_match.group("body")

        def extract_bool_field(field_name: str) -> bool | None:
            m = re.search(rf"\b{re.escape(field_name)}\s*:\s*(true|false)\b", body)
            if not m:
                return None
            return m.group(1) == "true"

        adblock_default = extract_bool_field("adblock_enabled")
        taint_default = extract_bool_field("strict_taint_firewall")
        dnt_default = extract_bool_field("send_do_not_track")

        if adblock_default is None:
            errors.append("Could not parse `adblock_enabled` in `PrivacyConfig::default()`.")
        elif adblock_default != adblock_in_default:
            errors.append(
                f"`PrivacyConfig::default().adblock_enabled` is `{adblock_default}`, "
                f"but `adblock` in `crates/web-engine/Cargo.toml` default features is `{adblock_in_default}`."
            )

        if taint_default is not True:
            errors.append(
                f"`PrivacyConfig::default().strict_taint_firewall` must be `true`, got `{taint_default}`."
            )

        if dnt_default is not False:
            errors.append(
                f"`PrivacyConfig::default().send_do_not_track` must be `false` while outbound HTTP transport is not wired, got `{dnt_default}`."
            )

# ---------------------------------------------------------------------------
# 6. Verify repo-state.json, AGENTS.md, README.md, and ADR 0001 crate counts & freshness
# ---------------------------------------------------------------------------
expected_crate_count = len(actual_internal_deps)
expected_crate_names = sorted(actual_internal_deps.keys())

repo_state_path = repo_root / "repo-state.json"
if not repo_state_path.is_file():
    errors.append("Missing `repo-state.json` manifest at repository root.")
else:
    try:
        repo_state = json.loads(repo_state_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"Invalid JSON in `repo-state.json`: {exc}")
        repo_state = {}

    manifest_crates = repo_state.get("workspace_crates", [])
    if not isinstance(manifest_crates, list) or sorted(manifest_crates) != expected_crate_names:
        errors.append(
            f"`repo-state.json` workspace_crates ({len(manifest_crates) if isinstance(manifest_crates, list) else 'invalid'}) "
            f"does not match Cargo workspace ({expected_crate_count} crates: {expected_crate_names})."
        )

    milestone_phase = repo_state.get("milestone_phase", "")
    pr_commit_match = re.search(
        r"PR\s*#(?P<pr>\d+)\s*\((?P<commit>[0-9a-fA-F]{7,64})\b",
        str(milestone_phase),
    )
    if not pr_commit_match:
        errors.append(
            "`repo-state.json` `milestone_phase` must record a milestone PR and commit SHA (e.g. `PR #98 (46e585f6)`)."
        )
    elif (repo_root / ".git").exists():
        commit_sha = pr_commit_match.group("commit")
        pr_num = pr_commit_match.group("pr")
        verify = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--verify", f"{commit_sha}^{{commit}}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if verify.returncode == 0:
            lag_proc = subprocess.run(
                ["git", "-C", str(repo_root), "rev-list", "--count", f"{commit_sha}..HEAD"],
                capture_output=True,
                text=True,
                check=False,
            )
            if lag_proc.returncode == 0:
                lag = int(lag_proc.stdout.strip())
                if lag > 3:
                    errors.append(
                        f"`repo-state.json` milestone PR #{pr_num} ({commit_sha}) lags HEAD by "
                        f"{lag} commits (max allowed: 3)."
                    )

crate_count_patterns = (
    re.compile(r"\b(?P<count>\d+)-crate\b", re.IGNORECASE),
    re.compile(r"\b(?P<count>\d+)\s+workspace\s+crates?\b", re.IGNORECASE),
)
agents_row_re = re.compile(
    r"^\|\s*(?:\[)?`crates/([a-z0-9_-]+)`(?:\]\([^)]+\))?\s*\|",
    re.MULTILINE,
)

adr_0001_rel = "docs/adr/0001-pure-rust-workspace-boundaries.md"

for doc_name, doc_text in (
    ("README.md", readme),
    (
        "AGENTS.md",
        (repo_root / "AGENTS.md").read_text(encoding="utf-8")
        if (repo_root / "AGENTS.md").is_file()
        else None,
    ),
    (
        adr_0001_rel,
        (repo_root / adr_0001_rel).read_text(encoding="utf-8")
        if (repo_root / adr_0001_rel).is_file()
        else None,
    ),
):
    if doc_text is None:
        errors.append(f"Missing `{doc_name}` in repository.")
        continue
    for pat in crate_count_patterns:
        for m in pat.finditer(doc_text):
            if int(m.group("count")) != expected_crate_count:
                errors.append(
                    f"`{doc_name}` references stale crate count `{m.group(0)}` "
                    f"(workspace has {expected_crate_count} crates)."
                )
    if doc_name == "AGENTS.md":
        agents_crates = sorted(set(agents_row_re.findall(doc_text)))
        if agents_crates != expected_crate_names:
            errors.append(
                f"`AGENTS.md` crate table ({len(agents_crates)} crates) does not match "
                f"Cargo workspace ({expected_crate_count} crates): "
                f"missing={sorted(set(expected_crate_names) - set(agents_crates))}, "
                f"extra={sorted(set(agents_crates) - set(expected_crate_names))}."
            )
    elif doc_name == adr_0001_rel:
        missing_adr_crates = [
            f"crates/{crate}"
            for crate in expected_crate_names
            if f"`crates/{crate}`" not in doc_text
        ]
        if missing_adr_crates:
            errors.append(
                f"`{doc_name}` is missing workspace crate path(s): {missing_adr_crates}."
            )

# ---------------------------------------------------------------------------
# 7. Verify workspace crate registry discovery metadata
# ---------------------------------------------------------------------------
keyword_re = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,19}$")
category_re = re.compile(r"^[a-z0-9-]+(?:::[a-z0-9-]+)*$")

for crate_name, pkg in sorted(workspace_packages.items()):
    manifest_path = Path(pkg["manifest_path"])
    crate_dir = manifest_path.parent

    homepage = pkg.get("homepage")
    if not isinstance(homepage, str) or not homepage.strip():
        errors.append(
            f"Crate `{crate_name}` is missing a non-empty `homepage` in `{manifest_path.relative_to(repo_root)}`."
        )

    documentation = pkg.get("documentation")
    if not isinstance(documentation, str) or not documentation.strip():
        errors.append(
            f"Crate `{crate_name}` is missing a non-empty `documentation` in `{manifest_path.relative_to(repo_root)}`."
        )

    readme_rel = pkg.get("readme")
    if not isinstance(readme_rel, str) or not readme_rel.strip():
        errors.append(
            f"Crate `{crate_name}` is missing a non-empty `readme` in `{manifest_path.relative_to(repo_root)}`."
        )
    else:
        readme_file = (crate_dir / readme_rel).resolve()
        if not readme_file.is_file():
            errors.append(
                f"Crate `{crate_name}` sets `readme = \"{readme_rel}\"`, "
                f"but `{crate_dir.relative_to(repo_root) / readme_rel}` does not exist."
            )

    keywords = pkg.get("keywords")
    if not isinstance(keywords, list) or not (1 <= len(keywords) <= 5):
        errors.append(
            f"Crate `{crate_name}` must declare 1 to 5 `keywords`, got {keywords!r}."
        )
    else:
        seen_keywords = set()
        for kw in keywords:
            if not isinstance(kw, str) or not kw.isascii() or not keyword_re.match(kw):
                errors.append(
                    f"Crate `{crate_name}` has invalid ASCII keyword `{kw!r}` "
                    f"(must be 1-20 ASCII characters matching `[A-Za-z0-9][A-Za-z0-9_-]*`)."
                )
            elif kw.lower() in seen_keywords:
                errors.append(
                    f"Crate `{crate_name}` has duplicate keyword `{kw}`."
                )
            else:
                seen_keywords.add(kw.lower())

    categories = pkg.get("categories")
    if not isinstance(categories, list) or not (1 <= len(categories) <= 5):
        errors.append(
            f"Crate `{crate_name}` must declare 1 to 5 `categories`, got {categories!r}."
        )
    else:
        seen_categories = set()
        for cat in categories:
            if not isinstance(cat, str) or not cat.isascii() or not category_re.match(cat):
                errors.append(
                    f"Crate `{crate_name}` has invalid category slug `{cat!r}`."
                )
            elif cat in seen_categories:
                errors.append(
                    f"Crate `{crate_name}` has duplicate category slug `{cat}`."
                )
            else:
                seen_categories.add(cat)

# ---------------------------------------------------------------------------
# 9. Verify core doc readability (<= 500-char lines) & PR-citation density (<= 2)
# ---------------------------------------------------------------------------
MAX_DOC_LINE_CHARS = 500
MAX_CORE_GUIDE_PR_CITATIONS = 2
PR_CITATION_RE = re.compile(r"\bPR\s*#\d+\b", re.IGNORECASE)
BADGE_LINE_RE = re.compile(r"^\[!\[[^\]]*\]\([^)]+\)\]\([^)]+\)$")

readability_targets = [
    ("README.md", readme, True),
    (
        "AGENTS.md",
        (repo_root / "AGENTS.md").read_text(encoding="utf-8")
        if (repo_root / "AGENTS.md").is_file()
        else None,
        True,
    ),
    (
        "docs/roadmap.md",
        (repo_root / "docs/roadmap.md").read_text(encoding="utf-8")
        if (repo_root / "docs/roadmap.md").is_file()
        else None,
        True,
    ),
    (
        "CONTRIBUTING.md",
        (repo_root / "CONTRIBUTING.md").read_text(encoding="utf-8")
        if (repo_root / "CONTRIBUTING.md").is_file()
        else None,
        False,
    ),
]

for doc_name, doc_text, enforce_pr_limit in readability_targets:
    if doc_text is None:
        errors.append(f"Missing `{doc_name}` for readability guardrail check.")
        continue

    in_code_fence = False
    for line_no, line in enumerate(doc_text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_code_fence = not in_code_fence
            continue
        if in_code_fence:
            continue
        if BADGE_LINE_RE.match(stripped):
            continue
        if len(line) > MAX_DOC_LINE_CHARS:
            errors.append(
                f"`{doc_name}:{line_no}` exceeds max line length "
                f"({len(line)} > {MAX_DOC_LINE_CHARS} chars); "
                f"keep core guides concise and move granular PR history to CHANGELOG.md."
            )

    if enforce_pr_limit:
        pr_matches = PR_CITATION_RE.findall(doc_text)
        if len(pr_matches) > MAX_CORE_GUIDE_PR_CITATIONS:
            errors.append(
                f"`{doc_name}` contains {len(pr_matches)} inline `PR #NNN` citations "
                f"(max allowed: {MAX_CORE_GUIDE_PR_CITATIONS}); move granular PR history to CHANGELOG.md."
            )

# ---------------------------------------------------------------------------
# 10. Verify CLI copy hygiene in crates/browser-app/src/main.rs
# ---------------------------------------------------------------------------
def _extract_macro_calls(source: str, macro_name: str) -> list[tuple[int, str]]:
    calls: list[tuple[int, str]] = []
    pattern = re.compile(rf"\b{re.escape(macro_name)}!\s*\(")
    for match in pattern.finditer(source):
        start_idx = match.end()
        depth = 1
        in_str = False
        escaped = False
        idx = start_idx
        while idx < len(source) and depth > 0:
            ch = source[idx]
            if in_str:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            idx += 1
        line_no = source[: match.start()].count("\n") + 1
        calls.append((line_no, source[start_idx : max(start_idx, idx - 1)]))
    return calls

for line_no, body in _extract_macro_calls(main_rs_prod, "println"):
    if re.search(r"\{:#?\?\}", body):
        errors.append(
            f"CLI copy hygiene violation in `crates/browser-app/src/main.rs:{line_no}`: "
            f"`println!` uses raw Debug formatting (`{{:?}}`); format user-facing labels cleanly."
        )
    if re.search(r"\bPhase\s+1\b", body, re.IGNORECASE):
        errors.append(
            f"CLI copy hygiene violation in `crates/browser-app/src/main.rs:{line_no}`: "
            f"`println!` contains stale `Phase 1` banner text."
        )

for line_no, body in _extract_macro_calls(main_rs_prod, "eprintln"):
    if re.search(r"\b(?:host|mode|layout)\s*=\s*\{:#?\?\}", body):
        errors.append(
            f"CLI copy hygiene violation in `crates/browser-app/src/main.rs:{line_no}`: "
            f"`eprintln!` uses raw Debug formatting for host/mode/layout."
        )
    if re.search(r"\bPhase\s+1\b", body, re.IGNORECASE):
        errors.append(
            f"CLI copy hygiene violation in `crates/browser-app/src/main.rs:{line_no}`: "
            f"`eprintln!` contains stale `Phase 1` banner text."
        )

# ---------------------------------------------------------------------------
# 11. Verify ChromeRenderAction wiring parity (browser-ui -> browser-app)
# ---------------------------------------------------------------------------
chrome_rs_path = repo_root / "crates/browser-ui/src/wgpu_host/chrome.rs"
desktop_host_rs_path = repo_root / "crates/browser-app/src/desktop_host.rs"

if not chrome_rs_path.is_file():
    errors.append("Missing `crates/browser-ui/src/wgpu_host/chrome.rs` for ChromeRenderAction parity check.")
else:
    chrome_rs = chrome_rs_path.read_text(encoding="utf-8")
    enum_match = re.search(r"pub\s+enum\s+ChromeRenderAction\s*\{", chrome_rs)
    if not enum_match:
        errors.append("Could not locate `pub enum ChromeRenderAction` in `crates/browser-ui/src/wgpu_host/chrome.rs`.")
    else:
        pos = enum_match.end()
        depth = 1
        while pos < len(chrome_rs) and depth > 0:
            if chrome_rs[pos] == "{":
                depth += 1
            elif chrome_rs[pos] == "}":
                depth -= 1
            pos += 1
        enum_body = chrome_rs[enum_match.end() : pos - 1]

        # Extract top-level enum variant identifiers (depth 0 inside enum body)
        chrome_variants: list[str] = []
        brace_depth = 0
        for raw_line in enum_body.splitlines():
            stripped = raw_line.split("//", 1)[0].strip()
            if brace_depth == 0 and stripped and not stripped.startswith("#"):
                var_match = re.match(r"^([A-Z][A-Za-z0-9_]*)\b", stripped)
                if var_match:
                    chrome_variants.append(var_match.group(1))
            brace_depth += stripped.count("{") - stripped.count("}")

        if not chrome_variants:
            errors.append("No variants parsed from `pub enum ChromeRenderAction`.")
        else:
            handler_sources = [main_rs_prod]
            if desktop_host_rs_path.is_file():
                desktop_host_prod = desktop_host_rs_path.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]
                handler_sources.append(desktop_host_prod)
            combined_handlers = "\n".join(handler_sources)

            missing_variants = [
                variant
                for variant in chrome_variants
                if not re.search(rf"\bChromeRenderAction::{re.escape(variant)}\b", combined_handlers)
            ]
            if missing_variants:
                errors.append(
                    f"Desktop GUI wiring parity violation: `ChromeRenderAction` variant(s) {missing_variants} "
                    f"are not handled in `crates/browser-app/src/desktop_host.rs` or `main.rs`."
                )

if errors:
    print("Documentation sync check FAILED:", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    sys.exit(1)

print(
    f"Documentation sync check PASSED "
    f"({len(actual_internal_deps)} workspace crates, "
    f"CLI flags={sorted(parsed_flags)}, "
    f"browser-migrator toml_dep={has_toml_dep}, "
    f"compliance_docs={len(compliance_files)}, "
    f"registry_metadata=verified, "
    f"readability_and_ux_guards=verified)."
)
PY

# ---------------------------------------------------------------------------
# 8. Verify THIRD_PARTY_LICENSES.md freshness against Cargo.lock / deny.toml
# ---------------------------------------------------------------------------
python3 "$REPO_ROOT/scripts/generate_third_party_licenses.py" --check
