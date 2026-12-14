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
#   6. THIRD_PARTY_LICENSES.md freshness against Cargo.lock / deny.toml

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
# Extract string literal flags like "--headless" parsed in main.rs
parsed_flags = set(re.findall(r'"(--[a-z0-9][a-z0-9-]*)"', main_rs))

# Extract flags passed to `cargo run -p browser-app -- ...` in README.md
documented_flags = set()
for line in readme.splitlines():
    cmd_match = re.search(r"cargo\s+run\s+-p\s+browser-app\s+--\s+(.+)", line)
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
    f"compliance_docs={len(compliance_files)})."
)
PY

# ---------------------------------------------------------------------------
# 6. Verify THIRD_PARTY_LICENSES.md freshness against Cargo.lock / deny.toml
# ---------------------------------------------------------------------------
python3 "$REPO_ROOT/scripts/generate_third_party_licenses.py" --check
