#!/usr/bin/env python3
"""Deterministic third-party license notice generator and verifier.

Uses `cargo metadata --format-version 1 --all-features --locked`, `cargo tree`
across `[graph].targets` from `deny.toml`, and stdlib-only Python 3 (zero new
Cargo dependencies) to generate or verify `THIRD_PARTY_LICENSES.md` at the
repository root.

Usage:
    python3 scripts/generate_third_party_licenses.py          # write THIRD_PARTY_LICENSES.md
    python3 scripts/generate_third_party_licenses.py --check  # exit non-zero if stale or missing
"""

from __future__ import annotations

import argparse
import difflib
import json
import subprocess
import sys
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = REPO_ROOT / "THIRD_PARTY_LICENSES.md"
DENY_TOML_PATH = REPO_ROOT / "deny.toml"


def escape_md_cell(value: str) -> str:
    """Escape pipe characters and normalize whitespace for Markdown table cells."""
    return " ".join(value.split()).replace("|", r"\|")


def load_cargo_metadata(repo_root: Path) -> dict[str, Any]:
    """Run `cargo metadata` and return parsed JSON."""
    cmd = [
        "cargo",
        "metadata",
        "--format-version",
        "1",
        "--all-features",
        "--locked",
    ]
    proc = subprocess.run(
        cmd,
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"`{' '.join(cmd)}` failed with exit code {proc.returncode}:\n{proc.stderr.strip()}"
        )
    return json.loads(proc.stdout)


def load_graph_targets(deny_toml_path: Path) -> list[str]:
    """Extract target triples from `[graph].targets` in `deny.toml`, falling back to `["all"]`."""
    if not deny_toml_path.is_file():
        return ["all"]
    data = tomllib.loads(deny_toml_path.read_text(encoding="utf-8"))
    raw_targets = data.get("graph", {}).get("targets", [])
    targets: list[str] = []
    if isinstance(raw_targets, list):
        for entry in raw_targets:
            if isinstance(entry, str) and entry.strip():
                targets.append(entry.strip())
            elif isinstance(entry, dict):
                triple = entry.get("triple")
                if isinstance(triple, str) and triple.strip():
                    targets.append(triple.strip())
    return targets or ["all"]


def parse_cargo_tree_packages(output: str) -> set[tuple[str, str]]:
    """Parse `cargo tree --prefix none --format "{p}"` stdout into `(name, version)` pairs."""
    packages: set[tuple[str, str]] = set()
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[0].strip()
        raw_version = parts[1].strip()
        if not name or not raw_version.startswith("v"):
            continue
        version = raw_version[1:]
        if version:
            packages.add((name, version))
    return packages


def load_active_package_keys(repo_root: Path, targets: list[str]) -> set[tuple[str, str]]:
    """Run `cargo tree` for each configured target and union active `(name, version)` pairs."""
    active_packages: set[tuple[str, str]] = set()
    for target in targets:
        cmd = [
            "cargo",
            "tree",
            "--workspace",
            "--all-features",
            "--locked",
            "--target",
            target,
            "--prefix",
            "none",
            "--format",
            "{p}",
        ]
        proc = subprocess.run(
            cmd,
            cwd=repo_root,
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"`{' '.join(cmd)}` failed with exit code {proc.returncode}:\n{proc.stderr.strip()}"
            )
        active_packages.update(parse_cargo_tree_packages(proc.stdout))
    return active_packages


def load_mpl_exceptions(deny_toml_path: Path) -> list[str]:
    """Extract crates listed under `[licenses.exceptions]` for `MPL-2.0` in `deny.toml`."""
    if not deny_toml_path.is_file():
        return []
    data = tomllib.loads(deny_toml_path.read_text(encoding="utf-8"))
    exceptions = data.get("licenses", {}).get("exceptions", [])
    mpl_crates: list[str] = []
    for entry in exceptions:
        allowed = entry.get("allow", [])
        crate = entry.get("crate")
        if crate and any("MPL-2.0" in str(lic) for lic in allowed):
            mpl_crates.append(str(crate))
    return sorted(set(mpl_crates))


def extract_third_party_packages(
    metadata: dict[str, Any],
    active_packages: set[tuple[str, str]],
) -> list[dict[str, str]]:
    """Return sorted active third-party package records excluding workspace members."""
    workspace_members = set(metadata.get("workspace_members", []))
    seen: set[tuple[str, str]] = set()
    packages: list[dict[str, str]] = []

    for pkg in metadata.get("packages", []):
        if pkg.get("id") in workspace_members:
            continue
        name = str(pkg.get("name", "")).strip()
        version = str(pkg.get("version", "")).strip()
        key = (name, version)
        if not name or key not in active_packages or key in seen:
            continue
        seen.add(key)

        license_expr = (pkg.get("license") or "").strip()
        if not license_expr:
            license_file = (pkg.get("license_file") or "").strip()
            license_expr = f"See {license_file}" if license_file else "UNKNOWN"

        repository = (pkg.get("repository") or "").strip()
        homepage = (pkg.get("homepage") or "").strip()
        source_url = repository or homepage or f"https://crates.io/crates/{name}/{version}"

        packages.append(
            {
                "name": name,
                "version": version,
                "license": license_expr,
                "source_url": source_url,
            }
        )

    packages.sort(key=lambda item: (item["name"].lower(), item["name"], item["version"]))
    return packages


def render_markdown(packages: list[dict[str, str]], mpl_exceptions: list[str]) -> str:
    """Render deterministic Markdown for `THIRD_PARTY_LICENSES.md`."""
    license_counts = Counter(pkg["license"] for pkg in packages)
    sorted_license_counts = sorted(
        license_counts.items(), key=lambda item: (-item[1], item[0].lower(), item[0])
    )

    present_by_name: dict[str, list[dict[str, str]]] = {}
    for pkg in packages:
        present_by_name.setdefault(pkg["name"], []).append(pkg)

    lines: list[str] = [
        "# Third-Party Licenses",
        "",
        "<!--",
        "  AUTO-GENERATED FILE — DO NOT EDIT MANUALLY.",
        "  Regenerate with: python3 scripts/generate_third_party_licenses.py",
        "  Verify freshness: python3 scripts/generate_third_party_licenses.py --check",
        "-->",
        "",
        "This file lists all active third-party Rust crates resolved across `deny.toml` targets (`[graph].targets`) and all workspace features for **Rust-browser** (`Gui100000/Rust-browser`).",
        "",
        "- **Project License:** MIT ([`LICENSE`](./LICENSE))",
        "- **License & Supply-Chain Policy:** Enforced via [`deny.toml`](./deny.toml) and [`docs/adr/0003-pure-rust-policy-and-exception-registry.md`](./docs/adr/0003-pure-rust-policy-and-exception-registry.md)",
        f"- **Total Third-Party Crates:** `{len(packages)}`",
        "- **Generator Script:** [`scripts/generate_third_party_licenses.py`](./scripts/generate_third_party_licenses.py) (deterministic `cargo metadata --format-version 1 --all-features --locked` filtered to active crates via `cargo tree` across `deny.toml` targets)",
        "",
        "---",
        "",
        "## MPL-2.0 Source-Availability Notices (Isolated Exceptions)",
        "",
        "Global workspace licensing is strictly permissive (`MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, `Unlicense`). Weak copyleft `MPL-2.0` is **never** globally allowed; it is isolated in [`deny.toml`](./deny.toml) `[licenses.exceptions]` to specific optional or planned components:",
        "",
        "| Crate | Status in `Cargo.lock` | Isolation Boundary | Upstream Source Availability (MPL-2.0 §3.2) |",
        "| --- | --- | --- | --- |",
    ]

    symphonia_url = "https://github.com/pdeljanov/Symphonia"
    adblock_fallback_url = "https://github.com/brave/adblock-rust/"

    for exc_crate in mpl_exceptions:
        matches = present_by_name.get(exc_crate, [])
        if matches:
            versions = ", ".join(f"`{m['version']}`" for m in matches)
            src_url = matches[0]["source_url"] or adblock_fallback_url
            isolation = (
                "Optional `web-engine/adblock` Cargo feature (disabled by default)"
                if exc_crate == "adblock"
                else "Isolated per `deny.toml` `[licenses.exceptions]`"
            )
            lines.append(
                f"| `{exc_crate}` | Present ({versions}) | {isolation} | [{src_url}]({src_url}) |"
            )
        else:
            isolation = (
                "Planned Phase 6 audio decoding (`media-describer`, not yet in `Cargo.lock`)"
                if exc_crate.startswith("symphonia")
                else "Reserved in `deny.toml` `[licenses.exceptions]` (not yet in `Cargo.lock`)"
            )
            src_url = symphonia_url if exc_crate.startswith("symphonia") else f"https://crates.io/crates/{exc_crate}"
            lines.append(
                f"| `{exc_crate}` | Planned / Not in `Cargo.lock` | {isolation} | [{src_url}]({src_url}) |"
            )

    lines.extend(
        [
            "",
            "> **MPL-2.0 Compliance Notice:** Any binary distribution compiled with `--features adblock` (or future Phase 6 `symphonia*` crates) must preserve the `MPL-2.0` license notice and provide access to the corresponding Covered Software source code (unmodified upstream crates are available from crates.io and the upstream repositories linked above; any modifications to MPL-2.0 files must be made available under MPL-2.0). Multi-licensed crates that include `MPL-2.0` alongside permissive alternatives (such as `htmlescape`, licensed `Apache-2.0 / MIT / MPL-2.0`) are consumed under their permissive `MIT` or `Apache-2.0` license terms.",
            "",
            "---",
            "",
            "## License Distribution Summary",
            "",
            "| SPDX License Expression | Crate Count |",
            "| --- | ---: |",
        ]
    )

    for lic, count in sorted_license_counts:
        lines.append(f"| `{escape_md_cell(lic)}` | {count} |")

    lines.extend(
        [
            "",
            "---",
            "",
            "## Complete Third-Party Crate Inventory",
            "",
            "| Crate | Version | License | Source / Repository |",
            "| --- | --- | --- | --- |",
        ]
    )

    for pkg in packages:
        name = escape_md_cell(pkg["name"])
        version = escape_md_cell(pkg["version"])
        lic = escape_md_cell(pkg["license"])
        url = pkg["source_url"]
        lines.append(f"| `{name}` | `{version}` | `{lic}` | [{url}]({url}) |")

    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify THIRD_PARTY_LICENSES.md from cargo metadata."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify THIRD_PARTY_LICENSES.md matches generated output without modifying it.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Path to the output Markdown file (default: THIRD_PARTY_LICENSES.md).",
    )
    args = parser.parse_args(argv)

    metadata = load_cargo_metadata(REPO_ROOT)
    targets = load_graph_targets(DENY_TOML_PATH)
    active_packages = load_active_package_keys(REPO_ROOT, targets)
    packages = extract_third_party_packages(metadata, active_packages)
    mpl_exceptions = load_mpl_exceptions(DENY_TOML_PATH)
    rendered = render_markdown(packages, mpl_exceptions)

    output_path: Path = args.output
    if not output_path.is_absolute():
        output_path = (REPO_ROOT / output_path).resolve()

    if args.check:
        if not output_path.is_file():
            print(
                f"ERROR: {output_path} does not exist. "
                "Run `python3 scripts/generate_third_party_licenses.py` to generate it.",
                file=sys.stderr,
            )
            return 1

        existing = output_path.read_text(encoding="utf-8")
        if existing != rendered:
            diff = list(
                difflib.unified_diff(
                    existing.splitlines(),
                    rendered.splitlines(),
                    fromfile=str(output_path.name),
                    tofile=f"{output_path.name} (expected)",
                    lineterm="",
                )
            )
            preview = "\n".join(diff[:40])
            print(
                "ERROR: THIRD_PARTY_LICENSES.md is out of date with Cargo.lock / deny.toml.\n"
                "Run `python3 scripts/generate_third_party_licenses.py` and commit the updated file.\n"
                f"Diff preview:\n{preview}",
                file=sys.stderr,
            )
            return 1

        print(
            f"THIRD_PARTY_LICENSES.md is up to date "
            f"({len(packages)} third-party crates, {len(mpl_exceptions)} MPL-2.0 exception notices)."
        )
        return 0

    output_path.write_text(rendered, encoding="utf-8")
    print(
        f"Wrote {output_path} "
        f"({len(packages)} third-party crates, {len(mpl_exceptions)} MPL-2.0 exception notices)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
