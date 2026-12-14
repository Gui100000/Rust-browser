#!/usr/bin/env python3
"""Unit tests for scripts/generate_third_party_licenses.py."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sys

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_third_party_licenses as gen  # noqa: E402


class TestGenerateThirdPartyLicenses(unittest.TestCase):
    def test_parse_cargo_tree_packages_handles_annotations_and_local_paths(self) -> None:
        sample = "\n".join(
            [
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
        )

        parsed = gen.parse_cargo_tree_packages(sample)

        self.assertEqual(
            parsed,
            {
                ("browser-app", "0.1.0"),
                ("adblock", "0.13.7"),
                ("zeroize_derive", "1.5.0"),
                ("keyring-core", "1.1.0"),
                ("syn", "2.0.119"),
                ("toml", "1.2.3+spec-1.1.0"),
                ("rustls-rustcrypto", "0.1.0-pre.0"),
            },
        )

    def test_load_graph_targets_reads_deny_toml_and_falls_back_to_all(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            # Missing deny.toml falls back to ["all"]
            self.assertEqual(gen.load_graph_targets(tmp / "missing.toml"), ["all"])

            # Missing [graph].targets falls back to ["all"]
            no_targets = tmp / "no_targets.toml"
            no_targets.write_text("[licenses]\nallow = [\"MIT\"]\n", encoding="utf-8")
            self.assertEqual(gen.load_graph_targets(no_targets), ["all"])

            # Empty [graph].targets falls back to ["all"]
            empty_targets = tmp / "empty_targets.toml"
            empty_targets.write_text("[graph]\ntargets = []\n", encoding="utf-8")
            self.assertEqual(gen.load_graph_targets(empty_targets), ["all"])

            # Configured targets (strings and table entries) are preserved in order
            configured = tmp / "deny.toml"
            configured.write_text(
                '[graph]\ntargets = [\n'
                '  "x86_64-unknown-linux-gnu",\n'
                '  { triple = "aarch64-apple-darwin" },\n'
                ']\n',
                encoding="utf-8",
            )
            self.assertEqual(
                gen.load_graph_targets(configured),
                ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
            )

    def test_extract_excludes_unactivated_ring_and_cc_while_retaining_adblock(self) -> None:
        metadata = {
            "workspace_members": [
                "path+file:///app/Rust-browser/crates/web-engine#0.1.0",
            ],
            "packages": [
                {
                    "id": "path+file:///app/Rust-browser/crates/web-engine#0.1.0",
                    "name": "web-engine",
                    "version": "0.1.0",
                    "license": "MIT",
                    "repository": "https://github.com/Gui100000/Rust-browser",
                },
                {
                    "id": "registry+https://github.com/rust-lang/crates.io-index#adblock@0.13.7",
                    "name": "adblock",
                    "version": "0.13.7",
                    "license": "MPL-2.0",
                    "repository": "https://github.com/brave/adblock-rust/",
                },
                {
                    "id": "registry+https://github.com/rust-lang/crates.io-index#ring@0.17.14",
                    "name": "ring",
                    "version": "0.17.14",
                    "license": "Apache-2.0 AND ISC",
                    "repository": "https://github.com/briansmith/ring",
                },
                {
                    "id": "registry+https://github.com/rust-lang/crates.io-index#cc@1.14.0",
                    "name": "cc",
                    "version": "1.14.0",
                    "license": "MIT OR Apache-2.0",
                    "repository": "https://github.com/rust-lang/cc-rs",
                },
                {
                    "id": "registry+https://github.com/rust-lang/crates.io-index#rustls-webpki@0.103.17",
                    "name": "rustls-webpki",
                    "version": "0.103.17",
                    "license": "ISC",
                    "homepage": "https://github.com/rustls/webpki",
                },
            ],
        }

        # Only workspace crate + active deps appear in cargo tree; weak-optional `ring`
        # and unreachable cross-target `cc` are absent.
        active_packages = {
            ("web-engine", "0.1.0"),
            ("adblock", "0.13.7"),
            ("rustls-webpki", "0.103.17"),
        }

        packages = gen.extract_third_party_packages(metadata, active_packages)
        names = [pkg["name"] for pkg in packages]

        self.assertEqual(names, ["adblock", "rustls-webpki"])
        self.assertNotIn("ring", names)
        self.assertNotIn("cc", names)
        self.assertNotIn("web-engine", names)
        self.assertEqual(packages[0]["license"], "MPL-2.0")
        self.assertEqual(packages[0]["source_url"], "https://github.com/brave/adblock-rust/")
        self.assertEqual(packages[1]["source_url"], "https://github.com/rustls/webpki")

    def test_load_active_package_keys_unions_targets_and_raises_on_error(self) -> None:
        target_outputs = {
            "x86_64-unknown-linux-gnu": "web-engine v0.1.0 (/repo/crates/web-engine)\nadblock v0.13.7\n",
            "aarch64-apple-darwin": "adblock v0.13.7 (*)\ncore-foundation v0.10.1\n",
        }

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            target_idx = cmd.index("--target") + 1
            target = cmd[target_idx]
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout=target_outputs[target],
                stderr="",
            )

        with mock.patch.object(subprocess, "run", side_effect=fake_run):
            active = gen.load_active_package_keys(
                Path("/repo"),
                ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
            )

        self.assertEqual(
            active,
            {
                ("web-engine", "0.1.0"),
                ("adblock", "0.13.7"),
                ("core-foundation", "0.10.1"),
            },
        )

        failing = subprocess.CompletedProcess(
            args=["cargo", "tree"],
            returncode=101,
            stdout="",
            stderr="error: failed to parse lock file",
        )
        with mock.patch.object(subprocess, "run", return_value=failing):
            with self.assertRaises(RuntimeError) as ctx:
                gen.load_active_package_keys(Path("/repo"), ["x86_64-unknown-linux-gnu"])

        self.assertIn("failed to parse lock file", str(ctx.exception))

    def test_render_markdown_mentions_active_crates_across_deny_toml_targets(self) -> None:
        packages = [
            {
                "name": "adblock",
                "version": "0.13.7",
                "license": "MPL-2.0",
                "source_url": "https://github.com/brave/adblock-rust/",
            }
        ]
        rendered = gen.render_markdown(packages, ["adblock"])
        self.assertIn("active third-party Rust crates", rendered)
        self.assertIn("`deny.toml` targets", rendered)
        self.assertIn("| `adblock` | `0.13.7` | `MPL-2.0` |", rendered)


if __name__ == "__main__":
    unittest.main()
