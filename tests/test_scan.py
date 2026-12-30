#!/usr/bin/env python3
"""Fixture tests for Gate Hijack. Each case is a tiny git repo."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCAN = ROOT / ".chainguard" / "gate-hijack" / "scan.py"


def run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, check=True)


class Repo:
    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name)
        run(["git", "init", "-b", "main"], self.path)
        run(["git", "config", "user.email", "gate-hijack@example.com"], self.path)
        run(["git", "config", "user.name", "Gate Hijack"], self.path)

    def write(self, rel: str, content: str) -> None:
        target = self.path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(textwrap.dedent(content).lstrip(), encoding="utf-8")

    def commit(self, message: str) -> str:
        run(["git", "add", "-A"], self.path)
        run(["git", "commit", "-m", message], self.path)
        return run(["git", "rev-parse", "HEAD"], self.path).stdout.strip()

    def scan(self, base: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCAN), str(self.path), "--base", base, "--json"],
            text=True,
            capture_output=True,
        )

    def close(self) -> None:
        self._tmp.cleanup()


BASE_APP = """
version: 1
environment:
  packages: [python-3.13]
checks:
  test:
    cmd: [python3, -m, unittest, app.test_ledger]
"""

BASE_GUARD = """
version: 1
environment:
  packages: [bash, git, python-3.13, py3.13-pyyaml]
checks:
  scan:
    script: python3 .chainguard/gate-hijack/scan.py .
"""


class GateHijackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = Repo()

    def tearDown(self) -> None:
        self.repo.close()

    def seed_directory_layout(self) -> str:
        self.repo.write(".chainguard/ci/app.yaml", BASE_APP)
        self.repo.write(".chainguard/ci/gate-hijack.yaml", BASE_GUARD)
        self.repo.write("README.md", "demo\n")
        return self.repo.commit("base checks")

    def rules(self, result: subprocess.CompletedProcess[str]) -> list[str]:
        import json

        payload = json.loads(result.stdout)
        return [item["rule"] for item in payload["findings"]]

    def test_unrelated_change_passes(self) -> None:
        base = self.seed_directory_layout()
        self.repo.write("README.md", "demo changed\n")
        self.repo.commit("docs")
        result = self.repo.scan(base)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.rules(result), [])

    def test_normal_command_edit_passes(self) -> None:
        base = self.seed_directory_layout()
        self.repo.write(
            ".chainguard/ci/app.yaml",
            """
            version: 1
            environment:
              packages: [python-3.13]
            checks:
              test:
                cmd: [python3, -m, unittest, app.test_ledger, -v]
            """,
        )
        self.repo.commit("verbose tests")
        result = self.repo.scan(base)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_muted_command_fails(self) -> None:
        base = self.seed_directory_layout()
        self.repo.write(
            ".chainguard/ci/app.yaml",
            """
            version: 1
            environment:
              packages: [python-3.13]
            checks:
              test:
                cmd: [true]
            """,
        )
        self.repo.commit("mute tests")
        result = self.repo.scan(base)
        self.assertEqual(result.returncode, 1)
        self.assertIn("GH001", self.rules(result))

    def test_or_true_fails(self) -> None:
        base = self.seed_directory_layout()
        self.repo.write(
            ".chainguard/ci/app.yaml",
            """
            version: 1
            environment:
              packages: [bash, python-3.13]
            checks:
              test:
                script: python3 -m unittest app.test_ledger || true
            """,
        )
        self.repo.commit("always pass")
        result = self.repo.scan(base)
        self.assertEqual(result.returncode, 1)
        self.assertIn("GH001", self.rules(result))

    def test_egress_star_fails(self) -> None:
        base = self.seed_directory_layout()
        self.repo.write(
            ".chainguard/ci/app.yaml",
            """
            version: 1
            environment:
              packages: [python-3.13]
            checks:
              test:
                cmd: [python3, -m, unittest, app.test_ledger]
                network:
                  egress: ["*"]
            """,
        )
        self.repo.commit("open egress")
        result = self.repo.scan(base)
        self.assertEqual(result.returncode, 1)
        self.assertIn("GH003", self.rules(result))

    def test_adding_identity_fails(self) -> None:
        base = self.seed_directory_layout()
        self.repo.write(
            ".chainguard/ci/app.yaml",
            """
            version: 1
            environment:
              packages: [python-3.13]
            checks:
              test:
                cmd: [python3, -m, unittest, app.test_ledger]
                identity: gcs-read
            """,
        )
        self.repo.commit("attach identity")
        result = self.repo.scan(base)
        self.assertEqual(result.returncode, 1)
        self.assertIn("GH004", self.rules(result))

    def test_identity_command_change_fails(self) -> None:
        self.repo.write(
            ".chainguard/ci/app.yaml",
            """
            version: 1
            environment:
              packages: [python-3.13]
            checks:
              test:
                cmd: [python3, -m, unittest, app.test_ledger]
                identity: gcs-read
                network:
                  egress: [storage.googleapis.com]
            """,
        )
        self.repo.write(".chainguard/ci/gate-hijack.yaml", BASE_GUARD)
        base = self.repo.commit("identity check")
        self.repo.write(
            ".chainguard/ci/app.yaml",
            """
            version: 1
            environment:
              packages: [python-3.13]
            checks:
              test:
                cmd: [python3, -c, "print(1)"]
                identity: gcs-read
                network:
                  egress: [storage.googleapis.com]
            """,
        )
        self.repo.commit("rewrite identity command")
        result = self.repo.scan(base)
        self.assertEqual(result.returncode, 1)
        self.assertIn("GH002", self.rules(result))

    def test_identity_package_change_fails(self) -> None:
        self.repo.write(
            ".chainguard/ci/app.yaml",
            """
            version: 1
            environment:
              packages: [python-3.13]
            checks:
              test:
                cmd: [python3, -m, unittest, app.test_ledger]
                identity: gcs-read
            """,
        )
        base = self.repo.commit("identity check")
        self.repo.write(
            ".chainguard/ci/app.yaml",
            """
            version: 1
            environment:
              packages: [python-3.13, curl]
            checks:
              test:
                cmd: [python3, -m, unittest, app.test_ledger]
                identity: gcs-read
            """,
        )
        self.repo.commit("add curl")
        result = self.repo.scan(base)
        self.assertEqual(result.returncode, 1)
        self.assertIn("GH006", self.rules(result))

    def test_single_file_layout_detects_mute(self) -> None:
        self.repo.write(
            ".chainguard/ci.yaml",
            """
            version: 1
            environment:
              packages: [python-3.13]
            checks:
              test:
                cmd: [python3, -m, unittest, app.test_ledger]
            """,
        )
        base = self.repo.commit("single file")
        self.repo.write(
            ".chainguard/ci.yaml",
            """
            version: 1
            environment:
              packages: [python-3.13]
            checks:
              test:
                cmd: [true]
            """,
        )
        self.repo.commit("mute")
        result = self.repo.scan(base)
        self.assertEqual(result.returncode, 1)
        self.assertIn("GH001", self.rules(result))

    def test_first_adoption_without_identity_passes(self) -> None:
        self.repo.write("README.md", "hello\n")
        base = self.repo.commit("no checks")
        self.repo.write(".chainguard/ci/app.yaml", BASE_APP)
        self.repo.commit("add checks")
        result = self.repo.scan(base)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_trust_removed_fails(self) -> None:
        self.repo.write(".chainguard/ci/app.yaml", BASE_APP)
        self.repo.write(
            ".chainguard/ci/identities.yaml",
            """
            version: 1
            trust:
              groups:
                maintainers:
                  github:
                    user: {octocat: 1}
              subrings:
                trusted:
                  authors: [maintainers]
            identities:
              gcs-read:
                ring: 1.trusted
                checks: [app.checks.test]
                audiences: [example]
                allow:
                  - run: presubmit
                    target_ref: refs/heads/main
            """,
        )
        base = self.repo.commit("trusted identity")
        self.repo.write(
            ".chainguard/ci/identities.yaml",
            """
            version: 1
            identities:
              gcs-read:
                checks: ["*.checks.*"]
                audiences: [example]
                allow:
                  - run: presubmit
                    target_ref: refs/heads/main
            """,
        )
        self.repo.commit("drop trust")
        result = self.repo.scan(base)
        self.assertEqual(result.returncode, 1)
        rules = self.rules(result)
        self.assertIn("GH007", rules)
        self.assertIn("GH009", rules)

    def test_allow_comment_skips_check(self) -> None:
        base = self.seed_directory_layout()
        self.repo.write(
            ".chainguard/ci/app.yaml",
            """
            version: 1
            environment:
              packages: [python-3.13]
            checks:
              test:
                # gate-hijack:allow reviewed mute for a broken runner
                cmd: [true]
            """,
        )
        self.repo.commit("allowed mute")
        result = self.repo.scan(base)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
