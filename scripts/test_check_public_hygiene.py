#!/usr/bin/env python3
# pyright: strict
"""Deterministic dual-plane unit test suite for ``scripts/check_public_hygiene.py``.

Verifies all four generic open-source hygiene and credential rule families
(``R1_LOCAL_USER_PATH``, ``R2_INTERNAL_SCRATCH_ARTIFACTS``,
``R3_SVG_EDITOR_LOCAL_METADATA``, and ``R4_CREDENTIAL_TOKENS``), CycloneDX SBOM
JSON artifact coverage, allowlisted documentation placeholders, ``.gitignore``
handling, public PEM/PGP blocks, ``--repo`` and ``--root`` CLI flags, Plane-B
full-history Git object streaming, and live repository Plane-A latency.
"""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPTS_DIR: Path = Path(__file__).resolve().parent
REPO_ROOT: Path = SCRIPTS_DIR.parent
HYGIENE_SCRIPT: Path = SCRIPTS_DIR / "check_public_hygiene.py"

ALL_RULE_IDS: frozenset[str] = frozenset(
    {
        "R1_LOCAL_USER_PATH",
        "R2_INTERNAL_SCRATCH_ARTIFACTS",
        "R3_SVG_EDITOR_LOCAL_METADATA",
        "R4_CREDENTIAL_TOKENS",
    }
)

DIAGNOSTIC_LINE_RE: re.Pattern[str] = re.compile(
    r"^[^:\r\n]+(?::[0-9a-f]{12}(?::[^:\r\n]*)?)?:\d+: \[(R[1-4]_[A-Z_]+)\] .+$"
)

ELAPSED_MS_RE: re.Pattern[str] = re.compile(r"elapsed_ms=([0-9]+(?:\.[0-9]+)?)")

CI_LATENCY_CEILING_MS: float = 500.0


def _run_git(repo_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Execute a hermetic Git subprocess inside ``repo_dir`` and assert success."""
    cmd: list[str] = [
        "git",
        "-C",
        str(repo_dir),
        "-c",
        "core.autocrlf=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "commit.gpgsign=false",
        *args,
    ]
    completed = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed (exit {completed.returncode}): "
            f"stdout={completed.stdout!r} stderr={completed.stderr!r}"
        )
    return completed


def _init_temp_git_repo(repo_dir: Path) -> None:
    """Initialize an isolated temporary Git repository with deterministic identity."""
    _run_git(repo_dir, "init", "--quiet")
    _run_git(repo_dir, "config", "user.name", "Test Runner")
    _run_git(repo_dir, "config", "user.email", "test-runner@example.com")


def _commit_all(repo_dir: Path, message: str) -> str:
    """Create a deterministic Git commit in ``repo_dir`` and return its full OID."""
    _run_git(
        repo_dir,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "commit",
        "--quiet",
        "-m",
        message,
    )
    return _run_git(repo_dir, "rev-parse", "HEAD").stdout.strip()


def _write_text(base_dir: Path, rel_path: str, content: str) -> Path:
    """Write UTF-8 text to ``base_dir / rel_path``, creating parent directories."""
    target = base_dir / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8", newline="\n")
    return target


def _run_hygiene(
    repo_dir: Path,
    *,
    full_history: bool = False,
    root_flag: str = "--root",
) -> subprocess.CompletedProcess[str]:
    """Invoke ``check_public_hygiene.py`` via subprocess against ``repo_dir``."""
    cmd: list[str] = [sys.executable, str(HYGIENE_SCRIPT), root_flag, str(repo_dir)]
    if full_history:
        cmd.append("--full-history")
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


class TestCheckPublicHygiene(unittest.TestCase):
    """End-to-end tests for generic Plane-A and Plane-B open-source hygiene rules."""

    def test_all_four_rule_families_and_sbom_fail_closed(self) -> None:
        """All 4 generic rule families plus gitignored CycloneDX SBOM must fail closed."""
        with tempfile.TemporaryDirectory(prefix="hygiene-r1-r4-") as tmp_dir:
            repo_dir = Path(tmp_dir)
            _init_temp_git_repo(repo_dir)

            _write_text(repo_dir, ".gitignore", "/build/\n")

            linux_leak = "/".join(("", "home", "jdoe_workstation", "project"))
            macos_leak = "/".join(("", "Users", "devbox_local", "project"))
            windows_leak = "\\".join(("C:", "Users", "jdoe_workstation", "project"))
            draft_org = f"01_{'architecture_draft'}.org"
            archive_path = "/".join(("docs", "Archive", "notes.md"))
            agents_path = "/".join((".agents", "scratch.md"))
            svg_export_attr = "inkscape:export-filename" + '="/tmp/export.png"'
            svg_doc_attr = "sodipodi:docname" + '="local-icon.svg"'
            fake_ghp = "ghp_" + ("A1b2C3" * 6)
            fake_pat = "github_pat" + "_" + ("11AbCdEf" * 4)
            fake_aws = "AKIA" + ("9Z8Y" * 4)
            fake_pem = f"-----BEGIN {'OPENSSH'} PRIVATE KEY-----"

            fixture_payloads: dict[str, str] = {
                "fixtures/r1_paths.txt": (
                    "# clean header\n"
                    f"linux={linux_leak}\n"
                    f"macos={macos_leak}\n"
                    f"win={windows_leak}\n"
                ),
                "fixtures/r2_scratch.txt": (
                    "# clean header\n"
                    f"draft={draft_org}\n"
                    f"archive={archive_path}\n"
                    f"local_cfg={agents_path}\n"
                ),
                "fixtures/r3_icon.svg": (
                    '<svg xmlns="http://www.w3.org/2000/svg">\n'
                    f"  <g {svg_export_attr} {svg_doc_attr}/>\n"
                    "</svg>\n"
                ),
                "fixtures/r4_secrets.txt": (
                    "# clean header\n"
                    f"token_classic={fake_ghp}\n"
                    f"token_fine={fake_pat}\n"
                    f"aws_id={fake_aws}\n"
                    f"{fake_pem}\n"
                ),
            }

            for rel_path, content in fixture_payloads.items():
                _write_text(repo_dir, rel_path, content)

            _run_git(repo_dir, "add", ".gitignore", *fixture_payloads.keys())
            _commit_all(repo_dir, "Add synthetic generic hygiene fixtures")

            sbom_leak = "/".join(("", "home", "ci_builder_host", "workspace"))
            sbom_payload = f'{{\n  "sourceRoot": "{sbom_leak}"\n}}\n'
            _write_text(repo_dir, "build/sbom/sbom.cdx.json", sbom_payload)

            completed = _run_hygiene(repo_dir, full_history=False, root_flag="--root")

            self.assertEqual(completed.returncode, 1, msg=completed.stderr)
            self.assertEqual(completed.stdout, "", msg="stdout must be empty on failure")

            stderr_lines = [line for line in completed.stderr.splitlines() if line.strip()]
            self.assertTrue(stderr_lines, msg="stderr must contain diagnostic lines")

            observed_rule_ids: set[str] = set()
            for line in stderr_lines:
                match = DIAGNOSTIC_LINE_RE.match(line)
                self.assertIsNotNone(match, msg=f"unexpected diagnostic format: {line!r}")
                assert match is not None
                observed_rule_ids.add(match.group(1))

            self.assertEqual(observed_rule_ids, ALL_RULE_IDS)

            expected_prefixes: tuple[str, ...] = (
                "fixtures/r1_paths.txt:2: [R1_LOCAL_USER_PATH]",
                "fixtures/r1_paths.txt:3: [R1_LOCAL_USER_PATH]",
                "fixtures/r1_paths.txt:4: [R1_LOCAL_USER_PATH]",
                "fixtures/r2_scratch.txt:2: [R2_INTERNAL_SCRATCH_ARTIFACTS]",
                "fixtures/r2_scratch.txt:3: [R2_INTERNAL_SCRATCH_ARTIFACTS]",
                "fixtures/r2_scratch.txt:4: [R2_INTERNAL_SCRATCH_ARTIFACTS]",
                "fixtures/r3_icon.svg:2: [R3_SVG_EDITOR_LOCAL_METADATA]",
                "fixtures/r4_secrets.txt:2: [R4_CREDENTIAL_TOKENS]",
                "fixtures/r4_secrets.txt:3: [R4_CREDENTIAL_TOKENS]",
                "fixtures/r4_secrets.txt:4: [R4_CREDENTIAL_TOKENS]",
                "fixtures/r4_secrets.txt:5: [R4_CREDENTIAL_TOKENS]",
                "build/sbom/sbom.cdx.json:2: [R1_LOCAL_USER_PATH]",
            )
            for prefix in expected_prefixes:
                self.assertTrue(
                    any(line.startswith(prefix) for line in stderr_lines),
                    msg=f"missing expected diagnostic prefix {prefix!r} in:\n{completed.stderr}",
                )

    def test_allowlisted_placeholders_gitignore_and_public_keys_pass(self) -> None:
        """Allowlisted doc paths, .gitignore entries, public keys, and --repo/--root pass."""
        with tempfile.TemporaryDirectory(prefix="hygiene-benign-") as tmp_dir:
            repo_dir = Path(tmp_dir)
            _init_temp_git_repo(repo_dir)

            gitignore_agents = "/" + ".agents" + "/"
            doc_linux_user = "/".join(("", "home", "user", "workspace"))
            doc_macos_alice = "/".join(("", "Users", "alice", "workspace"))
            doc_win_user = "\\".join(("C:", "Users", "user", "workspace"))

            _write_text(
                repo_dir,
                ".gitignore",
                f"{gitignore_agents}\n/target/\n",
            )
            _write_text(
                repo_dir,
                "docs/guide.md",
                (
                    "# Public Documentation Guide\n"
                    f"Example Linux path: `{doc_linux_user}`\n"
                    f"Example macOS path: `{doc_macos_alice}`\n"
                    f"Example Windows path: `{doc_win_user}`\n"
                    "Upstream links: https://example.org and https://schema.org\n"
                    "Public verification key:\n"
                    "-----BEGIN PUBLIC KEY-----\n"
                    "MCowBQYDK2VwAyEA0000000000000000000000000000000000000000000=\n"
                    "-----END PUBLIC KEY-----\n"
                ),
            )
            _write_text(
                repo_dir,
                "assets/logo.svg",
                (
                    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">\n'
                    "  <!-- Clean vector asset without local editor export metadata -->\n"
                    '  <rect width="16" height="16"/>\n'
                    "</svg>\n"
                ),
            )

            _run_git(
                repo_dir,
                "add",
                ".gitignore",
                "docs/guide.md",
                "assets/logo.svg",
            )
            _commit_all(repo_dir, "Add clean documentation, SVG, and gitignore fixtures")

            plane_a_repo = _run_hygiene(repo_dir, full_history=False, root_flag="--repo")
            self.assertEqual(plane_a_repo.returncode, 0, msg=plane_a_repo.stderr)
            self.assertEqual(plane_a_repo.stderr, "")
            self.assertIn("(0 leaks)", plane_a_repo.stdout)

            plane_b_root = _run_hygiene(repo_dir, full_history=True, root_flag="--root")
            self.assertEqual(plane_b_root.returncode, 0, msg=plane_b_root.stderr)
            self.assertEqual(plane_b_root.stderr, "")
            self.assertIn("(0 leaks)", plane_b_root.stdout)

    def test_plane_b_full_history_catches_deleted_file_and_commit_message_leaks(
        self,
    ) -> None:
        """Plane A passes after deletion, while Plane B catches deleted blob and commit leaks."""
        with tempfile.TemporaryDirectory(prefix="hygiene-history-") as tmp_dir:
            repo_dir = Path(tmp_dir)
            _init_temp_git_repo(repo_dir)

            leaked_rel = "notes/leaked.txt"
            leaked_home = "/".join(("", "home", "jdoe_dev", "private-tree"))
            leaked_spec = f"02_{'internal_notes'}.org"
            leaked_body = (
                "clean header line\n"
                f"build path: {leaked_home}\n"
                f"spec ref: {leaked_spec}\n"
            )
            _write_text(repo_dir, leaked_rel, leaked_body)
            _run_git(repo_dir, "add", leaked_rel)

            leaked_aws = "AKIA" + ("1B2C" * 4)
            commit1_msg = f"Temporary debug import with key {leaked_aws}"
            commit1_oid = _commit_all(repo_dir, commit1_msg)
            blob1_oid = _run_git(
                repo_dir, "rev-parse", f"{commit1_oid}:{leaked_rel}"
            ).stdout.strip()

            _run_git(repo_dir, "rm", "--quiet", leaked_rel)
            _write_text(repo_dir, "README.md", "# Clean Public Repository\n")
            _run_git(repo_dir, "add", "README.md")
            _commit_all(repo_dir, "Remove temporary file and add clean README")

            plane_a = _run_hygiene(repo_dir, full_history=False)
            self.assertEqual(plane_a.returncode, 0, msg=plane_a.stderr)
            self.assertEqual(plane_a.stderr, "")

            plane_b = _run_hygiene(repo_dir, full_history=True)
            self.assertEqual(plane_b.returncode, 1, msg=plane_b.stderr)
            self.assertEqual(plane_b.stdout, "", msg="stdout must be empty on failure")

            stderr_lines = [line for line in plane_b.stderr.splitlines() if line.strip()]
            expected_history_prefixes: tuple[str, ...] = (
                f"commit:{commit1_oid[:12]}:1: [R4_CREDENTIAL_TOKENS]",
                f"blob:{blob1_oid[:12]}:{leaked_rel}:2: [R1_LOCAL_USER_PATH]",
                f"blob:{blob1_oid[:12]}:{leaked_rel}:3: [R2_INTERNAL_SCRATCH_ARTIFACTS]",
            )
            for prefix in expected_history_prefixes:
                self.assertTrue(
                    any(line.startswith(prefix) for line in stderr_lines),
                    msg=(
                        f"missing historical Plane-B diagnostic {prefix!r} in:\n"
                        f"{plane_b.stderr}"
                    ),
                )

    def test_live_workspace_plane_a_clean_and_within_latency_budget(self) -> None:
        """Real repository Plane-A scan must pass with 0 leaks within CI latency ceiling."""
        start_ns = time.perf_counter_ns()
        completed = _run_hygiene(REPO_ROOT, full_history=False)
        wall_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0

        self.assertEqual(completed.returncode, 0, msg=completed.stderr)
        self.assertEqual(completed.stderr, "")
        self.assertIn("(0 leaks)", completed.stdout)

        elapsed_match = ELAPSED_MS_RE.search(completed.stdout)
        self.assertIsNotNone(
            elapsed_match,
            msg=f"expected elapsed_ms metric in stdout: {completed.stdout!r}",
        )
        assert elapsed_match is not None
        internal_ms = float(elapsed_match.group(1))

        print(
            f"\n[hygiene-test] live Plane A: wall_ms={wall_ms:.2f} "
            f"internal_ms={internal_ms:.2f} (ceiling={CI_LATENCY_CEILING_MS:.0f} ms)",
            file=sys.stdout,
            flush=True,
        )

        self.assertLess(
            wall_ms,
            CI_LATENCY_CEILING_MS,
            msg=(
                f"live Plane-A subprocess took {wall_ms:.2f} ms "
                f"(exceeded {CI_LATENCY_CEILING_MS:.0f} ms CI safety ceiling)"
            ),
        )


if __name__ == "__main__":
    unittest.main()
