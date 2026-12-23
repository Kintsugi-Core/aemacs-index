#!/usr/bin/env python3
# pyright: strict
"""Dual-plane fail-closed open-source repository hygiene, PII, and secret auditor.

Audits tracked and untracked non-ignored workspace files plus generated CycloneDX
SBOM JSON artifacts under ``build/sbom/`` (Plane A), and optionally streams all
reachable Git commit messages and UTF-8 text blobs via a single persistent
``git cat-file --batch`` subprocess (Plane B).

Enforces four generic open-source release hygiene rules:
- ``R1_LOCAL_USER_PATH``: Hardcoded workstation home directory paths on Linux,
  macOS, and Windows (excluding allowlisted documentation placeholders).
- ``R2_INTERNAL_SCRATCH_ARTIFACTS``: Accidental local scratch directory or draft
  org-spec references.
- ``R3_SVG_EDITOR_LOCAL_METADATA``: Vector editor local export-filename and
  document-name metadata attributes.
- ``R4_CREDENTIAL_TOKENS``: High-confidence credential prefixes and PEM private
  key headers.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import threading
import time
from typing import IO

HYGIENE_MAX_TEXT_BYTES: int = 16_777_216
BINARY_SNIFF_BYTES: int = 8_192
STREAM_DISCARD_CHUNK_BYTES: int = 65_536
MAX_SNIPPET_CHARS: int = 160
SBOM_GLOB_REL_DIR: tuple[str, str] = ("build", "sbom")
SBOM_GLOB_PATTERN: str = "*.cdx.json"

ALLOWED_PLACEHOLDER_USERS: frozenset[str] = frozenset(
    {
        "alice",
        "example",
        "user",
        "username",
        "your-user",
        "your_username",
    }
)

ASCII_LOWER_TABLE: bytes = bytes.maketrans(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    b"abcdefghijklmnopqrstuvwxyz",
)

GITIGNORE_ALLOWED_AGENTS_RE: re.Pattern[str] = re.compile(r"/?[.]agents/?")


class HygieneGitError(RuntimeError):
    """Raised when a required Git inspection command fails or returns malformed output."""

    def __init__(self, source_label: str, detail: str) -> None:
        """Initialize the error with a deterministic source label and detail string.

        Args:
            source_label: Repository or Git operation identifier for diagnostics.
            detail: Single-line explanation of the Git failure.
        """
        super().__init__(detail)
        self.source_label: str = source_label
        self.detail: str = detail


@dataclass(frozen=True, slots=True)
class HygieneRule:
    """Compiled leak-detection rule definition.

    Attributes:
        rule_id: Stable rule family identifier reported in violation lines.
        description: Human-readable summary of the rule family.
        pattern: Precompiled regular expression applied to UTF-8 text.
        allow_match: Optional predicate returning True when a regex match is an
            explicitly allowlisted benign placeholder.
    """

    rule_id: str
    description: str
    pattern: re.Pattern[str]
    allow_match: Callable[[re.Match[str]], bool] | None = None


@dataclass(frozen=True, slots=True)
class Violation:
    """Single deterministic hygiene violation record.

    Attributes:
        source_label: File path or Git object descriptor where the leak occurred.
        line_no: 1-based line number of the match within the scanned text.
        rule_id: Rule family identifier that matched.
        matched_snippet: Sanitized single-line excerpt of the matched text.
    """

    source_label: str
    line_no: int
    rule_id: str
    matched_snippet: str

    def format_line(self) -> str:
        """Render the violation in canonical diagnostic format.

        Returns:
            Formatted ``<source_label>:<line_no>: [<rule_id>] <matched_snippet>`` line.
        """
        return f"{self.source_label}:{self.line_no}: [{self.rule_id}] {self.matched_snippet}"

    def sort_key(self) -> tuple[str, int, str, str]:
        """Return a total deterministic sort key for stable output ordering.

        Returns:
            Tuple of ``(source_label, line_no, rule_id, matched_snippet)``.
        """
        return (self.source_label, self.line_no, self.rule_id, self.matched_snippet)


@dataclass(frozen=True, slots=True)
class ScanSummary:
    """Immutable audit result summary across Plane A and optional Plane B.

    Attributes:
        plane_a_files: Count of text files audited in Plane A.
        plane_b_objects: Count of commit and text blob objects audited in Plane B.
        elapsed_ms: Total audit wall-clock duration in milliseconds.
        violations: Deterministically sorted tuple of detected violations.
    """

    plane_a_files: int
    plane_b_objects: int
    elapsed_ms: float
    violations: tuple[Violation, ...]


@dataclass(frozen=True, slots=True)
class _RuleIndex:
    """Compiled generic rules paired with sound byte-level prefilter dispatch."""

    r1_local_user_path: HygieneRule
    r2_scratch_artifacts: HygieneRule
    r3_svg_metadata: HygieneRule
    r4_credential_tokens: HygieneRule


def _sanitize_snippet(raw: str) -> str:
    """Normalize a matched regex excerpt to a bounded single-line diagnostic string.

    Args:
        raw: Raw matched text from a regex match object.

    Returns:
        Single-line string with control whitespace collapsed and bounded length.
    """
    collapsed = re.sub(r"[\r\n\t]+", " ", raw).strip()
    if len(collapsed) > MAX_SNIPPET_CHARS:
        return collapsed[: MAX_SNIPPET_CHARS - 3] + "..."
    return collapsed


def _is_allowlisted_user_path(match: re.Match[str]) -> bool:
    """Return True if a matched home directory path uses an allowlisted placeholder user.

    Args:
        match: Regex match object from ``R1_LOCAL_USER_PATH``.

    Returns:
        True when the captured ``<username>`` segment is an allowlisted placeholder.
    """
    username: str | None = match.group(1) or match.group(2)
    if username is None:
        return False
    return username.lower() in ALLOWED_PLACEHOLDER_USERS


def _build_rule_index() -> _RuleIndex:
    """Construct all four generic open-source hygiene rules.

    Returns:
        Immutable ``_RuleIndex`` containing compiled ``HygieneRule`` definitions.
    """
    r1_local_user_path = HygieneRule(
        rule_id="R1_LOCAL_USER_PATH",
        description="Hardcoded workstation user home directory path",
        pattern=re.compile(
            r"(?:/(?:home|Users)/([A-Za-z0-9_.-]+)/"
            r"|\b[A-Za-z]:(?:\\\\|\\)Users(?:\\\\|\\)([A-Za-z0-9_.-]+)(?:\\\\|\\))"
        ),
        allow_match=_is_allowlisted_user_path,
    )
    r2_scratch_artifacts = HygieneRule(
        rule_id="R2_INTERNAL_SCRATCH_ARTIFACTS",
        description="Accidental local scratch directory or numbered draft org-spec reference",
        pattern=re.compile(
            r"(?:\b0[0-5][a-z0-9_]*[.]org\b"
            r"|docs[/]Archive[/]"
            r"|(?<![A-Za-z0-9_])[.]agents[/])"
        ),
    )
    r3_svg_metadata = HygieneRule(
        rule_id="R3_SVG_EDITOR_LOCAL_METADATA",
        description="Inkscape or Sodipodi local export-path metadata attribute",
        pattern=re.compile(r"(?i)(?:inkscape:export-filename|sodipodi:docname)\s*="),
    )
    r4_credential_tokens = HygieneRule(
        rule_id="R4_CREDENTIAL_TOKENS",
        description="High-confidence credential token prefix or PEM private key header",
        pattern=re.compile(
            r"(?:\bghp[_][A-Za-z0-9]{36}\b"
            r"|\bgithub[_]pat[_][A-Za-z0-9_]{8,255}\b"
            r"|\bAKIA[0-9A-Z]{16}\b"
            r"|-----BEGIN (?:(?:RSA|OPENSSH|EC|DSA|ENCRYPTED) PRIVATE"
            r"|(?:RSA|OPENSSH|EC)|PRIVATE) KEY-----)"
        ),
    )
    return _RuleIndex(
        r1_local_user_path=r1_local_user_path,
        r2_scratch_artifacts=r2_scratch_artifacts,
        r3_svg_metadata=r3_svg_metadata,
        r4_credential_tokens=r4_credential_tokens,
    )


def build_rules() -> tuple[HygieneRule, ...]:
    """Build all four compiled open-source hygiene rules.

    Returns:
        Immutable tuple of compiled ``HygieneRule`` instances covering R1 through R4.
    """
    idx = _build_rule_index()
    return (
        idx.r1_local_user_path,
        idx.r2_scratch_artifacts,
        idx.r3_svg_metadata,
        idx.r4_credential_tokens,
    )


def scan_text(
    text: str,
    source_label: str,
    rel_path: str,
    rules: Sequence[HygieneRule],
) -> list[Violation]:
    """Scan UTF-8 text against a sequence of compiled hygiene rules.

    Args:
        text: Full UTF-8 text payload to inspect.
        source_label: Diagnostic source label (file path or Git object descriptor).
        rel_path: Repository-relative POSIX path used for ``.gitignore`` handling.
        rules: Sequence of compiled ``HygieneRule`` instances.

    Returns:
        List of detected ``Violation`` records.
    """
    if not text:
        return []

    violations: list[Violation] = []
    is_gitignore = rel_path == ".gitignore" or rel_path.endswith("/.gitignore")

    for rule in rules:
        first_match = rule.pattern.search(text)
        if first_match is None:
            continue
        for match in rule.pattern.finditer(text, first_match.start()):
            if rule.allow_match is not None and rule.allow_match(match):
                continue

            start = match.start()
            if is_gitignore and rule.rule_id == "R2_INTERNAL_SCRATCH_ARTIFACTS":
                line_start = text.rfind("\n", 0, start) + 1
                line_end = text.find("\n", start)
                if line_end == -1:
                    line_end = len(text)
                if GITIGNORE_ALLOWED_AGENTS_RE.fullmatch(text[line_start:line_end].strip()):
                    continue

            line_no = text.count("\n", 0, start) + 1
            violations.append(
                Violation(
                    source_label=source_label,
                    line_no=line_no,
                    rule_id=rule.rule_id,
                    matched_snippet=_sanitize_snippet(match.group(0)),
                )
            )
    return violations


def _scan_payload_bytes(
    raw: bytes,
    source_label: str,
    rel_path: str,
    index: _RuleIndex,
    out: list[Violation],
) -> None:
    """Audit raw UTF-8 bytes using sound byte-substring prefilters and exact rules.

    Args:
        raw: Raw UTF-8 text payload bytes.
        source_label: Diagnostic source label (file path or Git object descriptor).
        rel_path: Repository-relative POSIX path for ``.gitignore`` handling.
        index: Compiled rule index.
        out: Output list receiving any verified ``Violation`` records.
    """
    if not raw:
        return

    lower_raw = raw.translate(ASCII_LOWER_TABLE)
    active_rules: list[HygieneRule] = []

    if b"/home/" in raw or b"/users/" in lower_raw or b"\\users\\" in lower_raw:
        active_rules.append(index.r1_local_user_path)

    if b".org" in raw or b"Archive/" in raw or b"agents/" in raw:
        active_rules.append(index.r2_scratch_artifacts)

    if b"export-filename" in lower_raw or b"docname" in lower_raw:
        active_rules.append(index.r3_svg_metadata)

    if (
        b"ghp_" in raw
        or b"github_pat" in raw
        or b"AKIA" in raw
        or b"-----BEGIN " in raw
    ):
        active_rules.append(index.r4_credential_tokens)

    if active_rules:
        text = raw.decode("utf-8", errors="replace")
        out.extend(scan_text(text, source_label, rel_path, active_rules))


def _is_binary_prefix(raw: bytes) -> bool:
    """Return True when a payload contains a NUL byte within its sniff prefix.

    Args:
        raw: Raw file or Git blob bytes.

    Returns:
        True if the first ``BINARY_SNIFF_BYTES`` bytes contain ``b"\\x00"``.
    """
    return b"\x00" in raw[:BINARY_SNIFF_BYTES]


def _run_git_bytes(repo_root: Path, git_args: Sequence[str]) -> bytes:
    """Execute a read-only Git command and return its raw stdout bytes.

    Args:
        repo_root: Path to the target Git repository root.
        git_args: Arguments passed after ``git -C <repo_root>``.

    Returns:
        Raw stdout bytes from the Git command.

    Raises:
        HygieneGitError: If ``git`` cannot be invoked or exits non-zero.
    """
    cmd = ["git", "-C", str(repo_root), *git_args]
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise HygieneGitError(str(repo_root), f"failed to invoke git: {exc}") from exc

    if completed.returncode != 0:
        err_text = _sanitize_snippet(completed.stderr.decode("utf-8", errors="replace"))
        if not err_text:
            err_text = f"git {' '.join(git_args)} exited with status {completed.returncode}"
        raise HygieneGitError(str(repo_root), err_text)

    return completed.stdout


def list_plane_a_files(repo_root: Path) -> tuple[str, ...]:
    """List all Plane-A candidate paths relative to the repository root.

    Combines ``git ls-files -z --cached --others --exclude-standard`` with any
    existing generated CycloneDX SBOM JSON artifacts under ``build/sbom/``.

    Args:
        repo_root: Path to the Git repository root.

    Returns:
        Deterministically sorted, deduplicated tuple of POSIX-style relative paths.

    Raises:
        HygieneGitError: If ``git ls-files`` fails or ``repo_root`` is not a Git repo.
    """
    raw_list = _run_git_bytes(
        repo_root,
        ("ls-files", "-z", "--cached", "--others", "--exclude-standard"),
    )
    rel_paths: set[str] = set()
    for entry in raw_list.split(b"\x00"):
        if not entry:
            continue
        decoded = os.fsdecode(entry).replace("\\", "/")
        rel_paths.add(decoded)

    sbom_dir = repo_root / SBOM_GLOB_REL_DIR[0] / SBOM_GLOB_REL_DIR[1]
    if sbom_dir.is_dir():
        for sbom_path in sbom_dir.glob(SBOM_GLOB_PATTERN):
            if sbom_path.is_file():
                rel_paths.add(sbom_path.relative_to(repo_root).as_posix())

    return tuple(sorted(rel_paths))


def _read_regular_file_bytes(full_path: str) -> bytes | None:
    """Safely open and read a regular non-symlink file up to ``HYGIENE_MAX_TEXT_BYTES``.

    Args:
        full_path: Filesystem path to inspect and read.

    Returns:
        File contents as ``bytes``, or ``None`` if deleted, non-regular, or oversized.
    """
    open_flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        open_flags |= os.O_NOFOLLOW
    try:
        fd = os.open(full_path, open_flags)
    except OSError:
        return None

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > HYGIENE_MAX_TEXT_BYTES:
            return None
        with os.fdopen(fd, "rb", closefd=True) as fh:
            fd = -1
            return fh.read()
    except OSError:
        return None
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass


def _scan_plane_a(
    repo_root: Path,
    index: _RuleIndex,
) -> tuple[int, list[Violation]]:
    """Audit all Plane-A working-tree files and generated SBOM JSON artifacts.

    Args:
        repo_root: Path to the Git repository root.
        index: Compiled rule index.

    Returns:
        Tuple of ``(scanned_file_count, violations)``.

    Raises:
        HygieneGitError: If Git file enumeration fails.
    """
    rel_paths = list_plane_a_files(repo_root)
    root_str = os.fspath(repo_root)
    scanned_count = 0
    violations: list[Violation] = []

    for rel_path in rel_paths:
        raw = _read_regular_file_bytes(os.path.join(root_str, rel_path))
        if raw is None or _is_binary_prefix(raw):
            continue
        scanned_count += 1
        _scan_payload_bytes(raw, rel_path, rel_path, index, violations)

    return scanned_count, violations


def _read_exact(stream: IO[bytes], length: int) -> bytes:
    """Read an exact byte count from a buffered binary stream.

    Args:
        stream: Binary pipe stream to read from.
        length: Exact number of bytes required.

    Returns:
        Byte string of length ``length``.

    Raises:
        EOFError: If the stream reaches EOF before ``length`` bytes are read.
    """
    if length == 0:
        return b""
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise EOFError(f"unexpected EOF with {remaining} bytes remaining")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _discard_exact(stream: IO[bytes], length: int) -> None:
    """Discard an exact byte count from a binary stream without large allocations.

    Args:
        stream: Binary pipe stream to advance.
        length: Exact number of bytes to skip.

    Raises:
        EOFError: If the stream reaches EOF before ``length`` bytes are discarded.
    """
    remaining = length
    while remaining > 0:
        to_read = min(remaining, STREAM_DISCARD_CHUNK_BYTES)
        chunk = stream.read(to_read)
        if not chunk:
            raise EOFError(f"unexpected EOF while skipping {remaining} bytes")
        remaining -= len(chunk)


def _list_plane_b_objects(repo_root: Path) -> list[tuple[str, str]]:
    """Enumerate unique reachable Git object IDs and hint paths across all refs.

    Args:
        repo_root: Path to the Git repository root.

    Returns:
        List of unique ``(oid, hint_path)`` pairs in revision-walk order.

    Raises:
        HygieneGitError: If ``git rev-list --objects --all`` fails.
    """
    raw_output = _run_git_bytes(repo_root, ("rev-list", "--objects", "--all"))
    objects: list[tuple[str, str]] = []
    seen_index: dict[str, int] = {}

    for raw_line in raw_output.splitlines():
        if not raw_line:
            continue
        parts = raw_line.split(b" ", 1)
        oid = parts[0].decode("ascii", errors="strict")
        hint_path = (
            parts[1].decode("utf-8", errors="replace").replace("\\", "/")
            if len(parts) == 2
            else ""
        )
        existing_idx = seen_index.get(oid)
        if existing_idx is None:
            seen_index[oid] = len(objects)
            objects.append((oid, hint_path))
        elif not objects[existing_idx][1] and hint_path:
            objects[existing_idx] = (oid, hint_path)

    return objects


def _extract_commit_message_bytes(payload: bytes) -> bytes:
    """Extract the raw commit message body following the Git header separator.

    Args:
        payload: Raw bytes of a Git ``commit`` object.

    Returns:
        Raw commit message body bytes, or ``b""`` if no message body exists.
    """
    sep_idx = payload.find(b"\n\n")
    if sep_idx == -1:
        return b""
    return payload[sep_idx + 2 :]


def _scan_plane_b(
    repo_root: Path,
    index: _RuleIndex,
) -> tuple[int, list[Violation]]:
    """Stream all Git history commits and text blobs through ``git cat-file --batch``.

    Args:
        repo_root: Path to the Git repository root.
        index: Compiled rule index.

    Returns:
        Tuple of ``(scanned_object_count, violations)``.

    Raises:
        HygieneGitError: If Git history enumeration or object streaming fails.
    """
    objects = _list_plane_b_objects(repo_root)
    if not objects:
        return 0, []

    hint_by_oid: dict[str, str] = {oid: hint for oid, hint in objects}
    cmd = ["git", "-C", str(repo_root), "cat-file", "--batch"]
    try:
        proc: subprocess.Popen[bytes] = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as exc:
        raise HygieneGitError(str(repo_root), f"failed to start git cat-file: {exc}") from exc

    assert proc.stdin is not None
    assert proc.stdout is not None
    assert proc.stderr is not None

    stdin_pipe: IO[bytes] = proc.stdin
    stdout_pipe: IO[bytes] = proc.stdout
    stderr_pipe: IO[bytes] = proc.stderr
    writer_errors: list[str] = []

    def _feed_oids() -> None:
        try:
            batch_lines: list[bytes] = []
            for oid, _ in objects:
                batch_lines.append((oid + "\n").encode("ascii"))
                if len(batch_lines) >= 1_024:
                    stdin_pipe.write(b"".join(batch_lines))
                    batch_lines.clear()
            if batch_lines:
                stdin_pipe.write(b"".join(batch_lines))
            stdin_pipe.close()
        except BrokenPipeError:
            try:
                stdin_pipe.close()
            except OSError:
                pass
        except OSError as exc:
            writer_errors.append(str(exc))

    writer_thread = threading.Thread(target=_feed_oids, daemon=True)
    writer_thread.start()

    scanned_objects = 0
    violations: list[Violation] = []

    try:
        for expected_oid, _ in objects:
            header_line = stdout_pipe.readline()
            if not header_line:
                raise HygieneGitError(
                    str(repo_root),
                    f"cat-file stream ended early before object {expected_oid[:12]}",
                )
            header_parts = header_line.rstrip(b"\r\n").split(b" ")
            if len(header_parts) == 2 and header_parts[1] == b"missing":
                missing_oid = header_parts[0].decode("ascii", errors="replace")
                raise HygieneGitError(
                    str(repo_root),
                    f"git cat-file reported missing object {missing_oid[:12]}",
                )
            if len(header_parts) != 3:
                raw_hdr = _sanitize_snippet(header_line.decode("utf-8", errors="replace"))
                raise HygieneGitError(
                    str(repo_root),
                    f"malformed cat-file header: {raw_hdr}",
                )

            oid_str = header_parts[0].decode("ascii", errors="strict")
            obj_type = header_parts[1].decode("ascii", errors="strict")
            try:
                obj_size = int(header_parts[2])
            except ValueError as exc:
                raise HygieneGitError(
                    str(repo_root),
                    f"invalid object size for {oid_str[:12]}",
                ) from exc

            if obj_type == "commit":
                payload = _read_exact(stdout_pipe, obj_size)
                _discard_exact(stdout_pipe, 1)
                msg_bytes = _extract_commit_message_bytes(payload)
                scanned_objects += 1
                _scan_payload_bytes(
                    msg_bytes,
                    source_label=f"commit:{oid_str[:12]}",
                    rel_path="",
                    index=index,
                    out=violations,
                )
            elif obj_type == "blob":
                if obj_size > HYGIENE_MAX_TEXT_BYTES:
                    _discard_exact(stdout_pipe, obj_size + 1)
                    continue
                payload = _read_exact(stdout_pipe, obj_size)
                _discard_exact(stdout_pipe, 1)
                if _is_binary_prefix(payload):
                    continue
                try:
                    payload.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                hint_path = hint_by_oid.get(oid_str, "")
                source_label = f"blob:{oid_str[:12]}:{hint_path}"
                scanned_objects += 1
                _scan_payload_bytes(
                    payload,
                    source_label=source_label,
                    rel_path=hint_path,
                    index=index,
                    out=violations,
                )
            else:
                _discard_exact(stdout_pipe, obj_size + 1)
    except EOFError as exc:
        proc.kill()
        proc.wait()
        raise HygieneGitError(str(repo_root), f"truncated cat-file payload: {exc}") from exc
    finally:
        writer_thread.join(timeout=5.0)
        stdout_pipe.close()

    stderr_bytes = stderr_pipe.read()
    stderr_pipe.close()
    exit_code = proc.wait()

    if writer_errors:
        raise HygieneGitError(str(repo_root), f"cat-file stdin error: {writer_errors[0]}")
    if exit_code != 0:
        err_text = _sanitize_snippet(stderr_bytes.decode("utf-8", errors="replace"))
        if not err_text:
            err_text = f"git cat-file --batch exited with status {exit_code}"
        raise HygieneGitError(str(repo_root), err_text)

    return scanned_objects, violations


def run_audit(repo_root: Path, full_history: bool) -> ScanSummary:
    """Run the dual-plane hygiene audit and return an immutable summary.

    Args:
        repo_root: Path to the target Git repository root.
        full_history: When True, also audit Plane B over all Git objects.

    Returns:
        Immutable ``ScanSummary`` with counts, elapsed milliseconds, and sorted violations.

    Raises:
        HygieneGitError: If any Git subprocess fails.
    """
    start_ns = time.perf_counter_ns()
    index = _build_rule_index()

    plane_a_files, violations = _scan_plane_a(repo_root, index)
    plane_b_objects = 0

    if full_history:
        plane_b_objects, plane_b_violations = _scan_plane_b(repo_root, index)
        violations.extend(plane_b_violations)

    violations.sort(key=Violation.sort_key)
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    return ScanSummary(
        plane_a_files=plane_a_files,
        plane_b_objects=plane_b_objects,
        elapsed_ms=elapsed_ms,
        violations=tuple(violations),
    )


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments for the repository hygiene auditor.

    Args:
        argv: Optional argument list; defaults to ``sys.argv[1:]``.

    Returns:
        Parsed argument namespace containing ``repo`` and ``full_history``.
    """
    parser = argparse.ArgumentParser(
        description="Fail-closed dual-plane hygiene and secret auditor for Git repositories."
    )
    parser.add_argument(
        "--repo",
        "--root",
        dest="repo",
        type=Path,
        default=Path("."),
        help="Path to the target Git repository root (default: current directory).",
    )
    parser.add_argument(
        "--full-history",
        action="store_true",
        help="Also scan all reachable Git commit messages and text blobs (Plane B).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point enforcing fail-closed stdout/stderr and exit-code contracts.

    Args:
        argv: Optional argument list for programmatic invocation.

    Returns:
        ``0`` on a clean audit, or ``1`` on any detected leak or Git error.
    """
    args = _parse_args(argv)
    repo_root: Path = args.repo
    full_history: bool = bool(args.full_history)

    try:
        summary = run_audit(repo_root, full_history=full_history)
    except HygieneGitError as exc:
        err_violation = Violation(
            source_label=exc.source_label,
            line_no=0,
            rule_id="GIT_ERROR",
            matched_snippet=_sanitize_snippet(exc.detail),
        )
        print(err_violation.format_line(), file=sys.stderr)
        return 1

    if summary.violations:
        for violation in summary.violations:
            print(violation.format_line(), file=sys.stderr)
        return 1

    print(
        f"[hygiene] OK: plane_a_files={summary.plane_a_files} "
        f"plane_b_objects={summary.plane_b_objects} "
        f"elapsed_ms={summary.elapsed_ms:.2f} (0 leaks)",
        file=sys.stdout,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
