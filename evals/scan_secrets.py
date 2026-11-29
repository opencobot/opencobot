"""Stdlib-only secret-pattern scan over the tracked files.

Run from the repo root (CI runs it after the test step)::

    python -m evals.scan_secrets [path]

Exit code 0 when no secret-shaped string is found, 1 when at least
one finding exists. Findings print ``path:line: pattern`` only —
never the matched value, so a real secret is not copied into CI
logs by the scanner itself.

Patterns (all stdlib ``re``; no third-party scanner):

* ``akia`` — AWS access-key shape ``AKIA`` + 16 alphanumerics.
* ``ghp`` — GitHub classic token ``ghp_`` + 20 or more alphanumerics.
* ``github_pat`` — GitHub fine-grained token ``github_pat_`` + value.
* ``pem`` — ``-----BEGIN ... PRIVATE KEY-----`` header.
* ``password`` — a password assignment with a non-empty
  quoted value (code that reads a password from the environment or
  from ``getpass`` does not match — there is no quoted literal).
* ``secret_assign`` — an ``api_key`` / ``secret`` / ``token`` /
  ``passwd`` assignment with a quoted value of 8 or more chars.
* ``sk`` — ``sk-`` / ``sk-ant-`` provider-key shape.
* ``xox`` — Slack token shape ``xox[baprs]-`` + value.

Allowlist — deliberate fake secrets in tests
--------------------------------------------
Some test files feed *realistic-looking fake* secrets to the code
under test (most importantly ``tests/test_r010_r013.py``, which
verifies ``redact_secrets()`` against real AKIA / ``ghp_`` / ``sk-``
shapes). Those files are listed in ``ALLOWLISTED_FILES`` with the
reason each one is there, and ``tests/fixtures/`` (see
``ALLOWLISTED_PREFIXES``) is the place for any future seeded
fake-secret fixture. The allowlist is per-file on purpose: a secret
planted in any *other* file — including a new test file — still
fails the scan (see ``tests/test_scan_secrets.py``).

Residual risk, stated honestly: allowlisting a whole file means a
real secret added to that file later would not be caught. If a new
fake secret is needed, prefer ``tests/fixtures/`` (allowlisted as a
directory) over extending ``ALLOWLISTED_FILES``, and never add a
non-test path to the allowlist without human review.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# name -> compiled pattern. Keep the names stable: tests and CI output
# refer to them, and the scanner prints the name, never the match.
PATTERNS: dict[str, re.Pattern[str]] = {
    "akia": re.compile(r"AKIA[0-9A-Z]{16}"),
    "ghp": re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    "github_pat": re.compile(r"github_pat_[A-Za-z0-9_]{22,}"),
    "pem": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    "password": re.compile(r"""(?i)\bpassword\s*=\s*["'][^"']+["']"""),
    "secret_assign": re.compile(
        r"""(?i)\b(?:api[_-]?key|secret|token|passwd)\s*=\s*["'][^"']{8,}["']"""
    ),
    "sk": re.compile(r"sk-(?:ant-)?[A-Za-z0-9_\-]{8,}"),
    "xox": re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
}

# Repo-relative paths whose contents are deliberate fake secrets.
# Each entry carries the reason it is allowlisted; add a new entry
# only for a test file that must contain realistic fake secrets, and
# say why in the comment. Never allowlist a non-test path.
ALLOWLISTED_FILES: dict[str, str] = {
    # Feeds realistic fake AKIA / ghp_ / sk- values to redact_secrets().
    "tests/test_r010_r013.py": "redaction tests use realistic fake keys",
    # Fake provider keys for gateway routing tests.
    "tests/test_gateway.py": "fake provider keys in gateway tests",
    "tests/test_gateway_config.py": "fake keys in gateway-config tests",
    # Fake stored keys for the key store.
    "tests/test_key_store.py": "fake stored keys in key-store tests",
    # Fake API keys in add-cloud-model tests.
    "tests/test_webui.py": "fake API keys in web-UI model tests",
}

# Directory prefixes (repo-relative, with trailing slash) holding
# seeded fake-secret fixtures. No such directory exists yet; this is
# the documented home for future fixtures of that kind.
ALLOWLISTED_PREFIXES: tuple[str, ...] = ("tests/fixtures/",)

# Directories skipped by the walk fallback (no git repo / git failed).
SKIP_DIRS = frozenset({
    ".git", "__pycache__", ".venv", ".venv-opencobot", "node_modules",
    ".pytest_cache", ".tox", "dist", "build", ".mypy_cache",
})


@dataclass(frozen=True)
class Finding:
    """One secret-shaped match: file, line and pattern name only."""

    path: str  # repo-relative (or root-relative for an ad-hoc tree)
    line: int
    pattern: str


def is_allowlisted(rel_path: str) -> bool:
    """True when a repo-relative path is an allowlisted fixture.

    The path may arrive with Windows backslashes (``str(Path)`` on
    Windows) or POSIX forward slashes (``git ls-files`` output, Linux);
    normalize to forward slashes first so the allowlist matches on
    both platforms. Without this, the Windows CI run flags the
    deliberate fake secrets in the allowlisted test files.
    """
    rel_path = rel_path.replace("\\", "/")
    if rel_path in ALLOWLISTED_FILES:
        return True
    return any(rel_path.startswith(p) for p in ALLOWLISTED_PREFIXES)


def _tracked_files(root: Path) -> list[Path] | None:
    """Files from ``git ls-files``; None when git is unavailable."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True, timeout=60, check=True,
        )
    except (subprocess.SubprocessError, OSError, FileNotFoundError):
        return None
    names = [n for n in proc.stdout.decode("utf-8", "surrogateescape").split("\0") if n]
    return [root / n for n in names]


def _walk_files(root: Path) -> list[Path]:
    """Fallback file list when git is unavailable: walk, skipping junk."""
    found: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        found.append(path)
    return found


def list_files(root: Path) -> list[Path]:
    """Files to scan under ``root`` (tracked files when possible)."""
    tracked = _tracked_files(root)
    if tracked is not None:
        return tracked
    return _walk_files(root)


def scan_file(path: Path, root: Path) -> list[Finding]:
    """Scan one file; undecodable (binary) files are skipped."""
    try:
        text = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return []
    # POSIX form so finding paths print identically on Linux/Windows.
    rel = path.relative_to(root).as_posix()
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for name, pattern in PATTERNS.items():
            if pattern.search(line):
                findings.append(Finding(path=rel, line=lineno, pattern=name))
    return findings


def scan_tree(root: Path) -> list[Finding]:
    """Scan ``root``; allowlisted fixture files are skipped."""
    findings: list[Finding] = []
    for path in list_files(root):
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            continue
        if is_allowlisted(rel):
            continue
        findings.extend(scan_file(path, root))
    findings.sort(key=lambda f: (f.path, f.line, f.pattern))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan tracked text files for secret-shaped strings."
    )
    parser.add_argument(
        "path", nargs="?", default=str(REPO_ROOT),
        help="root to scan (default: repo root)",
    )
    args = parser.parse_args(argv)
    root = Path(args.path).resolve()
    findings = scan_tree(root)
    if not findings:
        print(f"OK: no secret patterns found under {root}")
        return 0
    for finding in findings:
        print(f"{finding.path}:{finding.line}: {finding.pattern}")
    print(f"FAIL: {len(findings)} secret pattern(s) found under {root}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
