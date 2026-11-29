"""Tests for the stdlib secret-pattern scanner (``evals.scan_secrets``).

Regression tests for the CI secret scan: before the scanner existed,
importing it failed at collection time, so every test here failed.
The scanner must flag planted secrets (fake AKIA key, ``ghp_`` token,
private-key block, a password assignment) in a temp tree and
pass a clean tree — and pass the real repo tree, whose only
secret-shaped strings are the deliberate fake fixtures in the
allowlisted test files (see ``ALLOWLISTED_FILES`` in the scanner).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from evals.scan_secrets import (
    ALLOWLISTED_FILES,
    scan_tree,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

# Deliberately fake secrets: realistic shapes, obviously not real keys
# (they exist only so the redaction/scanner patterns have something to
# match in a temp tree; never a real credential). Built from parts so
# this test file itself stays clean under the scanner it tests.
PLANTED = {
    "akia": ("leaked.py", 'AWS_KEY = "' + "AKIA" + "IOSFODNN7EXAMPLE" + '"\n'),
    "ghp": ("token.txt", "token = " + "ghp_" + "abcdefghij0123456789ABCDEFGH" + "\n"),
    "github_pat": ("pat.txt", "github_pat_" + "11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ" + "\n"),
    "pem": ("key.pem", "-----BEGIN " + "RSA PRIVATE KEY" + "-----\nMIIEogIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n"),
    "password": ("config.py", 'password = "' + "hunter2-hunter2" + '"\n'),
    "sk": ("key.txt", "api key " + "sk-" + "abcdefghij0123456789abcdef" + "\n"),
}


@pytest.mark.parametrize("case", sorted(PLANTED))
def test_planted_secret_is_flagged(tmp_path, case):
    """A planted secret must fail the scan, naming file + pattern."""
    name, content = PLANTED[case]
    (tmp_path / name).write_text(content)
    findings = scan_tree(tmp_path)
    assert findings, f"expected {case} secret in {name} to be flagged"
    assert any(f.path == name for f in findings), findings
    assert any(f.pattern == case for f in findings), findings
    assert all(f.line >= 1 for f in findings)


def test_planted_secret_cli_exits_nonzero(tmp_path):
    """``python -m evals.scan_secrets <dirty-tree>`` exits 1."""
    (tmp_path / "leaked.py").write_text(PLANTED["akia"][1])
    proc = subprocess.run(
        [sys.executable, "-m", "evals.scan_secrets", str(tmp_path)],
        cwd=REPO_ROOT, capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 1
    assert "leaked.py" in proc.stdout
    assert "akia" in proc.stdout


def test_clean_tree_passes(tmp_path):
    """Benign files (incl. words like 'password' with no value) pass."""
    (tmp_path / "app.py").write_text(
        "# no secrets here\npassword = getpass.getpass()\n"
        "api_key = os.environ.get('OPENAI_API_KEY')\n"
    )
    (tmp_path / "notes.md").write_text("See the password policy doc.\n")
    assert scan_tree(tmp_path) == []


def test_clean_tree_cli_exits_zero(tmp_path):
    """``python -m evals.scan_secrets <clean-tree>`` exits 0."""
    (tmp_path / "app.py").write_text("print('hello')\n")
    proc = subprocess.run(
        [sys.executable, "-m", "evals.scan_secrets", str(tmp_path)],
        cwd=REPO_ROOT, capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_allowlisted_fixture_is_not_flagged(tmp_path):
    """Deliberate fake secrets in an allowlisted test file do not fail.

    Mirrors the real repo: ``tests/test_r010_r013.py`` feeds realistic
    fake keys to ``redact_secrets()``; the scanner must not flag them.
    """
    for rel in sorted(ALLOWLISTED_FILES):
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(PLANTED["akia"][1] + PLANTED["ghp"][1])
    assert scan_tree(tmp_path) == []


def test_allowlist_accepts_windows_separators():
    """Regression: CI ``test-windows`` failed on allowlisted files.

    On Windows ``str(Path.relative_to(root))`` uses backslashes
    (``tests\\test_gateway.py``), but ``ALLOWLISTED_FILES`` is keyed
    with forward slashes, so the allowlist silently missed and the
    deliberate fake secrets in those files were flagged. The
    allowlist must accept both separator styles.
    """
    from evals.scan_secrets import is_allowlisted

    for rel in sorted(ALLOWLISTED_FILES):
        assert is_allowlisted(rel.replace("/", "\\")), rel
    assert is_allowlisted("tests\\fixtures\\fake.env")
    assert is_allowlisted("tests/fixtures/fake.env")
    assert not is_allowlisted("tests\\test_new.py")


def test_non_allowlisted_test_file_is_flagged(tmp_path):
    """The allowlist is per-file: a new test file with a secret fails."""
    target = tmp_path / "tests" / "test_new.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(PLANTED["akia"][1])
    findings = scan_tree(tmp_path)
    assert findings and findings[0].path == "tests/test_new.py"


def test_binary_file_is_skipped_not_crashed(tmp_path):
    """Undecodable files are skipped, not treated as secrets."""
    (tmp_path / "blob.bin").write_bytes(bytes(range(256)) * 4)
    (tmp_path / "ok.py").write_text("x = 1\n")
    assert scan_tree(tmp_path) == []


def test_findings_never_include_the_secret_value(tmp_path):
    """Findings name file + line + pattern only — never the value.

    A real secret must not be copied into CI logs by the scanner.
    """
    (tmp_path / "leaked.py").write_text(PLANTED["akia"][1])
    findings = scan_tree(tmp_path)
    assert findings
    blob = "\n".join(f"{f.path}:{f.line}:{f.pattern}" for f in findings)
    assert "AKIA" + "IOSFODNN7EXAMPLE" not in blob
    assert "AKIA" not in blob


def test_real_repo_tree_is_clean():
    """The scanner passes on the real repo tree (allowlist applied)."""
    findings = scan_tree(REPO_ROOT)
    assert findings == [], findings
