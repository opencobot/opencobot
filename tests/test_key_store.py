"""Tests for core.key_store: UI-entered cloud API keys on disk.

A stored key must never appear in log output, must never escape
``<state-dir>/secrets/``, and reads must fail closed (None, never
raise) on a missing, unreadable, or corrupt file.
"""

import logging
import os
import stat
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from core.key_store import key_exists, read_key, store_key  # noqa: E402

SECRET = "sk-test-9f8e7d6c5b4a-KEY-STORE-ONLY"


@pytest.fixture()
def state_dir(tmp_path):
    return tmp_path / "state"


def test_store_read_round_trip(state_dir):
    path = store_key(state_dir, "my-cloud", SECRET)
    assert path == state_dir / "secrets" / "my-cloud.key"
    assert read_key(state_dir, "my-cloud") == SECRET
    assert key_exists(state_dir, "my-cloud") is True


def test_store_overwrites_previous_key(state_dir):
    store_key(state_dir, "my-cloud", "sk-old-value")
    store_key(state_dir, "my-cloud", SECRET)
    assert read_key(state_dir, "my-cloud") == SECRET
    assert len(list((state_dir / "secrets").glob("*.key"))) == 1


def test_file_is_0600_and_dir_is_0700(state_dir):
    path = store_key(state_dir, "my-cloud", SECRET)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE((state_dir / "secrets").stat().st_mode) == 0o700


def test_existing_wide_secrets_dir_is_tightened(state_dir):
    secrets = state_dir / "secrets"
    secrets.mkdir(parents=True)
    os.chmod(secrets, 0o755)
    store_key(state_dir, "my-cloud", SECRET)
    assert stat.S_IMODE(secrets.stat().st_mode) == 0o700
    assert read_key(state_dir, "my-cloud") == SECRET


def test_stored_key_is_stripped_on_read(state_dir):
    # A pasted key with surrounding whitespace/newline reads back clean.
    store_key(state_dir, "my-cloud", "  " + SECRET + "\n")
    assert read_key(state_dir, "my-cloud") == SECRET


def test_read_strips_whitespace_written_directly(state_dir):
    secrets = state_dir / "secrets"
    secrets.mkdir(parents=True)
    (secrets / "my-cloud.key").write_text("  " + SECRET + "\n", encoding="utf-8")
    assert read_key(state_dir, "my-cloud") == SECRET


@pytest.mark.parametrize("key", ["", "   ", "\n\t", 123, None, b"bytes-key"])
def test_empty_or_non_string_key_rejected(state_dir, key):
    with pytest.raises(ValueError):
        store_key(state_dir, "my-cloud", key)
    assert not (state_dir / "secrets").exists() or not list(
        (state_dir / "secrets").iterdir()
    )
    assert key_exists(state_dir, "my-cloud") is False


def test_missing_file_returns_none(state_dir):
    assert read_key(state_dir, "no-such-provider") is None
    assert key_exists(state_dir, "no-such-provider") is False


def test_corrupt_non_utf8_file_returns_none_no_raise(state_dir):
    secrets = state_dir / "secrets"
    secrets.mkdir(parents=True)
    (secrets / "my-cloud.key").write_bytes(b"\xff\xfe\x00not-utf8")
    assert read_key(state_dir, "my-cloud") is None
    assert key_exists(state_dir, "my-cloud") is False


def test_empty_after_strip_file_returns_none(state_dir):
    secrets = state_dir / "secrets"
    secrets.mkdir(parents=True)
    (secrets / "my-cloud.key").write_text("  \n\t\n", encoding="utf-8")
    assert read_key(state_dir, "my-cloud") is None
    assert key_exists(state_dir, "my-cloud") is False


def test_unreadable_file_returns_none_no_raise(state_dir, monkeypatch):
    store_key(state_dir, "my-cloud", SECRET)
    # Simulate an unreadable file (chmod 000 is not unreadable for
    # root, so force the OSError path directly as well).
    monkeypatch.setattr(
        Path, "read_text",
        lambda self, *a, **k: (_ for _ in ()).throw(OSError("denied")),
    )
    assert read_key(state_dir, "my-cloud") is None
    assert key_exists(state_dir, "my-cloud") is False


def test_unreadable_file_via_permissions_when_not_root(state_dir):
    if os.geteuid() == 0:
        pytest.skip("root can read a 000 file; OSError path is covered above")
    path = store_key(state_dir, "my-cloud", SECRET)
    os.chmod(path, 0o000)
    try:
        assert read_key(state_dir, "my-cloud") is None
    finally:
        os.chmod(path, 0o600)


@pytest.mark.parametrize("name,expected_file", [
    ("../x", "..x.key"),
    ("a/b", "ab.key"),
    ("..\\x", "..x.key"),
    ("my cloud!", "mycloud.key"),
    ("a/b/c", "abc.key"),
    (".../../", "......key"),
])
def test_traversal_names_stay_inside_secrets(state_dir, name, expected_file):
    path = store_key(state_dir, name, SECRET)
    secrets = state_dir / "secrets"
    assert path == secrets / expected_file
    # The resolved path really is inside secrets/ -- no escape.
    assert path.resolve().parent == secrets.resolve()
    assert read_key(state_dir, name) == SECRET


@pytest.mark.parametrize("name", ["", ".", "..", "/", "///"])
def test_names_with_no_safe_form_rejected(state_dir, name):
    with pytest.raises(ValueError):
        store_key(state_dir, name, SECRET)
    # Read of such a name fails closed instead of raising.
    assert read_key(state_dir, name) is None
    assert key_exists(state_dir, name) is False


def test_store_rejects_non_string_provider_name(state_dir):
    with pytest.raises(ValueError):
        store_key(state_dir, 123, SECRET)


def test_key_never_appears_in_log_output(state_dir, caplog):
    with caplog.at_level(logging.DEBUG):
        store_key(state_dir, "my-cloud", SECRET)
        assert read_key(state_dir, "my-cloud") == SECRET
        assert key_exists(state_dir, "my-cloud") is True
        assert read_key(state_dir, "missing-provider") is None
    assert SECRET not in caplog.text
