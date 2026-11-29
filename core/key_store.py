"""UI-entered cloud API keys, stored as 0600 files under the state dir.

A key entered in the web UI for a cloud provider lives at
``<state-dir>/secrets/<sanitized-provider-name>.key`` (ADR-013). The
gateway reads it only when the provider's named environment variable
is unset (env takes precedence); the file is the only place a key is
ever read from -- never ``gateway.json``, never any other path.

Opt-in (audit PR3): ADR-013 is still Proposed and contradicts
SECURITY.md invariant 6 (secrets only in the OS keychain), so this
file-backed flow is OFF by default. ``ui_key_storage_opted_in()``
reads ``OPENCOBOT_ALLOW_UI_KEY_STORAGE``; the UI backend and the
gateway check it before storing or reading a key file. The
``store_key``/``read_key`` primitives here do not check it -- they
are storage, not policy.

Security notes: this module is stdlib-only and imports nothing from
``core.model_gateway`` (no import cycles). It never logs anything --
there is no logging call in this module at all -- so a key value can
never reach a log line through here. Reads fail closed: a missing,
unreadable, or corrupt file returns None, never raises, never logs
the contents.
"""

from __future__ import annotations

import os
import re
import stat
import tempfile
from pathlib import Path

__all__ = ["store_key", "read_key", "key_exists",
           "ui_key_storage_opted_in", "UI_KEY_STORAGE_OPT_IN_ENV"]

_SECRETS_DIRNAME = "secrets"

# Explicit opt-in for the UI key-entry flow (ADR-013, audit PR3).
# ADR-013 is still Proposed and contradicts SECURITY.md invariant 6
# (secrets live only in the OS keychain), so storing a UI-entered key
# in a 0600 file under the state dir is OFF by default until the
# maintainer accepts the design. Set this env var to "1" (or
# "true"/"yes"/"on") on the daemon/UI process to opt in. Both the UI
# backend (``ui.web.WebUIBackend.add_provider``) and the gateway
# fallback (``core.model_gateway.Gateway._headers``) check it, so a
# key is neither stored nor read while the opt-in is off -- fail
# closed. The low-level ``store_key``/``read_key`` primitives below
# do NOT check it: they are storage, not policy; callers that accept
# keys from the UI or the network must check first.
UI_KEY_STORAGE_OPT_IN_ENV = "OPENCOBOT_ALLOW_UI_KEY_STORAGE"
_OPT_IN_VALUES = frozenset({"1", "true", "yes", "on"})


def ui_key_storage_opted_in() -> bool:
    """True only when the operator explicitly opted into file key storage."""
    return os.environ.get(UI_KEY_STORAGE_OPT_IN_ENV, "").strip().lower() \
        in _OPT_IN_VALUES

# Characters allowed in a provider name once it becomes a filename.
# Everything else is stripped; a path separator can therefore never
# survive sanitization, so the result can never escape ``secrets/``.
_ALLOWED_CHARS = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitized_filename(provider_name: str) -> str:
    """Provider name reduced to a safe filename stem.

    Keeps only ``[A-Za-z0-9._-]``. Raises ValueError when nothing
    usable is left (empty, ``.`` or ``..``): those are not safe
    filenames -- ``.``/``..`` would resolve outside ``secrets/``.
    """
    if not isinstance(provider_name, str):
        raise ValueError("provider name must be a string")
    name = _ALLOWED_CHARS.sub("", provider_name)
    if not name or name in (".", ".."):
        raise ValueError(
            f"provider name {provider_name!r} has no safe filename form"
        )
    return name


def _key_path(state_dir: str | Path, provider_name: str) -> Path:
    return Path(state_dir) / _SECRETS_DIRNAME / (
        _sanitized_filename(provider_name) + ".key"
    )


def _secrets_dir(state_dir: str | Path) -> Path:
    """Return ``<state-dir>/secrets``, creating it 0700.

    An existing directory with wider permissions is tightened to
    0700: the keys inside are 0600, but the directory must not let
    another local user list them either.
    """
    secrets_dir = Path(state_dir) / _SECRETS_DIRNAME
    secrets_dir.mkdir(parents=True, exist_ok=True)
    if stat.S_IMODE(secrets_dir.stat().st_mode) != 0o700:
        os.chmod(secrets_dir, 0o700)
    return secrets_dir


def store_key(state_dir: str | Path, provider_name: str, key: str) -> Path:
    """Store ``key`` for ``provider_name``; return the path written.

    Writes atomically (temp file in ``secrets/`` + ``os.replace``),
    file 0600. The key is stored stripped -- a pasted key with a
    trailing newline reads back identically. Rejects empty /
    whitespace-only / non-string keys with ValueError, and rejects
    provider names with no safe filename form. Never logs the key.
    """
    if not isinstance(key, str) or not key.strip():
        raise ValueError("key must be a non-empty string")
    secrets_dir = _secrets_dir(state_dir)
    target = _key_path(state_dir, provider_name)
    cleaned = key.strip()
    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            dir=str(secrets_dir), prefix=".key.", suffix=".tmp"
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(cleaned)
                fh.write("\n")
            os.chmod(tmp_path, 0o600)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        os.replace(tmp_path, target)
        tmp_path = None  # moved: no temp file left to clean up.
        os.chmod(target, 0o600)
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
    return target


def read_key(state_dir: str | Path, provider_name: str) -> str | None:
    """Return the stored key for ``provider_name``, stripped.

    Returns None when the file is missing. A file that cannot be read
    (permissions, I/O error), is not valid UTF-8, or is empty after
    stripping also returns None -- fail closed, never raise, and
    never log the contents.
    """
    try:
        data = _key_path(state_dir, provider_name).read_text(encoding="utf-8")
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    key = data.strip()
    return key or None


def key_exists(state_dir: str | Path, provider_name: str) -> bool:
    """True when a non-empty key file exists for ``provider_name``.

    Implemented via :func:`read_key`, so it exposes nothing about
    the key's contents -- only whether a usable one is stored.
    """
    return read_key(state_dir, provider_name) is not None
