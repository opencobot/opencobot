"""Protected-path deny list (R-031, ADR-014).

Some locations must never be reachable through a tool call, no matter
how wide the capability token is: the OpenCobot state dir (approvals,
``policyd.auth`` / ``daemon.auth``, the audit log, secrets, sessions,
gateway config), the user's SSH/GPG keys, shell rc files and startup
locations, and browser profile dirs (sessions, cookies, stored logins).

The policy engine enforces this list in :meth:`policy.engine.
PolicyEngine.check` — after token-scope containment and after
resolving symlinks/junctions with :meth:`pathlib.Path.resolve`, so a
symlink inside the scope that points at a protected location is still
denied. Because the check lives in the engine, no caller can bypass
it by minting a wide token: the MCP server, the daemon, the CLI and
policyd all funnel through the same ``check()``.

This module is stdlib-only and has no dependency on the engine, so
the engine can import it without a cycle.
"""

from __future__ import annotations

import os
from pathlib import Path

# Shell rc files: writing one is code execution at next login.
_SHELL_RC_NAMES = (
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".tcshrc",
    ".cshrc",
    ".kshrc",
    ".mkshrc",
    ".config/fish/config.fish",
)

# Browser profile dirs (relative to $HOME on POSIX). Sessions, cookies
# and stored logins live here; a tool must never read or write them.
_BROWSER_PROFILE_REL_DIRS = (
    ".mozilla",
    ".config/google-chrome",
    ".config/chromium",
    ".config/BraveSoftware",
    ".config/microsoft-edge",
    ".config/opera",
    "snap/chromium/common/chromium",
    # macOS browser profiles live under ~/Library, not ~/.config.
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Firefox",
    "Library/Application Support/BraveSoftware",
)

# Windows browser profile dirs (relative to %APPDATA% / %LOCALAPPDATA%).
_WINDOWS_BROWSER_REL_DIRS = (
    ("Google", "Chrome", "User Data"),
    ("Chromium", "User Data"),
    ("BraveSoftware", "Brave-Browser", "User Data"),
    ("Microsoft", "Edge", "User Data"),
    ("Mozilla", "Firefox", "Profiles"),
    ("Opera Software", "Opera Stable"),
)


def protected_roots(state_dir: str | Path) -> list[Path]:
    """Directories no tool call may touch, whatever the token allows."""
    home = Path.home()
    roots = [
        # The whole state dir: approvals, policyd.auth, daemon.auth,
        # audit.jsonl, secrets, sessions, gateway config (when the
        # config lives under the state dir). Internal writes (audit
        # appends, snapshots, screenshots) go through code paths that
        # never pass through PolicyEngine.check(), so they are unaffected.
        Path(state_dir),
        # Gateway config lives under the user config dir, not the
        # state dir, on a normal install.
        home / ".config" / "opencobot",
        home / ".ssh",
        home / ".gnupg",
        # Startup locations: a write here is code execution at login.
        home / ".config" / "autostart",
    ]
    roots.extend(home / rel for rel in _BROWSER_PROFILE_REL_DIRS)
    for var in ("APPDATA", "LOCALAPPDATA"):
        base = os.environ.get(var)
        if base:
            roots.extend(Path(base).joinpath(*rel)
                         for rel in _WINDOWS_BROWSER_REL_DIRS)
    startup = os.environ.get("APPDATA")
    if startup:
        roots.append(
            Path(startup) / "Microsoft" / "Windows" / "Start Menu"
            / "Programs" / "Startup")
    # Windows PowerShell profile / module locations and DPAPI/Credential stores.
    roots.append(home / "Documents" / "WindowsPowerShell")
    roots.append(home / "Documents" / "PowerShell")
    for var in ("APPDATA", "LOCALAPPDATA"):
        base = os.environ.get(var)
        if base:
            for rel in (
                ("Microsoft", "Credentials"),
                ("Microsoft", "Protect"),
                ("Microsoft", "Vault"),
            ):
                roots.append(Path(base).joinpath(*rel))
    return roots


def protected_files(state_dir: str | Path) -> list[Path]:  # noqa: ARG001
    """Individual protected files (shell rc files)."""
    home = Path.home()
    return [home / name for name in _SHELL_RC_NAMES]


def is_protected_path(
    path: str | Path,
    state_dir: str | Path,
    base: str | Path | None = None,
) -> str | None:
    """Reason the path is protected, or None when it is not.

    The path is resolved first (:meth:`pathlib.Path.resolve`, which
    follows symlinks — and junctions on Windows — and normalises
    ``..``), and only then compared against the deny list. Relative
    paths resolve against ``base`` (the token's first scope folder,
    matching :meth:`policy.tokens.CapabilityToken.allows_path`), or
    the process working directory when no base is given. A path that
    cannot be resolved fails closed upstream (out of scope), so it is
    reported as not-protected here.
    """
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        anchor = Path(base) if base is not None else Path.cwd()
        candidate = anchor / candidate
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError):
        return None
    for root in protected_roots(state_dir):
        try:
            root_resolved = root.resolve()
        except (OSError, RuntimeError):
            continue
        if resolved == root_resolved or resolved.is_relative_to(root_resolved):
            return f"{resolved} is inside protected directory {root_resolved}"
    for protected in protected_files(state_dir):
        try:
            if resolved == protected.resolve():
                return f"{resolved} is a protected file"
        except (OSError, RuntimeError):
            continue
    return None
