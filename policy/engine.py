"""Policy engine (SPEC §5, ARCHITECTURE §5, SECURITY.md invariants 1-4, 8, 9).

The engine is the only component that decides whether a tool call may
run. The model proposes; this engine -- driven by a short-lived
capability token, taint state, live human approvals and the kill switch
-- authorises. Every decision is written to the tamper-evident audit log.

Permission levels (SPEC §5.1): 0 read/inspect, 1 basic interaction,
2 controlled modification, 3 sensitive (explicit approval), 4 high risk
(strong approval). While tainted (untrusted) data is in context, level
3+ is locked even if an approval exists.

Approvals (R-007, ADR-005) are scoped to exactly one call:
``(token_id, tool_name, permission level, argument hash)``. An
approval granted for ``run_command`` with ``argv=["echo", "hi"]``
authorises nothing else -- not the same tool with different arguments,
and not the same arguments at a different level. The hash is over the
canonical JSON of the arguments, so argument order does not matter and
no raw argument values are stored in the approval record or the audit
log (only the hash).
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import tempfile
import threading
import time
import warnings
from dataclasses import dataclass
from pathlib import Path

from .audit import AuditLog, enforce_state_permissions
from .protected_paths import is_protected_path
from .tokens import CapabilityToken


def _validate_arg_hash(arg_hash: str) -> None:
    """Raise ValueError unless ``arg_hash`` is a 64-char lowercase hex
    SHA-256 digest (the output format of :func:`argument_hash`)."""
    if (
        not isinstance(arg_hash, str)
        or len(arg_hash) != 64
        or any(c not in "0123456789abcdef" for c in arg_hash)
    ):
        raise ValueError(
            "arg_hash must be a 64-character lowercase hex "
            "SHA-256 digest (the output of argument_hash)"
        )


# Defaults for the web UI Settings (ADR-017 §h, General section).
DEFAULT_UI_SETTINGS: dict = {
    "default_mode": "ask",
    "ask_before_online": True,
}
_UI_MODES = frozenset({"look", "ask", "every"})


def argument_hash(args: dict | None) -> str:
    """Stable SHA-256 of the canonical JSON of ``args``.

    ``sort_keys`` + fixed separators make the hash independent of key
    order; ``default=str`` keeps non-JSON values hashable instead of
    crashing the policy check. ``None`` hashes as ``{}``.
    """
    canonical = json.dumps(
        args or {}, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

# Argument keys whose values name filesystem locations. Any of these
# outside the token's scope denies the call.
PATH_ARG_KEYS = frozenset(
    {"path", "source", "destination", "directory", "folder", "file", "cwd"}
)

# Env var that overrides the persisted read-only flag (Phase 2).
# Accepted true values: 1/true/yes/on; false values: 0/false/no/off.
# Anything else is ignored and the persisted flag wins.
READONLY_ENV_VAR = "OPENCOBOT_READONLY"
_READONLY_TRUE = frozenset({"1", "true", "yes", "on"})
_READONLY_FALSE = frozenset({"0", "false", "no", "off"})


def _env_readonly_override() -> bool | None:
    """Read-only override from the environment, or None when unset."""
    raw = os.environ.get(READONLY_ENV_VAR)
    if raw is None:
        return None
    value = raw.strip().lower()
    if value in _READONLY_TRUE:
        return True
    if value in _READONLY_FALSE:
        return False
    return None


@dataclass
class Decision:
    """The outcome of one policy check."""

    allowed: bool
    reason: str
    needs_approval: bool = False


def _default_state_dir() -> Path:
    return Path(os.environ.get("OPENCOBOT_STATE") or "~/.opencobot").expanduser()


_STATE_LOCKS_GUARD = threading.Lock()
_STATE_LOCKS: dict[str, threading.RLock] = {}


def _state_lock(state_dir: Path) -> threading.RLock:
    key = os.path.realpath(str(state_dir))
    with _STATE_LOCKS_GUARD:
        lock = _STATE_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _STATE_LOCKS[key] = lock
        return lock


def _write_json_0600(path: Path, data: object) -> None:
    """Atomically replace ``path`` with ``data`` as JSON, mode 0600."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp"
    )
    tmp = Path(tmp_name)
    fh_owned = False
    try:
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                fh_owned = True
                json.dump(data, f, sort_keys=True)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
        except BaseException:
            if not fh_owned:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _read_json(path: Path, default: object) -> object:
    if not path.exists():
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return default


class PolicyEngine:
    """Enforces tokens, taint, approvals and the kill switch."""

    def __init__(self, state_dir: Path | str | None = None):
        self.state_dir = (
            Path(state_dir) if state_dir is not None else _default_state_dir()
        )
        # R-006: tighten the state dir (0700) and private files (0600)
        # on startup; raises PermissionError if it cannot be done.
        enforce_state_permissions(self.state_dir)
        self._lock = _state_lock(self.state_dir)
        self._killed = False
        self.audit = AuditLog(self.state_dir / "audit.jsonl")

    # -- paths ---------------------------------------------------------
    @property
    def _approvals_path(self) -> Path:
        return self.state_dir / "approvals.json"

    @property
    def _taint_path(self) -> Path:
        return self.state_dir / "taint.json"

    @property
    def _killswitch_path(self) -> Path:
        return self.state_dir / "killswitch"

    @property
    def _readonly_path(self) -> Path:
        return self.state_dir / "readonly.json"

    @property
    def _disabled_tools_path(self) -> Path:
        return self.state_dir / "disabled_tools.json"

    @property
    def _workspaces_path(self) -> Path:
        return self.state_dir / "workspaces.json"

    @property
    def _ui_settings_path(self) -> Path:
        return self.state_dir / "ui_settings.json"

    # -- read-only mode (Phase 2) --------------------------------------
    def set_readonly(self, enabled: bool) -> bool:
        """Persist the read-only flag (0600 JSON, like approvals/taint).

        The flag is read from disk on every check, so a change made here
        (CLI, web UI, daemon) takes effect for the separate policyd
        process immediately, and survives daemon/policyd restarts.
        Returns the new effective persisted value.
        """
        enabled = bool(enabled)
        with self._lock:
            _write_json_0600(self._readonly_path, {"readonly": enabled})
            self.audit.append(
                {"type": "readonly_changed", "readonly": enabled}
            )
            return enabled

    def is_readonly(self) -> bool:
        """Effective read-only state: env var override wins, else the
        persisted flag. Default OFF."""
        override = _env_readonly_override()
        if override is not None:
            return override
        data = _read_json(self._readonly_path, {})
        if isinstance(data, dict):
            return bool(data.get("readonly", False))
        return False

    def readonly_source(self) -> str:
        """Where the effective value comes from: "env" or "file"."""
        return "env" if _env_readonly_override() is not None else "file"

    # -- tokens --------------------------------------------------------
    def issue_token(
        self,
        scope_folders: list[str | Path],
        tools: list[str],
        duration_seconds: int = 600,
        network: bool = False,
    ) -> CapabilityToken:
        """Mint a short-lived capability token."""
        now = time.time()
        return CapabilityToken(
            token_id=secrets.token_hex(16),
            scope_folders=[str(p) for p in scope_folders],
            tools=list(tools),
            network=bool(network),
            expires_at=now + duration_seconds,
            issued_at=now,
        )

    # -- approvals (R-007: level-scoped + argument-bound) -------------
    def approve(
        self,
        token_id: str,
        tool_name: str,
        level: int | None = None,
        args: dict | None = None,
        duration_seconds: int = 600,
    ) -> str:
        """Record a human approval for exactly one call.

        The approval is bound to ``(token_id, tool_name, level,
        argument_hash(args))``. ``level`` and ``args`` must be supplied
        by every caller that wants the approval to match a real check:
        an approval recorded without them (``level=None``) can never
        match, because :meth:`check` always supplies a concrete level
        and arguments — that is fail-closed by design, never a
        wildcard. Only the argument *hash* is stored, never raw args.
        Returns the approval id.
        """
        with self._lock:
            approvals = _read_json(self._approvals_path, [])
            if not isinstance(approvals, list):
                approvals = []
            approval_id = secrets.token_hex(16)
            now = time.time()
            approvals.append(
                {
                    "id": approval_id,
                    "token_id": token_id,
                    "tool_name": tool_name,
                    "level": level,
                    "arg_hash": argument_hash(args),
                    "issued_at": now,
                    "expires_at": now + duration_seconds,
                }
            )
            _write_json_0600(self._approvals_path, approvals)
            return approval_id

    def approve_with_hash(
        self,
        token_id: str,
        tool_name: str,
        level: int | None = None,
        arg_hash: str = "",
        duration_seconds: int = 600,
    ) -> str:
        """Record a human approval for exactly one call, by argument hash.

        NEW /policy entry point for the web UI "Waiting for you" inbox:
        this is the re-approval path for audit ``policy_decision``
        entries whose raw args were never stored (R-007/R-024) — only
        the argument hash is in the audit log, so the exact call can
        only be re-approved from that hash, not from args.

        The binding is identical to :meth:`approve`: the approval is
        bound to ``(token_id, tool_name, level, arg_hash)`` and matches
        a later :meth:`check` only when ``argument_hash(args)`` equals
        the supplied hash. Only the hash is stored, never raw args.

        ``arg_hash`` must be exactly the output format of
        :func:`argument_hash`: a 64-character lowercase hex SHA-256
        digest. Anything else raises ``ValueError`` — an approval
        recorded with a hash that can never match a real check would
        be a silent no-op, so it is rejected here, never recorded.
        Returns the approval id.
        """
        _validate_arg_hash(arg_hash)
        with self._lock:
            approvals = _read_json(self._approvals_path, [])
            if not isinstance(approvals, list):
                approvals = []
            approval_id = secrets.token_hex(16)
            now = time.time()
            approvals.append(
                {
                    "id": approval_id,
                    "token_id": token_id,
                    "tool_name": tool_name,
                    "level": level,
                    "arg_hash": arg_hash,
                    "issued_at": now,
                    "expires_at": now + duration_seconds,
                }
            )
            _write_json_0600(self._approvals_path, approvals)
            return approval_id

    def revoke_approval(self, approval_id: str) -> bool:
        """Remove an approval by id; True when one was removed."""
        with self._lock:
            approvals = _read_json(self._approvals_path, [])
            if not isinstance(approvals, list):
                return False
            kept = [a for a in approvals if a.get("id") != approval_id]
            if len(kept) == len(approvals):
                return False
            _write_json_0600(self._approvals_path, kept)
            return True

    def has_approval(
        self,
        token_id: str,
        tool_name: str,
        level: int | None = None,
        args: dict | None = None,
    ) -> bool:
        """True when a live approval exists for the exact call.

        Matches ``(token_id, tool_name, level, argument_hash(args))``
        and an unexpired ``expires_at``. A different level, different
        arguments, a different token or a different tool does not
        match; neither does an approval recorded without a level.
        """
        approvals = _read_json(self._approvals_path, [])
        if not isinstance(approvals, list):
            return False
        now = time.time()
        wanted = argument_hash(args)
        return any(
            a.get("token_id") == token_id
            and a.get("tool_name") == tool_name
            and a.get("level") == level
            and a.get("arg_hash") == wanted
            and float(a.get("expires_at", 0)) > now
            for a in approvals
        )

    # -- taint ---------------------------------------------------------
    def mark_tainted(self, token_id: str) -> None:
        """Tag a token's context as tainted (untrusted data seen)."""
        with self._lock:
            taint = _read_json(self._taint_path, {})
            if not isinstance(taint, dict):
                taint = {}
            taint[token_id] = {"tainted_at": time.time()}
            _write_json_0600(self._taint_path, taint)

    def clear_taint(self, token_id: str) -> None:
        """Clear the taint flag for a token."""
        with self._lock:
            taint = _read_json(self._taint_path, {})
            if not isinstance(taint, dict) or token_id not in taint:
                return
            del taint[token_id]
            _write_json_0600(self._taint_path, taint)

    def is_tainted(self, token_id: str) -> bool:
        """True when the token is currently flagged tainted."""
        taint = _read_json(self._taint_path, {})
        return isinstance(taint, dict) and token_id in taint

    # -- kill switch ---------------------------------------------------
    def set_kill(self, killed: bool) -> None:
        """Engage (True) or release (False) the kill switch."""
        with self._lock:
            self._killed = bool(killed)
            if killed:
                self._killswitch_path.write_text("killed\n", encoding="utf-8")
            else:
                self._killswitch_path.unlink(missing_ok=True)

    def is_killed(self) -> bool:
        """True when the kill switch is engaged (file or in-memory flag)."""
        return self._killed or self._killswitch_path.exists()

    # -- Settings changes (ADR-017 rule 1) ------------------------------
    def record_settings_change(
        self, action: str, details: dict | None = None
    ) -> dict:
        """Append a ``settings_changed`` audit event and return it.

        Every web UI Settings change goes through policyd and lands
        here, so a change is policyd-mediated and audited by
        construction. ``action`` names the change (e.g.
        ``"ui_setting_changed"``); ``details`` carries names/ids only.

        Callers must NEVER pass secret values in ``details`` — no
        keys, tokens, passwords or other credential material, only
        the names/ids of what changed (e.g. a setting key, a tool
        name, a workspace path). The audit log is append-only and
        readable by the operator, so anything recorded here is
        recorded forever.
        """
        if not isinstance(action, str) or not action.strip():
            raise ValueError("action must be a non-empty string")
        if details is not None and not isinstance(details, dict):
            raise ValueError("details must be a dict if given")
        entry = dict(details or {})
        entry["type"] = "settings_changed"
        entry["action"] = action
        return self.audit.append(entry)

    def _policy_decision_entry(
        self,
        token_id: str,
        tool_name: str,
        level: int | None,
        arg_hash: str,
        reason: str,
    ) -> dict:
        """Append a ``policy_decision`` denial with exactly the shape
        :meth:`check` appends (same keys), and return the stored entry."""
        return self.audit.append(
            {
                "type": "policy_decision",
                "tool": tool_name,
                "level": level,
                "arg_hash": arg_hash,
                "allowed": False,
                "reason": reason,
                "needs_approval": True,
                "token_id": token_id,
                "tainted": False,
                "network_call": False,
                "token_network": False,
            }
        )

    def deny_request(
        self,
        token_id: str,
        tool_name: str,
        level: int | None,
        arg_hash: str,
    ) -> dict:
        """Record a human denial of a pending call (ADR-017 rule 5).

        Appends the ``policy_decision`` denial above, so the denied
        item drops out of the UI's derived pending list
        (``pending_approvals()`` reads ``policy_decision`` entries
        with ``needs_approval=True`` and ``allowed=False``). ``arg_hash``
        is validated exactly like :meth:`approve_with_hash` — a hash
        that :func:`argument_hash` could never produce is a
        ``ValueError``, never a recorded denial. Returns the stored entry.
        """
        _validate_arg_hash(arg_hash)
        return self._policy_decision_entry(
            token_id, tool_name, level, arg_hash, "denied by operator"
        )

    def record_approval_needed(
        self,
        token_id: str,
        tool_name: str,
        level: int,
        args: dict | None,
    ) -> dict:
        """Record that "every" mode needs approval for a change.

        Used by the orchestrator's "every" mode: each integrate waits
        for the exact approval of its call, and this denial-shaped
        ``policy_decision`` entry is what surfaces the wait in the
        UI's derived pending list. Same shape as :meth:`deny_request`,
        with the "every"-mode reason. Returns the stored entry.
        """
        return self._policy_decision_entry(
            token_id,
            tool_name,
            level,
            argument_hash(args),
            "mode 'every' requires approval for every change",
        )

    # -- disabled tools (ADR-017 rule 2) --------------------------------
    def _read_disabled_tools(self) -> list[str]:
        data = _read_json(self._disabled_tools_path, [])
        if not isinstance(data, list):
            return []
        return sorted({t for t in data if isinstance(t, str) and t.strip()})

    def set_tool_disabled(self, tool_name: str, disabled: bool) -> dict:
        """Disable (True) or re-enable (False) a tool in Settings.

        A Settings toggle only adds or removes a tool from this set;
        it can only make the agent MORE restricted, never raise a
        tool above its registered level. ``tool_name`` must be a
        non-empty string naming a registered tool (``ValueError``
        otherwise — the web UI backend validates against the same
        registry, and the engine re-checks so a forged request
        cannot disable, or claim to disable, a tool that does not
        exist). Stored sorted in ``disabled_tools.json`` (0600,
        atomic write) and audited as a ``settings_changed`` event.
        Returns ``{"tool": ..., "disabled": ...}``.
        """
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError("tool_name must be a non-empty string")
        tool_name = tool_name.strip()
        try:
            from tools.definitions import get_tool
        except Exception:
            get_tool = None
        if get_tool is not None:
            try:
                get_tool(tool_name)
            except KeyError:
                raise ValueError(f"unknown tool: {tool_name}") from None
        disabled = bool(disabled)
        with self._lock:
            current = set(self._read_disabled_tools())
            if disabled:
                current.add(tool_name)
            else:
                current.discard(tool_name)
            _write_json_0600(self._disabled_tools_path, sorted(current))
            self.audit.append(
                {
                    "type": "settings_changed",
                    "action": "tool_disabled" if disabled else "tool_enabled",
                    "tool": tool_name,
                }
            )
            return {"tool": tool_name, "disabled": disabled}

    def is_tool_disabled(self, tool_name: str) -> bool:
        """True when ``tool_name`` is in the disabled set.

        A missing or corrupt ``disabled_tools.json`` reads as "not
        disabled" — never raises, so a damaged Settings file cannot
        wedge every policy check.
        """
        if not isinstance(tool_name, str):
            return False
        try:
            return tool_name in self._read_disabled_tools()
        except Exception:
            return False

    def list_disabled_tools(self) -> list[str]:
        """Sorted disabled tool names; ``[]`` when the file is missing
        or corrupt."""
        try:
            return self._read_disabled_tools()
        except Exception:
            return []

    # -- workspaces (ADR-017 stored operator grant) ----------------------
    def _read_workspaces(self) -> list[dict]:
        data = _read_json(self._workspaces_path, [])
        if not isinstance(data, list):
            return []
        return [
            w for w in data
            if isinstance(w, dict)
            and isinstance(w.get("path"), str)
            and w.get("access") in ("read-only", "read-write")
        ]

    def list_workspaces(self) -> list[dict]:
        """Stored operator-granted workspace roots.

        Each entry is ``{"path": <resolved str>,
        "access": "read-only" | "read-write"}``. Missing or corrupt
        file reads as ``[]`` — never raises.
        """
        try:
            return self._read_workspaces()
        except Exception:
            return []

    def set_workspace(self, path: str, access: str) -> dict:
        """Add or update a workspace root (stored operator grant).

        ``access`` must be ``"read-only"`` or ``"read-write"`` and
        ``path`` must exist and be a directory (``ValueError``
        otherwise); symlinks are resolved, and upsert is by resolved
        path. Written atomically (0600) and audited as a
        ``settings_changed`` event (``"workspace_added"`` for a new
        root, ``"workspace_access_changed"`` for an access change).
        Returns the stored entry ``{"path": ..., "access": ...}``.
        """
        if access not in ("read-only", "read-write"):
            raise ValueError('access must be "read-only" or "read-write"')
        candidate = Path(path) if isinstance(path, (str, Path)) else None
        if candidate is None or not candidate.is_dir():
            raise ValueError("path must exist and be a directory")
        resolved = str(candidate.resolve())
        with self._lock:
            workspaces = self._read_workspaces()
            existing = next(
                (w for w in workspaces if w.get("path") == resolved), None
            )
            action = (
                "workspace_access_changed" if existing is not None
                else "workspace_added"
            )
            if existing is not None:
                existing["access"] = access
            else:
                workspaces.append({"path": resolved, "access": access})
            _write_json_0600(self._workspaces_path, workspaces)
            self.audit.append(
                {
                    "type": "settings_changed",
                    "action": action,
                    "path": resolved,
                    "access": access,
                }
            )
            return {"path": resolved, "access": access}

    def remove_workspace(self, path: str) -> bool:
        """Remove a workspace root by resolved path.

        Appends a ``settings_changed`` event (``"workspace_removed"``)
        only when something was actually removed. Returns True iff a
        root was removed.
        """
        try:
            resolved = str(Path(path).resolve())
        except (OSError, RuntimeError, TypeError):
            return False
        with self._lock:
            workspaces = self._read_workspaces()
            kept = [w for w in workspaces if w.get("path") != resolved]
            if len(kept) == len(workspaces):
                return False
            _write_json_0600(self._workspaces_path, kept)
            self.audit.append(
                {
                    "type": "settings_changed",
                    "action": "workspace_removed",
                    "path": resolved,
                }
            )
            return True

    def is_readonly_root(self, path: str) -> bool:
        """True when ``path`` sits under a read-only workspace root.

        Longest-prefix root wins: a more-specific read-write root
        under a read-only root wins for paths under it (and vice
        versa). Paths under no workspace root are not read-only.
        Never raises.
        """
        try:
            resolved = Path(path).expanduser().resolve()
        except (OSError, RuntimeError, TypeError):
            return False
        best: dict | None = None
        best_depth = -1
        for workspace in self.list_workspaces():
            try:
                root = Path(workspace["path"])
            except (KeyError, TypeError):
                continue
            if resolved == root or resolved.is_relative_to(root):
                depth = len(root.parts)
                if depth > best_depth:
                    best = workspace
                    best_depth = depth
        return best is not None and best.get("access") == "read-only"

    # -- UI settings (ADR-017 §h, General) -------------------------------
    def get_ui_settings(self) -> dict:
        """Current UI settings; defaults when the file is missing or
        corrupt: ``{"default_mode": "ask", "ask_before_online": True}``."""
        data = _read_json(self._ui_settings_path, {})
        settings = dict(DEFAULT_UI_SETTINGS)
        if isinstance(data, dict):
            for key in DEFAULT_UI_SETTINGS:
                if key in data:
                    settings[key] = data[key]
        return settings

    def set_ui_setting(self, key: str, value) -> dict:
        """Set one UI setting (policyd-mediated, audited).

        ``key`` must be ``"default_mode"`` (one of ``"look"`` /
        ``"ask"`` / ``"every"``) or ``"ask_before_online"`` (a bool);
        anything else raises ``ValueError``. Merges into the stored
        dict, writes atomically (0600), appends a ``settings_changed``
        audit event, and returns the full settings dict.
        """
        if key not in DEFAULT_UI_SETTINGS:
            raise ValueError(
                'key must be "default_mode" or "ask_before_online"'
            )
        if key == "default_mode" and value not in _UI_MODES:
            raise ValueError('default_mode must be "look", "ask" or "every"')
        if key == "ask_before_online" and not isinstance(value, bool):
            raise ValueError("ask_before_online must be a bool")
        with self._lock:
            settings = self.get_ui_settings()
            settings[key] = value
            _write_json_0600(self._ui_settings_path, settings)
            self.audit.append(
                {
                    "type": "settings_changed",
                    "action": "ui_setting_changed",
                    "key": key,
                    "value": value,
                }
            )
            return settings

    # -- the check -----------------------------------------------------
    def _readonly_workspace_arg(
        self, token: CapabilityToken | None, args: dict
    ) -> str | None:
        """Description of the first path arg under a read-only
        workspace root, or None.

        Same path-arg extraction and resolution as
        :meth:`_protected_path_arg`: relative paths resolve against
        the token's first scope folder, symlinks are resolved before
        the comparison, so a symlink inside a read-write area that
        points into a read-only workspace is still denied.
        """
        base = None
        if token is not None and token.scope_folders:
            base = token.scope_folders[0]
        for key, value in (args or {}).items():
            if key not in PATH_ARG_KEYS:
                continue
            candidates = value if isinstance(value, (list, tuple)) else [value]
            for candidate in candidates:
                if isinstance(candidate, (str, Path)) and candidate != "":
                    target = Path(candidate).expanduser()
                    if not target.is_absolute():
                        anchor = Path(base) if base is not None else Path.cwd()
                        target = anchor / target
                    try:
                        resolved = target.resolve()
                    except (OSError, RuntimeError):
                        continue
                    if self.is_readonly_root(resolved):
                        return f"{key}={candidate}: workspace is read-only"
        return None

    def _protected_path_arg(
        self, token: CapabilityToken | None, args: dict
    ) -> str | None:
        """Description of the first protected path arg, or None.

        R-031 / ADR-014: the protected-path deny list
        (:mod:`policy.protected_paths`) applies regardless of token
        scope — even a token scoped over the state dir or $HOME cannot
        touch the audit log, auth tokens, SSH keys, shell rc files or
        browser profiles. Paths resolve against the token's first
        scope folder (same rule as :meth:`CapabilityToken.allows_path`)
        and are then realpath-resolved, so a symlink inside the scope
        that points at a protected location is still denied.
        """
        base = None
        if token is not None and token.scope_folders:
            base = token.scope_folders[0]
        for key, value in (args or {}).items():
            if key not in PATH_ARG_KEYS:
                continue
            candidates = value if isinstance(value, (list, tuple)) else [value]
            for candidate in candidates:
                if isinstance(candidate, (str, Path)) and candidate != "":
                    reason = is_protected_path(
                        candidate, self.state_dir, base=base
                    )
                    if reason is not None:
                        return f"{key}={candidate}: {reason}"
        return None

    def _path_args_outside_scope(
        self, token: CapabilityToken, args: dict
    ) -> str | None:
        """Name of the first out-of-scope path arg, or None."""
        for key, value in (args or {}).items():
            if key not in PATH_ARG_KEYS:
                continue
            candidates = value if isinstance(value, (list, tuple)) else [value]
            for candidate in candidates:
                if isinstance(candidate, (str, Path)) and candidate != "":
                    if not token.allows_path(candidate):
                        return key
        return None

    def check(
        self,
        token: CapabilityToken | None,
        tool_name: str,
        level: int,
        args: dict | None = None,
        tainted: bool = False,
        network_call: bool = False,
    ) -> Decision:
        """Decide whether ``tool_name`` at ``level`` may run under ``token``.

        Rules, in order: kill switch; disabled tool (ADR-017 rule 2);
        read-only mode (level 1+ denied);
        token present and unexpired; tool in token; every path-like
        argument inside token scope; no path-like argument may name a
        protected path (R-031 — enforced regardless of token scope,
        after symlink/junction resolution); level 1+ calls whose
        path-like arguments fall under a read-only workspace root
        (ADR-017, longest-prefix root wins); network calls need a token
        with ``network=True`` (default False — fail closed); tainted
        context locks level 3+; levels 3 and 4 need a live approval;
        levels 0-2 are allowed in scope.

        ``network_call`` says whether *this* call performs network
        access (see ``tools.definitions.is_network_call``); callers
        must compute it from the tool and arguments, never from the
        model. A network call with a network=False token is denied
        even when it would otherwise be allowed.
        """
        args = args or {}
        effective_tainted = bool(tainted) or (
            token is not None and self.is_tainted(token.token_id)
        )

        if self.is_killed():
            decision = Decision(False, "kill switch active")
        elif self.is_tool_disabled(tool_name):
            # ADR-017 rule 2: a disabled tool is denied (audited)
            # before any other rule except the kill switch — at every
            # level, including level 0.
            decision = Decision(False, "tool disabled in Settings")
        elif self.is_readonly() and level >= 1:
            decision = Decision(False, "read-only mode")
        elif token is None:
            decision = Decision(False, "no capability token")
        elif token.is_expired():
            decision = Decision(False, "capability token expired")
        elif not token.allows_tool(tool_name):
            decision = Decision(False, "tool not allowed by capability token")
        elif self._path_args_outside_scope(token, args) is not None:
            decision = Decision(False, "outside capability token scope")
        elif (protected := self._protected_path_arg(token, args)) is not None:
            decision = Decision(False, f"protected path: {protected}")
        elif level >= 1 and (
            (ws_arg := self._readonly_workspace_arg(token, args)) is not None
        ):
            # ADR-017: level 1+ calls whose path arguments fall under
            # a read-only workspace root are denied; level 0 is
            # unaffected, and the longest-prefix root wins.
            decision = Decision(False, "workspace is read-only")
        elif network_call and not token.network:
            decision = Decision(
                False, "network access not allowed by capability token"
            )
        elif effective_tainted and level >= 3:
            decision = Decision(False, "tainted context: level 3+ locked")
        elif level == 4:
            if self.has_approval(token.token_id, tool_name, level, args):
                decision = Decision(True, "allowed")
            else:
                decision = Decision(
                    False, "level 4 requires approval", needs_approval=True
                )
        elif level == 3:
            if self.has_approval(token.token_id, tool_name, level, args):
                decision = Decision(True, "allowed")
            else:
                decision = Decision(
                    False, "level 3 requires approval", needs_approval=True
                )
        elif level in (0, 1, 2):
            decision = Decision(True, "allowed")
        else:
            decision = Decision(False, f"invalid permission level: {level}")

        # Audit every decision, including denials (invariant 8). The
        # audit records the argument hash, never raw arguments, so a
        # sensitive path or command line is not copied into the log.
        self.audit.append(
            {
                "type": "policy_decision",
                "tool": tool_name,
                "level": level,
                "arg_hash": argument_hash(args),
                "allowed": decision.allowed,
                "reason": decision.reason,
                "needs_approval": decision.needs_approval,
                "token_id": token.token_id if token is not None else None,
                "tainted": effective_tainted,
                "network_call": bool(network_call),
                "token_network": bool(token.network) if token is not None else False,
            }
        )
        return decision
