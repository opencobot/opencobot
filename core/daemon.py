"""Daemon: authenticated Unix-socket JSON-lines server for the core.

Listens on ``state_dir/daemon.sock`` (POSIX) and on
``\\\\.\\pipe\\opencobot-daemon`` (Windows, ``ctypes`` listener with
a current-user + Administrators DACL, ADR-010); every
request line must carry the token from ``state_dir/daemon.auth``
(0600, generated once and reused). The daemon owns the Runtime and
the Model Gateway, but policy decisions always go through a
PolicyClient talking to the separate ``policyd`` process -- if
policyd is unreachable, ``run_tool`` is refused rather than falling
back to an in-process policy (ARCHITECTURE.md section 2).

Windows note: serving on a named pipe is implemented in
:mod:`core.transport` (``ctypes`` ``CreateNamedPipeW`` with a
current-user + Administrators DACL, ADR-010), mock-verified on
Linux; it still needs live verification on a Windows host
(docs/WINDOWS_TESTING.md §6) before it counts as proven. The
JSON-lines protocol is shared with policyd via :mod:`core.transport`.

Run: ``python -m core.daemon --state-dir DIR`` (or ``python -m core``).

Allowed roots (R-031 / ADR-014): the daemon only serves tool calls
whose capability token is scoped inside the operator-granted roots
(``--allowed-root`` / ``OPENCOBOT_ALLOWED_ROOTS``, default: the
working directory only). A client token scoped outside those roots
is refused before policyd is even consulted — a client cannot grant
itself a wider scope than the operator gave the daemon at startup.
Restart the daemon with ``--allowed-root <workspace>`` (or set the
env var) to serve another workspace.

Ops (every request: ``{"auth": <daemon token>, "op": ...}``):
``status``, ``readonly_get``/``readonly_set``, ``list_tools``,
``run_tool`` (policy-gated, needs policyd), ``kill``/``unkill``,
``gateway_status``, and the orchestrator ops (ADR-011): 
``orchestrator_run`` (synchronous; needs policyd, like ``run_tool``),
``orchestrator_run_async`` (returns a run_id immediately, runs on a
worker thread; ADR-017), ``orchestrator_stop`` (sets a run's stop
event, or every running run's), ``orchestrator_status`` (read-only
memory read, no policyd needed; also reports the async registry),
``orchestrator_retry`` (needs policyd). The orchestrator ops build
an :class:`core.orchestrator.Orchestrator` on this daemon's Gateway
+ a Runtime over the same PolicyClient as ``run_tool`` — so every
check and integration inside a run is policyd-authorized exactly as
a direct ``run_tool`` call would be. No second authorization path.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import signal
import socket
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .memory import default_state_dir
from .model_gateway import Gateway
from .runtime import Runtime
from .transport import (
    DAEMON_PIPE_PATH,
    NamedPipeListener,
    NamedPipeTransport,
    TransportNotAvailableError,
    UnixSocketTransport,
    decode_message,
    is_windows,
    send_message,
)
from cli._compat import resolve_allowed_roots  # noqa: E402  (stdlib-only module)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _stored_workspace_roots(state_dir: Path) -> list[str]:
    """Workspace paths stored in ``<state_dir>/workspaces.json`` (ADR-017).

    Best effort: a missing, corrupt, or non-list file is ignored, as
    are entries without a string ``"path"``. Each path is resolved so
    it joins the daemon's operator-granted roots. A workspace added
    while the daemon runs takes effect after a daemon restart — the
    web UI says so plainly.
    """
    try:
        data = json.loads(
            (Path(state_dir) / "workspaces.json").read_text(
                encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    roots: list[str] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        path = entry.get("path")
        if not isinstance(path, str) or not path:
            continue
        try:
            roots.append(str(Path(path).expanduser().resolve()))
        except (OSError, RuntimeError):
            roots.append(path)
    return roots


def _token_scope_folders(token: Any) -> list[str]:
    """Scope folders carried by a client-supplied token (dict or object)."""
    folders: Any = None
    if isinstance(token, dict):
        for key in ("scope_folders", "folders", "allowed_roots",
                    "allowed_folders", "scope", "roots"):
            value = token.get(key)
            if isinstance(value, (list, tuple)):
                folders = value
                break
            if isinstance(value, (str, Path)):
                folders = [value]
                break
    else:
        for key in ("scope_folders", "folders", "allowed_roots",
                    "allowed_folders", "scope", "roots"):
            value = getattr(token, key, None)
            if isinstance(value, (list, tuple)):
                folders = value
                break
            if isinstance(value, (str, Path)):
                folders = [value]
                break
    if not folders:
        return []
    return [str(f) for f in folders if isinstance(f, (str, Path)) and str(f)]


def _load_registry() -> dict:
    """Best-effort import of the tool registry (may not exist yet)."""
    try:
        from tools.definitions import TOOLS  # type: ignore[import-not-found]

        return dict(TOOLS) if isinstance(TOOLS, dict) else {}
    except Exception:
        return {}


def _load_auth_token(state_dir: Path) -> str:
    """Read the daemon auth token, generating and storing it once (0600)."""
    auth_path = state_dir / "daemon.auth"
    try:
        token = auth_path.read_text(encoding="utf-8").strip()
        if token:
            return token
    except FileNotFoundError:
        pass
    token = secrets.token_hex(32)
    try:
        fd = os.open(auth_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        existing = auth_path.read_text(encoding="utf-8").strip()
        if existing:
            return existing
        # Empty pre-existing file must never yield an empty-string bearer token.
        fd = os.open(auth_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, token.encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.chmod(auth_path, 0o600)
    except OSError:
        pass
    return token


def _read_daemon_auth(state_dir: Path) -> str | None:
    """Read the daemon auth token WITHOUT generating one.

    ``daemon.auth`` holds either the raw token or a JSON object
    (``token``/``auth``/``secret``). Never generates: a query must
    not create credentials for a daemon that is not running (that is
    :func:`_load_auth_token`'s job, at daemon startup). The CLI's
    copy of this reader used to live in cli/opencobot_cli.py; it
    moved here so the query below and the CLI share one reader.
    """
    auth_path = Path(state_dir) / "daemon.auth"
    if not auth_path.exists():
        return None
    raw = auth_path.read_text(encoding="utf-8").strip()
    if not raw:
        return None
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return data.get("token") or data.get("auth") or data.get("secret")
    except ValueError:
        pass
    return raw


def query_daemon(state_dir, op, timeout=3.0) -> dict | None:
    """Send one JSON request to the daemon over its live transport.

    POSIX: Unix socket ``state_dir/daemon.sock``; Windows: named
    pipe ``\\\\.\\pipe\\opencobot-daemon``. The JSON-lines protocol
    (and the auth token from ``daemon.auth``) is identical on both —
    see :mod:`core.transport`. Returns the reply dict, or None when
    the daemon is unreachable or the reply is invalid. On Windows
    the pipe open has no timeout (a known transport limitation);
    the call still returns promptly when no daemon is listening.
    The CLI, doctor and web UI all share this one query path.
    """
    state_dir = Path(state_dir)
    auth = _read_daemon_auth(state_dir)
    request = {"op": op}
    if auth:
        request["auth"] = auth
    try:
        if is_windows():
            stream = NamedPipeTransport(DAEMON_PIPE_PATH).connect()
        else:
            sock_path = state_dir / "daemon.sock"
            if not sock_path.exists():
                return None
            stream = UnixSocketTransport(sock_path, timeout=timeout).connect()
    except TransportNotAvailableError:
        return None
    try:
        with stream:
            send_message(stream, request)
            raw = stream.readline()
    except OSError:
        return None
    if not raw:
        return None
    try:
        return decode_message(raw)
    except ValueError:
        return None


def daemon_reachable(state_dir, timeout=1.0) -> bool:
    """True if a daemon answers on its live transport.

    A bare connect (no request, no auth): POSIX checks the Unix
    socket, Windows the named pipe. A stale socket file with no
    listener behind it counts as NOT reachable — unlike a bare
    ``Path.exists()`` check, which would lie about it. Never raises.
    """
    state_dir = Path(state_dir)
    try:
        if is_windows():
            stream = NamedPipeTransport(DAEMON_PIPE_PATH).connect()
        else:
            stream = UnixSocketTransport(
                state_dir / "daemon.sock", timeout=timeout).connect()
    except TransportNotAvailableError:
        return False
    except OSError:
        return False
    try:
        stream.close()
    except Exception:
        pass
    return True


_CHAT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SENSITIVITY_RANK = {"public": 0, "personal": 1, "secret": 2}
_MAX_RAM_CHAT_TURNS = 10


def _clean_chat_id(raw: Any) -> str | None:
    """Validate optional client-supplied conversation id (metadata only)."""
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError("chat_id must be a string")
    value = raw.strip()
    if not value:
        return None
    if not _CHAT_ID_RE.match(value):
        raise ValueError(
            "chat_id must be 1-64 alphanumeric, '-' or '_' characters")
    return value


def _visible_chat_history(turns: list[dict], sensitivity: str) -> list[dict]:
    """Return prior RAM-only turns allowed under the current sensitivity level."""
    cur_rank = _SENSITIVITY_RANK.get(sensitivity, 2)
    return [
        dict(t)
        for t in turns[-6:]
        if isinstance(t, dict)
        and _SENSITIVITY_RANK.get(str(t.get("sensitivity") or "secret"), 2)
        <= cur_rank
    ]


def _summarize_chat_reply(outputs: object, summary: dict) -> str:
    """Build concise volatile assistant text for follow-up context in RAM."""
    if isinstance(outputs, list):
        texts = [
            str(o.get("text") or "").strip()
            for o in outputs
            if isinstance(o, dict) and str(o.get("text") or "").strip()
        ]
        if texts:
            return "\n\n".join(texts)
    integrated = summary.get("integrated") if isinstance(summary, dict) else None
    if isinstance(integrated, list) and integrated:
        return "Integrated files: " + ", ".join(str(p) for p in integrated)
    err = summary.get("error") if isinstance(summary, dict) else None
    if err:
        return f"Run ended with status: {err}"
    return ""


class Daemon:
    """Unix-socket server fronting Runtime + Gateway + PolicyClient."""

    def __init__(
        self,
        state_dir: str | Path | None = None,
        registry: dict | None = None,
        gateway: Gateway | None = None,
        allowed_roots: list[str | Path] | None = None,
    ):
        self.state_dir = Path(state_dir) if state_dir is not None else default_state_dir()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        # Async run registry (ADR-017): run_id -> entry. Entries are
        # kept after the run finishes (the summary is also in Memory
        # via Orchestrator._record_run); the public view in
        # _public_run() strips the orchestrator object + stop event.
        self._runs: dict[str, dict] = {}
        # Volatile per-conversation turn history in daemon RAM only (R-026).
        self._chat_history: dict[str, list[dict]] = {}
        self._runs_lock = threading.Lock()
        # R-031: the operator's grant, fixed at startup — default is
        # the working directory only. Client tokens scoped outside
        # these roots are refused (see _token_within_allowed_roots).
        # ADR-017: workspaces stored in workspaces.json join the
        # startup roots (dedupe via resolve_allowed_roots' sorted
        # set); a workspace added while the daemon runs takes effect
        # after a daemon restart.
        stored_roots = _stored_workspace_roots(self.state_dir)
        explicit = [str(p) for p in allowed_roots] if allowed_roots else []
        self.allowed_roots = resolve_allowed_roots(
            explicit + stored_roots or None)
        self.sock_path = self.state_dir / "daemon.sock"
        # Windows address (unused on POSIX; the live transport there is
        # the socket above). Kept as the pipe path so callers can tell
        # which transport this platform would use.
        self.pipe_path = DAEMON_PIPE_PATH
        self.auth_token = _load_auth_token(self.state_dir)
        self.registry = dict(registry) if registry is not None else _load_registry()
        self._custom_gateway = gateway is not None
        self.gateway = gateway if gateway is not None else Gateway(state_dir=self.state_dir)
        self._policy_client_obj: Any = None
        self._policy_client_tried = False
        self._stop = threading.Event()
        self._listener: socket.socket | None = None

    # -- policy client ---------------------------------------------------

    def _policy_client(self) -> Any | None:
        """Lazily construct PolicyClient; None if the module is absent."""
        if self._policy_client_tried:
            return self._policy_client_obj
        self._policy_client_tried = True
        try:
            from policy.client import PolicyClient  # type: ignore[import-not-found]

            self._policy_client_obj = PolicyClient(self.state_dir)
        except Exception:
            self._policy_client_obj = None
        return self._policy_client_obj

    def _policyd_reachable(self) -> bool:
        """True only if a live policyd answers through the PolicyClient."""
        client = self._policy_client()
        if client is None:
            return False
        # A configured socket path that does not exist means policyd is down.
        # Named-pipe addresses (``\\.\pipe\...``) are not files: never
        # probe them with Path.exists() — liveness is decided by the
        # status() call below, not by the filesystem.
        for attr in ("socket_path", "sock_path", "policyd_socket", "socket"):
            path = getattr(client, attr, None)
            if isinstance(path, str) and path.startswith("\\\\.\\pipe\\"):
                continue
            if isinstance(path, (str, Path)) and path:
                if not Path(path).exists():
                    return False
        for method in ("ping", "status", "is_killed"):
            fn = getattr(client, method, None)
            if callable(fn):
                try:
                    result = fn()
                except Exception:
                    return False
                if isinstance(result, dict):
                    if "reachable" in result:
                        return bool(result["reachable"])
                    return True
                return True
        return False

    def _policyd_killed(self) -> bool:
        client = self._policy_client()
        if client is None:
            return False
        is_killed = getattr(client, "is_killed", None)
        if callable(is_killed):
            try:
                return bool(is_killed())
            except Exception:
                return False
        status = getattr(client, "status", None)
        if callable(status):
            try:
                result = status()
                if isinstance(result, dict):
                    return bool(result.get("killed", False))
            except Exception:
                return False
        return False

    # -- allowed roots (R-031 / ADR-014) --------------------------------
    def _token_within_allowed_roots(self, token: Any) -> str | None:
        """First token scope folder outside the allowed roots, or None.

        The daemon serves only tokens whose whole scope fits inside
        the operator-granted roots it was started with. A token with
        no scope folders carries no filesystem access, so there is
        nothing to refuse here (the policy check denies its path
        calls anyway). Scope folders are resolved before comparison,
        so a symlinked scope cannot smuggle in an outside directory.
        """
        for folder in _token_scope_folders(token):
            try:
                resolved = Path(folder).expanduser().resolve()
            except (OSError, RuntimeError):
                return folder
            if not any(
                resolved == Path(root) or resolved.is_relative_to(root)
                for root in (Path(r) for r in self.allowed_roots)
            ):
                return folder
        workdir = (
            token.get("workdir")
            if isinstance(token, dict)
            else getattr(token, "workdir", None)
        )
        if isinstance(workdir, (str, Path)) and str(workdir):
            wstr = str(workdir)
            try:
                resolved_wd = Path(workdir).expanduser().resolve()
            except (OSError, RuntimeError):
                return wstr
            if not any(
                resolved_wd == Path(root) or resolved_wd.is_relative_to(root)
                for root in (Path(r) for r in self.allowed_roots)
            ):
                return wstr
        return None

    # -- read-only mode (Phase 2) ----------------------------------------
    def _readonly_env_override(self) -> bool | None:
        """The OPENCOBOT_READONLY override, read directly.

        Mirrors ``policy.engine._env_readonly_override`` (same variable
        name and truthy/falsy sets) so the fallback below keeps its
        exact semantics without importing ``policy.engine``.
        """
        raw = os.environ.get("OPENCOBOT_READONLY")
        if raw is None:
            return None
        normalized = raw.strip().lower()
        if normalized in ("1", "true", "yes", "on"):
            return True
        if normalized in ("0", "false", "no", "off"):
            return False
        return None

    def is_readonly(self) -> bool:
        """Effective read-only state (env override wins, else the flag).

        Asked of policyd first (R-022). When policyd is unreachable the
        read falls back to a direct read of ``readonly.json`` — read-only
        and safe: the daemon must know the mode to enforce it even when
        policyd is down.
        """
        client = self._policy_client()
        if client is not None:
            try:
                return bool(client.get_readonly())
            except Exception:
                pass
        override = self._readonly_env_override()
        if override is not None:
            return override
        try:
            data = json.loads((self.state_dir / "readonly.json").read_text())
            return bool(data.get("readonly", False))
        except (OSError, ValueError, AttributeError):
            return False

    def set_readonly(self, enabled: bool) -> bool:
        """Persist the read-only flag via policyd; returns the new value.

        Writes fail closed when policyd is unreachable: the daemon
        never writes ``readonly.json`` directly, so a set that policyd
        did not see (and audit) cannot happen. (Reads keep the file
        fallback above; writes deliberately do not.)
        """
        client = self._policy_client()
        if client is None:
            return False
        try:
            return bool(client.set_readonly(bool(enabled)))
        except Exception:
            return False

    def _restricted_error(self) -> str | None:
        """Kill-switch / read-only refusal reason, or None.

        New runs are refused while killed or read-only (ADR-017
        rule 3); the kill switch wins when both are set.
        """
        if self._policyd_killed():
            return "kill switch active"
        if self.is_readonly():
            return "read-only mode"
        return None

    # -- async run registry (ADR-017) ------------------------------------

    def _public_run(self, entry: dict) -> dict:
        """Registry entry without the orchestrator object / stop event."""
        view = {
            "run_id": entry["run_id"],
            "task": entry["task"],
            "mode": entry["mode"],
            "status": entry["status"],
            "started_at": entry["started_at"],
        }
        if entry.get("chat_id"):
            view["chat_id"] = entry["chat_id"]
        if entry.get("status") == "running":
            phase = str(getattr(entry.get("orchestrator"), "current_phase", "") or "")
            if phase:
                view["phase"] = phase
        if "summary" in entry:
            view["summary"] = entry["summary"]
        if "outputs" in entry:
            view["outputs"] = list(entry["outputs"])
        if "error" in entry:
            view["error"] = entry["error"]
        return view

    def _record_chat_turn_locked(
        self, chat_id: Any, task: str, sensitivity: str,
        outputs: object, summary: dict,
    ) -> None:
        """Append one volatile turn to ``self._chat_history`` under ``_runs_lock``."""
        if not (isinstance(chat_id, str) and chat_id):
            return
        reply_text = _summarize_chat_reply(outputs, summary)
        if not reply_text:
            return
        turns = self._chat_history.setdefault(chat_id, [])
        turns.append({
            "user": task,
            "assistant": reply_text,
            "sensitivity": sensitivity,
        })
        if len(turns) > _MAX_RAM_CHAT_TURNS:
            del turns[:-_MAX_RAM_CHAT_TURNS]

    def _validate_orchestrator_request(
        self, request: dict,
    ) -> tuple[dict | None, dict | None]:
        """Validate common fields for orchestrator_run / orchestrator_run_async.

        Returns ``(validated, None)`` or ``(None, error_response)``.
        """
        task = request.get("task")
        if not isinstance(task, str) or not task.strip():
            return None, {"ok": False, "error": "orchestrator_run needs task: <string>"}
        sensitivity = request.get("sensitivity") or "public"
        if sensitivity not in ("public", "personal", "secret"):
            return None, {"ok": False, "error": "sensitivity must be public/personal/secret"}
        mode = request.get("mode") or "ask"
        if mode not in ("look", "ask", "every"):
            return None, {"ok": False, "error": "mode must be look/ask/every"}
        try:
            chat_id = _clean_chat_id(request.get("chat_id"))
        except ValueError as exc:
            return None, {"ok": False, "error": str(exc)}
        outside = self._token_within_allowed_roots(request.get("token"))
        if outside is not None:
            return None, {
                "ok": False,
                "error": "token scope outside daemon allowed roots: "
                         f"{outside} (restart the daemon with "
                         "--allowed-root to grant it)",
            }
        restricted = self._restricted_error()
        if restricted is not None:
            return None, {"ok": False, "error": restricted}
        if not self._policyd_reachable():
            return None, {"ok": False, "error": "policyd unavailable"}
        return {
            "task": task,
            "sensitivity": sensitivity,
            "mode": mode,
            "chat_id": chat_id,
        }, None

    def _run_async_worker(self, entry: dict, orchestrator: Any, task: str,
                          sensitivity: str, mode: str, run_id: str) -> None:
        """Background thread for one ``orchestrator_run_async`` run.

        The run stops cooperatively: ``should_stop`` is true when the
        run was stopped, the kill switch is set, or read-only is set
        (ADR-017 rule 3). The registry entry keeps the outcome; the
        summary is also in Memory via ``Orchestrator._record_run``.
        """
        stop_event = entry["stop"]
        chat_id = entry.get("chat_id")
        history: list[dict] = []
        if isinstance(chat_id, str) and chat_id:
            with self._runs_lock:
                history = _visible_chat_history(
                    self._chat_history.get(chat_id, []), sensitivity)

        def should_stop() -> bool:
            return (stop_event.is_set() or self._policyd_killed()
                    or self.is_readonly())

        try:
            summary = orchestrator.run(
                task, sensitivity, mode=mode, run_id=run_id,
                should_stop=should_stop, chat_id=chat_id, history=history)
        except Exception as exc:
            with self._runs_lock:
                entry["status"] = "failed"
                entry["error"] = str(exc)
            return
        with self._runs_lock:
            entry["summary"] = summary
            outputs = getattr(orchestrator, "last_outputs", None)
            if isinstance(outputs, list) and outputs:
                entry["outputs"] = list(outputs)
            self._record_chat_turn_locked(
                chat_id, task, sensitivity, outputs, summary)
            if summary.get("stopped"):
                entry["status"] = "stopped"
            elif summary.get("ok"):
                entry["status"] = "done"
            else:
                entry["status"] = "failed"

    # -- orchestrator (Phase 3, ADR-011) --------------------------------

    def _orchestrator(self, request: dict) -> Any:
        """Build an Orchestrator bound to this daemon's gateway + policy.

        The Runtime goes through the same PolicyClient as ``run_tool``,
        so every check and integration inside a run is
        policyd-authorized; memory is the daemon's state-dir store.
        Request fields: ``token`` (capability token for the inner tool
        calls), ``workspace`` (project root; defaults to the daemon's
        cwd), ``architect`` / ``workers`` (provider overrides),
        ``project`` (memory key prefix; defaults to the workspace
        name), ``run_id`` (optional: recorded on the instance so the
        async registry and the run agree on the id). Raises
        ValueError/TypeError for bad config (unknown architect,
        non-list workers, unusable workspace) — the caller turns
        those into ``{"ok": False, "error": ...}``.
        """
        from core.memory import Memory
        from core.orchestrator import Orchestrator

        workers = request.get("workers")
        if workers is not None and (
            not isinstance(workers, list)
            or not all(isinstance(w, str) for w in workers)
        ):
            raise ValueError("workers must be a list of provider names")
        architect = request.get("architect")
        if architect is not None and not isinstance(architect, str):
            raise ValueError("architect must be a provider name")
        policy_client = self._policy_client()
        token = request.get("token")
        # IDE API clients (docs/IDE_API.md, VS Code extension) pass a shorthand
        # token carrying only {"folders": [...]}. Exchange it with policyd for a
        # real short-lived, network=False CapabilityToken so real runs never crash
        # in CapabilityToken.from_dict() while preserving Invariant 3.
        if (
            isinstance(token, dict)
            and not token.get("token_id")
            and policy_client is not None
            and callable(getattr(policy_client, "issue_token", None))
        ):
            folders = _token_scope_folders(token)
            tools = list(token.get("tools")) if isinstance(token.get("tools"), list) and token.get("tools") else list(self.registry)
            try:
                token = policy_client.issue_token(
                    folders, tools, duration_seconds=600, network=False
                ).to_dict()
            except Exception as exc:
                raise ValueError(f"could not mint capability token: {exc}") from exc
        if not self._custom_gateway and hasattr(self.gateway, "reload_configs"):
            self.gateway.reload_configs()
        runtime = Runtime(
            self.state_dir, policy_client, self.registry,
            gateway=self.gateway,
        )
        orchestrator = Orchestrator(
            gateway=self.gateway,
            runtime=runtime,
            memory=Memory(self.state_dir),
            state_dir=self.state_dir,
            workspace=request.get("workspace"),
            token=token,
            architect=architect,
            workers=workers,
            project=request.get("project"),
        )
        run_id = request.get("run_id")
        if isinstance(run_id, str) and run_id:
            orchestrator.run_id = run_id
        return orchestrator

    # -- request handling -------------------------------------------------

    def handle_request(self, request: Any) -> dict:
        if not isinstance(request, dict):
            return {"ok": False, "error": "invalid request"}
        auth = request.get("auth")
        if not isinstance(auth, str) or not secrets.compare_digest(auth, self.auth_token):
            return {"ok": False, "error": "unauthorized"}
        op = request.get("op")
        if op == "status":
            reachable = self._policyd_reachable()
            return {
                "ok": True,
                "tools": len(self.registry),
                "killed": self._policyd_killed() if reachable else False,
                "policyd_reachable": reachable,
                "readonly": self.is_readonly(),
                "allowed_roots": list(self.allowed_roots),
            }
        if op == "readonly_get":
            return {"ok": True, "readonly": self.is_readonly()}
        if op == "readonly_set":
            enabled = request.get("enabled")
            if enabled is None:
                enabled = request.get("readonly")
            if not isinstance(enabled, bool):
                return {"ok": False, "error": "readonly_set needs enabled: true/false"}
            return {"ok": True, "readonly": self.set_readonly(enabled)}
        if op == "list_tools":
            return {"ok": True, "tools": Runtime(self.state_dir, None, self.registry).list_tools()}
        if op == "run_tool":
            # R-031: refuse a client token scoped outside the daemon's
            # operator-granted roots before policyd is even consulted.
            outside = self._token_within_allowed_roots(request.get("token"))
            if outside is not None:
                return {
                    "ok": False,
                    "verified": False,
                    "decision": {
                        "allowed": False,
                        "reason": "token scope outside daemon allowed roots: "
                                  f"{outside} (restart the daemon with "
                                  "--allowed-root to grant it)",
                        "needs_approval": False,
                    },
                    "result": {},
                    "evidence": "",
                }
            if not self._policyd_reachable():
                return {
                    "ok": False,
                    "verified": False,
                    "decision": {
                        "allowed": False,
                        "reason": "policyd unavailable",
                        "needs_approval": False,
                    },
                    "result": {},
                    "evidence": "",
                }
            runtime = Runtime(
                self.state_dir, self._policy_client(), self.registry,
                gateway=self.gateway,
            )
            return runtime.run_tool(
                request.get("token"),
                str(request.get("tool_name", "")),
                request.get("args") or {},
                bool(request.get("tainted", False)),
            )
        if op in ("kill", "unkill"):
            if not self._policyd_reachable():
                return {"ok": False, "error": "policyd unavailable"}
            client = self._policy_client()
            want_killed = op == "kill"
            last_error = "kill not supported by policy client"
            for method, args in (
                ("kill", ()) if want_killed else ("unkill", ()),
                ("set_killed", (want_killed,)),
                ("set_kill_switch", (want_killed,)),
            ):
                fn = getattr(client, method, None)
                if callable(fn):
                    try:
                        fn(*args)
                        return {"ok": True, "killed": want_killed}
                    except Exception as exc:
                        last_error = str(exc)
            return {"ok": False, "error": last_error}
        if op == "gateway_status":
            config = self.gateway.configs[0] if self.gateway.configs else None
            if config is None:
                return {"ok": True, "provider": None, "model": None, "available": False}
            return {
                "ok": True,
                "provider": config.name,
                "model": config.model,
                "available": self.gateway.ping(config),
            }
        if op == "orchestrator_run":
            parsed, err = self._validate_orchestrator_request(request)
            if err is not None:
                return err
            assert parsed is not None
            task = parsed["task"]
            sensitivity = parsed["sensitivity"]
            mode = parsed["mode"]
            chat_id = parsed["chat_id"]
            try:
                orchestrator = self._orchestrator(request)
            except (ValueError, TypeError) as exc:
                return {"ok": False, "error": str(exc)}
            history: list[dict] = []
            if chat_id:
                with self._runs_lock:
                    history = _visible_chat_history(
                        self._chat_history.get(chat_id, []), sensitivity)
            # Synchronous: each connection runs in its own thread, so a
            # long model run blocks only this connection. The returned
            # summary's own "ok" is the run outcome; the outer "ok"
            # says the op executed. The run also stops cooperatively
            # if the kill switch or read-only is set mid-run.
            summary = orchestrator.run(
                task, sensitivity, mode=mode,
                should_stop=lambda: (
                    self._policyd_killed()
                    or self.is_readonly()),
                chat_id=chat_id, history=history)
            if chat_id:
                with self._runs_lock:
                    self._record_chat_turn_locked(
                        chat_id, task, sensitivity,
                        getattr(orchestrator, "last_outputs", None),
                        summary)
            return {"ok": True, "run": summary}
        if op == "orchestrator_run_async":
            # Same validation as orchestrator_run, plus the kill /
            # read-only refusal; returns a run_id immediately and
            # runs the task on a worker thread (ADR-017).
            parsed, err = self._validate_orchestrator_request(request)
            if err is not None:
                return err
            assert parsed is not None
            task = parsed["task"]
            sensitivity = parsed["sensitivity"]
            mode = parsed["mode"]
            chat_id = parsed["chat_id"]
            run_id = uuid.uuid4().hex[:12]
            async_request = dict(request)
            async_request["run_id"] = run_id
            try:
                orchestrator = self._orchestrator(async_request)
            except (ValueError, TypeError) as exc:
                return {"ok": False, "error": str(exc)}
            entry = {
                "run_id": run_id,
                "task": task,
                "mode": mode,
                "status": "running",
                "started_at": _now_iso(),
                "orchestrator": orchestrator,
                "stop": threading.Event(),
            }
            if chat_id:
                entry["chat_id"] = chat_id
            with self._runs_lock:
                self._runs[run_id] = entry
            thread = threading.Thread(
                target=self._run_async_worker,
                args=(entry, orchestrator, task, sensitivity, mode,
                      run_id),
                daemon=True)
            thread.start()
            return {"ok": True, "run_id": run_id}
        if op == "orchestrator_stop":
            # Stop one run (run_id) or every running run (no run_id).
            # Stopping must work even while killed / read-only — that
            # is the point — so there is no restricted check here.
            run_id = request.get("run_id")
            if isinstance(run_id, str) and run_id:
                with self._runs_lock:
                    entry = self._runs.get(run_id)
                    if entry is None:
                        return {"ok": False, "error": "no such run"}
                    entry["stop"].set()
                return {"ok": True, "stopped": [run_id]}
            with self._runs_lock:
                stopped = [rid for rid, entry in self._runs.items()
                           if entry.get("status") == "running"]
                for rid in stopped:
                    self._runs[rid]["stop"].set()
            return {"ok": True, "stopped": stopped}
        if op == "orchestrator_status":
            from core.memory import Memory

            run_id = request.get("run_id")
            if isinstance(run_id, str) and run_id:
                # The registry knows running runs (and finished runs
                # with their summary) before Memory does.
                with self._runs_lock:
                    entry = self._runs.get(run_id)
                    entry = dict(entry) if entry is not None else None
                if entry is not None:
                    return {"ok": True, "run": self._public_run(entry)}
                memory = Memory(self.state_dir)
                stored = memory.get(f"orchestrator:run:{run_id}")
                if not isinstance(stored, dict):
                    return {"ok": False,
                            "error": f"no stored run: {run_id!r}"}
                return {"ok": True, "run": stored}
            project = request.get("project")
            if isinstance(project, str) and project:
                memory = Memory(self.state_dir)
                stored = memory.get(f"orchestrator:{project}:last_run")
                if not isinstance(stored, dict):
                    return {"ok": False,
                            "error": f"no stored run for project: {project!r}"}
                return {"ok": True, "run": stored}
            # Neither run_id nor project: list the registry.
            with self._runs_lock:
                runs = [self._public_run(dict(entry))
                        for entry in self._runs.values()]
            return {"ok": True, "runs": runs}
        if op == "orchestrator_retry":
            run_id = request.get("run_id")
            if not isinstance(run_id, str) or not run_id:
                return {"ok": False,
                        "error": "orchestrator_retry needs run_id: <string>"}
            sensitivity = request.get("sensitivity")
            if (sensitivity is not None
                    and sensitivity not in ("public", "personal", "secret")):
                return {"ok": False,
                        "error": "sensitivity must be public/personal/secret"}
            # R-031: same operator-grant check as run_tool — the retry
            # runs tools with this token too.
            outside = self._token_within_allowed_roots(request.get("token"))
            if outside is not None:
                return {"ok": False,
                        "error": "token scope outside daemon allowed roots: "
                                 f"{outside} (restart the daemon with "
                                 "--allowed-root to grant it)"}
            # ADR-017 rule 3: no new run while killed or read-only.
            restricted = self._restricted_error()
            if restricted is not None:
                return {"ok": False, "error": restricted}
            if not self._policyd_reachable():
                return {"ok": False, "error": "policyd unavailable"}
            try:
                orchestrator = self._orchestrator(request)
            except (ValueError, TypeError) as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True,
                    "retry": orchestrator.retry_queued(
                        run_id, sensitivity,
                        should_stop=lambda: (
                            self._policyd_killed() or self.is_readonly()
                        ),
                    )}
        return {"ok": False, "error": f"unknown op: {op}"}

    # -- serving ----------------------------------------------------------

    def _remove_stale_socket(self) -> None:
        if is_windows():
            # Named pipes have no socket file to go stale.
            return
        if not self.sock_path.exists():
            return
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.settimeout(1)
            probe.connect(str(self.sock_path))
            # Something live is listening -- do not steal its socket.
            raise RuntimeError(f"daemon already running on {self.sock_path}")
        except (ConnectionRefusedError, FileNotFoundError, OSError):
            self.sock_path.unlink()
        finally:
            probe.close()

    def _handle_connection(self, conn: socket.socket) -> None:
        # Framing is shared with policyd via core.transport, so the
        # bytes are identical on the Unix socket and the named pipe.
        try:
            with conn, conn.makefile("rwb", buffering=0) as stream:
                for raw in stream:
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        request = decode_message(line)
                    except ValueError:
                        response = {"ok": False, "error": "invalid request"}
                    else:
                        try:
                            response = self.handle_request(request)
                        except Exception as exc:
                            response = {"ok": False, "error": f"handler error: {exc}"}
                    send_message(stream, response)
        except OSError:
            pass

    def serve_forever(self) -> None:
        # R-006: tighten the state dir and the daemon auth file, then
        # bind the socket owner-only (0600) regardless of umask.
        from policy.audit import PRIVATE_FILE_MODE, enforce_state_permissions

        enforce_state_permissions(self.state_dir)
        if is_windows():
            # Refuse a second instance: if a daemon already answers
            # on the pipe, do not serve alongside it — a second
            # daemon would silently split clients between two
            # daemons. This probe is now the in-process backstop:
            # the listener no longer caps pipe instances at 1 (it
            # is 8, for thread-per-connection), so a simultaneous
            # start can create instances instead of failing at
            # CreateNamedPipeW. The CLI adds a second line of
            # defence (`daemon start` refuses when daemon.pid
            # names a live process); see docs/threat-model.md
            # (R-017) for the residual.
            if daemon_reachable(self.state_dir):
                raise RuntimeError(
                    f"daemon already running on {DAEMON_PIPE_PATH}")
            # Named-pipe server with a ctypes current-user/Admin
            # DACL (core.transport, ADR-010); refuses to start if
            # the ACL cannot be built, rather than serving an
            # ACL-less pipe.
            NamedPipeListener(DAEMON_PIPE_PATH).listen(
                handler=self.handle_request, stop=self._stop)
            return
        self._remove_stale_socket()
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(self.sock_path))
        os.chmod(self.sock_path, PRIVATE_FILE_MODE)
        listener.listen(16)
        listener.settimeout(0.5)
        self._listener = listener
        try:
            while not self._stop.is_set():
                try:
                    conn, _ = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                thread = threading.Thread(
                    target=self._handle_connection, args=(conn,), daemon=True
                )
                thread.start()
        finally:
            try:
                listener.close()
            except OSError:
                pass
            self._listener = None
            try:
                self.sock_path.unlink()
            except FileNotFoundError:
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpenCobot core daemon")
    parser.add_argument(
        "--state-dir",
        default=None,
        help="State directory (default: $OPENCOBOT_STATE or ~/.opencobot)",
    )
    parser.add_argument(
        "--allowed-root",
        dest="allowed_roots",
        action="append",
        default=None,
        help="Filesystem root the daemon may serve tool calls for "
             "(repeatable; default: the working directory only; "
             "$OPENCOBOT_ALLOWED_ROOTS also works)",
    )
    args = parser.parse_args(argv)
    daemon = Daemon(state_dir=args.state_dir,
                    allowed_roots=args.allowed_roots)

    def _on_signal(signum, frame):  # noqa: ARG001
        daemon.stop()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)
    daemon.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
