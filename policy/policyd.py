"""policyd: the policy engine as a separate process (SECURITY.md inv. 2).

Listens on a Unix socket at ``<state-dir>/policyd.sock`` on POSIX and
on the named pipe ``\\\\.\\pipe\\opencobot-policyd`` on Windows
(``ctypes`` listener with a current-user + Administrators DACL,
ADR-010). Speaks newline-delimited JSON: one
JSON request object per line, one JSON reply per line (see
:mod:`core.transport` for the shared framing). Every request must
carry the ``auth`` token from ``<state-dir>/policyd.auth`` (mode 0600,
generated once and reused); requests with a missing or wrong token
are rejected without being acted on. Handles one connection at a
time. Logs to stderr only.

Windows note: the named-pipe server is implemented in
:mod:`core.transport` (``ctypes`` ``CreateNamedPipeW`` with a
current-user + Administrators DACL, ADR-010) and is mock-verified
on Linux; it still needs live verification on a Windows host
(docs/WINDOWS_TESTING.md §6) before it counts as proven.

Run: ``python -m policy.policyd --state-dir DIR``
"""

from __future__ import annotations

import argparse
import os
import secrets
import socket
import sys
import threading
from pathlib import Path

from .audit import PRIVATE_FILE_MODE, enforce_state_permissions
from .engine import PolicyEngine, _default_state_dir
from .tokens import CapabilityToken
from core.transport import (
    NamedPipeListener,
    decode_message,
    is_windows,
    policyd_pipe_path,
    send_message,
)


def _load_or_create_auth(state_dir: Path) -> str:
    """Return the daemon auth token, creating it (0600) on first run."""
    auth_path = state_dir / "policyd.auth"
    if auth_path.exists():
        token = auth_path.read_text(encoding="utf-8").strip()
        if token:
            return token
    token = secrets.token_hex(32)
    auth_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(auth_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (token + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(auth_path, 0o600)
    return token


def _is_network_call(tool_name: str, args: dict) -> bool:
    """Classify a call from the tool registry; False when unavailable."""
    try:
        from tools.definitions import is_network_call
    except ImportError:
        return False
    try:
        return bool(is_network_call(tool_name, args))
    except Exception:
        return False


def handle_request(
    engine: PolicyEngine, auth_token: str, request: dict
) -> dict:
    """Dispatch one request dict and return the reply dict."""
    if not isinstance(request, dict):
        return {"ok": False, "error": "request must be a JSON object"}
    req_auth = request.get("auth")
    if (
        not isinstance(auth_token, str)
        or not auth_token
        or not isinstance(req_auth, str)
        or not secrets.compare_digest(req_auth, auth_token)
    ):
        return {"ok": False, "error": "auth failed", "code": "auth_failed"}

    op = request.get("op")
    try:
        if op == "check":
            token_data = request.get("token")
            if isinstance(token_data, dict):
                try:
                    token = CapabilityToken.from_dict(token_data)
                except (KeyError, TypeError, ValueError) as exc:
                    return {
                        "ok": False,
                        "error": f"invalid capability token: {exc}",
                        "code": "invalid_token",
                    }
            else:
                token = None
            tool_name = str(request.get("tool_name", ""))
            args = request.get("args") or {}
            # The caller normally supplies "network_call", but policyd
            # never trusts it alone: a network call is one the caller
            # says is network OR one policyd's own classification says
            # is network. A caller cannot downgrade a network call by
            # sending network_call=False.
            network_call = bool(request.get("network_call", False)) or (
                _is_network_call(tool_name, args))
            decision = engine.check(
                token,
                tool_name,
                int(request.get("level", 0)),
                args,
                bool(request.get("tainted", False)),
                network_call,
            )
            return {
                "ok": True,
                "allowed": decision.allowed,
                "reason": decision.reason,
                "needs_approval": decision.needs_approval,
                "decision": {
                    "allowed": decision.allowed,
                    "reason": decision.reason,
                    "needs_approval": decision.needs_approval,
                },
            }
        if op == "issue_token":
            token = engine.issue_token(
                request.get("scope_folders") or [],
                request.get("tools") or [],
                int(request.get("duration_seconds", 600)),
                bool(request.get("network", False)),
            )
            return {"ok": True, "token": token.to_dict()}
        if op == "approve":
            # R-007: the approval is bound to the exact level and the
            # exact arguments; a request without them records an
            # approval that can never match a real check (fail closed).
            level = request.get("level")
            args = request.get("args")
            approval_id = engine.approve(
                str(request.get("token_id", "")),
                str(request.get("tool_name", "")),
                int(level) if level is not None else None,
                dict(args) if isinstance(args, dict) else None,
                int(request.get("duration_seconds", 600)),
            )
            return {"ok": True, "approval_id": approval_id}
        if op == "approve_with_hash":
            # NEW /policy entry point for the web UI "Waiting for you"
            # inbox: re-approve an audit policy_decision entry whose
            # raw args were never stored (R-007/R-024), from its
            # arg_hash alone. Same exact-call binding as "approve"
            # (token + tool + level + arg_hash); the engine validates
            # the hash format and raises ValueError on anything that
            # argument_hash() could never produce, so a bad hash is a
            # bad request, never a recorded approval.
            level = request.get("level")
            approval_id = engine.approve_with_hash(
                str(request.get("token_id", "")),
                str(request.get("tool_name", "")),
                int(level) if level is not None else None,
                str(request.get("arg_hash", "")),
                int(request.get("duration_seconds", 600)),
            )
            return {"ok": True, "approval_id": approval_id}
        if op == "readonly":
            # R-022: the daemon and the web UI used to build a
            # PolicyEngine in-process for this flag. The effective value
            # (env override wins, else the persisted flag) and the
            # "source" ("env" or "file") come from the engine, so the
            # web UI status page keeps reporting them unchanged.
            if "enabled" in request:
                enabled = request.get("enabled")
                if not isinstance(enabled, bool):
                    raise ValueError("readonly needs enabled: true/false")
                return {
                    "ok": True,
                    "readonly": engine.set_readonly(enabled),
                    "source": engine.readonly_source(),
                }
            return {
                "ok": True,
                "readonly": engine.is_readonly(),
                "source": engine.readonly_source(),
            }
        if op == "revoke_approval":
            revoked = engine.revoke_approval(
                str(request.get("approval_id", ""))
            )
            return {"ok": True, "revoked": revoked}
        if op == "taint":
            engine.mark_tainted(str(request.get("token_id", "")))
            return {"ok": True, "tainted": True}
        if op == "untaint":
            engine.clear_taint(str(request.get("token_id", "")))
            return {"ok": True, "tainted": False}
        if op == "kill":
            engine.set_kill(True)
            return {"ok": True, "killed": True}
        if op == "unkill":
            engine.set_kill(False)
            return {"ok": True, "killed": False}
        if op == "record_settings_change":
            # ADR-017 rule 1: every Settings change is policyd-mediated
            # and audited. Details carry names/ids only — never secret
            # values (see PolicyEngine.record_settings_change).
            details = request.get("details")
            if details is not None and not isinstance(details, dict):
                raise ValueError("details must be a dict if given")
            entry = engine.record_settings_change(
                str(request.get("action", "")), details
            )
            return {"ok": True, "entry": entry}
        if op == "deny_request":
            # ADR-017 rule 5: a human denial records a policy_decision
            # entry, which drops the item from the derived pending list.
            level = request.get("level")
            entry = engine.deny_request(
                str(request.get("token_id", "")),
                str(request.get("tool_name", "")),
                int(level) if level is not None else None,
                str(request.get("arg_hash", "")),
            )
            return {"ok": True, "entry": entry}
        if op == "record_approval_needed":
            # ADR-017 "every" mode: each integrate waits for its exact
            # approval; this denial-shaped entry surfaces the wait.
            entry = engine.record_approval_needed(
                str(request.get("token_id", "")),
                str(request.get("tool_name", "")),
                int(request.get("level", 0)),
                dict(request.get("args"))
                if isinstance(request.get("args"), dict)
                else None,
            )
            return {"ok": True, "entry": entry}
        if op == "has_approval":
            # Read-only: reports whether a live exact-call approval
            # exists, without recording anything.
            level = request.get("level")
            args = request.get("args")
            return {
                "ok": True,
                "has_approval": engine.has_approval(
                    str(request.get("token_id", "")),
                    str(request.get("tool_name", "")),
                    int(level) if level is not None else None,
                    dict(args) if isinstance(args, dict) else None,
                ),
            }
        if op == "set_tool_disabled":
            disabled = request.get("disabled")
            if not isinstance(disabled, bool):
                raise ValueError("set_tool_disabled needs disabled: true/false")
            result = engine.set_tool_disabled(
                str(request.get("tool_name", "")), disabled
            )
            return {"ok": True, **result}
        if op == "list_disabled_tools":
            return {"ok": True, "disabled_tools": engine.list_disabled_tools()}
        if op == "list_workspaces":
            return {"ok": True, "workspaces": engine.list_workspaces()}
        if op == "set_workspace":
            entry = engine.set_workspace(
                str(request.get("path", "")),
                str(request.get("access", "")),
            )
            return {"ok": True, "workspace": entry}
        if op == "remove_workspace":
            removed = engine.remove_workspace(str(request.get("path", "")))
            return {"ok": True, "removed": removed}
        if op == "get_ui_settings":
            return {"ok": True, "settings": engine.get_ui_settings()}
        if op == "set_ui_setting":
            settings = engine.set_ui_setting(
                str(request.get("key", "")), request.get("value")
            )
            return {"ok": True, "settings": settings}
        if op == "status":
            return {
                "ok": True,
                "killed": engine.is_killed(),
                "socket": (
                    policyd_pipe_path()
                    if is_windows()
                    else str(engine.state_dir / "policyd.sock")
                ),
                "audit_entries": len(engine.audit.read_all()),
            }
        if op == "audit_verify":
            valid, errors = engine.audit.verify()
            return {"ok": True, "valid": valid, "errors": errors}
        return {"ok": False, "error": f"unknown op: {op}"}
    except (ValueError, TypeError, KeyError) as exc:
        return {"ok": False, "error": f"bad request: {exc}"}


def serve(state_dir: Path, stop: threading.Event | None = None) -> None:
    """Serve policyd on ``state_dir/policyd.sock`` until ``stop`` is set.

    On Windows the named-pipe listener (``core.transport``,
    ``ctypes`` + current-user/Admin DACL, ADR-010) serves instead;
    if the ACL cannot be built it refuses to start rather than
    listening on an ACL-less pipe.
    """
    state_dir = Path(state_dir)
    # R-006: tighten state-dir permissions before anything is created.
    enforce_state_permissions(state_dir)
    auth_token = _load_or_create_auth(state_dir)
    engine = PolicyEngine(state_dir)
    if is_windows():
        NamedPipeListener(policyd_pipe_path()).listen(
            handler=lambda req: handle_request(engine, auth_token, req),
            stop=stop,
        )
        return
    sock_path = state_dir / "policyd.sock"
    if sock_path.exists():
        # Stale socket from a previous run; remove it before binding.
        sock_path.unlink()
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(sock_path))
        # R-006: the socket is owner-only (0600) regardless of umask.
        os.chmod(sock_path, PRIVATE_FILE_MODE)
        server.listen(5)
        server.settimeout(0.5)
        print(f"policyd listening on {sock_path}", file=sys.stderr, flush=True)
        while stop is None or not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                handle_connection(conn, engine, auth_token)
    finally:
        server.close()
        sock_path.unlink(missing_ok=True)


def handle_connection(
    conn: socket.socket, engine: PolicyEngine, auth_token: str
) -> None:
    """Serve one connection: one JSON request per line, one reply per line.

    Framing (encode/decode) is shared with the client and the daemon
    via :mod:`core.transport`, so the bytes are identical on the Unix
    socket and on the Windows named pipe.
    """
    with conn.makefile("rwb") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            try:
                request = decode_message(line)
            except ValueError:
                reply = {"ok": False, "error": "invalid JSON"}
            else:
                reply = handle_request(engine, auth_token, request)
            send_message(f, reply)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="policyd")
    parser.add_argument(
        "--state-dir",
        default=None,
        help="state directory (default: $OPENCOBOT_STATE or ~/.opencobot)",
    )
    args = parser.parse_args(argv)
    state_dir = (
        Path(args.state_dir) if args.state_dir else _default_state_dir()
    )
    try:
        serve(state_dir)
    except KeyboardInterrupt:
        print("policyd stopping", file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
