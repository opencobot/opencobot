"""OpenCobot command-line client (Phase 1, Linux MVP).

Usage: ``python -m cli.opencobot_cli [--state-dir DIR] [--json] <command> ...``
or, once installed, ``opencobot [--state-dir DIR] [--json] <command> ...``.

Exit codes: 0 = ok (and, for ``tool run``, verified); 1 = the action
failed / was denied; 2 = usage error or policy unavailable.

Safety: the CLI never executes a tool itself — it issues a short-lived
capability token scoped to the working directory (plus any paths named
in ``--args-json``) and runs the tool through
``core.runtime.Runtime`` with the policy client. Level 3+ tools need an
explicit approval; without one the run is refused *before* execution.
The policyd auth secret is never printed.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

# Allow both `python -m cli.opencobot_cli` and `python cli/opencobot_cli.py`.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cli._compat import (  # noqa: E402
    PolicyUnavailable,
    RuntimeUnavailable,
    adapt_token_for_runtime,
    audit_read_last,
    audit_verify,
    call_approve,
    call_check,
    call_issue_token,
    default_state_dir,
    ensure_policyd,
    get_audit_log,
    get_policy_client,
    get_runtime,
    get_tool,
    get_tools,
    normalize_run_result,
    public_token_record,
    token_scope_folders,
    tool_is_network_call,
)

__version__ = "0.1.0"


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

def _emit(payload, as_json, human_lines=None):
    if as_json:
        print(json.dumps(payload, indent=2, default=str))
    elif human_lines:
        for line in human_lines:
            print(line)
    else:
        print(json.dumps(payload, indent=2, default=str))


def _err(message):
    print(f"opencobot: error: {message}", file=sys.stderr)


def _parse_args_json(text):
    if text is None:
        return {}
    try:
        parsed = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"invalid --args-json: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("--args-json must be a JSON object")
    return parsed


def _state_dir(args):
    return Path(args.state_dir).expanduser() if args.state_dir else default_state_dir()


def _spec_available(name):
    """Safe ``importlib.util.find_spec``: False when the module or any
    parent package is missing (stock find_spec raises in that case)."""
    try:
        import importlib.util
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _require_policyd(state_dir):
    """Ensure the real policyd is available (no fallback, R-009).

    Returns a policy client, or raises :class:`PolicyUnavailable`.
    """
    status, _proc = ensure_policyd(state_dir)
    if status == "failed":
        raise PolicyUnavailable(
            f"policyd did not start (see {state_dir / 'policyd.log'})")
    return get_policy_client(state_dir)


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------

def cmd_tools_list(args):
    tools = get_tools()
    tools = sorted(tools, key=lambda t: (t["level"], t["name"]))
    payload = {"tools": tools, "count": len(tools)}
    lines = [f"{t['name']:<22} L{t['level']}  {t['description']}" for t in tools]
    _emit(payload, args.json, lines)
    return 0


def cmd_tool_run(args):
    try:
        tool_args = _parse_args_json(args.args_json)
    except ValueError as exc:
        _err(str(exc))
        return 2
    tool = get_tool(args.name)
    if tool is None:
        _err(f"unknown tool: {args.name} (see `opencobot tools list`)")
        return 2
    state_dir = _state_dir(args)
    try:
        client = _require_policyd(state_dir)
    except PolicyUnavailable as exc:
        _err(str(exc))
        return 2
    folders = token_scope_folders(tool_args)
    try:
        token = call_issue_token(client, folders, [args.name], 600,
                                 network=bool(args.network))
    except Exception as exc:
        _err(f"could not issue capability token: {exc}")
        return 2
    if args.approve:
        # The human at this terminal explicitly approves this run.
        # R-007: the approval is bound to this token, this tool, its
        # level and these exact arguments — it applies to this run
        # only and cannot be replayed for different arguments.
        try:
            token_id = public_token_record(token)["token_id"]
            call_approve(client, token_id, args.name, tool["level"],
                         tool_args, 600)
        except Exception as exc:
            _err(f"approval failed: {exc}")
            return 1
    decision = call_check(client, args.name, tool["level"], tool_args,
                          token=token, tainted=bool(args.tainted),
                          network_call=tool_is_network_call(args.name, tool_args))
    if not decision.get("allowed"):
        reason = decision.get("reason", "")
        error = f"needs approval: {reason}" if decision.get("needs_approval") \
            else f"denied: {reason}"
        payload = {"ok": False, "verified": False, "tool": args.name,
                   "error": error, "decision": decision}
        _emit(payload, True)  # tool run always prints machine-readable JSON
        return 1
    try:
        runtime = get_runtime(state_dir, policy=client)
    except RuntimeUnavailable as exc:
        _err(str(exc))
        return 2
    # The tool layer scopes paths from the token's `folders` name (see
    # adapt_token_for_runtime); pass the adapted token to the runtime.
    runtime_token = adapt_token_for_runtime(token)
    try:
        raw = runtime.run_tool(runtime_token, args.name, tool_args,
                               tainted=bool(args.tainted))
    except TypeError:
        raw = runtime.run_tool(runtime_token, args.name, tool_args)
    result = normalize_run_result(raw, args.name)
    _emit(result, True)  # tool run always prints machine-readable JSON
    return 0 if result.get("ok") and result.get("verified") else 1


def _query_daemon(state_dir, op, timeout=3.0):
    """Send one JSON request to the daemon. Returns dict or None.

    POSIX: Unix socket ``daemon.sock``; Windows: named pipe
    ``\\\\.\\pipe\\opencobot-daemon`` — the same JSON-lines protocol
    on both. Implemented in :mod:`core.daemon` so the CLI, doctor
    and web UI share one query path (the auth reader moved there
    with it; this wrapper keeps the old call sites unchanged).
    """
    from core.daemon import query_daemon  # lazy: heavy import

    return query_daemon(state_dir, op, timeout=timeout)


def _daemon_reachable(state_dir):
    """True if a daemon answers on this platform's live transport.

    POSIX: the Unix socket accepts a connection; Windows: the
    named pipe answers. A stale socket file with no listener behind
    it counts as NOT reachable. Thin wrapper over
    :func:`core.daemon.daemon_reachable` (lazy import, as above).
    """
    from core.daemon import daemon_reachable  # lazy: heavy import

    return daemon_reachable(state_dir)


def _pid_alive_windows(pid):
    """True when a Windows process with this pid is running.

    ``os.kill(pid, 0)`` cannot be used here: on Windows it only
    accepts CTRL_C_EVENT / CTRL_BREAK_EVENT, and for a process
    started with ``start_new_session=True`` (its own process group,
    no shared console) it raises ``OSError: [WinError 87]`` even
    though the process is alive — so the old check reported every
    daemon/UI process as dead, ``daemon stop`` / ``ui stop`` skipped
    the kill entirely, and ``daemon start`` unlinked a live pid file
    and started a second daemon. Query the process directly instead:
    ``OpenProcess`` + ``GetExitCodeProcess`` (``STILL_ACTIVE``).

    A WinError 87 from ``os.kill`` is NOT used as the liveness
    signal: it fires for a dead pid too, so treating it as "alive"
    would make the stop wait loop burn the full 5 s and a stale pid
    file block ``daemon start``. ``OpenProcess`` distinguishes:
    access-denied (5) means the process exists but cannot be
    queried (fail closed: alive); anything else on a NULL handle
    means no such process.

    Prototypes are set explicitly — ctypes would otherwise truncate
    64-bit handles (default restype int); same rule as
    ``core/transport.py`` ``_CtypesWindowsPipeApi._setup_prototypes``.
    The error is read with the raw ``GetLastError`` API call right
    after the failed ``OpenProcess`` (``ctypes.get_last_error()`` is
    not used: it is only reliable for DLLs loaded with
    ``use_last_error=True``).
    """
    try:
        kernel32 = ctypes.windll.kernel32
    except Exception:
        return True  # cannot check: fail closed (assume alive)
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.OpenProcess.argtypes = [
        ctypes.c_ulong, ctypes.c_bool, ctypes.c_ulong]
    kernel32.GetExitCodeProcess.restype = ctypes.c_bool
    kernel32.GetExitCodeProcess.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    kernel32.CloseHandle.restype = ctypes.c_bool
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.GetLastError.restype = ctypes.c_ulong
    kernel32.GetLastError.argtypes = []
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    handle = kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        # ERROR_ACCESS_DENIED (5): exists, cannot query.
        return kernel32.GetLastError() == 5
    try:
        exit_code = ctypes.c_ulong(0)
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
            return True  # cannot read the exit code: fail closed
        return exit_code.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def _pid_alive(pid):
    if sys.platform == "win32":
        return _pid_alive_windows(pid)
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError, OSError):
        return False


def _terminate_pid(pid):
    """Stop a daemon/UI process, portably (BUG-D: SIGTERM is invalid on Windows).

    POSIX: SIGTERM, wait up to 5s for exit, then SIGKILL. Windows:
    ``taskkill /T /F`` — ``os.kill`` there accepts only CTRL_C_EVENT /
    CTRL_BREAK_EVENT, so any other signal raises WinError 87; taskkill
    is the only reliable kill. ``/T`` terminates the whole process
    tree: the recorded pid is the ``.venv`` launcher, the real daemon
    is its child, and ``/F`` alone leaves the child running. Returns
    after the process is gone or the wait expires.
    """
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(pid)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 5.0
        while time.time() < deadline and _pid_alive(pid):
            time.sleep(0.1)
        return
    os.kill(pid, signal.SIGTERM)
    deadline = time.time() + 5.0
    while time.time() < deadline and _pid_alive(pid):
        time.sleep(0.1)
    if _pid_alive(pid):
        os.kill(pid, signal.SIGKILL)


def _stop_policyd(state_dir):
    """Stop the policyd recorded in ``policyd.pid``, if any.

    Returns ``(status, pid, note)`` where status is ``"stopped"``
    (the recorded process was terminated), ``"not running"`` (no pid
    file, or the recorded process was already gone) or ``"failed"``
    (the process is still alive after the terminate wait). The pid
    file is removed on ``"stopped"`` / ``"not running"``; on
    ``"failed"`` it is kept so a later stop can retry. A missing or
    corrupt pid file never fails: a corrupt file is removed as stale.

    Only the pid-file process is stopped. The pid file tracks one
    pid, and there is no robust cross-platform way to enumerate
    processes by command line: the Windows process list
    (``tasklist``) carries no cmdline, so a second policyd spawned
    outside the pid file — e.g. two concurrent ``ensure_policyd``
    calls racing the readiness probe, which is a probe, not a lock —
    survives this stop. ``daemon start`` reuses whichever policyd is
    reachable, so the leftover is leaked but harmless (laptop
    re-check on 26fc845: two policyd processes + a stale pid file
    after ``daemon stop``).
    """
    pid_path = state_dir / "policyd.pid"
    if not pid_path.exists():
        return "not running", None, None
    try:
        pid = int(pid_path.read_text(encoding="utf-8").strip())
    except ValueError:
        pid_path.unlink(missing_ok=True)
        return "not running", None, "corrupt policyd.pid removed"
    was_alive = _pid_alive(pid)
    if was_alive:
        _terminate_pid(pid)
        if _pid_alive(pid):
            return ("failed", pid,
                    f"policyd (pid {pid}) did not stop; stop it manually "
                    "if it is still running")
    pid_path.unlink(missing_ok=True)
    if was_alive:
        return "stopped", pid, None
    return "not running", pid, None


def _policyd_stop_lines(status, pid, note):
    """Human lines for a ``_stop_policyd`` outcome (JSON carries the status)."""
    if status == "stopped":
        return [f"policyd stopped (pid {pid})"]
    if status == "failed":
        return [f"warning: {note}"]
    if note:
        return [f"note: {note}"]
    return []


def cmd_daemon_start(args):
    state_dir = _state_dir(args)
    state_dir.mkdir(parents=True, exist_ok=True)
    pid_path = state_dir / "daemon.pid"
    if pid_path.exists():
        try:
            pid = int(pid_path.read_text(encoding="utf-8").strip())
            if _pid_alive(pid):
                _emit({"running": True, "pid": pid, "note": "daemon already running"},
                      args.json, [f"daemon already running (pid {pid})"])
                return 0
        except ValueError:
            pass
        pid_path.unlink(missing_ok=True)
    if not _spec_available("core.daemon"):
        _err("core.daemon is not installed yet (core slice not built); "
             "cannot start the daemon")
        return 1
    log_path = state_dir / "daemon.log"
    log_fh = open(log_path, "ab")
    try:
        # R-031: the daemon's allowed roots are the operator's grant.
        # Default is the daemon's working directory; pass
        # --allowed-root (repeatable) to serve other workspaces.
        daemon_argv = [sys.executable, "-m", "core.daemon",
                       "--state-dir", str(state_dir)]
        for root in (getattr(args, "allowed_roots", None) or []):
            daemon_argv += ["--allowed-root", root]
        proc = subprocess.Popen(
            daemon_argv,
            stdin=subprocess.DEVNULL, stdout=log_fh, stderr=log_fh,
            start_new_session=True, close_fds=True)
    finally:
        log_fh.close()
    pid_path.write_text(str(proc.pid), encoding="utf-8")
    # NOTE: trust the FIRST successful probe. The loop breaks as soon
    # as the daemon answers; re-probing immediately after would be a
    # second connection. (The old single-instance listener needed a
    # beat between disconnect and the next ConnectNamedPipe, so that
    # second probe could fail with ERROR_PIPE_BUSY even though the
    # daemon was fine — which used to report a false "did not become
    # ready" timeout and unlink daemon.pid, orphaning a live daemon
    # (laptop round, PR #16). The threaded listener serves concurrent
    # connections, so the race is gone; the first-success break stays
    # because it is the simplest correct behaviour.)
    ready = False
    deadline = time.time() + 5.0
    while time.time() < deadline:
        # Readiness is a real answer on the live transport (Unix
        # socket on POSIX, named pipe on Windows) — not the mere
        # existence of a socket file, which never appears on
        # Windows and can go stale on POSIX.
        if _daemon_reachable(state_dir):
            ready = True
            break
        if proc.poll() is not None:
            _err(f"daemon exited immediately (see {log_path})")
            pid_path.unlink(missing_ok=True)
            return 1
        time.sleep(0.1)
    if not ready:
        # The process is alive but never answered within the
        # deadline: terminate the stuck child instead of orphaning it.
        if _pid_alive(proc.pid):
            _terminate_pid(proc.pid)
        _err(f"daemon did not become ready within 5s (see {log_path})")
        pid_path.unlink(missing_ok=True)
        return 1
    # The daemon gates every privileged op (run_tool, orchestrator_run,
    # kill) on policyd being reachable, but nothing used to start it:
    # after a fresh `daemon start` the VS Code extension's runTask was
    # always refused with "policyd unavailable". So starting the daemon
    # also makes sure policyd is up. ensure_policyd is a no-op when a
    # policyd is already reachable. A policyd failure must NOT fail
    # the start: the daemon itself is up and serves status /
    # list_tools, and tool runs will refuse with the existing
    # "policyd unavailable" error until policyd is up — so report it
    # as a warning and keep the exit code 0.
    try:
        policyd_status, _policyd_proc = ensure_policyd(state_dir)
        policyd_note = None
    except PolicyUnavailable as exc:
        policyd_status = "failed"
        policyd_note = str(exc)
    if policyd_status != "running":
        policyd_note = policyd_note or (
            f"policyd did not start (see {state_dir / 'policyd.log'})")
    payload = {"running": True, "pid": proc.pid, "policyd": policyd_status}
    if sys.platform == "win32":
        from core.transport import DAEMON_PIPE_PATH  # lazy import

        payload["pipe"] = DAEMON_PIPE_PATH
        lines = [f"daemon started (pid {proc.pid}, pipe {DAEMON_PIPE_PATH})"]
    else:
        payload["socket"] = str(state_dir / "daemon.sock")
        lines = [f"daemon started (pid {proc.pid}, socket {state_dir / 'daemon.sock'})"]
    if policyd_status != "running":
        lines.append(
            f"warning: {policyd_note}; tool runs will be refused "
            "until policyd is up")
    _emit(payload, args.json, lines)
    return 0


def cmd_daemon_stop(args):
    state_dir = _state_dir(args)
    pid_path = state_dir / "daemon.pid"
    sock_path = state_dir / "daemon.sock"
    if not pid_path.exists():
        if sys.platform == "win32":
            # No socket file exists on Windows: a live daemon shows
            # up as an answering named pipe instead.
            if _daemon_reachable(state_dir):
                _err("daemon is running on the named pipe but no PID file "
                     "exists; refusing to guess — stop the daemon process "
                     "manually (e.g. taskkill /PID <pid>)")
                return 1
        elif sock_path.exists():
            _err("daemon socket exists but no PID file; refusing to guess — "
                 f"remove {sock_path} manually if the daemon is really gone")
            return 1
        # The daemon is down, but policyd may still be running (it is
        # only ever started, never stopped, until now): stop it too so
        # a stray policyd does not outlive the daemon. The exit code
        # stays 1 — the daemon was not running.
        policyd_status, policyd_pid, policyd_note = _stop_policyd(state_dir)
        payload = {"running": False, "policyd": policyd_status}
        lines = ["daemon not running"]
        lines.extend(_policyd_stop_lines(
            policyd_status, policyd_pid, policyd_note))
        _emit(payload, args.json, lines)
        return 1
    try:
        pid = int(pid_path.read_text(encoding="utf-8").strip())
    except ValueError:
        _err(f"corrupt PID file {pid_path}")
        return 1
    if _pid_alive(pid):
        _terminate_pid(pid)
    pid_path.unlink(missing_ok=True)
    if sock_path.exists() and not _pid_alive(pid):
        sock_path.unlink(missing_ok=True)
    # Stop policyd after the daemon: the daemon depends on policyd,
    # so the dependent goes first. A policyd failure never fails the
    # stop — it is reported as a warning and the exit code stays 0
    # (mirrors the start side, PR #64).
    policyd_status, policyd_pid, policyd_note = _stop_policyd(state_dir)
    payload = {"running": False, "pid": pid, "policyd": policyd_status}
    lines = [f"daemon stopped (pid {pid})"]
    lines.extend(_policyd_stop_lines(
        policyd_status, policyd_pid, policyd_note))
    _emit(payload, args.json, lines)
    return 0


def cmd_daemon_status(args):
    state_dir = _state_dir(args)
    pid, running = None, False
    pid_path = state_dir / "daemon.pid"
    if pid_path.exists():
        try:
            pid = int(pid_path.read_text(encoding="utf-8").strip())
            running = _pid_alive(pid)
        except ValueError:
            pid = None
    # Whether the live transport exists at all. On POSIX the socket
    # file's existence is a cheap, side-effect-free check. On Windows
    # there is no socket file, so the status query itself is the
    # liveness check: a reply proves the daemon is reachable, None
    # proves it is not. A separate probe connection before the query
    # used to race the listener's inter-instance gap — the probe's
    # accept leaves no listening instance for the microseconds until
    # the next one is created, so the immediate query failed on a
    # live daemon ("status query failed") — so the query runs
    # unconditionally here, and "reachable but silent" is just a
    # live PID with no status payload.
    if sys.platform == "win32":
        transport_name = "named pipe"
        status = _query_daemon(state_dir, "status")
        transport_exists = status is not None
    else:
        transport_name = "socket"
        transport_exists = (state_dir / "daemon.sock").exists()
        status = _query_daemon(state_dir, "status") if transport_exists else None
    if status is not None:
        running = True
    elif transport_exists and running:
        status = {"note": f"{transport_name} reachable, status query failed"}
    payload = {"running": running, "pid": pid}
    if sys.platform == "win32":
        from core.transport import DAEMON_PIPE_PATH  # lazy import

        payload["pipe"] = DAEMON_PIPE_PATH if transport_exists else None
    else:
        payload["socket"] = str(state_dir / "daemon.sock") if transport_exists else None
    payload["status"] = status
    if running:
        lines = [f"daemon running (pid {pid})" if pid else "daemon running"]
        if status:
            lines.append(f"status: {json.dumps(status)}")
    else:
        lines = ["daemon not running"]
    _emit(payload, args.json, lines)
    return 0 if running else 1


def cmd_policy_check(args):
    try:
        tool_args = _parse_args_json(args.args_json)
    except ValueError as exc:
        _err(str(exc))
        return 2
    tool = get_tool(args.tool)
    if tool is None:
        _err(f"unknown tool: {args.tool} (see `opencobot tools list`)")
        return 2
    level = int(args.level) if args.level is not None else int(tool["level"])
    state_dir = _state_dir(args)
    try:
        client = _require_policyd(state_dir)
    except PolicyUnavailable as exc:
        _err(str(exc))
        return 2
    # The policy decision is always relative to a capability token, so
    # mint a fresh one scoped like a real run would be (cwd + any paths
    # in --args-json, this tool only, 600s). Nothing is executed.
    try:
        token = call_issue_token(
            client, token_scope_folders(tool_args), [args.tool], 600,
            network=bool(args.network))
    except Exception as exc:
        _err(f"could not issue capability token: {exc}")
        return 2
    decision = call_check(client, args.tool, level, tool_args, token=token,
                          tainted=False,
                          network_call=tool_is_network_call(args.tool, tool_args))
    payload = {"tool": args.tool, "level": level,
               "allowed": bool(decision.get("allowed")),
               "needs_approval": bool(decision.get("needs_approval")),
               "reason": decision.get("reason", "")}
    lines = [f"tool:           {args.tool} (level {level})",
             f"allowed:        {'yes' if payload['allowed'] else 'no'}",
             f"needs_approval: {'yes' if payload['needs_approval'] else 'no'}",
             f"reason:         {payload['reason']}"]
    _emit(payload, args.json, lines)
    return 0


def cmd_policy_approve(args):
    state_dir = _state_dir(args)
    try:
        client = _require_policyd(state_dir)
    except PolicyUnavailable as exc:
        _err(str(exc))
        return 2
    tool = get_tool(args.tool)
    if tool is None:
        _err(f"unknown tool: {args.tool}")
        return 2
    try:
        tool_args = _parse_args_json(args.args_json)
    except ValueError as exc:
        _err(str(exc))
        return 2
    level = int(args.level) if args.level is not None else int(tool["level"])
    # R-007: approvals are bound to (token_id, tool, level, exact
    # arguments). Mint the token being approved and report its id: a
    # later `tool run` mints its own token, so this approval applies
    # to the token printed here (e.g. a task token held by the
    # UI/phone) for these exact arguments only, not to future
    # unrelated runs.
    try:
        token = call_issue_token(
            client, token_scope_folders(tool_args), [args.tool],
            int(args.duration))
        token_id = public_token_record(token)["token_id"]
        approval_id = call_approve(client, token_id, args.tool, level,
                                   tool_args, int(args.duration))
    except Exception as exc:
        _err(f"approval failed: {exc}")
        return 1
    payload = {"tool": args.tool, "level": level, "approved": True,
               "token_id": token_id,
               "approval_id": approval_id if isinstance(approval_id, str) else None,
               "expiry": public_token_record(token)["expiry"]}
    _emit(payload, args.json,
          [f"approved {args.tool} (level {level}) for token {token_id} "
           f"(approval {payload['approval_id']}) until {payload['expiry']}"])
    return 0


def cmd_policy_taint(args):
    """Human-only: mark a token's context tainted (R-020).

    Use this after pasting or reading untrusted content outside a
    tool call — e.g. content the operator read by hand. Model-path
    code never calls this; automatic marking lives in the runtime.
    """
    state_dir = _state_dir(args)
    try:
        client = _require_policyd(state_dir)
    except PolicyUnavailable as exc:
        _err(str(exc))
        return 2
    try:
        tainted = client.taint(args.token_id)
    except Exception as exc:
        _err(f"taint failed: {exc}")
        return 1
    payload = {"token_id": args.token_id, "tainted": bool(tainted)}
    _emit(payload, args.json,
          [f"token {args.token_id} is now tainted — Level 3+ locked"])
    return 0


def cmd_policy_untaint(args):
    """Human-only: clear the taint flag for a token (R-020).

    This is the ONLY human-facing way to lift the Level 3+ lockout
    after automatic taint marking (the other is the operator's
    --no-default-taint startup choice for MCP sessions). No
    model-path code ever calls this: ``clear_taint`` / ``untaint``
    appear in no runtime, daemon, orchestrator, gateway or MCP file
    (guarded by tests/test_auto_taint.py).

    Residual, stated plainly: the policyd ``untaint`` op is
    reachable by anyone holding ``policyd.auth`` (which includes
    the daemon and the MCP server) — the separate approver
    credential that would close this is only a Proposed ADR (PR
    #70, not implemented). See docs/threat-model.md §4.1.
    """
    state_dir = _state_dir(args)
    try:
        client = _require_policyd(state_dir)
    except PolicyUnavailable as exc:
        _err(str(exc))
        return 2
    try:
        tainted = client.untaint(args.token_id)
    except Exception as exc:
        _err(f"untaint failed: {exc}")
        return 1
    payload = {"token_id": args.token_id, "tainted": bool(tainted)}
    _emit(payload, args.json,
          [f"token {args.token_id} taint cleared — Level 3+ lock lifted"])
    return 0


def cmd_token_issue(args):
    folders = [f.strip() for f in (args.folders or "").split(",") if f.strip()]
    tools = [t.strip() for t in (args.tools or "").split(",") if t.strip()]
    if not folders:
        folders = [os.getcwd()]
    if not tools:
        tools = ["*"]
    if int(args.duration) <= 0:
        _err("--duration must be positive")
        return 2
    state_dir = _state_dir(args)
    try:
        client = _require_policyd(state_dir)
    except PolicyUnavailable as exc:
        _err(str(exc))
        return 2
    try:
        token = call_issue_token(client, folders, tools, int(args.duration),
                                 network=bool(args.network))
    except Exception as exc:
        _err(f"could not issue token: {exc}")
        return 1
    # Print the public token record only — never the token secret and
    # never the policyd auth secret.
    payload = public_token_record(token, duration_seconds=int(args.duration))
    lines = [f"token_id: {payload['token_id']}",
             f"expiry:   {payload['expiry']}",
             f"folders:  {', '.join(payload['folders'])}",
             f"tools:    {', '.join(payload['tools'])}",
             f"network:  {'yes' if payload.get('network') else 'no'}"]
    _emit(payload, args.json, lines)
    return 0


def cmd_audit_verify(args):
    state_dir = _state_dir(args)
    log = get_audit_log(state_dir)
    ok, count, errors = audit_verify(log)
    payload = {"ok": ok, "entries": count, "errors": errors}
    if ok:
        lines = [f"audit OK — {count} entries, hash chain valid"]
    else:
        lines = [f"audit FAIL — {count} entries checked: {'; '.join(errors) or 'unknown error'}"]
    _emit(payload, args.json, lines)
    return 0 if ok else 1


def cmd_audit_show(args):
    state_dir = _state_dir(args)
    log = get_audit_log(state_dir)
    entries = audit_read_last(log, int(args.limit))
    payload = {"entries": entries, "count": len(entries)}
    if args.json:
        _emit(payload, True)
        return 0
    if not entries:
        print("(audit log is empty)")
        return 0
    for entry in entries:
        print(json.dumps(entry, sort_keys=True, default=str))
    return 0


def cmd_kill(args):
    state_dir = _state_dir(args)
    try:
        client = _require_policyd(state_dir)
    except PolicyUnavailable as exc:
        _err(str(exc))
        return 2
    client.kill()
    _emit({"kill_switch": True}, args.json, ["kill switch ON — all tool runs blocked"])
    return 0


def cmd_unkill(args):
    state_dir = _state_dir(args)
    try:
        client = _require_policyd(state_dir)
    except PolicyUnavailable as exc:
        _err(str(exc))
        return 2
    client.unkill()
    _emit({"kill_switch": False}, args.json, ["kill switch OFF"])
    return 0


def _readonly_engine(state_dir):
    """PolicyEngine for the read-only flag (file-backed, shared with policyd)."""
    try:
        from policy.engine import PolicyEngine
    except ImportError:
        return None
    try:
        return PolicyEngine(state_dir)
    except Exception:
        return None


def cmd_readonly(args):
    state_dir = _state_dir(args)
    engine = _readonly_engine(state_dir)
    if engine is None:
        _err("policy engine is not installed yet; cannot read the read-only flag")
        return 2
    action = args.readonly_command
    if action == "status":
        effective = bool(engine.is_readonly())
        payload = {"readonly": effective, "source": engine.readonly_source()}
        lines = [f"read-only mode: {'ON' if effective else 'OFF'}",
                 f"source: {payload['source']} "
                 "(env OPENCOBOT_READONLY overrides the persisted flag)"]
        _emit(payload, args.json, lines)
        return 0
    enabled = action == "on"
    engine.set_readonly(enabled)
    payload = {"readonly": enabled}
    lines = [f"read-only mode {'ON' if enabled else 'OFF'}"
             + (" — level 1+ tools are now denied" if enabled
                else " — level 1+ tools are allowed again")]
    _emit(payload, args.json, lines)
    return 0


def _gateway_configs():
    """Configured gateway providers: config-file overrides (if any)
    applied over the defaults (see core.model_gateway.load_gateway_configs)."""
    from core.model_gateway import load_gateway_configs

    return load_gateway_configs()


def _provider_egress(config):
    egress = getattr(config, "egress", None)
    if isinstance(egress, str) and egress:
        return egress
    if getattr(config, "kind", "") in ("ollama", "openai-compatible", "cli"):
        return "local-only"
    return "cloud-backed"


def cmd_gateway_providers(args):
    try:
        configs = _gateway_configs()
    except Exception as exc:
        _err(f"could not load gateway config: {exc}")
        return 2
    providers = []
    for config in configs:
        record = {"name": config.name, "kind": config.kind,
                  "egress": _provider_egress(config),
                  "model": config.model, "base_url": config.base_url}
        if getattr(args, "ping", False):
            try:
                from core.model_gateway import Gateway

                record["available"] = bool(
                    Gateway(configs=configs).ping(config))
            except Exception:
                record["available"] = False
        providers.append(record)
    payload = {"providers": providers, "count": len(providers)}
    lines = [f"{p['name']:<20} {p['kind']:<18} {p['egress']:<12} "
             f"{p['model']} ({p['base_url']})"
             + (f" available={p['available']}" if "available" in p else "")
             for p in providers] or ["(no gateway providers configured)"]
    _emit(payload, args.json, lines)
    return 0


def _benchmark_probe(gateway, provider_name):
    """One cheap call to check the provider answers before a benchmark.

    Returns an error string when the provider fails, needs approval, or
    returns no text -- so a missing model fails fast with a clear message
    instead of scoring 0.00 on all 7 tests with empty outputs.
    Returns None when the provider answered.
    """
    try:
        probe = gateway.complete("EXECUTOR", "Reply with the single word PING.",
                                 "public")
    except Exception as exc:
        return f"gateway call failed: {exc}"
    if not isinstance(probe, dict):
        return "gateway returned an unexpected response"
    if probe.get("error"):
        return str(probe["error"])
    if probe.get("needs_approval"):
        return ("gateway call needs approval (cloud escalation is not "
                "pre-approved for this provider)")
    if not (probe.get("text") or "").strip():
        return "gateway returned no text"
    return None


def cmd_benchmark(args):
    provider_name = args.provider
    try:
        configs = _gateway_configs()
    except Exception as exc:
        _err(f"could not load gateway config: {exc}")
        return 2
    names = [c.name for c in configs]
    if provider_name not in names:
        _err(f"provider {provider_name!r} is not configured "
             f"(configured: {', '.join(names) or 'none'}; "
             "see `opencobot gateway providers`)")
        return 2
    if getattr(args, "model", None):
        # One-run model override (does not touch the config file).
        for config in configs:
            if config.name == provider_name:
                config.model = args.model
    try:
        from core.benchmark import run_benchmark
    except ImportError:
        _err("benchmark support is not installed yet "
             "(core.benchmark, Phase 2 Worker B)")
        return 1
    from core.model_gateway import Gateway

    gateway = Gateway(configs=configs)

    probe_error = _benchmark_probe(gateway, provider_name)
    if probe_error is not None:
        model = next(c.model for c in configs if c.name == provider_name)
        _err(f"provider {provider_name!r} (model {model!r}) failed before "
             f"benchmark: {probe_error}. Check the model is installed "
             f"(`ollama pull {model}` for Ollama) or pick another model "
             f"with --model, or set it in the gateway config file "
             f"(see docs/GATEWAY.md).")
        return 2

    def call(prompt):
        complete = getattr(gateway, "complete", None)
        if callable(complete):
            result = complete("EXECUTOR", prompt, "public")
        else:
            result = gateway.chat(
                "EXECUTOR", [{"role": "user", "content": prompt}], "public")
        if isinstance(result, dict):
            if result.get("error"):
                raise RuntimeError(result["error"])
            if result.get("needs_approval"):
                raise RuntimeError("gateway call needs approval")
            text = str(result.get("text") or "")
            if not text.strip():
                raise RuntimeError("gateway returned no text")
            return text
        return str(result or "")

    try:
        report = run_benchmark(call, name=provider_name)
    except Exception as exc:
        _err(f"benchmark failed: {exc}")
        return 1
    if args.json:
        to_json = getattr(report, "to_json", None)
        if callable(to_json):
            data = to_json()
            print(data if isinstance(data, str) else json.dumps(data, indent=2))
        else:
            print(json.dumps({"report": str(report)}, indent=2))
        return 0
    to_text = getattr(report, "to_text", None)
    print(to_text() if callable(to_text) else str(report))
    return 0


def _ui_pid_path(state_dir):
    return Path(state_dir) / "ui.pid"


def _ui_port_open(port, timeout=0.2):
    try:
        conn = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        conn.close()
        return True
    except OSError:
        return False


def cmd_ui_start(args):
    state_dir = _state_dir(args)
    state_dir.mkdir(parents=True, exist_ok=True)
    host = getattr(args, "host", "127.0.0.1")
    if host not in ("127.0.0.1", "localhost"):
        _err(f"refusing non-localhost bind: {host!r} (web UI binds 127.0.0.1 only)")
        return 2
    port = int(args.port)
    pid_path = _ui_pid_path(state_dir)
    if pid_path.exists():
        try:
            pid = int(pid_path.read_text(encoding="utf-8").strip())
            if _pid_alive(pid):
                _emit({"running": True, "pid": pid},
                      args.json, [f"web UI already running (pid {pid})"])
                return 0
        except ValueError:
            pass
        pid_path.unlink(missing_ok=True)
    if not _spec_available("ui.web"):
        _err("ui.web is not installed yet; cannot start the web UI")
        return 1
    log_path = state_dir / "ui.log"
    log_fh = open(log_path, "ab")
    try:
        proc = subprocess.Popen(
            [sys.executable, "-m", "ui.web", "--state-dir", str(state_dir),
             "--host", "127.0.0.1", "--port", str(port)],
            stdin=subprocess.DEVNULL, stdout=log_fh, stderr=log_fh,
            start_new_session=True, close_fds=True)
    finally:
        log_fh.close()
    pid_path.write_text(str(proc.pid), encoding="utf-8")
    ready = False
    deadline = time.time() + 5.0
    while time.time() < deadline:
        if _ui_port_open(port):
            ready = True
            break
        if proc.poll() is not None:
            _err(f"web UI exited immediately (see {log_path})")
            pid_path.unlink(missing_ok=True)
            return 1
        time.sleep(0.1)
    if not ready:
        if _pid_alive(proc.pid):
            _terminate_pid(proc.pid)
        _err(f"web UI did not open port {port} within 5s (see {log_path})")
        pid_path.unlink(missing_ok=True)
        return 1
    payload = {"running": True, "pid": proc.pid,
               "url": f"http://127.0.0.1:{port}/"}
    lines = [f"web UI started (pid {proc.pid}) at http://127.0.0.1:{port}/",
             f"auth token: see {state_dir / 'daemon.auth'} (never printed)"]
    _emit(payload, args.json, lines)
    return 0


def cmd_ui_stop(args):
    state_dir = _state_dir(args)
    pid_path = _ui_pid_path(state_dir)
    if not pid_path.exists():
        _emit({"running": False}, args.json, ["web UI not running"])
        return 1
    try:
        pid = int(pid_path.read_text(encoding="utf-8").strip())
    except ValueError:
        _err(f"corrupt PID file {pid_path}")
        return 1
    if _pid_alive(pid):
        _terminate_pid(pid)
    pid_path.unlink(missing_ok=True)
    _emit({"running": False, "pid": pid}, args.json,
          [f"web UI stopped (pid {pid})"])
    return 0


def cmd_ui_status(args):
    state_dir = _state_dir(args)
    pid, running = None, False
    pid_path = _ui_pid_path(state_dir)
    if pid_path.exists():
        try:
            pid = int(pid_path.read_text(encoding="utf-8").strip())
            running = _pid_alive(pid)
        except ValueError:
            pid = None
    payload = {"running": running, "pid": pid}
    lines = [f"web UI running (pid {pid})" if running else "web UI not running"]
    _emit(payload, args.json, lines)
    return 0 if running else 1


def cmd_doctor(args):
    state_dir = _state_dir(args)
    checks = []  # (name, status, detail, essential) status in PASS/FAIL/INFO

    if sys.version_info >= (3, 10):
        checks.append(("python", "PASS", f"{sys.version.split()[0]} (>= 3.10)", True))
    else:
        checks.append(("python", "FAIL", f"{sys.version.split()[0]} (< 3.10 required)", True))

    try:
        import pytest  # noqa: F401
        checks.append(("pytest", "PASS", f"pytest {pytest.__version__} available", True))
    except ImportError:
        checks.append(("pytest", "FAIL", "pytest not importable", True))

    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        probe = state_dir / ".doctor-write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        checks.append(("state dir", "PASS", f"{state_dir} writable", True))
    except OSError as exc:
        checks.append(("state dir", "FAIL", f"{state_dir} not writable: {exc}", True))

    # R-006: permission bits on the state dir and private files.
    # Tighten any that are wider; report what cannot be tightened.
    import stat as _stat

    for name, want in ((".", 0o700), ("policyd.auth", 0o600),
                       ("daemon.auth", 0o600), ("audit.jsonl", 0o600),
                       ("approvals.json", 0o600), ("policyd.sock", 0o600),
                       ("daemon.sock", 0o600)):
        path = state_dir if name == "." else state_dir / name
        label = "state dir perms" if name == "." else f"{name} perms"
        if sys.platform == "win32" and name.endswith(".sock"):
            # No socket files on Windows: policyd and the daemon
            # serve on named pipes, so "not created yet" would be a
            # lie — the transport exists, just not as a file.
            checks.append((label, "INFO",
                           "named pipe on Windows (no socket file)", False))
            continue
        if not path.exists():
            checks.append((label, "INFO", "not created yet", False))
            continue
        try:
            mode = _stat.S_IMODE(path.stat().st_mode)
        except OSError as exc:
            checks.append((label, "FAIL", f"cannot stat: {exc}", True))
            continue
        if sys.platform == "win32":
            checks.append((
                label,
                "INFO",
                f"{oct(mode)} (Windows uses NTFS DACLs rather than POSIX {oct(want)} bits)",
                False,
            ))
            continue
        if mode == want:
            checks.append((label, "PASS", f"{oct(mode)}", True))
        else:
            try:
                os.chmod(path, want)
                new_mode = _stat.S_IMODE(path.stat().st_mode)
                if new_mode == want:
                    checks.append((label, "PASS",
                                   f"was {oct(mode)}, tightened to {oct(want)}",
                                   True))
                else:
                    checks.append((label, "FAIL",
                                   f"{oct(new_mode)} after chmod (want {oct(want)})",
                                   True))
            except OSError as exc:
                checks.append((label, "FAIL",
                               f"{oct(mode)} (want {oct(want)}): {exc}", True))

    # R-006: the boundary is a same-user boundary, not a real OS
    # boundary. policyd and the daemon run as the same UID as the
    # CLI, so a process running as this user can read the state dir
    # (which is why the 0700/0600 bits above matter). A real OS
    # boundary needs policyd under a separate OS user — see the
    # README section "Running policyd as a separate user".
    #
    # Windows has no os.getuid, so the identity check cannot run
    # there: report it as skipped (INFO, non-essential) instead of
    # crashing doctor with AttributeError.
    getuid = getattr(os, "getuid", None)
    if getuid is None:
        checks.append(("policy boundary", "INFO",
                       "unavailable on Windows (no os.getuid): "
                       "same-user identity check skipped", False))
    else:
        try:
            owner = state_dir.stat().st_uid
            same_user = owner == getuid()
        except OSError:
            same_user = True
        if same_user:
            checks.append(("policy boundary", "WARN",
                           "same-user boundary, not a real OS boundary: "
                           "policyd/daemon run as your UID; run policyd as "
                           "a separate OS user for a real boundary "
                           "(README: 'Running policyd as a separate user')",
                           False))
        else:
            checks.append(("policy boundary", "PASS",
                           "state dir owned by a different UID than this "
                           "process (separate-user policyd)", False))

    # policyd: the real separate process. There is no in-process
    # fallback any more (R-009) — if policyd is not installed or
    # cannot start, this is a FAIL, not a downgrade.
    try:
        status, _proc = ensure_policyd(state_dir)
        if status == "running":
            checks.append(("policyd", "PASS", "reachable", True))
        else:
            checks.append(("policyd", "FAIL", "could not start; see policyd.log", True))
    except PolicyUnavailable as exc:
        checks.append(("policyd", "FAIL", str(exc), True))

    # Whether the live transport exists at all: the socket file on
    # POSIX, an answering named pipe on Windows (there is no socket
    # file there, so a bare .exists() check would always say the
    # daemon is down even while it is listening).
    if sys.platform == "win32":
        transport_exists = _daemon_reachable(state_dir)
        transport_name = "named pipe"
    else:
        transport_exists = (state_dir / "daemon.sock").exists()
        transport_name = "socket"
    if transport_exists and _query_daemon(state_dir, "status") is not None:
        checks.append(("daemon", "PASS", f"reachable ({transport_name})", False))
    elif transport_exists:
        checks.append(("daemon", "INFO",
                       f"{transport_name} exists but status query failed", False))
    else:
        checks.append(("daemon", "INFO", "not running", False))

    try:
        conn = socket.create_connection(("127.0.0.1", 11434), timeout=1.0)
        conn.close()
        checks.append(("ollama", "PASS", "reachable at localhost:11434", False))
    except OSError:
        checks.append(("ollama", "INFO", "not running (localhost:11434 unreachable)", False))

    display = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    if display:
        checks.append(("display", "PASS", f"present ({display})", False))
    else:
        checks.append(("display", "INFO", "not present (headless, no DISPLAY/WAYLAND_DISPLAY)", False))

    payload = {"checks": [{"name": n, "status": s, "detail": d, "essential": e}
                          for n, s, d, e in checks]}
    lines = [f"{status:<4} {name:<10} {detail}" for name, status, detail, _e in checks]
    _emit(payload, args.json, lines)
    essential_failed = any(s == "FAIL" and e for _n, s, _d, e in checks)
    return 0 if not essential_failed else 1


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="opencobot",
        description="OpenCobot CLI — local-first computer control (Phase 1 Linux MVP).")
    parser.add_argument("--state-dir", default=None,
                        help="state directory (default: $OPENCOBOT_STATE or ~/.opencobot)")
    parser.add_argument("--json", action="store_true", default=False,
                        help="machine-readable JSON output")
    parser.add_argument("--version", action="version", version=f"opencobot {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # tools list
    p_tools = sub.add_parser("tools", help="inspect the tool registry")
    tools_sub = p_tools.add_subparsers(dest="tools_command", required=True)
    p_list = tools_sub.add_parser("list", help="list tools (no daemon needed)")
    p_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_list.set_defaults(func=cmd_tools_list)

    # tool run
    p_tool = sub.add_parser("tool", help="run a tool through policy + runtime")
    tool_sub = p_tool.add_subparsers(dest="tool_command", required=True)
    p_run = tool_sub.add_parser("run", help="run one tool with a scoped token")
    p_run.add_argument("name", help="tool name (see `opencobot tools list`)")
    p_run.add_argument("--args-json", default=None,
                       help='JSON object of arguments, e.g. \'{"path": "/tmp"}\'')
    p_run.add_argument("--tainted", action="store_true",
                       help="mark the call as tainted (untrusted context)")
    p_run.add_argument("--network", action="store_true",
                       help="issue this run's token with network access "
                            "(needed for network calls such as curl; "
                            "default: no network)")
    p_run.add_argument("--approve", action="store_true",
                       help="explicitly approve this run (human at the terminal; "
                            "needed for level 3+ tools, applies to this run only)")
    p_run.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_run.set_defaults(func=cmd_tool_run)

    # daemon
    p_daemon = sub.add_parser("daemon", help="manage the local daemon")
    daemon_sub = p_daemon.add_subparsers(dest="daemon_command", required=True)
    daemon_parsers = {}
    for name, func, help_text in (
            ("start", cmd_daemon_start, "start the daemon (detached)"),
            ("stop", cmd_daemon_stop, "stop the daemon"),
            ("status", cmd_daemon_status, "report daemon status")):
        p = daemon_sub.add_parser(name, help=help_text)
        p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        p.set_defaults(func=func)
        daemon_parsers[name] = p
    # R-031: the daemon serves only tokens scoped inside its allowed
    # roots (default: its working directory). Grant more roots here.
    daemon_parsers["start"].add_argument(
        "--allowed-root", dest="allowed_roots", action="append", default=None,
        help="filesystem root the daemon may serve tool calls for "
             "(repeatable; default: the working directory only)")

    # policy
    p_policy = sub.add_parser("policy", help="query the policy engine")
    policy_sub = p_policy.add_subparsers(dest="policy_command", required=True)
    p_check = policy_sub.add_parser("check", help="print the policy decision without executing")
    p_check.add_argument("--tool", required=True, help="tool name")
    p_check.add_argument("--level", type=int, default=None,
                         help="permission level (default: the tool's registered level)")
    p_check.add_argument("--args-json", default=None, help="JSON object of arguments")
    p_check.add_argument("--network", action="store_true",
                         help="issue the check token with network access")
    p_check.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_check.set_defaults(func=cmd_policy_check)
    p_approve = policy_sub.add_parser("approve", help="approve one exact tool call for a limited time")
    p_approve.add_argument("--tool", required=True, help="tool name")
    p_approve.add_argument("--args-json", default=None,
                           help="JSON object of the exact arguments being approved "
                                "(default {} — the approval then only matches "
                                "calls with no arguments)")
    p_approve.add_argument("--level", type=int, default=None,
                           help="permission level (default: the tool's registered level)")
    p_approve.add_argument("--duration", type=int, default=600,
                           help="approval lifetime in seconds (default 600)")
    p_approve.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_approve.set_defaults(func=cmd_policy_approve)
    p_taint = policy_sub.add_parser("taint", help="human-only: mark a token's context tainted (locks Level 3+)")
    p_taint.add_argument("--token-id", required=True, help="capability token id to mark tainted")
    p_taint.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_taint.set_defaults(func=cmd_policy_taint)
    p_untaint = policy_sub.add_parser("untaint", help="human-only: clear the taint flag for a token (lifts the Level 3+ lock)")
    p_untaint.add_argument("--token-id", required=True, help="capability token id to clear taint for")
    p_untaint.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_untaint.set_defaults(func=cmd_policy_untaint)

    # token
    p_token = sub.add_parser("token", help="capability tokens")
    token_sub = p_token.add_subparsers(dest="token_command", required=True)
    p_issue = token_sub.add_parser("issue", help="issue a scoped capability token")
    p_issue.add_argument("--folders", default="", help="comma-separated folders, e.g. /home/u/work,/tmp")
    p_issue.add_argument("--tools", default="", help="comma-separated tools, e.g. list_dir,read_file")
    p_issue.add_argument("--network", action="store_true",
                         help="allow network calls under this token "
                              "(default: no network — fail closed)")
    p_issue.add_argument("--duration", type=int, default=600,
                         help="lifetime in seconds (default 600)")
    p_issue.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_issue.set_defaults(func=cmd_token_issue)

    # audit
    p_audit = sub.add_parser("audit", help="inspect the audit log")
    audit_sub = p_audit.add_subparsers(dest="audit_command", required=True)
    p_verify = audit_sub.add_parser("verify", help="verify the audit hash chain")
    p_verify.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_verify.set_defaults(func=cmd_audit_verify)
    p_show = audit_sub.add_parser("show", help="print the last N audit entries")
    p_show.add_argument("--limit", type=int, default=20, help="entries to show (default 20)")
    p_show.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_show.set_defaults(func=cmd_audit_show)

    # kill / unkill / doctor
    p_kill = sub.add_parser("kill", help="engage the kill switch (blocks all tool runs)")
    p_kill.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_kill.set_defaults(func=cmd_kill)
    p_unkill = sub.add_parser("unkill", help="release the kill switch")
    p_unkill.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_unkill.set_defaults(func=cmd_unkill)

    # readonly (Phase 2)
    p_readonly = sub.add_parser("readonly", help="read-only mode: deny level 1+ tools")
    readonly_sub = p_readonly.add_subparsers(dest="readonly_command", required=True)
    for name, help_text in (
            ("on", "turn read-only mode ON (level 1+ tools denied)"),
            ("off", "turn read-only mode OFF"),
            ("status", "show the effective read-only state")):
        p = readonly_sub.add_parser(name, help=help_text)
        p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        p.set_defaults(func=cmd_readonly)

    # gateway (Phase 2)
    p_gateway = sub.add_parser("gateway", help="model gateway providers")
    gateway_sub = p_gateway.add_subparsers(dest="gateway_command", required=True)
    p_providers = gateway_sub.add_parser("providers", help="list configured providers")
    p_providers.add_argument("--ping", action="store_true",
                             help="probe each provider (localhost only, may take a moment)")
    p_providers.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_providers.set_defaults(func=cmd_gateway_providers)

    # benchmark (Phase 2; wired to core.benchmark when installed)
    p_benchmark = sub.add_parser("benchmark", help="benchmark a gateway provider")
    p_benchmark.add_argument("--provider", required=True,
                             help="provider name (see `opencobot gateway providers`)")
    p_benchmark.add_argument("--model", default=None,
                             help="model to use for this run only "
                                  "(overrides the gateway config file)")
    p_benchmark.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_benchmark.set_defaults(func=cmd_benchmark)

    # web UI (Phase 2) — `ui` and `web` are the same command
    for ui_name in ("ui", "web"):
        p_ui = sub.add_parser(ui_name, help="manage the local web UI (127.0.0.1 only)")
        ui_sub = p_ui.add_subparsers(dest="ui_command", required=True)
        p_start = ui_sub.add_parser("start", help="start the web UI (detached)")
        p_start.add_argument("--port", type=int, default=8765,
                             help="port (default 8765)")
        p_start.add_argument("--host", default="127.0.0.1",
                             help="bind host; only 127.0.0.1/localhost allowed")
        p_start.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        p_start.set_defaults(func=cmd_ui_start)
        p_stop = ui_sub.add_parser("stop", help="stop the web UI")
        p_stop.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        p_stop.set_defaults(func=cmd_ui_stop)
        p_status = ui_sub.add_parser("status", help="report web UI status")
        p_status.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        p_status.set_defaults(func=cmd_ui_status)

    p_doctor = sub.add_parser("doctor", help="environment check")
    p_doctor.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p_doctor.set_defaults(func=cmd_doctor)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "json"):
        args.json = False
    try:
        return int(args.func(args))
    except PolicyUnavailable as exc:
        _err(f"policy unavailable: {exc}")
        return 2
    except RuntimeUnavailable as exc:
        _err(f"runtime unavailable: {exc}")
        return 2
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        _err("interrupted")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
