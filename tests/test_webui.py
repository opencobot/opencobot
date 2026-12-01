"""Tests for the Phase 2 web UI (ui/web.py) and `opencobot ui` CLI.

Starts the real server on an ephemeral localhost port and fetches it
with urllib. No network beyond loopback, no framework, no CDN.
"""

import json
import os
import re
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.memory import Memory  # noqa: E402
from core.orchestrator import load_orchestrator_config  # noqa: E402
from policy.audit import AuditLog  # noqa: E402
from policy.client import PolicyClient, PolicyUnavailable  # noqa: E402
from policy.engine import PolicyEngine, argument_hash  # noqa: E402
from policy.policyd import _load_or_create_auth, serve  # noqa: E402
from tests._procutil import kill_pid_file, unique_policyd_pipe  # noqa: E402
from tests.test_policy import _RecordingTransport  # noqa: E402
from ui.web import (  # noqa: E402
    LoginRateLimiter,
    WebUIBackend,
    create_server,
    load_auth_token,
    start_server_in_thread,
    validate_host,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-m", "cli.opencobot_cli"]


@pytest.fixture()
def server(tmp_path, monkeypatch):
    unique_policyd_pipe(monkeypatch)
    state_dir = tmp_path / "state"
    # R-022: the UI routes policy writes through policyd, so policyd
    # must be running for approve/readonly/kill to work.
    state_dir.mkdir(parents=True, exist_ok=True)
    stop = threading.Event()
    thread = threading.Thread(target=serve, args=(state_dir, stop),
                              daemon=True)
    thread.start()
    try:
        deadline = time.time() + 10
        while True:
            try:
                PolicyClient(state_dir).status()
                break
            except (PolicyUnavailable, OSError):
                if time.time() > deadline:
                    raise AssertionError("policyd did not start")
                time.sleep(0.05)
        srv = start_server_in_thread(state_dir, port=0)
        token = load_auth_token(state_dir)
        yield {"server": srv, "state_dir": state_dir, "token": token,
               "port": srv.server_address[1]}
        srv.shutdown()
        srv.server_close()
    finally:
        stop.set()
        thread.join(timeout=5)


def fetch(port, path, method="GET", data=None, token="ok", headers=None,
          raw_headers=None):
    hdrs = dict(headers or {})
    if raw_headers is None:
        if token == "ok":
            hdrs["Authorization"] = "Bearer PLACEHOLDER"
        elif token == "bad":
            hdrs["Authorization"] = "Bearer wrong-token"
    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}",
                                 data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def fetch_auth(server, path, **kwargs):
    """fetch() with the real token substituted in."""
    token = kwargs.pop("token", "ok")
    if token == "ok":
        kwargs.setdefault("headers", {})
        kwargs["headers"]["Authorization"] = f"Bearer {server['token']}"
        return fetch(server["port"], path, token=None, **kwargs)
    return fetch(server["port"], path, token=token, **kwargs)


def fetch_with_headers(port, path, method="GET", data=None, token="ok",
                       headers=None):
    """fetch() plus the response headers (for Retry-After assertions)."""
    hdrs = dict(headers or {})
    if token == "ok":
        hdrs.setdefault("Authorization", "Bearer PLACEHOLDER")
    elif token == "bad":
        hdrs.setdefault("Authorization", "Bearer wrong-token")
    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}",
                                 data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8"), dict(exc.headers)


# -- auth -----------------------------------------------------------------

def test_missing_token_rejected(server):
    status, body = fetch(server["port"], "/api/status", token=None)
    assert status == 401
    assert json.loads(body)["error"] == "unauthorized"


def test_wrong_token_rejected(server):
    status, _ = fetch(server["port"], "/api/status", token="bad")
    assert status == 401


def test_token_in_query_param_rejected(server):
    # R-013: the daemon token in a URL (?token=) used to be accepted;
    # it is now rejected -- the token must never appear in a URL,
    # browser history or server log. Browsers sign in via POST /login
    # and get a session cookie instead.
    status, body = fetch(server["port"],
                         f"/api/status?token={server['token']}", token=None)
    assert status == 401
    assert json.loads(body)["error"] == "unauthorized"


def test_unauthenticated_root_serves_login_form(server):
    status, body = fetch(server["port"], "/", token=None)
    assert status == 401
    assert "daemon auth token" in body
    assert "<form" in body


# -- status page + endpoints ----------------------------------------------

def test_status_page_and_api_status(server):
    status, body = fetch_auth(server, "/")
    assert status == 200
    assert "OpenCobot" in body and "Read-only" in body
    assert "cdn" not in body.lower() and "<script" not in body.lower()
    status, body = fetch_auth(server, "/api/status")
    assert status == 200
    payload = json.loads(body)
    assert payload["readonly"] is False
    assert payload["killed"] is False
    assert payload["tools"] >= 20
    assert payload["providers"] == ["ollama-local", "openai-compatible"]


def test_tools_and_providers(server):
    _, body = fetch_auth(server, "/api/tools")
    payload = json.loads(body)
    assert payload["ok"] is True
    names = {t["name"] for t in payload["tools"]}
    assert {"list_dir", "read_file", "run_command"} <= names
    _, body = fetch_auth(server, "/api/providers")
    providers = json.loads(body)["providers"]
    assert [p["name"] for p in providers] == ["ollama-local", "openai-compatible"]
    assert all(p["egress"] == "local-only" for p in providers)
    assert all(p["kind"] and p["model"] for p in providers)


def test_benchmark_endpoint_returns_report(server):
    # core.benchmark landed with the benchmark slice, so the endpoint
    # now runs a real report (against the first configured provider,
    # ollama-local, which is not running here — score 0, still a report).
    status, body = fetch_auth(server, "/api/benchmark")
    assert status == 200
    payload = json.loads(body)
    assert payload["ok"] is True
    assert "ollama-local" in payload["report"]
    assert "profile" in payload["report"]


def test_unknown_path_404(server):
    status, body = fetch_auth(server, "/api/nope")
    assert status == 404


# -- readonly + kill through the UI -----------------------------------------

def test_readonly_toggle_through_ui(server):
    engine = PolicyEngine(server["state_dir"])
    assert engine.is_readonly() is False
    status, body = fetch_auth(server, "/api/readonly", method="POST",
                              data={"enabled": True})
    assert status == 200
    assert json.loads(body) == {"ok": True, "readonly": True}
    assert PolicyEngine(server["state_dir"]).is_readonly() is True
    _, body = fetch_auth(server, "/api/status")
    assert json.loads(body)["readonly"] is True
    status, body = fetch_auth(server, "/api/readonly", method="POST",
                              data={"enabled": False})
    assert json.loads(body) == {"ok": True, "readonly": False}


def test_readonly_post_needs_boolean(server):
    status, body = fetch_auth(server, "/api/readonly", method="POST", data={})
    assert status == 400


def test_kill_through_ui(server):
    engine = PolicyEngine(server["state_dir"])
    status, body = fetch_auth(server, "/api/kill", method="POST",
                              data={"killed": True})
    assert status == 200
    assert json.loads(body) == {"ok": True, "killed": True}
    assert engine.is_killed() is True
    _, body = fetch_auth(server, "/api/status")
    assert json.loads(body)["killed"] is True
    fetch_auth(server, "/api/kill", method="POST", data={"killed": False})
    assert PolicyEngine(server["state_dir"]).is_killed() is False


# -- approvals + audit -------------------------------------------------------

def test_approvals_list_approve_deny(server):
    engine = PolicyEngine(server["state_dir"])
    approval_id = engine.approve("tok-1", "run_command", 3, {}, 600)
    _, body = fetch_auth(server, "/api/approvals")
    approvals = json.loads(body)["approvals"]
    assert any(a["id"] == approval_id and a["tool_name"] == "run_command"
               for a in approvals)
    # Deny (revoke) through the UI.
    status, body = fetch_auth(server, f"/api/approvals/{approval_id}/deny",
                              method="POST", data={})
    assert status == 200
    assert json.loads(body) == {"ok": True, "revoked": approval_id}
    assert engine.has_approval("tok-1", "run_command", 3, {}) is False
    # Denying an unknown id is a 404.
    status, _ = fetch_auth(server, "/api/approvals/nope/deny",
                           method="POST", data={})
    assert status == 404
    # Approve through the UI creates a real approval (human in the UI).
    status, body = fetch_auth(server, "/api/approvals/new/approve",
                              method="POST",
                              data={"token_id": "tok-2", "tool_name": "read_file"})
    assert status == 200
    new_id = json.loads(body)["approval_id"]
    assert engine.has_approval("tok-2", "read_file", 0, {}) is True
    # Approving with no body and an unknown id is a 400.
    status, _ = fetch_auth(server, "/api/approvals/nope/approve",
                           method="POST", data={})
    assert status == 400
    engine.revoke_approval(new_id)


def test_audit_endpoint_shows_actions(server):
    fetch_auth(server, "/api/readonly", method="POST", data={"enabled": True})
    fetch_auth(server, "/api/readonly", method="POST", data={"enabled": False})
    _, body = fetch_auth(server, "/api/audit")
    entries = json.loads(body)["entries"]
    assert any(e.get("type") == "readonly_changed" and e.get("readonly") is True
               for e in entries)
    _, body = fetch_auth(server, "/api/audit?limit=1")
    assert len(json.loads(body)["entries"]) == 1


# -- policyd routing (R-022) -------------------------------------------------

def test_backend_policy_calls_use_client_not_engine(tmp_path, monkeypatch):
    """approve/revoke/set_readonly/set_killed/status use PolicyClient.

    The engine import is blocked outright; the client runs over a
    recording fake transport so the exact ops can be asserted.
    """
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    _load_or_create_auth(state_dir)
    fake = _RecordingTransport([
        {"ok": True, "approval_id": "appr-1"},              # approve
        {"ok": True, "revoked": True},                      # revoke
        {"ok": True, "readonly": True, "source": "file"},   # set_readonly
        {"ok": True, "killed": True},                       # kill
        {"ok": True, "killed": True, "socket": "unix",
         "audit_entries": 2},                               # status (set_killed)
        {"ok": True, "readonly": True, "source": "file"},   # readonly_info
        {"ok": True, "killed": True, "socket": "unix",
         "audit_entries": 2},                               # status (status())
    ])
    client = PolicyClient(state_dir, transport=fake)
    backend = WebUIBackend(state_dir)
    monkeypatch.setattr(backend, "_policyd", lambda: client)
    monkeypatch.setitem(sys.modules, "policy.engine", None)
    assert backend.approve("tok-1", "read_file", 0, {}, 600) == "appr-1"
    assert backend.revoke_approval("appr-1") is True
    assert backend.set_readonly(True) is True
    assert backend.set_killed(True) is True
    payload = backend.status()
    assert payload["readonly"] is True
    assert payload["readonly_source"] == "file"
    assert payload["killed"] is True
    assert payload["audit_entries"] == 2
    assert [r["op"] for r in fake.requests] == [
        "approve", "revoke_approval", "readonly", "kill", "status",
        "readonly", "status",
    ]
    assert fake.requests[0]["token_id"] == "tok-1"
    assert fake.requests[0]["tool_name"] == "read_file"
    assert fake.requests[2]["enabled"] is True


def test_backend_status_falls_back_when_policyd_down(tmp_path, monkeypatch):
    """status() still loads with no policyd (direct file reads)."""
    monkeypatch.delenv("OPENCOBOT_READONLY", raising=False)
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    engine = PolicyEngine(state_dir)
    engine.set_readonly(True)
    backend = WebUIBackend(state_dir)
    payload = backend.status()
    assert payload["readonly"] is True
    assert payload["readonly_source"] == "file"
    assert payload["killed"] is False
    assert payload["policyd_socket"] is False
    # Writes do NOT fall back: they fail closed.
    with pytest.raises(PolicyUnavailable):
        backend.set_readonly(False)
    with pytest.raises(PolicyUnavailable):
        backend.approve("tok-1", "read_file", 0, {}, 600)


# -- localhost-only binding ---------------------------------------------------

@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.1", "", "example.com"])
def test_non_localhost_bind_refused(host):
    with pytest.raises(ValueError, match="non-localhost"):
        validate_host(host)
    with pytest.raises(ValueError, match="non-localhost"):
        create_server(Path("/tmp/does-not-matter-opencobot"), host=host, port=0)


def test_localhost_alias_accepted(tmp_path):
    srv = create_server(tmp_path / "state", host="localhost", port=0)
    assert srv.server_address[0] == "127.0.0.1"
    srv.server_close()


# -- R-025 Origin allowlist + login rate limiting ---------------------------

def test_cross_origin_post_rejected(server):
    engine = PolicyEngine(server["state_dir"])
    assert engine.is_readonly() is False
    status, body = fetch_auth(
        server, "/api/readonly", method="POST", data={"enabled": True},
        headers={"Origin": "http://evil.example"})
    assert status == 403
    assert json.loads(body)["error"] == "cross-origin request rejected"
    # Nothing changed state: the rejection happens before auth/handler.
    assert PolicyEngine(server["state_dir"]).is_readonly() is False


def test_cross_origin_post_wrong_port_rejected(server):
    # Same host, wrong port: a page served from another local port is
    # not this UI.
    status, _ = fetch_auth(
        server, "/api/readonly", method="POST", data={"enabled": True},
        headers={"Origin": f"http://127.0.0.1:{server['port'] + 1}"})
    assert status == 403


def test_same_origin_post_allowed(server):
    engine = PolicyEngine(server["state_dir"])
    for origin in (f"http://127.0.0.1:{server['port']}",
                   f"http://localhost:{server['port']}"):
        status, body = fetch_auth(
            server, "/api/readonly", method="POST", data={"enabled": True},
            headers={"Origin": origin})
        assert status == 200, origin
        assert json.loads(body) == {"ok": True, "readonly": True}
        status, body = fetch_auth(
            server, "/api/readonly", method="POST", data={"enabled": False},
            headers={"Origin": origin})
        assert status == 200, origin
    assert engine.is_readonly() is False


def test_no_origin_post_allowed(server):
    # No Origin header (curl/scripts) is allowed: only a browser
    # sends Origin, and a missing one cannot be cross-site.
    status, body = fetch_auth(server, "/api/readonly", method="POST",
                              data={"enabled": True})
    assert status == 200
    assert json.loads(body) == {"ok": True, "readonly": True}
    fetch_auth(server, "/api/readonly", method="POST", data={"enabled": False})


def _login(server, token, headers=None):
    """POST /login with a token; returns (status, body, headers)."""
    return fetch_with_headers(server["port"], "/login", method="POST",
                              data={"token": token}, token=None,
                              headers=headers)


def _short_limiter(server, max_failures=3, window_seconds=60):
    """Swap in a small limiter so throttling tests run in milliseconds."""
    server["server"].RequestHandlerClass.login_limiter = LoginRateLimiter(
        max_failures=max_failures, window_seconds=window_seconds)


def test_cross_origin_login_rejected(server):
    # The Origin check runs before the login limiter, so a cross-site
    # page can neither log in nor burn the victim's login budget.
    status, _, _ = _login(server, "wrong-token",
                          headers={"Origin": "http://evil.example"})
    assert status == 403


def test_login_throttled_after_failures(server):
    _short_limiter(server)
    for _ in range(3):
        status, _, _ = _login(server, "wrong-token")
        assert status == 401
    # 4th failure inside the window: 429 with Retry-After.
    status, body, headers = _login(server, "wrong-token")
    assert status == 429
    assert json.loads(body)["error"] == "too many failed login attempts"
    lower = {k.lower(): v for k, v in headers.items()}
    retry_after = int(lower["retry-after"])
    assert 0 < retry_after <= 60
    # Even the correct token is refused while throttled.
    status, _, _ = _login(server, server["token"])
    assert status == 429


def test_successful_login_resets_failure_count(server):
    _short_limiter(server)
    for _ in range(2):
        assert _login(server, "wrong-token")[0] == 401
    # A successful login clears the counter ...
    status, _, headers = _login(server, server["token"])
    assert status == 200
    lower = {k.lower(): v for k, v in headers.items()}
    assert "opencobot_session" in lower.get("set-cookie", "")
    # ... so three more failures are tolerated before the 429.
    for _ in range(3):
        assert _login(server, "wrong-token")[0] == 401
    assert _login(server, "wrong-token")[0] == 429


def test_login_window_expiry(server):
    _short_limiter(server, window_seconds=1)
    for _ in range(3):
        assert _login(server, "wrong-token")[0] == 401
    assert _login(server, "wrong-token")[0] == 429
    time.sleep(1.2)  # the window expires; the counter restarts
    assert _login(server, "wrong-token")[0] == 401


# -- `opencobot ui` CLI ---------------------------------------------------------

def _free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest.fixture()
def ui_state(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    yield state
    # Platform-aware kill (tests/_procutil.py, BUG-D): os.kill with
    # SIGTERM is invalid on Windows (WinError 87).
    kill_pid_file(state, "ui.pid")


def run_cli(state_dir, *args):
    return subprocess.run(
        CLI + ["--state-dir", str(state_dir), *args],
        cwd=REPO_ROOT, capture_output=True, text=True, timeout=60)


def test_cli_ui_start_status_stop(ui_state):
    port = _free_port()
    proc = run_cli(ui_state, "ui", "start", "--port", str(port))
    assert proc.returncode == 0, proc.stderr
    assert f"http://127.0.0.1:{port}/" in proc.stdout
    assert "daemon.auth" in proc.stdout
    token = load_auth_token(ui_state)
    assert token not in proc.stdout  # the auth secret is never printed
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/status",
        headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        assert json.loads(resp.read())["ok"] is True
    proc = run_cli(ui_state, "ui", "status")
    assert proc.returncode == 0
    assert "running" in proc.stdout
    proc = run_cli(ui_state, "ui", "stop")
    assert proc.returncode == 0
    proc = run_cli(ui_state, "ui", "status")
    assert proc.returncode == 1
    assert "not running" in proc.stdout


def test_cli_ui_refuses_non_localhost(ui_state):
    proc = run_cli(ui_state, "ui", "start", "--host", "0.0.0.0",
                   "--port", str(_free_port()))
    assert proc.returncode == 2
    assert "non-localhost" in proc.stderr


def test_cli_web_alias_status(ui_state):
    proc = run_cli(ui_state, "web", "status")
    assert proc.returncode == 1
    assert "not running" in proc.stdout


def test_cli_gateway_providers_and_benchmark_errors(ui_state):
    proc = run_cli(ui_state, "gateway", "providers")
    assert proc.returncode == 0
    assert "ollama-local" in proc.stdout
    assert "openai-compatible" in proc.stdout
    proc = run_cli(ui_state, "gateway", "providers", "--json")
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["count"] == 2
    assert payload["providers"][0]["name"] == "ollama-local"
    proc = run_cli(ui_state, "benchmark", "--provider", "no-such-provider")
    assert proc.returncode != 0
    assert "not configured" in proc.stderr
    # Benchmarking a configured provider whose model is not installed
    # fails fast with a clear error (exit 2) instead of scoring 0.00
    # on all 7 tests with empty outputs -- see ADR-007.
    proc = run_cli(ui_state, "benchmark", "--provider", "ollama-local")
    assert proc.returncode == 2
    assert "llama3.1" in proc.stderr
    assert "failed before benchmark" in proc.stderr


# -- web UI redesign: approvals inbox, tokens, runs, models --------------

def fetch_form_auth(server, path, fields, headers=None):
    """POST urlencoded form fields with the real token.

    The browser L3 / inbox forms post urlencoded bodies, not JSON,
    so these tests go through the form branch of _read_body.
    Returns (status, body).
    """
    body = urllib.parse.urlencode(fields).encode("utf-8")
    hdrs = {"Authorization": f"Bearer {server['token']}",
            "Content-Type": "application/x-www-form-urlencoded"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(
        f"http://127.0.0.1:{server['port']}{path}",
        data=body, headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def _gateway_tmp(monkeypatch, tmp_path):
    """Point the gateway writers at a scratch file, never the real config.

    The writers resolve their file from OPENCOBOT_GATEWAY_CONFIG
    (else ~/.config/opencobot/gateway.json); every test that calls
    the orchestrator/provider endpoints sets this first.
    """
    path = tmp_path / "gateway.json"
    monkeypatch.setenv("OPENCOBOT_GATEWAY_CONFIG", str(path))
    return path


def _seed_denied_l3_call(state_dir, token_id="tok-inbox",
                         args=None):
    """One denied L3 call in the audit log, as PolicyEngine.check writes it.

    Audit entries carry only the argument hash, never raw args
    (R-007/R-024); the inbox flow re-approves from that hash.
    Returns the arg_hash.
    """
    args = {"argv": ["echo", "hi"]} if args is None else args
    AuditLog(state_dir / "audit.jsonl").append({
        "type": "policy_decision",
        "tool": "run_command",
        "level": 3,
        "arg_hash": argument_hash(args),
        "allowed": False,
        "reason": "level 3 requires approval",
        "needs_approval": True,
        "token_id": token_id,
    })
    return argument_hash(args)


# -- approvals inbox: approve by hash --------------------------------------

def test_approve_by_hash_inbox_flow(server):
    engine = PolicyEngine(server["state_dir"])
    args = {"argv": ["echo", "hi"]}
    arg_hash = _seed_denied_l3_call(server["state_dir"], args=args)
    assert engine.has_approval("tok-inbox", "run_command", 3, args) is False
    backend = WebUIBackend(server["state_dir"])
    assert any(p["token_id"] == "tok-inbox"
               and p["arg_hash"] == arg_hash
               for p in backend.pending_approvals())
    status, body = fetch_auth(server, "/")
    assert status == 200
    assert "Waiting for you" in body
    assert "tok-inbox" in body
    status, body = fetch_auth(server, "/api/approvals/by-hash", method="POST",
                              data={"token_id": "tok-inbox",
                                    "tool_name": "run_command",
                                    "level": 3, "arg_hash": arg_hash})
    assert status == 200
    payload = json.loads(body)
    assert payload["ok"] is True
    assert payload["approval_id"]
    # The hash path approves exactly that call -- and no other.
    assert engine.has_approval("tok-inbox", "run_command", 3, args) is True
    assert engine.has_approval("tok-inbox", "run_command", 3,
                               {"argv": ["echo", "bye"]}) is False
    # The inbox no longer lists it, and the page says so.
    assert backend.pending_approvals() == []
    _, body = fetch_auth(server, "/")
    assert "Nothing is waiting" in body


def test_approve_by_hash_rejects_bad_hash_and_missing_token(server):
    arg_hash = argument_hash({"argv": ["echo", "hi"]})
    # Too short to be a SHA-256 digest.
    status, _ = fetch_auth(server, "/api/approvals/by-hash", method="POST",
                           data={"token_id": "tok-x", "tool_name": "run_command",
                                 "level": 3, "arg_hash": "deadbeef"})
    assert status == 400
    # 64 chars but uppercase: argument_hash() output is lowercase hex.
    status, _ = fetch_auth(server, "/api/approvals/by-hash", method="POST",
                           data={"token_id": "tok-x", "tool_name": "run_command",
                                 "level": 3, "arg_hash": "A" * 64})
    assert status == 400
    # A well-formed hash with no token_id is still a 400.
    status, _ = fetch_auth(server, "/api/approvals/by-hash", method="POST",
                           data={"tool_name": "run_command",
                                 "level": 3, "arg_hash": arg_hash})
    assert status == 400
    # Nothing was recorded by any of the rejected attempts.
    assert PolicyEngine(server["state_dir"]).has_approval(
        "tok-x", "run_command", 3, {"argv": ["echo", "hi"]}) is False


# -- per-tool tokens (L3 flow) ----------------------------------------------

def _token_fields(**extra):
    fields = {"tool_name": "run_command",
              "arg_argv": '["echo", "hi"]',
              "duration_seconds": "600"}
    fields.update(extra)
    return fields


def test_tokens_mint_l3_approval_json(server):
    engine = PolicyEngine(server["state_dir"])
    fields = _token_fields(scope_folders=str(server["state_dir"]))
    status, body = fetch_form_auth(server, "/api/tokens", fields)
    assert status == 200
    payload = json.loads(body)
    assert payload["ok"] is True
    token_id = payload["token"]["token_id"]
    assert token_id
    assert payload["approval_id"]
    assert payload["tool_name"] == "run_command"
    assert payload["level"] == 3
    # The minted token's approval covers exactly this call.
    assert engine.has_approval(token_id, "run_command", 3,
                               {"argv": ["echo", "hi"]}) is True
    assert engine.has_approval(token_id, "run_command", 3,
                               {"argv": ["echo", "bye"]}) is False


def test_tokens_html_page_shows_token_once(server):
    engine = PolicyEngine(server["state_dir"])
    fields = _token_fields(scope_folders=str(server["state_dir"]))
    status, body = fetch_form_auth(server, "/api/tokens", fields,
                                   headers={"Accept": "text/html"})
    assert status == 200
    assert "<script" not in body.lower()
    match = re.search(r"Token id: <code>([^<]+)</code>", body)
    assert match, "token page must show the token id"
    assert engine.has_approval(match.group(1), "run_command", 3,
                               {"argv": ["echo", "hi"]}) is True


def test_tokens_rejects_unknown_tool_and_missing_arg(server):
    status, body = fetch_form_auth(server, "/api/tokens",
                                   {"tool_name": "no-such-tool"})
    assert status == 400
    assert "unknown tool" in body
    # run_command requires argv; a form with no arg_argv is a 400.
    status, body = fetch_form_auth(
        server, "/api/tokens",
        {"tool_name": "run_command",
         "scope_folders": str(server["state_dir"])})
    assert status == 400
    assert "argv" in body


# -- runs ---------------------------------------------------------------------

def test_runs_lists_newest_first_and_retry_needs_daemon(server):
    memory = Memory(server["state_dir"])
    memory.store("orchestrator:proj-a:last_run", {
        "run_id": "run-a", "task": "task A",
        "ts": "2026-11-29T01:00:00+00:00", "summary": {"ok": True}})
    memory.store("orchestrator:proj-b:last_run", {
        "run_id": "run-b", "task": "task B",
        "ts": "2026-11-29T02:00:00+00:00",
        "summary": {"ok": False, "error": "boom"}})
    status, body = fetch_auth(server, "/api/runs")
    assert status == 200
    runs = json.loads(body)["runs"]
    assert [r["run_id"] for r in runs] == ["run-b", "run-a"]
    assert runs[0]["task"] == "task B"
    assert runs[0]["project"] == "proj-b"
    assert runs[0]["summary"] == {"ok": False, "error": "boom"}
    assert runs[1]["project"] == "proj-a"
    # The fixture runs policyd only, no daemon: retry is a 503.
    status, body = fetch_auth(server, "/api/runs/run-b/retry",
                              method="POST", data={})
    assert status == 503
    assert json.loads(body)["error"] == "daemon unreachable"


# -- gateway orchestrator (architect + workers) -------------------------------

def test_gateway_orchestrator_write_and_unknown_architect(
        server, tmp_path, monkeypatch):
    gw_path = _gateway_tmp(monkeypatch, tmp_path)
    assert not gw_path.exists()
    status, body = fetch_auth(server, "/api/gateway/orchestrator",
                              method="POST",
                              data={"architect": "ollama-local",
                                    "workers": ["openai-compatible"]})
    assert status == 200
    payload = json.loads(body)
    assert payload["ok"] is True
    assert payload["orchestrator"] == {"architect": "ollama-local",
                                       "workers": ["openai-compatible"]}
    assert load_orchestrator_config(str(gw_path)) == {
        "architect": "ollama-local", "workers": ["openai-compatible"]}
    # An unknown architect is a 400 and the file is untouched.
    before = gw_path.read_bytes()
    status, _ = fetch_auth(server, "/api/gateway/orchestrator",
                           method="POST",
                           data={"architect": "no-such-provider",
                                 "workers": []})
    assert status == 400
    assert gw_path.read_bytes() == before


def test_gateway_orchestrator_rejected_config_untouched(
        server, tmp_path, monkeypatch):
    gw_path = _gateway_tmp(monkeypatch, tmp_path)
    # A providers entry the loader rejects: a new name with no kind.
    gw_path.write_text(json.dumps(
        {"providers": [{"name": "typo-provider"}]}), encoding="utf-8")
    before = gw_path.read_bytes()
    status, _ = fetch_auth(server, "/api/gateway/orchestrator",
                           method="POST",
                           data={"architect": "ollama-local",
                                 "workers": ["openai-compatible"]})
    assert status == 400
    assert gw_path.read_bytes() == before


# -- gateway providers (cloud add flow) ---------------------------------------

def test_gateway_provider_add_rejects_pasted_key_even_when_opted_in(
        server, tmp_path, monkeypatch):
    # ADR-017 retires ADR-013's UI key-entry opt-in: a pasted key is
    # now ALWAYS rejected, even with OPENCOBOT_ALLOW_UI_KEY_STORAGE=1.
    # (This test replaces the old opted-in key-storage test; the
    # coverage is kept, the expectation is reversed.)
    monkeypatch.setenv("OPENCOBOT_ALLOW_UI_KEY_STORAGE", "1")
    gw_path = _gateway_tmp(monkeypatch, tmp_path)
    key = "sk-test-KEY-9f8e7d6c5b4a"
    status, body = fetch_auth(server, "/api/gateway/providers",
                              method="POST",
                              data={"name": "test-cloud",
                                    "kind": "openai-compatible",
                                    "base_url": "https://api.example.test/v1",
                                    "model": "test-model",
                                    "egress": "cloud-backed",
                                    "api_key": key})
    assert status == 400
    # Nothing written: no key file, no provider entry, no config file.
    assert key not in body
    assert not (server["state_dir"] / "secrets" / "test-cloud.key").exists()
    assert not gw_path.exists()
    # The same rejection applies through the Settings add-model form.
    status, body = fetch_form_auth(
        server, "/settings/models/add",
        {"name": "test-cloud-2", "kind": "openai-compatible",
         "base_url": "https://api.example.test/v1", "model": "test-model",
         "egress": "cloud-backed", "api_key": key,
         "section": "models"})
    assert status == 400
    assert not (server["state_dir"] / "secrets" / "test-cloud-2.key").exists()
    assert not gw_path.exists()


def test_gateway_provider_add_rejects_unknown_kind(server, tmp_path,
                                                   monkeypatch):
    _gateway_tmp(monkeypatch, tmp_path)
    status, _ = fetch_auth(server, "/api/gateway/providers",
                           method="POST",
                           data={"name": "bad-kind", "kind": "nope-kind",
                                 "api_key": "sk-test-KEY-aaa"})
    assert status == 400
    # Validation happens before the key is stored: no key file.
    assert not (server["state_dir"] / "secrets" / "bad-kind.key").exists()


def test_gateway_provider_add_rejects_key_carrying_entry(
        server, tmp_path, monkeypatch):
    # The HTTP handler never puts an api_key into the entry (it is
    # the pasted-key field), so the entry-level rejection is covered
    # at the backend: an entry carrying a key value is a ValueError
    # and no key file is created.
    gw_path = _gateway_tmp(monkeypatch, tmp_path)
    backend = WebUIBackend(server["state_dir"])
    with pytest.raises(ValueError, match="api_key"):
        backend.add_provider({"name": "bad-entry",
                              "kind": "openai-compatible",
                              "api_key": "sk-test-KEY-bbb"})
    assert not (server["state_dir"] / "secrets" / "bad-entry.key").exists()
    assert not gw_path.exists()


# -- rendering + enriched providers --------------------------------------------

def test_status_page_redesign_sections(server):
    status, body = fetch_auth(server, "/")
    assert status == 200
    assert "Waiting for you" in body
    assert "Nothing is waiting" in body
    assert "<style>" in body
    assert "No approval needed" in body
    assert 'name="arg_argv"' in body
    assert "Models" in body
    assert "OpenCobot" in body and "Read-only" in body
    assert "<script" not in body.lower()
    assert "cdn" not in body.lower()


def test_providers_enriched_records(server):
    _, body = fetch_auth(server, "/api/providers")
    providers = json.loads(body)["providers"]
    assert [p["name"] for p in providers] == ["ollama-local",
                                              "openai-compatible"]
    for provider in providers:
        assert provider["kind"] and provider["model"]
        assert provider["egress"] == "local-only"
        assert isinstance(provider["reachable"], bool)
        assert isinstance(provider["daily_usage"], int)
        assert isinstance(provider["monthly_usage"], int)
        assert isinstance(provider["roles"], list)
        assert provider["key_status"] in (
            "local", "env", "stored", "missing")


def test_status_page_does_not_stall_on_hung_providers(
        server, tmp_path, monkeypatch):
    """GET / must not stall on provider reachability probes (PR #68).

    Three providers point at a tar-pit: a listener that accepts
    connections and never answers. Probing them serially at the
    gateway's 2s default would stall the page for ~6s — past the 5s
    client timeout, which is what failed test-windows on PR #68
    (test_r013_session_cookie_authenticates, whose only extra step
    over the passing cookie tests is GET /). Probes run in parallel
    with a 1s budget, so the page loads in ~1s however many providers
    hang.
    """
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    port = listener.getsockname()[1]
    held = []
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                listener.settimeout(0.2)
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            held.append(conn)  # never read, never answer, never close

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        gw = {"providers": [
            {"name": "hung-a", "kind": "ollama",
             "base_url": f"http://127.0.0.1:{port}", "model": "x"},
            {"name": "hung-b", "kind": "openai-compatible",
             "base_url": f"http://127.0.0.1:{port}/v1", "model": "y"},
            {"name": "hung-c", "kind": "ollama",
             "base_url": f"http://127.0.0.1:{port}", "model": "z"},
        ]}
        path = tmp_path / "gateway.json"
        path.write_text(json.dumps(gw))
        monkeypatch.setenv("OPENCOBOT_GATEWAY_CONFIG", str(path))
        start = time.monotonic()
        status, body = fetch_auth(server, "/")
        elapsed = time.monotonic() - start
        assert status == 200
        assert "OpenCobot" in body
        assert elapsed < 4, (
            f"status page took {elapsed:.2f}s with hung providers")
    finally:
        stop.set()
        thread.join(timeout=2)
        for conn in held:
            try:
                conn.close()
            except OSError:
                pass
        listener.close()


def test_benchmark_html_page_for_browsers(server):
    status, body = fetch_auth(server, "/api/benchmark",
                              headers={"Accept": "text/html"})
    assert status == 200
    assert "Benchmark" in body
    assert "ollama-local" in body
    assert "<style>" in body
    assert "<script" not in body.lower()

# -- web UI v4: chat-first layout + Settings (ADR-017) ---------------------
#
# The policy worker's new backend methods (record_settings_change,
# deny_request, set_tool_disabled, list_workspaces, set_workspace,
# remove_workspace, get_ui_settings, set_ui_setting) do not exist in
# this tree yet, so tests that need them stub them on the server's
# backend instance with fakes that record the call AND append a
# settings_changed audit entry, exactly the shape the policyd op will
# write. The decide endpoint's approve_with_hash is NOT faked: it
# already exists and is tested for real. End-to-end policyd coverage
# of the stubbed methods is verified after the merge.

V4_SECTIONS = ["general", "workspaces", "models", "tools", "safety",
               "approvals", "audit", "memory", "system", "advanced"]


def _install_settings_fakes(server, monkeypatch):
    """Stub the policy worker's backend methods on the live backend.

    Returns {"calls": [...], "disabled": set, "workspaces": [...],
    "ui_settings": {...}, "denied": [...]} so tests can assert what
    the UI asked policyd to do. The record_settings_change fake also
    appends a real settings_changed audit entry, so GET /api/audit
    shows it exactly as the merged policyd op will.
    """
    backend = server["server"].RequestHandlerClass.backend
    state_dir = server["state_dir"]
    calls: list = []
    denied: list = []
    disabled: set = set()
    workspaces: list = []
    ui_settings = {"default_mode": "ask", "ask_before_online": True}

    def record(action, details=None):
        entry = {"type": "settings_changed", "action": action,
                 "details": details or {}}
        AuditLog(state_dir / "audit.jsonl").append(entry)
        calls.append((action, details or {}))
        return {"ok": True, "action": action}

    def deny(token_id, tool_name, level, arg_hash):
        denied.append((token_id, tool_name, level, arg_hash))
        return {"ok": True, "denied": True}

    def set_disabled(tool_name, is_disabled):
        if is_disabled:
            disabled.add(tool_name)
        else:
            disabled.discard(tool_name)
        return {"ok": True, "tool": tool_name, "disabled": bool(is_disabled)}

    def list_disabled():
        return sorted(disabled)

    def list_ws():
        return [dict(w) for w in workspaces]

    def set_ws(path, access):
        for w in workspaces:
            if w["path"] == path:
                w["access"] = access
                return {"ok": True, "path": path, "access": access}
        workspaces.append({"path": path, "access": access})
        return {"ok": True, "path": path, "access": access}

    def remove_ws(path):
        for w in list(workspaces):
            if w["path"] == path:
                workspaces.remove(w)
                return True
        return False

    def get_ui():
        return dict(ui_settings)

    def set_ui(key, value):
        ui_settings[key] = value
        return {"ok": True, key: value}

    monkeypatch.setattr(backend, "record_settings_change", record)
    monkeypatch.setattr(backend, "deny_request", deny)
    monkeypatch.setattr(backend, "set_tool_disabled", set_disabled)
    monkeypatch.setattr(backend, "list_disabled_tools", list_disabled)
    monkeypatch.setattr(backend, "list_workspaces", list_ws)
    monkeypatch.setattr(backend, "set_workspace", set_ws)
    monkeypatch.setattr(backend, "remove_workspace", remove_ws)
    monkeypatch.setattr(backend, "get_ui_settings", get_ui)
    monkeypatch.setattr(backend, "set_ui_setting", set_ui)
    return {"calls": calls, "denied": denied, "disabled": disabled,
            "workspaces": workspaces, "ui_settings": ui_settings}


def _post_form_no_redirect(server, path, fields, headers=None):
    """POST a urlencoded form WITHOUT following the 303 redirect.

    urllib follows redirects by default, so a 303 to a run view that
    needs the (stubbed) daemon would surface as that page's 404.
    Returns (status, body, location header or None).
    """
    import http.client

    body = urllib.parse.urlencode(fields)
    hdrs = {"Authorization": f"Bearer {server['token']}",
            "Content-Type": "application/x-www-form-urlencoded"}
    if headers:
        hdrs.update(headers)
    conn = http.client.HTTPConnection("127.0.0.1", server["port"], timeout=5)
    try:
        conn.request("POST", path, body=body, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8"), resp.getheader("Location")
    finally:
        conn.close()


def _seed_v4_run(state_dir, run_id="run-view-1", token_id="tok-inbox"):
    """A stored run with a needs_approval subtask (run-view fixture).

    The token id lives inside ``summary``: Memory.store rejects a
    top-level value key containing "token" (secret-marker check), so
    the run view reads it from either place.
    """
    Memory(state_dir).store("orchestrator:proj:last_run", {
        "run_id": run_id, "task": "Tidy my Downloads folder",
        "ts": "2026-11-29T03:00:00+00:00",
        "mode": "ask", "sensitivity": "public", "status": "waiting",
        "summary": {"ok": False, "token_id": token_id,
                    "subtasks": [{"title": "Move old files to trash",
                                  "status": "needs_approval"}],
                    "integrated": ["summary.md"]}})


def test_v4_settings_pages_have_no_secret_inputs(server):
    for section in V4_SECTIONS:
        status, body = fetch_auth(server, f"/settings?section={section}")
        assert status == 200, section
        assert 'type="password"' not in body, section
        assert 'name="api_key"' not in body, section
        assert 'name="key"' not in body, section
        assert 'name="secret"' not in body, section
        assert 'name="token"' not in body, section
        assert "<script" not in body.lower(), section
        assert "cdn" not in body.lower(), section


def test_v4_new_pages_have_no_script_or_external_assets(server):
    # NOTE: the test name must not contain "cdn": the Settings pages
    # render the always-blocked list, which includes the state dir
    # path -- and pytest names the per-test tmp dir after the test,
    # so a "cdn" in the name would put "cdn" in the served page
    # through the path alone, not through any served asset.
    status, body = fetch_auth(server, "/")
    assert status == 200
    assert "<script" not in body.lower() and "cdn" not in body.lower()
    _seed_v4_run(server["state_dir"])
    status, body = fetch_auth(server, "/runs/run-view-1")
    assert status == 200
    assert "<script" not in body.lower() and "cdn" not in body.lower()
    for section in V4_SECTIONS:
        status, body = fetch_auth(server, f"/settings?section={section}")
        assert status == 200, section
        assert "<script" not in body.lower(), section
        assert "cdn" not in body.lower(), section


def test_v4_main_page_is_chat_first(server, monkeypatch):
    _install_settings_fakes(server, monkeypatch)
    status, body = fetch_auth(server, "/")
    assert status == 200
    assert "<form" in body and 'action="/chat"' in body
    assert 'name="message"' in body
    assert 'name="workspace"' in body
    assert 'name="model"' in body
    assert 'name="mode"' in body
    assert "Settings" in body
    assert "Approvals" in body
    assert "New chat" in body
    # The v3 surfaces the existing test needs are still on the page.
    assert "Waiting for you" in body
    assert "Nothing is waiting" in body


def test_v4_decide_endpoint_approves_exact_call(server, monkeypatch):
    fakes = _install_settings_fakes(server, monkeypatch)
    engine = PolicyEngine(server["state_dir"])
    args = {"argv": ["echo", "hi"]}
    arg_hash = _seed_denied_l3_call(server["state_dir"], args=args)
    other_hash = argument_hash({"argv": ["echo", "bye"]})
    # A different arg_hash does NOT approve the original call: the
    # other-hash approval exists, but only for its own exact call.
    status, body = fetch_form_auth(
        server, "/api/approvals/decide",
        {"token_id": "tok-inbox", "tool_name": "run_command", "level": "3",
         "arg_hash": other_hash, "decision": "approve", "next": "/"})
    assert status == 200
    assert engine.has_approval("tok-inbox", "run_command", 3,
                               {"argv": ["echo", "bye"]}) is True
    assert engine.has_approval("tok-inbox", "run_command", 3, args) is False
    # The exact hash does — and the approval record matches exactly.
    status, body = fetch_form_auth(
        server, "/api/approvals/decide",
        {"token_id": "tok-inbox", "tool_name": "run_command", "level": "3",
         "arg_hash": arg_hash, "decision": "approve", "next": "/"})
    assert status == 200
    assert json.loads(body)["ok"] is True
    assert engine.has_approval("tok-inbox", "run_command", 3, args) is True
    backend = WebUIBackend(server["state_dir"])
    assert any(a.get("token_id") == "tok-inbox"
               and a.get("tool_name") == "run_command"
               and a.get("level") == 3
               and a.get("arg_hash") == arg_hash
               for a in backend.approvals())
    # Approving the same exact action again still works.
    status, _ = fetch_form_auth(
        server, "/api/approvals/decide",
        {"token_id": "tok-inbox", "tool_name": "run_command", "level": "3",
         "arg_hash": arg_hash, "decision": "approve", "next": "/"})
    assert status == 200
    # The grant was audited through record_settings_change.
    assert any(a == "approval_granted" for a, _ in fakes["calls"])


def test_v4_decide_endpoint_deny_and_bad_input(server, monkeypatch):
    fakes = _install_settings_fakes(server, monkeypatch)
    engine = PolicyEngine(server["state_dir"])
    args = {"argv": ["echo", "hi"]}
    arg_hash = _seed_denied_l3_call(server["state_dir"], args=args)
    # Bad hash / missing fields are 400s, never 500s, and record nothing.
    status, _ = fetch_form_auth(
        server, "/api/approvals/decide",
        {"token_id": "tok-inbox", "tool_name": "run_command", "level": "3",
         "arg_hash": "deadbeef", "decision": "approve", "next": "/"})
    assert status == 400
    status, _ = fetch_form_auth(
        server, "/api/approvals/decide",
        {"tool_name": "run_command", "level": "3",
         "arg_hash": arg_hash, "decision": "approve", "next": "/"})
    assert status == 400
    assert engine.has_approval("tok-inbox", "run_command", 3, args) is False
    # Deny goes through deny_request and is audited.
    status, body = fetch_form_auth(
        server, "/api/approvals/decide",
        {"token_id": "tok-inbox", "tool_name": "run_command", "level": "3",
         "arg_hash": arg_hash, "decision": "deny", "next": "/settings?section=approvals"})
    assert status == 200
    assert json.loads(body)["ok"] is True
    assert ("tok-inbox", "run_command", 3, arg_hash) in fakes["denied"]
    assert any(a == "approval_denied" for a, _ in fakes["calls"])
    # An absolute-URL `next` is not followed: it falls back to "/".
    status, _, location = _post_form_no_redirect(
        server, "/api/approvals/decide",
        {"token_id": "tok-inbox", "tool_name": "run_command", "level": "3",
         "arg_hash": arg_hash, "decision": "deny",
         "next": "https://evil.example/"},
        headers={"Accept": "text/html"})
    assert status == 303
    assert location == "/"


def test_v4_tools_toggle_restriction_only(server, monkeypatch):
    fakes = _install_settings_fakes(server, monkeypatch)
    backend = server["server"].RequestHandlerClass.backend
    real_tools = backend.tools()
    l4_tools = [dict(t) for t in real_tools]
    l4_tools.append({"name": "wipe_disk", "level": 4,
                     "description": "Wipe a disk (blocked)"})
    monkeypatch.setattr(backend, "tools", lambda: l4_tools)
    fakes["disabled"].add("wipe_disk")
    # Forged enable of a level-4 tool: 400, nothing written.
    status, _ = fetch_form_auth(
        server, "/settings/tools/toggle",
        {"tool": "wipe_disk", "disabled": "0", "section": "tools"})
    assert status == 400
    assert "wipe_disk" in fakes["disabled"]
    # Forged level above the registered level: 400, nothing written.
    status, _ = fetch_form_auth(
        server, "/settings/tools/toggle",
        {"tool": "run_command", "disabled": "0", "level": "4",
         "section": "tools"})
    assert status == 400
    assert "run_command" not in fakes["disabled"]
    # A legitimate restriction (turn a tool off) works and is audited.
    status, body = fetch_form_auth(
        server, "/settings/tools/toggle",
        {"tool": "list_dir", "disabled": "1", "section": "tools"})
    assert status == 200
    assert json.loads(body)["ok"] is True
    assert "list_dir" in fakes["disabled"]
    assert any(a == "tool_disabled_changed" for a, _ in fakes["calls"])


def test_v4_run_stop_posts_orchestrator_stop(server, monkeypatch):
    backend = server["server"].RequestHandlerClass.backend
    seen = []

    def fake_daemon(op, timeout=3.0, **fields):
        seen.append((op, fields))
        if op == "orchestrator_stop":
            return {"ok": True, "stopped": [fields.get("run_id") or "all"]}
        if op == "orchestrator_status":
            return {"ok": True, "run_id": "run-x", "status": "running",
                    "task": "t", "subtasks": []}
        return None

    monkeypatch.setattr(backend, "_daemon_request", fake_daemon)
    status, _, location = _post_form_no_redirect(
        server, "/api/runs/run-x/stop", {},
        headers={"Accept": "text/html"})
    assert status == 303
    assert location == "/runs/run-x"
    assert ("orchestrator_stop", {"run_id": "run-x"}) in seen
    status, _, location = _post_form_no_redirect(
        server, "/api/runs/stop", {},
        headers={"Accept": "text/html"})
    assert status == 303
    assert location == "/"
    assert ("orchestrator_stop", {}) in seen


def test_v4_settings_posts_are_audited(server, monkeypatch):
    fakes = _install_settings_fakes(server, monkeypatch)
    # Tool toggle.
    status, _ = fetch_form_auth(
        server, "/settings/tools/toggle",
        {"tool": "list_dir", "disabled": "1", "section": "tools"})
    assert status == 200
    # Default-mode change.
    status, _ = fetch_form_auth(
        server, "/settings/general",
        {"default_mode": "every", "section": "general"})
    assert status == 200
    assert fakes["ui_settings"]["default_mode"] == "every"
    # Memory forget.
    Memory(server["state_dir"]).store("pref:editor", {"title": "VS Code"})
    assert "pref:editor" in Memory(server["state_dir"]).list_keys()
    status, _ = fetch_form_auth(
        server, "/settings/memory/forget",
        {"key": "pref:editor", "section": "memory"})
    assert status == 200
    assert "pref:editor" not in Memory(server["state_dir"]).list_keys()
    # All three landed in the audit log as settings_changed entries.
    _, body = fetch_auth(server, "/api/audit?limit=100")
    entries = json.loads(body)["entries"]
    actions = {e.get("action") for e in entries
               if e.get("type") == "settings_changed"}
    assert {"tool_disabled_changed", "default_mode_changed",
            "memory_forgotten"} <= actions


def test_v4_settings_toggle_end_to_end_real_policyd(server):
    """Post-merge integration: a real Settings POST, real policyd.

    The v4 Settings tests stub the policy backend methods (the policy
    worker's ops did not exist in the UI tree); this test runs the
    whole path for real — form POST -> backend -> PolicyClient ->
    policyd -> engine state + audit log — with no fakes installed.
    """
    from policy.client import PolicyClient
    from policy.engine import PolicyEngine

    state_dir = server["state_dir"]
    status, _ = fetch_form_auth(
        server, "/settings/tools/toggle",
        {"tool": "list_dir", "disabled": "1", "section": "tools"})
    assert status == 200
    assert PolicyEngine(state_dir).is_tool_disabled("list_dir") is True
    client = PolicyClient(state_dir)
    token = client.issue_token([str(state_dir)], ["list_dir"])
    decision = PolicyEngine(state_dir).check(
        token, "list_dir", 0, {"path": str(state_dir)})
    assert decision.allowed is False
    assert decision.reason == "tool disabled in Settings"
    _, body = fetch_auth(server, "/api/audit?limit=100")
    entries = json.loads(body)["entries"]
    assert any(e.get("type") == "settings_changed"
               and e.get("action") == "tool_disabled_changed"
               for e in entries)
    status, _ = fetch_form_auth(
        server, "/settings/tools/toggle",
        {"tool": "list_dir", "disabled": "0", "section": "tools"})
    assert status == 200
    assert PolicyEngine(state_dir).is_tool_disabled("list_dir") is False


def test_v4_add_model_without_key_works(server, tmp_path, monkeypatch):
    fakes = _install_settings_fakes(server, monkeypatch)
    gw_path = _gateway_tmp(monkeypatch, tmp_path)
    status, body = fetch_form_auth(
        server, "/settings/models/add",
        {"name": "env-cloud", "kind": "openai-compatible",
         "base_url": "https://api.example.test/v1", "model": "test-model",
         "egress": "cloud-backed", "api_key_env": "EXAMPLE_API_KEY",
         "section": "models"})
    assert status == 200
    assert json.loads(body)["ok"] is True
    entries = json.loads(gw_path.read_text(encoding="utf-8"))["providers"]
    assert [e["name"] for e in entries] == ["env-cloud"]
    assert entries[0].get("api_key_env") == "EXAMPLE_API_KEY"
    assert any(a == "provider_added" for a, _ in fakes["calls"])


def test_v4_chat_post_validation_and_daemon_unreachable(server, monkeypatch):
    backend = server["server"].RequestHandlerClass.backend
    # Empty message is a 400.
    status, _ = fetch_form_auth(
        server, "/chat",
        {"message": "   ", "workspace": os.getcwd(), "model": "auto",
         "mode": "ask"})
    assert status == 400
    # Unknown workspace is a 400.
    status, _ = fetch_form_auth(
        server, "/chat",
        {"message": "hi", "workspace": "/nonexistent-workspace-xyz",
         "model": "auto", "mode": "ask"})
    assert status == 400
    # Unknown mode is a 400.
    status, _ = fetch_form_auth(
        server, "/chat",
        {"message": "hi", "workspace": os.getcwd(), "model": "auto",
         "mode": "reckless"})
    assert status == 400
    # Read-only refuses with a rendered error naming read-only.
    fetch_auth(server, "/api/readonly", method="POST", data={"enabled": True})
    try:
        status, body = fetch_form_auth(
            server, "/chat",
            {"message": "hi", "workspace": os.getcwd(), "model": "auto",
             "mode": "ask"}, headers={"Accept": "text/html"})
        assert status == 403
        assert "read-only" in body.lower()
        assert "/settings?section=safety" in body
    finally:
        fetch_auth(server, "/api/readonly", method="POST",
                   data={"enabled": False})
    # Daemon unreachable: a rendered error naming the failure.
    monkeypatch.setattr(backend, "_daemon_request", lambda op, timeout=3.0,
                        **fields: None)
    status, body = fetch_form_auth(
        server, "/chat",
        {"message": "list my files", "workspace": os.getcwd(),
         "model": "auto", "mode": "ask"}, headers={"Accept": "text/html"})
    assert status == 503
    assert "daemon" in body.lower()


def test_v4_chat_post_starts_run(server, monkeypatch):
    backend = server["server"].RequestHandlerClass.backend
    seen = []

    def fake_daemon(op, timeout=3.0, **fields):
        seen.append((op, fields))
        if op == "status":
            return {"ok": True, "allowed_roots": [os.getcwd()]}
        if op == "orchestrator_run_async":
            return {"ok": True, "run_id": "run-123"}
        return None

    monkeypatch.setattr(backend, "_daemon_request", fake_daemon)
    status, _, location = _post_form_no_redirect(
        server, "/chat",
        {"message": "list my files", "workspace": os.getcwd(),
         "model": "auto", "mode": "ask"}, headers={"Accept": "text/html"})
    assert status == 303
    assert location == "/?run=run-123#turn-run-123"
    run_calls = [f for op, f in seen if op == "orchestrator_run_async"]
    assert len(run_calls) == 1
    call = run_calls[0]
    assert call["task"] == "list my files"
    assert call["mode"] == "ask"
    assert call["sensitivity"] == "secret"  # ask_before_online defaults on
    assert call["workspace"] == os.getcwd()
    assert isinstance(call["token"], dict) and call["token"].get("token_id")
    assert call["token"].get("scope_folders") == [os.getcwd()]
    assert call["token"].get("network") is False


def test_v4_run_view_renders_stored_run_and_decide_form(server):
    _seed_v4_run(server["state_dir"])
    arg_hash = _seed_denied_l3_call(server["state_dir"])
    status, body = fetch_auth(server, "/runs/run-view-1")
    assert status == 200
    assert "Tidy my Downloads folder" in body
    assert "Move old files to trash" in body
    assert "needs_approval" in body
    assert 'action="/api/approvals/decide"' in body
    assert 'name="token_id" value="tok-inbox"' in body
    assert f'value="{arg_hash}"' in body
    assert "Back to chat" in body


def test_v4_memory_export_excludes_runs_and_redacts(server):
    Memory(server["state_dir"]).store("pref:editor", {"title": "VS Code"})
    Memory(server["state_dir"]).store("orchestrator:proj:last_run",
                                      {"run_id": "r", "task": "t"})
    status, body = fetch_auth(server, "/api/memory/export")
    assert status == 200
    payload = json.loads(body)
    assert payload["ok"] is True
    assert "pref:editor" in payload["keys"]
    assert "orchestrator:proj:last_run" not in payload["keys"]
    _, settings_body = fetch_auth(server, "/settings?section=memory")
    assert "pref:editor" in settings_body
    assert "orchestrator:proj:last_run" not in settings_body


def test_v4_remaining_settings_actions(server, tmp_path, monkeypatch):
    """Workspaces/models/audit/system/advanced actions + theme + safety."""
    fakes = _install_settings_fakes(server, monkeypatch)
    _gateway_tmp(monkeypatch, tmp_path)
    # Workspaces add + remove.
    status, _ = fetch_form_auth(server, "/settings/workspaces/add",
                                {"path": "/tmp/ws1", "access": "read-write",
                                 "section": "workspaces"})
    assert status == 200
    assert {"path": "/tmp/ws1", "access": "read-write"} in fakes["workspaces"]
    status, body = fetch_auth(server, "/settings?section=workspaces")
    assert status == 200
    assert "/tmp/ws1" in body and "Always blocked" in body
    status, _ = fetch_form_auth(server, "/settings/workspaces/remove",
                                {"path": "/tmp/ws1", "section": "workspaces"})
    assert status == 200
    assert fakes["workspaces"] == []
    # Models orchestrator + ask-before-online. (workers is a repeated
    # form field, not a JSON list, in a browser post.)
    status, _ = fetch_form_auth(server, "/settings/models/orchestrator",
                                [("architect", "ollama-local"),
                                 ("workers", "openai-compatible"),
                                 ("section", "models")])
    assert status == 200
    status, _ = fetch_form_auth(server, "/settings/models/ask-online",
                                {"ask_before_online": "false",
                                 "section": "models"})
    assert status == 200
    assert fakes["ui_settings"]["ask_before_online"] is False
    # Audit verify + system self-check render their results.
    status, body = fetch_form_auth(server, "/settings/audit/verify",
                                   {"section": "audit"},
                                   headers={"Accept": "text/html"})
    assert status == 200 and "Audit log verified" in body
    status, body = fetch_form_auth(server, "/settings/system/selfcheck",
                                   {"section": "system"},
                                   headers={"Accept": "text/html"})
    assert status == 200 and "Self-check" in body
    assert "Local only (127.0.0.1)" in body
    # Advanced diagnostics + reset.
    status, body = fetch_form_auth(server, "/settings/advanced/diagnostics",
                                   {"section": "advanced"},
                                   headers={"Accept": "text/html"})
    assert status == 200 and "OpenCobot diagnostics" in body
    status, body = fetch_auth(server, "/api/diagnostics")
    assert status == 200 and "OpenCobot diagnostics" in body
    fakes["disabled"].add("list_dir")
    status, _ = fetch_form_auth(server, "/settings/advanced/reset",
                                {"section": "advanced"})
    assert status == 200
    assert fakes["disabled"] == set()
    assert fakes["ui_settings"]["default_mode"] == "ask"
    assert any(a == "settings_reset" for a, _ in fakes["calls"])
    # Safety page renders the kill + read-only forms.
    status, body = fetch_auth(server, "/settings?section=safety")
    assert status == 200
    assert "/api/kill" in body and "/api/readonly" in body
    assert "10 min" in body and "fixed by policy" in body
    # Theme cookie turns the page dark.
    status, body = fetch_auth(server, "/settings?section=general",
                              headers={"Cookie": "theme=dark"})
    assert status == 200 and 'class="dark"' in body
    # Unknown settings action is a 404; bad access is a 400.
    status, _ = fetch_form_auth(server, "/settings/nope/action",
                                {"section": "general"})
    assert status == 404
    status, _ = fetch_form_auth(server, "/settings/workspaces/add",
                                {"path": "/tmp/ws2", "access": "wide-open",
                                 "section": "workspaces"})
    assert status == 400


def test_ui_polish_login_html_errors_and_dark_mode(server):
    # Unauthenticated GET / has styled auth card, viewport, and theme support.
    status, body = fetch(server["port"], "/", token=None,
                         headers={"Cookie": "theme=dark"})
    assert status == 401
    assert 'class="dark"' in body
    assert "<style>" in body
    assert "viewport" in body
    assert "daemon auth token" in body
    assert "<script" not in body.lower() and "cdn" not in body.lower()

    # Browser POST /login with bad token gets styled HTML error (401), not raw JSON.
    _short_limiter(server, max_failures=2, window_seconds=60)
    req_hdrs = {"Content-Type": "application/x-www-form-urlencoded",
                "Accept": "text/html"}
    bad_body = urllib.parse.urlencode({"token": "wrong"}).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{server['port']}/login",
        data=bad_body, headers=req_hdrs, method="POST")
    try:
        urllib.request.urlopen(req, timeout=5)
        raise AssertionError("expected 401")
    except urllib.error.HTTPError as exc:
        assert exc.code == 401
        err_html = exc.read().decode("utf-8")
        assert "Invalid daemon auth token" in err_html
        assert "<form" in err_html
    # Trigger 429 throttle and verify browser gets styled HTML 429 too.
    for _ in range(2):
        req = urllib.request.Request(
            f"http://127.0.0.1:{server['port']}/login",
            data=bad_body, headers=req_hdrs, method="POST")
        try:
            urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as exc:
            last_code = exc.code
            last_html = exc.read().decode("utf-8")
    assert last_code == 429
    assert "Too many failed login attempts" in last_html
    assert "<form" in last_html


def test_ui_polish_topbar_theme_redirect_and_multi_run_chat_history(server):
    # Topbar theme toggle supports safe same-site `next` redirect.
    status, _, location = _post_form_no_redirect(
        server, "/settings/general",
        {"theme": "dark", "next": "/"},
        headers={"Accept": "text/html"})
    assert status == 303
    assert location == "/"
    # Unsafe external `next` falls back to /settings?section=general.
    status, _, location = _post_form_no_redirect(
        server, "/settings/general",
        {"theme": "light", "next": "https://evil.example/"},
        headers={"Accept": "text/html"})
    assert status == 303
    assert location == "/settings?section=general"

    # Multiple stored runs in the same project appear in chat history and /runs/<id>.
    memory = Memory(server["state_dir"])
    memory.store("orchestrator:run:run-old", {
        "run_id": "run-old", "task": "First workspace prompt",
        "ts": "2026-11-30T01:00:00+00:00", "mode": "look",
        "summary": {"ok": True, "subtasks": [{"title": "Inspect", "status": "done"}]}})
    memory.store("orchestrator:run:run-new", {
        "run_id": "run-new", "task": "Second workspace prompt",
        "ts": "2026-11-30T02:00:00+00:00", "mode": "ask",
        "summary": {"ok": True, "subtasks": [{"title": "Apply", "status": "integrated"}],
                    "integrated": ["README.md"]}})
    memory.store("orchestrator:proj:last_run", {
        "run_id": "run-new", "task": "Second workspace prompt",
        "ts": "2026-11-30T02:00:00+00:00",
        "summary": {"ok": True}})

    status, body = fetch_auth(server, "/", headers={"Cookie": "theme=dark"})
    assert status == 200
    assert 'class="dark"' in body
    assert "viewport" in body
    assert "First workspace prompt" in body
    assert "Second workspace prompt" in body
    assert '<details class="tools-drawer">' in body
    assert "<script" not in body.lower() and "cdn" not in body.lower()

    # Older run not in last_run is still reachable at /runs/run-old.
    status, run_body = fetch_auth(server, "/runs/run-old",
                                    headers={"Cookie": "theme=dark"})
    assert status == 200
    assert 'class="dark"' in run_body
    assert "First workspace prompt" in run_body
    assert "<script" not in run_body.lower() and "cdn" not in run_body.lower()

    # One-time token page also honors dark theme and viewport.
    status, tok_body = fetch_form_auth(
        server, "/api/tokens",
        _token_fields(scope_folders=str(server["state_dir"])),
        headers={"Accept": "text/html", "Cookie": "theme=dark"})
    assert status == 200
    assert 'class="dark"' in tok_body
    assert "viewport" in tok_body
    assert "<script" not in tok_body.lower() and "cdn" not in tok_body.lower()


def test_ui_polish_codex_hero_light_optin_and_fast_home(server, monkeypatch):
    # Dark theme is the default; theme=light opts into light mode.
    status, dark_default = fetch_auth(server, "/")
    assert status == 200
    assert '<html class="dark">' in dark_default
    assert "What should we build in" in dark_default

    status, light_body = fetch_auth(server, "/",
                                    headers={"Cookie": "theme=light"})
    assert status == 200
    assert '<html class="light">' in light_body

    # ?new=1 renders the fresh hero even when prior runs exist, while
    # keeping prior runs in the sidebar Recents list.
    Memory(server["state_dir"]).store("orchestrator:run:run-hist", {
        "run_id": "run-hist", "task": "Previous task title",
        "ts": "2026-11-30T03:00:00+00:00", "summary": {"ok": True}})
    status, new_body = fetch_auth(server, "/?new=1")
    assert status == 200
    assert "What should we build in" in new_body
    assert "Previous task title" in new_body

    # GET / never blocks on network provider reachability probes.
    backend = server["server"].RequestHandlerClass.backend
    monkeypatch.setattr(
        backend, "providers_enriched",
        lambda: (_ for _ in ()).throw(AssertionError("GET / must not ping providers")),
    )
    status, fast_body = fetch_auth(server, "/")
    assert status == 200
    assert "OpenCobot" in fast_body


def test_ui_polish_project_idea_architecture_views(server):
    # Home renders the multi-model Agent Team, policyd pipeline, network-OFF
    # badge, and 1-click read-only / kill switch controls.
    status, home = fetch_auth(server, "/?new=1")
    assert status == 200
    for expected in (
        "Agent Team", "Architect", "Workers", "policyd",
        "Verify + Audit", "Token network: OFF",
        'action="/api/kill"', 'action="/api/readonly"',
    ):
        assert expected in home
    assert "<script" not in home.lower() and "cdn" not in home.lower()

    # Settings > Models highlights Architect + Workers (local, CLI, cloud)
    # and never exposes password/secret/token inputs.
    status, models_body = fetch_auth(server, "/settings?section=models")
    assert status == 200
    for expected in (
        "Agent Team", "OpenCode", "GPT CLI", "Amazon Q", "Kiro",
        '<select id="mod-kind" name="kind">',
        'value="ollama"', 'value="cli"', 'value="cloud"',
    ):
        assert expected in models_body
    lower_models = models_body.lower()
    for forbidden in (
        'type="password"', 'name="api_key"', 'name="key"',
        'name="secret"', 'name="token"', "<script", "cdn",
    ):
        assert forbidden not in lower_models

    # Settings > Safety keeps the user on Safety after toggling controls.
    status, safety_body = fetch_auth(server, "/settings?section=safety")
    assert status == 200
    assert 'action="/api/kill"' in safety_body
    assert 'action="/api/readonly"' in safety_body
    assert safety_body.count('name="next" value="/settings?section=safety"') >= 2
    assert "<script" not in safety_body.lower() and "cdn" not in safety_body.lower()

    # Settings > System health shows the OpenCobot execution pipeline.
    status, sys_body = fetch_auth(server, "/settings?section=system")
    assert status == 200
    for expected in (
        "OpenCobot Execution Pipeline", "Agent Runtime",
        "Model Gateway", "policyd", "Verify + Audit",
    ):
        assert expected in sys_body
    assert "<script" not in sys_body.lower() and "cdn" not in sys_body.lower()

    # Run detail renders Execution & Safety Proof + per-step verdict pills.
    Memory(server["state_dir"]).store("orchestrator:run:run-proof", {
        "run_id": "run-proof",
        "task": "Audit repository safety",
        "mode": "team",
        "sensitivity": "secret",
        "ts": "2026-11-30T04:00:00+00:00",
        "subtasks": [
            {
                "title": "Read file", "worker": "local-qwen", "status": "done",
                "verdict": {"verified": True, "detail": "Hash matched"},
            },
            {
                "title": "Run check", "worker": "opencode-cli", "status": "failed",
                "verdict": {"verified": False, "detail": "Check mismatch"},
            },
        ],
        "summary": {"ok": False},
    })
    status, run_body = fetch_auth(server, "/runs/run-proof")
    assert status == 200
    for expected in (
        "Execution &amp; Safety Proof", "Token network: OFF",
        "Mode: team", "Sensitivity: secret",
        "Verified steps: 1", "Failed checks: 1",
        "/settings?section=audit", ">verified<", ">verify failed<",
        "Hash matched", "Check mismatch",
    ):
        assert expected in run_body
    assert "<script" not in run_body.lower() and "cdn" not in run_body.lower()


def test_ui_polish_add_cli_model_from_settings_and_api(
        server, tmp_path, monkeypatch):
    from tests._cli_fakes import write_cli_fake

    fakes = _install_settings_fakes(server, monkeypatch)
    gw_path = _gateway_tmp(monkeypatch, tmp_path)
    bin_dir = tmp_path / "cli-bin"
    bin_dir.mkdir()
    write_cli_fake(
        bin_dir, "opencode",
        'printf "ok\\n"\n', '@echo ok\n')
    write_cli_fake(
        bin_dir, "gpt",
        'printf "ok\\n"\n', '@echo ok\n')

    # Settings > Models form exposes CLI options without any secret inputs.
    status, page = fetch_auth(server, "/settings?section=models")
    assert status == 200
    for expected in (
        'name="cli_binary"', 'name="cli_binary_dirs"',
        'name="cli_argv_template"', 'name="cli_prompt_via"',
        'name="cli_output"',
    ):
        assert expected in page
    lower_page = page.lower()
    for forbidden in (
        'type="password"', 'name="api_key"', 'name="key"',
        'name="secret"', 'name="token"', "<script", "cdn",
    ):
        assert forbidden not in lower_page

    # Add a CLI model via Settings form.
    status, body = fetch_form_auth(
        server, "/settings/models/add",
        {"name": "my-opencode", "kind": "cli", "cli_binary": "opencode",
         "cli_binary_dirs": str(bin_dir), "egress": "local-only",
         "section": "models"})
    assert status == 200
    assert json.loads(body)["ok"] is True
    entries = json.loads(gw_path.read_text(encoding="utf-8"))["providers"]
    assert [e["name"] for e in entries] == ["my-opencode"]
    assert entries[0]["cli_binary"] == "opencode"
    assert entries[0]["cli_argv_template"] == ["run"]
    assert entries[0]["cli_prompt_via"] == "stdin"
    assert entries[0]["cli_binary_dirs"] == [str(bin_dir)]
    assert entries[0]["egress"] == "local-only"
    assert any(a == "provider_added" for a, _ in fakes["calls"])

    # Card renders CLI binary + Reachable badge once binary exists in pinned dir.
    status, updated_page = fetch_auth(server, "/settings?section=models")
    assert status == 200
    assert "my-opencode" in updated_page
    assert "Binary: <code>opencode</code>" in updated_page
    assert "CLI Agent" in updated_page
    assert "Reachable" in updated_page

    # Negative validation paths: disallowed binary, non-CLI kind with CLI options,
    # and missing pinned folder all fail with 400 and leave config untouched.
    before_bytes = gw_path.read_bytes()
    for bad_form in (
        {"name": "bad-bin", "kind": "cli", "cli_binary": "bash",
         "egress": "local-only", "section": "models"},
        {"name": "bad-kind-mix", "kind": "ollama",
         "base_url": "http://localhost:11434", "model": "qwen2.5",
         "cli_binary": "opencode", "egress": "local-only",
         "section": "models"},
        {"name": "missing-dir", "kind": "cli", "cli_binary": "opencode",
         "cli_binary_dirs": str(tmp_path / "does-not-exist"),
         "egress": "local-only", "section": "models"},
    ):
        status, _ = fetch_form_auth(server, "/settings/models/add", bad_form)
        assert status == 400
    assert gw_path.read_bytes() == before_bytes

    # JSON API also accepts list-shaped cli_binary_dirs for CLI models.
    status, api_body = fetch_auth(
        server, "/api/gateway/providers", method="POST",
        data={"name": "cli-gpt", "kind": "cli", "cli_binary": "gpt",
              "cli_binary_dirs": [str(bin_dir)], "egress": "local-only"})
    assert status == 200
    payload = json.loads(api_body)
    assert payload["ok"] is True
    assert payload["provider"]["cli_binary"] == "gpt"
    assert payload["provider"]["cli_binary_dirs"] == [str(bin_dir)]


def test_ui_polish_chat_model_override_and_cloud_online_guard(
        server, tmp_path, monkeypatch):
    gw_path = _gateway_tmp(monkeypatch, tmp_path)
    bin_dir = tmp_path / "cli-bin"
    bin_dir.mkdir()
    gw_path.write_text(json.dumps({
        "providers": [
            {
                "name": "my-cloud-cli", "kind": "cli",
                "cli_binary": "opencode", "cli_binary_dirs": [str(bin_dir)],
                "cli_argv_template": ["run"], "cli_prompt_via": "stdin",
                "egress": "cloud-backed",
            },
            {
                "name": "my-local-cli", "kind": "cli",
                "cli_binary": "opencode", "cli_binary_dirs": [str(bin_dir)],
                "cli_argv_template": ["run"], "cli_prompt_via": "stdin",
                "egress": "local-only",
            },
        ],
    }), encoding="utf-8")

    backend = server["server"].RequestHandlerClass.backend
    seen = []

    def fake_daemon(op, timeout=3.0, **fields):
        seen.append((op, fields))
        if op == "status":
            return {"ok": True, "allowed_roots": [os.getcwd()]}
        if op == "orchestrator_run_async":
            return {"ok": True, "run_id": "run-model-override"}
        return None

    monkeypatch.setattr(backend, "_daemon_request", fake_daemon)

    # Cloud-backed model picked while ask_before_online=True -> 403 clear refusal.
    status, body = fetch_form_auth(
        server, "/chat",
        {"message": "hello", "workspace": os.getcwd(),
         "model": "my-cloud-cli", "mode": "ask"},
        headers={"Accept": "text/html"})
    assert status == 403
    assert "cloud-backed" in body
    assert "Ask before sending task content online" in body
    assert not [op for op, _ in seen if op == "orchestrator_run_async"]

    # Local-only model picked -> forwards architect=model, workers=[model].
    status, _, location = _post_form_no_redirect(
        server, "/chat",
        {"message": "hello local", "workspace": os.getcwd(),
         "model": "my-local-cli", "mode": "ask"},
        headers={"Accept": "text/html"})
    assert status == 303
    assert location == "/?run=run-model-override#turn-run-model-override"
    run_calls = [f for op, f in seen if op == "orchestrator_run_async"]
    assert len(run_calls) == 1
    assert run_calls[0]["architect"] == "my-local-cli"
    assert run_calls[0]["workers"] == ["my-local-cli"]


def test_ui_polish_benchmark_targets_requested_provider_and_surfaces_errors(
        server, monkeypatch):
    from core.model_gateway import ProviderConfig

    backend = server["server"].RequestHandlerClass.backend
    calls = []

    class FakeBenchGW:
        def __init__(self, configs=None, state_dir=None, **kwargs):
            if configs is None:
                self.configs = [
                    ProviderConfig("first-bad", "ollama", "http://localhost:11434", "m"),
                    ProviderConfig("second-target", "cloud", "https://api.example.invalid/v1", "m"),
                ]
            else:
                self.configs = list(configs)
            self._roles = {}
            self._failures = {}

        def set_role_provider(self, role, name):
            self._roles[role] = name

        def complete(self, role, prompt, sensitivity):
            calls.append((
                [c.name for c in self.configs],
                self._roles.get(role),
                prompt,
            ))
            # Simulate prompt 1 returning BLUE, rest raising boom via error field
            if "BLUE" in prompt:
                return {"text": "BLUE", "provider": "second-target",
                        "error": None, "needs_approval": False}
            return {"text": None, "provider": None,
                    "error": "boom error", "needs_approval": False}

    monkeypatch.setattr("core.model_gateway.Gateway", FakeBenchGW)
    out = backend.benchmark("second-target")
    report = json.loads(out["report"])
    assert report["provider"] == "second-target"
    assert calls[0][0] == ["second-target"]
    assert calls[0][1] == "second-target"
    by_name = {r["name"]: r for r in report["results"]}
    assert by_name["instruction_following"]["passed"] is True
    assert "boom error" in by_name["structured_json"]["detail"]


def test_ui_polish_live_chat_outputs_and_run_verdict_passed_pill(
        server, monkeypatch):
    backend = server["server"].RequestHandlerClass.backend
    live_run = {
        "run_id": "live-reply-1",
        "task": "Hello there",
        "mode": "ask",
        "sensitivity": "public",
        "status": "done",
        "started_at": "2026-11-30T17:30:00Z",
        "summary": {
            "ok": True,
            "run_id": "live-reply-1",
            "mode": "ask",
            "sensitivity": "public",
            "done": ["Respond to greeting"],
            "integrated": [],
            "subtasks": [{
                "title": "Respond to greeting",
                "worker": "Opencode",
                "status": "done",
                "verdict": {
                    "passed": True,
                    "method": "shape",
                    "evidence": "shape ok",
                },
            }],
        },
        "outputs": [{
            "title": "Respond to greeting",
            "worker": "Opencode",
            "text": "Hello! Ready to help.",
        }],
    }

    def fake_daemon(op, timeout=3.0, **fields):
        if op == "status":
            return {"ok": True, "allowed_roots": [os.getcwd()]}
        if op == "orchestrator_status":
            if fields.get("run_id") == "live-reply-1":
                return {"ok": True, "run": live_run}
            if "run_id" not in fields:
                return {"ok": True, "runs": [live_run]}
        return None

    monkeypatch.setattr(backend, "_daemon_request", fake_daemon)

    status, run_body = fetch_auth(server, "/runs/live-reply-1")
    assert status == 200
    assert "Response" in run_body
    assert "Hello! Ready to help." in run_body
    assert "Live reply (RAM only)" in run_body
    assert "Verified steps: 1" in run_body
    assert ">verified<" in run_body
    assert ">verify failed<" not in run_body
    assert "<script" not in run_body.lower() and "cdn" not in run_body.lower()

    status, home_body = fetch_auth(server, "/")
    assert status == 200
    assert "Hello! Ready to help." in home_body
    assert ">verified<" in home_body

    # Historical Memory-only run (no RAM outputs) shows the R-026 note cleanly.
    Memory(server["state_dir"]).store("orchestrator:run:archived-done", {
        "run_id": "archived-done",
        "task": "Old hello",
        "mode": "ask",
        "sensitivity": "public",
        "ts": "2026-11-30T10:00:00Z",
        "summary": {
            "ok": True, "done": ["Greet"], "integrated": [],
            "subtasks": [{"title": "Greet", "worker": "Opencode", "status": "done"}],
        },
    })
    status, arch_body = fetch_auth(server, "/runs/archived-done")
    assert status == 200
    assert "never saved to disk" in arch_body


def test_ui_polish_inline_chat_stay_on_home_and_auto_refresh(
        server, monkeypatch):
    backend = server["server"].RequestHandlerClass.backend
    state = {"done": False}
    running_run = {
        "run_id": "inline-1",
        "task": "Say hello inline",
        "mode": "ask",
        "sensitivity": "public",
        "status": "running",
        "started_at": "2026-11-30T18:10:00Z",
    }
    finished_run = {
        **running_run,
        "status": "done",
        "summary": {
            "ok": True,
            "run_id": "inline-1",
            "mode": "ask",
            "sensitivity": "public",
            "done": ["Respond"],
            "integrated": [],
            "subtasks": [{
                "title": "Respond",
                "worker": "Opencode",
                "status": "done",
                "verdict": {"passed": True, "method": "shape", "evidence": "shape ok"},
            }],
        },
        "outputs": [{
            "title": "Respond",
            "worker": "Opencode",
            "text": "Hello right inside the main chat!",
        }],
    }
    seen_stop = []

    def fake_daemon(op, timeout=3.0, **fields):
        if op == "status":
            return {"ok": True, "allowed_roots": [os.getcwd()]}
        if op == "orchestrator_status":
            cur = finished_run if state["done"] else running_run
            if fields.get("run_id") == "inline-1":
                return {"ok": True, "run": cur}
            if "run_id" not in fields:
                return {"ok": True, "runs": [cur]}
        if op == "orchestrator_stop":
            seen_stop.append(fields.get("run_id"))
            return {"ok": True, "stopped": [fields.get("run_id") or "all"]}
        return None

    monkeypatch.setattr(backend, "_daemon_request", fake_daemon)

    # While running: stays on /?run=inline-1, shows Thinking + refresh + inline Stop + composer.
    status, body_running = fetch_auth(server, "/?run=inline-1")
    assert status == 200
    assert 'http-equiv="refresh"' in body_running
    assert 'id="turn-inline-1"' in body_running
    assert "Thinking" in body_running
    assert 'action="/api/runs/inline-1/stop"' in body_running
    assert 'action="/chat"' in body_running
    assert 'href="/?run=inline-1#turn-inline-1"' in body_running
    assert "<script" not in body_running.lower() and "cdn" not in body_running.lower()

    # Inline Stop with next returns cleanly back to /?run=inline-1#turn-inline-1.
    status, _, stop_loc = _post_form_no_redirect(
        server, "/api/runs/inline-1/stop",
        {"next": "/?run=inline-1#turn-inline-1"},
        headers={"Accept": "text/html"})
    assert status == 303
    assert stop_loc == "/?run=inline-1#turn-inline-1"
    assert seen_stop == ["inline-1"]

    # Once finished: stops auto-refresh and shows AI response inline in the same chat UI.
    state["done"] = True
    status, body_done = fetch_auth(server, "/?run=inline-1")
    assert status == 200
    assert 'http-equiv="refresh"' not in body_done
    assert "Hello right inside the main chat!" in body_done
    assert 'action="/chat"' in body_done
    assert "<script" not in body_done.lower() and "cdn" not in body_done.lower()


def test_ui_polish_models_split_api_and_cli_forms(
        server, tmp_path, monkeypatch):
    _install_settings_fakes(server, monkeypatch)
    gw_path = _gateway_tmp(monkeypatch, tmp_path)
    status, page = fetch_auth(server, "/settings?section=models")
    assert status == 200
    assert "Add a Local or Cloud API model" in page
    assert "Add a CLI Agent" in page
    assert '<input type="hidden" name="kind" value="cli">' in page
    assert page.count('autocomplete="off"') >= 2
    assert "<script" not in page.lower() and "cdn" not in page.lower()

    # Local Ollama submission stays isolated from CLI fields.
    status, body = fetch_form_auth(
        server, "/settings/models/add",
        {"name": "ollama-qwen", "kind": "ollama",
         "base_url": "http://localhost:11434", "model": "qwen2.5:0.5b",
         "egress": "local-only", "section": "models"})
    assert status == 200
    assert json.loads(body)["ok"] is True
    entries = json.loads(gw_path.read_text(encoding="utf-8"))["providers"]
    assert entries[0]["name"] == "ollama-qwen"
    assert entries[0]["kind"] == "ollama"







