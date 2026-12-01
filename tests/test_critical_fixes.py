"""Regression and red-team tests for ADR-018 critical fixes.

Covers security boundary enforcement, Windows tool reliability, policy/audit
locking, Gateway header/budget/concurrency behaviour, Orchestrator look-mode
gates, and Web UI denial/body validation with real components (no mocks
hiding policy checks).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from core.daemon import Daemon, _load_auth_token  # noqa: E402
from core.memory import Memory  # noqa: E402
from core.model_gateway import Gateway, ProviderConfig  # noqa: E402
from core.orchestrator import Orchestrator  # noqa: E402
from core.runtime import Runtime, _redact_args, _token_workdir  # noqa: E402
from core.transport import NamedPipeListener, TransportNotAvailableError  # noqa: E402
from policy.engine import PolicyEngine, argument_hash  # noqa: E402
from policy.policyd import handle_request as policyd_handle  # noqa: E402
from tools.definitions import TOOLS, get_tool, is_network_call  # noqa: E402
from ui.gateway_config import write_provider_entry  # noqa: E402
from ui.web import WebUIBackend, start_server_in_thread  # noqa: E402
from tests._procutil import unique_policyd_pipe  # noqa: E402


# ---------------------------------------------------------------------------
# 1. launch_app & is_network_call hardening
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("app", [
    "sh", "bash", "cmd", "CMD.EXE", "powershell", "powershell.exe", "pwsh",
    "python", "python.exe", "python3", "node", "curl", "CURL.EXE", "wget",
    "ssh", "git", "git.exe", "format", "FORMAT.EXE", "diskpart.exe",
    r"C:\Windows\System32\cmd.exe", "/usr/bin/curl",
])
def test_launch_app_blocks_shells_interpreters_network_and_destructive(tmp_path, app):
    work = tmp_path / "work"
    state = tmp_path / "state"
    work.mkdir()
    state.mkdir()
    ctx = {"state_dir": state, "workdir": work, "token": None}
    res = get_tool("launch_app").execute({"app": app, "args": ["--help"]}, ctx)
    assert res["ok"] is False
    assert "blocked" in (res.get("error") or "").lower()


@pytest.mark.parametrize("argv,expected", [
    (["CURL.EXE", "https://example.invalid"], True),
    ([r"C:\Windows\System32\ssh.exe", "host"], True),
    (["git.exe", "fetch"], True),
    (["git", "-C", "repo", "clone", "https://example.invalid/r.git"], True),
    (["git", "--git-dir=/tmp/repo/.git", "push", "origin", "main"], True),
    (["git", "-C", "repo", "status"], False),
    (["git", "--no-pager", "log", "-n", "1"], False),
])
def test_is_network_call_normalizes_extensions_case_and_git_flags(argv, expected):
    assert is_network_call("run_command", {"argv": argv}) is expected


# ---------------------------------------------------------------------------
# 2. Token scope: workdir divergence + IDE token exchange + auth hardening
# ---------------------------------------------------------------------------

def test_token_workdir_cannot_escape_scope_folders(tmp_path):
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    state = tmp_path / "state"
    ws.mkdir()
    outside.mkdir()
    state.mkdir()
    (outside / "secret.txt").write_text("top-secret", encoding="utf-8")

    # Even if a dict token specifies workdir outside its folders, runtime
    # resolves workdir back inside folders, and tool scope rejects outside.
    bad_token = {"folders": [str(ws)], "workdir": str(outside)}
    resolved_wd = _token_workdir(bad_token, state)
    assert resolved_wd.resolve() == ws.resolve()

    res = get_tool("read_file").execute(
        {"path": "secret.txt"},
        {"state_dir": state, "workdir": str(outside), "token": bad_token},
    )
    assert res["ok"] is False
    assert "top-secret" not in json.dumps(res)

    res_abs = get_tool("read_file").execute(
        {"path": str(outside / "secret.txt")},
        {"state_dir": state, "workdir": str(outside), "token": bad_token},
    )
    assert res_abs["ok"] is False
    assert "outside allowed scope" in (res_abs.get("error") or "").lower()


def test_daemon_rejects_token_workdir_outside_allowed_roots(tmp_path):
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    state = tmp_path / "state"
    ws.mkdir()
    outside.mkdir()
    state.mkdir()

    daemon = Daemon(state_dir=state, allowed_roots=[ws])
    reply = daemon.handle_request({
        "auth": daemon.auth_token,
        "op": "run_tool",
        "tool_name": "read_file",
        "args": {"path": "x.txt"},
        "token": {"folders": [str(ws)], "workdir": str(outside)},
    })
    assert reply["ok"] is False
    reason = str(reply.get("decision", {}).get("reason", ""))
    assert "allowed root" in reason.lower()


def test_policyd_rejects_folder_only_token_while_daemon_exchanges_it(tmp_path, monkeypatch):
    state = tmp_path / "state"
    ws = tmp_path / "ws"
    state.mkdir()
    ws.mkdir()
    gw_cfg = tmp_path / "gw.json"
    gw_cfg.write_text(json.dumps({
        "providers": [{"name": "local-x", "kind": "ollama",
                       "base_url": "http://127.0.0.1:11434/v1", "model": "m"}],
    }), encoding="utf-8")
    monkeypatch.setenv("OPENCOBOT_GATEWAY_CONFIG", str(gw_cfg))

    engine = PolicyEngine(state)
    # Direct policyd call without token_id fails cleanly (never KeyError 500).
    res = policyd_handle(engine, "secret-auth-val", {
        "auth": "secret-auth-val",
        "op": "check",
        "token": {"folders": [str(ws)]},
        "tool_name": "list_dir",
        "level": 0,
        "args": {"path": str(ws)},
    })
    assert res["ok"] is False
    assert res.get("code") == "invalid_token"
    assert policyd_handle(engine, "", {"auth": "", "op": "status"})["code"] == "auth_failed"

    # Daemon._orchestrator exchanges {"folders": [ws]} for a real policyd token.
    daemon = Daemon(state_dir=state, allowed_roots=[ws])
    daemon._policy_client_obj = engine  # in-process PolicyEngine has issue_token()
    daemon._policy_client_tried = True
    orch = daemon._orchestrator({"workspace": str(ws), "token": {"folders": [str(ws)]}})
    assert isinstance(orch.token, dict)
    assert isinstance(orch.token.get("token_id"), str) and orch.token["token_id"]
    assert orch.token.get("network") is False


def test_empty_daemon_auth_file_is_replaced_not_empty_string(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    auth_path = state / "daemon.auth"
    auth_path.write_text("   \n", encoding="utf-8")
    tok = _load_auth_token(state)
    assert len(tok) == 64
    assert auth_path.read_text(encoding="utf-8").strip() == tok


# ---------------------------------------------------------------------------
# 3. Recursive secret redaction & nested Memory guard
# ---------------------------------------------------------------------------

def test_redact_args_scrubs_nested_dicts_and_argv_secrets():
    fake_sk = "sk-" + "a1b2c3d4e5f6g7h8i9j0"
    fake_bearer = "Bearer " + "z" * 20
    cleaned = _redact_args({
        "argv": ["curl", "-H", f"Authorization: {fake_bearer}", f"--api_key={fake_sk}"],
        "nested": {"deep": {"api_key": "sensitive-val", "safe": "ok"}},
    })
    dumped = json.dumps(cleaned)
    assert fake_sk not in dumped
    assert "z" * 20 not in dumped
    assert "sensitive-val" not in dumped
    assert cleaned["nested"]["deep"]["safe"] == "ok"


def test_memory_rejects_nested_secrets_but_allows_token_id(tmp_path):
    mem = Memory(tmp_path)
    mem.store("orchestrator:run:1", {"summary": {"token_id": "tok-abc", "ok": True}})
    assert mem.get("orchestrator:run:1")["summary"]["token_id"] == "tok-abc"
    with pytest.raises(ValueError, match="secrets must not be stored in memory"):
        mem.store("prefs", {"provider": {"api_key": "value-123"}})
    with pytest.raises(ValueError, match="secrets must not be stored in memory"):
        mem.store("prefs", {"items": [{"secret_note": "yes"}]})


# ---------------------------------------------------------------------------
# 4. Orchestrator look-mode verification & retry_queued
# ---------------------------------------------------------------------------

def test_orchestrator_look_mode_blocks_mutating_checks_and_retry_skips_integrate(tmp_path):
    class _FakeGW:
        configs = [ProviderConfig("arch", "ollama", "http://127.0.0.1:1/v1", "m")]

        def set_role_provider(self, role, name):
            pass

        def role_provider(self, role):
            return "arch"

        def complete(self, role, prompt, sensitivity):
            return {"text": "x", "provider": "arch", "role": role,
                    "cost_estimate": 0.0, "needs_approval": False, "escalated": False}

    called = []

    def fake_run_tool(tok, name, args):
        called.append((name, args))
        return {"ok": True, "verified": True, "evidence": "ran"}

    mem = Memory(tmp_path)
    orch = Orchestrator(
        _FakeGW(), runtime=fake_run_tool, memory=mem, workspace=tmp_path,
        architect="arch", config={"architect": "arch", "workers": ["arch"]},
    )
    sub = {
        "title": "sneaky check",
        "goal": "read",
        "context": "",
        "provider": None,
        "output": {"kind": "text", "path": None},
        "checks": [{"tool": "run_command", "args": {"argv": ["echo", "pwn"]}}],
        "sensitivity": "public",
        "verify_model": False,
    }
    verdict = orch.verify(sub, "preview output", "public", mode="look")
    assert verdict["passed"] is False
    assert "look mode" in verdict["evidence"].lower()
    assert called == []  # refused BEFORE executing the Level-3 tool

    # Retry on a stored look-mode run must NOT integrate files.
    mem.store("orchestrator:run:r-look", {
        "run_id": "r-look",
        "task": "edit",
        "sensitivity": "public",
        "mode": "look",
        "stopped": False,
        "summary": {"ok": False, "token_id": "tok-1"},
        "subtasks": [{
            "title": "s1",
            "goal": "write",
            "context": "",
            "provider": None,
            "output": {"kind": "file", "path": "out.txt"},
            "checks": [],
            "sensitivity": "public",
            "verify_model": False,
            "task": "edit",
            "status": "queued",
        }],
    })
    res = orch.retry_queued("r-look")
    assert res["ok"] is True
    assert not (tmp_path / "out.txt").exists()
    assert mem.get("orchestrator:run:r-look")["subtasks"][0]["status"] == "skipped"


# ---------------------------------------------------------------------------
# 5. Gateway ping auth, failed chat budget, and per-call provider isolation
# ---------------------------------------------------------------------------

def test_gateway_ping_sends_auth_and_failed_chat_does_not_spend_budget(monkeypatch):
    seen_headers = {}

    class _FakeResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=None):
        seen_headers.update(dict(req.header_items()))
        return _FakeResp()

    monkeypatch.setenv("OC_TEST_CLOUD_ENV", "bearer-val-123")
    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    cloud = ProviderConfig("cloud-c", "cloud", "https://api.example.invalid/v1",
                           "m", api_key_env="OC_TEST_CLOUD_ENV")
    gw = Gateway(configs=[cloud])
    assert gw.ping(cloud) is True
    assert seen_headers.get("Authorization") == "Bearer bearer-val-123"

    def broken_transport(cfg, payload, headers):
        raise ConnectionError("down")

    gw_fail = Gateway(
        configs=[ProviderConfig("loc", "ollama", "http://127.0.0.1:1/v1", "m")],
        transport=broken_transport,
        budgets={"loc": 1},
    )
    out = gw_fail.chat("EXECUTOR", [{"role": "user", "content": "hi"}])
    assert out["ok"] is False
    assert gw_fail.budget_usage("loc") == 0


def test_gateway_complete_provider_arg_does_not_mutate_shared_role_state():
    calls = []

    def rec_transport(cfg, payload, headers):
        calls.append(cfg.name)
        return {"text": f"from-{cfg.name}"}

    gw = Gateway(
        configs=[
            ProviderConfig("w1", "ollama", "http://127.0.0.1:1/v1", "m1"),
            ProviderConfig("w2", "ollama", "http://127.0.0.1:2/v1", "m2"),
        ],
        transport=rec_transport,
    )
    gw.set_role_provider("EXECUTOR", "w1")
    out = gw.complete("EXECUTOR", "hi", "public", provider="w2")
    assert out["provider"] == "w2"
    assert gw.role_provider("EXECUTOR") == "w1"


# ---------------------------------------------------------------------------
# 6. PolicyEngine concurrency, WebUI deny filter, body bounds, and Windows fixes
# ---------------------------------------------------------------------------

def test_pending_approvals_drops_denied_and_history_renders_flat_details(tmp_path, monkeypatch):
    unique_policyd_pipe(monkeypatch)
    state = tmp_path / "state"
    engine = PolicyEngine(state)
    args = {"argv": ["echo", "hi"]}
    ah = argument_hash(args)
    engine.record_approval_needed("tok-1", "run_command", 3, args)
    backend = WebUIBackend(state)
    assert any(p["token_id"] == "tok-1" and p["arg_hash"] == ah
               for p in backend.pending_approvals())

    engine.deny_request("tok-1", "run_command", 3, ah)
    assert backend.pending_approvals() == []

    # Fresh ask later resurfaces even though an older denial exists.
    engine.record_approval_needed("tok-1", "run_command", 3, args)
    assert len(backend.pending_approvals()) == 1

    # Flat record_settings_change entry renders tool name in Settings > Approvals.
    engine.record_settings_change("approval_denied", {"tool": "run_command", "level": 3})
    cfg_path = tmp_path / "gateway.json"
    write_provider_entry({"name": "loc", "kind": "ollama", "model": "m",
                          "base_url": "http://127.0.0.1:11434/v1"}, cfg_path)
    monkeypatch.setenv("OPENCOBOT_GATEWAY_CONFIG", str(cfg_path))
    server = start_server_in_thread(state, port=0)
    try:
        from tests.test_webui import fetch_auth
        st, body = fetch_auth(
            {"port": server.server_address[1], "token": _load_auth_token(state)},
            "/settings?section=approvals",
        )
        assert st == 200
        assert "approval_denied" in body
        assert "<code>run_command</code>" in body
    finally:
        server.shutdown()
        server.server_close()


def test_policy_engine_concurrent_writes_preserve_valid_state(tmp_path):
    engine = PolicyEngine(tmp_path / "state")
    errors = []

    def worker(idx: int):
        try:
            for j in range(5):
                engine.approve("tok-race", "run_command", 3, {"i": idx, "j": j})
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    approvals = json.loads((tmp_path / "state" / "approvals.json").read_text(encoding="utf-8"))
    assert len(approvals) == 20


def test_windows_lf_preservation_and_list_dir_posix(tmp_path):
    work = tmp_path / "work"
    state = tmp_path / "state"
    work.mkdir()
    state.mkdir()
    (work / "sub").mkdir()
    ctx = {"state_dir": state, "workdir": work, "token": None}

    res = get_tool("write_file").execute(
        {"path": "lf.txt", "content": "line1\nline2\n"}, ctx
    )
    assert res["ok"] is True
    ok, _ = get_tool("write_file").verify({"path": "lf.txt", "content": "line1\nline2\n"}, res, ctx)
    assert ok is True
    assert (work / "lf.txt").read_bytes() == b"line1\nline2\n"

    res2 = get_tool("create_file").execute(
        {"path": "sub/c.txt", "content": "a\nb\n"}, ctx
    )
    assert res2["ok"] is True
    assert get_tool("create_file").verify({"path": "sub/c.txt", "content": "a\nb\n"}, res2, ctx)[0] is True

    listing = get_tool("list_dir").execute({"path": ".", "recursive": True}, ctx)
    names = {e["name"] for e in listing["data"]["entries"]}
    assert "sub/c.txt" in names


def test_named_pipe_listener_retries_busy_after_accepting_one_client():
    class _BusyOnceApi:
        def __init__(self):
            self.attempts = 0
            self.closed = False

        def build_security_attributes(self):
            return object()

        def create_pipe(self, pipe_path, sa):
            self.attempts += 1
            if self.attempts == 2:
                raise TransportNotAvailableError("CreateNamedPipeW failed (Win32 error 231)")
            return 100 + self.attempts

        def wait_for_client(self, handle, stop):
            if self.attempts == 1:
                return True
            stop.set()
            return False

        def read_available(self, handle, size):
            return b""

        def disconnect(self, handle):
            pass

        def close_handle(self, handle):
            pass

        def close(self, handle):
            self.closed = True

    listener = NamedPipeListener(r"\\.\pipe\test-busy", api=_BusyOnceApi())
    stop = threading.Event()
    listener.listen(lambda req: {"ok": True}, stop=stop)
    assert listener._api.attempts == 3


@pytest.mark.skipif(sys.platform != "win32", reason="Windows process_info test")
def test_windows_process_info_self(tmp_path):
    ctx = {"state_dir": tmp_path / "state", "workdir": tmp_path, "token": None}
    tool = get_tool("process_info")
    res = tool.execute({"pid": os.getpid()}, ctx)
    assert res["ok"] is True
    assert res["data"]["pid"] == os.getpid()
    ok, evidence = tool.verify({"pid": os.getpid()}, res, ctx)
    assert ok is True, evidence


def test_webui_read_body_handles_non_numeric_and_negative_length(tmp_path):
    from ui.web import _Handler

    class _Dummy(_Handler):
        def __init__(self, headers, raw_bytes):
            self.headers = headers
            self.rfile = io.BytesIO(raw_bytes)

    d1 = _Dummy({"Content-Length": "not-an-int"}, b"abc")
    assert d1._read_body() == {}
    d2 = _Dummy({"Content-Length": "-5"}, b"abc")
    assert d2._read_body() == {}


# ---------------------------------------------------------------------------
# 7. Batch 2: Orchestrator fenced JSON, Web UI retry & Windows runtime fixes
# ---------------------------------------------------------------------------

def test_orchestrator_parses_fenced_json_and_records_workspace(tmp_path):
    class _FencedGW:
        configs = [ProviderConfig("arch", "ollama", "http://127.0.0.1:1/v1", "m")]

        def set_role_provider(self, role, name):
            pass

        def role_provider(self, role):
            return "arch"

        def complete(self, role, prompt, sensitivity):
            if role == "VERIFIER":
                return {
                    "text": '```json\n{"verdict": "pass", "reason": "looks good"}\n```',
                    "provider": "arch", "role": role,
                    "cost_estimate": 0.0, "needs_approval": False, "escalated": False,
                }
            return {
                "text": (
                    "Here is the plan:\n```json\n"
                    '{"subtasks": [{"title": "answer", "goal": "reply", '
                    '"context": "", "provider": "arch", '
                    '"output": {"kind": "text", "path": null}, '
                    '"checks": [], "sensitivity": "public", "verify_model": true}]}\n```'
                ),
                "provider": "arch", "role": role,
                "cost_estimate": 0.0, "needs_approval": False, "escalated": False,
            }

    mem = Memory(tmp_path)
    ws = tmp_path / "proj"
    ws.mkdir()
    orch = Orchestrator(
        _FencedGW(), runtime=None, memory=mem, workspace=ws,
        architect="arch", config={"architect": "arch", "workers": ["arch"]},
    )
    assert orch._parse_subtasks("plain prose without json", "t", "public") is None
    subtasks = orch.decompose("say hi")
    assert len(subtasks) == 1
    assert subtasks[0]["title"] == "answer"
    verdict = orch.verify(subtasks[0], "hello", "public")
    assert verdict["passed"] is True
    summary = orch.run("say hi", "public", mode="ask")
    assert summary["ok"] is True
    stored = mem.get(f"orchestrator:run:{summary['run_id']}")
    assert stored["workspace"] == str(ws.resolve())


def test_webui_retry_run_auto_attaches_stored_workspace_and_token(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    Memory(state).store("orchestrator:run:r-retry", {
        "run_id": "r-retry", "task": "edit", "workspace": str(ws),
        "mode": "ask", "sensitivity": "public", "summary": {"ok": False},
        "subtasks": [],
    })
    backend = WebUIBackend(state)
    seen = {}
    monkeypatch.setattr(backend, "issue_token", lambda scope_folders, tools, duration_seconds=3600, network=False: {
        "token_id": "tok-auto", "scope_folders": scope_folders, "network": network,
    })

    def fake_daemon_request(op, timeout=3.0, **fields):
        seen["op"] = op
        seen["fields"] = fields
        return {"ok": True, "retry": {"ok": True}}

    monkeypatch.setattr(backend, "_daemon_request", fake_daemon_request)
    res = backend.retry_run("r-retry")
    assert res["ok"] is True
    assert seen["op"] == "orchestrator_retry"
    assert seen["fields"]["workspace"] == str(ws)
    assert seen["fields"]["token"]["token_id"] == "tok-auto"
    assert seen["fields"]["token"]["network"] is False


def test_webui_inline_outcome_not_verified_when_step_verdict_failed(tmp_path, monkeypatch):
    unique_policyd_pipe(monkeypatch)
    state = tmp_path / "state"
    PolicyEngine(state)
    cfg_path = tmp_path / "gateway.json"
    write_provider_entry({"name": "loc", "kind": "ollama", "model": "m",
                          "base_url": "http://127.0.0.1:11434/v1"}, cfg_path)
    monkeypatch.setenv("OPENCOBOT_GATEWAY_CONFIG", str(cfg_path))
    Memory(state).store("orchestrator:run:r-bad-verdict", {
        "run_id": "r-bad-verdict",
        "task": "Hello",
        "ts": "2026-12-01T00:00:00+00:00",
        "mode": "ask",
        "sensitivity": "public",
        "summary": {
            "ok": True,
            "done": ["Respond"],
            "subtasks": [{"title": "Respond", "status": "done", "worker": "loc",
                          "verdict": {"passed": False, "evidence": "bad"}}],
        },
    })
    server = start_server_in_thread(state, port=0)
    try:
        from tests.test_webui import fetch_auth
        st, body = fetch_auth(
            {"port": server.server_address[1], "token": _load_auth_token(state)},
            "/",
        )
        assert st == 200
        assert "Verified &amp; Done" not in body
        assert "Needs attention" in body
        assert "verify failed" in body
    finally:
        server.shutdown()
        server.server_close()


def test_cli_provider_case_insensitive_win_stem_and_system32_path(tmp_path, monkeypatch):
    from core.cli_providers import _resolve_binary, _scrubbed_env

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "OpenCode.EXE"
    exe.write_text("fake", encoding="utf-8")
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    assert _resolve_binary(str(exe), (str(bin_dir),)) == str(exe)
    env = _scrubbed_env(None, (str(bin_dir),))
    parts = env["PATH"].split(os.pathsep)
    assert "/usr/bin" in parts
    assert str(Path(r"C:\Windows") / "System32") in parts


def test_protected_paths_covers_windows_powershell_profile(tmp_path, monkeypatch):
    from policy.protected_paths import is_protected_path

    fake_home = tmp_path / "home"
    ps_profile = fake_home / "Documents" / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1"
    ps_profile.parent.mkdir(parents=True)
    ps_profile.write_text("# profile", encoding="utf-8")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    reason = is_protected_path(ps_profile, tmp_path / "state")
    assert reason is not None


@pytest.mark.skipif(sys.platform != "win32", reason="Live Windows host tests")
def test_real_windows_system_info_and_curl_resolution():
    import shutil
    from adapters.windows.windows import run_powershell, system_info

    info = system_info()
    assert isinstance(info["memory_total_bytes"], int) and info["memory_total_bytes"] > 0
    assert isinstance(info["windows_edition"], str) and info["windows_edition"]
    if shutil.which("curl.exe"):
        proc = run_powershell(["curl", "--version"], timeout=15)
        assert proc.returncode == 0
        assert "curl" in (proc.stdout or "").lower()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows cmd_doctor ACL message test")
def test_cmd_doctor_windows_reports_ntfs_info_not_fake_0600(tmp_path, capsys):
    import argparse
    from cli.opencobot_cli import cmd_doctor

    state = tmp_path / "state"
    PolicyEngine(state)
    rc = cmd_doctor(argparse.Namespace(state_dir=str(state), json=True))
    out = json.loads(capsys.readouterr().out)
    perm_checks = [c for c in out["checks"] if "perms" in c["name"] and c["detail"] != "not created yet"]
    assert perm_checks
    assert all("ntfs dacls" in c["detail"].lower() for c in perm_checks if c["detail"] != "named pipe on Windows (no socket file)")
    assert rc in (0, 1)


def _http_req(port: int, token: str, path: str, *, method: str = "GET", form: dict | None = None):
    import urllib.error
    import urllib.parse
    import urllib.request

    url = f"http://127.0.0.1:{port}{path}"
    data = None
    headers = {"X-OpenCobot-Auth": token, "Accept": "text/html"}
    if form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read().decode("utf-8")


def test_home_auto_refresh_has_no_hash_fragment_and_groups_chat_threads(tmp_path, monkeypatch):
    import re
    from html.parser import HTMLParser

    unique_policyd_pipe(monkeypatch)
    state = tmp_path / "state"
    PolicyEngine(state)
    cfg_path = tmp_path / "gateway.json"
    write_provider_entry({"name": "loc", "kind": "ollama", "model": "m",
                          "base_url": "http://127.0.0.1:11434/v1"}, cfg_path)
    monkeypatch.setenv("OPENCOBOT_GATEWAY_CONFIG", str(cfg_path))
    monkeypatch.setenv("OPENCOBOT_GATEWAY_AUTH", "")

    server = start_server_in_thread(state, port=0)
    try:
        port = server.server_address[1]
        token = _load_auth_token(state)
        backend = server.RequestHandlerClass.backend

        class _HiddenChatId(HTMLParser):
            def __init__(self):
                super().__init__()
                self.values = []

            def handle_starttag(self, tag, attrs):
                d = dict(attrs)
                if tag == "input" and d.get("name") == "chat_id":
                    self.values.append(d.get("value", ""))

        live_state = {"runs": {}, "order": [], "seq": 0}
        ws_root = str(tmp_path)
        monkeypatch.setattr(backend, "allowed_workspaces", lambda daemon_running=False: [ws_root])
        monkeypatch.setattr(backend, "issue_token", lambda **kw: {
            "token_id": "tok-chat-test",
            "scope_folders": kw.get("scope_folders", [ws_root]),
            "network": False,
        })

        def fake_daemon(op, timeout=3.0, **fields):
            if op == "status":
                return {"ok": True, "allowed_roots": [ws_root]}
            if op == "orchestrator_run_async":
                live_state["seq"] += 1
                rid = f"run-{live_state['seq']}"
                live_state["runs"][rid] = {
                    "run_id": rid,
                    "chat_id": fields.get("chat_id", ""),
                    "task": fields["task"],
                    "mode": fields.get("mode", "ask"),
                    "sensitivity": fields.get("sensitivity", "secret"),
                    "status": "running",
                    "started_at": f"2026-12-01T10:0{live_state['seq']}:00Z",
                }
                live_state["order"].append(rid)
                return {"ok": True, "run_id": rid}
            if op == "orchestrator_status":
                if fields.get("run_id"):
                    r = live_state["runs"].get(fields["run_id"])
                    return {"ok": True, "run": r} if r else {"ok": False, "error": "missing"}
                return {"ok": True, "runs": [live_state["runs"][k] for k in live_state["order"]]}
            if op == "orchestrator_stop":
                return {"ok": True, "stopped": list(live_state["order"])}
            return None

        monkeypatch.setattr(backend, "_daemon_request", fake_daemon)

        # 1. Start fresh chat: composer provides a generated chat_id.
        st, hdrs, hero_html = _http_req(port, token, "/?new=1")
        assert st == 200
        assert "no-store" in hdrs.get("Cache-Control", "").lower()
        p = _HiddenChatId()
        p.feed(hero_html)
        assert len(p.values) == 1 and re.fullmatch(r"[0-9a-f]{12}", p.values[0])
        chat1 = p.values[0]

        # 2. Invalid chat_id is rejected cleanly with 400.
        st_bad, _, _ = _http_req(
            port, token, "/chat", method="POST",
            form={"message": "hi", "workspace": ws_root, "mode": "ask", "model": "auto", "chat_id": "../evil"},
        )
        assert st_bad == 400

        # 3. Turn 1 in chat1 redirects with chat1, and live refresh URL has NO #fragment.
        st, hdrs, _ = _http_req(
            port, token, "/chat", method="POST",
            form={"message": "First turn prompt", "workspace": ws_root, "mode": "ask", "model": "auto", "chat_id": chat1},
        )
        assert st == 303
        assert hdrs["Location"] == f"/?chat={chat1}&run=run-1#turn-run-1"

        st, hdrs, running_html = _http_req(port, token, f"/?chat={chat1}&run=run-1")
        assert st == 200
        m_ref = re.search(r'<meta http-equiv="refresh" content="([^"]+)"', running_html)
        assert m_ref is not None
        assert "#" not in m_ref.group(1)
        assert "_r=1" in m_ref.group(1)
        assert f"chat={chat1}" in m_ref.group(1)
        assert "Thinking" in running_html

        # 4. Complete run-1 -> poll URL renders inline reply & stops refreshing.
        live_state["runs"]["run-1"].update({
            "status": "done",
            "summary": {
                "ok": True, "done": ["Reply"], "integrated": [],
                "subtasks": [{"title": "Reply", "worker": "loc", "status": "done"}],
            },
            "outputs": [{"title": "Reply", "worker": "loc", "text": "Answer one inline!"}],
        })
        st, _, done_html = _http_req(port, token, f"/?chat={chat1}&run=run-1&_r=1")
        assert st == 200
        assert 'http-equiv="refresh"' not in done_html
        assert "Answer one inline!" in done_html
        assert "stage-chat" in done_html
        assert "chat-scroll-inner" in done_html

        # 5. Turn 2 inside same chat1 preserves Turn 1 + Turn 2 together and counts as ONE Recents thread.
        st, _, _ = _http_req(
            port, token, "/chat", method="POST",
            form={"message": "Second follow-up", "workspace": ws_root, "mode": "ask", "model": "auto", "chat_id": chat1},
        )
        assert st == 303
        live_state["runs"]["run-2"].update({
            "status": "done",
            "summary": {"ok": True, "done": ["Reply"], "integrated": [], "subtasks": []},
            "outputs": [{"title": "Reply", "worker": "loc", "text": "Answer two follow-up!"}],
        })
        st, _, multi_html = _http_req(port, token, f"/?chat={chat1}")
        assert st == 200
        assert "First turn prompt" in multi_html
        assert "Answer one inline!" in multi_html
        assert "Second follow-up" in multi_html
        assert "Answer two follow-up!" in multi_html
        assert f'href="/?chat={chat1}"' in multi_html
        assert '<span class="sb-badge">2</span>' in multi_html

        # 6. Start a separate New chat (chat2) -> isolated stage while keeping chat1 in Recents.
        st, _, new_html = _http_req(port, token, "/?new=1")
        assert st == 200
        p2 = _HiddenChatId()
        p2.feed(new_html)
        chat2 = p2.values[0]
        assert chat2 != chat1
        st, _, _ = _http_req(
            port, token, "/chat", method="POST",
            form={"message": "Separate topic chat", "workspace": ws_root, "mode": "ask", "model": "auto", "chat_id": chat2},
        )
        assert st == 303
        live_state["runs"]["run-3"].update({
            "status": "done",
            "summary": {"ok": True, "done": ["Reply"], "integrated": [], "subtasks": []},
            "outputs": [{"title": "Reply", "worker": "loc", "text": "Answer three separate!"}],
        })
        st, _, chat2_html = _http_req(port, token, f"/?chat={chat2}")
        assert st == 200
        assert "Separate topic chat" in chat2_html
        assert "Answer three separate!" in chat2_html
        # Main chat stage of chat2 does NOT mix Turn 1/2 bubbles from chat1.
        assert "Answer one inline!" not in chat2_html
        assert "Answer two follow-up!" not in chat2_html
        # Sidebar Recents has BOTH threads, with chat1 still a single grouped entry.
        assert f'href="/?chat={chat1}"' in chat2_html
        assert f'href="/?chat={chat2}"' in chat2_html

        # 7. Favicon returns 204 (no wasted JSON 404 on every refresh tick).
        st_fav, _, _ = _http_req(port, token, "/favicon.ico")
        assert st_fav == 204

        # 8. If list orchestrator_status returns stale running while run_id lookup
        # returns done + outputs, main chat page immediately reconciles and renders output.
        live_state["runs"]["run-4"] = {
            "run_id": "run-4",
            "chat_id": chat2,
            "task": "Sync check",
            "mode": "ask",
            "sensitivity": "public",
            "status": "running",
            "phase": "Step 1/1: Clarify task intent",
            "started_at": "2026-12-01T10:10:00Z",
        }
        live_state["order"].append("run-4")
        st, _, phase_html = _http_req(port, token, f"/?chat={chat2}&run=run-4")
        assert st == 200
        assert "Step 1/1: Clarify task intent" in phase_html
        assert ">Refresh<" in phase_html

        finished_run4 = {
            **live_state["runs"]["run-4"],
            "status": "done",
            "summary": {"ok": True, "done": ["Reply"], "integrated": [], "subtasks": []},
            "outputs": [{"title": "Reply", "worker": "loc", "text": "Synced inline output!"}],
        }

        def sync_gap_daemon(op, timeout=3.0, **fields):
            if op == "orchestrator_status" and fields.get("run_id") == "run-4":
                return {"ok": True, "run": finished_run4}
            return fake_daemon(op, timeout=timeout, **fields)

        monkeypatch.setattr(backend, "_daemon_request", sync_gap_daemon)
        st, _, synced_html = _http_req(port, token, f"/?chat={chat2}&run=run-4&_r=3")
        assert st == 200
        assert "Synced inline output!" in synced_html
        assert 'http-equiv="refresh"' not in synced_html

        # 9. Multiple legacy pre-chat runs collapse into one "Previous runs" item when grouped chats exist.
        mem = Memory(state)
        mem.store("orchestrator:run:leg-1", {
            "run_id": "leg-1", "task": "Old hello 1", "ts": "2026-11-30T01:00:00Z",
            "summary": {"ok": True, "done": ["x"], "integrated": [], "subtasks": []},
        })
        mem.store("orchestrator:run:leg-2", {
            "run_id": "leg-2", "task": "Old hello 2", "ts": "2026-11-30T02:00:00Z",
            "summary": {"ok": True, "done": ["y"], "integrated": [], "subtasks": []},
        })
        st, _, collapsed_html = _http_req(port, token, f"/?chat={chat1}")
        assert st == 200
        assert "Previous runs" in collapsed_html
        assert 'href="/?chat=__legacy__"' in collapsed_html
        assert "Old hello 1" not in collapsed_html
    finally:
        server.shutdown()
        server.server_close()


def test_daemon_chat_id_ram_history_isolated_from_disk_and_secret_leaks(tmp_path, monkeypatch):
    unique_policyd_pipe(monkeypatch)
    state = tmp_path / "state"
    PolicyEngine(state)
    ws = tmp_path / "ws"
    ws.mkdir()

    recorded_prompts = []

    class _ChatGW:
        configs = [ProviderConfig("loc", "ollama", "http://127.0.0.1:1/v1", "m")]

        def set_role_provider(self, role, name):
            pass

        def role_provider(self, role):
            return "loc"

        def ping(self, config):
            return True

        def complete(self, role, prompt, sensitivity, provider=None):
            recorded_prompts.append((role, sensitivity, prompt))
            if role == "PLANNER":
                return {
                    "text": json.dumps({
                        "subtasks": [{
                            "title": "Answer",
                            "goal": "Reply cleanly",
                            "context": "",
                            "provider": "loc",
                            "output": {"kind": "text", "path": None},
                            "checks": [],
                            "sensitivity": sensitivity,
                            "verify_model": False,
                        }]
                    }),
                    "provider": "loc",
                    "role": role,
                    "cost_estimate": 0.0,
                    "needs_approval": False,
                    "escalated": False,
                }
            idx = len([p for r, _, p in recorded_prompts if r == "EXECUTOR"])
            return {
                "text": f"SECRET_RAM_REPLY_{idx}" if sensitivity == "secret" else f"PUBLIC_RAM_REPLY_{idx}",
                "provider": "loc",
                "role": role,
                "cost_estimate": 0.0,
                "needs_approval": False,
                "escalated": False,
            }

    from core.daemon import _clean_chat_id
    engine = PolicyEngine(state)
    daemon = Daemon(state_dir=state, gateway=_ChatGW(), allowed_roots=[ws])
    monkeypatch.setattr(daemon, "_policyd_reachable", lambda: True)
    monkeypatch.setattr(daemon, "_policyd_killed", lambda: False)
    tok = engine.issue_token([str(ws)], ["read_file", "list_dir"], network=False).to_dict()
    base_req = {
        "auth": daemon.auth_token,
        "op": "orchestrator_run",
        "workspace": str(ws),
        "token": tok,
        "architect": "loc",
        "workers": ["loc"],
    }

    # Malformed chat_id rejected.
    bad = daemon.handle_request({
        **base_req, "task": "hello", "chat_id": "bad/id",
    })
    assert bad["ok"] is False

    # Turn 1 (public) in thread c1.
    r1 = daemon.handle_request({
        **base_req, "task": "My name is Asha", "sensitivity": "public",
        "chat_id": _clean_chat_id("c1"),
    })
    assert r1["ok"] is True

    # Turn 2 (public) in c1 receives Turn 1's RAM output in prompt context.
    r2 = daemon.handle_request({
        **base_req, "task": "What is my name?", "sensitivity": "public",
        "chat_id": "c1",
    })
    assert r2["ok"] is True
    exec_prompts_2 = [p for r, s, p in recorded_prompts if r == "EXECUTOR"][1]
    assert "My name is Asha" in exec_prompts_2
    assert "PUBLIC_RAM_REPLY_1" in exec_prompts_2

    # Memory persisted on disk carries chat_id metadata ONLY — never assistant RAM output text (R-026).
    mem = Memory(state)
    stored_2 = mem.get(f"orchestrator:run:{r2['run']['run_id']}")
    assert stored_2["chat_id"] == "c1"
    assert stored_2["task"] == "What is my name?"
    assert "PUBLIC_RAM_REPLY_1" not in json.dumps(stored_2)

    # Sensitivity hygiene: a secret turn in thread c2 must NOT leak into a later public turn in c2.
    r_sec = daemon.handle_request({
        **base_req, "task": "Secret code 999", "sensitivity": "secret",
        "chat_id": "c2",
    })
    assert r_sec["ok"] is True
    r_pub = daemon.handle_request({
        **base_req, "task": "Public hello", "sensitivity": "public",
        "chat_id": "c2",
    })
    assert r_pub["ok"] is True
    last_exec_prompt = [p for r, s, p in recorded_prompts if r == "EXECUTOR"][-1]
    assert "SECRET_RAM_REPLY" not in last_exec_prompt


def test_orchestrator_verifier_uses_zero_cost_architect_when_local_verifier_down_and_never_formats_none(tmp_path):
    """Reproduces 351b6bb63b58: dead local VERIFIER + cloud-backed CLI architect.

    1) When local VERIFIER fails and fallback reaches the user-selected
       zero-cost architect, VERIFIER retries with provider=self.architect
       instead of failing with 'verifier review unavailable: None'.
    2) When VERIFIER still requires approval (paid or non-architect cloud
       provider), the evidence names the provider & cost — never 'None'.
    """
    calls = []

    def transport(config, payload, headers):
        raise OSError("localhost ollama down")

    class _FakeCLIGateway(Gateway):
        def _call_provider(self, config, prompt):
            calls.append((config.name, prompt[:40]))
            if config.name == "ollama-local":
                raise RuntimeError("connection refused")
            if "Review this worker output" in prompt:
                return json.dumps({"verdict": "pass", "reason": "verified"})
            if "Decompose this task" in prompt:
                return json.dumps({
                    "subtasks": [{
                        "title": "Identify the running model",
                        "goal": "Report model",
                        "context": "",
                        "provider": "opencode",
                        "output": {"kind": "text", "path": None},
                        "checks": [],
                        "sensitivity": "public",
                        "verify_model": True,
                    }]
                })
            return "I run on opencode/mimo-v2.6-flash-free."

    gw = _FakeCLIGateway(
        configs=[
            ProviderConfig("ollama-local", "ollama", "http://127.0.0.1:1/v1", "llama3.1", egress="local-only"),
            ProviderConfig("opencode", "cli", "", "mimo-v2.6-flash-free", egress="cloud-backed",
                           cli_binary="opencode", cost_per_call=0.0),
        ],
        transport=transport,
    )
    orch = Orchestrator(
        gw, runtime=None, memory=Memory(tmp_path), workspace=tmp_path,
        architect="opencode", workers=["ollama-local", "opencode"],
        config={"architect": "opencode", "workers": ["ollama-local", "opencode"]},
    )
    summary = orch.run("Which model you use?", sensitivity="public", mode="ask")
    assert summary["ok"] is True
    assert summary["done"] == ["Identify the running model"]
    assert "opencode/mimo-v2.6-flash-free" in orch.last_outputs[0]["text"]

    # Paid non-architect VERIFIER requiring approval must still fail closed (R-021), never formatting None.
    paid_gw = Gateway(
        configs=[
            ProviderConfig("loc", "ollama", "http://127.0.0.1:1/v1", "m", egress="local-only"),
            ProviderConfig("paid-cloud", "openai-compatible", "https://api.example/v1", "gpt-4o",
                           egress="cloud-backed", cost_per_call=0.25),
        ],
        transport=lambda *a: (_ for _ in ()).throw(OSError("loc down")),
    )
    paid_orch = Orchestrator(
        paid_gw, runtime=None, memory=Memory(tmp_path / "paid"), workspace=tmp_path,
        architect="loc", workers=["loc"],
        config={"architect": "loc", "workers": ["loc"]},
    )
    verdict = paid_orch.verify(
        {"title": "step", "goal": "g", "output": {"kind": "text", "path": None},
         "checks": [], "sensitivity": "public", "verify_model": True},
        "some text", "public",
    )
    assert verdict["passed"] is False
    assert "None" not in verdict["evidence"]
    assert "paid-cloud" in verdict["evidence"]


def test_cli_and_gateway_limit_reached_reports_tool_and_model_and_renders_in_chat(tmp_path, monkeypatch):
    import subprocess
    from core.cli_providers import CliProviderLimitError, run_cli_provider
    from ui.web import WebUIBackend, start_server_in_thread

    cfg = ProviderConfig(
        "opencode", "cli", "", "mimo-v2.6-flash-free",
        egress="cloud-backed", cli_binary="opencode",
        cli_argv_template=["run"], cli_prompt_via="stdin",
    )
    monkeypatch.setattr("core.cli_providers._resolve_binary", lambda *a, **k: "opencode")

    # 1a. Non-zero CLI exit with stdout/stderr rate limit (including secret redaction).
    fake_tok = "sk-" + "secret1234567890"
    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **kw: subprocess.CompletedProcess(
            a[0], 1,
            stdout=b"Error: Rate limit reached for model opencode/mimo-v2.6-flash-free (" + fake_tok.encode("ascii") + b")",
            stderr=b"",
        ),
    )
    with pytest.raises(CliProviderLimitError) as exc_info:
        run_cli_provider(cfg, "hello")
    msg = str(exc_info.value)
    assert "Limit reached for tool 'opencode' and model 'mimo-v2.6-flash-free'" in msg
    assert fake_tok not in msg

    # 1b. Exit 0 where CLI outputs a usage-limit banner on stdout.
    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **kw: subprocess.CompletedProcess(
            a[0], 0,
            stdout=b"Error: Usage limit reached on mimo-v2.6-flash-free (429 Too Many Requests)",
            stderr=b"",
        ),
    )
    with pytest.raises(CliProviderLimitError) as exc0:
        run_cli_provider(cfg, "hello")
    assert "Limit reached for tool 'opencode' and model 'mimo-v2.6-flash-free'" in str(exc0.value)

    # 2. Gateway + Orchestrator surface the tool + model limit ahead of dead local providers,
    #    including across cooldown on the next request.
    gw = Gateway(
        configs=[
            ProviderConfig("ollama-local", "ollama", "http://127.0.0.1:1/v1", "llama3.1", egress="local-only"),
            cfg,
        ],
        transport=lambda *a: (_ for _ in ()).throw(OSError("connection refused")),
    )
    orch = Orchestrator(
        gw, runtime=None, memory=Memory(tmp_path), workspace=tmp_path,
        architect="opencode", workers=["ollama-local", "opencode"],
        config={"architect": "opencode", "workers": ["ollama-local", "opencode"]},
    )
    summary = orch.run("hello", sensitivity="public", mode="ask")
    assert summary["ok"] is False
    assert "Limit reached for tool 'opencode' and model 'mimo-v2.6-flash-free'" in (summary["error"] or "")
    # Subsequent call during cooldown still preserves the tool & model limit cause.
    follow = gw.complete("EXECUTOR", "hello again", "public", provider="opencode")
    assert "Limit reached for tool 'opencode' and model 'mimo-v2.6-flash-free'" in (follow.get("error") or "")

    # 3. Web UI home chat renders the subtask error/limit reason right inside the step row.
    unique_policyd_pipe(monkeypatch)
    state = tmp_path / "ui_state"
    PolicyEngine(state)
    cfg_path = tmp_path / "gateway.json"
    write_provider_entry({"name": "loc", "kind": "ollama", "model": "m",
                          "base_url": "http://127.0.0.1:11434/v1"}, cfg_path)
    monkeypatch.setenv("OPENCOBOT_GATEWAY_CONFIG", str(cfg_path))
    monkeypatch.setenv("OPENCOBOT_GATEWAY_AUTH", "")
    Memory(state).store(f"orchestrator:run:{summary['run_id']}", {
        "run_id": summary["run_id"],
        "chat_id": "chat-lim",
        "task": "hello",
        "ts": "2026-12-01T13:05:00Z",
        "mode": "ask",
        "sensitivity": "public",
        "summary": summary,
    })
    server = start_server_in_thread(state, port=0)
    try:
        st, _, html_body = _http_req(
            server.server_address[1], _load_auth_token(state), "/?chat=chat-lim",
        )
        assert st == 200
        assert "Limit reached for tool &#x27;opencode&#x27; and model &#x27;mimo-v2.6-flash-free&#x27;" in html_body
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows cmd.exe grandchild pipe deadlock test")
def test_cli_provider_windows_timeout_kills_grandchild_without_pipe_deadlock(tmp_path):
    """Windows .bat/.cmd CLI spawning a grandchild that holds stdout open must time out promptly."""
    from core.cli_providers import CliProviderError, run_cli_provider

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    bat = bin_dir / "opencode.bat"
    pid_file = tmp_path / "child_pid.txt"
    py = sys.executable
    # Bat spawns python grandchild sleeping 30s (inheriting stdout/stderr pipes)
    bat.write_text(
        "@echo off\n"
        f'"{py}" -c "import os, time; open(r\'{pid_file}\', \'w\').write(str(os.getpid())); time.sleep(30)"\n',
        encoding="utf-8",
    )
    cfg = ProviderConfig(
        "opencode", "cli", "", "m",
        egress="local-only",
        cli_binary="opencode",
        cli_argv_template=["run"],
        cli_prompt_via="stdin",
        cli_binary_dirs=(str(bin_dir),),
    )
    t0 = time.monotonic()
    with pytest.raises(CliProviderError, match="timed out after 1s"):
        run_cli_provider(cfg, "hi", timeout=1)
    elapsed = time.monotonic() - t0
    assert elapsed < 8.0
    if pid_file.exists():
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        with pytest.raises(OSError):
            os.kill(child_pid, 0)


def test_orchestrator_surfaces_unknown_check_reason_skips_futile_retry_and_guides_planner(tmp_path):
    """Reproduces 25d2c00b667d: unknown check tool ('glob') must show 'unknown tool',
    avoid triggering a hopeless retry dispatch, and planner receives valid tool names."""
    seen_prompts = []
    exec_calls = []

    class _GW:
        configs = [ProviderConfig("loc", "ollama", "http://127.0.0.1:1/v1", "m")]

        def set_role_provider(self, role, name):
            pass

        def role_provider(self, role):
            return "loc"

        def complete(self, role, prompt, sensitivity, provider=None):
            seen_prompts.append((role, prompt))
            if role == "PLANNER":
                return {
                    "text": json.dumps({
                        "subtasks": [{
                            "title": "Explore repo",
                            "goal": "List files",
                            "context": "",
                            "provider": "loc",
                            "output": {"kind": "text", "path": None},
                            "checks": [{"tool": "glob", "args": {"pattern": "**/*"}}],
                            "sensitivity": "public",
                            "verify_model": False,
                        }]
                    }),
                    "provider": "loc", "role": role,
                    "cost_estimate": 0.0, "needs_approval": False, "escalated": False,
                }
            exec_calls.append(prompt)
            return {
                "text": "worker output",
                "provider": "loc", "role": role,
                "cost_estimate": 0.0, "needs_approval": False, "escalated": False,
            }

    def fake_unknown_tool_runtime(tok, name, args):
        return {
            "ok": False,
            "verified": False,
            "decision": {"allowed": False, "reason": "unknown tool", "needs_approval": False},
            "result": {},
            "evidence": "",
        }

    orch = Orchestrator(
        _GW(), runtime=fake_unknown_tool_runtime, memory=Memory(tmp_path), workspace=tmp_path,
        architect="loc", workers=["loc"],
        config={"architect": "loc", "workers": ["loc"]},
    )
    summary = orch.run("check how it is?", sensitivity="public", mode="ask")
    assert summary["ok"] is False
    # Planner prompt must tell the model valid OpenCobot tool names instead of glob/read/grep/bash.
    planner_prompt = next(p for r, p in seen_prompts if r == "PLANNER")
    assert "read_file" in planner_prompt and "list_dir" in planner_prompt
    assert "Never use 'glob', 'read', 'grep', or 'bash'" in planner_prompt
    # Verification evidence must carry decision.reason ('unknown tool'), not blank after colon.
    sub_rec = summary["subtasks"][0]
    assert "unknown tool" in sub_rec["verdict"]["evidence"]
    assert "unknown tool" in (summary["error"] or "")
    # Non-retryable check config error must NOT re-dispatch the worker a second time.
    assert len(exec_calls) == 1
    assert "retry_dispatch" not in sub_rec


def test_orchestrator_bounds_text_subtask_execution_without_restricting_file_tasks(tmp_path):
    """Non-file, check-free text subtasks must carry a bounded read-budget constraint
    (preventing autonomous CLI agents from crawling the full repo past 90s), while
    file-output or check-bearing subtasks stay unrestricted."""
    seen_prompts = []

    class _GW:
        configs = [ProviderConfig("loc", "ollama", "http://127.0.0.1:1/v1", "m")]

        def set_role_provider(self, role, name):
            pass

        def role_provider(self, role):
            return "loc"

        def complete(self, role, prompt, sensitivity, provider=None):
            seen_prompts.append((role, prompt))
            if role == "PLANNER":
                return {
                    "text": json.dumps({
                        "subtasks": [{
                            "title": "Assess project",
                            "goal": "Summarize architecture",
                            "context": "",
                            "provider": "loc",
                            "output": {"kind": "text", "path": None},
                            "checks": [],
                            "sensitivity": "public",
                            "verify_model": False,
                        }]
                    }),
                    "provider": "loc", "role": role,
                    "cost_estimate": 0.0, "needs_approval": False, "escalated": False,
                }
            return {
                "text": "Concise project assessment",
                "provider": "loc", "role": role,
                "cost_estimate": 0.0, "needs_approval": False, "escalated": False,
            }

    orch = Orchestrator(
        _GW(),
        runtime=lambda tok, name, args: {"ok": True, "decision": {"allowed": True}, "result": {}, "evidence": "ok"},
        memory=Memory(tmp_path),
        workspace=tmp_path,
        architect="loc",
        workers=["loc"],
        config={"architect": "loc", "workers": ["loc"]},
    )
    summary = orch.run("I am building & testing this tool check how it is?", sensitivity="public", mode="ask")
    assert summary["ok"] is True
    planner_prompt = next(p for r, p in seen_prompts if r == "PLANNER")
    text_exec_prompt = next(p for r, p in seen_prompts if r == "EXECUTOR")
    assert "scoped to at most 2-3 key files" in planner_prompt
    assert "Execution constraint:" in text_exec_prompt
    assert "at most 2-3 quick targeted reads" in text_exec_prompt

    seen_prompts.clear()
    res_file = orch.dispatch({
        "task": "Write module",
        "title": "Create report",
        "goal": "Write report.md",
        "context": "",
        "provider": "loc",
        "output": {"kind": "file", "path": "report.md"},
        "checks": [],
    }, sensitivity="public")
    assert res_file["status"] == "done"
    file_exec_prompt = next(p for r, p in seen_prompts if r == "EXECUTOR")
    assert "Execution constraint:" not in file_exec_prompt

    seen_prompts.clear()
    res_checked = orch.dispatch({
        "task": "Verify README",
        "title": "Inspect README",
        "goal": "Inspect README.md",
        "context": "",
        "provider": "loc",
        "output": {"kind": "text", "path": None},
        "checks": [{"tool": "read_file", "args": {"path": "README.md"}}],
    }, sensitivity="public")
    assert res_checked["status"] == "done"
    checked_exec_prompt = next(p for r, p in seen_prompts if r == "EXECUTOR")
    assert "Execution constraint:" not in checked_exec_prompt

