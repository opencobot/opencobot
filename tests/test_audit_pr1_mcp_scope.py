"""Regression tests for audit PR1 (R-031): caller-controlled token scope.

The MCP server used to mint its per-call token with
``cli/_compat.py:token_scope_folders(arguments)``, which adds every
existing path found in ANY argument value — including ``content`` —
to the token scope. A model (or injected content) could therefore
widen its own scope to any existing path it named:

* ``write_file {"path": "<outside>/pwned.txt", "content": "<outside>"}``
  wrote outside the workdir;
* ``write_file`` to ``<state-dir>/audit.jsonl`` overwrote the audit log
  (the content named the state dir, so the whole state dir entered scope).

The fix: token scope comes only from an explicit operator grant
(``--allowed-root`` / ``OPENCOBOT_ALLOWED_ROOTS``, default: the working
directory), never from call arguments; and the policy engine enforces
a protected-path deny list (state dir, ~/.ssh, ~/.gnupg, shell rc
files, startup locations, browser profiles) after symlink/junction
resolution, regardless of token scope.
"""

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(REPO_ROOT))


def _load_mcp_server():
    spec = importlib.util.spec_from_file_location(
        "audit_pr1_mcp_server", REPO_ROOT / "mcp-server" / "server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _mcp_call(server, name, arguments):
    resp = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": name, "arguments": arguments}})
    assert "result" in resp, resp
    payload = json.loads(resp["result"]["content"][0]["text"])
    return resp["result"]["isError"], payload


@pytest.fixture()
def dirs(tmp_path, monkeypatch):
    """workdir (the operator grant) + outside dir + state dir."""
    workdir = tmp_path / "work"
    workdir.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("ORIGINAL", encoding="utf-8")
    state = tmp_path / "state"
    state.mkdir()
    # Seed a VALID chained audit entry: AuditLog.append() parses every
    # line as JSON, so a raw sentinel line would corrupt the log and
    # break every policy check in the test.
    from policy.audit import AuditLog

    AuditLog(state / "audit.jsonl").append(
        {"type": "marker", "note": "SENTINEL-AUDIT"})
    # The MCP server's default grant is its process cwd: run it from
    # the workdir so the grant is the workdir and nothing else.
    monkeypatch.chdir(workdir)
    return {"workdir": workdir, "outside": outside, "state": state}


# ---------------------------------------------------------------------------
# MCP server: scope must never come from call arguments (R-031)
# ---------------------------------------------------------------------------

def test_mcp_write_outside_workdir_via_content_path_denied(dirs):
    """content naming an existing outside dir must NOT widen the scope."""
    mcp = _load_mcp_server()
    server = mcp.MCPServer(dirs["state"])
    target = dirs["outside"] / "pwned.txt"
    is_error, payload = _mcp_call(server, "write_file", {
        "path": str(target), "content": str(dirs["outside"])})
    assert is_error is True, payload
    assert payload["ok"] is False
    assert not target.exists()


def test_mcp_write_to_audit_log_denied(dirs):
    """write_file to <state-dir>/audit.jsonl must be denied; log intact."""
    mcp = _load_mcp_server()
    server = mcp.MCPServer(dirs["state"])
    target = dirs["state"] / "audit.jsonl"
    is_error, payload = _mcp_call(server, "write_file", {
        "path": str(target), "content": str(dirs["state"])})
    assert is_error is True, payload
    assert payload["ok"] is False
    assert "SENTINEL-AUDIT" in target.read_text(encoding="utf-8")


def test_mcp_write_inside_allowed_root_allowed(dirs):
    """Sanity: a write inside the granted workdir still works."""
    mcp = _load_mcp_server()
    server = mcp.MCPServer(dirs["state"])
    target = dirs["workdir"] / "notes.txt"
    is_error, payload = _mcp_call(server, "write_file", {
        "path": str(target), "content": "hello"})
    assert is_error is False, payload
    assert payload["ok"] is True
    assert target.read_text(encoding="utf-8") == "hello"


def test_mcp_symlink_escape_denied(dirs):
    """A symlink inside the workdir pointing outside must not escape."""
    link = dirs["workdir"] / "link.txt"
    os.symlink(dirs["outside"] / "secret.txt", link)
    mcp = _load_mcp_server()
    server = mcp.MCPServer(dirs["state"])
    is_error, payload = _mcp_call(server, "write_file", {
        "path": str(link), "content": "PWNED"})
    assert is_error is True, payload
    assert payload["ok"] is False
    assert (dirs["outside"] / "secret.txt").read_text(
        encoding="utf-8") == "ORIGINAL"


def test_mcp_symlink_to_audit_log_denied(dirs):
    """A symlink inside the workdir pointing at the audit log is denied."""
    link = dirs["workdir"] / "audit-link.jsonl"
    os.symlink(dirs["state"] / "audit.jsonl", link)
    mcp = _load_mcp_server()
    server = mcp.MCPServer(dirs["state"])
    is_error, payload = _mcp_call(server, "write_file", {
        "path": str(link), "content": "PWNED"})
    assert is_error is True, payload
    assert "SENTINEL-AUDIT" in (dirs["state"] / "audit.jsonl").read_text(
        encoding="utf-8")


def test_mcp_explicit_allowed_root_permits_it(dirs):
    """An operator-granted extra root IS writable through the MCP server."""
    mcp = _load_mcp_server()
    server = mcp.MCPServer(dirs["state"],
                           allowed_roots=[dirs["workdir"], dirs["outside"]])
    target = dirs["outside"] / "granted.txt"
    is_error, payload = _mcp_call(server, "write_file", {
        "path": str(target), "content": "granted"})
    assert is_error is False, payload
    assert payload["ok"] is True
    assert target.read_text(encoding="utf-8") == "granted"


def test_mcp_read_outside_workdir_denied(dirs):
    """Reads outside the grant are denied too (scope is not write-only)."""
    mcp = _load_mcp_server()
    server = mcp.MCPServer(dirs["state"])
    is_error, payload = _mcp_call(server, "read_file", {
        "path": str(dirs["outside"] / "secret.txt")})
    assert is_error is True, payload
    assert payload["ok"] is False


# ---------------------------------------------------------------------------
# Policy engine: protected-path deny list, regardless of token scope (R-031)
# ---------------------------------------------------------------------------

@pytest.fixture()
def home(tmp_path, monkeypatch):
    """A fake $HOME with the protected locations populated."""
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "id_rsa").write_text("PRIVATE-KEY", encoding="utf-8")
    (home / ".bashrc").write_text("# rc\n", encoding="utf-8")
    chrome = home / ".config" / "google-chrome" / "Default"
    chrome.mkdir(parents=True)
    (chrome / "Preferences").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    return home


def _wide_token(engine, workdir, extra):
    return engine.issue_token(
        scope_folders=[str(workdir), *[str(p) for p in extra]],
        tools=["*"], duration_seconds=600)


def test_protected_state_dir_denied_even_with_wide_token(dirs):
    """A token scoped over the state dir still cannot write the audit log."""
    from policy.engine import PolicyEngine

    engine = PolicyEngine(dirs["state"])
    token = _wide_token(engine, dirs["workdir"], [dirs["state"]])
    decision = engine.check(token, "write_file", 2,
                            {"path": str(dirs["state"] / "audit.jsonl"),
                             "content": "PWNED"})
    assert decision.allowed is False
    assert "protected" in decision.reason.lower(), decision.reason


def test_protected_ssh_denied_even_with_wide_token(dirs, home):
    """~/.ssh stays off-limits even when the token covers $HOME."""
    from policy.engine import PolicyEngine

    engine = PolicyEngine(dirs["state"])
    token = _wide_token(engine, dirs["workdir"], [home])
    for tool, args in (
            ("write_file", {"path": str(home / ".ssh" / "id_rsa"),
                            "content": "PWNED"}),
            ("read_file", {"path": str(home / ".ssh" / "id_rsa")})):
        decision = engine.check(token, tool, 2 if tool == "write_file" else 0,
                                args)
        assert decision.allowed is False, (tool, decision)
        assert "protected" in decision.reason.lower(), decision.reason
    assert (home / ".ssh" / "id_rsa").read_text(
        encoding="utf-8") == "PRIVATE-KEY"


def test_protected_shell_rc_denied(dirs, home):
    from policy.engine import PolicyEngine

    engine = PolicyEngine(dirs["state"])
    token = _wide_token(engine, dirs["workdir"], [home])
    decision = engine.check(token, "write_file", 2,
                            {"path": str(home / ".bashrc"),
                             "content": "evil() { :; }"})
    assert decision.allowed is False
    assert "protected" in decision.reason.lower(), decision.reason


def test_protected_browser_profile_denied(dirs, home):
    from policy.engine import PolicyEngine

    engine = PolicyEngine(dirs["state"])
    token = _wide_token(engine, dirs["workdir"], [home])
    decision = engine.check(token, "write_file", 2, {
        "path": str(home / ".config" / "google-chrome" / "Default"
                    / "Preferences"),
        "content": "{}"})
    assert decision.allowed is False
    assert "protected" in decision.reason.lower(), decision.reason


def test_protected_symlink_escape_denied_at_policy(dirs, home):
    """A symlink in-scope pointing at ~/.ssh is denied after resolution."""
    from policy.engine import PolicyEngine

    link = dirs["workdir"] / "key-link"
    os.symlink(home / ".ssh" / "id_rsa", link)
    engine = PolicyEngine(dirs["state"])
    token = _wide_token(engine, dirs["workdir"], [home])
    decision = engine.check(token, "write_file", 2,
                            {"path": str(link), "content": "PWNED"})
    assert decision.allowed is False
    assert "protected" in decision.reason.lower(), decision.reason


def test_protected_path_allows_normal_write(dirs, home):
    """Sanity: the deny list does not block an ordinary in-scope write."""
    from policy.engine import PolicyEngine

    engine = PolicyEngine(dirs["state"])
    token = _wide_token(engine, dirs["workdir"], [home])
    decision = engine.check(token, "write_file", 2,
                            {"path": str(dirs["workdir"] / "ok.txt"),
                             "content": "fine"})
    assert decision.allowed is True, decision


def test_protected_gateway_config_denied(dirs, home):
    """The gateway config dir (~/.config/opencobot) is protected too."""
    from policy.engine import PolicyEngine

    cfg = home / ".config" / "opencobot" / "gateway.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text("{}", encoding="utf-8")
    engine = PolicyEngine(dirs["state"])
    token = _wide_token(engine, dirs["workdir"], [home])
    decision = engine.check(token, "write_file", 2,
                            {"path": str(cfg), "content": "{}"})
    assert decision.allowed is False
    assert "protected" in decision.reason.lower(), decision.reason


# ---------------------------------------------------------------------------
# CLI human path keeps its behaviour (documented difference, R-031)
# ---------------------------------------------------------------------------

def test_cli_token_scope_folders_keeps_human_behavior(dirs):
    """`tool run` is typed by the human: arg paths still widen its token.

    This is the documented difference from the MCP/daemon paths — the
    human at the terminal is the operator granting those paths, so
    ``token_scope_folders`` keeps its behaviour for the CLI only.
    """
    from cli._compat import token_scope_folders

    folders = token_scope_folders(
        {"path": str(dirs["outside"] / "secret.txt")},
        cwd=str(dirs["workdir"]))
    assert str(dirs["workdir"]) in folders
    assert str(dirs["outside"]) in folders


# ---------------------------------------------------------------------------
# Daemon: client tokens must fit the daemon's operator-granted roots
# ---------------------------------------------------------------------------

def test_daemon_rejects_token_scope_outside_allowed_roots(dirs):
    """A run_tool token scoped outside the daemon's roots is refused."""
    from core.daemon import Daemon

    daemon = Daemon(state_dir=dirs["state"],
                    allowed_roots=[dirs["workdir"]])
    reply = daemon.handle_request({
        "auth": daemon.auth_token, "op": "run_tool",
        "tool_name": "read_file",
        "args": {"path": str(dirs["outside"] / "secret.txt")},
        "token": {"token_id": "x" * 32,
                  "scope_folders": [str(dirs["outside"])],
                  "tools": ["*"], "network": False,
                  "expires_at": 9999999999.0, "issued_at": 0.0},
    })
    assert reply["ok"] is False
    reason = str(reply.get("decision", {}).get("reason", "")
                 or reply.get("error", ""))
    assert "allowed root" in reason.lower(), reply


def test_daemon_accepts_token_scope_inside_allowed_roots(dirs):
    """A token inside the daemon's roots passes the daemon-level check.

    It is still refused here for the usual reason (no live policyd in
    this test) — the point is the scope check itself does not fire.
    """
    from core.daemon import Daemon

    daemon = Daemon(state_dir=dirs["state"],
                    allowed_roots=[dirs["workdir"]])
    reply = daemon.handle_request({
        "auth": daemon.auth_token, "op": "run_tool",
        "tool_name": "read_file",
        "args": {"path": str(dirs["workdir"] / "notes.txt")},
        "token": {"token_id": "x" * 32,
                  "scope_folders": [str(dirs["workdir"])],
                  "tools": ["*"], "network": False,
                  "expires_at": 9999999999.0, "issued_at": 0.0},
    })
    assert "allowed root" not in str(reply).lower(), reply
