"""Tests for the ADR-017 policy layer: Settings changes, disabled tools,
workspaces (stored operator grant) and UI settings (policy/*.py).

Regression-test-first: these tests were written before the engine /
policyd / client methods they exercise existed.
"""

import json
import os
import stat
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from policy import (  # noqa: E402
    AuditLog,
    PolicyAuthError,
    PolicyClient,
    PolicyEngine,
    PolicyError,
    PolicyUnavailable,
)
from policy.engine import argument_hash  # noqa: E402
from policy.policyd import serve  # noqa: E402
from tests._procutil import unique_policyd_pipe  # noqa: E402


@pytest.fixture()
def state_dir(tmp_path):
    return tmp_path / "state"


@pytest.fixture()
def scope(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    return work


@pytest.fixture()
def engine(state_dir):
    return PolicyEngine(state_dir)


@pytest.fixture()
def token(engine, scope):
    return engine.issue_token(
        [str(scope)], ["read_file", "write_file", "delete_file", "run_shell"]
    )


@pytest.fixture()
def policyd_server(tmp_path, monkeypatch):
    """Start a real policyd in a thread; yield (state_dir, client)."""
    unique_policyd_pipe(monkeypatch)
    state = tmp_path / "daemon-state"
    state.mkdir()
    stop = threading.Event()
    thread = threading.Thread(target=serve, args=(state, stop), daemon=True)
    thread.start()
    deadline = time.time() + 10
    client = None
    while time.time() < deadline:
        try:
            client = PolicyClient(state)
            client.status()
            break
        except (PolicyUnavailable, PolicyAuthError, OSError):
            time.sleep(0.05)
    assert client is not None, "policyd did not start"
    yield state, client
    stop.set()
    thread.join(timeout=5)


def _audit_entries(engine):
    return AuditLog(engine.state_dir / "audit.jsonl").read_all()


# -- (a) record_settings_change ------------------------------------------

def test_record_settings_change_appends_entry(engine):
    entry = engine.record_settings_change(
        "ui_setting_changed", {"key": "default_mode", "value": "ask"}
    )
    assert entry["type"] == "settings_changed"
    assert entry["action"] == "ui_setting_changed"
    assert entry["key"] == "default_mode"
    assert entry["value"] == "ask"
    entries = _audit_entries(engine)
    assert entries[-1]["type"] == "settings_changed"
    assert entries[-1]["action"] == "ui_setting_changed"


def test_record_settings_change_rejects_bad_action(engine):
    with pytest.raises(ValueError):
        engine.record_settings_change("")
    with pytest.raises(ValueError):
        engine.record_settings_change("   ")
    with pytest.raises(ValueError):
        engine.record_settings_change(None)
    with pytest.raises(ValueError):
        engine.record_settings_change("ok", details="not-a-dict")
    assert _audit_entries(engine) == []


# -- (b) deny_request -----------------------------------------------------

def test_deny_request_appends_policy_decision_denial(engine, token):
    args = {"path": "/tmp/x.txt"}
    arg_hash = argument_hash(args)
    entry = engine.deny_request(token.token_id, "delete_file", 3, arg_hash)
    assert entry["type"] == "policy_decision"
    assert entry["tool"] == "delete_file"
    assert entry["level"] == 3
    assert entry["arg_hash"] == arg_hash
    assert entry["allowed"] is False
    assert entry["needs_approval"] is True
    assert entry["token_id"] == token.token_id
    assert entry["tainted"] is False
    assert entry["network_call"] is False
    assert entry["token_network"] is False
    assert entry["reason"] == "denied by operator"
    # Exact shape check() appends: same key set (besides audit seq/ts/hash).
    check_keys = {
        "type", "tool", "level", "arg_hash", "allowed", "needs_approval",
        "token_id", "tainted", "network_call", "token_network", "reason",
    }
    assert check_keys <= set(entry)
    assert _audit_entries(engine)[-1]["arg_hash"] == arg_hash


def test_deny_request_rejects_bad_hash(engine, token):
    for bad in ("", "not-a-hash", "A" * 64, "a" * 63, "a" * 65, "g" * 64, None):
        with pytest.raises(ValueError):
            engine.deny_request(token.token_id, "delete_file", 3, bad)
    assert _audit_entries(engine) == []


# -- (c) record_approval_needed -------------------------------------------

def test_record_approval_needed_appends_every_reason(engine, token):
    args = {"path": "/tmp/x.txt"}
    entry = engine.record_approval_needed(
        token.token_id, "write_file", 1, args
    )
    assert entry["type"] == "policy_decision"
    assert entry["tool"] == "write_file"
    assert entry["level"] == 1
    assert entry["arg_hash"] == argument_hash(args)
    assert entry["allowed"] is False
    assert entry["needs_approval"] is True
    assert entry["reason"] == "mode 'every' requires approval for every change"
    assert entry["token_id"] == token.token_id
    assert entry["tainted"] is False
    assert entry["network_call"] is False
    assert entry["token_network"] is False


def test_record_approval_needed_none_args_hashes_empty(engine, token):
    entry = engine.record_approval_needed(token.token_id, "read_file", 0, None)
    assert entry["arg_hash"] == argument_hash(None) == argument_hash({})


# -- (d) disabled tools ----------------------------------------------------

def test_disabled_tool_denied_at_every_level_including_zero(engine, token, scope):
    assert engine.check(token, "read_file", 0, {"path": str(scope / "a.txt")}).allowed is True
    assert engine.set_tool_disabled("read_file", True) == {
        "tool": "read_file", "disabled": True,
    }
    assert engine.is_tool_disabled("read_file") is True
    assert engine.list_disabled_tools() == ["read_file"]
    for level in (0, 1, 2, 3):
        d = engine.check(token, "read_file", level, {"path": str(scope / "a.txt")})
        assert d.allowed is False
        assert d.reason == "tool disabled in Settings"
    # The denial is audited exactly once per check (no double-append).
    entries = _audit_entries(engine)
    denied = [e for e in entries if e.get("reason") == "tool disabled in Settings"]
    assert len(denied) == 4
    assert all(e["type"] == "policy_decision" for e in denied)
    # Re-enabling restores access.
    assert engine.set_tool_disabled("read_file", False) == {
        "tool": "read_file", "disabled": False,
    }
    assert engine.is_tool_disabled("read_file") is False
    assert engine.list_disabled_tools() == []
    assert engine.check(token, "read_file", 0, {"path": str(scope / "a.txt")}).allowed is True


def test_disabled_tool_beats_readonly_but_not_kill_switch(engine, token, scope):
    engine.set_tool_disabled("read_file", True)
    engine.set_readonly(True)
    d = engine.check(token, "read_file", 1, {"path": str(scope / "a.txt")})
    assert d.allowed is False and d.reason == "tool disabled in Settings"
    engine.set_readonly(False)
    engine.set_kill(True)
    d = engine.check(token, "read_file", 0, {"path": str(scope / "a.txt")})
    assert d.allowed is False and d.reason == "kill switch active"
    engine.set_kill(False)


def test_set_tool_disabled_rejects_bad_and_unknown_names(engine):
    for bad in ("", "   ", None, 123):
        with pytest.raises(ValueError):
            engine.set_tool_disabled(bad, True)
    with pytest.raises(ValueError):
        engine.set_tool_disabled("no_such_tool_xyz", True)
    assert engine.list_disabled_tools() == []


def test_disabled_tools_file_is_0600_and_sorted(engine):
    engine.set_tool_disabled("write_file", True)
    engine.set_tool_disabled("read_file", True)
    path = engine.state_dir / "disabled_tools.json"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert engine.list_disabled_tools() == ["read_file", "write_file"]
    # Corrupt file never raises: disabled checks fail closed to False.
    path.write_text("{not json", encoding="utf-8")
    assert engine.is_tool_disabled("read_file") is False
    assert engine.list_disabled_tools() == []


# -- (e) workspaces ---------------------------------------------------------

def test_workspace_set_list_remove_round_trip(engine, tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    assert engine.list_workspaces() == []
    entry = engine.set_workspace(str(root), "read-only")
    assert entry == {"path": str(root.resolve()), "access": "read-only"}
    assert engine.list_workspaces() == [entry]
    # Upsert by resolved path: same root, new access.
    entry2 = engine.set_workspace(str(root), "read-write")
    assert entry2 == {"path": str(root.resolve()), "access": "read-write"}
    assert engine.list_workspaces() == [entry2]
    assert engine.remove_workspace(str(root)) is True
    assert engine.list_workspaces() == []
    assert engine.remove_workspace(str(root)) is False


def test_workspace_rejects_bad_access_and_nonexistent_path(engine, tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    for bad_access in ("read", "write", "", None, "READ-ONLY"):
        with pytest.raises(ValueError):
            engine.set_workspace(str(root), bad_access)
    with pytest.raises(ValueError):
        engine.set_workspace(str(tmp_path / "does-not-exist"), "read-only")
    with pytest.raises(ValueError):
        engine.set_workspace(str(root / "file.txt"), "read-only")
    assert engine.list_workspaces() == []


def test_workspace_file_is_0600_and_corrupt_reads_empty(engine, tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    engine.set_workspace(str(root), "read-only")
    path = engine.state_dir / "workspaces.json"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    path.write_text("garbage[", encoding="utf-8")
    assert engine.list_workspaces() == []
    assert engine.is_readonly_root(str(root)) is False


def test_readonly_workspace_denies_level1_plus_but_allows_level0(
    engine, token, scope
):
    ro = scope / "ro"
    ro.mkdir()
    engine.set_workspace(str(ro), "read-only")
    args = {"path": str(ro / "a.txt")}
    assert engine.check(token, "read_file", 0, args).allowed is True
    for level in (1, 2, 3):
        d = engine.check(token, "write_file", level, args)
        assert d.allowed is False
        assert d.reason == "workspace is read-only"
    # A path outside the read-only root is unaffected.
    assert engine.check(
        token, "write_file", 1, {"path": str(scope / "b.txt")}
    ).allowed is True


def test_readonly_workspace_longest_prefix_wins(engine, token, scope):
    ro = scope / "ro"
    rw = ro / "sub"
    rw.mkdir(parents=True)
    engine.set_workspace(str(ro), "read-only")
    engine.set_workspace(str(rw), "read-write")
    assert engine.is_readonly_root(str(ro / "a.txt")) is True
    assert engine.is_readonly_root(str(rw / "a.txt")) is False
    assert engine.is_readonly_root(str(scope / "a.txt")) is False
    assert engine.check(
        token, "write_file", 1, {"path": str(rw / "a.txt")}
    ).allowed is True
    assert engine.check(
        token, "write_file", 1, {"path": str(ro / "a.txt")}
    ).allowed is False
    # The reverse nesting: read-only nested under read-write wins inside.
    engine.set_workspace(str(rw), "read-only")
    assert engine.is_readonly_root(str(rw / "a.txt")) is True


def test_workspace_audit_events(engine, tmp_path):
    root = tmp_path / "ws"
    root.mkdir()
    engine.set_workspace(str(root), "read-only")
    engine.set_workspace(str(root), "read-write")
    engine.remove_workspace(str(root))
    engine.remove_workspace(str(root))  # no-op: no audit event
    actions = [
        e["action"] for e in _audit_entries(engine)
        if e["type"] == "settings_changed"
    ]
    assert actions == [
        "workspace_added", "workspace_access_changed", "workspace_removed",
    ]


# -- (f) UI settings --------------------------------------------------------

def test_ui_settings_defaults(engine):
    assert engine.get_ui_settings() == {
        "default_mode": "ask", "ask_before_online": True,
    }


def test_ui_settings_set_get_round_trip(engine):
    settings = engine.set_ui_setting("default_mode", "every")
    assert settings == {"default_mode": "every", "ask_before_online": True}
    assert engine.get_ui_settings() == settings
    settings = engine.set_ui_setting("ask_before_online", False)
    assert settings == {"default_mode": "every", "ask_before_online": False}
    path = engine.state_dir / "ui_settings.json"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    entries = [e for e in _audit_entries(engine) if e["type"] == "settings_changed"]
    assert [e["action"] for e in entries] == [
        "ui_setting_changed", "ui_setting_changed",
    ]
    assert entries[0]["key"] == "default_mode"
    assert entries[0]["value"] == "every"


def test_ui_settings_rejects_invalid_key_and_value(engine):
    for key, value in (
        ("theme", "dark"),
        ("default_mode", "turbo"),
        ("default_mode", "ASK"),
        ("ask_before_online", "yes"),
        ("ask_before_online", 1),
        ("ask_before_online", None),
    ):
        with pytest.raises(ValueError):
            engine.set_ui_setting(key, value)
    assert engine.get_ui_settings() == {
        "default_mode": "ask", "ask_before_online": True,
    }
    # Corrupt file falls back to defaults, never raises.
    path = engine.state_dir / "ui_settings.json"
    path.write_text("{broken", encoding="utf-8")
    assert engine.get_ui_settings() == {
        "default_mode": "ask", "ask_before_online": True,
    }


# -- (g) policyd / client round-trip ----------------------------------------

def test_policyd_new_ops_round_trip(policyd_server, tmp_path):
    state, client = policyd_server
    scope = tmp_path / "work"
    scope.mkdir()
    tok = client.issue_token([str(scope)], ["read_file", "write_file"])

    # record_settings_change
    entry = client.record_settings_change(
        "ui_setting_changed", {"key": "default_mode", "value": "ask"}
    )
    assert entry["type"] == "settings_changed"
    assert entry["action"] == "ui_setting_changed"

    # deny_request + has_approval over the wire
    args = {"path": str(scope / "a.txt")}
    arg_hash = argument_hash(args)
    denied = client.deny_request(tok.token_id, "write_file", 1, arg_hash)
    assert denied["allowed"] is False
    assert denied["needs_approval"] is True
    assert denied["arg_hash"] == arg_hash
    assert client.has_approval(tok.token_id, "write_file", 1, args) is False
    client.approve_with_hash(tok.token_id, "write_file", 1, arg_hash)
    assert client.has_approval(tok.token_id, "write_file", 1, args) is True

    # record_approval_needed
    needed = client.record_approval_needed(tok.token_id, "write_file", 1, args)
    assert needed["reason"] == "mode 'every' requires approval for every change"
    assert needed["allowed"] is False and needed["needs_approval"] is True

    # disabled tools over the wire
    assert client.list_disabled_tools() == []
    assert client.set_tool_disabled("read_file", True) == {
        "tool": "read_file", "disabled": True,
    }
    assert client.list_disabled_tools() == ["read_file"]
    assert client.check(tok, "read_file", 0, args).allowed is False
    assert client.set_tool_disabled("read_file", False)["disabled"] is False
    assert client.check(tok, "read_file", 0, args).allowed is True

    # workspaces over the wire
    ws = scope / "ws"
    ws.mkdir()
    assert client.list_workspaces() == []
    assert client.set_workspace(str(ws), "read-only") == {
        "path": str(ws.resolve()), "access": "read-only",
    }
    assert client.list_workspaces() == [
        {"path": str(ws.resolve()), "access": "read-only"}
    ]
    assert client.check(
        tok, "write_file", 1, {"path": str(ws / "a.txt")}
    ).allowed is False
    assert client.remove_workspace(str(ws)) is True
    assert client.list_workspaces() == []

    # UI settings over the wire
    assert client.get_ui_settings() == {
        "default_mode": "ask", "ask_before_online": True,
    }
    assert client.set_ui_setting("default_mode", "every") == {
        "default_mode": "every", "ask_before_online": True,
    }
    assert client.get_ui_settings()["default_mode"] == "every"

    # Bad requests are rejected, not applied.
    with pytest.raises(PolicyError, match="bad request"):
        client._request("deny_request", token_id=tok.token_id,
                        tool_name="write_file", level=1, arg_hash="bad")
    with pytest.raises(PolicyError, match="bad request"):
        client._request("set_ui_setting", key="nope", value=1)
    with pytest.raises(PolicyError, match="bad request"):
        client._request("set_workspace", path=str(scope), access="write")


def test_policyd_new_ops_reject_wrong_auth(policyd_server):
    state, client = policyd_server
    bad = PolicyClient(state)
    bad._auth = "0" * 64
    with pytest.raises(PolicyAuthError):
        bad.list_disabled_tools()
    with pytest.raises(PolicyAuthError):
        bad.get_ui_settings()


# -- (h) audit chain ---------------------------------------------------------

def test_audit_chain_valid_after_all_settings_ops(engine, token, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    engine.record_settings_change("test_action", {"key": "x"})
    engine.deny_request(token.token_id, "write_file", 1, argument_hash({}))
    engine.record_approval_needed(token.token_id, "write_file", 1, {})
    engine.set_tool_disabled("read_file", True)
    engine.set_tool_disabled("read_file", False)
    engine.set_workspace(str(ws), "read-only")
    engine.set_workspace(str(ws), "read-write")
    engine.remove_workspace(str(ws))
    engine.set_ui_setting("default_mode", "look")
    engine.set_ui_setting("ask_before_online", False)
    engine.check(token, "read_file", 0, {"path": str(tmp_path / "a.txt")})
    valid, errors = engine.audit.verify()
    assert valid is True, errors
    entries = _audit_entries(engine)
    assert len(entries) == 11
    assert {e["type"] for e in entries} == {"settings_changed", "policy_decision"}
