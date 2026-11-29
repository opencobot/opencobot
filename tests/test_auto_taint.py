"""Regression tests for automatic taint marking (R-020, audit PR4).

Before this PR, ``tainted`` was only ever set when a caller said so,
and the MCP server never set it — so the Level 3+ lockout (SECURITY.md
invariant 4, ``PolicyEngine.check()`` rule 8) was not reliably active.
These tests prove the fix:

* every MCP client session is tainted by default (a Level 3 call via
  the MCP path is denied even with a live approval, until a human
  clears taint);
* taint is marked automatically at the runtime boundary when a tool
  returns content from files, windows or CLI output;
* taint is cleared ONLY by a human action — no model-path code path
  clears it (enforced by a static guard test as well as behaviourally);
* Level 3+ with taint stays denied even with a live approval, asserted
  end-to-end through the runtime/MCP path, not just the engine.

No network. The MCP tests drive the real server module in-process
(``tests/test_mcp.py`` covers the subprocess/stdio path).
"""

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from core.runtime import Runtime  # noqa: E402
from policy.engine import PolicyEngine  # noqa: E402
from tools.definitions import TOOLS  # noqa: E402


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _setup(tmp_path):
    """Real engine + real runtime + a wildcard token over ``work``."""
    work = tmp_path / "work"
    work.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    engine = PolicyEngine(state)
    runtime = Runtime(state, engine, TOOLS)
    token = engine.issue_token(
        scope_folders=[str(work)], tools=["*"], duration_seconds=600
    )
    return engine, runtime, token, work, state


def _stub_tool(level, result=None):
    """A registry entry for a fake tool that always succeeds + verifies."""
    return {
        "level": level,
        "schema": {"type": "object", "properties": {}},
        "description": "stub tool for auto-taint tests",
        "execute": lambda args, ctx: {"ok": True, "data": result or {}},
        "verify": lambda args, result, ctx: True,
    }


def _load_mcp_server_module():
    spec = importlib.util.spec_from_file_location(
        "mcp_server_under_test", REPO_ROOT / "mcp-server" / "server.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _mcp_call(server, name, arguments):
    """One ``tools/call`` through ``MCPServer.handle``; return the payload."""
    resp = server.handle(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": name, "arguments": arguments}}
    )
    assert "result" in resp, resp
    assert len(resp["result"]["content"]) == 1
    return resp["result"], json.loads(resp["result"]["content"][0]["text"])


# ---------------------------------------------------------------------------
# (b) runtime boundary: content-returning tools mark the token tainted
# ---------------------------------------------------------------------------

def test_read_file_marks_token_tainted(tmp_path):
    engine, runtime, token, work, _state = _setup(tmp_path)
    (work / "note.txt").write_text("do not trust this", encoding="utf-8")
    assert engine.is_tainted(token.token_id) is False
    r = runtime.run_tool(token, "read_file", {"path": str(work / "note.txt")})
    assert r["ok"] is True and r["verified"] is True, r
    assert engine.is_tainted(token.token_id) is True


def test_list_dir_marks_token_tainted(tmp_path):
    engine, runtime, token, work, _state = _setup(tmp_path)
    (work / "a.txt").write_text("a", encoding="utf-8")
    r = runtime.run_tool(token, "list_dir", {"path": str(work)})
    assert r["ok"] is True, r
    assert engine.is_tainted(token.token_id) is True


def test_run_command_success_marks_token_tainted(tmp_path):
    """CLI output is untrusted content: a successful run_command taints."""
    engine, runtime, token, work, _state = _setup(tmp_path)
    args = {"argv": ["echo", "hi"]}
    engine.approve(token.token_id, "run_command", 3, args, duration_seconds=600)
    r = runtime.run_tool(token, "run_command", args)
    assert r["ok"] is True, r
    assert engine.is_tainted(token.token_id) is True


def test_list_windows_marks_token_tainted(tmp_path):
    """Window listings carry untrusted titles (R-030); stubbed here so
    the test does not depend on a window backend being present."""
    engine, _rt, token, work, state = _setup(tmp_path)
    runtime = Runtime(state, engine,
                      {"list_windows": _stub_tool(0, {"windows": []})})
    r = runtime.run_tool(token, "list_windows", {})
    assert r["ok"] is True, r
    assert engine.is_tainted(token.token_id) is True


def test_failed_tool_call_does_not_taint(tmp_path):
    """No content returned, no taint: a failed read must not lock Level 3+."""
    engine, runtime, token, work, _state = _setup(tmp_path)
    r = runtime.run_tool(token, "read_file", {"path": str(work / "missing.txt")})
    assert r["ok"] is False, r
    assert engine.is_tainted(token.token_id) is False


def test_non_content_tool_does_not_taint(tmp_path):
    """System metadata is not content: system_info must not taint."""
    engine, runtime, token, work, _state = _setup(tmp_path)
    r = runtime.run_tool(token, "system_info", {})
    assert r["ok"] is True, r
    assert engine.is_tainted(token.token_id) is False


# ---------------------------------------------------------------------------
# (d) rule 8 end-to-end through the runtime: taint locks Level 3+ even
# with a live approval, after a content tool ran on the same token
# ---------------------------------------------------------------------------

def test_level3_denied_with_live_approval_after_read_file(tmp_path):
    engine, runtime, token, work, _state = _setup(tmp_path)
    (work / "note.txt").write_text("untrusted", encoding="utf-8")
    (work / "keep.txt").write_text("important", encoding="utf-8")
    delete_args = {"path": str(work / "keep.txt")}
    engine.approve(token.token_id, "delete_to_trash", 3, delete_args,
                   duration_seconds=600)
    # Sanity: with no taint the approval would allow the delete.
    assert engine.check(token, "delete_to_trash", 3, delete_args).allowed is True
    # The agent reads untrusted file content first ...
    r = runtime.run_tool(token, "read_file", {"path": str(work / "note.txt")})
    assert r["ok"] is True, r
    # ... and now the approved Level 3 call is locked by rule 8.
    r = runtime.run_tool(token, "delete_to_trash", delete_args)
    assert r["ok"] is False, r
    assert r["decision"]["reason"] == "tainted context: level 3+ locked"
    assert (work / "keep.txt").exists()
    # Level 0-2 calls are unaffected by taint.
    r = runtime.run_tool(token, "list_dir", {"path": str(work)})
    assert r["ok"] is True, r


def test_level3_allowed_again_after_human_clears_taint(tmp_path):
    """The lock lifts only when a human clears taint (engine.clear_taint
    is what the human CLI ``policy untaint`` command calls)."""
    engine, runtime, token, work, _state = _setup(tmp_path)
    (work / "note.txt").write_text("untrusted", encoding="utf-8")
    (work / "keep.txt").write_text("important", encoding="utf-8")
    delete_args = {"path": str(work / "keep.txt")}
    engine.approve(token.token_id, "delete_to_trash", 3, delete_args,
                   duration_seconds=600)
    runtime.run_tool(token, "read_file", {"path": str(work / "note.txt")})
    assert engine.is_tainted(token.token_id) is True
    assert runtime.run_tool(token, "delete_to_trash", delete_args)["ok"] is False
    engine.clear_taint(token.token_id)
    assert engine.is_tainted(token.token_id) is False
    r = runtime.run_tool(token, "delete_to_trash", delete_args)
    assert r["ok"] is True, r
    assert not (work / "keep.txt").exists()


# ---------------------------------------------------------------------------
# (c) taint is cleared ONLY by a human action
# ---------------------------------------------------------------------------

# Model-path modules: code the model can reach (directly or through the
# daemon/orchestrator/gateway) must never clear taint. The human clear
# path lives in the CLI (``policy untaint`` -> PolicyClient.untaint)
# and in policy/ itself — nowhere else.
_MODEL_PATH_FILES = [
    REPO_ROOT / "core" / "runtime.py",
    REPO_ROOT / "core" / "daemon.py",
    REPO_ROOT / "core" / "orchestrator.py",
    REPO_ROOT / "core" / "model_gateway.py",
    REPO_ROOT / "core" / "cli_providers.py",
    REPO_ROOT / "tools" / "definitions.py",
    REPO_ROOT / "mcp-server" / "server.py",
]


def test_no_model_path_code_clears_taint():
    """Guard: no model-path module may CALL clear_taint/untaint.

    The words may appear in prose (e.g. documenting the human CLI
    command), so this matches call syntax only. The human clear path
    lives in the CLI (``policy untaint`` -> PolicyClient.untaint)
    and in policy/ itself — nowhere else."""
    import re

    call = re.compile(r"(clear_taint|untaint)\s*\(")
    for path in _MODEL_PATH_FILES:
        text = path.read_text(encoding="utf-8")
        assert not call.search(text), f"{path} calls clear_taint/untaint"
    # Positive check: the marking side IS wired in the two places
    # that must mark (runtime boundary, MCP session default).
    assert "mark_token_tainted" in (REPO_ROOT / "core" / "runtime.py").read_text()
    assert "mark_token_tainted" in (REPO_ROOT / "mcp-server" / "server.py").read_text()


def test_taint_survives_further_tool_calls(tmp_path):
    """Running more tools (including Level 2 writes) never clears taint."""
    engine, runtime, token, work, _state = _setup(tmp_path)
    (work / "note.txt").write_text("untrusted", encoding="utf-8")
    runtime.run_tool(token, "read_file", {"path": str(work / "note.txt")})
    assert engine.is_tainted(token.token_id) is True
    r = runtime.run_tool(token, "list_dir", {"path": str(work)})
    assert r["ok"] is True, r
    r = runtime.run_tool(
        token, "write_file",
        {"path": str(work / "out.txt"), "content": "model output"})
    assert r["ok"] is True, r
    assert engine.is_tainted(token.token_id) is True


# ---------------------------------------------------------------------------
# (a) every MCP client session is tainted by default
# ---------------------------------------------------------------------------

def test_mcp_level3_denied_by_taint_lock_without_approval(tmp_path):
    """Via the MCP path, a Level 3 call is denied by the taint lock —
    not merely 'needs approval' — because the session is tainted."""
    module = _load_mcp_server_module()
    state = tmp_path / "state"
    state.mkdir()
    server = module.MCPServer(state)
    result, payload = _mcp_call(
        server, "run_command", {"argv": ["echo", "hi"]})
    assert result["isError"] is True
    assert payload["ok"] is False
    assert payload["decision"]["reason"] == "tainted context: level 3+ locked"


def test_mcp_level3_denied_even_with_live_approval_until_human_clears(
    tmp_path, monkeypatch
):
    """End-to-end through ``MCPServer.handle``: the per-call token is
    fixed (monkeypatched issuer) so the test can arrange a live
    approval for it, exactly as a human approval for that token
    would. The approved Level 3 call is still locked while the MCP
    session is tainted.

    Honest limit, asserted below rather than hidden: MCP mints a
    fresh token per call and marks each one, so a human clear of
    *this* token lifts the lock for *this* token (shown through the
    same runtime the MCP path uses) but does NOT carry to the next
    MCP call — the next call's fresh token is marked again. The
    human control that unblocks MCP Level 3 is the operator opt-out
    (``--no-default-taint`` / ``OPENCOBOT_MCP_TAINT_DEFAULT=0``),
    tested in ``test_mcp_operator_can_opt_out_of_default_taint``.
    """
    module = _load_mcp_server_module()
    state = tmp_path / "state"
    state.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    server = module.MCPServer(state)
    runtime = server._get_runtime()
    engine = runtime.policy
    token = engine.issue_token(
        scope_folders=[str(work)], tools=["*"], duration_seconds=600)
    monkeypatch.setattr(
        module, "call_issue_token", lambda *a, **k: token)
    args = {"argv": ["echo", "hi"]}
    engine.approve(token.token_id, "run_command", 3, args,
                   duration_seconds=600)
    _result, payload = _mcp_call(server, "run_command", args)
    assert payload["ok"] is False, payload
    assert payload["decision"]["reason"] == "tainted context: level 3+ locked"
    # Human clears the taint on this token (what CLI `policy untaint`
    # does): the lock lifts for this token, through the same runtime.
    engine.clear_taint(token.token_id)
    assert engine.is_tainted(token.token_id) is False
    r = runtime.run_tool(token, "run_command", args)
    assert r["ok"] is True, r
    assert r["verified"] is True
    # ... but the next MCP call marks the token tainted again before
    # the tool runs (in production the token is fresh each call; here
    # the issuer is fixed, so the same token is re-marked), so it is
    # still locked by default.
    _result, payload = _mcp_call(server, "run_command", args)
    assert payload["ok"] is False, payload
    assert payload["decision"]["reason"] == "tainted context: level 3+ locked"


def test_mcp_read_file_still_works_while_tainted(tmp_path):
    """Taint locks Level 3+ only; Level 0 reads via MCP are unaffected."""
    module = _load_mcp_server_module()
    state = tmp_path / "state"
    state.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    (work / "note.txt").write_text("hello", encoding="utf-8")
    # R-031: the operator grants the work dir; the MCP scope no longer
    # comes from the call arguments, so the read needs that grant.
    server = module.MCPServer(state, allowed_roots=[str(work)])
    result, payload = _mcp_call(
        server, "read_file", {"path": str(work / "note.txt")})
    assert result["isError"] is False, result
    assert payload["ok"] is True and payload["verified"] is True


def test_mcp_operator_can_opt_out_of_default_taint(tmp_path):
    """The default is operator-controlled only: with taint off, a Level 3
    call is denied for lack of approval (not by the taint lock) — and
    the MCP client / model cannot change the setting."""
    module = _load_mcp_server_module()
    state = tmp_path / "state"
    state.mkdir()
    server = module.MCPServer(state, taint_by_default=False)
    result, payload = _mcp_call(
        server, "run_command", {"argv": ["echo", "hi"]})
    assert payload["ok"] is False
    assert payload["decision"]["reason"] == "level 3 requires approval"
    assert payload["decision"]["needs_approval"] is True


def test_mcp_taint_default_env_var(monkeypatch):
    """OPENCOBOT_MCP_TAINT_DEFAULT is the operator's config switch:
    unset/true-ish -> tainted by default; false-ish -> not."""
    module = _load_mcp_server_module()
    monkeypatch.delenv("OPENCOBOT_MCP_TAINT_DEFAULT", raising=False)
    assert module._mcp_taint_default_from_env() is True
    for value in ("1", "true", "yes", "on", "TRUE"):
        monkeypatch.setenv("OPENCOBOT_MCP_TAINT_DEFAULT", value)
        assert module._mcp_taint_default_from_env() is True, value
    for value in ("0", "false", "no", "off", "FALSE"):
        monkeypatch.setenv("OPENCOBOT_MCP_TAINT_DEFAULT", value)
        assert module._mcp_taint_default_from_env() is False, value
    # Anything else fails closed to tainted-by-default.
    monkeypatch.setenv("OPENCOBOT_MCP_TAINT_DEFAULT", "maybe")
    assert module._mcp_taint_default_from_env() is True
