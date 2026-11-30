"""Tests for the v4 chat runner (ADR-017): Orchestrator modes/stop and
the daemon async run registry + stop.

Fake gateway/runtime/memory; no network, no real models, no real
policyd. The "every"-mode policy object is a FAKE exposing the
contract the policy layer implements (``PolicyClient.has_approval`` /
``record_approval_needed``) — this tree does not have those methods
yet, so no test imports PolicyClient for those assertions.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from core.daemon import Daemon  # noqa: E402
from core.memory import Memory  # noqa: E402
from core.orchestrator import Orchestrator  # noqa: E402


# ---------------------------------------------------------------- fakes

def _configs(*names):
    return [SimpleNamespace(name=n) for n in names]


class FakeGateway:
    """Duck-typed gateway: scripted complete() per role."""

    def __init__(self, configs, scripts=None):
        self.configs = list(configs)
        self._role_providers: dict[str, str] = {}
        self.calls: list[tuple] = []
        self.scripts = scripts or {}

    def set_role_provider(self, role, name):
        if name not in [c.name for c in self.configs]:
            raise ValueError(f"unknown provider: {name!r}")
        self._role_providers[role] = name

    def role_provider(self, role):
        # Mirror the real Gateway: an assigned provider wins, else the
        # first configured provider (the local-first chain's head).
        if role in self._role_providers:
            return self._role_providers[role]
        return self.configs[0].name if self.configs else None

    def complete(self, role, prompt, sensitivity, **kwargs):
        self.calls.append((role, prompt, sensitivity))
        script = self.scripts.get(role)
        if callable(script):
            return script(role, prompt, sensitivity)
        if isinstance(script, list) and script:
            return script.pop(0)
        return {"text": "{}", "provider": self._role_providers.get(role),
                "role": role, "cost_estimate": 0.0,
                "needs_approval": False, "escalated": False}


def _ok(text="ok", provider="w1"):
    return {"text": text, "provider": provider, "role": "EXECUTOR",
            "cost_estimate": 0.0, "needs_approval": False,
            "escalated": False}


def _plan_json(subtasks):
    return json.dumps({"subtasks": subtasks})


class FakeRuntime:
    """Records run_tool calls; exposes a ``policy`` attribute."""

    def __init__(self, results=None, policy=None):
        self.calls: list[tuple] = []
        self.results = results or {}
        self.policy = policy

    def run_tool(self, token, tool_name, args, tainted=False):
        self.calls.append((token, tool_name, args, tainted))
        result = self.results.get(tool_name)
        if callable(result):
            return result(token, tool_name, args, tainted)
        if isinstance(result, dict):
            return dict(result)
        return {"ok": True, "verified": True,
                "decision": {"allowed": True, "reason": "allowed"},
                "result": {}, "evidence": "fake ok"}


class FakePolicy:
    """Fake policy object with the has_approval contract (ADR-017).

    ``results`` is the sequence of values ``has_approval`` returns
    (one per call); once exhausted it keeps returning False.
    """

    def __init__(self, results=None):
        self.calls: list[tuple] = []
        self.recorded: list[tuple] = []
        self._results = list(results) if results is not None else []

    def has_approval(self, token_id, tool_name, level=None, args=None):
        self.calls.append((token_id, tool_name, level, args))
        if self._results:
            return self._results.pop(0)
        return False

    def record_approval_needed(self, token_id, tool_name, level, args):
        self.recorded.append((token_id, tool_name, level, args))
        return {"ok": True, "recorded": True}


def _make(tmp_path, gateway, runtime=None, token=None, **kwargs):
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    kwargs.setdefault("config", {"architect": "arch", "workers": ["w1"]})
    if token is None:
        token = {"token_id": "tok-1", "folders": [str(ws)]}
    return Orchestrator(gateway, runtime=runtime, workspace=ws,
                        token=token, **kwargs)


def _text_subtask(title, **extra):
    subtask = {
        "title": title, "goal": title, "context": "",
        "provider": "w1", "output": {"kind": "text"},
        "checks": [], "sensitivity": "public", "verify_model": False,
        "task": "build the thing",
    }
    subtask.update(extra)
    return subtask


def _file_subtask(title="write file", path="out.txt", **extra):
    subtask = {
        "title": title, "goal": "write the file", "context": "",
        "provider": "w1", "output": {"kind": "file", "path": path},
        "checks": [], "sensitivity": "public", "verify_model": False,
        "task": "build the thing",
    }
    subtask.update(extra)
    return subtask


def _writes(runtime):
    return [c for c in runtime.calls
            if c[1] in ("write_file", "create_file")]


# ---------------------------------------------------------------- (a) look mode

def test_look_mode_skips_file_integrates_but_completes_text(tmp_path):
    plan = _plan_json([
        _file_subtask("write file"),
        _text_subtask("say hi"),
    ])
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(plan, "arch")],
        "EXECUTOR": [_ok("file content", "w1"), _ok("hi there", "w1")],
    })
    runtime = FakeRuntime()
    orch = _make(tmp_path, gw, runtime=runtime)
    summary = orch.run("build the thing", mode="look")
    assert summary["mode"] == "look"
    assert summary["stopped"] is False
    assert summary["done"] == ["say hi"]
    assert summary["integrated"] == []
    by_title = {s["title"]: s for s in summary["subtasks"]}
    assert by_title["write file"]["status"] == "skipped"
    assert by_title["write file"]["reason"] == "skipped (Look only)"
    assert _writes(runtime) == []
    assert not (tmp_path / "ws" / "out.txt").exists()


def test_run_summary_and_record_carry_mode_token_id_stopped(tmp_path):
    plan = _plan_json([_text_subtask("say hi")])
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(plan, "arch")],
        "EXECUTOR": [_ok("hi", "w1")],
    })
    memory = Memory(tmp_path / "state")
    orch = _make(tmp_path, gw, runtime=FakeRuntime(), memory=memory)
    summary = orch.run("build the thing", mode="ask")
    assert summary["mode"] == "ask"
    assert summary["token_id"] == "tok-1"
    assert summary["stopped"] is False
    stored = memory.get(f"orchestrator:run:{summary['run_id']}")
    assert stored["mode"] == "ask"
    assert stored["stopped"] is False
    # token_id lives inside the stored summary: Memory rejects any
    # top-level key containing "token" (secret guard), so it is not
    # a top-level field of the stored record.
    assert stored["summary"]["token_id"] == "tok-1"
    assert stored["summary"]["mode"] == "ask"
    assert stored["summary"]["stopped"] is False


def test_run_summary_token_id_none_when_token_has_no_token_id(tmp_path):
    plan = _plan_json([_text_subtask("say hi")])
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(plan, "arch")],
        "EXECUTOR": [_ok("hi", "w1")],
    })
    orch = _make(tmp_path, gw, runtime=FakeRuntime(),
                 token={"folders": [str(tmp_path / "ws")]})
    summary = orch.run("build the thing")
    assert summary["token_id"] is None


# ---------------------------------------------------------------- (b) invalid mode

def test_run_invalid_mode_raises_value_error(tmp_path):
    gw = FakeGateway(_configs("arch", "w1"))
    orch = _make(tmp_path, gw, runtime=FakeRuntime())
    with pytest.raises(ValueError, match="mode"):
        orch.run("build the thing", mode="bogus")
    with pytest.raises(ValueError, match="mode"):
        orch.run("build the thing", mode="LOOK")


# ---------------------------------------------------------------- (c) should_stop

def test_should_stop_after_first_subtask_stops_run(tmp_path):
    plan = _plan_json([
        _text_subtask("one"),
        _text_subtask("two"),
        _text_subtask("three"),
    ])
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(plan, "arch")],
        "EXECUTOR": [_ok("out-1", "w1"), _ok("out-2", "w1"),
                     _ok("out-3", "w1")],
    })
    orch = _make(tmp_path, gw, runtime=FakeRuntime())
    # Stop once the first subtask has been dispatched: the
    # after-dispatch check fires, the first subtask keeps its earned
    # "done", and the remaining two are marked stopped.
    summary = orch.run(
        "build the thing",
        should_stop=lambda: len(
            [c for c in gw.calls if c[0] == "EXECUTOR"]) >= 1)
    assert summary["stopped"] is True
    assert summary["ok"] is False
    assert summary["done"] == ["one"]
    by_title = {s["title"]: s for s in summary["subtasks"]}
    assert by_title["two"]["status"] == "stopped"
    assert by_title["three"]["status"] == "stopped"
    # Only the first subtask was ever dispatched.
    assert len([c for c in gw.calls if c[0] == "EXECUTOR"]) == 1


def test_should_stop_true_at_start_stops_everything(tmp_path):
    plan = _plan_json([_text_subtask("one"), _text_subtask("two")])
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(plan, "arch")],
        "EXECUTOR": [_ok("out-1", "w1"), _ok("out-2", "w1")],
    })
    orch = _make(tmp_path, gw, runtime=FakeRuntime())
    summary = orch.run("build the thing", should_stop=lambda: True)
    assert summary["stopped"] is True
    assert summary["done"] == []
    assert [s["status"] for s in summary["subtasks"]] == [
        "stopped", "stopped"]
    assert [c for c in gw.calls if c[0] == "EXECUTOR"] == []


# ---------------------------------------------------------------- (d) every mode

def test_every_mode_waits_then_integrates_once_approved(
        tmp_path, monkeypatch):
    monkeypatch.setattr("core.orchestrator.APPROVAL_WAIT_POLL_SECONDS",
                        0.01)
    monkeypatch.setattr("core.orchestrator.APPROVAL_WAIT_TIMEOUT_SECONDS",
                        5)
    plan = _plan_json([_file_subtask()])
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(plan, "arch")],
        "EXECUTOR": [_ok("hello file", "w1")],
    })
    policy = FakePolicy(results=[False, False, True])
    runtime = FakeRuntime(policy=policy)
    orch = _make(tmp_path, gw, runtime=runtime)
    summary = orch.run("build the thing", mode="every")
    assert summary["integrated"] == ["write file"]
    assert summary["needs_approval"] == []
    assert summary["stopped"] is False
    writes = _writes(runtime)
    assert len(writes) == 1
    assert writes[0][2]["content"] == "hello file"
    # The approval request was recorded once, for the exact integrate
    # call (create_file, level 2, same path/content as the write).
    assert len(policy.recorded) == 1
    assert policy.recorded[0] == (
        "tok-1", "create_file", 2,
        {"path": str(tmp_path / "ws" / "out.txt"),
         "content": "hello file"})
    # has_approval was asked for the same token/tool/level/args.
    assert policy.calls[0] == policy.recorded[0]


def test_every_mode_times_out_to_needs_approval(tmp_path, monkeypatch):
    monkeypatch.setattr("core.orchestrator.APPROVAL_WAIT_POLL_SECONDS",
                        0.01)
    monkeypatch.setattr("core.orchestrator.APPROVAL_WAIT_TIMEOUT_SECONDS",
                        0.05)
    plan = _plan_json([_file_subtask()])
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(plan, "arch")],
        "EXECUTOR": [_ok("hello file", "w1")],
    })
    policy = FakePolicy(results=[])  # has_approval always False
    runtime = FakeRuntime(policy=policy)
    orch = _make(tmp_path, gw, runtime=runtime)
    summary = orch.run("build the thing", mode="every")
    assert summary["integrated"] == []
    assert summary["needs_approval"] == ["write file"]
    assert _writes(runtime) == []
    by_title = {s["title"]: s for s in summary["subtasks"]}
    record = by_title["write file"]
    assert record["status"] == "needs_approval"
    assert record["tool"] == "create_file"
    assert record["level"] == 2
    assert len(policy.recorded) == 1  # the request was recorded


def test_every_mode_approved_immediately_integrates_without_wait(
        tmp_path, monkeypatch):
    monkeypatch.setattr("core.orchestrator.APPROVAL_WAIT_POLL_SECONDS",
                        0.01)
    monkeypatch.setattr("core.orchestrator.APPROVAL_WAIT_TIMEOUT_SECONDS",
                        5)
    plan = _plan_json([_file_subtask()])
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(plan, "arch")],
        "EXECUTOR": [_ok("hello file", "w1")],
    })
    policy = FakePolicy(results=[True])
    runtime = FakeRuntime(policy=policy)
    orch = _make(tmp_path, gw, runtime=runtime)
    summary = orch.run("build the thing", mode="every")
    assert summary["integrated"] == ["write file"]
    assert policy.recorded == []  # nothing to record: already approved
    assert len(policy.calls) == 1


# ---------------------------------------------------------------- (e) fail closed

def test_every_mode_without_has_approval_fails_closed(tmp_path):
    plan = _plan_json([_file_subtask()])
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(plan, "arch")],
        "EXECUTOR": [_ok("hello file", "w1")],
    })
    # A policy object with no has_approval method at all.
    runtime = FakeRuntime(policy=SimpleNamespace())
    orch = _make(tmp_path, gw, runtime=runtime)
    summary = orch.run("build the thing", mode="every")
    assert summary["integrated"] == []
    assert summary["needs_approval"] == ["write file"]
    assert _writes(runtime) == []


def test_every_mode_without_any_policy_fails_closed(tmp_path):
    plan = _plan_json([_file_subtask()])
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(plan, "arch")],
        "EXECUTOR": [_ok("hello file", "w1")],
    })
    runtime = FakeRuntime(policy=None)
    orch = _make(tmp_path, gw, runtime=runtime)
    summary = orch.run("build the thing", mode="every")
    assert summary["integrated"] == []
    assert summary["needs_approval"] == ["write file"]
    assert _writes(runtime) == []


# ---------------------------------------------------------------- daemon fakes

class _AllowPolicy:
    """Policy client double: policyd reachable, everything allowed."""

    def __init__(self):
        self.killed = False
        self.readonly = False

    def is_killed(self):
        return self.killed

    def status(self):
        return {"reachable": True, "killed": self.killed}

    def ping(self):
        return {"reachable": True}

    def get_readonly(self):
        return self.readonly

    def check(self, token, tool_name, level, args, tainted=False,
              network_call=False):
        return {"allowed": True, "reason": "allowed",
                "needs_approval": False}


@pytest.fixture()
def denv(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    gw_config = tmp_path / "gateway.json"
    gw_config.write_text(json.dumps({"providers": []}))
    monkeypatch.setenv("OPENCOBOT_GATEWAY_CONFIG", str(gw_config))
    policy = _AllowPolicy()
    monkeypatch.setattr(Daemon, "_policy_client", lambda self: policy)
    return {"state_dir": state_dir, "ws": ws, "policy": policy}


def _daemon(denv, gateway):
    return Daemon(state_dir=denv["state_dir"], gateway=gateway,
                  allowed_roots=[denv["ws"]])


def _auth_req(daemon, op, **extra):
    req = {"auth": daemon.auth_token, "op": op}
    req.update(extra)
    return req


def _async_req(daemon, ws, **extra):
    req = {"auth": daemon.auth_token, "op": "orchestrator_run_async",
           "task": "build the thing", "workspace": str(ws),
           "token": {"folders": [str(ws)]}}
    req.update(extra)
    return daemon.handle_request(req)


def _wait_for_status(daemon, run_id, want=("done", "stopped", "failed"),
                     timeout=10.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = daemon.handle_request(_auth_req(
            daemon, "orchestrator_status", run_id=run_id))
        assert last["ok"] is True, last
        if last["run"]["status"] in want:
            return last
        time.sleep(0.05)
    raise AssertionError(
        f"run {run_id} never reached {want}; last: {last}")


# ---------------------------------------------------------------- (f) async run

def test_run_async_returns_immediately_and_completes_in_background(denv):
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(_plan_json([_file_subtask()]), "arch")],
        "EXECUTOR": [_ok("hello file", "w1")],
    })
    daemon = _daemon(denv, gw)
    started = time.monotonic()
    reply = _async_req(daemon, denv["ws"])
    elapsed = time.monotonic() - started
    assert reply["ok"] is True
    run_id = reply["run_id"]
    assert isinstance(run_id, str) and len(run_id) == 12
    assert elapsed < 5  # returned immediately; the run finished later
    # While/after running, the registry reports it; poll until done.
    done = _wait_for_status(daemon, run_id, want=("done",))
    assert done["run"]["status"] == "done"
    assert done["run"]["mode"] == "ask"
    assert done["run"]["task"] == "build the thing"
    assert done["run"]["summary"]["integrated"] == ["write file"]
    assert (denv["ws"] / "out.txt").read_text() == "hello file"
    # The no-arg status lists the run (public view: no internals).
    listed = daemon.handle_request(
        _auth_req(daemon, "orchestrator_status"))
    assert listed["ok"] is True
    assert any(r["run_id"] == run_id for r in listed["runs"])
    entry = [r for r in listed["runs"] if r["run_id"] == run_id][0]
    assert "orchestrator" not in entry and "stop" not in entry


def test_run_async_validates_like_sync_run(denv):
    gw = FakeGateway(_configs("arch", "w1"))
    daemon = _daemon(denv, gw)
    assert _async_req(daemon, denv["ws"], task="")["ok"] is False
    assert _async_req(daemon, denv["ws"], task=42)["ok"] is False
    assert _async_req(
        daemon, denv["ws"], sensitivity="topsecret")["ok"] is False
    assert _async_req(daemon, denv["ws"], mode="bogus")["ok"] is False
    assert _async_req(daemon, denv["ws"], mode="look")["ok"] is True
    # The look run above registered; the rejected requests above
    # registered nothing (only the one look run exists).
    listed = daemon.handle_request(
        _auth_req(daemon, "orchestrator_status"))
    assert len(listed["runs"]) == 1


# ---------------------------------------------------------------- (g) stop

def test_orchestrator_stop_stops_running_run(denv):
    gate = threading.Event()
    calls = {"n": 0}

    def executor(role, prompt, sensitivity):
        calls["n"] += 1
        if calls["n"] == 1:
            return _ok("out-1", "w1")
        # Second subtask blocks until the test releases it — the run
        # cannot be interrupted inside this gateway call (no gateway
        # cancellation); the stop must take effect at the first
        # should_stop check after it returns.
        assert gate.wait(timeout=10), "gateway wait timed out"
        return _ok("out-2", "w1")

    plan = _plan_json([_text_subtask("one"), _text_subtask("two")])
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(plan, "arch")],
        "EXECUTOR": executor,
    })
    daemon = _daemon(denv, gw)
    reply = _async_req(daemon, denv["ws"])
    assert reply["ok"] is True
    run_id = reply["run_id"]
    # Wait until the run is blocked inside the second gateway call.
    deadline = time.monotonic() + 10
    while calls["n"] < 2 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert calls["n"] == 2
    # Stop, then release the gateway call.
    stopped = daemon.handle_request(_auth_req(
        daemon, "orchestrator_stop", run_id=run_id))
    assert stopped == {"ok": True, "stopped": [run_id]}
    gate.set()
    done = _wait_for_status(daemon, run_id, want=("stopped",))
    assert done["run"]["status"] == "stopped"
    assert done["run"]["summary"]["stopped"] is True
    assert done["run"]["summary"]["done"] == ["one", "two"]


def test_orchestrator_stop_all_and_unknown_run(denv):
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(_plan_json([_text_subtask("one")]), "arch")],
        "EXECUTOR": [_ok("out-1", "w1")],
    })
    daemon = _daemon(denv, gw)
    reply = _async_req(daemon, denv["ws"])
    assert reply["ok"] is True
    run_id = reply["run_id"]
    unknown = daemon.handle_request(_auth_req(
        daemon, "orchestrator_stop", run_id="no-such-run"))
    assert unknown["ok"] is False
    assert unknown["error"] == "no such run"
    # Stop-all stops the (still running or just finished) run.
    all_reply = daemon.handle_request(
        _auth_req(daemon, "orchestrator_stop"))
    assert all_reply["ok"] is True
    assert isinstance(all_reply["stopped"], list)


# ---------------------------------------------------------------- (h) kill / read-only

def test_sync_run_and_retry_refused_when_killed(denv):
    denv["policy"].killed = True
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(_plan_json([_file_subtask()]), "arch")],
        "EXECUTOR": [_ok("hello file", "w1")],
    })
    daemon = _daemon(denv, gw)
    reply = daemon.handle_request(_auth_req(
        daemon, "orchestrator_run", task="build the thing",
        workspace=str(denv["ws"]),
        token={"folders": [str(denv["ws"])]}))
    assert reply["ok"] is False
    assert reply["error"] == "kill switch active"
    assert gw.calls == []
    retry = daemon.handle_request(_auth_req(
        daemon, "orchestrator_retry", run_id="whatever",
        workspace=str(denv["ws"]),
        token={"folders": [str(denv["ws"])]}))
    assert retry["ok"] is False
    assert retry["error"] == "kill switch active"
    async_reply = _async_req(daemon, denv["ws"])
    assert async_reply["ok"] is False
    assert async_reply["error"] == "kill switch active"


def test_sync_run_and_retry_refused_when_readonly(denv):
    denv["policy"].readonly = True
    gw = FakeGateway(_configs("arch", "w1"), scripts={
        "PLANNER": [_ok(_plan_json([_file_subtask()]), "arch")],
        "EXECUTOR": [_ok("hello file", "w1")],
    })
    daemon = _daemon(denv, gw)
    reply = daemon.handle_request(_auth_req(
        daemon, "orchestrator_run", task="build the thing",
        workspace=str(denv["ws"]),
        token={"folders": [str(denv["ws"])]}))
    assert reply["ok"] is False
    assert reply["error"] == "read-only mode"
    assert gw.calls == []
    retry = daemon.handle_request(_auth_req(
        daemon, "orchestrator_retry", run_id="whatever",
        workspace=str(denv["ws"]),
        token={"folders": [str(denv["ws"])]}))
    assert retry["ok"] is False
    assert retry["error"] == "read-only mode"
    async_reply = _async_req(daemon, denv["ws"])
    assert async_reply["ok"] is False
    assert async_reply["error"] == "read-only mode"


# ---------------------------------------------------------------- (i) status

def test_daemon_status_reports_allowed_roots(denv):
    gw = FakeGateway(_configs("arch", "w1"))
    daemon = _daemon(denv, gw)
    status = daemon.handle_request(
        _auth_req(daemon, "status"))
    assert status["ok"] is True
    assert status["allowed_roots"] == [str(denv["ws"])]


def test_stored_workspaces_merged_into_allowed_roots(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    extra = tmp_path / "extra"
    extra.mkdir()
    (state_dir / "workspaces.json").write_text(json.dumps([
        {"path": str(extra), "access": "read-only"},
        {"path": str(ws), "access": "read-write"},
    ]), encoding="utf-8")
    gw_config = tmp_path / "gateway.json"
    gw_config.write_text(json.dumps({"providers": []}))
    monkeypatch.setenv("OPENCOBOT_GATEWAY_CONFIG", str(gw_config))
    policy = _AllowPolicy()
    monkeypatch.setattr(Daemon, "_policy_client", lambda self: policy)
    gw = FakeGateway(_configs("arch", "w1"))
    daemon = Daemon(state_dir=state_dir, gateway=gw,
                    allowed_roots=[ws])
    # Both the explicit root and the stored workspace roots, deduped.
    assert daemon.allowed_roots == sorted(
        {str(ws.resolve()), str(extra.resolve())})
    status = daemon.handle_request(
        {"auth": daemon.auth_token, "op": "status"})
    assert sorted(status["allowed_roots"]) == sorted(
        {str(ws.resolve()), str(extra.resolve())})


def test_corrupt_workspaces_json_ignored_at_startup(
        tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    (state_dir / "workspaces.json").write_text(
        "{not json", encoding="utf-8")
    gw_config = tmp_path / "gateway.json"
    gw_config.write_text(json.dumps({"providers": []}))
    monkeypatch.setenv("OPENCOBOT_GATEWAY_CONFIG", str(gw_config))
    policy = _AllowPolicy()
    monkeypatch.setattr(Daemon, "_policy_client", lambda self: policy)
    gw = FakeGateway(_configs("arch", "w1"))
    daemon = Daemon(state_dir=state_dir, gateway=gw,
                    allowed_roots=[ws])
    assert daemon.allowed_roots == [str(ws.resolve())]
