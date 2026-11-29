#!/usr/bin/env python3
"""OpenCobot MCP server (Phase 1, Linux MVP) — stdio JSON-RPC 2.0.

Run as a module (or via the ``opencobot-mcp`` console script after
``pip install .``)::

    python -m mcp_server.server --state-dir ~/.opencobot

The old path ``mcp-server/server.py`` still works via a thin
compatibility shim that imports this package.

Protocol: line-delimited JSON-RPC 2.0 over stdin/stdout (batched
requests — a JSON array on one line — are also accepted). Methods:

* ``initialize`` -> protocol version, capabilities, server info
* ``ping`` -> ``{}``
* ``tools/list`` -> tools from the tool registry
* ``tools/call`` -> run one tool through the policy engine + runtime

Standalone-mode note: this server uses the policy engine **in-process**
(``policy.engine.PolicyEngine``), backed by the shared state dir and
audit log. That is weaker isolation than the separate ``policyd``
process the daemon/CLI path uses, and if the real policy engine is
not installed the server fails loudly instead of running a weaker
copy (R-009: the old ``cli/_fallback.py`` was deleted). When
``policyd`` (or the daemon) is running, the daemon path should be
preferred; a future version of this server will route ``tools/call``
through the daemon socket instead. Tool calls here still go through
the same policy code: short-lived token scoped to the operator-granted
allowed roots (``--allowed-root`` / ``OPENCOBOT_ALLOWED_ROOTS``,
default: the working directory only), 600s, single tool, Level 3+
needs an explicit approval.

Scope rule (R-031 / ADR-014): the token scope NEVER comes from the
call arguments. An earlier version scoped the token to the cwd plus
any existing path named in the arguments — including ``content`` —
so a model (or injected content) could widen its own scope to any
existing path it named, e.g. writing outside the workdir or
overwriting the audit log. The CLI ``tool run`` path keeps the
argument-derived scope because the human typing at the terminal is
the operator granting those paths; the MCP server's arguments come
from the model, so they are never a grant.

Taint (R-020): every MCP client session is tainted by default — the
per-call token is marked tainted before the tool runs, so a Level 3+
call via MCP is locked by policy rule 8 ("tainted context: level 3+
locked") even with a live approval, until a human clears the taint.
The default is operator-only: the ``--no-default-taint`` startup
flag or the ``OPENCOBOT_MCP_TAINT_DEFAULT`` env var (``0/false/no/
off`` to opt out). The MCP client and the model cannot change it;
there is no per-call parameter for it. Per-call tokens are
ephemeral, so the human clear for an MCP session is the operator
opt-out (or ``policy untaint`` on a long-lived token in the
daemon/CLI path) — see ``docs/permission-spec.md`` §4.

Nothing is ever printed to stdout except JSON-RPC responses; diagnostics
go to stderr.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

# Put the repo root on sys.path so `cli` / `policy` / `tools` / `core`
# import when run from a checkout (installed via pip: already on sys.path).
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from cli._compat import (  # noqa: E402
    adapt_token_for_runtime,
    call_issue_token,
    default_state_dir,
    get_policy_engine,
    get_runtime,
    get_tools,
    normalize_run_result,
    resolve_allowed_roots,
)

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "opencobot"
SERVER_VERSION = "0.1.0"

# Operator-only switch for the default-taint behaviour (R-020).
# Unset or any true-ish value -> tainted by default; a false-ish
# value opts out. Anything unrecognised fails closed to tainted.
_MCP_TAINT_DEFAULT_ENV_VAR = "OPENCOBOT_MCP_TAINT_DEFAULT"
_MCP_TAINT_FALSE = frozenset({"0", "false", "no", "off"})
_MCP_TAINT_TRUE = frozenset({"1", "true", "yes", "on"})


def _mcp_taint_default_from_env() -> bool:
    """Whether MCP sessions are tainted by default (operator config)."""
    raw = os.environ.get(_MCP_TAINT_DEFAULT_ENV_VAR)
    if raw is None:
        return True
    value = raw.strip().lower()
    if value in _MCP_TAINT_FALSE:
        return False
    if value in _MCP_TAINT_TRUE:
        return True
    return True


def _log(message):
    print(f"mcp-server: {message}", file=sys.stderr, flush=True)


class MCPServer:
    def __init__(self, state_dir, allowed_roots=None, taint_by_default=True):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        # R-031: the operator's grant, fixed at startup — default is
        # the working directory only. Call arguments NEVER widen this.
        self.allowed_roots = resolve_allowed_roots(allowed_roots)
        # Operator-only setting (startup flag / env var): the MCP
        # client and the model never see or change it.
        self._taint_by_default = bool(taint_by_default)
        self._runtime = None
        self._runtime_error = None

    # -- runtime (lazy: initialize/tools/list must work even if the
    #    policy engine cannot start) -------------------------------------
    def _get_runtime(self):
        if self._runtime is not None:
            return self._runtime
        if self._runtime_error is not None:
            raise self._runtime_error
        try:
            policy = get_policy_engine(self.state_dir)
            self._runtime = get_runtime(self.state_dir, policy=policy)
            return self._runtime
        except Exception as exc:
            self._runtime_error = exc
            raise

    # -- JSON-RPC plumbing --------------------------------------------------
    def handle(self, request):
        """Handle one decoded request; return a response dict or None."""
        if not isinstance(request, dict):
            return {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: expected an object"}}
        method = request.get("method")
        req_id = request.get("id")
        params = request.get("params") or {}
        is_notification = "id" not in request

        if not isinstance(method, str):
            if is_notification:
                return None
            return {"jsonrpc": "2.0", "id": req_id,
                    "error": {"code": -32600, "message": "Invalid Request: missing method"}}

        if method.startswith("notifications/"):
            return None  # notifications never get a reply

        handlers = {
            "initialize": self._initialize,
            "ping": self._ping,
            "tools/list": self._tools_list,
            "tools/call": self._tools_call,
        }
        handler = handlers.get(method)
        if handler is None:
            return {"jsonrpc": "2.0", "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"}}
        try:
            result = handler(params)
        except Exception as exc:
            _log(f"{method} failed: {exc}")
            return {"jsonrpc": "2.0", "id": req_id,
                    "error": {"code": -32603, "message": f"Internal error: {exc}"}}
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def handle_line(self, line):
        """Handle one input line; return the response text or None."""
        line = line.strip()
        if not line:
            return None
        try:
            decoded = json.loads(line)
        except ValueError:
            return json.dumps({"jsonrpc": "2.0", "id": None,
                               "error": {"code": -32700, "message": "Parse error"}})
        if isinstance(decoded, list):
            responses = [r for r in (self.handle(req) for req in decoded) if r is not None]
            return json.dumps(responses) if responses else None
        response = self.handle(decoded)
        return json.dumps(response) if response is not None else None

    # -- methods ------------------------------------------------------------
    def _initialize(self, params):
        return {"protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}}

    def _ping(self, params):
        return {}

    def _tools_list(self, params):
        tools = []
        for tool in get_tools():
            tools.append({"name": tool["name"],
                          "description": tool.get("description", ""),
                          "inputSchema": tool.get("inputSchema") or {
                              "type": "object", "properties": {}}})
        return {"tools": tools}

    def _tools_call(self, params):
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return {"content": [{"type": "text",
                                 "text": json.dumps({"ok": False, "verified": False,
                                                     "error": "arguments must be an object"})}] ,
                    "isError": True}
        if not name:
            return {"content": [{"type": "text",
                                 "text": json.dumps({"ok": False, "verified": False,
                                                     "error": "tools/call needs a tool name"})}] ,
                    "isError": True}
        try:
            runtime = self._get_runtime()
        except Exception as exc:
            return {"content": [{"type": "text",
                                 "text": json.dumps({"ok": False, "verified": False,
                                                     "error": f"runtime unavailable: {exc}"})}] ,
                    "isError": True}
        # Short-lived token scoped to the operator-granted allowed
        # roots, 600s, this one tool only. R-031: the scope NEVER
        # comes from the call arguments — a path (or a path-shaped
        # string such as `content`) named in the arguments is data,
        # not a grant, and naming it must not widen the token.
        try:
            policy = runtime.policy
            token = call_issue_token(policy, list(self.allowed_roots),
                                     [name], 600)
        except Exception as exc:
            return {"content": [{"type": "text",
                                 "text": json.dumps({"ok": False, "verified": False,
                                                     "error": f"could not issue token: {exc}"})}] ,
                    "isError": True}
        # R-020: every MCP session is tainted by default. Mark the
        # per-call token tainted BEFORE the tool runs, and fail closed
        # when marking fails — a session must never start unmarked
        # because the marking call errored. The model-path code never
        # clears this taint; only a human (CLI `policy untaint`, or
        # the operator's --no-default-taint startup choice) does.
        if self._taint_by_default:
            from core.runtime import _token_id, mark_token_tainted

            if not mark_token_tainted(policy, _token_id(token)):
                return {"content": [{"type": "text",
                                     "text": json.dumps({"ok": False, "verified": False,
                                                         "error": "could not mark session tainted (fail closed)"})}] ,
                        "isError": True}
        try:
            result = runtime.run_tool(adapt_token_for_runtime(token), name, arguments)
        except TypeError:
            try:
                result = runtime.run_tool(adapt_token_for_runtime(token), name,
                                          arguments, False)
            except Exception as exc:
                result = {"ok": False, "verified": False, "tool": name, "error": str(exc)}
        except Exception as exc:
            result = {"ok": False, "verified": False, "tool": name, "error": str(exc)}
        result = normalize_run_result(result, name)
        is_error = not (result.get("ok") and result.get("verified"))
        return {"content": [{"type": "text", "text": json.dumps(result, default=str)}],
                "isError": is_error}


def main(argv=None):
    parser = argparse.ArgumentParser(description="OpenCobot MCP server (stdio JSON-RPC 2.0).")
    parser.add_argument("--state-dir", default=None,
                        help="state directory (default: $OPENCOBOT_STATE or ~/.opencobot)")
    parser.add_argument("--allowed-root", dest="allowed_roots", action="append",
                        default=None,
                        help="filesystem root tools may touch (repeatable; "
                             "default: the working directory only; "
                             "$OPENCOBOT_ALLOWED_ROOTS also works)")
    parser.add_argument("--no-default-taint", action="store_true",
                        help="operator opt-out: do NOT mark MCP session tokens "
                             "tainted by default (R-020). Without this flag "
                             "every MCP session is tainted and Level 3+ calls "
                             "are locked until a human clears the taint. "
                             "Env OPENCOBOT_MCP_TAINT_DEFAULT=0 also opts out.")
    args = parser.parse_args(argv)
    state_dir = Path(args.state_dir).expanduser() if args.state_dir else default_state_dir()
    taint_by_default = _mcp_taint_default_from_env() and not args.no_default_taint
    server = MCPServer(state_dir, allowed_roots=args.allowed_roots, taint_by_default=taint_by_default)
    _log(f"started (state dir {state_dir})")
    try:
        for line in sys.stdin:
            try:
                response = server.handle_line(line)
            except Exception as exc:  # never die on one bad line
                _log(f"line handling failed: {exc}")
                response = json.dumps({"jsonrpc": "2.0", "id": None,
                                       "error": {"code": -32603, "message": str(exc)}})
            if response is not None:
                sys.stdout.write(response + "\n")
                sys.stdout.flush()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
