"""Local web UI for OpenCobot (Phase 2).

Stdlib ``http.server`` only -- no JavaScript framework, no external
CDN, no new dependency. Binds 127.0.0.1 ONLY; any other host is
refused. Authentication (R-013): API clients send the daemon auth
token from ``<state-dir>/daemon.auth`` (0600) as an ``Authorization:
Bearer`` or ``X-OpenCobot-Auth`` header. A browser signs in once by
POSTing the token to ``/login`` (token in the request body, never in a
URL) and receives a random session id in an HttpOnly, SameSite
``opencobot_session`` cookie (12h, sliding); the daemon token itself
never appears in a URL, a redirect, a form field, browser history or
a log. Requests without a valid session or header token get 401 --
JSON for API paths, a small login form for ``GET /``.

Endpoints:
  GET  /                              status page (HTML, no JS)
  POST /login                         sign in with the daemon token
                                       (body field ``token``) -> session
                                       cookie + redirect to /
  POST /logout                        invalidate the session cookie
  GET  /api/status                    readonly/killed/tools/providers
  GET  /api/tools                     tool registry (name/level/schema)
  GET  /api/approvals                 current approvals
  POST /api/approvals/{id}/approve    create an approval (human in the
                                       UI; never from model output) or
                                       confirm an existing one
  POST /api/approvals/{id}/deny       revoke approval {id}
  GET  /api/audit                     last audit entries (?limit=, cap 200)
  POST /api/readonly                  {"enabled": bool}
  POST /api/kill                      {"killed": bool} (default true)
  GET  /api/providers                 configured gateway providers
                                       (enriched: reachability, usage,
                                       roles, key status)
  GET  /api/benchmark                 benchmark report for ?provider=
                                       (HTML for browsers, JSON otherwise)
  GET  /api/runs                      last orchestrator run per project
  POST /api/runs/{id}/retry           re-run a run's queued subtasks
  POST /api/approvals/by-hash         approve one denied call by its
                                       argument hash (the inbox flow)
  POST /api/tokens                    mint a token + approve one L3 call
                                       for it; the token is shown once,
                                       in this response only
  POST /api/gateway/orchestrator      set the architect + worker models
  POST /api/gateway/providers         add a cloud provider (a pasted key
                                       is stored in a 0600 file and is
                                       never echoed back -- only when the
                                       ADR-013 opt-in
                                       OPENCOBOT_ALLOW_UI_KEY_STORAGE=1
                                       is set; refused otherwise)

R-025: state-changing requests (POST) are Origin-checked against
the UI's own origin (``http://127.0.0.1:<port>`` or
``http://localhost:<port>``); requests with no Origin header
(curl/scripts) are allowed, anything else gets 403 and is logged.
Failed ``POST /login`` attempts are throttled per client IP
(5 failures per 15 minutes, then HTTP 429 with Retry-After);
a successful login clears the counter. Failed logins and
rejections are logged (the token is never logged). GETs are not
Origin-checked: they change no state, and the session cookie is
SameSite=Lax so it is not sent on cross-site requests anyway.
PUT/DELETE are not implemented (BaseHTTPRequestHandler answers
501), so POST is the only state-changing method to check.

Run: ``python -m ui.web --state-dir DIR [--port 8765]``.
The UI shares the daemon's state dir, so read-only/kill/approvals
take effect for the daemon and policyd immediately (same files).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import html
import json
import logging
import os
import secrets
import sys
import threading
import time
import urllib.parse
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# R-025: security events (cross-origin rejections, failed logins,
# login throttling) go to this logger. No handler is configured on
# purpose: the stdlib last-resort handler writes WARNING+ to stderr,
# which is where the UI operator already looks. The daemon token is
# never logged.
logger = logging.getLogger("opencobot.web")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

DEFAULT_PORT = 8765
ALLOWED_HOSTS = ("127.0.0.1", "localhost")
MAX_AUDIT_LIMIT = 200

# Per-provider reachability probe budget for the models tab (seconds).
# A provider that is up answers a loopback probe in milliseconds and
# a provider that is down refuses instantly; only a hung / black-holed
# connection consumes the timeout. Probes run in parallel (see
# providers_enriched), so the whole enrichment costs at most ~1s no
# matter how many providers are configured — a page load must never
# stall on network probes.
PROVIDER_PING_TIMEOUT_SECONDS = 1

# R-025: login rate limiting. 5 failed POST /login attempts per
# client IP within a 15-minute window, then HTTP 429 with a
# Retry-After header until the window expires. A successful login
# clears the counter for that IP. The window is fixed (not sliding):
# counting restarts only when the window expires, so a steady trickle
# of guesses cannot keep the account locked forever, and a burst
# cannot extend its own block. 5/15 min is deliberately lenient for
# a single-user localhost UI (the operator fat-fingering the token)
# while still making online guessing of a 256-bit token pointless.
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 15 * 60


class LoginRateLimiter:
    """In-memory per-IP throttle for failed POST /login attempts (R-025).

    Thread-safe: the server is a ThreadingHTTPServer, so every method
    takes the lock. Entries are pruned when their window expires, so
    memory stays bounded by the distinct client IPs seen inside one
    window — and the UI binds loopback only, so in practice that is
    one address. The limiter is deliberately per-server (a fresh
    instance per create_server call), never global, so tests and
    restarts start clean.
    """

    def __init__(self, max_failures: int = LOGIN_MAX_FAILURES,
                 window_seconds: int = LOGIN_WINDOW_SECONDS):
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._failures: dict[str, list] = {}  # ip -> [count, window_start]

    def _prune_locked(self, now: float) -> None:
        expired = [ip for ip, (_, start) in self._failures.items()
                   if now - start >= self.window_seconds]
        for ip in expired:
            del self._failures[ip]

    def record_failure(self, ip: str) -> int:
        """Count one failed login; returns the failures in the window."""
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            entry = self._failures.get(ip)
            if entry is None:
                self._failures[ip] = [1, now]
                return 1
            entry[0] += 1
            return entry[0]

    def record_success(self, ip: str) -> None:
        """A successful login clears the counter for that IP."""
        with self._lock:
            self._failures.pop(ip, None)

    def retry_after(self, ip: str) -> int:
        """Seconds until the IP's window expires (0 when not throttled)."""
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            entry = self._failures.get(ip)
            if entry is None or entry[0] < self.max_failures:
                return 0
            return max(1, int(self.window_seconds - (now - entry[1])))

# R-013: browser session cookie. HttpOnly so page scripts cannot read
# it, SameSite=Lax so it is not sent on cross-site requests, Path=/
# so it covers the whole UI. No Secure flag -- deliberately, and
# re-checked 2026-11-24 (Phase 2 follow-ups): the UI serves plain HTTP
# on loopback only, and a Secure cookie is stored but NOT sent back
# over plain http://127.0.0.1 by both the stdlib http.cookiejar and
# httpx (login round-trip breaks with 401), so adding Secure would
# break login for every script/API client that keeps cookies in a jar.
# Browsers do treat localhost as a secure context and would accept it,
# but the gain on loopback is nil -- loopback traffic never leaves
# this machine, and a local attacker who could sniff it could already
# read daemon.auth from the state dir. Sessions are persisted in the
# state dir (see SessionStore) and expire after 12h of inactivity
# (sliding).
SESSION_COOKIE = "opencobot_session"
SESSION_MAX_AGE = 12 * 60 * 60

#: Session store file inside the state dir (see SessionStore).
SESSIONS_FILE = "sessions.json"


class BenchmarkUnavailable(Exception):
    """core.benchmark (Phase 2, Worker B) is not installed yet."""


class SessionStore:
    """Server-side web UI sessions, persisted in the state dir.

    Sessions survive a daemon/UI restart: ``{session_id: expiry}`` is
    stored as JSON in ``<state-dir>/sessions.json``, written atomically
    (temp file + ``os.replace``) with 0600 permissions -- the same
    discipline as ``policyd.auth``/``daemon.auth``, because a session
    id is as sensitive as the daemon token. Persisting sessions does
    not widen the trust boundary: anyone who can read the state dir
    already owns the daemon token itself. A single server normally
    owns the file; concurrent writers are last-writer-wins.
    A missing file means no sessions. A corrupt or tampered file is
    ignored (fail closed, start empty) and never crashes the server;
    expired sessions are pruned on load. Expiry is still enforced
    (sliding 12h window) and logout still invalidates.
    """

    def __init__(self, state_dir: str | Path):
        self.path = Path(state_dir) / SESSIONS_FILE
        self._lock = threading.Lock()
        self._sessions: dict[str, float] = self._load()

    def _load(self) -> dict[str, float]:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except OSError:
            return {}
        try:
            data = json.loads(raw)
        except ValueError:
            return {}
        if not isinstance(data, dict):
            return {}
        now = time.time()
        sessions: dict[str, float] = {}
        for session_id, expiry in data.items():
            if (isinstance(session_id, str)
                    and isinstance(expiry, (int, float))
                    and not isinstance(expiry, bool)
                    and expiry > now):
                sessions[session_id] = float(expiry)
        # Tighten the file if it was created with wider permissions.
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        return sessions

    def _save_locked(self) -> None:
        """Write the store atomically (0600); never raise.

        A failed write only loses restart-survival for this process
        lifetime -- the session stays valid in memory -- so the server
        never crashes over a session file write.
        """
        tmp_path = None
        try:
            tmp_path = self.path.with_name(
                f"{SESSIONS_FILE}.tmp-{os.getpid()}-{threading.get_ident()}")
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, json.dumps(self._sessions).encode("utf-8"))
            finally:
                os.close(fd)
            os.replace(tmp_path, self.path)
        except OSError:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def mint(self) -> str:
        """Create a session id, valid for SESSION_MAX_AGE, and persist it."""
        session_id = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[session_id] = time.time() + SESSION_MAX_AGE
            self._save_locked()
        return session_id

    def touch(self, session_id: str) -> bool:
        """True when the session exists and is live.

        A live session gets its expiry refreshed (sliding window) and
        the refresh is persisted. An expired or unknown id returns
        False and is dropped.
        """
        now = time.time()
        with self._lock:
            expiry = self._sessions.get(session_id)
            if expiry is None or expiry <= now:
                if self._sessions.pop(session_id, None) is not None:
                    self._save_locked()
                return False
            self._sessions[session_id] = now + SESSION_MAX_AGE
            self._save_locked()
            return True

    def invalidate(self, session_id: str) -> None:
        """Drop a session (logout); persists the removal."""
        with self._lock:
            if self._sessions.pop(session_id, None) is not None:
                self._save_locked()


def validate_host(host: str) -> str:
    """Refuse anything but a loopback bind. Returns the host or raises."""
    if host not in ALLOWED_HOSTS:
        raise ValueError(
            f"refusing non-localhost bind: {host!r} "
            f"(web UI binds 127.0.0.1 only)"
        )
    return "127.0.0.1" if host == "localhost" else host


def load_auth_token(state_dir: Path) -> str:
    """Read the daemon auth token, generating it once (0600) if missing.

    Uses the daemon's own loader so both processes agree on the token.
    """
    try:
        from core.daemon import _load_auth_token  # type: ignore[import-not-found]

        return _load_auth_token(Path(state_dir))
    except Exception:
        pass
    import os

    auth_path = Path(state_dir) / "daemon.auth"
    try:
        token = auth_path.read_text(encoding="utf-8").strip()
        if token:
            return token
    except FileNotFoundError:
        pass
    token = secrets.token_hex(32)
    auth_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(auth_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return auth_path.read_text(encoding="utf-8").strip()
    try:
        os.write(fd, token.encode("utf-8"))
    finally:
        os.close(fd)
    return token


def _egress_for(config) -> str:
    """Egress label for a provider config (Phase 2 contract defaults)."""
    egress = getattr(config, "egress", None)
    if isinstance(egress, str) and egress:
        return egress
    kind = getattr(config, "kind", "")
    if kind in ("ollama", "openai-compatible", "cli"):
        return "local-only"
    return "cloud-backed"


def _provider_record(config) -> dict:
    return {
        "name": getattr(config, "name", ""),
        "kind": getattr(config, "kind", ""),
        "egress": _egress_for(config),
        "model": getattr(config, "model", ""),
        "base_url": getattr(config, "base_url", "") or "",
        "cli_binary": getattr(config, "cli_binary", None),
    }


class WebUIBackend:
    """State-dir backed operations behind the HTTP endpoints."""

    def __init__(self, state_dir: str | Path):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)

    # -- policyd client (fresh instance per call: reads the auth live) --
    # R-022: the backend used to build a PolicyEngine in-process for
    # every policy call, bypassing policyd. All policy writes and the
    # readonly/killed reads now go through the PolicyClient instead, so
    # policy state is only ever changed by the separate policyd
    # process. This buys process separation, not file secrecy: the
    # client reads the same state dir, and a same-user attacker could
    # still read those files directly (R-006 — unchanged).
    def _policyd(self):
        """A PolicyClient for this state dir, or None if unusable.

        None when policyd has never run (no auth file yet) or the
        client cannot be constructed; callers that need a live policyd
        raise, callers that can degrade fall back to direct reads.
        """
        try:
            from policy.client import PolicyClient  # lazy: heavy import

            return PolicyClient(self.state_dir)
        except Exception:
            return None

    def _readonly_env_override(self) -> bool | None:
        """The OPENCOBOT_READONLY override, read directly.

        Mirrors ``policy.engine._env_readonly_override`` (same variable
        name and truthy/falsy sets) so the status fallback below keeps
        its exact semantics without importing ``policy.engine``.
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

    def _tool_level(self, tool_name: str) -> int:
        """Registered permission level of a tool (0 when unknown)."""
        for tool in self.tools():
            if tool.get("name") == tool_name:
                try:
                    return int(tool.get("level", 0))
                except (TypeError, ValueError):
                    return 0
        return 0

    def status(self) -> dict:
        # Reachability is a real answer on the live transport, not
        # the mere existence of a socket file: on Windows the daemon
        # and policyd serve on named pipes and the .sock files never
        # exist, so the old .exists() checks always reported "not
        # running" there. A stale socket file with no listener behind
        # it now also correctly reports False on POSIX.
        from core.daemon import daemon_reachable  # lazy: heavy import
        from policy.client import policyd_reachable  # lazy: heavy import

        tools = self.tools()
        # Read-only / killed / audit count come from policyd when it
        # answers. When it does not, the status page must still load,
        # so these read the state files directly (read-only fallback,
        # mirroring the daemon's): the env override wins for the flag,
        # the killswitch file decides "killed". Writes never fall
        # back — they fail closed (see set_readonly / set_killed).
        client = self._policyd()
        if client is not None:
            try:
                info = client.readonly_info()
                policyd_status = client.status()
                readonly = bool(info["readonly"])
                readonly_source = str(info.get("source", "file"))
                killed = bool(policyd_status["killed"])
                audit_entries = int(policyd_status["audit_entries"])
            except Exception:
                client = None
        if client is None:
            override = self._readonly_env_override()
            if override is not None:
                readonly, readonly_source = override, "env"
            else:
                try:
                    data = json.loads(
                        (self.state_dir / "readonly.json").read_text()
                    )
                    readonly = bool(data.get("readonly", False))
                except (OSError, ValueError, AttributeError):
                    readonly = False
                readonly_source = "file"
            killed = (self.state_dir / "killswitch").exists()
            audit_entries = len(self.audit(limit=MAX_AUDIT_LIMIT * 10))
        return {
            "ok": True,
            "readonly": readonly,
            "readonly_source": readonly_source,
            "killed": killed,
            "tools": len(tools),
            "daemon_running": daemon_reachable(self.state_dir),
            # Key kept as "policyd_socket" (status API); its value is
            # now real reachability, not file existence.
            "policyd_socket": policyd_reachable(self.state_dir),
            "audit_entries": audit_entries,
            "providers": [p["name"] for p in self.providers()],
        }

    def tools(self) -> list[dict]:
        try:
            from core.runtime import Runtime  # type: ignore[import-not-found]

            return Runtime(self.state_dir, None).list_tools()
        except Exception:
            return []

    def approvals(self) -> list[dict]:
        from policy.engine import _read_json  # type: ignore[import-not-found]

        approvals = _read_json(self.state_dir / "approvals.json", [])
        return list(approvals) if isinstance(approvals, list) else []

    def approve(self, token_id: str, tool_name: str, level: int | None = None,
                args: dict | None = None, duration: int = 600) -> str:
        """Approve exactly one call (R-007): (token, tool, level, args).

        Via policyd (R-022). Raises when policyd is unreachable — the
        handler turns that into a 500 rather than recording an approval
        no policy process ever saw.
        """
        client = self._policyd()
        if client is None:
            from policy.client import PolicyUnavailable  # lazy

            raise PolicyUnavailable("policyd unavailable")
        return str(client.approve(token_id, tool_name, level, args, duration))

    def revoke_approval(self, approval_id: str) -> bool:
        """Remove an approval by id via policyd (R-022)."""
        client = self._policyd()
        if client is None:
            from policy.client import PolicyUnavailable  # lazy

            raise PolicyUnavailable("policyd unavailable")
        return bool(client.revoke_approval(approval_id))

    def audit(self, limit: int = 50) -> list[dict]:
        from policy.audit import AuditLog  # type: ignore[import-not-found]

        entries = AuditLog(self.state_dir / "audit.jsonl").read_all()
        return entries[-max(0, limit):]

    def set_readonly(self, enabled: bool) -> bool:
        """Persist the read-only flag via policyd (R-022).

        Raises when policyd is unreachable — the handler turns that
        into a 500 rather than writing readonly.json directly.
        """
        client = self._policyd()
        if client is None:
            from policy.client import PolicyUnavailable  # lazy

            raise PolicyUnavailable("policyd unavailable")
        return bool(client.set_readonly(bool(enabled)))

    def set_killed(self, killed: bool) -> bool:
        """Set/clear the kill switch via policyd (R-022).

        Raises when policyd is unreachable, like set_readonly.
        """
        client = self._policyd()
        if client is None:
            from policy.client import PolicyUnavailable  # lazy

            raise PolicyUnavailable("policyd unavailable")
        if killed:
            client.kill()
        else:
            client.unkill()
        return bool(client.status()["killed"])

    def providers(self) -> list[dict]:
        try:
            from core.model_gateway import Gateway  # type: ignore[import-not-found]

            gateway = Gateway()
        except Exception:
            return []
        return [_provider_record(c) for c in (gateway.configs or [])]

    def benchmark(self, provider_name: str | None = None) -> dict:
        """Run the benchmark against one configured provider.

        Raises BenchmarkUnavailable until core.benchmark exists, and
        ValueError when the named provider is not configured (never
        invents a provider).
        """
        try:
            from core.benchmark import run_benchmark  # type: ignore[import-not-found]
        except ImportError as exc:
            raise BenchmarkUnavailable(
                "benchmark support is not installed yet "
                "(core.benchmark, Phase 2 Worker B)"
            ) from exc
        from core.model_gateway import Gateway  # type: ignore[import-not-found]

        gateway = Gateway()
        configs = {c.name: c for c in (gateway.configs or [])}
        if provider_name is None:
            if not configs:
                raise ValueError("no gateway provider is configured")
            provider_name = next(iter(configs))
        if provider_name not in configs:
            raise ValueError(
                f"provider {provider_name!r} is not configured "
                "(see GET /api/providers)"
            )

        def call(prompt: str) -> str:
            complete = getattr(gateway, "complete", None)
            if callable(complete):
                result = complete("EXECUTOR", prompt, "public")
            else:
                result = gateway.chat(
                    "EXECUTOR", [{"role": "user", "content": prompt}], "public"
                )
            if isinstance(result, dict):
                if result.get("ok") is False:
                    raise RuntimeError(result.get("error") or "gateway call failed")
                return str(result.get("text") or "")
            return str(result or "")

        report = run_benchmark(call, name=provider_name)
        to_json = getattr(report, "to_json", None)
        if callable(to_json):
            data = to_json()
            return data if isinstance(data, dict) else {"report": data}
        return {"report": str(report)}

    # -- redesign: approvals inbox, tokens, models, runs ---------------
    def approve_with_hash(self, token_id: str, tool_name: str,
                          level: int | None = None, arg_hash: str = "",
                          duration: int = 600) -> str:
        """Re-approve exactly one denied call, by its argument hash.

        The inbox flow: the audit log stores only the hash, never raw
        args, so this is the only way to approve that exact call.
        Via policyd (R-022); raises PolicyUnavailable when policyd is
        down, and PolicyError when policyd rejects the request (e.g.
        a hash that argument_hash() could never produce).
        """
        client = self._policyd()
        if client is None:
            from policy.client import PolicyUnavailable  # lazy

            raise PolicyUnavailable("policyd unavailable")
        return str(client.approve_with_hash(
            token_id, tool_name, level, arg_hash,
            duration_seconds=duration))

    def issue_token(self, scope_folders: list[str], tools: list[str],
                    duration_seconds: int = 600) -> dict:
        """Mint a short-lived capability token via policyd (R-022).

        Returns the token as a plain dict (token_id, scope_folders,
        tools, network, expires_at, issued_at). Raises
        PolicyUnavailable when policyd is down.
        """
        client = self._policyd()
        if client is None:
            from policy.client import PolicyUnavailable  # lazy

            raise PolicyUnavailable("policyd unavailable")
        token = client.issue_token(list(scope_folders), list(tools),
                                   duration_seconds=duration_seconds)
        to_dict = getattr(token, "to_dict", None)
        if callable(to_dict):
            return dict(to_dict())
        return dict(token)

    def providers_enriched(self) -> list[dict]:
        """One dict per configured provider (same order as providers()).

        Adds reachability (one live probe per provider), daily/monthly
        usage vs budget, the roles assigned to the provider, and key
        status. Never includes a key value. A limit of None means
        unlimited (rendered as "no limit" by the page); in practice
        Gateway always supplies a numeric default budget.

        Reachability probes run in PARALLEL with a short timeout
        (PROVIDER_PING_TIMEOUT_SECONDS): the status page renders this
        on every load, and probing serially at the gateway's 2s
        default let two hung providers stall GET / past a 5s client
        timeout (CI on Windows, PR #68). A provider that needs longer
        than 1s to answer a loopback probe is reported unreachable,
        not waited on.
        """
        from core.key_store import (  # lazy
            key_exists,
            ui_key_storage_opted_in,
        )
        from core.model_gateway import (  # lazy
            DEFAULT_ROLE_ASSIGNMENT,
            Gateway,
        )

        try:
            gateway = Gateway(state_dir=self.state_dir)
            configs = list(gateway.configs or [])
        except Exception:
            return []
        roles_by_provider: dict[str, list[str]] = {}
        for role in DEFAULT_ROLE_ASSIGNMENT:
            try:
                name = gateway.role_info(role).get("provider")
            except Exception:
                continue
            if name:
                roles_by_provider.setdefault(str(name), []).append(role)
        # Reachability first, in parallel: Gateway.ping is stateless
        # per call (one fresh urllib request per provider), so probing
        # from worker threads is safe. A probe that raises is
        # unreachable, never fatal.
        reachable: dict[str, bool] = {}
        if configs:
            def _probe(config):  # noqa: ANN001, ANN202
                try:
                    return bool(gateway.ping(
                        config, timeout=PROVIDER_PING_TIMEOUT_SECONDS))
                except Exception:
                    return False

            with concurrent.futures.ThreadPoolExecutor(
                    max_workers=min(len(configs), 8)) as pool:
                futures = {pool.submit(_probe, c): c for c in configs}
                for fut in concurrent.futures.as_completed(futures):
                    cfg = futures[fut]
                    try:
                        reachable[cfg.name] = bool(fut.result())
                    except Exception:
                        reachable[cfg.name] = False
        enriched = []
        for config in configs:
            record = _provider_record(config)
            name = record["name"]
            # is_local_only is a property on ProviderConfig.
            local_flag = getattr(config, "is_local_only", False)
            record["local"] = bool(
                local_flag() if callable(local_flag) else local_flag)
            record["reachable"] = reachable.get(name, False)
            try:
                record["daily_usage"] = int(gateway.budget_usage(name))
                record["monthly_usage"] = int(
                    gateway.monthly_budget_usage(name))
                record["daily_limit"] = gateway.budget_limit(name)
                record["monthly_limit"] = gateway.monthly_budget_limit(name)
            except Exception:
                record["daily_usage"] = 0
                record["monthly_usage"] = 0
                record["daily_limit"] = None
                record["monthly_limit"] = None
            record["roles"] = roles_by_provider.get(name, [])
            if record["local"]:
                record["key_status"] = "local"
            elif (getattr(config, "api_key_env", None)
                    and os.environ.get(config.api_key_env)):
                record["key_status"] = "env"
            elif (ui_key_storage_opted_in()
                    and key_exists(self.state_dir, name)):
                # A key file on disk counts as "stored" only while
                # the opt-in is on: while it is off the gateway does
                # not read the file, so the provider has no usable
                # key and the status must not claim otherwise.
                record["key_status"] = "stored"
            else:
                record["key_status"] = "missing"
            enriched.append(record)
        return enriched

    def orchestrator_config(self) -> dict:
        """Read the gateway orchestrator section (read-only).

        Returns {"architect": <name or None>, "workers": [...]}.
        Raises ValueError when the config file is malformed.
        """
        from core.orchestrator import load_orchestrator_config  # lazy

        return load_orchestrator_config()

    def set_orchestrator_config(self, architect: str | None,
                                workers: list[str]) -> dict:
        """Set the architect + worker models (trusted config writer).

        Provider names are validated against the configured providers
        first (ValueError on an unknown name, before anything is
        written); the write itself goes through
        ui.gateway_config.write_orchestrator_config (atomic, 0600,
        .bak, validated with both loaders).
        """
        from ui.gateway_config import write_orchestrator_config  # lazy

        names = {p["name"] for p in self.providers()}
        if architect is not None and architect not in names:
            raise ValueError(
                f"unknown provider for architect: {architect!r} "
                "(see GET /api/providers)")
        unknown = [w for w in workers if w not in names]
        if unknown:
            raise ValueError(
                f"unknown provider(s) for workers: {unknown!r} "
                "(see GET /api/providers)")
        return write_orchestrator_config(architect, list(workers))

    def add_provider(self, entry: dict, api_key: str | None = None) -> dict:
        """Add (or replace) one gateway provider entry.

        The entry is validated first (mirroring the writer's checks:
        non-empty name, no key-carrying field, string fields, valid
        egress, plus the loader rules that a new name needs a kind
        and the kind must be one the loader knows) so a bad entry
        never stores a key. The key, when
        given, is stored FIRST via core.key_store (0600 file under
        <state-dir>/secrets/) so a key-store failure leaves no
        half-configured provider; then ui.gateway_config
        .write_provider_entry publishes the entry atomically.
        Returns {"provider": <written record>, "key_stored": bool}.
        The key itself is never returned, logged or echoed.

        Opt-in (audit PR3): storing a pasted key needs the ADR-013
        opt-in (``OPENCOBOT_ALLOW_UI_KEY_STORAGE``). While it is off
        (the default -- ADR-013 is still Proposed and contradicts
        SECURITY.md invariant 6), a pasted key is refused with
        ValueError and NOTHING is written: no key file, no provider
        entry. Adding a provider with no key (the env-var way) still
        works while the opt-in is off.
        """
        from core.key_store import store_key, ui_key_storage_opted_in  # lazy
        from ui.gateway_config import write_provider_entry  # lazy

        if not isinstance(entry, dict):
            raise ValueError("provider entry must be a dict")
        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("provider entry needs a non-empty string 'name'")
        for field in ("api_key", "key", "secret", "token"):
            if field in entry:
                raise ValueError(
                    f"provider entry must not carry a '{field}' value "
                    "(keys live in <state-dir>/secrets/, never in "
                    "gateway.json -- use 'api_key_env' to name the env var)"
                )
        for field in ("kind", "base_url", "model", "api_key_env"):
            if field in entry and not isinstance(entry[field], str):
                raise ValueError(
                    f"provider entry {field!r} must be a string")
        if "egress" in entry and entry["egress"] not in (
                "local-only", "cloud-backed"):
            raise ValueError(
                "provider entry 'egress' must be 'local-only' or "
                "'cloud-backed'")
        # Mirror the loader rule that would otherwise fail inside
        # write_provider_entry AFTER the key was stored (leaving an
        # orphan key file): a kind is required unless the name is one
        # of the DEFAULT providers (a kind-less entry for any other
        # name raises in load_gateway_configs, even when the name
        # already exists in the file). The defaults are what the
        # loader returns with no config file at all.
        from core.model_gateway import load_gateway_configs  # lazy

        default_names = {c.name for c in load_gateway_configs(
            "/definitely/not/a/gateway.json")}
        if name.strip() not in default_names and not entry.get("kind"):
            raise ValueError(
                "a provider entry needs a 'kind' "
                "('ollama', 'openai-compatible', 'cloud' or 'cli') "
                "unless it overrides a default provider")
        if entry.get("kind") not in (
                None, "ollama", "openai-compatible", "cloud", "cli"):
            raise ValueError(
                f"unknown provider kind: {entry.get('kind')!r}")
        if isinstance(api_key, str) and api_key.strip() \
                and not ui_key_storage_opted_in():
            # ADR-013 is still Proposed and contradicts SECURITY.md
            # invariant 6 (secrets only in the OS keychain): pasting
            # a key into a 0600 file is refused until the maintainer
            # opts in (OPENCOBOT_ALLOW_UI_KEY_STORAGE=1). Refuse the
            # whole request -- storing the entry without its key
            # would silently leave a provider that cannot authenticate.
            raise ValueError(
                "storing a pasted API key needs the opt-in "
                "OPENCOBOT_ALLOW_UI_KEY_STORAGE=1: ADR-013 (file key "
                "storage) is still Proposed and conflicts with "
                "SECURITY.md invariant 6 (secrets only in the OS "
                "keychain). Add the provider without a key and set "
                "the env var instead, or enable the opt-in and retry")
        key_stored = False
        if isinstance(api_key, str) and api_key.strip():
            store_key(self.state_dir, name.strip(), api_key)
            key_stored = True
        written = write_provider_entry(entry)
        return {"provider": written, "key_stored": key_stored}

    def runs(self) -> list[dict]:
        """Last orchestrator run per project, newest first (read-only).

        Scans Memory for ``orchestrator:<project>:last_run`` keys;
        no daemon needed. Each item: project, run_id, task, ts,
        summary (ok/run_id/task/sensitivity/integrated/done/failed/
        queued/needs_approval/conflict_lost/error/subtasks[]).
        """
        from core.memory import Memory  # lazy

        memory = Memory(self.state_dir)
        found = []
        for key in memory.list_keys():
            if not key.startswith("orchestrator:"):
                continue
            if not key.endswith(":last_run"):
                continue
            parts = key.split(":")
            project = parts[1] if len(parts) >= 3 and parts[1] else key
            record = memory.get(key)
            if not isinstance(record, dict):
                continue
            summary = record.get("summary")
            found.append({
                "project": project,
                "run_id": record.get("run_id"),
                "task": record.get("task"),
                "ts": record.get("ts"),
                "summary": summary if isinstance(summary, dict) else {},
            })
        found.sort(key=lambda r: str(r.get("ts") or ""), reverse=True)
        return found

    def _daemon_request(self, op: str, timeout: float = 3.0,
                        **fields) -> dict | None:
        """Send one arbitrary request dict to the daemon.

        Mirrors core.daemon.query_daemon (same transport + auth from
        the state dir) but carries extra fields, which query_daemon
        cannot. Returns the reply dict, or None when the daemon is
        unreachable or the reply is invalid.
        """
        from core.daemon import _read_daemon_auth  # lazy
        from core.transport import (  # lazy
            DAEMON_PIPE_PATH,
            NamedPipeTransport,
            TransportNotAvailableError,
            UnixSocketTransport,
            decode_message,
            is_windows,
            send_message,
        )

        auth = _read_daemon_auth(self.state_dir)
        request = {"op": op, **fields}
        if auth:
            request["auth"] = auth
        try:
            if is_windows():
                stream = NamedPipeTransport(DAEMON_PIPE_PATH).connect()
            else:
                sock_path = self.state_dir / "daemon.sock"
                if not sock_path.exists():
                    return None
                stream = UnixSocketTransport(
                    sock_path, timeout=timeout).connect()
        except (TransportNotAvailableError, OSError):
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

    def retry_run(self, run_id: str,
                  sensitivity: str | None = None) -> dict | None:
        """Ask the daemon to re-run a run's queued subtasks.

        Returns the daemon's reply dict ({"ok": True, "retry": ...}
        or {"ok": False, "error": ...}), or None when the daemon is
        unreachable. The daemon op needs policyd; a bad run_id or a
        down policyd comes back as ok False, not an exception.
        """
        fields: dict[str, str] = {"run_id": run_id}
        if sensitivity is not None:
            fields["sensitivity"] = sensitivity
        return self._daemon_request("orchestrator_retry", **fields)

    def pending_approvals(self) -> list[dict]:
        """Denied calls still waiting for a human, newest first.

        Audit ``policy_decision`` entries with needs_approval true
        and allowed false, deduped by (token_id, tool, level,
        arg_hash), EXCLUDING any entry for which a live approval
        already exists (a record in approvals.json with the same
        token_id/tool/level/arg_hash and expires_at in the future).
        Each item: token_id, tool, level, arg_hash, ts, reason, seq.
        Read-only: the approvals file is read, never written.
        """
        entries = self.audit(limit=MAX_AUDIT_LIMIT * 10)
        now = time.time()
        live: set[tuple] = set()
        for approval in self.approvals():
            try:
                expires_at = float(approval.get("expires_at", 0) or 0)
            except (TypeError, ValueError):
                expires_at = 0
            if expires_at > now:
                live.add((
                    str(approval.get("token_id")),
                    str(approval.get("tool_name")),
                    approval.get("level"),
                    str(approval.get("arg_hash")),
                ))
        seen: set[tuple] = set()
        pending = []
        for entry in reversed(entries):
            if entry.get("type") != "policy_decision":
                continue
            if not entry.get("needs_approval"):
                continue
            if entry.get("allowed"):
                continue
            token_id = entry.get("token_id")
            tool = entry.get("tool")
            arg_hash = entry.get("arg_hash")
            if not token_id or not tool or not isinstance(arg_hash, str):
                continue
            key = (str(token_id), str(tool), entry.get("level"), arg_hash)
            if key in seen:
                continue
            seen.add(key)
            if key in live:
                continue
            pending.append({
                "token_id": str(token_id),
                "tool": str(tool),
                "level": entry.get("level"),
                "arg_hash": arg_hash,
                "ts": entry.get("ts"),
                "reason": entry.get("reason", ""),
                "seq": entry.get("seq"),
            })
        return pending


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

# Shared page styling for the status / token / benchmark pages.
# Plain CSS, no external file, no JavaScript. (The literal strings
# "<script" and "cdn" must never appear in any page this UI serves:
# tests/test_webui.py asserts that for the status page.)
_PAGE_CSS = """<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;max-width:960px;margin:0 auto;padding:16px 20px 40px;color:#222;background:#f7f5f0;line-height:1.5}
h1{font-size:28px;margin:0 0 4px}
h2{font-size:20px;margin:28px 0 8px;border-bottom:2px solid #e0dcd2;padding-bottom:4px}
h3{font-size:16px;margin:0 0 6px}
p.lede{color:#555;margin-top:0}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:12px 0}
.card{background:#fff;border:1px solid #ddd6c8;border-radius:10px;padding:12px 14px;min-width:150px;flex:1}
.card .label{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:#777}
.card .value{font-size:20px;font-weight:700;margin-top:2px}
.card .note{font-size:13px;color:#666;margin-top:2px}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:13px;font-weight:700}
.pill-green{background:#dcf2e3;color:#1d5c2e}
.pill-amber{background:#fdf0d3;color:#7a5200}
.pill-red{background:#fbe3e1;color:#8c1d18}
.pill-grey{background:#eceae6;color:#555}
table{border-collapse:collapse;width:100%;background:#fff}
th,td{border:1px solid #ddd6c8;padding:8px 10px;text-align:left;vertical-align:top;font-size:14px}
th{background:#f0ede6}
input,select{font:inherit;padding:6px 8px;border:1px solid #bbb;border-radius:6px;max-width:100%}
input[type=submit],button{font:inherit;font-weight:700;padding:8px 16px;border-radius:8px;border:1px solid #2f6f3e;background:#2f6f3e;color:#fff;cursor:pointer}
input[type=submit].danger{background:#8c1d18;border-color:#8c1d18}
label{display:block;margin:6px 0}
label .hint{color:#666;font-size:13px}
.muted{color:#666;font-size:13px}
.box{background:#fff;border:1px solid #ddd6c8;border-radius:10px;padding:12px 14px;margin:10px 0}
.feed{list-style:none;padding:0}
.feed li{background:#fff;border:1px solid #ddd6c8;border-radius:8px;padding:8px 12px;margin:6px 0}
code{background:#f0ede6;padding:1px 5px;border-radius:4px}
pre{background:#fff;border:1px solid #ddd6c8;border-radius:8px;padding:12px;overflow:auto}
footer{margin-top:32px;color:#666;font-size:14px}
</style>"""


def _human_time(value) -> str:
    """Short display time for an ISO-8601 string or an epoch float."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return time.strftime("%Y-%m-%d %H:%M",
                                 time.localtime(float(value)))
        except (OverflowError, OSError, ValueError):
            return str(value)
    if isinstance(value, str) and value.strip():
        text = value.strip()
        if "T" in text:
            return text.replace("T", " ", 1)[:16]
        return text[:16]
    return "unknown time"


def _expiry_label(expires_at) -> str:
    """Countdown text for an approval expiry ("expires in 9m" / "expired")."""
    try:
        remaining = float(expires_at) - time.time()
    except (TypeError, ValueError):
        return "expiry unknown"
    if remaining <= 0:
        return "expired"
    if remaining < 60:
        return f"expires in {int(remaining)}s"
    if remaining < 3600:
        return f"expires in {int(remaining // 60)}m"
    if remaining < 86400:
        return f"expires in {int(remaining // 3600)}h"
    return f"expires in {int(remaining // 86400)}d"


def _is_hex_hash(value) -> bool:
    """True for a 64-char lowercase hex digest (argument_hash output)."""
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def _coerce_tool_arg(value: str, prop_type: str):
    """Coerce one L3 form-field value to its schema property's type.

    Strings pass through; integer/number parse; booleans accept
    true/false/1/0/yes/no/on/off; array/object parse as JSON.
    Raises ValueError on a value that cannot be coerced.
    """
    if prop_type == "integer":
        return int(value)
    if prop_type == "number":
        return float(value)
    if prop_type == "boolean":
        text = value.strip().lower()
        if text in ("1", "true", "yes", "on"):
            return True
        if text in ("0", "false", "no", "off"):
            return False
        raise ValueError(f"not a boolean: {value!r}")
    if prop_type in ("array", "object"):
        parsed = json.loads(value)
        if prop_type == "array" and not isinstance(parsed, list):
            raise ValueError("expected a JSON array")
        if prop_type == "object" and not isinstance(parsed, dict):
            raise ValueError("expected a JSON object")
        return parsed
    return value


def _login_form_html() -> str:
    return """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>OpenCobot — sign in</title></head>
<body>
<h1>OpenCobot</h1>
<p>This UI runs on localhost only. Paste the daemon auth token
(<code>daemon.auth</code> in the state dir) to continue.</p>
<form method="post" action="/login">
<label>Token: <input type="password" name="token" size="70"></label>
<input type="submit" value="Sign in">
</form>
</body></html>
"""


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    backend: WebUIBackend  # set by create_server
    auth_token: str  # set by create_server
    session_store: SessionStore  # set by create_server
    login_limiter: LoginRateLimiter | None = None  # set by create_server

    # -- plumbing ------------------------------------------------------
    def log_message(self, *args):  # keep test/server output quiet
        pass

    def _send(self, status: int, body: bytes, content_type: str,
              extra_headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in extra_headers or []:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, payload: dict,
                   extra_headers: list[tuple[str, str]] | None = None) -> None:
        self._send(status, json.dumps(payload).encode("utf-8"),
                   "application/json", extra_headers)

    def _send_html(self, status: int, body: str,
                   extra_headers: list[tuple[str, str]] | None = None) -> None:
        self._send(status, body.encode("utf-8"), "text/html; charset=utf-8",
                   extra_headers)

    # -- R-013 session auth ---------------------------------------------
    def _new_session(self) -> str:
        """Mint a random session id, valid for SESSION_MAX_AGE."""
        return self.session_store.mint()

    def _session_cookie_header(self, session_id: str) -> tuple[str, str]:
        return ("Set-Cookie",
                f"{SESSION_COOKIE}={session_id}; HttpOnly; SameSite=Lax; "
                f"Path=/; Max-Age={SESSION_MAX_AGE}")

    def _clear_session_cookie_header(self) -> tuple[str, str]:
        return ("Set-Cookie",
                f"{SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")

    def _session_valid(self) -> bool:
        """True when the request carries a live session cookie.

        Expired sessions are dropped; a valid one gets its expiry
        refreshed (sliding 12h window) and the refresh is persisted.
        """
        raw = self.headers.get("Cookie") or ""
        try:
            cookie = SimpleCookie()
            cookie.load(raw)
        except Exception:
            return False
        morsel = cookie.get(SESSION_COOKIE)
        if morsel is None or not morsel.value:
            return False
        return self.session_store.touch(morsel.value)

    def _invalidate_session(self) -> None:
        raw = self.headers.get("Cookie") or ""
        try:
            cookie = SimpleCookie()
            cookie.load(raw)
        except Exception:
            return
        morsel = cookie.get(SESSION_COOKIE)
        if morsel is not None and morsel.value:
            self.session_store.invalidate(morsel.value)

    def _header_token_matches(self) -> bool:
        """True when a Bearer / X-OpenCobot-Auth header carries the token.

        Headers only: the daemon token is never accepted from a URL
        query parameter, a form field on an API call, or any other
        place where it would land in browser history or logs (R-013).
        """
        auth = self.headers.get("Authorization") or ""
        if auth.startswith("Bearer "):
            if secrets.compare_digest(auth[7:].strip(), self.auth_token):
                return True
        header_token = self.headers.get("X-OpenCobot-Auth") or ""
        if header_token:
            if secrets.compare_digest(header_token.strip(), self.auth_token):
                return True
        return False

    def _is_authenticated(self) -> bool:
        return self._session_valid() or self._header_token_matches()

    # -- R-025 Origin allowlist ----------------------------------------
    def _origin_allowed(self) -> bool:
        """True when a state-changing request's Origin is the UI itself.

        No Origin header (curl, scripts, non-browser clients) is
        allowed: only a browser sends Origin, and a missing one
        cannot be a cross-site browser request. An Origin that
        parses to this UI's own http://127.0.0.1:<port> or
        http://localhost:<port> is allowed. Anything else — a
        foreign site, the right host on the wrong port, https, or an
        unparseable value — is cross-site and rejected (fail closed).
        The port compared is the port this server actually listens
        on (``server_address[1]``), so an ephemeral test port works
        the same as the default 8765.
        """
        origin = self.headers.get("Origin")
        if not origin:
            return True
        try:
            split = urllib.parse.urlsplit(origin)
            if split.scheme != "http":
                return False
            if split.hostname not in ("127.0.0.1", "localhost"):
                return False
            return split.port == self.server.server_address[1]
        except ValueError:
            return False

    def _reject_cross_origin(self) -> None:
        """403 for a cross-origin state-changing request (R-025).

        Logs the attempt (path without query — the query string is
        never logged, it could carry a token in an old client).
        """
        logger.warning(
            "web UI: rejected cross-origin %s %s from Origin %r (client %s)",
            self.command, self.path.split("?")[0],
            self.headers.get("Origin") or "", self.client_address[0],
        )
        self._send_json(403, {"ok": False,
                              "error": "cross-origin request rejected"})

    def _read_body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b""
        if not raw:
            return {}
        content_type = self.headers.get("Content-Type") or ""
        if "application/json" in content_type:
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else {}
            except ValueError:
                return {}
        parsed_qs = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
        # A field posted once is a plain string (every existing
        # caller relies on that); a field posted several times (e.g.
        # the workers checkboxes) is a list, so no value is lost.
        return {k: (v[0] if len(v) == 1 else v)
                for k, v in parsed_qs.items() if v}

    def _wants_html(self) -> bool:
        return "text/html" in (self.headers.get("Accept") or "")

    def _after_post(self, payload: dict) -> None:
        """Browser form posts redirect back to /; API clients get JSON.

        The redirect never carries a token: the browser is already
        authenticated by its session cookie (R-013).
        """
        if self._wants_html():
            self.send_response(303)
            self.send_header("Location", "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send_json(200, payload)

    def _unauthorized(self, query: dict) -> None:
        if self.path.split("?")[0] == "/" and self.command == "GET":
            self._send_html(401, _login_form_html())
        else:
            self._send_json(401, {"ok": False, "error": "unauthorized"})

    # -- routing -------------------------------------------------------
    def do_GET(self):
        split = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(split.query)
        if not self._is_authenticated():
            self._unauthorized(query)
            return
        path = split.path
        try:
            if path == "/":
                self._send_html(200, self._status_page())
            elif path == "/api/status":
                self._send_json(200, self.backend.status())
            elif path == "/api/tools":
                self._send_json(200, {"ok": True, "tools": self.backend.tools()})
            elif path == "/api/approvals":
                self._send_json(200, {"ok": True,
                                      "approvals": self.backend.approvals()})
            elif path == "/api/audit":
                try:
                    limit = int(query.get("limit", ["50"])[0])
                except ValueError:
                    limit = 50
                limit = max(1, min(MAX_AUDIT_LIMIT, limit))
                self._send_json(200, {"ok": True,
                                      "entries": self.backend.audit(limit)})
            elif path == "/api/providers":
                # Enriched records, same order/names as providers():
                # the existing keys (name/kind/egress/model/...) are
                # unchanged, reachability/usage/roles/key status added.
                self._send_json(200, {"ok": True,
                                      "providers": self.backend.providers_enriched()})
            elif path == "/api/runs":
                self._send_json(200, {"ok": True,
                                      "runs": self.backend.runs()})
            elif path == "/api/benchmark":
                provider = query.get("provider", [None])[0]
                try:
                    report = self.backend.benchmark(provider)
                except BenchmarkUnavailable as exc:
                    self._send_json(501, {"ok": False, "error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(404, {"ok": False, "error": str(exc)})
                    return
                if self._wants_html():
                    self._send_html(200, self._benchmark_page(report))
                    return
                self._send_json(200, {"ok": True, **report})
            else:
                self._send_json(404, {"ok": False, "error": "not found"})
        except Exception as exc:
            self._send_json(500, {"ok": False, "error": f"handler error: {exc}"})

    def do_POST(self):
        # R-025: Origin allowlist first -- before auth, before the
        # body, and before the login limiter, so a cross-site page
        # can neither change state nor burn the victim's login budget
        # (that would be a trivial lockout). PUT/DELETE are not
        # implemented (BaseHTTPRequestHandler answers 501), so POST is
        # the only state-changing method to check.
        if not self._origin_allowed():
            self._reject_cross_origin()
            return
        split = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(split.query)
        body = self._read_body()
        path = split.path
        # -- sign-in / sign-out (R-013) ---------------------------------
        if path == "/login":
            # R-025: throttle failed logins per client IP. The check
            # runs before the token comparison, so a correct token
            # presented while throttled still gets 429 -- the window
            # must expire first.
            ip = self.client_address[0]
            limiter = self.login_limiter
            retry_after = limiter.retry_after(ip) if limiter is not None else 0
            if retry_after > 0:
                logger.warning(
                    "web UI: login throttled for %s (retry after %ds)",
                    ip, retry_after,
                )
                self._send_json(
                    429, {"ok": False,
                          "error": "too many failed login attempts"},
                    [("Retry-After", str(retry_after))],
                )
                return
            # The only place a token in a request body is accepted: a
            # single login exchange that mints a session cookie. The
            # token is compared in constant time and never echoed back
            # or put in a URL.
            supplied = body.get("token")
            if isinstance(supplied, str) and supplied and secrets.compare_digest(
                supplied, self.auth_token
            ):
                if limiter is not None:
                    limiter.record_success(ip)
                session_id = self._new_session()
                if self._wants_html():
                    self.send_response(303)
                    self.send_header("Location", "/")
                    self.send_header(
                        *self._session_cookie_header(session_id))
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self._send_json(
                        200, {"ok": True},
                        [self._session_cookie_header(session_id)])
            else:
                # Never log the supplied token -- only that a login
                # failed, and how many failures this IP has in the
                # window.
                if limiter is not None:
                    failures = limiter.record_failure(ip)
                    logger.warning(
                        "web UI: failed login from %s (%d/%d in window)",
                        ip, failures, limiter.max_failures,
                    )
                self._unauthorized(query)
            return
        if path == "/logout":
            if not self._is_authenticated():
                self._unauthorized(query)
                return
            self._invalidate_session()
            if self._wants_html():
                self.send_response(303)
                self.send_header("Location", "/")
                self.send_header(*self._clear_session_cookie_header())
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self._send_json(
                    200, {"ok": True},
                    [self._clear_session_cookie_header()])
            return
        # -- everything else needs a session cookie or header token ----
        if not self._is_authenticated():
            self._unauthorized(query)
            return
        try:
            if path == "/api/readonly":
                raw = body.get("enabled", body.get("readonly"))
                if isinstance(raw, str):
                    raw = raw.strip().lower() in ("1", "true", "yes", "on")
                if not isinstance(raw, bool):
                    self._send_json(400, {"ok": False,
                                          "error": "POST /api/readonly needs enabled: true/false"})
                    return
                value = self.backend.set_readonly(raw)
                self._after_post({"ok": True, "readonly": value})
            elif path == "/api/kill":
                raw = body.get("killed", True)
                if isinstance(raw, str):
                    raw = raw.strip().lower() in ("1", "true", "yes", "on")
                killed = self.backend.set_killed(bool(raw))
                self._after_post({"ok": True, "killed": killed})
            elif path == "/api/approvals/by-hash":
                # Inbox flow: approve one denied call from its argument
                # hash (raw args were never stored). A bad hash is a
                # 400, never a recorded approval.
                from policy.client import PolicyError  # lazy

                token_id = body.get("token_id")
                tool_name = body.get("tool_name")
                arg_hash = body.get("arg_hash")
                if not (isinstance(token_id, str) and token_id.strip()
                        and isinstance(tool_name, str) and tool_name.strip()):
                    self._send_json(400, {"ok": False,
                                          "error": "approve by hash needs token_id and tool_name"})
                    return
                if not _is_hex_hash(arg_hash):
                    self._send_json(400, {"ok": False,
                                          "error": "arg_hash must be a 64-character lowercase hex digest"})
                    return
                level_raw = body.get("level")
                try:
                    level = (int(level_raw) if level_raw is not None
                             else self.backend._tool_level(tool_name))
                except (TypeError, ValueError):
                    level = self.backend._tool_level(tool_name)
                try:
                    duration = int(body.get("duration_seconds", 600))
                except (TypeError, ValueError):
                    duration = 600
                try:
                    new_id = self.backend.approve_with_hash(
                        token_id.strip(), tool_name.strip(), level,
                        arg_hash, duration)
                except PolicyError as exc:
                    # policyd turns the engine's ValueError into
                    # "bad request: arg_hash ..." -- a bad request,
                    # not a server error.
                    if "arg_hash" in str(exc):
                        self._send_json(400, {"ok": False, "error": str(exc)})
                        return
                    raise
                self._after_post({"ok": True, "approval_id": new_id,
                                  "token_id": token_id, "tool_name": tool_name,
                                  "level": level})
            elif path == "/api/tokens":
                # L3 per-tool flow: mint a token AND record the
                # approval for that exact call in one handler. The
                # token is shown only in this response (HTML page or
                # JSON); a redirect would lose it. Never logged.
                tool_name = body.get("tool_name")
                if not isinstance(tool_name, str) or not tool_name.strip():
                    self._send_json(400, {"ok": False,
                                          "error": "POST /api/tokens needs tool_name"})
                    return
                tool_name = tool_name.strip()
                tool = next(
                    (t for t in self.backend.tools()
                     if t.get("name") == tool_name), None)
                if tool is None:
                    self._send_json(400, {"ok": False,
                                          "error": f"unknown tool: {tool_name}"})
                    return
                args: dict = {}
                if "args" in body:
                    raw_args = body.get("args")
                    if isinstance(raw_args, dict):
                        args = raw_args
                    elif isinstance(raw_args, str) and raw_args.strip():
                        try:
                            parsed = json.loads(raw_args)
                        except ValueError:
                            self._send_json(400, {"ok": False,
                                                  "error": "args must be a JSON object"})
                            return
                        if not isinstance(parsed, dict):
                            self._send_json(400, {"ok": False,
                                                  "error": "args must be a JSON object"})
                            return
                        args = parsed
                else:
                    # Browser L3 form: arg_<name> fields, coerced by
                    # the tool's JSON Schema property types.
                    schema = tool.get("schema") or {}
                    if not isinstance(schema, dict):
                        schema = {}
                    props = schema.get("properties") or {}
                    if not isinstance(props, dict):
                        props = {}
                    required = schema.get("required") or []
                    if not isinstance(required, list):
                        required = []
                    for key, value in body.items():
                        if not key.startswith("arg_"):
                            continue
                        if not isinstance(value, str) or not value.strip():
                            continue
                        name = key[4:]
                        if name not in props:
                            continue
                        spec = props[name]
                        prop_type = (spec.get("type", "string")
                                     if isinstance(spec, dict) else "string")
                        try:
                            args[name] = _coerce_tool_arg(value, prop_type)
                        except ValueError as exc:
                            self._send_json(400, {"ok": False,
                                                  "error": f"arg {name}: {exc}"})
                            return
                    missing = [f for f in required if f not in args]
                    if missing:
                        self._send_json(400, {"ok": False,
                                              "error": "missing required arg(s): "
                                                       + ", ".join(missing)})
                        return
                scope = body.get("scope_folders", body.get("scope"))
                if isinstance(scope, list):
                    scope_folders = [str(s).strip() for s in scope
                                     if str(s).strip()]
                elif isinstance(scope, str) and scope.strip():
                    scope_folders = [scope.strip()]
                else:
                    scope_folders = [os.getcwd()]
                try:
                    duration = int(body.get("duration_seconds", 600))
                except (TypeError, ValueError):
                    self._send_json(400, {"ok": False,
                                          "error": "duration_seconds must be a number of seconds"})
                    return
                if duration <= 0:
                    self._send_json(400, {"ok": False,
                                          "error": "duration_seconds must be positive"})
                    return
                level = self.backend._tool_level(tool_name)
                token = self.backend.issue_token(
                    scope_folders, [tool_name], duration)
                approval_id = self.backend.approve(
                    token["token_id"], tool_name, level, args, duration)
                if self._wants_html():
                    self._send_html(200, self._token_page(
                        token, approval_id, tool_name, level))
                else:
                    self._send_json(200, {"ok": True, "token": token,
                                          "approval_id": approval_id,
                                          "tool_name": tool_name,
                                          "level": level})
            elif path == "/api/gateway/orchestrator":
                architect = body.get("architect")
                if architect is None or (isinstance(architect, str)
                                         and not architect.strip()):
                    architect = None
                elif isinstance(architect, str):
                    architect = architect.strip()
                else:
                    self._send_json(400, {"ok": False,
                                          "error": "architect must be a provider name"})
                    return
                workers_raw = body.get("workers", [])
                if isinstance(workers_raw, str):
                    workers = ([workers_raw.strip()]
                               if workers_raw.strip() else [])
                elif isinstance(workers_raw, list):
                    workers = [str(w).strip() for w in workers_raw
                               if str(w).strip()]
                else:
                    self._send_json(400, {"ok": False,
                                          "error": "workers must be provider names"})
                    return
                try:
                    result = self.backend.set_orchestrator_config(
                        architect, workers)
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                self._after_post({"ok": True, "orchestrator": result})
            elif path == "/api/gateway/providers":
                # Add a cloud model. The API key, when pasted, goes
                # to the 0600 key file only -- it is never part of
                # the entry, the response, or any log line.
                entry: dict = {}
                for field in ("name", "kind", "base_url", "model",
                              "egress", "api_key_env"):
                    value = body.get(field)
                    if isinstance(value, str) and value.strip():
                        entry[field] = value.strip()
                if "egress" not in entry:
                    entry["egress"] = "cloud-backed"
                api_key = body.get("api_key")
                if not isinstance(api_key, str) or not api_key.strip():
                    api_key = None
                if "name" not in entry:
                    self._send_json(400, {"ok": False,
                                          "error": "POST /api/gateway/providers needs a provider name"})
                    return
                try:
                    result = self.backend.add_provider(entry, api_key)
                except ValueError as exc:
                    # The message names field names only, never key
                    # material.
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                self._after_post({"ok": True,
                                  "provider": result["provider"],
                                  "key_stored": result["key_stored"]})
            elif path.startswith("/api/runs/") and path.endswith("/retry"):
                parts = [p for p in path.split("/") if p]
                if len(parts) != 4 or parts[3] != "retry":
                    self._send_json(404, {"ok": False, "error": "not found"})
                    return
                run_id = urllib.parse.unquote(parts[2])
                if not run_id:
                    self._send_json(404, {"ok": False, "error": "not found"})
                    return
                sensitivity = body.get("sensitivity")
                if (sensitivity is not None
                        and sensitivity not in ("public", "personal", "secret")):
                    self._send_json(400, {"ok": False,
                                          "error": "sensitivity must be public, personal or secret"})
                    return
                reply = self.backend.retry_run(
                    run_id,
                    sensitivity if isinstance(sensitivity, str) else None)
                if reply is None:
                    self._send_json(503, {"ok": False,
                                          "error": "daemon unreachable"})
                    return
                if self._wants_html():
                    # The page re-renders the run from memory, so a
                    # redirect keeps the browser on the status page.
                    self._after_post(reply)
                else:
                    self._send_json(200 if reply.get("ok") else 400, reply)
            elif path.startswith("/api/approvals/"):
                parts = [p for p in path.split("/") if p]
                # /api/approvals/{id}/approve|deny
                if len(parts) != 4 or parts[3] not in ("approve", "deny"):
                    self._send_json(404, {"ok": False, "error": "not found"})
                    return
                approval_id, action = parts[2], parts[3]
                if action == "deny":
                    if self.backend.revoke_approval(approval_id):
                        self._after_post({"ok": True, "revoked": approval_id})
                    else:
                        self._send_json(404, {"ok": False,
                                              "error": f"unknown approval: {approval_id}"})
                    return
                # approve: create from the body, or confirm an existing id.
                # R-007: the approval is bound to the exact level and
                # exact arguments in the body (level defaults to the
                # tool's registered level, args default to {}).
                token_id = body.get("token_id")
                tool_name = body.get("tool_name")
                if isinstance(token_id, str) and token_id and isinstance(tool_name, str) and tool_name:
                    try:
                        duration = int(body.get("duration_seconds", 600))
                    except (TypeError, ValueError):
                        duration = 600
                    raw_args = body.get("args")
                    args: dict = {}
                    if isinstance(raw_args, dict):
                        args = raw_args
                    elif isinstance(raw_args, str) and raw_args.strip():
                        try:
                            parsed = json.loads(raw_args)
                            args = parsed if isinstance(parsed, dict) else {}
                        except ValueError:
                            args = {}
                    level = body.get("level")
                    if level is None:
                        level = self.backend._tool_level(tool_name)
                    else:
                        try:
                            level = int(level)
                        except (TypeError, ValueError):
                            level = self.backend._tool_level(tool_name)
                    new_id = self.backend.approve(token_id, tool_name, level,
                                                  args, duration)
                    self._after_post({"ok": True, "approval_id": new_id,
                                      "token_id": token_id, "tool_name": tool_name,
                                      "level": level})
                elif any(a.get("id") == approval_id for a in self.backend.approvals()):
                    self._after_post({"ok": True, "approval_id": approval_id,
                                      "note": "approval already exists"})
                else:
                    self._send_json(400, {"ok": False,
                                          "error": "approve needs token_id and tool_name in the body, "
                                                   "or an existing approval id in the path"})
            else:
                self._send_json(404, {"ok": False, "error": "not found"})
        except Exception as exc:
            self._send_json(500, {"ok": False, "error": f"handler error: {exc}"})

    # -- status page ---------------------------------------------------
    def _status_page(self) -> str:
        status = self.backend.status()
        approvals = self.backend.approvals()
        entries = self.backend.audit(limit=50)
        tools = self.backend.tools()
        try:
            pending = self.backend.pending_approvals()
        except Exception:
            pending = []
        try:
            providers = self.backend.providers_enriched()
        except Exception:
            providers = []
        try:
            runs = self.backend.runs()
        except Exception:
            runs = []
        try:
            orch = self.backend.orchestrator_config()
        except Exception:
            orch = {"architect": None, "workers": []}
        esc = html.escape
        cwd = os.getcwd()

        def pill(text: str, kind: str) -> str:
            return f'<span class="pill pill-{kind}">{esc(text)}</span>'

        parts: list[str] = []
        parts.append("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">"
                     "<title>OpenCobot — status</title>" + _PAGE_CSS + "</head>\n<body>")
        parts.append("<h1>OpenCobot</h1>")
        parts.append("<p class=\"lede\">Your computer's control panel — "
                     "what the agent may do, what it is waiting on, and "
                     "what it did last. Everything here runs on this "
                     "machine only.</p>")

        # 1. Header + status cards -------------------------------------
        readonly = bool(status["readonly"])
        killed = bool(status["killed"])
        daemon = bool(status["daemon_running"])
        policyd = bool(status["policyd_socket"])
        parts.append("<div class=\"cards\">")
        parts.append("<div class=\"card\"><div class=\"label\">Agent "
                     "(daemon)</div><div class=\"value\">"
                     + pill("Running" if daemon else "Stopped",
                            "green" if daemon else "red")
                     + "</div></div>")
        parts.append("<div class=\"card\"><div class=\"label\">Safety "
                     "checker (policyd)</div><div class=\"value\">"
                     + pill("Reachable" if policyd else "Down",
                            "green" if policyd else "red")
                     + "</div><div class=\"note\">"
                     + ("Approvals go through policyd."
                        if policyd else "Approvals cannot be recorded "
                        "while policyd is down.")
                     + "</div></div>")
        parts.append("<div class=\"card\"><div class=\"label\">Read-only"
                     "</div><div class=\"value\">"
                     + pill("ON" if readonly else "OFF",
                            "green" if readonly else "grey")
                     + "</div><div class=\"note\">"
                     + ("the agent can only look, not change"
                        if readonly else "off — the agent may change "
                        "things when allowed")
                     + "</div></div>")
        parts.append("<div class=\"card\"><div class=\"label\">Kill switch"
                     "</div><div class=\"value\">"
                     + pill("ON" if killed else "OFF",
                            "red" if killed else "green")
                     + "</div><div class=\"note\">"
                     + ("everything is stopped until you turn this off"
                        if killed else "the agent can work normally")
                     + "</div></div>")
        parts.append(f"<div class=\"card\"><div class=\"label\">Tools"
                     f"</div><div class=\"value\">{status['tools']}</div>"
                     f"</div>")
        parts.append(f"<div class=\"card\"><div class=\"label\">Audit "
                     f"entries</div><div class=\"value\">"
                     f"{status['audit_entries']}</div></div>")
        parts.append("</div>")
        parts.append("<h2>Read-only</h2>")
        parts.append("<form method=\"post\" action=\"/api/readonly\">"
                     f"<input type=\"hidden\" name=\"enabled\" value=\""
                     f"{'false' if readonly else 'true'}\">"
                     f"<input type=\"submit\" value=\"Turn read-only "
                     f"{'OFF' if readonly else 'ON'}\"></form>")
        parts.append("<h2>Kill switch</h2>")
        parts.append("<form method=\"post\" action=\"/api/kill\">"
                     f"<input type=\"hidden\" name=\"killed\" value=\""
                     f"{'false' if killed else 'true'}\">"
                     f"<input type=\"submit\" value=\"Turn kill switch "
                     f"{'OFF' if killed else 'ON'}\"></form>")

        # 2. Waiting for you (approvals inbox) --------------------------
        parts.append("<h2>Waiting for you</h2>")
        parts.append("<p>If you do nothing, this stays blocked.</p>")
        if not pending:
            parts.append("<p>Nothing is waiting — the agent hasn't asked "
                         "for anything.</p>")
        for item in pending:
            parts.append("<div class=\"box\">")
            parts.append(f"<h3>The agent wants to run "
                         f"<code>{esc(item['tool'])}</code></h3>")
            parts.append(f"<p>Token: <code>{esc(item['token_id'])}</code>"
                         f" &middot; Level {esc(str(item['level']))}"
                         f" &middot; Asked: "
                         f"{esc(_human_time(item.get('ts')))}"
                         + (f"<br>Reason: {esc(str(item.get('reason', '')))}"
                            if item.get("reason") else "")
                         + f"<br>Call: <code>{esc(item['arg_hash'][:12])}"
                         f"…</code> (argument fingerprint — the exact "
                         f"call, not the arguments themselves)</p>")
            parts.append("<form method=\"post\" "
                         "action=\"/api/approvals/by-hash\">"
                         f"<input type=\"hidden\" name=\"token_id\" "
                         f"value=\"{esc(item['token_id'])}\">"
                         f"<input type=\"hidden\" name=\"tool_name\" "
                         f"value=\"{esc(item['tool'])}\">"
                         f"<input type=\"hidden\" name=\"level\" "
                         f"value=\"{esc(str(item['level']))}\">"
                         f"<input type=\"hidden\" name=\"arg_hash\" "
                         f"value=\"{esc(item['arg_hash'])}\">"
                         "<input type=\"hidden\" name=\"duration_seconds\" "
                         "value=\"600\">"
                         "<input type=\"submit\" value=\"Approve this one "
                         "call\"></form>")
            parts.append("<p class=\"muted\">Approving allows this one "
                         "call only, for 10 minutes. It does not approve "
                         "the tool in general.</p>")
            parts.append("</div>")

        # 3. Tools -------------------------------------------------------
        parts.append("<h2>Tools — what the agent can do</h2>")
        parts.append("<p>Approving does nothing on its own — the agent "
                     "needs the token shown after you approve.</p>")
        tool_rows = []
        for tool in tools:
            name = str(tool.get("name", ""))
            level = tool.get("level", 0)
            try:
                level_int = int(level)
            except (TypeError, ValueError):
                level_int = 0
            desc = str(tool.get("description", ""))
            if level_int < 3:
                action = ("No approval needed — allowed in scope")
            else:
                schema = tool.get("schema") or {}
                props = (schema.get("properties") or {}
                         if isinstance(schema, dict) else {})
                required = (schema.get("required") or []
                            if isinstance(schema, dict) else [])
                fields = []
                for prop, spec in props.items():
                    ptype = (spec.get("type", "string")
                             if isinstance(spec, dict) else "string")
                    placeholder = {
                        "integer": "0",
                        "number": "0",
                        "boolean": "true or false",
                        "array": "[\"item\"]",
                        "object": "{\"key\": \"value\"}",
                    }.get(ptype, "")
                    req_attr = (" required" if prop in required else "")
                    fields.append(
                        f"<label>{esc(prop)} <span class=\"hint\">"
                        f"({esc(ptype)}"
                        f"{' — required' if prop in required else ' — optional'}"
                        f")</span><br><input name=\"arg_{esc(prop)}\" "
                        f"size=\"40\""
                        + (f" placeholder=\"{esc(placeholder)}\""
                           if placeholder else "")
                        + req_attr + "></label>")
                fields.append(
                    "<label>How long should this approval last? "
                    "<span class=\"hint\">(seconds)</span><br>"
                    "<input name=\"duration_seconds\" value=\"600\" "
                    "size=\"6\"></label>")
                fields.append(
                    "<label>Which folder may it touch? "
                    "<span class=\"hint\">(scope folder)</span><br>"
                    f"<input name=\"scope_folders\" value=\"{esc(cwd)}\" "
                    "size=\"40\"></label>")
                action = (
                    "<form method=\"post\" action=\"/api/tokens\">"
                    f"<input type=\"hidden\" name=\"tool_name\" "
                    f"value=\"{esc(name)}\">"
                    + "".join(fields)
                    + "<input type=\"submit\" value=\"Approve + show "
                    "token\"></form>")
            tool_rows.append(
                f"<tr><td><code>{esc(name)}</code></td>"
                f"<td>L{esc(str(level_int))}</td>"
                f"<td>{esc(desc)}</td><td>{action}</td></tr>")
        parts.append("<table><tr><th>Tool</th><th>Level</th>"
                     "<th>What it does</th><th>Approval</th></tr>"
                     + "".join(tool_rows) + "</table>")
        parts.append("<h2>Approve a tool</h2>")
        parts.append("<p class=\"muted\">Manual form, for odd cases — "
                     "the tool forms above are the usual way.</p>")
        parts.append("<form method=\"post\" "
                     "action=\"/api/approvals/new/approve\">"
                     "<label>Token id: <input name=\"token_id\" size=\"40\">"
                     "</label>"
                     "<label>Tool: <input name=\"tool_name\" size=\"20\">"
                     "</label>"
                     "<label>Level: <input name=\"level\" size=\"3\"></label>"
                     "<label>Args (JSON): <input name=\"args\" size=\"40\" "
                     "value=\"{}\"></label>"
                     "<input type=\"submit\" value=\"Approve\"></form>")

        # 4. Models -------------------------------------------------------
        parts.append("<h2>Models</h2>")
        # ADR-013 opt-in (audit PR3): while it is off, the gateway
        # does not read key files and the key-paste field below is
        # disabled, so the page must not tell the user to paste one.
        from core.key_store import ui_key_storage_opted_in  # lazy

        key_optin = ui_key_storage_opted_in()
        if not providers:
            parts.append("<p>(no providers configured)</p>")
        for provider in providers:
            name = str(provider.get("name", ""))
            local = bool(provider.get("local"))
            reachable = bool(provider.get("reachable"))
            key_status = str(provider.get("key_status", "missing"))
            key_text = {
                "local": "No key needed — runs on this machine",
                "env": "Key from environment variable",
                "stored": "Key stored on this machine",
                "missing": ("No key — set the env var or paste one below"
                            if key_optin else
                            "No key — set the env var "
                            "(pasting a key is disabled, see below)"),
            }.get(key_status, key_status)
            key_kind = "amber" if key_status == "missing" else "green"
            daily = provider.get("daily_usage", 0)
            monthly = provider.get("monthly_usage", 0)
            daily_limit = provider.get("daily_limit")
            monthly_limit = provider.get("monthly_limit")
            daily_label = ("no limit" if daily_limit is None
                           else str(daily_limit))
            monthly_label = ("no limit" if monthly_limit is None
                             else str(monthly_limit))
            roles = provider.get("roles") or []
            parts.append("<div class=\"box\">")
            parts.append(f"<h3><code>{esc(name)}</code> "
                         + pill("local" if local else "cloud",
                                "green" if local else "grey")
                         + " "
                         + pill("Reachable" if reachable else "Not reachable",
                                "green" if reachable else "red")
                         + "</h3>")
            parts.append(f"<p>Model: <code>{esc(str(provider.get('model', '')))}</code>"
                         f" &middot; Kind: {esc(str(provider.get('kind', '')))}"
                         f" &middot; {esc(str(provider.get('egress', '')))}"
                         f"<br>Used today: {esc(str(daily))} / {esc(daily_label)}"
                         f" &middot; Used this month: {esc(str(monthly))} / "
                         f"{esc(monthly_label)}"
                         f"<br>Used by: {esc(', '.join(str(r) for r in roles)) if roles else '—'}"
                         f"<br>Key: {pill(key_text, key_kind)}</p>")
            parts.append("</div>")
        current_architect = orch.get("architect")
        current_workers = orch.get("workers") or []
        parts.append("<h3>Planner + workers</h3>")
        parts.append("<p>Current planner (architect): "
                     f"<strong>{esc(str(current_architect)) if current_architect else '— none —'}</strong>"
                     f" &middot; Current workers: "
                     f"<strong>{esc(', '.join(str(w) for w in current_workers)) if current_workers else '— none —'}</strong></p>")
        options = ["<option value=\"\">— no planner —</option>"]
        for provider in providers:
            pname = str(provider.get("name", ""))
            selected = (" selected"
                        if pname == current_architect else "")
            options.append(f"<option value=\"{esc(pname)}\"{selected}>"
                           f"{esc(pname)}</option>")
        checks = []
        for provider in providers:
            pname = str(provider.get("name", ""))
            checked = (" checked" if pname in current_workers else "")
            checks.append(f"<label><input type=\"checkbox\" "
                          f"name=\"workers\" value=\"{esc(pname)}\"{checked}> "
                          f"{esc(pname)}</label>")
        parts.append("<form method=\"post\" "
                     "action=\"/api/gateway/orchestrator\">"
                     "<label>The planner — strongest model recommended"
                     "<br><select name=\"architect\">"
                     + "".join(options) + "</select></label>"
                     + "".join(checks)
                     + "<input type=\"submit\" value=\"Save planner + "
                     "workers\"></form>")
        parts.append("<h3>Add a cloud model</h3>")
        # ADR-013 opt-in (audit PR3): the key-paste field is disabled
        # with a visible warning while the opt-in is off (the
        # default). The backend refuses a pasted key anyway
        # (add_provider raises), so disabling the field is the honest
        # UI face of the same gate, not the gate itself.
        if key_optin:
            key_field = ("<label>API key <input type=\"password\" "
                         "name=\"api_key\" size=\"40\"></label>")
            key_note = ("<p class=\"muted\">Prefer the env-var way: set "
                        "<code>OMNIROUTER_API_KEY</code> (or your "
                        "provider's var) before starting the daemon, then "
                        "restart it. If you paste a key here instead, it "
                        "is stored in a 0600 file on this machine only and "
                        "never shown again. That file storage is NOT the "
                        "OS keychain (ADR-013 is still Proposed) — it is "
                        "enabled here only because the "
                        "<code>OPENCOBOT_ALLOW_UI_KEY_STORAGE</code> "
                        "opt-in is on.</p>")
        else:
            key_field = ("<label>API key <input type=\"password\" "
                         "name=\"api_key\" size=\"40\" disabled></label>")
            key_note = ("<p class=\"muted\">Pasting an API key is "
                        "disabled: storing keys in a file (ADR-013) is "
                        "still Proposed and conflicts with SECURITY.md "
                        "invariant 6 — secrets live only in the OS "
                        "keychain. Until the maintainer accepts ADR-013, "
                        "set the provider's env var before starting the "
                        "daemon instead. To opt into file key storage, "
                        "start the daemon/UI with "
                        "<code>OPENCOBOT_ALLOW_UI_KEY_STORAGE=1</code>.</p>")
        parts.append("<form method=\"post\" "
                     "action=\"/api/gateway/providers\">"
                     "<label>Name <input name=\"name\" size=\"30\"></label>"
                     "<label>Kind <input name=\"kind\" size=\"30\" "
                     "placeholder=\"openai-compatible\"></label>"
                     "<label>Base URL <input name=\"base_url\" size=\"40\">"
                     "</label>"
                     "<label>Model <input name=\"model\" size=\"30\"></label>"
                     "<label>Egress <select name=\"egress\">"
                     "<option value=\"cloud-backed\" selected>"
                     "cloud-backed</option>"
                     "<option value=\"local-only\">local-only</option>"
                     "</select></label>"
                     "<label>API key env var <input name=\"api_key_env\" "
                     "size=\"30\" placeholder=\"OMNIROUTER_API_KEY\">"
                     "</label>"
                     + key_field
                     + key_note
                     + "<input type=\"submit\" value=\"Add model\"></form>")
        parts.append("<h3>Benchmark</h3>")
        bench_options = "".join(
            f"<option value=\"{esc(str(p.get('name', '')))}\">"
            f"{esc(str(p.get('name', '')))}</option>"
            for p in providers)
        parts.append("<form method=\"get\" action=\"/api/benchmark\">"
                     "<label>Provider <select name=\"provider\">"
                     + bench_options + "</select></label>"
                     "<input type=\"submit\" value=\"Run benchmark\"></form>"
                     "<p class=\"muted\">Runs against the live model — "
                     "it takes a little while, and never runs on page "
                     "load.</p>")

        # 5. Activity feed + approvals table -----------------------------
        parts.append("<h2>Activity</h2>")
        tool_desc = {str(t.get("name", "")): str(t.get("description", ""))
                     for t in tools}
        feed = [e for e in entries if e.get("type") == "tool_call"]
        feed = feed[-10:]
        if not feed:
            parts.append("<p>No tool calls yet.</p>")
        else:
            parts.append("<ul class=\"feed\">")
            for entry in reversed(feed):
                tool = str(entry.get("tool", ""))
                decision = entry.get("decision") or {}
                if not isinstance(decision, dict):
                    decision = {}
                allowed = bool(decision.get("allowed"))
                reason = str(decision.get("reason", ""))
                needs = bool(decision.get("needs_approval"))
                ok = bool(entry.get("ok"))
                verified = bool(entry.get("verified"))
                if allowed:
                    sentence = f"Ran <code>{esc(tool)}</code> — allowed"
                    sentence += (", verified" if verified
                                 else ", not verified")
                    if not ok:
                        sentence += ", but the run failed"
                else:
                    sentence = f"Tried <code>{esc(tool)}</code> — denied"
                    if needs:
                        sentence += ", needs approval"
                    elif reason:
                        sentence += f" — {esc(reason)}"
                desc = tool_desc.get(tool, "")
                parts.append("<li>" + sentence
                             + (f" <span class=\"muted\">({esc(desc)})</span>"
                                if desc else "")
                             + f" <span class=\"muted\">"
                             f"{esc(_human_time(entry.get('ts')))}</span>"
                             "</li>")
            parts.append("</ul>")
        parts.append("<h2>Approvals</h2>")
        approval_rows = []
        for a in approvals:
            approval_rows.append(
                f"<tr><td><code>{esc(str(a.get('tool_name', '')))}</code>"
                f"</td><td>L{esc(str(a.get('level', '')))}</td>"
                f"<td><code>{esc(str(a.get('token_id', '')))}</code></td>"
                f"<td>Covers one call to "
                f"<code>{esc(str(a.get('tool_name', '')))}</code> "
                f"(call <code>{esc(str(a.get('arg_hash', ''))[:12])}</code>)"
                f"</td><td>{esc(_expiry_label(a.get('expires_at')))}</td>"
                f"<td><form method=\"post\" action=\"/api/approvals/"
                f"{esc(str(a.get('id', '')))}/deny\">"
                "<input type=\"submit\" class=\"danger\" value=\"Deny / "
                "revoke\"></form></td></tr>")
        parts.append("<table><tr><th>Tool</th><th>Level</th><th>Token</th>"
                     "<th>What it covers</th><th>Expires</th><th></th></tr>"
                     + ("".join(approval_rows)
                        if approval_rows
                        else "<tr><td colspan=\"6\">(no approvals)</td></tr>")
                     + "</table>")

        # 6. Last run ------------------------------------------------------
        parts.append("<h2>Last run</h2>")
        if not runs:
            parts.append("<p>No runs yet.</p>")
        else:
            seen_projects: set[str] = set()
            for run in runs:
                project = str(run.get("project") or "?")
                if project in seen_projects:
                    continue
                seen_projects.add(project)
                summary = run.get("summary") or {}
                if not isinstance(summary, dict):
                    summary = {}
                run_id = str(run.get("run_id") or "")
                queued = summary.get("queued") or []
                parts.append("<div class=\"box\">")
                parts.append(f"<h3>{esc(project)}</h3>")
                parts.append(f"<p>{esc(str(run.get('task') or ''))}"
                             f"<br>Run: <code>{esc(run_id)}</code>"
                             f" &middot; {esc(_human_time(run.get('ts')))}"
                             f" &middot; "
                             + pill("Finished" if summary.get("ok") else "Needs attention",
                                    "green" if summary.get("ok") else "amber")
                             + "</p>")
                if summary.get("error"):
                    parts.append(f"<p>{esc(str(summary['error']))}</p>")
                subtasks = summary.get("subtasks") or []
                if subtasks:
                    parts.append("<ul>")
                    for sub in subtasks:
                        if not isinstance(sub, dict):
                            continue
                        title = str(sub.get("title") or "Untitled step")
                        worker = str(sub.get("worker") or sub.get("provider_hint") or "—")
                        sub_status = str(sub.get("status") or "—")
                        detail = (sub.get("error") or sub.get("reason") or "")
                        parts.append(f"<li><strong>{esc(title)}</strong> — "
                                     f"{esc(worker)} — {esc(sub_status)}"
                                     + (f" — {esc(str(detail))}"
                                        if detail else "")
                                     + "</li>")
                    parts.append("</ul>")
                if queued:
                    parts.append("<form method=\"post\" action=\"/api/runs/"
                                 + urllib.parse.quote(run_id)
                                 + "/retry\">"
                                 "<input type=\"submit\" value=\"Retry "
                                 "queued parts\"></form>")
                parts.append("</div>")

        # 7. Footer ---------------------------------------------------------
        parts.append("<footer><p><a href=\"/api/status\">/api/status</a> "
                     "&middot; <a href=\"/api/tools\">/api/tools</a> "
                     "&middot; <a href=\"/api/approvals\">/api/approvals</a> "
                     "&middot; <a href=\"/api/audit\">/api/audit</a> "
                     "&middot; <a href=\"/api/providers\">/api/providers</a> "
                     "&middot; <a href=\"/api/benchmark\">/api/benchmark</a>"
                     "</p>")
        parts.append("<form method=\"post\" action=\"/logout\">"
                     "<input type=\"submit\" value=\"Sign out\">"
                     "</form></footer>")
        parts.append("</body></html>")
        return "".join(parts)

    def _benchmark_page(self, report: dict) -> str:
        """Benchmark report as a simple HTML page (browser form target)."""
        esc = html.escape
        data = report.get("report")
        parsed = None
        if isinstance(data, str):
            try:
                parsed = json.loads(data)
            except ValueError:
                parsed = None
        elif isinstance(data, dict):
            parsed = data
        parts = ["<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">"
                 "<title>OpenCobot — benchmark</title>" + _PAGE_CSS
                 + "</head>\n<body>"]
        if parsed is None:
            parts.append("<h1>Benchmark</h1>")
            parts.append(f"<pre>{esc(str(data))}</pre>")
        else:
            provider = str(parsed.get("provider", ""))
            parts.append(f"<h1>Benchmark: {esc(provider)}</h1>")
            parts.append(f"<p>Total score: "
                         f"<strong>{esc(str(parsed.get('total_score', '')))}</strong>"
                         f" &middot; {esc(str(parsed.get('passed', '')))}"
                         f"/{esc(str(parsed.get('total_tests', '')))} tests passed"
                         f" &middot; Recommended profile: "
                         f"<strong>{esc(str(parsed.get('profile', '')))}</strong></p>")
            rows = []
            for result in parsed.get("results") or []:
                if not isinstance(result, dict):
                    continue
                rows.append(
                    f"<tr><td>{esc(str(result.get('name', '')))}</td>"
                    f"<td>{esc(str(result.get('score', '')))}</td>"
                    f"<td>{'PASS' if result.get('passed') else 'FAIL'}</td>"
                    f"<td>{esc(str(result.get('detail', '')))}</td></tr>")
            parts.append("<table><tr><th>Test</th><th>Score</th>"
                         "<th>Result</th><th>Detail</th></tr>"
                         + "".join(rows) + "</table>")
        parts.append("<p><a href=\"/\">Back to status</a></p>")
        parts.append("</body></html>")
        return "".join(parts)

    def _token_page(self, token: dict, approval_id: str,
                    tool_name: str, level: int) -> str:
        """The one-time token page for the L3 approve flow.

        Shown instead of a redirect: the token exists only in this
        response. It is never logged; the page carries no link or
        form that would leak it (the token id is shown, the full
        token only as copyable JSON text).
        """
        esc = html.escape
        token_json = esc(json.dumps(token, indent=2))
        scope = ", ".join(str(s) for s in token.get("scope_folders") or [])
        parts = ["<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">"
                 "<title>OpenCobot — token for "
                 + esc(tool_name) + "</title>" + _PAGE_CSS
                 + "</head>\n<body>"]
        parts.append(f"<h1>Approved: <code>{esc(tool_name)}</code></h1>")
        parts.append("<p>Give this token to the agent (or paste it into "
                     "the run that asked for it). It is shown <strong>once"
                     "</strong> — this page is the only copy.</p>")
        parts.append("<div class=\"box\">")
        parts.append(f"<p>Token id: <code>{esc(str(token.get('token_id', '')))}</code>"
                     f"<br>Tool: <code>{esc(tool_name)}</code> "
                     f"(level {esc(str(level))})"
                     f"<br>Approval: <code>{esc(approval_id)}</code>"
                     f"<br>Expires: {esc(_human_time(token.get('expires_at')))}"
                     f"<br>Scope: <code>{esc(scope)}</code></p>")
        parts.append(f"<pre>{token_json}</pre>")
        parts.append("</div>")
        parts.append("<p><a href=\"/\">Back to status</a></p>")
        parts.append("</body></html>")
        return "".join(parts)


def create_server(
    state_dir: str | Path,
    host: str = "127.0.0.1",
    port: int = 0,
) -> ThreadingHTTPServer:
    """Build (but do not start) the web UI server.

    Raises ValueError for a non-localhost host. ``port=0`` picks an
    ephemeral port (useful for tests); the real port is then
    ``server.server_address[1]``.
    """
    host = validate_host(host)
    state_dir = Path(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    token = load_auth_token(state_dir)

    class Handler(_Handler):
        pass

    Handler.backend = WebUIBackend(state_dir)
    Handler.auth_token = token
    Handler.session_store = SessionStore(state_dir)
    # R-025: a fresh login limiter per server (never shared between
    # servers, and never global -- tests and restarts start clean).
    Handler.login_limiter = LoginRateLimiter()
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server


def start_server_in_thread(
    state_dir: str | Path, host: str = "127.0.0.1", port: int = 0
) -> ThreadingHTTPServer:
    """Start the web UI on a background thread; call ``shutdown()`` to stop."""
    server = create_server(state_dir, host=host, port=port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpenCobot local web UI")
    parser.add_argument("--state-dir", default=None,
                        help="state directory (default: $OPENCOBOT_STATE or ~/.opencobot)")
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind host; only 127.0.0.1/localhost are allowed")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help=f"port (default {DEFAULT_PORT})")
    args = parser.parse_args(argv)
    try:
        host = validate_host(args.host)
    except ValueError as exc:
        print(f"opencobot web: error: {exc}", file=sys.stderr)
        return 2
    from core.memory import default_state_dir

    state_dir = Path(args.state_dir).expanduser() if args.state_dir else default_state_dir()
    server = create_server(state_dir, host=host, port=args.port)
    actual_port = server.server_address[1]
    print(f"OpenCobot web UI on http://127.0.0.1:{actual_port}/ "
          f"(localhost only; auth token in {state_dir / 'daemon.auth'})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
