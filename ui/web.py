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
                                       is ALWAYS refused -- ADR-017 retires
                                       the ADR-013 opt-in; only
                                       ``api_key_env`` names the env var
                                       holding the key)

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
import copy
import html
import json
import logging
import os
import re
import secrets
import shlex
import shutil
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
# a provider that is down refuses instantly; keeping this tight (0.5s)
# keeps Settings > Models and System health snappy.
PROVIDER_PING_TIMEOUT_SECONDS = 0.5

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
        existing = auth_path.read_text(encoding="utf-8").strip()
        if existing:
            return existing
        fd = os.open(auth_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, token.encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.chmod(auth_path, 0o600)
    except OSError:
        pass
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


_PROVIDER_STR_FIELDS = (
    "name", "kind", "base_url", "model", "egress", "api_key_env",
    "cli_binary", "cli_prompt_via", "cli_output", "cli_output_field",
)


def _parse_provider_entry(body: dict) -> dict:
    """Build a provider entry dict from a Settings form or JSON payload."""
    entry: dict = {}
    for field in _PROVIDER_STR_FIELDS:
        value = body.get(field)
        if isinstance(value, str):
            if value.strip():
                entry[field] = value.strip()
        elif value is not None:
            entry[field] = value
    raw_argv = body.get("cli_argv_template")
    if isinstance(raw_argv, list):
        entry["cli_argv_template"] = list(raw_argv)
    elif isinstance(raw_argv, str) and raw_argv.strip():
        try:
            entry["cli_argv_template"] = shlex.split(raw_argv.strip())
        except ValueError as exc:
            raise ValueError(f"invalid cli_argv_template syntax: {exc}") from exc
    elif raw_argv is not None and raw_argv != "":
        entry["cli_argv_template"] = raw_argv
    raw_dirs = body.get("cli_binary_dirs")
    if isinstance(raw_dirs, list):
        entry["cli_binary_dirs"] = list(raw_dirs)
    elif isinstance(raw_dirs, str) and raw_dirs.strip():
        entry["cli_binary_dirs"] = [
            d.strip() for d in re.split(r"[\r\n;]+", raw_dirs) if d.strip()
        ]
    elif raw_dirs is not None and raw_dirs != "":
        entry["cli_binary_dirs"] = raw_dirs
    if "egress" not in entry:
        entry["egress"] = "cloud-backed"
    return entry


def _verdict_passed(verdict: object) -> bool | None:
    """Extract boolean verification outcome from either real or synthetic verdicts."""
    if not isinstance(verdict, dict):
        return None
    if "passed" in verdict:
        return bool(verdict.get("passed"))
    if "verified" in verdict:
        return bool(verdict.get("verified"))
    return None


def _outputs_html(outputs: object, done_text_run: bool = False) -> str:
    """Render volatile in-RAM text replies (never persisted on disk per R-026)."""
    esc = html.escape
    items = [o for o in outputs if isinstance(o, dict) and str(o.get("text") or "").strip()] if isinstance(outputs, list) else []
    if items:
        blocks = []
        multi = len(items) > 1
        for item in items:
            title = str(item.get("title") or "").strip()
            worker = str(item.get("worker") or "").strip()
            text = str(item.get("text") or "").strip()
            meta = []
            if multi and title:
                meta.append(esc(title))
            if worker:
                meta.append(f'<code>{esc(worker)}</code>')
            head = (
                '<div class="reply-head">'
                f'<span>{" · ".join(meta) if meta else "Response"}</span>'
                '<span class="faint">Live reply (RAM only)</span>'
                '</div>'
            )
            blocks.append(
                '<div class="reply-card">' + head
                + f'<pre class="reply-body">{esc(text)}</pre></div>'
            )
        return "".join(blocks)
    if done_text_run:
        return (
            '<div class="reply-card reply-note">'
            '<span class="faint">Task completed, but live reply text is cleared after a daemon restart (R-026: worker text is never saved to disk). Send a message to see the live reply.</span>'
            '</div>'
        )
    return ""


def _is_run_running(run: dict) -> bool:
    """True while an active run has not yet produced a final summary."""
    status = str(run.get("status") or "").lower()
    summary = run.get("summary")
    return status == "running" and (not isinstance(summary, dict) or not summary)


def _group_chat_threads(all_runs: list[dict]) -> tuple[list[dict], dict[str, list[dict]]]:
    """Group runs by ``chat_id`` into sidebar conversations + per-chat turn lists.

    Runs with a non-empty ``chat_id`` collapse into one conversation thread
    in ``Recents`` (titled by its first prompt, newest last-turn first).
    Legacy runs without ``chat_id`` stay individually clickable via ``/?run=``.
    """
    by_chat: dict[str, list[dict]] = {}
    legacy_items: list[dict] = []
    for run in all_runs:
        cid = str(run.get("chat_id") or "").strip()
        if cid:
            by_chat.setdefault(cid, []).append(run)
        else:
            rid = str(run.get("run_id") or "").strip()
            if rid:
                legacy_items.append({
                    "chat_id": "",
                    "run_id": rid,
                    "title": str(run.get("task") or "Untitled run"),
                    "last_run": run,
                    "count": 1,
                    "sort_ts": str(run.get("ts") or ""),
                })
    if by_chat and len(legacy_items) > 1:
        legacy_runs = [item["last_run"] for item in legacy_items]
        last_legacy = legacy_runs[-1]
        items: list[dict] = [{
            "chat_id": "__legacy__",
            "run_id": str(last_legacy.get("run_id") or ""),
            "title": "Previous runs",
            "last_run": last_legacy,
            "count": len(legacy_items),
            "sort_ts": str(last_legacy.get("ts") or ""),
        }]
    else:
        items = list(legacy_items)
    for cid, turns in by_chat.items():
        first_run = turns[0]
        last_run = turns[-1]
        items.append({
            "chat_id": cid,
            "run_id": str(last_run.get("run_id") or ""),
            "title": str(first_run.get("task") or "Untitled chat"),
            "last_run": last_run,
            "count": len(turns),
            "sort_ts": str(last_run.get("ts") or ""),
        })
    # Newest conversation / turn first; preserve order on equal timestamps.
    items_desc = list(reversed(items))
    items_desc.sort(key=lambda item: item["sort_ts"], reverse=True)
    return items_desc, by_chat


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
        policyd_ok = True if client is not None else policyd_reachable(self.state_dir)
        return {
            "ok": True,
            "readonly": readonly,
            "readonly_source": readonly_source,
            "killed": killed,
            "tools": len(tools),
            "daemon_running": daemon_reachable(self.state_dir),
            # Key kept as "policyd_socket" (status API); its value is
            # now real reachability, not file existence.
            "policyd_socket": policyd_ok,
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

        gateway = Gateway(state_dir=self.state_dir)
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
        target_cfg = configs[provider_name]
        try:
            bench_gw = Gateway(configs=[target_cfg], state_dir=self.state_dir)
        except TypeError:
            bench_gw = gateway
        if hasattr(bench_gw, "set_role_provider"):
            bench_gw.set_role_provider("EXECUTOR", provider_name)

        def call(prompt: str) -> str:
            failures = getattr(bench_gw, "_failures", None)
            if isinstance(failures, dict):
                failures.pop(provider_name, None)
            complete = getattr(bench_gw, "complete", None)
            if callable(complete):
                result = complete("EXECUTOR", prompt, "public")
            else:
                result = bench_gw.chat(
                    "EXECUTOR", [{"role": "user", "content": prompt}], "public"
                )
            if isinstance(result, dict):
                if result.get("ok") is False or result.get("error"):
                    raise RuntimeError(result.get("error") or "gateway call failed")
                if result.get("needs_approval"):
                    raise RuntimeError("gateway call needs approval")
                text = str(result.get("text") or "")
                if not text.strip():
                    raise RuntimeError("gateway returned no text")
                return text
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
                    duration_seconds: int = 600,
                    network: bool = False) -> dict:
        """Mint a short-lived capability token via policyd (R-022).

        Returns the token as a plain dict (token_id, scope_folders,
        tools, network, expires_at, issued_at). Raises
        PolicyUnavailable when policyd is down. ``network`` defaults
        to False: chat run tokens never get network access.
        """
        client = self._policyd()
        if client is None:
            from policy.client import PolicyUnavailable  # lazy

            raise PolicyUnavailable("policyd unavailable")
        token = client.issue_token(list(scope_folders), list(tools),
                                   duration_seconds=duration_seconds,
                                   network=bool(network))
        to_dict = getattr(token, "to_dict", None)
        if callable(to_dict):
            return dict(to_dict())
        return dict(token)

    # -- web UI v4 (ADR-017): Settings + chat runner -------------------
    # The policyd-mediated methods below call the matching PolicyClient
    # op of the same name and fail closed (PolicyUnavailable) when
    # policyd is down, exactly like approve/set_readonly above. The
    # R-022 rule applies: the UI never writes policy state files
    # directly. Read-side helpers (get_ui_settings, list_workspaces,
    # list_disabled_tools) degrade to safe defaults when policyd is
    # unreachable, so the Settings page still loads; writes never
    # degrade -- they raise instead.
    _UI_SETTINGS_DEFAULTS = {"default_mode": "ask",
                             "ask_before_online": True}

    def record_settings_change(self, action: str,
                               details: dict | None = None) -> dict:
        """Audit one Settings change through policyd (ADR-017 rule 1).

        Appends a ``settings_changed`` audit event (action + details,
        never secret values). Raises PolicyUnavailable when policyd
        is down -- the caller must not write anything further.
        """
        client = self._policyd()
        if client is None:
            from policy.client import PolicyUnavailable  # lazy

            raise PolicyUnavailable("policyd unavailable")
        result = client.record_settings_change(action, details or {})
        return dict(result) if isinstance(result, dict) else {"ok": True}

    def deny_request(self, token_id: str, tool_name: str, level: int,
                     arg_hash: str) -> dict:
        """Record a denied approval request through policyd.

        Raises PolicyUnavailable when policyd is down.
        """
        client = self._policyd()
        if client is None:
            from policy.client import PolicyUnavailable  # lazy

            raise PolicyUnavailable("policyd unavailable")
        result = client.deny_request(token_id, tool_name, level, arg_hash)
        return dict(result) if isinstance(result, dict) else {"ok": True}

    def set_tool_disabled(self, tool_name: str, disabled: bool) -> dict:
        """Add/remove a tool from policyd's disabled-tool set.

        Raises PolicyUnavailable when policyd is down. The caller
        (the Tools toggle handler) enforces the restriction-only
        rule before calling this -- never trust the form.
        """
        client = self._policyd()
        if client is None:
            from policy.client import PolicyUnavailable  # lazy

            raise PolicyUnavailable("policyd unavailable")
        result = client.set_tool_disabled(tool_name, bool(disabled))
        return dict(result) if isinstance(result, dict) else {"ok": True}

    def list_disabled_tools(self) -> list[str]:
        """Names of currently disabled tools (safe default: none)."""
        client = self._policyd()
        if client is None:
            return []
        try:
            result = client.list_disabled_tools()
        except Exception:
            return []
        return [str(t) for t in result] if isinstance(result, list) else []

    def list_workspaces(self) -> list[dict]:
        """Stored operator-granted workspaces (safe default: none)."""
        client = self._policyd()
        if client is None:
            return []
        try:
            result = client.list_workspaces()
        except Exception:
            return []
        if not isinstance(result, list):
            return []
        return [dict(w) for w in result if isinstance(w, dict)]

    def set_workspace(self, path: str, access: str) -> dict:
        """Grant a workspace (read-only/read-write) through policyd."""
        if access not in ("read-only", "read-write"):
            raise ValueError("workspace access must be read-only or read-write")
        client = self._policyd()
        if client is None:
            from policy.client import PolicyUnavailable  # lazy

            raise PolicyUnavailable("policyd unavailable")
        result = client.set_workspace(path, access)
        return dict(result) if isinstance(result, dict) else {"ok": True}

    def remove_workspace(self, path: str) -> bool:
        """Remove a stored workspace grant through policyd."""
        client = self._policyd()
        if client is None:
            from policy.client import PolicyUnavailable  # lazy

            raise PolicyUnavailable("policyd unavailable")
        return bool(client.remove_workspace(path))

    def get_ui_settings(self) -> dict:
        """UI settings (safe defaults when policyd is unreachable)."""
        client = self._policyd()
        if client is None:
            return dict(self._UI_SETTINGS_DEFAULTS)
        try:
            result = client.get_ui_settings()
        except Exception:
            return dict(self._UI_SETTINGS_DEFAULTS)
        settings = dict(self._UI_SETTINGS_DEFAULTS)
        if isinstance(result, dict):
            for key in settings:
                if key in result:
                    settings[key] = result[key]
        return settings

    def set_ui_setting(self, key: str, value) -> dict:
        """Persist one UI setting through policyd."""
        if key not in ("default_mode", "ask_before_online"):
            raise ValueError(f"unknown UI setting: {key!r}")
        if key == "default_mode" and value not in ("look", "ask", "every"):
            raise ValueError("default_mode must be look, ask or every")
        client = self._policyd()
        if client is None:
            from policy.client import PolicyUnavailable  # lazy

            raise PolicyUnavailable("policyd unavailable")
        result = client.set_ui_setting(key, value)
        return dict(result) if isinstance(result, dict) else {"ok": True}

    def forget_memory(self, key: str) -> None:
        """Delete one Memory key (never an orchestrator run record)."""
        from core.memory import Memory  # lazy

        if not isinstance(key, str) or not key:
            raise ValueError("memory key must be a non-empty string")
        if key.startswith("orchestrator:"):
            raise ValueError("run records cannot be forgotten from Settings")
        Memory(self.state_dir).delete(key)

    def remove_provider(self, name: str) -> dict:
        """Remove a gateway provider entry (ADR-017).

        Only the gateway.json entry is removed; a previously stored
        key file (ADR-013) is left alone -- the gateway still reads
        previously stored keys, and core/key_store.py is untouched.
        """
        from ui.gateway_config import remove_provider_entry  # lazy

        if not isinstance(name, str) or not name.strip():
            raise ValueError("provider name must be a non-empty string")
        remaining = remove_provider_entry(name.strip())
        return {"removed": name.strip(), "providers": remaining}

    def reset_settings(self) -> dict:
        """Reset UI settings + tool toggles to defaults (ADR-017).

        Clears the disabled-tool set, restores default_mode "ask"
        and ask_before_online True, and audits the reset. NEVER
        touches workspaces or run records; chats stay.
        """
        for tool_name in self.list_disabled_tools():
            self.set_tool_disabled(tool_name, False)
        self.set_ui_setting("default_mode", "ask")
        self.set_ui_setting("ask_before_online", True)
        return self.record_settings_change(
            "settings_reset",
            {"default_mode": "ask", "ask_before_online": True})

    def audit_verify(self) -> dict:
        """Verify the audit hash chain via policyd."""
        client = self._policyd()
        if client is None:
            from policy.client import PolicyUnavailable  # lazy

            raise PolicyUnavailable("policyd unavailable")
        return dict(client.audit_verify())

    def allowed_workspaces(self, daemon_running: bool | None = None) -> list[str]:
        """Workspace roots the chat composer may offer.

        The daemon's allowed roots (when the daemon answers its
        status op), plus the stored workspaces, plus the UI process
        working directory (the default workspace). Order preserved,
        duplicates dropped.
        """
        roots: list[str] = []
        if daemon_running is not False:
            reply = self._daemon_request("status")
            if isinstance(reply, dict):
                for root in reply.get("allowed_roots") or []:
                    if isinstance(root, str) and root.strip():
                        roots.append(root.strip())
        for workspace in self.list_workspaces():
            path = workspace.get("path")
            if isinstance(path, str) and path.strip():
                roots.append(path.strip())
        cwd = os.getcwd()
        roots.append(cwd)
        seen: set[str] = set()
        unique = []
        for root in roots:
            norm = os.path.normcase(os.path.normpath(root))
            if norm not in seen:
                seen.add(norm)
                unique.append(root)
        return unique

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
        never stores a key. Then ui.gateway_config
        .write_provider_entry publishes the entry atomically.
        Returns {"provider": <written record>, "key_stored": False}.
        The key itself is never returned, logged or echoed.

        ADR-017 retires ADR-013's UI key-entry opt-in: a pasted key
        is ALWAYS rejected now, even with
        OPENCOBOT_ALLOW_UI_KEY_STORAGE=1 -- Settings must never show
        or accept secrets (ADR-017 rule 4). The opt-in env var no
        longer gates anything in the UI. core/key_store.py stays:
        the gateway still reads previously stored keys.
        """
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
        for field in (
                "kind", "base_url", "model", "api_key_env",
                "cli_binary", "cli_prompt_via", "cli_output",
                "cli_output_field"):
            if field in entry and not isinstance(entry[field], str):
                raise ValueError(
                    f"provider entry {field!r} must be a string")
        for list_field in ("cli_argv_template", "cli_binary_dirs"):
            if list_field in entry:
                vals = entry[list_field]
                if not isinstance(vals, list) or not all(
                        isinstance(item, str) and item.strip() for item in vals):
                    raise ValueError(
                        f"provider entry {list_field!r} must be a list of "
                        "non-empty strings")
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
        if isinstance(api_key, str) and api_key.strip():
            # ADR-017 (rule 4) retires the ADR-013 UI opt-in: a
            # pasted key is refused unconditionally. Refuse the
            # whole request -- storing the entry without its key
            # would silently leave a provider that cannot authenticate.
            raise ValueError(
                "pasting an API key into the web UI is not allowed "
                "(ADR-017 rule 4: Settings never accepts secrets). "
                "Add the provider without a key and set the named "
                "env var instead")
        clean_entry = copy.deepcopy(entry)
        cli_only_fields = (
            "cli_binary", "cli_argv_template", "cli_prompt_via",
            "cli_output", "cli_output_field", "cli_binary_dirs",
        )
        if clean_entry.get("kind") != "cli":
            if any(f in clean_entry for f in cli_only_fields):
                raise ValueError(
                    "CLI provider options apply only when kind is 'cli'")
        else:
            from core.cli_providers import (  # lazy
                ALLOWED_BINARIES,
                BUILTIN_CLI_PROVIDERS,
                _WINDOWS_EXECUTABLE_SUFFIXES,
            )

            cli_binary = (clean_entry.get("cli_binary") or "").strip()
            if not cli_binary:
                if name.strip() in BUILTIN_CLI_PROVIDERS:
                    cli_binary = name.strip()
                    clean_entry["cli_binary"] = cli_binary
                else:
                    allowed_str = ", ".join(sorted(ALLOWED_BINARIES))
                    raise ValueError(
                        f"a CLI provider needs 'cli_binary' "
                        f"(allowed: {allowed_str})")
            bin_name = Path(cli_binary).name
            if (sys.platform == "win32"
                    and Path(cli_binary).suffix.lower()
                    in _WINDOWS_EXECUTABLE_SUFFIXES):
                bin_name = Path(cli_binary).stem
            if bin_name not in ALLOWED_BINARIES:
                allowed_str = ", ".join(sorted(ALLOWED_BINARIES))
                raise ValueError(
                    f"CLI binary {cli_binary!r} is not allowlisted "
                    f"(allowed: {allowed_str})")
            builtin = BUILTIN_CLI_PROVIDERS.get(bin_name)
            if builtin:
                clean_entry.setdefault(
                    "cli_argv_template", list(builtin["cli_argv_template"]))
                clean_entry.setdefault(
                    "cli_prompt_via", builtin["cli_prompt_via"])
                clean_entry.setdefault("cli_output", builtin["cli_output"])
            if not clean_entry.get("model"):
                clean_entry["model"] = bin_name
        written = write_provider_entry(clean_entry)
        return {"provider": written, "key_stored": False}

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

    def chat_runs(self, daemon_running: bool = False,
                  limit: int = 8) -> list[dict]:
        """Recent runs for the chat timeline, oldest-to-newest.

        Combines stored ``orchestrator:run:*`` records, legacy
        ``orchestrator:*:last_run`` records, and (when the daemon is
        reachable) live entries from ``orchestrator_status`` so active
        in-flight runs show up immediately. Deduplicated by ``run_id``.
        """
        from core.memory import Memory  # lazy

        by_id: dict[str, dict] = {}
        memory = Memory(self.state_dir)
        for key in memory.list_keys():
            if not key.startswith("orchestrator:"):
                continue
            if not (key.startswith("orchestrator:run:")
                    or key.endswith(":last_run")):
                continue
            record = memory.get(key)
            if not isinstance(record, dict):
                continue
            rid = str(record.get("run_id") or "").strip()
            if not rid:
                continue
            summary = record.get("summary")
            summary_dict = summary if isinstance(summary, dict) else {}
            entry = {
                "run_id": rid,
                "chat_id": str(record.get("chat_id") or "").strip(),
                "task": str(record.get("task") or summary_dict.get("task") or ""),
                "ts": str(record.get("ts") or ""),
                "mode": str(record.get("mode") or summary_dict.get("mode") or ""),
                "sensitivity": str(
                    record.get("sensitivity")
                    or summary_dict.get("sensitivity") or ""),
                "status": str(record.get("status") or ""),
                "stopped": bool(
                    record.get("stopped") or summary_dict.get("stopped")),
                "summary": summary_dict,
            }
            if key.startswith("orchestrator:run:") or rid not in by_id:
                by_id[rid] = entry
        if daemon_running:
            reply = self._daemon_request("orchestrator_status", timeout=3.0)
            if reply is None:
                time.sleep(0.05)
                reply = self._daemon_request("orchestrator_status", timeout=3.0)
            if isinstance(reply, dict) and reply.get("ok"):
                live_runs = reply.get("runs")
                if isinstance(live_runs, list):
                    for item in live_runs:
                        if not isinstance(item, dict):
                            continue
                        rid = str(item.get("run_id") or "").strip()
                        if not rid:
                            continue
                        summary = item.get("summary")
                        summary_dict = (summary if isinstance(summary, dict)
                                        else {})
                        prior_cid = str((by_id.get(rid) or {}).get("chat_id") or "")
                        cid = str(item.get("chat_id") or prior_cid).strip()
                        by_id[rid] = {
                            "run_id": rid,
                            "chat_id": cid,
                            "task": str(item.get("task") or ""),
                            "ts": str(item.get("started_at")
                                      or item.get("ts") or ""),
                            "mode": str(item.get("mode")
                                        or summary_dict.get("mode") or ""),
                            "sensitivity": str(
                                item.get("sensitivity")
                                or summary_dict.get("sensitivity") or ""),
                            "status": str(item.get("status") or "running"),
                            "phase": str(item.get("phase") or ""),
                            "stopped": bool(
                                item.get("status") == "stopped"
                                or summary_dict.get("stopped")),
                            "summary": summary_dict,
                            "outputs": list(item.get("outputs") or [])
                            if isinstance(item.get("outputs"), list) else [],
                            "error": item.get("error"),
                        }
        ordered = sorted(by_id.values(), key=lambda r: str(r.get("ts") or ""))
        if limit > 0 and len(ordered) > limit:
            ordered = ordered[-limit:]
        return ordered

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
                  sensitivity: str | None = None,
                  workspace: str | None = None,
                  token: dict | None = None) -> dict | None:
        """Ask the daemon to re-run a run's queued subtasks.

        Returns the daemon's reply dict ({"ok": True, "retry": ...}
        or {"ok": False, "error": ...}), or None when the daemon is
        unreachable. The daemon op needs policyd; a bad run_id or a
        down policyd comes back as ok False, not an exception.
        """
        fields: dict[str, Any] = {"run_id": run_id}
        if sensitivity is not None:
            fields["sensitivity"] = sensitivity
        if workspace is None and token is None:
            try:
                from core.memory import Memory  # lazy

                stored = Memory(self.state_dir).get(f"orchestrator:run:{run_id}")
                if isinstance(stored, dict):
                    saved_ws = stored.get("workspace")
                    if isinstance(saved_ws, str) and saved_ws.strip():
                        workspace = saved_ws.strip()
            except Exception:
                pass
        if workspace is not None:
            fields["workspace"] = workspace
            if token is None:
                tool_names = [
                    t.get("name") for t in self.tools()
                    if isinstance(t, dict) and t.get("name")
                ]
                token = self.issue_token(
                    scope_folders=[workspace],
                    tools=tool_names,
                    duration_seconds=3600,
                    network=False,
                )
        if token is not None:
            fields["token"] = token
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
            if entry.get("reason") == "denied by operator":
                continue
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

# Shared page styling for all web UI pages.
# Plain CSS, no external file, no JavaScript. (The literal strings
# "<script" and "c d n" without spaces must never appear in any page
# this UI serves: tests/test_webui.py asserts that.)
_HEAD_META = '<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'

_BRAND_SVG = (
    '<svg class="brand-mark" width="20" height="20" viewBox="0 0 24 24" '
    'fill="none" aria-hidden="true">'
    '<rect x="3" y="3" width="18" height="18" rx="5" stroke="currentColor" stroke-width="1.8"/>'
    '<path d="M8.5 9.5L11.5 12L8.5 14.5" stroke="currentColor" stroke-width="1.8" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    '<path d="M13 14.5H16" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>'
    '</svg>'
)

_HERO_SVG = (
    '<svg class="hero-mark" width="42" height="42" viewBox="0 0 24 24" '
    'fill="none" aria-hidden="true">'
    '<path d="M12 2.8L19.8 7.3V16.7L12 21.2L4.2 16.7V7.3L12 2.8Z" '
    'stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/>'
    '<path d="M9 10L11.5 12L9 14" stroke="currentColor" stroke-width="1.6" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    '<path d="M12.8 14H15.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>'
    '</svg>'
)

_ICON_CHAT = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 6.5A2.5 2.5 0 0 1 6.5 4h11A2.5 2.5 0 0 1 20 6.5v8A2.5 2.5 0 0 1 17.5 17H9l-4.5 3.5V17H6.5A2.5 2.5 0 0 1 4 14.5v-8Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg>'
_ICON_NEW = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 20h9M16.5 3.5a2.12 2.12 0 1 1 3 3L7 19l-4 1 1-4L16.5 3.5Z" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>'
_ICON_FOLDER = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg>'
_ICON_CHECK = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M9 11l3 3L22 4M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>'
_ICON_CPU = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="2" stroke="currentColor" stroke-width="1.7"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg>'
_ICON_WRENCH = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M14.7 6.3a4.5 4.5 0 0 0-5.8 5.8L4 17l3 3 4.9-4.9a4.5 4.5 0 0 0 5.8-5.8l-2.6 2.6-2.2-2.2 2.6-2.6Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg>'
_ICON_SHIELD = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/></svg>'
_ICON_LIST = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>'
_ICON_GEAR = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="12" r="3" stroke="currentColor" stroke-width="1.7"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.77 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z" stroke="currentColor" stroke-width="1.5"/></svg>'
_ICON_SUN = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="12" r="4" stroke="currentColor" stroke-width="1.7"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg>'
_ICON_LOGOUT = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>'
_ICON_ARROW_UP = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 19V5M5 12l7-7 7 7" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>'
_ICON_COMPUTER = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="2" stroke="currentColor" stroke-width="1.7"/><path d="M8 20h8M12 16v4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg>'

_PAGE_CSS = """<style>
:root,html.dark{
  --bg-rail:#0c0c0e;
  --bg-sidebar:#121215;
  --bg-canvas:#141417;
  --bg-elevated:#1b1c20;
  --bg-surface:#18191d;
  --bg-hover:#23252c;
  --bg-active:#262932;
  --border:#23242b;
  --border-strong:#31343e;
  --text:#eceef2;
  --text-muted:#9197a3;
  --text-faint:#656b76;
  --accent:#3b82f6;
  --accent-hover:#2563eb;
  --accent-soft:rgba(59,130,246,.16);
  --accent-text:#7eb4ff;
  --green:#34d399;
  --green-soft:rgba(52,211,153,.14);
  --amber:#fbbf24;
  --amber-soft:rgba(251,191,36,.14);
  --danger:#f87171;
  --danger-hover:#ef4444;
  --danger-soft:rgba(248,113,113,.15);
  --info:#60a5fa;
  --info-soft:rgba(96,165,250,.15);
  --shadow-sm:0 1px 3px rgba(0,0,0,.32);
  --shadow-lg:0 12px 36px rgba(0,0,0,.45);
  --radius:12px;
  --radius-sm:8px;
  --mono:ui-monospace,"Cascadia Code","SFMono-Regular",Menlo,Consolas,monospace;
}
html.light{
  --bg-rail:#f1f2f4;
  --bg-sidebar:#f7f7f9;
  --bg-canvas:#ffffff;
  --bg-elevated:#f5f6f8;
  --bg-surface:#ffffff;
  --bg-hover:#eceef2;
  --bg-active:#e4e7ee;
  --border:#e3e5ea;
  --border-strong:#cfd3dc;
  --text:#12141a;
  --text-muted:#5a616e;
  --text-faint:#89909d;
  --accent:#2563eb;
  --accent-hover:#1d4ed8;
  --accent-soft:rgba(37,99,235,.1);
  --accent-text:#1d4ed8;
  --green:#059669;
  --green-soft:rgba(5,150,105,.12);
  --amber:#b45309;
  --amber-soft:rgba(217,119,6,.12);
  --danger:#dc2626;
  --danger-hover:#b91c1c;
  --danger-soft:rgba(220,38,38,.11);
  --info:#2563eb;
  --info-soft:rgba(37,99,235,.1);
  --shadow-sm:0 1px 2px rgba(16,20,28,.05);
  --shadow-lg:0 10px 28px rgba(16,20,28,.08);
}
*,*::before,*::after{box-sizing:border-box}
html,body{margin:0;padding:0;height:100%}
body{
  font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  color:var(--text);
  background:var(--bg-canvas);
  line-height:1.5;
  font-size:14px;
  -webkit-font-smoothing:antialiased;
}
a{color:var(--accent-text);text-decoration:none}
a:hover{text-decoration:underline}
h1{font-size:21px;font-weight:600;letter-spacing:-.02em;margin:0 0 6px}
h2{font-size:16px;font-weight:600;letter-spacing:-.01em;margin:0 0 10px}
h3{font-size:14px;font-weight:600;margin:0 0 6px}
p{margin:0 0 10px}
p:last-child{margin-bottom:0}
.muted{color:var(--text-muted);font-size:13px}
.faint{color:var(--text-faint);font-size:12px}
.mono{font-family:var(--mono);font-size:12.5px}
.wrap-anywhere{overflow-wrap:anywhere;word-break:break-word}
code{
  font-family:var(--mono);font-size:.86em;
  background:var(--bg-elevated);border:1px solid var(--border);
  padding:1px 5px;border-radius:5px;overflow-wrap:anywhere;
}
pre{
  font-family:var(--mono);font-size:12.5px;
  background:var(--bg-elevated);border:1px solid var(--border);
  border-radius:var(--radius-sm);padding:12px 14px;
  overflow:auto;margin:10px 0 0;line-height:1.45;
}

/* Codex Desktop Full-Viewport Shell */
.app-frame{
  display:flex;
  min-height:100vh;
  width:100%;
  background:var(--bg-canvas);
}

/* Far-left slim Icon Rail */
.rail{
  width:52px;flex:0 0 52px;
  background:var(--bg-rail);
  border-right:1px solid var(--border);
  display:flex;flex-direction:column;align-items:center;
  justify-content:space-between;
  padding:12px 0;
  position:sticky;top:0;height:100vh;
}
.rail-group{display:flex;flex-direction:column;align-items:center;gap:6px;width:100%}
.rail-btn{
  position:relative;
  width:36px;height:36px;border-radius:9px;
  display:inline-flex;align-items:center;justify-content:center;
  color:var(--text-muted);background:transparent;border:none;padding:0;
  cursor:pointer;text-decoration:none;
  transition:background .12s ease,color .12s ease;
}
.rail-btn:hover{background:var(--bg-hover);color:var(--text);text-decoration:none}
.rail-btn.on{background:var(--bg-active);color:var(--text)}
.rail-badge{
  position:absolute;top:6px;right:6px;width:7px;height:7px;
  border-radius:50%;background:var(--amber);
}
.avatar-dot{
  width:28px;height:28px;border-radius:50%;
  background:linear-gradient(135deg,#4f46e5,#3b82f6);
  color:#fff;font-size:11px;font-weight:700;
  display:inline-flex;align-items:center;justify-content:center;
  margin-top:4px;letter-spacing:.03em;
}

/* Left Sidebar (Projects + Recents / Settings Nav) */
.sidebar{
  width:264px;flex:0 0 264px;
  background:var(--bg-sidebar);
  border-right:1px solid var(--border);
  display:flex;flex-direction:column;
  padding:12px 10px;
  position:sticky;top:0;height:100vh;overflow-y:auto;
}
.sb-header{
  display:flex;align-items:center;justify-content:space-between;
  padding:4px 8px 12px;
}
.brand{
  display:inline-flex;align-items:center;gap:8px;
  font-weight:700;font-size:15px;letter-spacing:-.02em;
  color:var(--text);text-decoration:none;
}
.brand:hover{text-decoration:none;opacity:.9}
.brand-mark{color:var(--text);flex-shrink:0}
.sb-action{
  display:flex;align-items:center;gap:9px;
  padding:8px 10px;border-radius:var(--radius-sm);
  color:var(--text);font-size:13.5px;font-weight:500;
  text-decoration:none;margin-bottom:10px;
}
.sb-action:hover{background:var(--bg-hover);text-decoration:none}
.sb-label{
  font-size:11.5px;font-weight:600;color:var(--text-faint);
  padding:10px 10px 5px;letter-spacing:.01em;
}
.sb-list{list-style:none;padding:0;margin:0}
.sb-row{
  display:flex;align-items:center;justify-content:space-between;gap:8px;
  padding:7px 10px;border-radius:var(--radius-sm);
  color:var(--text-muted);font-size:13px;font-weight:500;
  text-decoration:none;
}
.sb-row:hover{background:var(--bg-hover);color:var(--text);text-decoration:none}
.sb-row.on{background:var(--bg-hover);color:var(--text)}
.sb-row-main{display:flex;align-items:center;gap:8px;min-width:0;flex:1}
.sb-trunc{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sb-badge{
  font-size:10.5px;font-weight:600;color:var(--text-faint);
  background:var(--bg-hover);border:1px solid var(--border);
  border-radius:999px;padding:1px 6px;flex-shrink:0;
}
.sb-subrun{
  display:flex;align-items:center;gap:7px;
  padding:5px 10px 5px 30px;border-radius:var(--radius-sm);
  font-size:12.5px;color:var(--text-muted);text-decoration:none;
}
.sb-subrun:hover{background:var(--bg-hover);color:var(--text);text-decoration:none}
.sb-footer{
  margin-top:auto;padding:12px 10px 4px;
  border-top:1px solid var(--border);
  display:flex;flex-direction:column;gap:5px;
}
.sb-stat{
  display:flex;align-items:center;justify-content:space-between;gap:10px;
  font-size:12px;color:var(--text-muted);
}
.sb-stat>:first-child{flex-shrink:0}
.sb-stat .sb-trunc{text-align:right;min-width:0;margin-left:8px}

/* Main Center Stage */
.stage{
  flex:1;min-width:0;
  display:flex;flex-direction:column;
  min-height:100vh;
  background:var(--bg-canvas);
}
.stage-top{
  height:48px;flex:0 0 48px;
  display:flex;align-items:center;justify-content:space-between;gap:12px;
  padding:0 20px;border-bottom:1px solid var(--border);
  position:sticky;top:0;background:var(--bg-canvas);z-index:10;
}
.stage-top-left,.stage-top-right{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.stage-body{
  flex:1;display:flex;flex-direction:column;
  width:100%;max-width:820px;margin:0 auto;
  padding:20px 24px 16px;
}
.stage-scroll{
  flex:1;display:flex;flex-direction:column;
  justify-content:flex-start;
  width:100%;max-width:820px;margin:0 auto;
  padding:18px 24px 12px;
}
.stage-chat{height:100vh;overflow:hidden}
.stage-chat .stage-scroll{overflow-y:auto;min-height:0}
.stage-chat .stage-scroll.chat-scroll{flex-direction:column-reverse}
.chat-scroll-inner{
  margin-bottom:auto;width:100%;
  display:flex;flex-direction:column;gap:14px;
}

/* Codex Empty State Hero */
.hero-empty{
  margin:auto 0;
  display:flex;flex-direction:column;align-items:center;justify-content:center;
  text-align:center;padding:32px 16px;
}
.hero-mark{color:var(--text-faint);margin-bottom:14px}
.hero-title{
  font-size:30px;font-weight:500;letter-spacing:-.025em;
  color:var(--text);margin:0 0 8px;line-height:1.25;
}
.hero-ws{
  text-decoration:underline;text-decoration-color:var(--text-faint);
  text-underline-offset:6px;text-decoration-thickness:1.5px;
}
.hero-sub{color:var(--text-muted);font-size:13.5px;margin:0}
.hero-grid{
  display:grid;grid-template-columns:repeat(2,minmax(0,1fr));
  gap:10px;width:100%;max-width:680px;margin-top:22px;text-align:left;
}
.mini-card{
  background:var(--bg-elevated);border:1px solid var(--border);
  border-radius:12px;padding:12px 14px;
}
.mini-card-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px}
.mini-card-title{font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted)}
.pipeline{
  display:flex;align-items:center;justify-content:center;gap:6px;flex-wrap:wrap;
  margin-top:14px;max-width:680px;
}
.pipe-node{
  padding:4px 9px;border-radius:7px;font-size:11.5px;font-weight:600;
  background:var(--bg-elevated);border:1px solid var(--border);color:var(--text-muted);
}
.pipe-node.guard{border-color:var(--accent);color:var(--accent-text);background:var(--accent-soft)}
.pipe-node.proof{border-color:var(--green);color:var(--green);background:var(--green-soft)}
.pipe-arrow{color:var(--text-faint);font-size:12px}
.sb-team{
  margin-top:10px;padding:8px 10px;border-radius:var(--radius-sm);
  background:var(--bg-elevated);border:1px solid var(--border);
  display:flex;flex-direction:column;gap:4px;
}

/* Chat Thread Turns */
.chat-stream{display:flex;flex-direction:column;gap:20px;padding-bottom:16px}
.turn{display:flex;flex-direction:column;gap:12px;scroll-margin-bottom:200px}
.msg-user{display:flex;justify-content:flex-end}
.msg-user-bubble{
  background:var(--bg-elevated);
  border:1px solid var(--border-strong);
  color:var(--text);
  border-radius:16px 16px 4px 16px;
  padding:10px 15px;max-width:80%;font-size:14px;
}
.msg-user-meta{font-size:11.5px;color:var(--text-faint);margin-top:4px;text-align:right}
.msg-agent{
  padding:4px 2px;
  display:flex;flex-direction:column;gap:8px;
}
.msg-agent-head{
  display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
}
.reply-card{
  background:var(--bg-elevated);border:1px solid var(--border-strong);
  border-radius:12px;padding:12px 14px;
}
.reply-note{background:var(--bg-sidebar);border-style:dashed}
.reply-thinking{border-color:var(--info);background:var(--info-soft)}
.reply-head{
  display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;
  font-size:11.5px;color:var(--text-muted);margin-bottom:6px;
}
.reply-body{
  white-space:pre-wrap;word-break:break-word;margin:0;
  font-family:inherit;font-size:14.5px;line-height:1.6;color:var(--text);
}
.step-list{list-style:none;padding:0;margin:4px 0 0;display:flex;flex-direction:column;gap:4px}
.step-item{
  display:flex;align-items:center;justify-content:space-between;gap:10px;
  padding:7px 11px;border-radius:var(--radius-sm);
  background:var(--bg-elevated);border:1px solid var(--border);
  font-size:13px;
}

/* Codex Dual-Tier Bottom Composer */
.composer-wrap{
  width:100%;max-width:820px;margin:0 auto;
  padding:10px 24px 18px;
  position:sticky;bottom:0;z-index:10;
  background:linear-gradient(to top,var(--bg-canvas) 82%,transparent);
}
.stage-chat .composer-wrap{
  position:static;flex-shrink:0;
  background:var(--bg-canvas);
  border-top:1px solid var(--border);
  padding-top:12px;
}
.composer-shelf{
  display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
  background:var(--bg-sidebar);
  border:1px solid var(--border);border-bottom:none;
  border-radius:14px 14px 0 0;
  margin:0 12px;padding:7px 14px;
  font-size:12.5px;color:var(--text-muted);
}
.shelf-left{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.shelf-item{display:inline-flex;align-items:center;gap:6px;color:var(--text-muted)}
.composer-box{
  background:var(--bg-elevated);
  border:1px solid var(--border-strong);
  border-radius:18px;
  padding:12px 14px 10px;
  box-shadow:var(--shadow-lg);
}
.composer-box:focus-within{border-color:var(--accent)}
.composer-box textarea{
  width:100%;min-height:52px;max-height:220px;resize:vertical;
  background:transparent;border:none;color:var(--text);
  font:inherit;font-size:14.5px;line-height:1.5;padding:2px 4px;
}
.composer-box textarea:focus{outline:none;box-shadow:none}
.composer-box textarea::placeholder{color:var(--text-faint)}
.composer-foot{
  display:flex;align-items:center;justify-content:space-between;gap:10px;
  margin-top:8px;padding-top:6px;
}
.composer-foot-left,.composer-foot-right{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.ghost-select{
  background:transparent;border:1px solid transparent;border-radius:7px;
  color:var(--text-muted);font:inherit;font-size:12.5px;font-weight:500;
  padding:4px 8px;cursor:pointer;max-width:210px;
}
.ghost-select:hover{background:var(--bg-hover);color:var(--text)}
.ghost-select:focus{outline:none;border-color:var(--border-strong);color:var(--text);box-shadow:none}
.ghost-select option{background:var(--bg-elevated);color:var(--text)}
.mode-select{color:var(--amber)}
.send-circle{
  width:32px;height:32px;border-radius:50%;padding:0;
  display:inline-flex;align-items:center;justify-content:center;
  background:var(--accent);border:1px solid var(--accent);color:#fff;
  cursor:pointer;flex-shrink:0;
}
.send-circle:hover{background:var(--accent-hover);border-color:var(--accent-hover)}

/* Right Inspector Panel (Codex Utility Pane) */
.inspector{
  width:320px;flex:0 0 320px;
  background:var(--bg-sidebar);
  border-left:1px solid var(--border);
  display:flex;flex-direction:column;
  padding:12px 14px;
  position:sticky;top:0;height:100vh;overflow-y:auto;
}
.tabs{
  display:grid;grid-template-columns:1fr 1fr;gap:4px;
  background:var(--bg-canvas);padding:3px;border-radius:9px;
  border:1px solid var(--border);margin-bottom:14px;
}
.tabs a{
  text-align:center;padding:5px 8px;border-radius:6px;
  color:var(--text-muted);font-size:12.5px;font-weight:600;text-decoration:none;
}
.tabs a:hover{color:var(--text);text-decoration:none}
.tabs a.on{background:var(--bg-elevated);color:var(--text);box-shadow:var(--shadow-sm)}
.approval-card{
  background:var(--bg-elevated);border:1px solid var(--border);
  border-left:3px solid var(--amber);border-radius:10px;
  padding:12px;margin-bottom:10px;
}
.approval-meta{font-size:12px;color:var(--text-muted);margin:6px 0 10px;line-height:1.5}
.decide-row{display:flex;align-items:center;gap:8px}
.decide-row form{margin:0;flex:1}
.decide-row input[type=submit]{width:100%;padding:6px 10px;font-size:12.5px}
.change-item{
  display:flex;align-items:center;justify-content:space-between;gap:8px;
  padding:8px 10px;border-radius:var(--radius-sm);
  background:var(--bg-elevated);border:1px solid var(--border);margin-bottom:6px;
}
.tile-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:8px}
.open-tile{
  display:flex;flex-direction:column;gap:8px;
  background:var(--bg-elevated);border:1px solid var(--border);
  border-radius:10px;padding:11px 12px;
  color:var(--text);font-size:13px;font-weight:500;text-decoration:none;
}
.open-tile:hover{background:var(--bg-hover);border-color:var(--border-strong);text-decoration:none}
.open-tile span.ico{color:var(--text-muted)}

/* Bottom Minimal Drawer + API Links */
.bottom-strip{
  border-top:1px solid var(--border);
  background:var(--bg-sidebar);
  padding:10px 20px;
}
.tools-drawer summary{
  list-style:none;cursor:pointer;
  display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
  font-size:13px;font-weight:600;color:var(--text-muted);padding:4px 0;
}
.tools-drawer summary:hover{color:var(--text)}
.tools-drawer summary::-webkit-details-marker{display:none}
.tools-drawer-body{padding:14px 0 6px}
.l3-form{display:flex;flex-direction:column;gap:8px;min-width:250px}
.l3-form input{width:100%;font-size:12.5px;padding:6px 8px}
.api-foot{
  display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
  margin-top:8px;padding-top:8px;border-top:1px solid var(--border);
  font-size:12px;color:var(--text-faint);
}
.api-links{display:flex;gap:12px;flex-wrap:wrap}
.api-links a{color:var(--text-faint)}
.api-links a:hover{color:var(--text)}

/* Pills, Badges, Cards, Forms, Tables (Settings / Run / Benchmark) */
.pill,.chip{
  display:inline-flex;align-items:center;gap:5px;
  padding:2px 9px;border-radius:999px;
  font-size:11.5px;font-weight:600;line-height:1.35;white-space:nowrap;
}
.pill-green,.chip.green{background:var(--green-soft);color:var(--green)}
.pill-amber,.chip.amber{background:var(--amber-soft);color:var(--amber)}
.pill-red,.chip.red{background:var(--danger-soft);color:var(--danger)}
.pill-info{background:var(--info-soft);color:var(--info)}
.pill-grey,.chip{background:var(--bg-elevated);color:var(--text-muted);border:1px solid var(--border)}
.dot{width:6px;height:6px;border-radius:50%;background:currentColor;display:inline-block;flex-shrink:0}
.lvl{
  display:inline-flex;align-items:center;justify-content:center;
  padding:2px 7px;border-radius:6px;font-size:11px;font-weight:700;
  font-family:var(--mono);
}
.lvl-0{background:var(--bg-elevated);color:var(--text-muted);border:1px solid var(--border)}
.lvl-1{background:var(--info-soft);color:var(--info)}
.lvl-2{background:var(--green-soft);color:var(--green)}
.lvl-3{background:var(--amber-soft);color:var(--amber)}
.lvl-4{background:var(--danger-soft);color:var(--danger)}

.box,.card{
  background:var(--bg-surface);border:1px solid var(--border);
  border-radius:var(--radius);padding:16px;
}
.box{margin:0 0 12px}
.box-muted{background:var(--bg-elevated)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:12px 0}
.cards-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:12px;margin:0 0 14px}
.card .label{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted)}
.card .value{font-size:19px;font-weight:700;margin-top:4px}
.card-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:8px;flex-wrap:wrap}
.card-foot{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:12px;padding-top:10px;border-top:1px solid var(--border);flex-wrap:wrap}

.banner{
  display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
  padding:9px 13px;border-radius:var(--radius-sm);border:1px solid var(--border);
  margin:0 0 12px;font-size:13px;background:var(--bg-elevated);
}
.banner-info{background:var(--info-soft);border-color:transparent}
.banner-amber{background:var(--amber-soft);border-color:transparent}
.banner-red{background:var(--danger-soft);border-color:transparent}
.banner-green{background:var(--green-soft);border-color:transparent}

input,select,textarea{
  font:inherit;color:var(--text);background:var(--bg-elevated);
  border:1px solid var(--border-strong);border-radius:var(--radius-sm);
  padding:8px 10px;max-width:100%;
}
input:focus,select:focus,textarea:focus{
  outline:none;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft);
}
input[type=checkbox]{width:auto;padding:0;accent-color:var(--accent)}
input[type=submit],button,.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:6px;
  font:inherit;font-size:13px;font-weight:600;
  padding:7px 14px;border-radius:var(--radius-sm);
  border:1px solid var(--accent);background:var(--accent);color:#fff;
  cursor:pointer;text-decoration:none;line-height:1.25;
}
input[type=submit]:hover,button:hover,.btn:hover{background:var(--accent-hover);border-color:var(--accent-hover);text-decoration:none}
input[type=submit].danger,.btn-danger{background:var(--danger);border-color:var(--danger);color:#fff}
input[type=submit].danger:hover,.btn-danger:hover{background:var(--danger-hover);border-color:var(--danger-hover)}
.btn-secondary{background:var(--bg-elevated);border-color:var(--border-strong);color:var(--text)}
.btn-secondary:hover{background:var(--bg-hover);border-color:var(--border-strong);color:var(--text)}
.btn-danger-outline{background:transparent;border-color:var(--border-strong);color:var(--danger)}
.btn-danger-outline:hover{background:var(--danger-soft);border-color:var(--danger);color:var(--danger)}
.btn-sm{padding:5px 10px;font-size:12px;border-radius:7px}
.btn-block{width:100%;justify-content:center}
.btn-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.inline-form{display:inline-flex;align-items:center;margin:0}

label{display:block;margin:0;font-size:12.5px;font-weight:600;color:var(--text)}
label .hint{color:var(--text-muted);font-weight:400;font-size:12px}
.field{display:flex;flex-direction:column;gap:5px}
.field input,.field select,.field textarea{width:100%}
.form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.form-grid .full{grid-column:1 / -1}
.form-actions{margin-top:14px;display:flex;align-items:center;gap:10px;flex-wrap:wrap}

.table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:var(--radius);background:var(--bg-surface)}
table{border-collapse:collapse;width:100%;background:var(--bg-surface)}
th,td{border-bottom:1px solid var(--border);padding:10px 12px;text-align:left;vertical-align:top;font-size:13px}
tr:last-child td{border-bottom:none}
th{background:var(--bg-elevated);font-size:11.5px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:var(--text-muted)}

.settingsnav{list-style:none;padding:0;margin:0}
.settingsnav li{margin:2px 0}
.settingsnav a{
  display:flex;align-items:center;gap:8px;padding:8px 10px;
  border-radius:var(--radius-sm);font-size:13.5px;font-weight:500;
  color:var(--text-muted);text-decoration:none;
}
.settingsnav a:hover{background:var(--bg-hover);color:var(--text);text-decoration:none}
.settingsnav a.on{background:var(--bg-active);color:var(--text);font-weight:600}

.feed{list-style:none;padding:0;margin:10px 0 0}
.feed li{
  background:var(--bg-surface);border:1px solid var(--border);
  border-radius:var(--radius-sm);padding:10px 12px;margin:0 0 8px;
  display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
}
.row-item{
  display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
  background:var(--bg-surface);border:1px solid var(--border);
  border-radius:var(--radius);padding:12px 14px;margin-bottom:8px;
}
.row-item-main{flex:1;min-width:200px}
.check-grid{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0 12px}
.check-pill{
  display:inline-flex;align-items:center;gap:6px;
  padding:6px 11px;border-radius:var(--radius-sm);
  background:var(--bg-elevated);border:1px solid var(--border);
  font-size:13px;font-weight:500;cursor:pointer;
}
.meter{height:5px;background:var(--bg-elevated);border-radius:999px;overflow:hidden;border:1px solid var(--border);margin-top:4px}
.meter-fill{height:100%;background:var(--accent);border-radius:999px}

/* Auth Screen */
.auth-shell{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px 16px;background:var(--bg-canvas)}
.auth-card{
  width:100%;max-width:430px;
  background:var(--bg-sidebar);border:1px solid var(--border-strong);
  border-radius:16px;padding:28px;box-shadow:var(--shadow-lg);
}
.auth-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:16px}

@media (max-width:1120px){
  .app-frame{flex-wrap:wrap}
  .stage{min-width:0;flex:1 1 520px}
  .inspector{width:100%;flex:1 1 100%;height:auto;position:static;border-left:none;border-top:1px solid var(--border)}
}
@media (max-width:820px){
  .app-frame{flex-direction:column;flex-wrap:nowrap}
  .rail{width:100%;height:auto;position:static;flex-direction:row;padding:8px 12px;border-right:none;border-bottom:1px solid var(--border);overflow-x:auto}
  .rail-group{flex-direction:row;width:auto}
  .sidebar{width:100%;flex:0 0 auto;height:auto;position:static;border-right:none;border-bottom:1px solid var(--border)}
  .inspector{width:100%;flex:0 0 auto;height:auto;position:static;border-left:none;border-top:1px solid var(--border)}
  .stage{min-height:auto;flex:1 1 auto}
  .stage-chat{height:auto;overflow:visible}
  .stage-chat .stage-scroll{overflow-y:visible}
  .stage-chat .stage-scroll.chat-scroll{flex-direction:column}
  .stage-chat .composer-wrap{position:sticky;bottom:0}
  .stage-scroll,.composer-wrap,.stage-body{padding-left:14px;padding-right:14px}
  .composer-shelf{margin:0 4px}
  .hero-title{font-size:24px}
  .hero-grid,.form-grid{grid-template-columns:1fr}
}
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


def _level_pill(level_int: int) -> str:
    """Color-coded permission level badge (L0..L4)."""
    clamped = max(0, min(4, level_int))
    return f'<span class="lvl lvl-{clamped}">L{level_int}</span>'


def _login_form_html(dark: bool = True, error: str | None = None) -> str:
    esc = html.escape
    root_tag = '<html class="dark">' if dark else '<html class="light">'
    err_html = (
        f'<div class="banner banner-red"><span>{esc(error)}</span></div>'
        if error else ""
    )
    return (
        "<!DOCTYPE html>\n" + root_tag
        + "<head>" + _HEAD_META
        + "<title>OpenCobot — Sign in</title>" + _PAGE_CSS + "</head>\n"
        "<body><div class=\"auth-shell\"><div class=\"auth-card\">"
        "<div class=\"auth-head\">"
        f"<span class=\"brand\">{_BRAND_SVG}<span>OpenCobot</span></span>"
        "<span class=\"pill pill-green\"><span class=\"dot\"></span>127.0.0.1 only</span>"
        "</div>"
        "<h1>Unlock local workspace</h1>"
        "<p class=\"muted\" style=\"margin-bottom:14px\">This UI runs on localhost only. Paste the daemon auth token "
        "(<code>daemon.auth</code> in the state dir) to continue.</p>"
        + err_html
        + "<form method=\"post\" action=\"/login\">"
        "<div class=\"field\">"
        "<label for=\"login-token\">Daemon auth token</label>"
        "<input id=\"login-token\" type=\"password\" name=\"token\" "
        "placeholder=\"Paste token from daemon.auth…\" "
        "autocomplete=\"current-password\" autofocus required>"
        "</div>"
        "<div class=\"form-actions\">"
        "<button type=\"submit\" class=\"btn btn-block\">Sign in</button>"
        "</div>"
        "</form>"
        "<p class=\"faint\" style=\"margin-top:16px\">"
        "Local file: <code>~/.opencobot/daemon.auth</code> "
        "(<code>%USERPROFILE%\\.opencobot\\daemon.auth</code> on Windows).</p>"
        "</div></div></body></html>\n"
    )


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
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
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
        # Drain small request bodies (unparsed) so Windows Winsock does not
        # emit a TCP RST on socket close before the client reads the 403 JSON.
        try:
            raw_len = int(self.headers.get("Content-Length") or "0")
        except (TypeError, ValueError):
            raw_len = 0
        if 0 < raw_len <= 64 * 1024:
            try:
                self.rfile.read(raw_len)
            except OSError:
                pass
        self._send_json(403, {"ok": False,
                              "error": "cross-origin request rejected"})

    def _read_body(self) -> dict:
        max_bytes = 2 * 1024 * 1024
        raw_len = self.headers.get("Content-Length") or "0"
        try:
            length = int(raw_len)
        except (TypeError, ValueError):
            return {}
        if length <= 0:
            return {}
        if length > max_bytes:
            self.rfile.read(max_bytes)
            return {}
        raw = self.rfile.read(length)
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
        self._after_post_to("/", payload)

    def _after_post_to(self, location: str, payload: dict) -> None:
        """Like _after_post, but the browser redirects to `location`."""
        if self._wants_html():
            self.send_response(303)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send_json(200, payload)

    def _theme_dark(self) -> bool:
        """True unless the browser's `theme` cookie explicitly says light."""
        raw = self.headers.get("Cookie") or ""
        try:
            cookie = SimpleCookie()
            cookie.load(raw)
        except Exception:
            return True
        morsel = cookie.get("theme")
        if morsel is not None and morsel.value == "light":
            return False
        return True

    def _html_open(self) -> str:
        """The <html> tag, dark-first by default with light mode opt-in."""
        return '<html class="dark">' if self._theme_dark() else '<html class="light">'

    def _rail_html(self, active: str = "chat",
                   pending_count: int = 0,
                   next_path: str = "/") -> str:
        """Far-left Codex-style icon rail across all authenticated pages.

        Contains no secret/token inputs (verified by
        tests/test_webui.py::test_v4_settings_pages_have_no_secret_inputs).
        """
        esc = html.escape
        dark = self._theme_dark()
        next_theme = "light" if dark else "dark"
        theme_title = "Switch to light mode" if dark else "Switch to dark mode"

        def rlink(href: str, icon: str, label: str, key: str,
                  badge: bool = False) -> str:
            cls = "rail-btn on" if active == key else "rail-btn"
            dot = '<span class="rail-badge"></span>' if badge else ""
            return (
                f'<a href="{href}" class="{cls}" title="{esc(label)}" '
                f'aria-label="{esc(label)}">{icon}{dot}</a>'
            )

        top_links = "".join([
            rlink("/", _ICON_CHAT, "Chat", "chat"),
            rlink("/settings?section=approvals", _ICON_CHECK,
                  "Approvals", "approvals", badge=pending_count > 0),
            rlink("/settings?section=workspaces", _ICON_FOLDER,
                  "Workspaces", "workspaces"),
            rlink("/settings?section=models", _ICON_CPU, "Models", "models"),
            rlink("/settings?section=tools", _ICON_WRENCH, "Tools", "tools"),
            rlink("/settings?section=safety", _ICON_SHIELD, "Safety", "safety"),
            rlink("/settings?section=audit", _ICON_LIST,
                  "Activity log", "audit"),
        ])
        return (
            '<nav class="rail" aria-label="Workspace rail">'
            f'<div class="rail-group">{top_links}</div>'
            '<div class="rail-group">'
            '<form method="post" action="/settings/general" class="inline-form">'
            f'<input type="hidden" name="theme" value="{next_theme}">'
            f'<input type="hidden" name="next" value="{esc(next_path)}">'
            f'<button type="submit" class="rail-btn" title="{theme_title}" '
            f'aria-label="{theme_title}">{_ICON_SUN}</button></form>'
            + rlink("/settings", _ICON_GEAR, "Settings", "settings")
            + '<form method="post" action="/logout" class="inline-form">'
            f'<button type="submit" class="rail-btn" title="Sign out" '
            f'aria-label="Sign out">{_ICON_LOGOUT}</button></form>'
            '<span class="avatar-dot" title="Local operator">OC</span>'
            '</div></nav>'
        )

    def _error_page(self, status: int, message: str, back: str = "/",
                    action_href: str | None = None,
                    action_label: str | None = None) -> None:
        """A rendered error page (browsers) or JSON (API clients).

        Bad input is a 400, never a 500; a down policyd/daemon is a
        503. The message names the failure, never a secret or token.
        """
        if self._wants_html():
            esc = html.escape
            extra_btn = ""
            if action_href and action_label:
                extra_btn = f'<a class="btn" href="{esc(action_href)}">{esc(action_label)}</a>'
            back_cls = "btn btn-secondary" if extra_btn else "btn"
            body = (
                "<!DOCTYPE html>\n" + self._html_open()
                + "<head>" + _HEAD_META
                + "<title>OpenCobot — Error</title>" + _PAGE_CSS + "</head>\n"
                '<body><div class="app-frame">'
                + self._rail_html("chat", next_path="/")
                + '<main class="stage">'
                '<div class="stage-top"><div class="stage-top-left">'
                f'<span class="brand">{_BRAND_SVG}<span>OpenCobot</span></span>'
                '<span class="pill pill-red">Error</span>'
                '</div><div class="stage-top-right">'
                '<a class="btn btn-secondary btn-sm" href="/">Back to chat</a>'
                '</div></div>'
                '<div class="stage-body">'
                '<div class="box" style="max-width:600px;margin:40px auto;width:100%">'
                f'<div class="card-head"><h1>Something went wrong</h1>'
                f'<span class="pill pill-red">HTTP {status}</span></div>'
                f'<p class="muted" style="margin-top:8px">{esc(message)}</p>'
                f'<div class="btn-row" style="margin-top:16px">'
                + extra_btn
                + f'<a class="{back_cls}" href="{esc(back)}">Go back</a>'
                '<a class="btn btn-secondary" href="/">Home</a>'
                '</div></div></div></main></div></body></html>'
            )
            self._send_html(status, body)
        else:
            self._send_json(status, {"ok": False, "error": message})

    def _unauthorized(self, query: dict,
                      error: str | None = None) -> None:
        if (self.path.split("?")[0] == "/" and self.command == "GET") or (
                error is not None and self._wants_html()):
            self._send_html(401, _login_form_html(
                dark=self._theme_dark(), error=error))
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
            elif path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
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
            elif path == "/settings":
                section = query.get("section", ["general"])[0]
                self._send_html(200, self._settings_page(section))
            elif path == "/api/memory/export":
                self._send_json(200, {"ok": True,
                                      "keys": self._memory_export()},
                                [("Content-Disposition",
                                  'attachment; filename="memory-export.json"')])
            elif path == "/api/diagnostics":
                bundle = self._diagnostics_bundle()
                self._send(200, bundle.encode("utf-8"), "text/plain",
                           [("Content-Disposition",
                             'attachment; filename="diagnostics.txt"')])
            elif path.startswith("/runs/"):
                run_id = urllib.parse.unquote(path[len("/runs/"):])
                if not run_id or "/" in run_id:
                    self._send_json(404, {"ok": False, "error": "not found"})
                    return
                run = self._find_run(run_id)
                if run is None:
                    self._error_page(404, f"no run: {run_id}")
                    return
                self._send_html(200, self._run_page(run_id, run))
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
                if self._wants_html():
                    self._send_html(
                        429,
                        _login_form_html(
                            dark=self._theme_dark(),
                            error=("Too many failed login attempts. "
                                   f"Try again in {retry_after}s."),
                        ),
                        [("Retry-After", str(retry_after))],
                    )
                else:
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
                self._unauthorized(
                    query,
                    error="Invalid daemon auth token. Check daemon.auth and try again.",
                )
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
            if path == "/chat":
                self._handle_chat(body)
            elif path == "/api/approvals/decide":
                self._handle_decide(body)
            elif path == "/api/runs/stop":
                reply = self.backend._daemon_request("orchestrator_stop")
                if reply is None:
                    self._error_page(503, "daemon unreachable: "
                                          "could not stop the run")
                    return
                if not reply.get("ok"):
                    self._error_page(503, "daemon could not stop the run: "
                                          + str(reply.get("error") or "unknown error"))
                    return
                nxt = body.get("next") or "/"
                if not (isinstance(nxt, str) and nxt.startswith("/")
                        and not nxt.startswith("//")):
                    nxt = "/"
                self._after_post_to(nxt, {"ok": True, "stopped": reply.get("stopped", [])})
            elif path.startswith("/api/runs/") and path.endswith("/stop"):
                parts = [p for p in path.split("/") if p]
                if len(parts) != 4 or parts[3] != "stop":
                    self._send_json(404, {"ok": False, "error": "not found"})
                    return
                run_id = urllib.parse.unquote(parts[2])
                if not run_id:
                    self._send_json(404, {"ok": False, "error": "not found"})
                    return
                reply = self.backend._daemon_request(
                    "orchestrator_stop", run_id=run_id)
                if reply is None:
                    self._error_page(503, "daemon unreachable: "
                                          "could not stop the run")
                    return
                if not reply.get("ok"):
                    self._error_page(503, "daemon could not stop the run: "
                                          + str(reply.get("error") or "unknown error"))
                    return
                default_next = f"/runs/{urllib.parse.quote(run_id)}"
                nxt = body.get("next") or default_next
                if not (isinstance(nxt, str) and nxt.startswith("/")
                        and not nxt.startswith("//")):
                    nxt = default_next
                self._after_post_to(
                    nxt, {"ok": True, "stopped": reply.get("stopped", [])})
            elif path.startswith("/settings/"):
                self._handle_settings_post(path[len("/settings/"):], body)
            elif path == "/api/readonly":
                raw = body.get("enabled", body.get("readonly"))
                if isinstance(raw, str):
                    raw = raw.strip().lower() in ("1", "true", "yes", "on")
                if not isinstance(raw, bool):
                    self._send_json(400, {"ok": False,
                                          "error": "POST /api/readonly needs enabled: true/false"})
                    return
                nxt = body.get("next")
                if not (isinstance(nxt, str) and nxt.startswith("/")
                        and not nxt.startswith("//")):
                    nxt = "/"
                try:
                    value = self.backend.set_readonly(raw)
                except Exception as exc:
                    self._error_page(503, f"policyd unavailable: {exc}", back=nxt)
                    return
                self._after_post_to(nxt, {"ok": True, "readonly": value})
            elif path == "/api/kill":
                raw = body.get("killed", True)
                if isinstance(raw, str):
                    raw = raw.strip().lower() in ("1", "true", "yes", "on")
                nxt = body.get("next")
                if not (isinstance(nxt, str) and nxt.startswith("/")
                        and not nxt.startswith("//")):
                    nxt = "/"
                try:
                    killed = self.backend.set_killed(bool(raw))
                except Exception as exc:
                    self._error_page(503, f"policyd unavailable: {exc}", back=nxt)
                    return
                self._after_post_to(nxt, {"ok": True, "killed": killed})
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
                # Add a provider (local, cloud, or CLI). ADR-017 retires
                # the ADR-013 UI key opt-in: a pasted api_key is ALWAYS
                # rejected by add_provider (400) -- it never reaches a
                # key file, the entry, the response or any log line.
                try:
                    entry = _parse_provider_entry(body)
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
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
                workspace_raw = body.get("workspace")
                workspace = None
                if isinstance(workspace_raw, str) and workspace_raw.strip():
                    candidate_ws = workspace_raw.strip()
                    allowed_ws = {
                        os.path.normcase(os.path.normpath(w))
                        for w in self.backend.allowed_workspaces()
                    }
                    if os.path.normcase(os.path.normpath(candidate_ws)) not in allowed_ws:
                        self._send_json(400, {"ok": False, "error": "unknown workspace"})
                        return
                    workspace = candidate_ws
                reply = self.backend.retry_run(
                    run_id,
                    sensitivity if isinstance(sensitivity, str) else None,
                    workspace=workspace)
                if reply is None:
                    self._send_json(503, {"ok": False,
                                          "error": "daemon unreachable"})
                    return
                if self._wants_html():
                    nxt = body.get("next")
                    if isinstance(nxt, str) and nxt.startswith("/") and not nxt.startswith("//"):
                        self._after_post_to(nxt, reply)
                    else:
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

    # -- web UI v4 handlers (ADR-017) ------------------------------------
    _SETTINGS_SECTIONS = ("general", "workspaces", "models", "tools",
                          "safety", "approvals", "audit", "memory",
                          "system", "advanced")

    def _settings_redirect(self, section: str, payload: dict) -> None:
        """Browser form posts redirect back to their Settings section."""
        self._after_post_to(f"/settings?section={section}", payload)

    def _audit_or_error(self, action: str, details: dict) -> bool:
        """Record a Settings change; False (error page sent) on failure."""
        try:
            self.backend.record_settings_change(action, details)
        except Exception as exc:
            self._error_page(
                503, "policyd is down: the change could not be audited "
                     f"({exc}) -- nothing further was written")
            return False
        return True

    def _handle_chat(self, body: dict) -> None:
        """POST /chat: validate, mint a run token, start an async run.

        The minted token is never rendered anywhere; a failed start
        renders an error page naming the failure (never the token).
        """
        from policy.client import PolicyUnavailable  # lazy

        message = body.get("message")
        if not isinstance(message, str) or not message.strip():
            self._error_page(400, "Chat needs a message: tell the agent "
                                  "what to do.")
            return
        message = message.strip()
        raw_chat_id = body.get("chat_id")
        chat_id = ""
        if raw_chat_id is not None:
            if not isinstance(raw_chat_id, str):
                self._error_page(400, "chat_id must be a string")
                return
            chat_id = raw_chat_id.strip()
            if chat_id and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", chat_id):
                self._error_page(400, "invalid chat_id format")
                return
        workspace = body.get("workspace")
        if not isinstance(workspace, str) or not workspace.strip():
            workspace = os.getcwd()
        else:
            workspace = workspace.strip()
        allowed = {os.path.normcase(os.path.normpath(w))
                   for w in self.backend.allowed_workspaces()}
        if os.path.normcase(os.path.normpath(workspace)) not in allowed:
            self._error_page(400, f"workspace {workspace!r} is not an "
                                  "allowed workspace (see Settings > "
                                  "Workspaces)")
            return
        model = body.get("model")
        if model is None or (isinstance(model, str) and not model.strip()):
            model = "auto"
        elif isinstance(model, str):
            model = model.strip()
        else:
            self._error_page(400, "model must be a provider name or 'auto'")
            return
        providers_by_name = {p["name"]: p for p in self.backend.providers()}
        if model != "auto" and model not in providers_by_name:
            self._error_page(400, f"unknown model/provider: {model!r}")
            return
        mode = body.get("mode")
        if mode is None or (isinstance(mode, str) and not mode.strip()):
            mode = self.backend.get_ui_settings().get("default_mode", "ask")
        elif isinstance(mode, str):
            mode = mode.strip()
        else:
            self._error_page(400, "mode must be look, ask or every")
            return
        if mode not in ("look", "ask", "every"):
            self._error_page(400, "mode must be look, ask or every")
            return
        try:
            status = self.backend.status()
        except Exception:
            status = {}
        if status.get("killed"):
            self._error_page(
                403,
                "The agent is stopped: the kill switch is on. Turn it off "
                "in Settings > Safety to run a chat.",
                action_href="/settings?section=safety",
                action_label="Open Settings > Safety",
            )
            return
        if status.get("readonly"):
            self._error_page(
                403,
                "The agent is read-only: read-only mode is on. Turn it off "
                "in Settings > Safety to run a chat that changes things.",
                action_href="/settings?section=safety",
                action_label="Open Settings > Safety",
            )
            return
        sensitivity = ("secret" if self.backend.get_ui_settings().get(
            "ask_before_online") else "public")
        if (
            model != "auto"
            and sensitivity == "secret"
            and providers_by_name[model].get("egress") == "cloud-backed"
        ):
            self._error_page(
                403,
                f"Model {model!r} is cloud-backed, but 'Ask before sending "
                "task content online' is ON (Local-only mode). Turn it OFF "
                "in Settings > Models or choose a local-only model.",
                action_href="/settings?section=models",
                action_label="Open Settings > Models",
            )
            return
        tool_names = [t.get("name") for t in self.backend.tools()
                      if isinstance(t, dict) and t.get("name")]
        try:
            token = self.backend.issue_token(
                scope_folders=[workspace], tools=tool_names,
                duration_seconds=3600, network=False)
        except PolicyUnavailable:
            self._error_page(503, "policyd is down: could not mint a run "
                                  "token")
            return
        except Exception as exc:
            self._error_page(503, f"could not mint a run token: {exc}")
            return
        project = os.path.basename(os.path.normpath(workspace)) or workspace
        daemon_kwargs = {
            "task": message,
            "sensitivity": sensitivity,
            "mode": mode,
            "token": token,
            "workspace": workspace,
            "project": project,
        }
        if chat_id:
            daemon_kwargs["chat_id"] = chat_id
        if model != "auto":
            daemon_kwargs["architect"] = model
            daemon_kwargs["workers"] = [model]
        reply = self.backend._daemon_request(
            "orchestrator_run_async", **daemon_kwargs)
        if reply is None:
            self._error_page(503, "daemon unreachable: the run could not "
                                  "be started")
            return
        if not reply.get("ok"):
            self._error_page(503, "daemon could not start the run: "
                                  + str(reply.get("error") or "unknown error"))
            return
        run_id = reply.get("run_id")
        if not run_id:
            self._error_page(503, "daemon started a run but returned no "
                                  "run id")
            return
        if self._wants_html():
            q_id = urllib.parse.quote(str(run_id))
            if chat_id:
                q_cid = urllib.parse.quote(chat_id)
                loc = f"/?chat={q_cid}&run={q_id}#turn-{q_id}"
            else:
                loc = f"/?run={q_id}#turn-{q_id}"
            self.send_response(303)
            self.send_header("Location", loc)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            payload = {"ok": True, "run_id": run_id}
            if chat_id:
                payload["chat_id"] = chat_id
            self._send_json(200, payload)

    def _handle_decide(self, body: dict) -> None:
        """POST /api/approvals/decide: the ONE exact-action decide path.

        Approve mints the identical approval the chat path mints
        (approve_with_hash); deny revokes a live approval for the
        exact call first, then records the denial. Bad input is a
        400, never a 500. Redirects (303) to `next`, a same-site
        path (default "/").
        """
        from policy.client import PolicyError, PolicyUnavailable  # lazy

        token_id = body.get("token_id")
        tool_name = body.get("tool_name")
        arg_hash = body.get("arg_hash")
        decision = body.get("decision")
        nxt = body.get("next") or "/"
        if not (isinstance(token_id, str) and token_id.strip()
                and isinstance(tool_name, str) and tool_name.strip()):
            self._error_page(400, "decide needs token_id and tool_name")
            return
        if not _is_hex_hash(arg_hash):
            self._error_page(400, "arg_hash must be a 64-character "
                                  "lowercase hex digest")
            return
        if decision not in ("approve", "deny"):
            self._error_page(400, "decision must be approve or deny")
            return
        level_raw = body.get("level")
        try:
            level = (int(level_raw) if level_raw is not None
                     else self.backend._tool_level(tool_name.strip()))
        except (TypeError, ValueError):
            self._error_page(400, "level must be a number")
            return
        if not (isinstance(nxt, str) and nxt.startswith("/")
                and not nxt.startswith("//")):
            nxt = "/"
        token_id = token_id.strip()
        tool_name = tool_name.strip()
        details = {"token_id": token_id, "tool": tool_name, "level": level}
        try:
            if decision == "approve":
                new_id = self.backend.approve_with_hash(
                    token_id, tool_name, level, arg_hash, 600)
                if not self._audit_or_error("approval_granted", details):
                    return
                payload = {"ok": True, "approval_id": new_id,
                           "decision": "approve"}
            else:
                # Revoke a live approval for this exact call first.
                for approval in self.backend.approvals():
                    try:
                        matches = (
                            str(approval.get("token_id")) == token_id
                            and str(approval.get("tool_name")) == tool_name
                            and int(approval.get("level")) == level
                            and str(approval.get("arg_hash")) == arg_hash)
                    except (TypeError, ValueError):
                        continue
                    if matches:
                        try:
                            self.backend.revoke_approval(
                                str(approval.get("id")))
                        except Exception:
                            pass
                        break
                self.backend.deny_request(token_id, tool_name, level,
                                          arg_hash)
                if not self._audit_or_error("approval_denied", details):
                    return
                payload = {"ok": True, "decision": "deny"}
        except PolicyError as exc:
            if "arg_hash" in str(exc):
                self._error_page(400, str(exc))
                return
            raise
        except PolicyUnavailable:
            self._error_page(503, "policyd is down: the decision could "
                                  "not be recorded")
            return
        self._after_post_to(nxt, payload)

    def _handle_settings_post(self, action: str, body: dict) -> None:
        """POST /settings/<action>: every Settings mutation (ADR-017).

        Every successful POST calls record_settings_change (fail
        closed when policyd is down: render an error, write nothing
        more). Browser posts redirect back to their section; API
        clients get JSON. The Safety kill/read-only switches are the
        exception: they post to the existing /api/kill and
        /api/readonly endpoints (already policyd-audited), not here.
        """
        section = body.get("section")
        if not isinstance(section, str) \
                or section not in self._SETTINGS_SECTIONS:
            section = action.split("/")[0]
            if section not in self._SETTINGS_SECTIONS:
                section = "general"

        def bad(message: str) -> None:
            self._error_page(400, message,
                             back=f"/settings?section={section}")

        def unavailable(exc: Exception) -> None:
            self._error_page(503, "policyd is down: the change could not "
                                  f"be recorded ({exc})",
                             back=f"/settings?section={section}")

        try:
            if action == "general":
                theme = body.get("theme")
                mode = body.get("default_mode")
                if isinstance(theme, str) and theme in ("light", "dark"):
                    # A browser cookie only -- no policy change, no audit.
                    cookie = (f"theme={theme}; SameSite=Lax; Path=/; "
                              f"Max-Age={365 * 24 * 3600}")
                    nxt = body.get("next")
                    if not (isinstance(nxt, str) and nxt.startswith("/")
                            and not nxt.startswith("//")):
                        nxt = "/settings?section=general"
                    if self._wants_html():
                        self.send_response(303)
                        self.send_header("Location", nxt)
                        self.send_header("Set-Cookie", cookie)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    else:
                        self._send_json(200, {"ok": True, "theme": theme},
                                        [("Set-Cookie", cookie)])
                    return
                if mode is None:
                    bad("General needs a theme or a default_mode")
                    return
                if mode not in ("look", "ask", "every"):
                    bad("default_mode must be look, ask or every")
                    return
                self.backend.set_ui_setting("default_mode", mode)
                if not self._audit_or_error(
                        "default_mode_changed", {"default_mode": mode}):
                    return
                self._settings_redirect(
                    "general", {"ok": True, "default_mode": mode})
                return
            if action == "workspaces/add":
                path = body.get("path")
                access = body.get("access") or "read-only"
                if not isinstance(path, str) or not path.strip():
                    bad("a workspace needs a path")
                    return
                if access not in ("read-only", "read-write"):
                    bad("workspace access must be read-only or read-write")
                    return
                self.backend.set_workspace(path.strip(), access)
                if not self._audit_or_error(
                        "workspace_added",
                        {"path": path.strip(), "access": access}):
                    return
                self._settings_redirect(
                    "workspaces", {"ok": True, "path": path.strip()})
                return
            if action == "workspaces/remove":
                path = body.get("path")
                if not isinstance(path, str) or not path.strip():
                    bad("a workspace needs a path")
                    return
                if not self.backend.remove_workspace(path.strip()):
                    bad(f"unknown workspace: {path.strip()}")
                    return
                if not self._audit_or_error(
                        "workspace_removed", {"path": path.strip()}):
                    return
                self._settings_redirect(
                    "workspaces", {"ok": True, "removed": path.strip()})
                return
            if action == "models/add":
                # ADR-017 rule 4: no secret field is ever accepted here.
                for field in ("api_key", "key", "secret", "token"):
                    value = body.get(field)
                    if isinstance(value, str) and value.strip():
                        bad("pasting a key or secret into Settings is not "
                            "allowed (ADR-017 rule 4): set the named env "
                            "var instead")
                        return
                try:
                    entry = _parse_provider_entry(body)
                except ValueError as exc:
                    bad(str(exc))
                    return
                if "name" not in entry:
                    bad("a model needs a name")
                    return
                try:
                    result = self.backend.add_provider(entry)
                except ValueError as exc:
                    bad(str(exc))
                    return
                if not self._audit_or_error(
                        "provider_added", {"provider": entry["name"]}):
                    return
                self._settings_redirect(
                    "models", {"ok": True, "provider": result["provider"]})
                return
            if action == "models/remove":
                name = body.get("name")
                if not isinstance(name, str) or not name.strip():
                    bad("a model needs a name")
                    return
                try:
                    result = self.backend.remove_provider(name.strip())
                except ValueError as exc:
                    bad(str(exc))
                    return
                if not self._audit_or_error(
                        "provider_removed", {"provider": name.strip()}):
                    return
                self._settings_redirect(
                    "models", {"ok": True, "removed": result["removed"]})
                return
            if action == "models/orchestrator":
                architect = body.get("architect")
                if architect is None or (isinstance(architect, str)
                                         and not architect.strip()):
                    architect = None
                elif isinstance(architect, str):
                    architect = architect.strip()
                else:
                    bad("architect must be a provider name")
                    return
                workers_raw = body.get("workers", [])
                if isinstance(workers_raw, str):
                    workers = ([workers_raw.strip()]
                               if workers_raw.strip() else [])
                elif isinstance(workers_raw, list):
                    workers = [str(w).strip() for w in workers_raw
                               if str(w).strip()]
                else:
                    bad("workers must be provider names")
                    return
                try:
                    result = self.backend.set_orchestrator_config(
                        architect, workers)
                except ValueError as exc:
                    bad(str(exc))
                    return
                if not self._audit_or_error(
                        "orchestrator_config_changed",
                        {"architect": architect, "workers": workers}):
                    return
                self._settings_redirect(
                    "models", {"ok": True, "orchestrator": result})
                return
            if action == "models/ask-online":
                raw = body.get("ask_before_online")
                if isinstance(raw, str):
                    value = raw.strip().lower() in ("1", "true", "yes", "on")
                elif isinstance(raw, bool):
                    value = raw
                else:
                    bad("ask_before_online must be true or false")
                    return
                self.backend.set_ui_setting("ask_before_online", value)
                if not self._audit_or_error(
                        "ask_before_online_changed",
                        {"ask_before_online": value}):
                    return
                self._settings_redirect(
                    "models", {"ok": True, "ask_before_online": value})
                return
            if action == "tools/toggle":
                tool = body.get("tool")
                if not isinstance(tool, str) or not tool.strip():
                    bad("a tool toggle needs a tool name")
                    return
                tool = tool.strip()
                known = {t.get("name") for t in self.backend.tools()
                         if isinstance(t, dict)}
                if tool not in known:
                    bad(f"unknown tool: {tool}")
                    return
                raw = body.get("disabled")
                if isinstance(raw, str):
                    disabled = raw.strip().lower() in (
                        "1", "true", "yes", "on")
                elif isinstance(raw, bool):
                    disabled = raw
                else:
                    bad("a tool toggle needs disabled: 0 or 1")
                    return
                # Restriction-only (ADR-017 rule 2): never trust the
                # form -- the registered level decides, not the
                # request. Enabling a level-4 tool, or carrying a
                # level above the registered one, is a 400 with
                # nothing written.
                registered = self.backend._tool_level(tool)
                level_raw = body.get("level")
                if level_raw is not None:
                    try:
                        forged = int(level_raw)
                    except (TypeError, ValueError):
                        bad("level must be a number")
                        return
                    if forged > registered:
                        bad(f"level {forged} is above the registered "
                            f"level {registered} for {tool}")
                        return
                if not disabled and registered >= 4 \
                        and tool in self.backend.list_disabled_tools():
                    bad(f"cannot turn on {tool}: level {registered} "
                        "tools are blocked by policy")
                    return
                self.backend.set_tool_disabled(tool, disabled)
                if not self._audit_or_error(
                        "tool_disabled_changed",
                        {"tool": tool, "disabled": disabled}):
                    return
                self._settings_redirect(
                    "tools", {"ok": True, "tool": tool, "disabled": disabled})
                return
            if action == "audit/verify":
                try:
                    result = self.backend.audit_verify()
                    notice = ("Audit log verified: "
                              f"valid={result.get('valid')}, "
                              f"errors={result.get('errors') or []}.")
                except Exception as exc:
                    notice = f"Audit verification failed: {exc}"
                self._send_html(200, self._settings_page("audit",
                                                         notice=notice))
                return
            if action == "memory/forget":
                key = body.get("key")
                if not isinstance(key, str) or not key.strip():
                    bad("a memory key is needed to forget it")
                    return
                try:
                    self.backend.forget_memory(key.strip())
                except ValueError as exc:
                    bad(str(exc))
                    return
                if not self._audit_or_error(
                        "memory_forgotten", {"key": key.strip()}):
                    return
                self._settings_redirect(
                    "memory", {"ok": True, "forgotten": key.strip()})
                return
            if action == "system/selfcheck":
                try:
                    result = self.backend.audit_verify()
                    status = self.backend.status()
                    notice = ("Self-check: audit log "
                              f"valid={result.get('valid')}, "
                              f"errors={result.get('errors') or []}; "
                              "policyd reachable="
                              f"{status.get('policyd_socket')}, "
                              f"killed={status.get('killed')}, "
                              f"readonly={status.get('readonly')}.")
                except Exception as exc:
                    notice = f"Self-check failed: {exc}"
                self._send_html(200, self._settings_page("system",
                                                         notice=notice))
                return
            if action == "advanced/diagnostics":
                bundle = self._diagnostics_bundle()
                self._send_html(200, self._settings_page(
                    "advanced",
                    notice="Diagnostics bundle generated "
                           "(secrets redacted).",
                    diagnostics=bundle))
                return
            if action == "advanced/reset":
                # reset_settings() audits itself (settings_reset);
                # it never touches workspaces or run records.
                self.backend.reset_settings()
                self._settings_redirect(
                    "advanced", {"ok": True, "reset": True})
                return
            self._send_json(404, {"ok": False, "error": "not found"})
        except ValueError as exc:
            bad(str(exc))
        except Exception as exc:
            unavailable(exc)

    def _memory_value_summary(self, value) -> str:
        """One short, redacted line summarising a Memory value."""
        from core.cli_providers import redact_secrets  # lazy

        if isinstance(value, dict):
            title = value.get("title")
            if isinstance(title, str) and title.strip():
                text = title.strip()
            else:
                text = json.dumps(value, default=str)[:200]
        elif isinstance(value, str):
            text = value[:200]
        else:
            text = json.dumps(value, default=str)[:200]
        return redact_secrets(text)

    def _memory_export(self) -> dict:
        """Memory keys for export, minus run records, redacted."""
        from core.memory import Memory  # lazy

        memory = Memory(self.backend.state_dir)
        out = {}
        for key in memory.list_keys():
            if key.startswith("orchestrator:"):
                continue
            out[key] = self._memory_value_summary(memory.get(key))
        return out

    def _diagnostics_bundle(self) -> str:
        """Redacted diagnostics: status + audit tail, no secrets."""
        from core.cli_providers import redact_secrets  # lazy

        try:
            status = self.backend.status()
        except Exception as exc:
            status = {"error": str(exc)}
        try:
            audit_tail = self.backend.audit(limit=20)
        except Exception:
            audit_tail = []
        text = ("OpenCobot diagnostics\n"
                + json.dumps({"status": status, "audit_tail": audit_tail},
                             indent=2, default=str))
        return redact_secrets(text)

    def _find_run(self, run_id: str) -> dict | None:
        """One run record: live daemon status first, stored record next."""
        reply = self.backend._daemon_request("orchestrator_status",
                                             run_id=run_id)
        if isinstance(reply, dict) and reply.get("ok"):
            if isinstance(reply.get("run"), dict):
                return reply["run"]
            runs = reply.get("runs")
            if isinstance(runs, list):
                for item in runs:
                    if isinstance(item, dict) \
                            and str(item.get("run_id")) == run_id:
                        return item
        try:
            from core.memory import Memory  # lazy

            stored_exact = Memory(self.backend.state_dir).get(
                f"orchestrator:run:{run_id}")
            if isinstance(stored_exact, dict):
                return stored_exact
        except Exception:
            pass
        for stored in self.backend.runs():
            if str(stored.get("run_id")) == run_id:
                return stored
        return None

    # -- status page (web UI v4: Codex-style + OpenCobot architecture) --
    def _status_page(self) -> str:
        status = self.backend.status()
        tools = self.backend.tools()
        try:
            pending = self.backend.pending_approvals()
        except Exception:
            pending = []
        # Fast config read on GET / (0ms, zero HTTP network ping).
        try:
            providers = self.backend.providers()
        except Exception:
            providers = []
        try:
            orch = self.backend.orchestrator_config()
        except Exception:
            orch = {"architect": None, "workers": []}
        try:
            runs = self.backend.runs()
        except Exception:
            runs = []
        daemon = bool(status["daemon_running"])
        try:
            all_runs = self.backend.chat_runs(daemon_running=daemon, limit=200)
        except Exception:
            all_runs = list(reversed(runs[:12]))
        try:
            ui_settings = self.backend.get_ui_settings()
        except Exception:
            ui_settings = {"default_mode": "ask", "ask_before_online": True}
        try:
            workspaces = self.backend.allowed_workspaces(daemon_running=daemon)
        except Exception:
            workspaces = [os.getcwd()]
        try:
            stored_ws = {
                os.path.normcase(os.path.normpath(str(w.get("path", "")))): str(w.get("access", ""))
                for w in self.backend.list_workspaces()
            }
        except Exception:
            stored_ws = {}
        esc = html.escape
        cwd = os.getcwd()
        split = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(split.query)
        panel = query.get("panel", ["approvals"])[0]
        if panel not in ("approvals", "changes"):
            panel = "approvals"
        new_chat = query.get("new", [""])[0] == "1"
        active_chat_id = (query.get("chat", [""])[0] or "").strip()
        active_run_id = (query.get("run", [""])[0] or "").strip()
        try:
            poll_n = max(0, int((query.get("_r", ["0"])[0] or "0").strip()))
        except ValueError:
            poll_n = 0
        if active_run_id and not any(
            str(r.get("run_id") or "") == active_run_id for r in all_runs
        ):
            found = self._find_run(active_run_id)
            if isinstance(found, dict):
                normalized_found = dict(found)
                if active_chat_id and not str(normalized_found.get("chat_id") or "").strip():
                    normalized_found["chat_id"] = active_chat_id
                all_runs.append(normalized_found)
                if not active_chat_id:
                    new_chat = False
        elif active_run_id:
            for idx, item in enumerate(all_runs):
                if str(item.get("run_id") or "") != active_run_id:
                    continue
                if active_chat_id and not str(item.get("chat_id") or "").strip():
                    item["chat_id"] = active_chat_id
                # Keep home view strictly in sync with /runs/<id> when
                # orchestrator_status(list) returned a still-running or
                # output-less snapshot during completion.
                if daemon and (
                    _is_run_running(item)
                    or (str(item.get("status") or "") == "done"
                        and not item.get("outputs"))
                ):
                    fresh = self._find_run(active_run_id)
                    if isinstance(fresh, dict):
                        merged = dict(item)
                        for k in ("status", "summary", "outputs", "error", "phase", "stopped"):
                            if k in fresh and fresh[k] is not None:
                                merged[k] = fresh[k]
                        if not str(merged.get("chat_id") or "").strip() and active_chat_id:
                            merged["chat_id"] = active_chat_id
                        all_runs[idx] = merged
                break
        if not new_chat and not active_chat_id and active_run_id:
            for item in all_runs:
                if str(item.get("run_id") or "") == active_run_id:
                    found_cid = str(item.get("chat_id") or "").strip()
                    if found_cid:
                        active_chat_id = found_cid
                    break

        recents, chats_by_id = _group_chat_threads(all_runs)
        if new_chat:
            visible_runs: list[dict] = []
            active_chat_id = ""
            composer_chat_id = secrets.token_hex(6)
        elif active_chat_id == "__legacy__":
            visible_runs = [
                r for r in all_runs
                if not str(r.get("chat_id") or "").strip()
            ]
            composer_chat_id = secrets.token_hex(6)
        elif active_chat_id:
            visible_runs = list(chats_by_id.get(active_chat_id, []))
            composer_chat_id = active_chat_id
        elif active_run_id:
            # Bookmark / legacy single-run link without chat_id.
            visible_runs = [
                r for r in all_runs
                if not str(r.get("chat_id") or "").strip()
                or str(r.get("run_id") or "") == active_run_id
            ]
            composer_chat_id = secrets.token_hex(6)
        else:
            grouped_recents = [
                t for t in recents
                if t["chat_id"] and t["chat_id"] != "__legacy__"
            ]
            if grouped_recents:
                active_chat_id = str(grouped_recents[0]["chat_id"])
                visible_runs = list(chats_by_id.get(active_chat_id, []))
                composer_chat_id = active_chat_id
            else:
                visible_runs = list(all_runs[-12:])
                composer_chat_id = secrets.token_hex(6)

        def pill(text: str, kind: str) -> str:
            return f'<span class="pill pill-{kind}">{esc(text)}</span>'

        readonly = bool(status["readonly"])
        killed = bool(status["killed"])
        policyd = bool(status["policyd_socket"])
        audit_count = int(status.get("audit_entries") or 0)
        visible_running = any(_is_run_running(r) for r in visible_runs)
        any_running = visible_running or any(_is_run_running(r) for r in all_runs)
        running_ids = [
            str(r.get("run_id") or "")
            for r in visible_runs
            if _is_run_running(r) and r.get("run_id")
        ]
        refresh_target_id = active_run_id or (running_ids[-1] if running_ids else "")
        next_poll_q: list[str] = []
        if active_chat_id and active_chat_id != "__legacy__":
            next_poll_q.append("chat=" + urllib.parse.quote(active_chat_id))
        elif active_chat_id == "__legacy__":
            next_poll_q.append("chat=__legacy__")
        if refresh_target_id:
            next_poll_q.append("run=" + urllib.parse.quote(refresh_target_id))
        next_poll_q.append(f"_r={poll_n + 1}")
        next_poll_url = "/?" + "&".join(next_poll_q)
        home_refresh = ""
        if visible_running and not new_chat:
            # Never put a #fragment inside <meta http-equiv="refresh">:
            # browsers treat same-path+query+#hash as an in-page scroll
            # and skip reloading the live response from the server.
            home_refresh = (
                f'<meta http-equiv="refresh" '
                f'content="1;url={esc(next_poll_url)}">'
            )
        chat_self_url = (
            f"/?chat={urllib.parse.quote(active_chat_id)}"
            if active_chat_id else "/"
        )
        if killed:
            chip, chip_kind = "Stopped", "red"
        elif pending:
            chip, chip_kind = "Needs your OK", "amber"
        elif any_running:
            chip, chip_kind = "Running", "info"
        else:
            chip, chip_kind = "Idle", "green"
        workspace_name = (os.path.basename(os.path.normpath(workspaces[0]))
                          if workspaces else "opencobot")
        default_mode = ui_settings.get("default_mode", "ask")
        if default_mode not in ("look", "ask", "every"):
            default_mode = "ask"
        ask_online = bool(ui_settings.get("ask_before_online", True))
        architect_name = str(orch.get("architect") or "").strip() or (
            str(providers[0].get("name", "")) if providers else "auto"
        )
        worker_names = [str(w) for w in (orch.get("workers") or []) if w]
        workers_summary = ", ".join(worker_names) if worker_names else "auto chain"
        local_count = sum(1 for p in providers if p.get("egress") == "local-only")
        cli_count = sum(1 for p in providers if p.get("kind") == "cli")
        cloud_count = sum(1 for p in providers if p.get("egress") == "cloud-backed")

        parts: list[str] = []
        parts.append(
            "<!DOCTYPE html>\n" + self._html_open()
            + "<head>" + _HEAD_META + home_refresh
            + "<title>OpenCobot</title>"
            + _PAGE_CSS + "</head>\n<body>"
        )
        parts.append('<div class="app-frame">')
        parts.append(self._rail_html(
            "chat", pending_count=len(pending), next_path=chat_self_url))

        # Left sidebar: Projects (workspaces), Recents, Architect Team, Safety.
        parts.append('<aside class="sidebar">')
        parts.append(
            '<div class="sb-header">'
            f'<a href="/" class="brand">{_BRAND_SVG}<span>OpenCobot</span></a>'
            '<span class="pill pill-green"><span class="dot"></span>Local</span>'
            '</div>'
        )
        parts.append(
            '<a href="/?new=1" class="sb-action">'
            f'{_ICON_NEW}<span>New chat</span></a>'
        )
        parts.append('<div class="sb-label">Projects</div>')
        parts.append('<ul class="sb-list">')
        for idx, ws in enumerate(workspaces):
            name = os.path.basename(os.path.normpath(ws)) or ws
            access = stored_ws.get(os.path.normcase(os.path.normpath(ws)))
            row_cls = "sb-row on" if idx == 0 else "sb-row"
            access_tag = (
                pill("RO", "amber") if access == "read-only" else ""
            )
            parts.append(
                f'<li><a href="/settings?section=workspaces" class="{row_cls}" '
                f'title="{esc(ws)}">'
                f'<span class="sb-row-main">{_ICON_FOLDER}'
                f'<span class="sb-trunc">{esc(name)}</span></span>'
                f'{access_tag}</a></li>'
            )
        parts.append('</ul>')

        parts.append('<div class="sb-label">Recents</div>')
        if recents:
            parts.append('<ul class="sb-list">')
            for item in recents[:20]:
                cid = str(item.get("chat_id") or "")
                rid = str(item.get("run_id") or "")
                rtask = str(item.get("title") or "Untitled chat")
                last_run = item.get("last_run") or {}
                rsummary = last_run.get("summary") or {}
                if not isinstance(rsummary, dict):
                    rsummary = {}
                if _is_run_running(last_run):
                    dot_col = "var(--info)"
                elif (last_run.get("stopped") or rsummary.get("stopped")
                      or str(last_run.get("status") or "") == "stopped"):
                    dot_col = "var(--danger)"
                elif rsummary.get("ok"):
                    dot_col = "var(--green)"
                else:
                    dot_col = "var(--amber)"
                count = int(item.get("count") or 1)
                count_badge = (
                    f'<span class="sb-badge">{count}</span>'
                    if count > 1 else ""
                )
                if cid:
                    href = f"/?chat={urllib.parse.quote(cid)}"
                    is_on = (not new_chat) and (cid == active_chat_id)
                else:
                    q_rid = urllib.parse.quote(rid)
                    href = f"/?run={q_rid}#turn-{q_rid}"
                    is_on = (not new_chat) and (not active_chat_id) and (rid == active_run_id)
                rc_cls = "sb-row on" if is_on else "sb-row"
                parts.append(
                    f'<li><a href="{href}" '
                    f'class="{rc_cls}" title="{esc(rtask)}">'
                    '<span class="sb-row-main">'
                    f'<span class="dot" style="color:{dot_col}"></span>'
                    f'<span class="sb-trunc">{esc(rtask)}</span>'
                    '</span>'
                    f'{count_badge}</a></li>'
                )
            parts.append('</ul>')
        else:
            parts.append(
                '<p class="faint" style="padding:2px 10px">No chats yet.</p>'
            )

        parts.append('<div class="sb-team">')
        parts.append(
            '<div class="sb-stat"><span style="font-weight:600;color:var(--text)">Agent Team</span>'
            '<a href="/settings?section=models">Edit</a></div>'
        )
        parts.append(
            f'<div class="sb-stat"><span>Architect</span>'
            f'<code class="sb-trunc">{esc(architect_name)}</code></div>'
        )
        parts.append(
            f'<div class="sb-stat"><span>Workers</span>'
            f'<span class="sb-trunc" title="{esc(workers_summary)}">{esc(workers_summary)}</span></div>'
        )
        parts.append('</div>')

        parts.append('<div class="sb-footer">')
        parts.append(
            '<div class="sb-stat"><span>Agent</span><span>'
            + ("running" if daemon else "stopped") + '</span></div>'
        )
        parts.append(
            '<div class="sb-stat"><span>Policyd</span><span>'
            + ("reachable" if policyd else "down") + '</span></div>'
        )
        parts.append(
            '<div class="sb-stat"><span>Read-only</span><span>'
            + ("ON" if readonly else "OFF") + '</span></div>'
        )
        parts.append(
            '<div class="sb-stat"><span>Kill switch</span><span>'
            + ("ON" if killed else "OFF") + '</span></div>'
        )
        parts.append(
            '<div class="sb-stat" style="margin-top:4px">'
            '<a href="/settings">Settings</a>'
            '<a href="/settings?section=models">Models</a>'
            '</div>'
        )
        parts.append('</div></aside>')

        # Center Stage: Top safety switches, hero/thread, dual-tier composer.
        parts.append('<section class="stage stage-chat">')
        stop_cls = ("btn btn-danger btn-sm" if any_running
                    else "btn btn-secondary btn-sm")
        ro_next = "false" if readonly else "true"
        ro_btn_cls = "btn btn-sm" if readonly else "btn btn-secondary btn-sm"
        ro_btn_style = (
            ' style="background:var(--amber);border-color:var(--amber);color:#111"'
            if readonly else ""
        )
        kill_next = "false" if killed else "true"
        kill_btn_cls = ("btn btn-danger btn-sm" if killed
                        else "btn btn-danger-outline btn-sm")
        kill_label = "Release kill switch" if killed else "Kill switch"
        privacy_lbl = "Local-only" if ask_online else "Cloud eligible"
        parts.append(
            '<div class="stage-top">'
            '<div class="stage-top-left">'
            f'<span style="font-weight:600">{esc(workspace_name)}</span>'
            + pill(chip, chip_kind)
            + pill(privacy_lbl, "green" if ask_online else "grey")
            + '</div>'
            '<div class="stage-top-right">'
            '<form method="post" action="/api/readonly" class="inline-form">'
            f'<input type="hidden" name="enabled" value="{ro_next}">'
            f'<input type="hidden" name="next" value="{esc(chat_self_url)}">'
            f'<button type="submit" class="{ro_btn_cls}"{ro_btn_style}>'
            f'Read-only: {"ON" if readonly else "OFF"}</button></form>'
            '<form method="post" action="/api/kill" class="inline-form">'
            f'<input type="hidden" name="killed" value="{kill_next}">'
            f'<input type="hidden" name="next" value="{esc(chat_self_url)}">'
            f'<button type="submit" class="{kill_btn_cls}">&#9632; {kill_label}</button></form>'
            '<form method="post" action="/api/runs/stop" class="inline-form">'
            f'<input type="hidden" name="next" value="{esc(chat_self_url)}">'
            f'<button type="submit" class="{stop_cls}">Stop run</button></form>'
            '<a href="/settings" class="btn btn-secondary btn-sm">Settings</a>'
            '</div></div>'
        )

        show_thread = not new_chat and bool(visible_runs)
        if show_thread:
            parts.append('<div class="stage-scroll chat-scroll"><div class="chat-scroll-inner">')
        else:
            parts.append('<div class="stage-scroll">')
        if killed:
            parts.append(
                '<div class="banner banner-red">'
                '<span><strong>Kill switch is ON</strong> — policyd blocks all tools '
                'and running tasks stop immediately.</span>'
                '<a class="btn btn-sm btn-secondary" '
                'href="/settings?section=safety">Safety</a></div>'
            )
        elif readonly:
            parts.append(
                '<div class="banner banner-amber">'
                '<span><strong>Read-only mode is ON</strong> — agent can inspect '
                'but cannot write changes.</span>'
                '<a class="btn btn-sm btn-secondary" '
                'href="/settings?section=safety">Safety</a></div>'
            )
        if not daemon:
            parts.append(
                '<div class="banner banner-info">'
                '<span>Local agent daemon is stopped — start with '
                '<code>opencobot daemon start</code> to run tasks.</span>'
                '<a class="btn btn-sm btn-secondary" '
                'href="/settings?section=system">System health</a></div>'
            )

        if not show_thread:
            parts.append(
                '<div class="hero-empty">'
                + _HERO_SVG
                + f'<h1 class="hero-title">What should we build in '
                f'<span class="hero-ws">{esc(workspace_name)}</span>?</h1>'
                '<p class="hero-sub">Safe by design, verified by default — '
                'models propose, <code>policyd</code> authorizes, real state is verified.</p>'
                '<div class="pipeline">'
                '<span class="pipe-node">User</span><span class="pipe-arrow">&rarr;</span>'
                '<span class="pipe-node">Gateway</span><span class="pipe-arrow">&rarr;</span>'
                '<span class="pipe-node guard">policyd</span><span class="pipe-arrow">&rarr;</span>'
                '<span class="pipe-node">Execute</span><span class="pipe-arrow">&rarr;</span>'
                '<span class="pipe-node proof">Verify + Audit</span>'
                '</div>'
                '<div class="hero-grid">'
                '<div class="mini-card">'
                '<div class="mini-card-head">'
                '<span class="mini-card-title">Multi-Model Team</span>'
                '<a href="/settings?section=models" class="faint">Configure &rarr;</a>'
                '</div>'
                f'<p style="margin-bottom:4px"><strong>Architect:</strong> <code>{esc(architect_name)}</code></p>'
                f'<p class="muted" style="margin-bottom:4px"><strong>Workers:</strong> {esc(workers_summary)}</p>'
                f'<p class="faint">{len(providers)} providers ({local_count} local, {cli_count} CLI, {cloud_count} cloud)</p>'
                '</div>'
                '<div class="mini-card">'
                '<div class="mini-card-head">'
                '<span class="mini-card-title">Safety &amp; Proof</span>'
                '<a href="/settings?section=audit" class="faint">Audit log &rarr;</a>'
                '</div>'
                '<p style="margin-bottom:4px">'
                + ('<span class="pill pill-green">policyd isolated</span> '
                   if policyd else '<span class="pill pill-red">policyd down</span> ')
                + '<span class="pill pill-grey">Network: OFF</span></p>'
                f'<p class="muted" style="margin-bottom:4px">Exact-action approvals &middot; Taint tracking</p>'
                f'<p class="faint">{len(tools)} typed tools &middot; {audit_count} hash-chained audit entries</p>'
                '</div>'
                '</div>'
                '</div>'
            )
        else:
            parts.append('<div class="chat-stream">')
            for run in visible_runs:
                summary = run.get("summary") or {}
                if not isinstance(summary, dict):
                    summary = {}
                run_id = str(run.get("run_id") or "")
                task_text = str(run.get("task") or "")
                run_mode = str(run.get("mode") or summary.get("mode") or "")
                run_sens = str(run.get("sensitivity") or summary.get("sensitivity") or "")
                run_ts = _human_time(run.get("ts"))
                raw_status = str(run.get("status") or "")
                subtasks = summary.get("subtasks") or []
                if not isinstance(subtasks, list):
                    subtasks = []
                has_failed_verdict = any(
                    _verdict_passed(sub.get("verdict")) is False
                    for sub in subtasks if isinstance(sub, dict)
                )
                if raw_status == "running" and not summary:
                    outcome, outcome_kind = "Running…", "info"
                elif run.get("stopped") or summary.get("stopped") or raw_status == "stopped":
                    outcome, outcome_kind = "Stopped", "red"
                elif summary.get("ok") and not has_failed_verdict:
                    outcome, outcome_kind = "Verified &amp; Done", "green"
                elif summary.get("ok"):
                    outcome, outcome_kind = "Needs attention", "amber"
                elif summary.get("needs_approval") or raw_status == "waiting":
                    outcome, outcome_kind = "Waiting for OK", "amber"
                else:
                    outcome, outcome_kind = "Needs attention", "amber"

                turn_attr = f' id="turn-{esc(run_id)}"' if run_id else ""
                parts.append(f'<div class="turn"{turn_attr}>')
                meta_bits = [
                    b for b in (
                        run_mode,
                        run_sens,
                        run_ts if run_ts != "unknown time" else "",
                    )
                    if b
                ]
                parts.append(
                    '<div class="msg-user"><div>'
                    f'<div class="msg-user-bubble">{esc(task_text)}</div>'
                    + (f'<div class="msg-user-meta">{esc(" · ".join(meta_bits))}</div>'
                       if meta_bits else "")
                    + '</div></div>'
                )
                parts.append('<div class="msg-agent">')
                q_rid = urllib.parse.quote(run_id) if run_id else ""
                run_cid = str(run.get("chat_id") or "").strip()
                if run_cid:
                    turn_next = (
                        f"/?chat={urllib.parse.quote(run_cid)}"
                        f"&run={q_rid}#turn-{q_rid}"
                    )
                else:
                    turn_next = f"/?run={q_rid}#turn-{q_rid}"
                stop_turn_btn = (
                    f'<form method="post" action="/api/runs/{q_rid}/stop" class="inline-form">'
                    f'<input type="hidden" name="next" value="{esc(turn_next)}">'
                    '<button type="submit" class="btn btn-danger-outline btn-sm">Stop</button></form>'
                    if run_id and daemon and raw_status == "running" and not summary else ""
                )
                retry_btn = (
                    f'<form method="post" action="/api/runs/{q_rid}/retry" class="inline-form">'
                    f'<input type="hidden" name="next" value="{esc(turn_next)}">'
                    '<button type="submit" class="btn btn-secondary btn-sm">Retry</button></form>'
                    if run_id and daemon and summary.get("queued") else ""
                )
                view_link = (
                    f'<a class="btn btn-secondary btn-sm" '
                    f'href="/runs/{q_rid}">View run &rarr;</a>'
                    if run_id else ""
                )
                refresh_turn_btn = (
                    f'<a class="btn btn-secondary btn-sm" '
                    f'href="{esc(next_poll_url)}">Refresh</a>'
                    if run_id and daemon and raw_status == "running" and not summary else ""
                )
                done_text_run = bool(
                    summary.get("ok")
                    and summary.get("done")
                    and not summary.get("integrated")
                )
                outputs_block = _outputs_html(
                    run.get("outputs"), done_text_run=done_text_run)
                if raw_status == "running" and not summary:
                    phase_text = str(run.get("phase") or "").strip()
                    detail_line = (
                        f'{esc(phase_text)} with <code>{esc(architect_name)}</code>&hellip;'
                        if phase_text
                        else f'OpenCobot is running your prompt with <code>{esc(architect_name)}</code>&hellip;'
                    )
                    parts.append(
                        '<div class="reply-card reply-thinking">'
                        '<div class="reply-head">'
                        '<span><strong>Thinking&hellip;</strong></span>'
                        '<span class="faint">Updating automatically every 1s</span>'
                        '</div>'
                        f'<p class="muted" style="margin:0">{detail_line}</p>'
                        '</div>'
                    )
                elif outputs_block:
                    parts.append(outputs_block)
                err_msg = summary.get("error") or run.get("error")
                if err_msg:
                    parts.append(
                        f'<div class="banner banner-amber" style="margin:2px 0">'
                        f'<span>{esc(str(err_msg))}</span></div>'
                    )
                parts.append(
                    '<div class="msg-agent-head">'
                    '<div class="btn-row">'
                    + _BRAND_SVG
                    + f'<span class="pill pill-{outcome_kind}">{outcome}</span>'
                    + (f'<code>{esc(run_id)}</code>' if run_id else "")
                    + '</div>'
                    f'<div class="btn-row">{stop_turn_btn}{refresh_turn_btn}{retry_btn}{view_link}</div>'
                    '</div>'
                )
                if subtasks:
                    parts.append('<ul class="step-list">')
                    for sub in subtasks[:6]:
                        if not isinstance(sub, dict):
                            continue
                        st = str(sub.get("status") or "pending")
                        st_kind = {
                            "done": "green",
                            "integrated": "green",
                            "verified": "green",
                            "needs_approval": "amber",
                            "queued": "amber",
                            "failed": "red",
                            "stopped": "red",
                        }.get(st, "grey")
                        worker = str(sub.get("worker") or sub.get("provider") or "")
                        v_ok = _verdict_passed(sub.get("verdict"))
                        verdict_badge = ""
                        if v_ok is not None:
                            verdict_badge = (
                                pill("verified", "green")
                                if v_ok
                                else pill("verify failed", "red")
                            )
                        sub_detail = ""
                        if st in ("failed", "queued", "needs_approval"):
                            raw_sub_err = str(sub.get("error") or sub.get("reason") or "").strip()
                            if raw_sub_err:
                                sub_detail = (
                                    f'<div class="faint" style="font-size:12px;margin-top:2px">'
                                    f'{esc(raw_sub_err[:360])}</div>'
                                )
                        parts.append(
                            '<li class="step-item">'
                            '<div>'
                            '<span>'
                            f'{esc(str(sub.get("title") or "Untitled step"))}'
                            + (f' <span class="faint">({esc(worker)})</span>' if worker else "")
                            + '</span>'
                            + sub_detail
                            + '</div>'
                            '<span class="btn-row">'
                            + verdict_badge
                            + pill(st, st_kind)
                            + '</span></li>'
                        )
                    if len(subtasks) > 6:
                        parts.append(
                            f'<li class="faint">+ {len(subtasks) - 6} more step(s)</li>'
                        )
                    parts.append('</ul>')
                integrated = summary.get("integrated") or []
                if integrated:
                    chips = " ".join(
                        f'<code>{esc(str(p))}</code>' for p in integrated[:6]
                    )
                    parts.append(
                        f'<p class="muted" style="margin-top:4px">Verified outputs: {chips}</p>'
                    )
                parts.append('</div></div>')
            parts.append('</div>')
        if show_thread:
            parts.append('</div>')
        parts.append('</div>')

        # Codex-style floating dual-tier composer at bottom of stage.
        ws_options = "".join(
            f'<option value="{esc(w)}">{esc(os.path.basename(os.path.normpath(w)) or w)}</option>'
            for w in workspaces
        )
        model_options = '<option value="auto" selected>Auto (Architect + Workers)</option>'
        for provider in providers:
            pname = str(provider.get("name", ""))
            model_options += f'<option value="{esc(pname)}">{esc(pname)}</option>'
        mode_labels = {
            "look": "Look only",
            "ask": "Ask for risky things",
            "every": "Ask for every change",
        }
        mode_options = "".join(
            f'<option value="{m}"{" selected" if m == default_mode else ""}>'
            f'{mode_labels[m]}</option>'
            for m in ("look", "ask", "every")
        )
        parts.append(
            '<div class="composer-wrap"><form method="post" action="/chat">'
            f'<input type="hidden" name="chat_id" value="{esc(composer_chat_id)}">'
            '<div class="composer-shelf">'
            '<div class="shelf-left">'
            f'<span class="shelf-item">{_ICON_COMPUTER}<span>This computer</span></span>'
            f'<span class="shelf-item">{_ICON_FOLDER}'
            f'<select name="workspace" class="ghost-select" aria-label="Workspace">{ws_options}</select></span>'
            '<span class="pill pill-grey">Token network: OFF</span>'
            '</div>'
            '<a href="/settings?section=models" class="faint">'
            + ("Secret / Local-only" if ask_online else "Cloud allowed")
            + '</a>'
            '</div>'
            '<div class="composer-box">'
            '<textarea id="chat-msg" name="message" rows="2" '
            'placeholder="Assign a task to your Architect… models propose, policyd authorizes every step"></textarea>'
            '<div class="composer-foot">'
            '<div class="composer-foot-left">'
            f'<select name="mode" class="ghost-select mode-select" aria-label="Mode">{mode_options}</select>'
            '</div>'
            '<div class="composer-foot-right">'
            f'<select name="model" class="ghost-select" aria-label="Model">{model_options}</select>'
            f'<button type="submit" class="send-circle" title="Send" aria-label="Send">{_ICON_ARROW_UP}</button>'
            '</div></div></div></form></div>'
        )
        parts.append('</section>')

        # Right inspector panel: Approvals / Changes tabs + Quick Open tiles.
        app_cls = ' class="on"' if panel == "approvals" else ""
        chg_cls = ' class="on"' if panel == "changes" else ""
        tab_prefix = (
            f"/?chat={urllib.parse.quote(active_chat_id)}&"
            if active_chat_id else "/?"
        )
        parts.append('<aside class="inspector">')
        parts.append(
            '<div class="tabs">'
            f'<a href="{tab_prefix}panel=approvals"{app_cls}>Approvals'
            + (f' ({len(pending)})' if pending else "")
            + '</a>'
            f'<a href="{tab_prefix}panel=changes"{chg_cls}>Changes</a>'
            '</div>'
        )
        if panel == "approvals":
            parts.append('<h2>Waiting for you</h2>')
            parts.append('<p class="muted" style="margin-bottom:10px">'
                         'If you do nothing, this stays blocked. Model proposes; only you approve.</p>')
            if not pending:
                parts.append(
                    '<div class="box box-muted">'
                    '<p class="muted">Nothing is waiting — the agent hasn\'t '
                    'asked for anything.</p></div>'
                )
            for item in pending:
                try:
                    item_lvl = int(item.get("level", 0))
                except (TypeError, ValueError):
                    item_lvl = 0
                parts.append('<div class="approval-card">')
                parts.append(
                    '<div class="card-head">'
                    f'<strong><code>{esc(item["tool"])}</code></strong>'
                    + _level_pill(item_lvl) + '</div>'
                )
                parts.append(
                    '<div class="approval-meta">'
                    f'Token: <code>{esc(item["token_id"])}</code>'
                    f' &middot; Level {esc(str(item["level"]))}'
                    f' &middot; {esc(_human_time(item.get("ts")))}'
                    + (f'<br>Reason: {esc(str(item.get("reason", "")))}'
                       if item.get("reason") else "")
                    + f'<br>Exact hash: <code>{esc(item["arg_hash"][:12])}…</code>'
                    '</div>'
                )
                parts.append(self._decide_forms(item, next_url="/"))
                parts.append(
                    '<p class="faint" style="margin-top:8px">'
                    'Exact-action lock: allows only this tool + argument hash for 10 min.</p>'
                )
                parts.append('</div>')
        else:
            parts.append('<h2>Changes</h2>')
            changed = []
            for run in runs:
                summary = run.get("summary") or {}
                if isinstance(summary, dict):
                    for path in summary.get("integrated") or []:
                        changed.append((run.get("project") or "?", str(path)))
            if not changed:
                parts.append(
                    '<div class="box box-muted">'
                    '<p class="muted">No changes yet.</p></div>'
                )
            for project, path in changed[:20]:
                parts.append(
                    '<div class="change-item">'
                    f'<code>{esc(path)}</code>'
                    + pill(str(project), "grey") + '</div>'
                )

        parts.append('<div style="margin-top:auto;padding-top:14px">')
        parts.append('<div class="sb-label" style="padding-left:0">Open</div>')
        parts.append(
            '<div class="tile-grid">'
            f'<a href="/settings?section=models" class="open-tile"><span class="ico">{_ICON_CPU}</span><span>Models &amp; Team</span></a>'
            f'<a href="/settings?section=safety" class="open-tile"><span class="ico">{_ICON_SHIELD}</span><span>Safety &amp; Kill</span></a>'
            f'<a href="/settings?section=tools" class="open-tile"><span class="ico">{_ICON_WRENCH}</span><span>Tools ({len(tools)})</span></a>'
            f'<a href="/settings?section=audit" class="open-tile"><span class="ico">{_ICON_LIST}</span><span>Audit ({audit_count})</span></a>'
            '</div></div>'
        )
        parts.append('</aside>')
        parts.append('</div>')

        # Whisper-quiet collapsed drawer below fold for manual L3 tokens & API links.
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
                action = '<span class="muted">No approval needed — allowed in scope</span>'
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
                        "array": '["item"]',
                        "object": '{"key": "value"}',
                    }.get(ptype, "")
                    req_attr = " required" if prop in required else ""
                    fields.append(
                        f'<div class="field"><label>{esc(prop)} '
                        f'<span class="hint">({esc(ptype)}'
                        f'{" — required" if prop in required else " — optional"}'
                        f')</span></label>'
                        f'<input name="arg_{esc(prop)}"'
                        + (f' placeholder="{esc(placeholder)}"'
                           if placeholder else "")
                        + req_attr + '></div>'
                    )
                fields.append(
                    '<div class="form-grid">'
                    '<div class="field"><label>Duration (seconds)</label>'
                    '<input name="duration_seconds" value="600"></div>'
                    '<div class="field"><label>Scope folder</label>'
                    f'<input name="scope_folders" value="{esc(cwd)}"></div>'
                    '</div>'
                )
                action = (
                    '<form method="post" action="/api/tokens" class="l3-form">'
                    f'<input type="hidden" name="tool_name" value="{esc(name)}">'
                    + "".join(fields)
                    + '<div><button type="submit" class="btn btn-sm">'
                    'Approve + show token</button></div></form>'
                )
            tool_rows.append(
                f'<tr><td><code>{esc(name)}</code></td>'
                f'<td>{_level_pill(level_int)}</td>'
                f'<td>{esc(desc)}</td><td>{action}</td></tr>'
            )

        parts.append(
            '<div class="bottom-strip">'
            '<details class="tools-drawer">'
            '<summary>'
            '<span>Tools — what the agent can do</span>'
            f'<span class="faint">{len(tools)} typed tools (execute + verify) · Expand manual L3 approvals</span>'
            '</summary>'
            '<div class="tools-drawer-body">'
            '<p class="muted" style="margin-bottom:10px">Approving does nothing on '
            'its own — the agent needs the token shown after you approve.</p>'
            '<div class="table-wrap"><table>'
            '<tr><th>Tool</th><th>Level</th><th>What it does</th><th>Approval</th></tr>'
            + "".join(tool_rows) +
            '</table></div></div></details>'
            '<div class="api-foot">'
            '<div class="api-links">'
            '<a href="/api/status">/api/status</a>'
            '<a href="/api/tools">/api/tools</a>'
            '<a href="/api/approvals">/api/approvals</a>'
            '<a href="/api/audit">/api/audit</a>'
            '<a href="/api/providers">/api/providers</a>'
            '<a href="/api/benchmark">/api/benchmark</a>'
            '</div>'
            '<span>OpenCobot · local-only (127.0.0.1)</span>'
            '</div></div>'
        )
        parts.append('</body></html>')
        return "".join(parts)

    def _decide_forms(self, item: dict, next_url: str = "/") -> str:
        """Approve-once + Deny forms for one pending item (ADR-017).

        Both post identical fields to the one decide endpoint
        (/api/approvals/decide); only `decision` differs.
        """
        esc = html.escape
        hidden = (
            f'<input type="hidden" name="token_id" '
            f'value="{esc(item["token_id"])}">'
            f'<input type="hidden" name="tool_name" '
            f'value="{esc(item["tool"])}">'
            f'<input type="hidden" name="level" '
            f'value="{esc(str(item["level"]))}">'
            f'<input type="hidden" name="arg_hash" '
            f'value="{esc(item["arg_hash"])}">'
            f'<input type="hidden" name="next" '
            f'value="{esc(next_url)}">'
        )
        return (
            '<div class="decide-row">'
            '<form method="post" action="/api/approvals/decide">'
            + hidden
            + '<input type="hidden" name="decision" value="approve">'
            '<input type="submit" value="Approve once"></form>'
            '<form method="post" action="/api/approvals/decide">'
            + hidden
            + '<input type="hidden" name="decision" value="deny">'
            '<input type="submit" class="danger" value="Deny"></form>'
            '</div>'
        )

    # -- Settings page (web UI v4) ---------------------------------------
    def _settings_page(self, section: str, notice: str | None = None,
                       diagnostics: str | None = None) -> str:
        if section not in self._SETTINGS_SECTIONS:
            section = "general"
        esc = html.escape
        labels = {"general": "General", "workspaces": "Workspaces",
                  "models": "Models", "tools": "Tools", "safety": "Safety",
                  "approvals": "Approvals", "audit": "Activity log",
                  "memory": "Memory", "system": "System health",
                  "advanced": "Advanced"}
        next_path = f"/settings?section={section}"
        rail_active = section if section in (
            "approvals", "workspaces", "models", "tools", "safety", "audit"
        ) else "settings"
        parts = [
            "<!DOCTYPE html>\n" + self._html_open()
            + "<head>" + _HEAD_META
            + f"<title>OpenCobot — Settings · {labels[section]}</title>"
            + _PAGE_CSS + "</head>\n<body>"
        ]
        parts.append('<div class="app-frame">')
        parts.append(self._rail_html(rail_active, next_path=next_path))
        parts.append('<aside class="sidebar">')
        parts.append(
            '<div class="sb-header">'
            f'<a href="/" class="brand">{_BRAND_SVG}<span>Settings</span></a>'
            '</div>'
        )
        parts.append(
            '<a href="/" class="sb-action">&larr; <span>Back to chat</span></a>'
        )
        parts.append('<div class="sb-label">Configuration</div>')
        parts.append('<ul class="settingsnav">')
        for key in self._SETTINGS_SECTIONS:
            cls = ' class="on"' if key == section else ""
            parts.append(f'<li><a href="/settings?section={key}"{cls}>'
                         f'{labels[key]}</a></li>')
        parts.append('</ul></aside>')
        parts.append('<main class="stage">')
        parts.append(
            '<div class="stage-top"><div class="stage-top-left">'
            f'<span style="font-weight:600">{labels[section]}</span>'
            '<span class="pill pill-grey">Policy-mediated</span>'
            '</div><div class="stage-top-right">'
            '<a class="btn btn-secondary btn-sm" href="/">Back to chat</a>'
            '</div></div>'
        )
        parts.append('<div class="stage-scroll">')
        if notice:
            lower_notice = notice.lower()
            banner_cls = ("banner-red" if "failed" in lower_notice
                          else "banner-green" if "valid=true" in lower_notice
                          else "banner-info")
            parts.append(f'<div class="banner {banner_cls}"><span>{esc(notice)}</span></div>')
        parts.append(self._settings_section_body(section,
                                                 diagnostics=diagnostics))
        parts.append('</div></main></div></body></html>')
        return "".join(parts)

    def _always_blocked_html(self) -> str:
        """The always-blocked list (policy.protected_paths), read-only."""
        esc = html.escape
        try:
            from policy.protected_paths import protected_roots  # lazy

            roots = protected_roots(self.backend.state_dir)
        except Exception:
            roots = []
        items = "".join(
            f'<li style="margin:4px 0"><code>{esc(str(r))}</code></li>'
            for r in roots
        )
        return (
            '<div class="box"><h3>Always blocked</h3>'
            '<p class="muted">These protected paths stay blocked even inside '
            'an allowed folder.</p>'
            '<ul style="list-style:none;padding:0;margin:8px 0 0">'
            + items + '</ul></div>'
        )

    def _settings_section_body(self, section: str,
                               diagnostics: str | None = None) -> str:
        esc = html.escape
        if section == "general":
            dark = self._theme_dark()
            try:
                ui_settings = self.backend.get_ui_settings()
            except Exception:
                ui_settings = {"default_mode": "ask"}
            default_mode = ui_settings.get("default_mode", "ask")
            mode_labels = {
                "look": "Look only",
                "ask": "Ask for risky things",
                "every": "Ask for every change",
            }
            mode_options = "".join(
                f'<option value="{m}"{" selected" if m == default_mode else ""}>'
                f'{mode_labels[m]}</option>'
                for m in ("look", "ask", "every")
            )
            return (
                '<div class="cards-grid">'
                '<div class="box"><h3>Appearance</h3>'
                '<p class="muted">Choose light or dark mode for this browser.</p>'
                '<form method="post" action="/settings/general">'
                '<input type="hidden" name="section" value="general">'
                '<div class="field"><label for="set-theme">Theme</label>'
                '<select id="set-theme" name="theme">'
                f'<option value="light"{" selected" if not dark else ""}>Light</option>'
                f'<option value="dark"{" selected" if dark else ""}>Dark</option>'
                '</select></div>'
                '<div class="form-actions"><input type="submit" value="Save theme"></div>'
                '</form></div>'
                '<div class="box"><h3>How careful should the agent be?</h3>'
                '<p class="muted">Default mode for new chats. The safety policy '
                'always applies.</p>'
                '<form method="post" action="/settings/general">'
                '<input type="hidden" name="section" value="general">'
                '<div class="field"><label for="set-mode">Default mode</label>'
                f'<select id="set-mode" name="default_mode">{mode_options}</select></div>'
                '<div class="form-actions"><input type="submit" value="Save default mode"></div>'
                '</form></div>'
                '</div>'
            )
        if section == "workspaces":
            try:
                workspaces = self.backend.list_workspaces()
            except Exception:
                workspaces = []
            rows = []
            for ws in workspaces:
                path = str(ws.get("path", ""))
                access = str(ws.get("access", ""))
                badge_cls = "pill-amber" if access == "read-only" else "pill-green"
                rows.append(
                    '<div class="row-item">'
                    '<div class="row-item-main">'
                    f'<strong class="mono wrap-anywhere">{esc(path)}</strong> '
                    f'<span class="pill {badge_cls}">{esc(access)}</span>'
                    '</div>'
                    '<form method="post" action="/settings/workspaces/remove" class="inline-form">'
                    '<input type="hidden" name="section" value="workspaces">'
                    f'<input type="hidden" name="path" value="{esc(path)}">'
                    '<input type="submit" class="danger btn-sm" value="Remove">'
                    '</form></div>'
                )
            body = "".join(rows) or (
                '<div class="box box-muted"><p class="muted">'
                'No workspaces stored yet. The current working directory is '
                'used by default.</p></div>'
            )
            body += (
                '<div class="box"><h3>Add a workspace</h3>'
                '<p class="muted">Grant read-only or read-write access to an '
                'existing directory.</p>'
                '<form method="post" action="/settings/workspaces/add">'
                '<input type="hidden" name="section" value="workspaces">'
                '<div class="form-grid">'
                '<div class="field"><label for="ws-path">Folder path</label>'
                '<input id="ws-path" name="path" placeholder="D:\\Projects\\my-app"></div>'
                '<div class="field"><label for="ws-access">Access</label>'
                '<select id="ws-access" name="access">'
                '<option value="read-only">Read only</option>'
                '<option value="read-write">Read and write</option>'
                '</select></div></div>'
                '<div class="form-actions"><input type="submit" value="Add workspace"></div>'
                '</form>'
                '<p class="muted" style="margin-top:10px">New workspaces take '
                'effect after the daemon restarts.</p></div>'
            )
            body += self._always_blocked_html()
            return body
        if section == "models":
            try:
                providers = self.backend.providers_enriched()
            except Exception:
                providers = []
            try:
                orch = self.backend.orchestrator_config()
            except Exception:
                orch = {"architect": None, "workers": []}
            try:
                ui_settings = self.backend.get_ui_settings()
            except Exception:
                ui_settings = {"ask_before_online": True}
            ask_online = bool(ui_settings.get("ask_before_online", True))
            cards = []
            for provider in providers:
                name = str(provider.get("name", ""))
                kind = str(provider.get("kind") or "")
                egress = str(provider.get("egress", ""))
                reachable = bool(provider.get("reachable"))
                key_status = str(provider.get("key_status", ""))
                roles = [str(r) for r in (provider.get("roles") or [])]
                d_use = int(provider.get("daily_usage") or 0)
                d_lim = provider.get("daily_limit")
                m_use = int(provider.get("monthly_usage") or 0)
                m_lim = provider.get("monthly_limit")
                d_pct = min(100, int((d_use / d_lim) * 100)) if d_lim else 0
                base_url = str(provider.get("base_url") or "")
                cli_bin = str(provider.get("cli_binary") or "")
                role_chips = (
                    " ".join(f'<span class="pill pill-grey">{esc(r)}</span>' for r in roles)
                    if roles else '<span class="muted">none assigned</span>'
                )
                cards.append(
                    '<div class="box" style="margin:0;display:flex;flex-direction:column;justify-content:space-between">'
                    '<div>'
                    '<div class="card-head">'
                    f'<h3><code>{esc(name)}</code></h3>'
                    '<div class="btn-row">'
                    + (
                        '<span class="pill pill-green">Reachable</span>'
                        if reachable else
                        '<span class="pill pill-red">Offline</span>'
                    )
                    + (
                        '<span class="pill pill-grey">CLI Agent</span>'
                        if kind == "cli" else ""
                    )
                    + (
                        '<span class="pill pill-info">Local-only</span>'
                        if egress == "local-only" else
                        '<span class="pill pill-amber">Cloud-backed</span>'
                    )
                    + '</div></div>'
                    f'<p class="muted">Model: <code>{esc(str(provider.get("model", "")))}</code> '
                    f'&middot; Kind: {esc(str(provider.get("kind", "")))}'
                    f' &middot; Key: <strong>{esc(key_status)}</strong></p>'
                    + (f'<p class="faint wrap-anywhere">Binary: <code>{esc(cli_bin)}</code></p>'
                       if cli_bin else
                       (f'<p class="faint wrap-anywhere">{esc(base_url)}</p>'
                        if base_url else ""))
                    + f'<p style="margin-top:6px">Roles: {role_chips}</p>'
                    + f'<div style="margin-top:8px"><div class="status-row">'
                    f'<span>Daily usage</span><span>{d_use} / {d_lim if d_lim is not None else "no limit"}</span></div>'
                    + (f'<div class="meter"><div class="meter-fill" style="width:{d_pct}%"></div></div>'
                       if d_lim else "")
                    + f'<div class="status-row" style="margin-top:4px"><span>Monthly</span>'
                    f'<span>{m_use} / {m_lim if m_lim is not None else "no limit"}</span></div></div>'
                    '</div>'
                    '<div class="card-foot">'
                    f'<a class="btn btn-secondary btn-sm" '
                    f'href="/api/benchmark?provider={urllib.parse.quote(name)}">Run benchmark</a>'
                    '<form method="post" action="/settings/models/remove" class="inline-form">'
                    '<input type="hidden" name="section" value="models">'
                    f'<input type="hidden" name="name" value="{esc(name)}">'
                    '<input type="submit" class="danger btn-sm" value="Remove">'
                    '</form></div></div>'
                )
            cards_html = (
                '<div class="cards-grid">' + "".join(cards) + '</div>'
                if cards else
                '<div class="box box-muted"><p class="muted">(no providers configured)</p></div>'
            )
            current_architect = orch.get("architect")
            current_workers = orch.get("workers") or []
            options = ['<option value="">— no architect —</option>']
            for provider in providers:
                pname = str(provider.get("name", ""))
                selected = " selected" if pname == current_architect else ""
                options.append(f'<option value="{esc(pname)}"{selected}>{esc(pname)}</option>')
            checks = []
            for provider in providers:
                pname = str(provider.get("name", ""))
                checked = " checked" if pname in current_workers else ""
                checks.append(
                    f'<label class="check-pill"><input type="checkbox" '
                    f'name="workers" value="{esc(pname)}"{checked}> '
                    f'{esc(pname)}</label>'
                )
            ask_next = "false" if ask_online else "true"
            ask_toggle = "OFF" if ask_online else "ON"
            body = (
                '<div class="cards-grid">'
                '<div class="box"><h3>Agent Team — Architect &amp; Workers</h3>'
                '<p class="muted">Pick one main Architect (planner) to break down tasks and assign steps to your local, CLI (OpenCode, GPT CLI, Amazon Q, Kiro), and cloud Worker models.</p>'
                '<form method="post" action="/settings/models/orchestrator">'
                '<input type="hidden" name="section" value="models">'
                '<div class="field"><label for="set-arch">Architect (main planner) — strongest model recommended</label>'
                f'<select id="set-arch" name="architect">{"".join(options)}</select></div>'
                '<p class="muted" style="margin-top:10px">Worker pool (local, CLI &amp; cloud)</p>'
                '<div class="check-grid">' + "".join(checks) + '</div>'
                '<input type="submit" value="Save Architect + Workers"></form></div>'
                '<div class="box"><h3>Ask before sending task content online</h3>'
                '<p class="muted">When on, chat runs are routed local-only '
                '(sensitivity secret). Files marked Private never leave '
                'this PC.</p>'
                '<p style="margin:8px 0 14px">'
                + (
                    '<span class="pill pill-green">Currently ON (Local-only)</span>'
                    if ask_online else
                    '<span class="pill pill-amber">Currently OFF (Cloud allowed)</span>'
                )
                + '</p>'
                '<form method="post" action="/settings/models/ask-online">'
                '<input type="hidden" name="section" value="models">'
                f'<input type="hidden" name="ask_before_online" value="{ask_next}">'
                f'<input type="submit" value="Turn {ask_toggle}">'
                '</form></div></div>'
            )
            body += cards_html
            # ADR-017 rule 4 retires ADR-013's UI key-entry opt-in: the
            # add-model form has NO key field at all -- only
            # api_key_env, the NAME of the env var holding the key.
            # (The backend's key-carrying-entry rejection stays as
            # defense in depth.) core/key_store.py is NOT deleted: the
            # gateway still reads previously stored keys.
            body += (
                '<div class="cards-grid">'
                '<div class="box"><h3>Add a Local or Cloud API model</h3>'
                '<p class="muted">Connect Ollama (e.g. <code>http://localhost:11434</code>, '
                '<code>local-only</code>) or an OpenAI-compatible cloud API '
                '(<code>cloud-backed</code> + env var name).</p>'
                '<form method="post" action="/settings/models/add" autocomplete="off">'
                '<input type="hidden" name="section" value="models">'
                '<div class="form-grid">'
                '<div class="field"><label for="mod-name">Name</label>'
                '<input id="mod-name" name="name" placeholder="ollama-qwen or my-cloud"></div>'
                '<div class="field"><label for="mod-kind">Kind</label>'
                '<select id="mod-kind" name="kind">'
                '<option value="ollama">ollama (local)</option>'
                '<option value="openai-compatible" selected>openai-compatible</option>'
                '<option value="cloud">cloud</option>'
                '</select></div>'
                '<div class="field full"><label for="mod-url">Base URL</label>'
                '<input id="mod-url" name="base_url" placeholder="http://localhost:11434 or https://api.example.com/v1"></div>'
                '<div class="field"><label for="mod-model">Model</label>'
                '<input id="mod-model" name="model" placeholder="qwen2.5:0.5b or gpt-4o-mini"></div>'
                '<div class="field"><label for="mod-egress">Egress</label>'
                '<select id="mod-egress" name="egress">'
                '<option value="cloud-backed" selected>cloud-backed</option>'
                '<option value="local-only">local-only</option>'
                '</select></div>'
                '<div class="field full"><label for="mod-env">Key variable name (not the key; leave blank for Ollama)</label>'
                '<input id="mod-env" name="api_key_env" placeholder="OMNIROUTER_API_KEY"></div>'
                '</div>'
                '<p class="muted" style="margin-top:10px">Keys live in your '
                'environment or keychain. Never type a key here.</p>'
                '<div class="form-actions"><input type="submit" value="Add model"></div>'
                '</form></div>'
                '<div class="box"><h3>Add a CLI Agent (OpenCode, GPT CLI, Kiro, Amazon Q)</h3>'
                '<p class="muted">Kind is automatically set to <code>cli</code>. '
                'Use <code>cloud-backed</code> if the CLI calls cloud models (e.g. OpenCode free / Amazon Q) '
                'or <code>local-only</code> for offline local models.</p>'
                '<form method="post" action="/settings/models/add" autocomplete="off">'
                '<input type="hidden" name="section" value="models">'
                '<input type="hidden" name="kind" value="cli">'
                '<div class="form-grid">'
                '<div class="field"><label for="cli-name">Name</label>'
                '<input id="cli-name" name="name" placeholder="opencode-cli"></div>'
                '<div class="field"><label for="mod-cli-bin">CLI binary (allowlisted)</label>'
                '<select id="mod-cli-bin" name="cli_binary">'
                '<option value="opencode" selected>opencode (OpenCode)</option>'
                '<option value="gpt">gpt (GPT CLI)</option>'
                '<option value="kiro">kiro (Kiro CLI)</option>'
                '<option value="q">q (Amazon Q — cloud-backed)</option>'
                '<option value="custom-cli">custom-cli</option>'
                '</select></div>'
                '<div class="field full"><label for="mod-cli-dirs">CLI binary folder(s) (required on Windows unless OPENCOBOT_CLI_BIN_DIRS is set)</label>'
                '<input id="mod-cli-dirs" name="cli_binary_dirs" placeholder="C:\\Users\\You\\AppData\\Roaming\\npm or /usr/local/bin">'
                '<span class="faint">Semicolon-separated existing folders. Ambient PATH is ignored for security.</span></div>'
                '<div class="field"><label for="cli-model">Model label (optional)</label>'
                '<input id="cli-model" name="model" placeholder="optional display name"></div>'
                '<div class="field"><label for="cli-egress">Egress</label>'
                '<select id="cli-egress" name="egress">'
                '<option value="cloud-backed" selected>cloud-backed</option>'
                '<option value="local-only">local-only</option>'
                '</select></div>'
                '<div class="field full"><label for="mod-cli-argv">CLI args template (optional)</label>'
                '<input id="mod-cli-argv" name="cli_argv_template" placeholder="Auto from binary (e.g. run)"></div>'
                '<div class="field"><label for="mod-cli-via">Prompt delivery</label>'
                '<select id="mod-cli-via" name="cli_prompt_via">'
                '<option value="" selected>auto (stdin for opencode)</option>'
                '<option value="stdin">stdin (safer for multiline prompts)</option>'
                '<option value="arg">arg (replace {prompt})</option>'
                '<option value="file">file (temp prompt file)</option>'
                '</select></div>'
                '<div class="field"><label for="mod-cli-out">CLI output mode</label>'
                '<select id="mod-cli-out" name="cli_output">'
                '<option value="" selected>auto (stdout)</option>'
                '<option value="stdout">stdout (plain text)</option>'
                '<option value="json-field">json-field</option>'
                '</select></div>'
                '</div>'
                '<div class="form-actions"><input type="submit" value="Add CLI agent"></div>'
                '</form></div>'
                '</div>'
            )
            return body
        if section == "tools":
            try:
                disabled = set(self.backend.list_disabled_tools())
            except Exception:
                disabled = set()
            rows = []
            for tool in self.backend.tools():
                name = str(tool.get("name", ""))
                try:
                    level_int = int(tool.get("level", 0))
                except (TypeError, ValueError):
                    level_int = 0
                desc = str(tool.get("description", ""))
                is_disabled = name in disabled
                rows.append(
                    f'<tr><td><code>{esc(name)}</code></td>'
                    f'<td>{_level_pill(level_int)}</td>'
                    f'<td>{esc(desc)}</td>'
                    f'<td>'
                    + (
                        '<span class="pill pill-red">Turned off</span>'
                        if is_disabled else
                        '<span class="pill pill-green">Enabled</span>'
                    )
                    + '</td>'
                    '<td><form method="post" action="/settings/tools/toggle" class="inline-form">'
                    '<input type="hidden" name="section" value="tools">'
                    f'<input type="hidden" name="tool" value="{esc(name)}">'
                    f'<input type="hidden" name="disabled" value="{"0" if is_disabled else "1"}">'
                    f'<input type="submit" class="{"btn-sm" if is_disabled else "btn-secondary btn-sm"}" '
                    f'value="Turn {"on" if is_disabled else "off"}">'
                    '</form></td></tr>'
                )
            if rows:
                body = (
                    '<div class="table-wrap"><table>'
                    '<tr><th>Tool</th><th>Level</th><th>Description</th>'
                    '<th>State</th><th>Action</th></tr>'
                    + "".join(rows) + '</table></div>'
                )
            else:
                body = '<div class="box box-muted"><p class="muted">No tools registered.</p></div>'
            body += (
                '<p class="muted" style="margin-top:10px">Turning a tool off '
                'stops the agent from using it. You cannot turn a tool on '
                'beyond what the policy allows.</p>'
            )
            return body
        if section == "safety":
            try:
                status = self.backend.status()
            except Exception:
                status = {"readonly": False, "killed": False}
            readonly = bool(status.get("readonly"))
            killed = bool(status.get("killed"))
            body = (
                '<div class="cards-grid">'
                '<div class="box">'
                '<div class="card-head"><h3>Kill switch</h3>'
                + (
                    '<span class="pill pill-red">ACTIVE — STOPPED</span>'
                    if killed else
                    '<span class="pill pill-green">OFF</span>'
                )
                + '</div>'
                '<p class="muted">Stops the agent immediately and blocks all '
                'actions until you release it.</p>'
                '<form method="post" action="/api/kill">'
                f'<input type="hidden" name="killed" value="{"false" if killed else "true"}">'
                '<input type="hidden" name="next" value="/settings?section=safety">'
                '<div class="form-actions">'
                f'<input type="submit" class="danger" value="Turn kill switch {"OFF" if killed else "ON"}">'
                '</div></form></div>'
                '<div class="box">'
                '<div class="card-head"><h3>Read-only mode</h3>'
                + (
                    '<span class="pill pill-amber">ON</span>'
                    if readonly else
                    '<span class="pill pill-grey">OFF</span>'
                )
                + '</div>'
                '<p class="muted">The agent can inspect and plan, but cannot '
                'modify files or run changes.</p>'
                '<form method="post" action="/api/readonly">'
                f'<input type="hidden" name="enabled" value="{"false" if readonly else "true"}">'
                '<input type="hidden" name="next" value="/settings?section=safety">'
                '<div class="form-actions">'
                f'<input type="submit" value="Turn read-only {"OFF" if readonly else "ON"}">'
                '</div></form></div>'
                '</div>'
                '<div class="cards-grid">'
                '<div class="box"><h3>Approval lifetime</h3>'
                '<p style="font-size:18px;font-weight:700">10 min · fixed by policy</p>'
                '<p class="muted">Each approval covers one exact action and argument hash.</p></div>'
                '<div class="box"><h3>Levels</h3>'
                '<p class="muted" style="line-height:1.8">'
                '<span class="lvl lvl-0">L0</span> read &middot; '
                '<span class="lvl lvl-1">L1</span> open apps &middot; '
                '<span class="lvl lvl-2">L2</span> edit files &middot; '
                '<span class="lvl lvl-3">L3</span> delete or run commands (needs your OK) &middot; '
                '<span class="lvl lvl-4">L4</span> blocked.</p></div>'
                '</div>'
            )
            body += self._always_blocked_html()
            return body
        if section == "approvals":
            try:
                pending = self.backend.pending_approvals()
            except Exception:
                pending = []
            body = '<h3>Waiting</h3>'
            if not pending:
                body += '<div class="box box-muted"><p class="muted">Nothing waiting.</p></div>'
            for item in pending:
                try:
                    item_lvl = int(item.get("level", 0))
                except (TypeError, ValueError):
                    item_lvl = 0
                body += (
                    '<div class="approval-card">'
                    '<div class="card-head">'
                    f'<strong><code>{esc(item["tool"])}</code></strong>'
                    + _level_pill(item_lvl) + '</div>'
                    f'<p class="muted" style="margin-bottom:10px">'
                    f'Level {esc(str(item["level"]))} &middot; Asked: '
                    f'{esc(_human_time(item.get("ts")))}</p>'
                    + self._decide_forms(
                        item, next_url="/settings?section=approvals")
                    + '</div>'
                )
            body += '<h3 style="margin-top:18px">History</h3>'
            history = [e for e in self.backend.audit(limit=200)
                       if e.get("type") == "settings_changed"
                       and e.get("action") in ("approval_granted",
                                               "approval_denied")]
            history = list(reversed(history))
            if not history:
                body += '<div class="box box-muted"><p class="muted">No decisions yet.</p></div>'
            else:
                body += '<ul class="feed">'
                for entry in history[:20]:
                    details = (
                        entry.get("details")
                        if isinstance(entry.get("details"), dict)
                        else entry
                    )
                    act = str(entry.get("action", ""))
                    badge = "pill-green" if act == "approval_granted" else "pill-red"
                    body += (
                        '<li><div class="btn-row">'
                        f'<span class="pill {badge}">{esc(act)}</span>'
                        f'<code>{esc(str(details.get("tool", "")))}</code>'
                        '</div>'
                        f'<span class="muted">{esc(_human_time(entry.get("ts")))}</span>'
                        '</li>'
                    )
                body += '</ul>'
            return body
        if section == "audit":
            body = (
                '<div class="box"><div class="card-head" style="margin:0">'
                '<div><h3>Audit hash chain</h3>'
                '<p class="muted">Verify cryptographic integrity or export raw entries.</p></div>'
                '<div class="btn-row">'
                '<form method="post" action="/settings/audit/verify" class="inline-form">'
                '<input type="hidden" name="section" value="audit">'
                '<input type="submit" value="Verify log"></form>'
                '<a class="btn btn-secondary" href="/api/audit">Export JSON</a>'
                '</div></div></div>'
            )
            entries = self.backend.audit(limit=100)
            if not entries:
                body += '<div class="box box-muted"><p class="muted">No audit entries yet.</p></div>'
            else:
                body += '<ul class="feed">'
                for entry in reversed(entries):
                    etype = str(entry.get("type", ""))
                    action_txt = str(entry.get("action") or "")
                    tool_txt = str(entry.get("tool") or "")
                    badge_cls = "pill-grey"
                    status_tag = ""
                    if etype == "policy_decision":
                        if entry.get("allowed"):
                            badge_cls = "pill-green"
                            status_tag = '<span class="pill pill-green">allowed</span>'
                        else:
                            badge_cls = "pill-red"
                            status_tag = '<span class="pill pill-red">denied</span>'
                    elif etype == "settings_changed":
                        badge_cls = "pill-info"
                    body += (
                        '<li><div class="btn-row">'
                        f'<span class="pill {badge_cls}">{esc(etype)}</span>'
                        + (f'<strong>{esc(action_txt)}</strong>' if action_txt else "")
                        + (f'<code>{esc(tool_txt)}</code>' if tool_txt else "")
                        + status_tag
                        + '</div>'
                        f'<span class="muted">{esc(_human_time(entry.get("ts")))}</span>'
                        '</li>'
                    )
                body += '</ul>'
            return body
        if section == "memory":
            from core.memory import Memory  # lazy

            memory = Memory(self.backend.state_dir)
            keys = [k for k in memory.list_keys()
                    if not k.startswith("orchestrator:")]
            body = ""
            if not keys:
                body += '<div class="box box-muted"><p class="muted">No memories stored.</p></div>'
            for key in keys:
                summary = self._memory_value_summary(memory.get(key))
                body += (
                    '<div class="row-item">'
                    '<div class="row-item-main">'
                    f'<strong><code>{esc(key)}</code></strong>'
                    f'<div class="muted" style="margin-top:4px">{esc(summary)}</div>'
                    '</div>'
                    '<form method="post" action="/settings/memory/forget" class="inline-form">'
                    '<input type="hidden" name="section" value="memory">'
                    f'<input type="hidden" name="key" value="{esc(key)}">'
                    '<input type="submit" class="danger btn-sm" value="Forget">'
                    '</form></div>'
                )
            body += (
                '<div class="form-actions">'
                '<a class="btn btn-secondary" href="/api/memory/export">Export memory</a>'
                '</div>'
            )
            return body
        if section == "system":
            try:
                status = self.backend.status()
            except Exception:
                status = {}
            try:
                providers = self.backend.providers_enriched()
            except Exception:
                providers = []
            try:
                free = shutil.disk_usage(
                    self.backend.state_dir).free // (1024 ** 3)
                disk = f"{free} GB free"
            except OSError:
                disk = "unknown"
            rows = [
                ("Agent (daemon)",
                 "running" if status.get("daemon_running") else "stopped",
                 "pill-green" if status.get("daemon_running") else "pill-grey"),
                ("Policy engine (policyd)",
                 "reachable" if status.get("policyd_socket") else "down",
                 "pill-green" if status.get("policyd_socket") else "pill-red"),
                ("Kill switch",
                 "ON" if status.get("killed") else "off",
                 "pill-red" if status.get("killed") else "pill-green"),
                ("Read-only",
                 "ON" if status.get("readonly") else "off",
                 "pill-amber" if status.get("readonly") else "pill-grey"),
                ("Disk", disk, "pill-grey"),
                ("Web UI", "Local only (127.0.0.1)", "pill-green"),
            ]
            for provider in providers:
                ok_reach = bool(provider.get("reachable"))
                rows.append((
                    f"Model {provider.get('name')}",
                    "reachable" if ok_reach else "not reachable",
                    "pill-green" if ok_reach else "pill-red",
                ))
            cards_html = "".join(
                f'<div class="card"><div class="label">{esc(k)}</div>'
                f'<div class="value" style="font-size:16px;margin-top:8px">'
                f'<span class="pill {cls}">{esc(str(v))}</span></div></div>'
                for k, v, cls in rows
            )
            pipeline_html = (
                '<div class="box">'
                '<div class="card-head"><h3>OpenCobot Execution Pipeline</h3>'
                '<span class="pill pill-info">Safety &amp; Proof Architecture</span></div>'
                '<p class="muted">Intelligence (models), Capability (typed tools), '
                'Safety (separate <code>policyd</code> process), and Proof '
                '(real-state <code>verify()</code> + tamper-evident audit chain) '
                'stay strictly separated.</p>'
                '<div class="pipeline" style="margin-top:12px">'
                '<span class="pipe-node">User Chat</span><span class="pipe-sep">&rarr;</span>'
                '<span class="pipe-node">Agent Runtime</span><span class="pipe-sep">&rarr;</span>'
                '<span class="pipe-node">Model Gateway</span><span class="pipe-sep">&rarr;</span>'
                '<span class="pipe-node">Tool Registry</span><span class="pipe-sep">&rarr;</span>'
                '<span class="pipe-node">policyd</span><span class="pipe-sep">&rarr;</span>'
                '<span class="pipe-node">OS Adapter</span><span class="pipe-sep">&rarr;</span>'
                '<span class="pipe-node">Verify + Audit</span>'
                '</div></div>'
            )
            body = pipeline_html + f'<div class="cards">{cards_html}</div>'
            body += (
                '<div class="box"><div class="card-head" style="margin:0">'
                '<div><h3>Integrity check</h3>'
                '<p class="muted">Verify audit log hash chain and live process reachability.</p></div>'
                '<form method="post" action="/settings/system/selfcheck" class="inline-form">'
                '<input type="hidden" name="section" value="system">'
                '<input type="submit" value="Run self-check">'
                '</form></div></div>'
            )
            return body
        if section == "advanced":
            endpoints = [
                "GET /api/status", "GET /api/tools", "GET /api/approvals",
                "GET /api/audit", "GET /api/providers", "GET /api/runs",
            ]
            ep_chips = " ".join(f'<code>{ep}</code>' for ep in endpoints)
            body = (
                '<div class="box"><h3>Local API</h3>'
                '<p class="muted">Read-only JSON endpoints for scripts (requires header token or session cookie).</p>'
                f'<div class="btn-row" style="margin-top:8px">{ep_chips}</div></div>'
                '<div class="box"><h3>Diagnostics bundle</h3>'
                '<p class="muted">Status and audit tail with secrets removed.</p>'
                '<div class="form-actions">'
                '<form method="post" action="/settings/advanced/diagnostics" class="inline-form">'
                '<input type="hidden" name="section" value="advanced">'
                '<input type="submit" value="Generate diagnostics"></form>'
                '<a class="btn btn-secondary" href="/api/diagnostics">Download diagnostics</a>'
                '</div>'
            )
            if diagnostics is not None:
                body += "<pre>" + esc(diagnostics) + "</pre>"
            body += (
                '</div>'
                '<div class="box" style="border-color:var(--danger)">'
                '<h3>Reset settings</h3>'
                '<p class="muted">Back to defaults. Chats stay. Workspaces and '
                'run records are not touched.</p>'
                '<form method="post" action="/settings/advanced/reset">'
                '<input type="hidden" name="section" value="advanced">'
                '<div class="form-actions">'
                '<input type="submit" class="danger" value="Reset">'
                '</div></form></div>'
            )
            return body
        return "<p>Unknown section.</p>"

    # -- run view (web UI v4) --------------------------------------------
    def _run_page(self, run_id: str, run: dict) -> str:
        esc = html.escape
        summary = run.get("summary") if isinstance(run.get("summary"),
                                                   dict) else {}
        subtasks = summary.get("subtasks") or run.get("subtasks") or []
        if not isinstance(subtasks, list):
            subtasks = []
        raw_status = str(run.get("status") or summary.get("status") or "")
        if raw_status in ("running", "waiting for approval", "done",
                          "stopped", "failed"):
            status_label = raw_status
        elif raw_status == "waiting":
            status_label = "waiting for approval"
        elif summary.get("ok"):
            status_label = "done"
        elif any(isinstance(s, dict) and s.get("status") == "needs_approval"
                 for s in subtasks):
            status_label = "waiting for approval"
        elif summary.get("error"):
            status_label = "failed"
        else:
            status_label = "running"
        status_kind = {
            "done": "green",
            "running": "info",
            "waiting for approval": "amber",
            "stopped": "red",
            "failed": "red",
        }.get(status_label, "grey")
        token_id = run.get("token_id") or summary.get("token_id") or ""
        try:
            pending = ([p for p in self.backend.pending_approvals()
                        if str(p.get("token_id")) == str(token_id)]
                       if token_id else [])
        except Exception:
            pending = []
        # Server-rendered auto-refresh while running; zero JS (R-026:
        # subtask output text is never stored or shown).
        refresh = ('<meta http-equiv="refresh" content="5">'
                   if status_label == "running" else "")
        run_url = f"/runs/{urllib.parse.quote(run_id)}"
        run_chat_id = str(run.get("chat_id") or "").strip()
        back_href = (
            f"/?chat={urllib.parse.quote(run_chat_id)}"
            if run_chat_id else "/"
        )
        parts = [
            "<!DOCTYPE html>\n" + self._html_open()
            + "<head>" + _HEAD_META + refresh
            + "<title>OpenCobot — Run " + esc(run_id) + "</title>"
            + _PAGE_CSS + "</head>\n<body>"
        ]
        parts.append('<div class="app-frame">')
        parts.append(self._rail_html("chat", pending_count=len(pending), next_path=run_url))
        parts.append('<main class="stage">')
        parts.append(
            '<div class="stage-top">'
            '<div class="stage-top-left">'
            f'<a class="btn btn-secondary btn-sm" href="{back_href}">&larr; Back to chat</a>'
            f'<code>{esc(run_id)}</code>'
            f'<span class="pill pill-{status_kind}">{esc(status_label)}</span>'
            '</div>'
            '<div class="stage-top-right">'
            f'<form method="get" action="{run_url}" class="inline-form">'
            '<input type="submit" class="btn-secondary btn-sm" value="Refresh"></form>'
            f'<form method="post" action="/api/runs/{urllib.parse.quote(run_id)}/stop" class="inline-form">'
            '<input type="submit" class="danger btn-sm" value="Stop this run"></form>'
            '</div></div>'
        )
        parts.append('<div class="stage-scroll">')
        if status_label == "running":
            parts.append(
                '<div class="banner banner-info">'
                '<span>Run in progress — refreshing automatically every 5 seconds.</span>'
                '</div>'
            )
        run_subs = run.get("subtasks") if isinstance(run.get("subtasks"), list) else []
        sub_check_list = (
            summary.get("subtasks")
            if isinstance(summary.get("subtasks"), list) and summary.get("subtasks")
            else run_subs
        )
        verified_n = sum(
            1 for s in sub_check_list
            if isinstance(s, dict) and _verdict_passed(s.get("verdict")) is True
        )
        failed_n = sum(
            1 for s in sub_check_list
            if isinstance(s, dict) and _verdict_passed(s.get("verdict")) is False
        )
        tok_id = str(run.get("token_id") or summary.get("token_id") or "")
        run_mode = str(run.get("mode") or summary.get("mode") or "—")
        run_sens = str(run.get("sensitivity") or summary.get("sensitivity") or "—")
        parts.append('<div class="box">')
        parts.append(
            '<div class="card-head">'
            f'<h1>Run <code>{esc(run_id)}</code></h1>'
            f'<span class="pill pill-{status_kind}">{esc(status_label)}</span>'
            '</div>'
        )
        parts.append(f'<p style="font-size:15.5px;font-weight:600;margin:8px 0">{esc(str(run.get("task") or ""))}</p>')
        parts.append(
            f'<p class="muted">Mode: <strong>{esc(run_mode)}</strong>'
            f' &middot; Sensitivity: <strong>{esc(run_sens)}</strong>'
            f' &middot; Status: <strong>{esc(status_label)}</strong></p>'
        )
        proof_parts = [
            '<span class="pill pill-info">Token network: OFF</span>',
            f'<span class="pill pill-grey">Mode: {esc(run_mode)}</span>',
            f'<span class="pill pill-grey">Sensitivity: {esc(run_sens)}</span>',
        ]
        if tok_id:
            proof_parts.append(f'<span class="pill pill-grey">Token: <code>{esc(tok_id)}</code></span>')
        if verified_n:
            proof_parts.append(f'<span class="pill pill-green">Verified steps: {verified_n}</span>')
        if failed_n:
            proof_parts.append(f'<span class="pill pill-red">Failed checks: {failed_n}</span>')
        parts.append(
            '<div style="margin-top:12px;padding-top:10px;border-top:1px solid var(--border);'
            'display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px">'
            '<div><span class="faint" style="display:block;margin-bottom:6px">Execution &amp; Safety Proof</span>'
            '<div class="btn-row">' + "".join(proof_parts) + '</div></div>'
            '<a class="btn btn-secondary btn-sm" href="/settings?section=audit">Inspect audit log</a>'
            '</div>'
        )
        if summary.get("error"):
            parts.append(
                f'<div class="banner banner-amber" style="margin-top:12px;margin-bottom:0">'
                f'<span>{esc(str(summary["error"]))}</span></div>'
            )
        parts.append('</div>')

        for item in pending:
            try:
                item_lvl = int(item.get("level", 0))
            except (TypeError, ValueError):
                item_lvl = 0
            parts.append('<div class="approval-card">')
            parts.append(
                '<div class="card-head"><h3>Needs your OK</h3>'
                + _level_pill(item_lvl) + '</div>'
            )
            parts.append(
                f'<p>The agent wants to run <code>{esc(item["tool"])}</code> '
                f'— Level {esc(str(item["level"]))}</p>'
            )
            parts.append(self._decide_forms(item, next_url=run_url))
            parts.append('</div>')

        done_text_run = bool(
            summary.get("ok")
            and summary.get("done")
            and not summary.get("integrated")
        )
        outputs_block = _outputs_html(
            run.get("outputs"), done_text_run=done_text_run)
        if outputs_block:
            parts.append('<div class="box"><h2>Response</h2>' + outputs_block + '</div>')

        parts.append('<div class="box"><h2>Steps</h2>')
        if subtasks:
            parts.append('<ul class="step-list">')
            for sub in subtasks:
                if not isinstance(sub, dict):
                    continue
                st = str(sub.get("status") or "—")
                st_kind = {
                    "done": "green",
                    "integrated": "green",
                    "verified": "green",
                    "needs_approval": "amber",
                    "queued": "amber",
                    "failed": "red",
                    "stopped": "red",
                }.get(st, "grey")
                worker = str(sub.get("worker") or sub.get("provider") or "")
                extra = str(sub.get("error") or sub.get("reason") or "")
                verdict = sub.get("verdict") if isinstance(sub.get("verdict"), dict) else None
                v_ok = _verdict_passed(verdict)
                v_pill = ""
                if v_ok is not None:
                    v_cls = "pill-green" if v_ok else "pill-red"
                    v_lbl = "verified" if v_ok else "verify failed"
                    v_pill = f'<span class="pill {v_cls}">{v_lbl}</span>'
                    v_detail = str(
                        verdict.get("detail")
                        or verdict.get("evidence")
                        or verdict.get("reason")
                        or ""
                    )
                    if v_detail and not extra:
                        extra = v_detail
                parts.append(
                    '<li class="step-item">'
                    '<div>'
                    f'<strong>{esc(str(sub.get("title") or "Untitled step"))}</strong>'
                    + (f' <span class="muted">({esc(worker)})</span>' if worker else "")
                    + (f'<div class="faint">{esc(extra)}</div>' if extra else "")
                    + '</div>'
                    '<div class="btn-row">'
                    + v_pill
                    + f'<span class="pill pill-{st_kind}">{esc(st)}</span>'
                    '</div>'
                    '</li>'
                )
            parts.append('</ul>')
        else:
            parts.append('<p class="muted">No steps recorded yet.</p>')
        parts.append('</div>')

        integrated = summary.get("integrated") or []
        if integrated:
            chips = " ".join(f'<code>{esc(str(p))}</code>' for p in integrated)
            parts.append(f'<div class="box"><h2>Integrated outputs</h2><p>{chips}</p></div>')

        parts.append('</div></main></div></body></html>')
        return "".join(parts)

    def _benchmark_page(self, report: dict) -> str:
        """Benchmark report as a styled HTML page (browser form target)."""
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
        parts = [
            "<!DOCTYPE html>\n" + self._html_open()
            + "<head>" + _HEAD_META
            + "<title>OpenCobot — Benchmark</title>" + _PAGE_CSS + "</head>\n<body>"
        ]
        parts.append('<div class="app-frame">')
        parts.append(self._rail_html("models", next_path="/api/benchmark"))
        parts.append('<main class="stage">')
        parts.append(
            '<div class="stage-top"><div class="stage-top-left">'
            '<a class="btn btn-secondary btn-sm" href="/">&larr; Back to status</a>'
            '<span style="font-weight:600">Benchmark</span>'
            '</div><div class="stage-top-right">'
            '<a class="btn btn-secondary btn-sm" href="/settings?section=models">Models</a>'
            '</div></div>'
        )
        parts.append('<div class="stage-scroll">')
        if parsed is None:
            parts.append("<h1>Benchmark</h1>")
            parts.append(f'<div class="box"><pre>{esc(str(data))}</pre></div>')
        else:
            provider = str(parsed.get("provider", ""))
            parts.append(f"<h1>Benchmark: <code>{esc(provider)}</code></h1>")
            parts.append(
                '<div class="cards">'
                f'<div class="card"><div class="label">Total score</div>'
                f'<div class="value">{esc(str(parsed.get("total_score", "")))}</div></div>'
                f'<div class="card"><div class="label">Tests passed</div>'
                f'<div class="value">{esc(str(parsed.get("passed", "")))}/{esc(str(parsed.get("total_tests", "")))}</div></div>'
                f'<div class="card"><div class="label">Recommended profile</div>'
                f'<div class="value" style="font-size:17px">{esc(str(parsed.get("profile", "")))}</div></div>'
                '</div>'
            )
            rows = []
            for result in parsed.get("results") or []:
                if not isinstance(result, dict):
                    continue
                passed = bool(result.get("passed"))
                badge = (
                    '<span class="pill pill-green">PASS</span>'
                    if passed else
                    '<span class="pill pill-red">FAIL</span>'
                )
                rows.append(
                    f'<tr><td><strong>{esc(str(result.get("name", "")))}</strong></td>'
                    f'<td><code>{esc(str(result.get("score", "")))}</code></td>'
                    f'<td>{badge}</td>'
                    f'<td class="muted">{esc(str(result.get("detail", "")))}</td></tr>'
                )
            parts.append(
                '<div class="table-wrap"><table>'
                '<tr><th>Test</th><th>Score</th><th>Result</th><th>Detail</th></tr>'
                + "".join(rows) + '</table></div>'
            )
        parts.append('</div></main></div></body></html>')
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
        parts = [
            "<!DOCTYPE html>\n" + self._html_open()
            + "<head>" + _HEAD_META
            + "<title>OpenCobot — token for " + esc(tool_name) + "</title>"
            + _PAGE_CSS + "</head>\n<body>"
        ]
        parts.append('<div class="app-frame">')
        parts.append(self._rail_html("chat", next_path="/"))
        parts.append('<main class="stage">')
        parts.append(
            '<div class="stage-top"><div class="stage-top-left">'
            '<a class="btn btn-secondary btn-sm" href="/">&larr; Back to status</a>'
            f'<span>Approved: <code>{esc(tool_name)}</code></span>'
            + _level_pill(level) +
            '</div></div>'
        )
        parts.append('<div class="stage-scroll">')
        parts.append(
            '<div class="banner banner-amber">'
            '<span><strong>Shown once</strong> — copy this token now. This page '
            'is the only copy and is never stored in browser history or logs.</span>'
            '</div>'
        )
        parts.append(f'<div class="card-head"><h1>Approved: <code>{esc(tool_name)}</code></h1>'
                     + _level_pill(level) + '</div>')
        parts.append(
            '<p class="muted" style="margin-bottom:14px">Give this token to the agent (or paste it into '
            'the run that asked for it). It is shown <strong>once</strong> — '
            'this page is the only copy.</p>'
        )
        parts.append('<div class="box">')
        parts.append(
            f'<p>Token id: <code>{esc(str(token.get("token_id", "")))}</code>'
            f'<br>Tool: <code>{esc(tool_name)}</code> '
            f'(level {esc(str(level))})'
            f'<br>Approval: <code>{esc(approval_id)}</code>'
            f'<br>Expires: {esc(_human_time(token.get("expires_at")))}'
            f'<br>Scope: <code>{esc(scope)}</code></p>'
        )
        parts.append(f'<pre>{token_json}</pre>')
        parts.append('</div>')
        parts.append('</div></main></div></body></html>')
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
