"""Client for policyd, the separate policy process.

Mirrors the :class:`policy.engine.PolicyEngine` API over the IPC
transport so callers use the same calls whether they talk to the
engine in-process or to the daemon. Raises :class:`PolicyUnavailable`
when the transport is missing (daemon not running) and
:class:`PolicyAuthError` when the daemon rejects the auth token.

Transport selection (see :mod:`core.transport`): a Unix-domain socket
(``AF_UNIX``, current behaviour, unchanged on Linux) on POSIX, and a
Windows named pipe (``\\\\.\\pipe\\opencobot-policyd``) on Windows.
Both transports speak the identical JSON-lines protocol — one JSON
object per line, with the ``auth`` token field — so a request encodes
to the same bytes whichever transport carries it.
"""

from __future__ import annotations

import time
from pathlib import Path

from core.transport import (
    NamedPipeTransport,
    TransportNotAvailableError,
    UnixSocketTransport,
    decode_message,
    is_windows,
    policyd_pipe_path,
    send_message,
)
from .engine import Decision, _default_state_dir
from .tokens import CapabilityToken


class PolicyError(Exception):
    """A policyd request failed for a reason other than auth/unavailable."""


class PolicyUnavailable(FileNotFoundError):
    """policyd is not running: its socket does not exist / cannot connect."""


class PolicyAuthError(PermissionError):
    """policyd rejected the client's auth token."""


def policyd_reachable(state_dir, timeout=1.0) -> bool:
    """True if a policyd answers on its live transport.

    A bare connect (no request, no auth) — the mirror of
    ``core.daemon.daemon_reachable`` for policyd: POSIX checks the
    Unix socket, Windows the named pipe (``policyd_pipe_path()``).
    A stale socket file with no listener behind it counts as NOT
    reachable — unlike a bare ``Path.exists()`` check, which would
    lie about it — and on Windows there is never a socket file at
    all, so the old existence check always reported "down" there.
    Never raises; in particular it does not need ``policyd.auth``
    to exist, so it is safe to call before policyd has ever run.
    """
    state_dir = Path(state_dir)
    try:
        if is_windows():
            stream = NamedPipeTransport(policyd_pipe_path()).connect()
        else:
            stream = UnixSocketTransport(
                state_dir / "policyd.sock", timeout=timeout).connect()
    except TransportNotAvailableError:
        return False
    except OSError:
        return False
    try:
        stream.close()
    except Exception:
        pass
    return True


class PolicyClient:
    """Talk to policyd over its IPC transport (Unix socket / named pipe)."""

    def __init__(self, state_dir: Path | str | None = None, transport=None):
        self.state_dir = (
            Path(state_dir) if state_dir is not None else _default_state_dir()
        )
        # On POSIX the address is the socket file; on Windows there is
        # no socket file — the address is the named pipe. ``sock_path``
        # is None on Windows so callers that probe it (e.g. the daemon's
        # "is policyd reachable" check) do not mistake a missing socket
        # file for a down policyd when the pipe is the live transport.
        self.sock_path: Path | None = (
            None if is_windows() else self.state_dir / "policyd.sock"
        )
        self.pipe_path = policyd_pipe_path()
        self._auth = self._read_auth()
        self._transport = transport if transport is not None \
            else self._default_transport()

    def _default_transport(self):
        """Unix socket on POSIX, named pipe on Windows."""
        if is_windows():
            return NamedPipeTransport(self.pipe_path)
        return UnixSocketTransport(self.sock_path)

    def _read_auth(self) -> str:
        auth_path = self.state_dir / "policyd.auth"
        if not auth_path.exists():
            raise PolicyAuthError(f"policyd auth file missing: {auth_path}")
        token = auth_path.read_text(encoding="utf-8").strip()
        if not token:
            raise PolicyAuthError(f"policyd auth file empty: {auth_path}")
        return token

    # Connect retries (Windows named-pipe connect race): the
    # listener serves one thread per connection on up to
    # ``_PIPE_MAX_INSTANCES`` (8) instances, so a disconnect no
    # longer blocks the next connect the way the old single
    # instance did (it had to be recycled with
    # ``DisconnectNamedPipe`` + ``ConnectNamedPipe`` before the
    # next client could connect). A connect can still fail
    # transiently (ERROR_PIPE_BUSY / EINVAL) when every instance
    # is briefly busy or a probe just disconnected; on the laptop
    # the old race broke CLI ``tool run`` right after
    # ``ensure_policyd``. Retry the connect only, bounded, with a
    # short sleep: a failed connect sent no bytes, so retrying
    # cannot double-apply a request. Auth failures, bad replies and
    # mid-request failures are NOT retried.
    _CONNECT_ATTEMPTS = 5
    _CONNECT_RETRY_DELAY_S = 0.05

    def _connect_with_retry(self):
        """Connect, retrying transient failures (see above)."""
        for attempt in range(self._CONNECT_ATTEMPTS):
            try:
                return self._transport.connect()
            except (TransportNotAvailableError, OSError) as exc:
                if attempt == self._CONNECT_ATTEMPTS - 1:
                    raise
                time.sleep(self._CONNECT_RETRY_DELAY_S)

    def _request(self, op: str, **fields: object) -> dict:
        """One request/response round-trip over the selected transport.

        The framing (JSON-lines, ``auth`` field) is identical on both
        transports — see :mod:`core.transport`. Only the connection
        itself differs.
        """
        payload = {"op": op, "auth": self._auth, **fields}
        try:
            stream = self._connect_with_retry()
        except TransportNotAvailableError as exc:
            raise PolicyUnavailable(str(exc)) from exc
        except OSError as exc:
            raise PolicyUnavailable(
                f"cannot connect to policyd: {exc}"
            ) from exc
        with stream:
            send_message(stream, payload)
            raw = stream.readline()
        if not raw:
            raise PolicyError("policyd closed the connection")
        try:
            reply = decode_message(raw)
        except ValueError as exc:
            raise PolicyError(f"policyd sent an invalid reply: {exc}") from exc
        if not reply.get("ok", False):
            if reply.get("code") == "auth_failed" or reply.get("error") == "auth failed":
                raise PolicyAuthError("policyd rejected the auth token")
            raise PolicyError(str(reply.get("error", "policyd request failed")))
        return reply

    @staticmethod
    def _token_dict(token: CapabilityToken | dict | None) -> dict | None:
        if token is None:
            return None
        if isinstance(token, dict):
            return token
        return token.to_dict()

    # -- API mirroring PolicyEngine ------------------------------------
    def check(
        self,
        token: CapabilityToken | dict | None,
        tool_name: str,
        level: int,
        args: dict | None = None,
        tainted: bool = False,
        network_call: bool = False,
    ) -> Decision:
        """Ask policyd for a decision; returns an engine-compatible Decision.

        ``network_call`` says whether this exact call performs network
        access; policyd re-classifies the call itself when it is not
        supplied, so omitting it is safe but explicit is preferred.
        """
        reply = self._request(
            "check",
            token=self._token_dict(token),
            tool_name=tool_name,
            level=level,
            args=args or {},
            tainted=bool(tainted),
            network_call=bool(network_call),
        )
        return Decision(
            allowed=bool(reply["allowed"]),
            reason=str(reply["reason"]),
            needs_approval=bool(reply.get("needs_approval", False)),
        )

    def issue_token(
        self,
        scope_folders: list[str],
        tools: list[str],
        duration_seconds: int = 600,
        network: bool = False,
    ) -> CapabilityToken:
        reply = self._request(
            "issue_token",
            scope_folders=[str(p) for p in scope_folders],
            tools=list(tools),
            duration_seconds=duration_seconds,
            network=bool(network),
        )
        return CapabilityToken.from_dict(reply["token"])

    def approve(
        self,
        token_id: str,
        tool_name: str,
        level: int | None = None,
        args: dict | None = None,
        duration_seconds: int = 600,
    ) -> str:
        """Approve exactly one call (R-007): (token, tool, level, args).

        ``level`` and ``args`` must match the call that will run; an
        approval without them can never match a policy check.
        """
        reply = self._request(
            "approve",
            token_id=token_id,
            tool_name=tool_name,
            level=level,
            args=args or {},
            duration_seconds=duration_seconds,
        )
        return str(reply["approval_id"])

    def approve_with_hash(
        self,
        token_id: str,
        tool_name: str,
        level: int | None = None,
        arg_hash: str = "",
        duration_seconds: int = 600,
    ) -> str:
        """Re-approve exactly one call by argument hash (R-007/R-024).

        NEW /policy entry point for the web UI "Waiting for you"
        inbox: the audit log stores only the argument hash, never raw
        args, so a denied call is re-approved from its hash. The
        binding is identical to :meth:`approve` — (token, tool, level,
        arg_hash) — and the hash must be the 64-char lowercase hex
        SHA-256 digest :func:`policy.engine.argument_hash` produces;
        policyd rejects anything else.
        """
        reply = self._request(
            "approve_with_hash",
            token_id=token_id,
            tool_name=tool_name,
            level=level,
            arg_hash=arg_hash,
            duration_seconds=duration_seconds,
        )
        return str(reply["approval_id"])

    def get_readonly(self) -> bool:
        """Effective read-only flag from policyd (R-022)."""
        return bool(self._request("readonly")["readonly"])

    def readonly_info(self) -> dict:
        """Effective read-only flag and where it comes from.

        Returns ``{"readonly": bool, "source": "env" | "file"}`` — the
        web UI status page reports both.
        """
        reply = self._request("readonly")
        return {
            "readonly": bool(reply["readonly"]),
            "source": str(reply.get("source", "file")),
        }

    def set_readonly(self, enabled: bool) -> bool:
        """Persist the read-only flag via policyd; returns the new value."""
        reply = self._request("readonly", enabled=bool(enabled))
        return bool(reply["readonly"])

    def revoke_approval(self, approval_id: str) -> bool:
        """Remove an approval by id; True when one was removed."""
        reply = self._request(
            "revoke_approval", approval_id=str(approval_id)
        )
        return bool(reply["revoked"])

    def taint(self, token_id: str) -> bool:
        return bool(self._request("taint", token_id=token_id)["tainted"])

    def untaint(self, token_id: str) -> bool:
        return bool(self._request("untaint", token_id=token_id)["tainted"])

    def kill(self) -> bool:
        return bool(self._request("kill")["killed"])

    def unkill(self) -> bool:
        return bool(self._request("unkill")["killed"])

    def status(self) -> dict:
        """Return ``{killed, socket, audit_entries}`` from policyd."""
        reply = self._request("status")
        return {
            "killed": reply["killed"],
            "socket": reply["socket"],
            "audit_entries": reply["audit_entries"],
        }

    def audit_verify(self) -> dict:
        """Return ``{valid, errors}`` for the daemon's audit log."""
        reply = self._request("audit_verify")
        return {"valid": bool(reply["valid"]), "errors": list(reply["errors"])}

    # -- ADR-017 Settings API (mirrors PolicyEngine) ----------------------
    def record_settings_change(
        self, action: str, details: dict | None = None
    ) -> dict:
        """Append a ``settings_changed`` audit event via policyd.

        ``details`` carries names/ids only — never secret values.
        Returns the stored audit entry.
        """
        reply = self._request(
            "record_settings_change", action=action, details=details or {}
        )
        return dict(reply["entry"])

    def deny_request(
        self,
        token_id: str,
        tool_name: str,
        level: int | None,
        arg_hash: str,
    ) -> dict:
        """Record a human denial; returns the stored ``policy_decision``
        entry (allowed False, needs_approval True)."""
        reply = self._request(
            "deny_request",
            token_id=token_id,
            tool_name=tool_name,
            level=level,
            arg_hash=arg_hash,
        )
        return dict(reply["entry"])

    def record_approval_needed(
        self,
        token_id: str,
        tool_name: str,
        level: int,
        args: dict | None = None,
    ) -> dict:
        """Record an "every"-mode approval wait; returns the stored
        ``policy_decision`` entry."""
        reply = self._request(
            "record_approval_needed",
            token_id=token_id,
            tool_name=tool_name,
            level=level,
            args=args or {},
        )
        return dict(reply["entry"])

    def has_approval(
        self,
        token_id: str,
        tool_name: str,
        level: int | None = None,
        args: dict | None = None,
    ) -> bool:
        """True when a live exact-call approval exists (read-only)."""
        reply = self._request(
            "has_approval",
            token_id=token_id,
            tool_name=tool_name,
            level=level,
            args=args or {},
        )
        return bool(reply["has_approval"])

    def set_tool_disabled(self, tool_name: str, disabled: bool) -> dict:
        """Disable/re-enable a tool via policyd; returns
        ``{"tool": ..., "disabled": ...}``."""
        reply = self._request(
            "set_tool_disabled", tool_name=tool_name, disabled=bool(disabled)
        )
        return {"tool": str(reply["tool"]), "disabled": bool(reply["disabled"])}

    def list_disabled_tools(self) -> list[str]:
        """Sorted disabled tool names via policyd."""
        return list(self._request("list_disabled_tools")["disabled_tools"])

    def list_workspaces(self) -> list[dict]:
        """Stored workspace roots via policyd."""
        return list(self._request("list_workspaces")["workspaces"])

    def set_workspace(self, path: str, access: str) -> dict:
        """Add/update a workspace root via policyd; returns the stored
        entry ``{"path": ..., "access": ...}``."""
        reply = self._request(
            "set_workspace", path=str(path), access=access
        )
        return dict(reply["workspace"])

    def remove_workspace(self, path: str) -> bool:
        """Remove a workspace root via policyd; True iff removed."""
        reply = self._request("remove_workspace", path=str(path))
        return bool(reply["removed"])

    def get_ui_settings(self) -> dict:
        """Current UI settings via policyd."""
        return dict(self._request("get_ui_settings")["settings"])

    def set_ui_setting(self, key: str, value) -> dict:
        """Set one UI setting via policyd; returns the full settings dict."""
        reply = self._request("set_ui_setting", key=key, value=value)
        return dict(reply["settings"])
