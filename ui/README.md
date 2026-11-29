# Web UI (Phase 2)

Local-only status and control page for OpenCobot. Stdlib
`http.server` only — no JavaScript framework, no external CDN, no new
dependency. (The Tauri + React desktop app is deferred; this page is
the interim UI.)

## Start / stop

```sh
opencobot ui start [--port 8765]   # or: opencobot web start
opencobot ui status
opencobot ui stop
```

The server binds **127.0.0.1 only** — any other `--host` is refused.
It shares the daemon's state dir, so read-only mode, the kill switch
and approvals changed here take effect for the daemon and policyd
immediately (same files, no restart needed).

## Authentication

API clients send the daemon auth token from `<state-dir>/daemon.auth`
(0600) as an `Authorization: Bearer` header or an `X-OpenCobot-Auth`
header. A browser signs in once by POSTing the token to `/login` and
receives a random session id in an HttpOnly, SameSite
`opencobot_session` cookie (12h, sliding); sign out with `POST
/logout`. The daemon token is never printed by the CLI — copy it from
the file — and never appears in a URL, a redirect, a form field,
browser history or a log: `?token=` query-parameter auth was removed
(R-013). Without a valid session or header token, API paths return
401 JSON and `GET /` returns a small login form.

## Endpoints

| Method | Path | What it does |
| ------ | ---- | ------------ |
| GET | `/` | Status page (HTML, no JS): read-only/kill state, providers, tools, approvals, recent audit, with forms for the actions below |
| POST | `/login` | Sign in with the daemon token (body field `token`) — sets the `opencobot_session` cookie, redirects to `/` |
| POST | `/logout` | Invalidate the session cookie, redirects to `/` |
| GET | `/api/status` | `{readonly, readonly_source, killed, tools, daemon_running, policyd_socket, audit_entries, providers}` |
| GET | `/api/tools` | Tool registry (name, level, schema, description) |
| GET | `/api/approvals` | Current approvals |
| POST | `/api/approvals/{id}/approve` | Create an approval from a JSON body `{token_id, tool_name, duration_seconds?}`, or confirm an existing id. Approvals come only from this UI or the CLI — never from model output. |
| POST | `/api/approvals/{id}/deny` | Revoke approval `{id}` (404 when unknown) |
| GET | `/api/audit` | Last audit entries (`?limit=`, default 50, cap 200) |
| POST | `/api/readonly` | `{enabled: bool}` — persistent read-only flag; level 1+ tools are then denied with reason "read-only mode" |
| POST | `/api/kill` | `{killed: bool}` (default true) — engage/release the kill switch |
| GET | `/api/providers` | Configured gateway providers, enriched (name, kind, egress, model, base URL, local/cloud, reachable, usage vs budget, roles, key status) |
| GET | `/api/runs` | Last orchestrator run per project (newest first) |
| POST | `/api/runs/{id}/retry` | Re-run a run's queued subtasks (503 when the daemon is unreachable) |
| POST | `/api/approvals/by-hash` | Approve one denied call by its argument hash `{token_id, tool_name, level, arg_hash, duration_seconds?}` — the "Waiting for you" inbox flow; 400 on a bad hash |
| POST | `/api/tokens` | Mint a token + approve one L3 call for it `{tool_name, args, scope_folders?, duration_seconds?}` — the token is shown once, in this response only |
| POST | `/api/gateway/orchestrator` | Set the planner + worker models `{architect, workers}` — 400 on an unknown provider name |
| POST | `/api/gateway/providers` | Add a cloud provider `{name, kind, base_url, model, egress, api_key_env, api_key?}` — a pasted key is stored in a 0600 file and never echoed back (only while the ADR-013 opt-in below is on; refused otherwise) |
| GET | `/api/benchmark` | Benchmark report for `?provider=` — HTML for browsers, JSON otherwise; 404 for an unconfigured provider |

## Adding a cloud model — API keys and the ADR-013 opt-in

The recommended way to give a cloud provider its key is the env var:
set the provider's `api_key_env` var before starting the daemon, then
restart it. The gateway reads the env var at call time only, and the
env var always wins over anything else.

Pasting a key into the "Add a cloud model" form stores it in a 0600
file under `<state-dir>/secrets/<provider>.key` (ADR-013). That design
is still **Proposed** and conflicts with SECURITY.md invariant 6
(secrets live only in the OS keychain), so pasting a key is **off by
default** until the maintainer accepts ADR-013:

- With the opt-in off (default), the form's key field is disabled with
  a warning, `POST /api/gateway/providers` with an `api_key` is refused
  with 400 and nothing is written (no key file, no provider entry), and
  the gateway does not read a key file even if one is already on disk.
  Adding a provider without a key (env-var way) still works.
- To opt in, start the daemon/UI with
  `OPENCOBOT_ALLOW_UI_KEY_STORAGE=1`. The opt-in is an env var on the
  daemon/UI process (not a config-file flag), so it is an explicit
  operator decision at launch, not something the UI can turn on for
  itself. The same var gates the gateway's file fallback, so both
  processes need it set to behave the same way.

A keychain migration (Windows Credential Manager, Linux Secret
Service) is sketched in the ADR-013 addendum in
`docs/DECISIONS_LOG.md`; no winner is picked there — that is the
maintainer's decision.

Browser form posts (Accept: text/html) redirect back to `/` after the
action; API clients get JSON.

## Read-only mode

`opencobot readonly on/off/status` does the same thing from the CLI.
The flag lives in `<state-dir>/readonly.json` (0600) and is read from
disk on every policy check, so it survives daemon/policyd restarts.
`OPENCOBOT_READONLY=1/0` (also `true/false`, `yes/no`, `on/off`)
overrides the persisted flag for the process that reads it; an invalid
value is ignored. Kill switch still wins over read-only.
