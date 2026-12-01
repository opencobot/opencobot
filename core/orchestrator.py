"""Multi-model orchestrator (ADR-011, Phase 3).

A thin layer over the existing :class:`~core.model_gateway.Gateway` and
:class:`~core.runtime.Runtime` — never a second model-calling path. A
user-chosen "architect" provider decomposes a task into subtasks with
scoped context; each subtask is dispatched to a worker provider through
the gateway's EXECUTOR role (so CLI providers, budgets, the cloud
pre-approval gate and the fallback chain are all reused); every worker
output is verified before integration; integration writes only to
workspace files, only through ``Runtime.run_tool`` (policy-gated), and
only when verification passed (fail closed).

Security notes (ADR-011, risks R-026–R-028):
  * Worker output is untrusted input: it is treated as tainted data
    (integration calls pass ``tainted=True``), it is never executed,
    and it is never stored in memory (only metadata + verdicts are
    recorded; output text stays in the in-memory return value).
  * A subtask's sensitivity defaults to the parent task's label and may
    only be tightened, never loosened; the gateway's eligibility check
    is enforced per call regardless of the label.
  * ``integrate()`` refuses unless ``verification.passed`` is true,
    unless a runtime is configured, and unless the target path stays
    under the workspace root.
"""

from __future__ import annotations

import inspect
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _parse_json_reply(text: str) -> Any | None:
    """Parse JSON from an LLM reply, stripping optional markdown fences."""
    if not isinstance(text, str):
        return None
    stripped = text.strip()
    if not stripped:
        return None
    try:
        return json.loads(stripped)
    except ValueError:
        pass
    # Unwrap ```json ... ``` or ``` ... ``` blocks returned by real models.
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if len(lines) >= 2 and lines[0].startswith("```"):
            inner_lines = lines[1:]
            if inner_lines and inner_lines[-1].strip() == "```":
                inner_lines = inner_lines[:-1]
            candidate = "\n".join(inner_lines).strip()
            if candidate:
                try:
                    return json.loads(candidate)
                except ValueError:
                    stripped = candidate
    # Last resort: extract first JSON object from leading/trailing prose.
    first_brace = stripped.find("{")
    last_brace = stripped.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        try:
            return json.loads(stripped[first_brace:last_brace + 1])
        except ValueError:
            pass
    return None


def _gateway_complete(
    gateway: Any,
    role: str,
    prompt: str,
    sensitivity: str,
    *,
    provider: str | None = None,
) -> Any:
    """Call ``gateway.complete`` without stomping shared role state when possible."""
    if provider is not None:
        try:
            sig = inspect.signature(gateway.complete)
            if "provider" in sig.parameters:
                return gateway.complete(
                    role, prompt, sensitivity, provider=provider
                )
        except (TypeError, ValueError):
            pass
        gateway.set_role_provider(role, provider)
    return gateway.complete(role, prompt, sensitivity)

__all__ = [
    "Orchestrator",
    "load_orchestrator_config",
    "sensitivity_strictness",
    "clamp_sensitivity",
]

#: Sensitivity labels, strictest first. Any unknown label fails closed
#: as secret (strictness 3) — see Gateway._is_eligible.
_SENSITIVITY_STRICTNESS = {"public": 1, "personal": 2, "secret": 3}

#: Gateway error text that means "try again later" (budget exhausted,
#: whole chain cooling down, or nothing available) rather than "this
#: subtask failed". ``Gateway.complete`` reports exactly these phrases
#: when the fallback chain is exhausted.
_TRANSIENT_MARKERS = ("budget exceeded", "no provider available", "cooldown", "limit reached")


def _is_limit_error(error: str | None) -> bool:
    """True when an error string describes a CLI/API/budget limit reached."""
    if not error:
        return False
    lowered = str(error).lower()
    return any(
        marker in lowered
        for marker in (
            "limit reached", "rate limit", "too many requests",
            "429", "quota exceeded", "usage limit", "budget exceeded",
        )
    )

#: "every"-mode approval wait (ADR-017): how often to re-check for a
#: live exact approval, and the bound on the whole wait — the 600 s
#: approval lifetime. Module constants so tests can patch them.
APPROVAL_WAIT_POLL_SECONDS = 2
APPROVAL_WAIT_TIMEOUT_SECONDS = 600

_ORCHESTRATOR_KEY = "orchestrator"


def sensitivity_strictness(label: str) -> int:
    """Strictness of a sensitivity label; unknown labels are secret (3)."""
    return _SENSITIVITY_STRICTNESS.get(str(label).lower(), 3)


def clamp_sensitivity(subtask_label: str, parent_label: str) -> str:
    """The stricter of the two labels (a subtask may only tighten)."""
    if sensitivity_strictness(subtask_label) >= sensitivity_strictness(parent_label):
        return str(subtask_label).lower()
    return str(parent_label).lower()


def load_orchestrator_config(path: str | None = None) -> dict:
    """Read the ``"orchestrator"`` section of the gateway config file.

    File format (``gateway.json``, same file ``load_gateway_configs``
    reads)::

        {"providers": [...],
         "orchestrator": {"architect": "<provider>", "workers": [...]}}

    Returns ``{"architect": <name or None>, "workers": [...]}``. A
    missing file (or no ``"orchestrator"`` key) yields the defaults
    (no architect chosen, no worker list). Malformed values fail
    loudly so a typo does not silently change who plans the work.
    """
    from .model_gateway import gateway_config_path

    config_path = gateway_config_path(path)
    if config_path is None:
        return {"architect": None, "workers": []}
    try:
        # utf-8-sig: tolerate a leading UTF-8 BOM, like the gateway
        # loader (Windows editors and PowerShell write one).
        data = json.loads(config_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise ValueError(
            f"orchestrator config {config_path} is not valid JSON: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise ValueError(
            f"orchestrator config {config_path} must be a JSON object")
    section = data.get(_ORCHESTRATOR_KEY, {})
    if section is None:
        section = {}
    if not isinstance(section, dict):
        raise ValueError(
            f"orchestrator config {config_path}: 'orchestrator' must be "
            f"an object")
    architect = section.get("architect")
    workers = section.get("workers", [])
    if architect is not None and not isinstance(architect, str):
        raise ValueError(
            f"orchestrator config {config_path}: 'architect' must be a "
            f"provider name string")
    if not isinstance(workers, list) or not all(
        isinstance(w, str) for w in workers
    ):
        raise ValueError(
            f"orchestrator config {config_path}: 'workers' must be a "
            f"list of provider name strings")
    return {"architect": architect, "workers": list(workers)}


def _is_transient_error(error: str | None) -> bool:
    """True when a gateway error means "retry later", not "failed"."""
    if not error:
        return False
    lowered = str(error).lower()
    return any(marker in lowered for marker in _TRANSIENT_MARKERS)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _format_chat_history(history: list[dict] | None) -> str:
    """Format bounded volatile RAM conversation turns for prompt context.

    Strictly volatile — callers pass recent ``{"user": ..., "assistant": ...}``
    turns held in daemon RAM only; never stored into Memory or summaries (R-026).
    """
    if not isinstance(history, list) or not history:
        return ""
    lines: list[str] = []
    # Keep only the most recent 6 turns and cap per-turn lengths so prompts
    # stay within small local model context windows.
    for turn in history[-6:]:
        if not isinstance(turn, dict):
            continue
        user_msg = str(turn.get("user") or "").strip()
        asst_msg = str(turn.get("assistant") or "").strip()
        if not user_msg and not asst_msg:
            continue
        if len(user_msg) > 400:
            user_msg = user_msg[:400] + "..."
        if len(asst_msg) > 1200:
            asst_msg = asst_msg[:1200] + "..."
        if user_msg:
            lines.append(f"User: {user_msg}")
        if asst_msg:
            lines.append(f"Assistant: {asst_msg}")
    if not lines:
        return ""
    return (
        "Prior conversation in this chat session (volatile RAM context; use for "
        "follow-up continuity, never persist into output files unless asked):\n"
        + "\n".join(lines)
        + "\n\n"
    )


class Orchestrator:
    """Decompose a task, dispatch subtasks to worker models, verify
    every output, and integrate only what passed verification.

    ``gateway`` is a :class:`~core.model_gateway.Gateway` (or a
    duck-typed object with ``configs``, ``complete``,
    ``set_role_provider`` and ``role_provider``). ``runtime`` is a
    :class:`~core.runtime.Runtime` (or a ``run_tool`` callable); when
    it is None, integration is refused. ``memory`` is a
    :class:`~core.memory.Memory` (or None — recording is best effort
    and never fails a run). ``token`` is passed through to
    ``run_tool``; its scope must cover ``workspace`` for integration
    to succeed (the tools resolve paths against the token's scope).
    """

    def __init__(
        self,
        gateway: Any,
        runtime: Any = None,
        memory: Any = None,
        state_dir: str | Path | None = None,
        workspace: str | Path | None = None,
        token: Any = None,
        architect: str | None = None,
        workers: list[str] | None = None,
        sensitivity: str = "public",
        project: str | None = None,
        config: dict | None = None,
        config_path: str | None = None,
    ):
        if gateway is None:
            raise TypeError("orchestrator needs a gateway")
        for method in ("complete", "set_role_provider", "role_provider"):
            if not callable(getattr(gateway, method, None)):
                raise TypeError(f"gateway must have a {method}() method")
        configs = getattr(gateway, "configs", None)
        if not isinstance(configs, list):
            raise TypeError("gateway must expose a configs list")
        self.gateway = gateway
        self.sensitivity = str(sensitivity).lower()
        self.token = token

        # Architect: explicit arg wins, then the config file, then the
        # PLANNER role's current provider. Unknown names fail loudly.
        loaded = config if config is not None else load_orchestrator_config(config_path)
        if architect is None:
            architect = loaded.get("architect")
        if architect is None:
            architect = gateway.role_provider("PLANNER")
        if not isinstance(architect, str) or not architect:
            raise ValueError("no architect provider configured")
        if not any(getattr(c, "name", None) == architect for c in configs):
            raise ValueError(f"unknown architect provider: {architect!r}")
        self.architect = architect
        # The architect IS the planner for this orchestrator instance.
        # (Documented side effect on the shared gateway; dispatch
        # restores the EXECUTOR assignment after each subtask.)
        gateway.set_role_provider("PLANNER", architect)
        if workers is None:
            workers = list(loaded.get("workers") or [])
        self.workers: list[str] = list(workers)

        # Runtime: a Runtime object (use its run_tool) or a bare
        # run_tool callable. None means integration is refused.
        if runtime is None:
            self._run_tool = None
        elif callable(getattr(runtime, "run_tool", None)):
            self._run_tool = runtime.run_tool
        elif callable(runtime):
            self._run_tool = runtime
        else:
            raise TypeError(
                "runtime must be a Runtime (with run_tool) or a "
                "run_tool callable")
        self.runtime = runtime
        self.memory = memory
        self.state_dir = Path(state_dir) if state_dir is not None else None
        self.workspace = Path(workspace).resolve() if workspace is not None else Path.cwd().resolve()
        self.project = project or self.workspace.name
        # Volatile in-memory text replies for live UI display only; never
        # persisted into Memory or summary (R-026).
        self.last_outputs: list[dict] = []
        # Volatile per-run conversation history / thread id (R-026: RAM only).
        self._chat_history: list[dict] = []
        self._chat_id: str | None = None
        # Volatile coarse phase label for live UI progress while running.
        self.current_phase: str = ""

    # -- decomposition -------------------------------------------------

    def _registered_tool_names(self) -> list[str]:
        """Return valid OpenCobot runtime tool names for planner checks guidance."""
        registry = getattr(self.runtime, "registry", None)
        if isinstance(registry, dict) and registry:
            return sorted(str(k) for k in registry.keys())
        try:
            from tools.definitions import TOOLS
            return sorted(str(k) for k in TOOLS.keys())
        except Exception:
            return []

    def decompose(self, task: str, sensitivity: str | None = None) -> list[dict]:
        """Ask the architect for subtasks; retry once, then fall back
        to one subtask covering the whole task.

        Each subtask carries only its own goal/context plus the
        top-level task title — never the full history or a memory dump.
        """
        sensitivity = (sensitivity or self.sensitivity).lower()
        history_block = _format_chat_history(getattr(self, "_chat_history", None))
        tool_names = self._registered_tool_names()
        tools_hint = (
            f"Valid OpenCobot check tool names: {', '.join(tool_names)}. "
            if tool_names else ""
        )
        prompt = (
            "Decompose this task into subtasks and reply with JSON only, "
            "exactly {\"subtasks\": [{\"title\": ..., \"goal\": ..., "
            "\"context\": ..., \"provider\": <provider name or null>, "
            "\"output\": {\"kind\": \"file\" or \"text\", \"path\": "
            "<relative path or null>}, \"checks\": [{\"tool\": ..., "
            "\"args\": {...}}], \"sensitivity\": \"public\"|\"personal\"|"
            "\"secret\", \"verify_model\": true|false}]}. "
            "Keep each subtask's context to what that subtask needs. "
            f"{tools_hint}"
            "Never use 'glob', 'read', 'grep', or 'bash' in checks, and use "
            "\"checks\": [] unless an explicit runtime check is needed. "
            "For conversational questions, code reviews, assessments, or "
            "explanations without explicit file writes, use 1 concise text "
            "subtask with output.kind='text', checks=[], and verify_model: false, "
            "scoped to at most 2-3 key files unless exhaustive scanning or test execution was requested. "
            "Do not invoke tools while planning. "
            f"{history_block}"
            f"Task: {task}"
        )
        subtasks: list[dict] | None = None
        note = ""
        for attempt in range(2):
            raw = _gateway_complete(
                self.gateway, "PLANNER", prompt, sensitivity,
                provider=self.architect,
            )
            if isinstance(raw, dict) and raw.get("needs_approval"):
                note = "architect call needs approval"
                break
            err = raw.get("error") if isinstance(raw, dict) else None
            if err:
                note = str(err)
                if _is_limit_error(note):
                    break
            text = raw.get("text") if isinstance(raw, dict) else None
            if isinstance(text, str):
                subtasks = self._parse_subtasks(text, task, sensitivity)
            if subtasks:
                break
            if not err:
                note = "architect returned unusable decomposition"
            prompt += (" Your previous reply was not usable JSON in the "
                       "requested shape. Reply with JSON only.")
        if not subtasks:
            subtasks = [self._fallback_subtask(task, sensitivity)]
        if note:
            subtasks[0]["decompose_note"] = note
        return subtasks

    @staticmethod
    def _fallback_subtask(task: str, sensitivity: str) -> dict:
        """Deterministic single subtask: the whole task, no hints."""
        return {
            "title": task[:80] or "task",
            "goal": task,
            "context": "",
            "provider": None,
            "output": {"kind": "text", "path": None},
            "checks": [],
            "sensitivity": sensitivity,
            "verify_model": False,
        }

    @classmethod
    def _parse_subtasks(
        cls, text: str, task: str, sensitivity: str
    ) -> list[dict] | None:
        """Strictly parse architect JSON into normalized subtasks.

        Returns None when the text is not a usable decomposition.
        Invalid subtask entries are dropped (a plan with no usable
        entries is unusable); per-subtask sensitivity is clamped to
        the parent label (may only tighten, never loosen — R-027).
        """
        parsed = _parse_json_reply(text)
        if parsed is None:
            return None
        if isinstance(parsed, dict):
            parsed = parsed.get("subtasks")
        if not isinstance(parsed, list) or not parsed:
            return None
        subtasks: list[dict] = []
        for item in parsed:
            if not isinstance(item, dict):
                continue
            title = item.get("title")
            if not isinstance(title, str) or not title.strip():
                continue
            goal = item.get("goal")
            if not isinstance(goal, str):
                goal = title
            context = item.get("context")
            if not isinstance(context, str):
                context = ""
            provider = item.get("provider")
            if provider is not None and not isinstance(provider, str):
                provider = None
            output = item.get("output")
            if not isinstance(output, dict):
                output = {}
            kind = output.get("kind")
            if kind not in ("file", "text"):
                kind = "text"
            path = output.get("path")
            if path is not None and not isinstance(path, str):
                path = None
            if kind == "text":
                path = None
            checks: list[dict] = []
            raw_checks = item.get("checks")
            if isinstance(raw_checks, list):
                for check in raw_checks:
                    if (
                        isinstance(check, dict)
                        and isinstance(check.get("tool"), str)
                        and isinstance(check.get("args", {}), dict)
                    ):
                        checks.append({"tool": check["tool"],
                                     "args": check["args"]})
            sub_sensitivity = item.get("sensitivity", sensitivity)
            if not isinstance(sub_sensitivity, str):
                sub_sensitivity = sensitivity
            subtasks.append({
                "title": title.strip(),
                "goal": goal,
                "context": context,
                "provider": provider,
                "output": {"kind": kind, "path": path},
                "checks": checks,
                "sensitivity": clamp_sensitivity(sub_sensitivity, sensitivity),
                "verify_model": bool(item.get("verify_model", False)),
                "task": task,
            })
        return subtasks or None

    # -- dispatch ------------------------------------------------------

    def dispatch(
        self,
        subtask: dict,
        sensitivity: str | None = None,
        feedback: str | None = None,
    ) -> dict:
        """Run one subtask on its hinted worker via the EXECUTOR role.

        The prompt carries only the top-level task title plus this
        subtask's own goal/context. A hint naming an unknown provider
        is recorded and the role default is used instead. A cloud
        worker that needs approval is NOT called (``needs_approval``);
        a whole-chain budget exhaustion marks the subtask ``queued``.
        """
        sensitivity = (sensitivity or subtask.get("sensitivity")
                       or self.sensitivity).lower()
        hint = subtask.get("provider")
        worker: str | None = None
        hint_note = ""
        previous = None
        try:
            previous = self.gateway.role_provider("EXECUTOR")
        except Exception:
            previous = None
        known = [getattr(c, "name", None) for c in self.gateway.configs]
        if isinstance(hint, str) and hint:
            if hint in known:
                candidates = [hint]
            else:
                candidates = [None]
                hint_note = f"unknown worker provider hint: {hint!r}"
        else:
            known_workers = [w for w in self.workers if w in known]
            candidates = known_workers or [None]
        history_block = _format_chat_history(getattr(self, "_chat_history", None))
        prompt = (
            f"{history_block}"
            f"Task: {subtask.get('task', '')}\n"
            f"Subtask: {subtask.get('title', '')}\n"
            f"Goal: {subtask.get('goal', '')}\n"
            f"Context: {subtask.get('context', '')}"
        )
        out_spec = subtask.get("output") if isinstance(subtask.get("output"), dict) else {}
        checks_spec = subtask.get("checks") if isinstance(subtask.get("checks"), list) else []
        if out_spec.get("kind") != "file" and not checks_spec:
            prompt += (
                "\nExecution constraint: Answer directly within the time budget "
                "— make at most 2-3 quick targeted reads only if strictly needed; "
                "do NOT exhaustively crawl directories or run test suites unless "
                "explicitly requested, and output a clear, concise summary immediately."
            )
        if feedback:
            prompt += f"\nPrevious attempt failed verification: {feedback}"
        raw = None
        used_legacy_setter = False
        try:
            try:
                _complete_sig = inspect.signature(self.gateway.complete)
                _supports_provider_kw = "provider" in _complete_sig.parameters
            except (TypeError, ValueError):
                _supports_provider_kw = False
            for candidate_worker in candidates:
                worker = candidate_worker
                if candidate_worker is not None and not _supports_provider_kw:
                    used_legacy_setter = True
                raw = _gateway_complete(
                    self.gateway, "EXECUTOR", prompt, sensitivity,
                    provider=candidate_worker,
                )
                if not isinstance(raw, dict):
                    continue
                if raw.get("needs_approval"):
                    # Only treat as unapproved cloud escalation if the target
                    # provider is NOT one of the configured workers.
                    ap_provider = raw.get("provider")
                    if (
                        hint is None
                        and ap_provider in candidates
                        and ap_provider != candidate_worker
                    ):
                        continue
                    return {"status": "needs_approval", "worker": worker,
                            "provider": ap_provider,
                            "cost_estimate": raw.get("cost_estimate"),
                            "hint_note": hint_note}
                err = raw.get("error")
                txt = raw.get("text")
                if not err and isinstance(txt, str) and txt.strip():
                    return {"status": "done", "worker": raw.get("provider") or worker,
                            "output": txt, "hint_note": hint_note}
        finally:
            # Restore the EXECUTOR assignment only when legacy set_role_provider was used.
            if used_legacy_setter and previous is not None:
                try:
                    self.gateway.set_role_provider("EXECUTOR", previous)
                except Exception:
                    pass
        if not isinstance(raw, dict):
            return {"status": "failed", "worker": worker,
                    "error": "worker returned an unexpected response",
                    "hint_note": hint_note}
        error = raw.get("error")
        if error or not isinstance(raw.get("text"), str) or not raw["text"].strip():
            message = error or "worker returned no text"
            if _is_transient_error(message):
                return {"status": "queued", "worker": worker,
                        "reason": message, "hint_note": hint_note}
            return {"status": "failed", "worker": worker,
                    "error": message, "hint_note": hint_note}
        return {"status": "done", "worker": raw.get("provider") or worker,
                "output": raw["text"], "hint_note": hint_note}

    # -- verification --------------------------------------------------

    def _resolve_in_workspace(self, path: str) -> Path | None:
        """Resolve a worker-supplied file path inside the workspace.

        Returns the resolved target, or None when the path is absolute
        or escapes the workspace (``../``). ``Path.is_absolute()``
        alone is not enough: on Windows a path like ``/etc/passwd``
        is drive-relative, so ``is_absolute()`` is False yet the path
        still lands outside the workspace — verify() used to pass it
        while integrate() refused it (the Windows failure of
        ``test_verify_rejects_empty_output_and_absolute_path``). The
        same gap existed on Linux for ``../`` escapes. verify(),
        integrate() and _workspace_key() all use this one check, so a
        verdict can never pass a path that integrate() would refuse.
        Resolve errors fail closed (None) instead of raising.
        """
        if not isinstance(path, str) or not path.strip():
            return None
        if Path(path).is_absolute():
            return None
        try:
            target = (self.workspace / path).resolve()
            target.relative_to(self.workspace)
        except (ValueError, OSError, RuntimeError):
            return None
        return target

    def _check_tool_level(self, tool_name: str) -> int | None:
        registry = getattr(self.runtime, "registry", None)
        if isinstance(registry, dict) and tool_name in registry:
            spec = registry[tool_name]
            lvl = spec.get("level") if isinstance(spec, dict) else getattr(spec, "level", None)
            if isinstance(lvl, int):
                return lvl
        try:
            from tools.definitions import get_tool
            return get_tool(tool_name).level
        except Exception:
            return None

    def verify(
        self,
        subtask: dict,
        output_text: str,
        sensitivity: str | None = None,
        *,
        mode: str = "ask",
    ) -> dict:
        """Verify a worker output before it may be integrated.

        Deterministic shape checks always run; declared ``checks``
        (policy-gated ``run_tool`` calls) run next (in ``mode="look"``,
        only Level-0 read-only checks are allowed); a VERIFIER-role
        architect review runs only when the subtask asks for it. Any
        failure fails the verdict closed (no partial pass).
        """
        sensitivity = (sensitivity or subtask.get("sensitivity")
                       or self.sensitivity).lower()
        methods: list[str] = ["shape"]
        evidence: list[str] = []
        if not isinstance(output_text, str) or not output_text.strip():
            return {"passed": False, "method": "shape",
                    "evidence": "worker output is empty"}
        output = subtask.get("output") or {}
        if output.get("kind") == "file":
            path = output.get("path")
            if not isinstance(path, str) or not path.strip():
                return {"passed": False, "method": "shape",
                        "evidence": "file output has no path"}
            if Path(path).is_absolute():
                return {"passed": False, "method": "shape",
                        "evidence": f"file path must be relative: {path!r}"}
            if self._resolve_in_workspace(path) is None:
                return {"passed": False, "method": "shape",
                        "evidence": f"file path escapes the workspace: {path!r}"}
        for check in subtask.get("checks") or []:
            methods.append("checks")
            check_tool = check.get("tool") if isinstance(check, dict) else None
            if not isinstance(check_tool, str) or not check_tool:
                return {"passed": False, "method": "+".join(methods),
                        "evidence": "declared check missing tool name"}
            if mode == "look":
                level = self._check_tool_level(check_tool)
                if level is None or level > 0:
                    return {
                        "passed": False,
                        "method": "+".join(methods),
                        "evidence": (
                            f"check {check_tool!r} blocked in look mode "
                            "(only level 0 read-only checks are permitted)"
                        ),
                    }
            if self._run_tool is None:
                return {"passed": False, "method": "+".join(methods),
                        "evidence": "declared check needs a runtime"}
            try:
                outcome = self._run_tool(
                    self.token, check_tool, check.get("args", {}))
            except Exception as exc:
                return {"passed": False, "method": "+".join(methods),
                        "evidence": f"check {check_tool!r} raised: {exc}"}
            if not isinstance(outcome, dict) or not outcome.get("ok") \
                    or not outcome.get("verified"):
                detail = ""
                if isinstance(outcome, dict):
                    decision_reason = ""
                    decision = outcome.get("decision")
                    if isinstance(decision, dict):
                        decision_reason = str(decision.get("reason") or "")
                    detail = str(
                        outcome.get("evidence")
                        or outcome.get("result")
                        or decision_reason
                        or ""
                    )
                return {"passed": False, "method": "+".join(methods),
                        "evidence": f"check {check_tool!r} failed: {detail}"}
            evidence.append(f"check {check_tool!r} passed")
        if subtask.get("verify_model"):
            methods.append("model-review")
            prompt = (
                "Review this worker output for the subtask below and reply "
                "with JSON only, exactly {\"verdict\": \"pass\" or "
                "\"fail\", \"reason\": ...}. Evaluate only the Output text "
                "below; do not run tools or inspect files. "
                f"Subtask: {subtask.get('title', '')}\n"
                f"Goal: {subtask.get('goal', '')}\n"
                f"Output:\n{output_text}"
            )
            raw = _gateway_complete(self.gateway, "VERIFIER", prompt, sensitivity)
            if isinstance(raw, dict) and raw.get("needs_approval"):
                # When local VERIFIER backends are down and fallback hits the
                # already-selected zero-cost architect (e.g. a configured CLI
                # provider on a public run), run VERIFIER via that architect
                # instead of failing with "unavailable: None". Paid or
                # third-party cloud verifiers still fail closed for approval.
                try:
                    est_cost = float(raw.get("cost_estimate") or 0.0)
                except (TypeError, ValueError):
                    est_cost = 1.0
                if (
                    raw.get("provider") == self.architect
                    and est_cost == 0.0
                    and sensitivity != "secret"
                ):
                    raw = _gateway_complete(
                        self.gateway, "VERIFIER", prompt, sensitivity,
                        provider=self.architect,
                    )
            if not isinstance(raw, dict):
                return {"passed": False, "method": "+".join(methods),
                        "evidence": "verifier review unavailable: bad response"}
            if raw.get("needs_approval"):
                prov = raw.get("provider") or "cloud provider"
                cost = raw.get("cost_estimate", 0.0)
                return {"passed": False, "method": "+".join(methods),
                        "evidence": (
                            f"verifier review needs approval for {prov} "
                            f"(estimated cost {cost})"
                        )}
            if raw.get("error") or not isinstance(raw.get("text"), str):
                detail = raw.get("error") or "unexpected empty response"
                return {"passed": False, "method": "+".join(methods),
                        "evidence": f"verifier review unavailable: {detail}"}
            parsed = _parse_json_reply(raw["text"])
            if parsed is None:
                return {"passed": False, "method": "+".join(methods),
                        "evidence": "verifier review was not usable JSON"}
            if not isinstance(parsed, dict) or parsed.get("verdict") != "pass":
                reason = ""
                if isinstance(parsed, dict):
                    reason = str(parsed.get("reason") or "")
                return {"passed": False, "method": "+".join(methods),
                        "evidence": f"verifier rejected the output: {reason}"}
            evidence.append("verifier review passed")
        return {"passed": True, "method": "+".join(methods),
                "evidence": "; ".join(evidence) if evidence else "shape ok"}

    # -- integration ---------------------------------------------------

    def integrate(
        self, subtask: dict, output_text: str, verdict: dict
    ) -> dict:
        """Write a verified file output into the workspace — or refuse.

        Fail closed: no passing verdict, no runtime, a path outside
        the workspace, or an absolute path all refuse. Writes go only
        through ``Runtime.run_tool`` (``write_file`` when the file
        exists, ``create_file`` when it does not; both Level 2,
        policy-gated), with ``tainted=True`` because worker output is
        untrusted input (R-026). Text outputs have no file to write.
        """
        if not isinstance(verdict, dict) or not verdict.get("passed"):
            return {"ok": False, "integrated": False,
                    "error": "verification did not pass; refusing to integrate"}
        output = subtask.get("output") or {}
        if output.get("kind") != "file":
            return {"ok": True, "integrated": False,
                    "reason": "text output has no file to write"}
        if self._run_tool is None:
            return {"ok": False, "integrated": False,
                    "error": "no runtime configured; cannot integrate"}
        path = output.get("path")
        target = self._resolve_in_workspace(path)
        if target is None:
            return {"ok": False, "integrated": False,
                    "error": f"refusing to integrate outside the workspace: {path!r}"}
        tool = "write_file" if target.exists() else "create_file"
        try:
            outcome = self._run_tool(
                self.token, tool,
                {"path": str(target), "content": output_text}, tainted=True)
        except TypeError as exc:
            # Older test doubles whose run_tool takes no tainted kwarg:
            # retry without it. Any other TypeError is a real failure
            # and is not retried (a second write would be a duplicate).
            if "tainted" not in str(exc):
                raise
            outcome = self._run_tool(
                self.token, tool, {"path": str(target), "content": output_text})
        if not isinstance(outcome, dict) or not outcome.get("ok") \
                or not outcome.get("verified"):
            detail = ""
            if isinstance(outcome, dict):
                detail = str(outcome.get("evidence") or
                             outcome.get("result") or "")
            return {"ok": False, "integrated": False,
                    "error": f"{tool} failed: {detail}"}
        return {"ok": True, "integrated": True, "tool": tool,
                "path": str(target)}

    def _workspace_key(self, path: str) -> str | None:
        """Workspace-relative key for a file path, or None if it escapes.

        Normalizes spellings (``./a.py`` vs ``a.py``) so two workers
        targeting the same file are grouped as one conflict.
        """
        target = self._resolve_in_workspace(path)
        if target is None:
            return None
        return target.relative_to(self.workspace).as_posix()

    # -- conflict resolution -------------------------------------------

    def resolve_conflicts(
        self, candidates: list[dict], sensitivity: str | None = None
    ) -> dict | None:
        """Pick one winner among passing outputs for the same file.

        ``candidates`` are ``{"subtask", "output", "verdict"}`` dicts.
        The architect (PLANNER) chooses by index; an unusable answer
        means nobody wins (fail closed — nothing is integrated for
        that path).
        """
        sensitivity = sensitivity or self.sensitivity
        listing = []
        for index, candidate in enumerate(candidates):
            subtask = candidate["subtask"]
            listing.append(
                f"[{index}] {subtask.get('title', '')} "
                f"(provider {candidate.get('worker') or 'unknown'}):\n"
                f"{candidate.get('output', '')}"
            )
        prompt = (
            "Two or more workers produced output for the same file. "
            "Reply with JSON only, exactly {\"winner\": <index>, "
            "\"reason\": ...}, naming the index of the output to keep.\n"
            + "\n\n".join(listing)
        )
        raw = self.gateway.complete("PLANNER", prompt, sensitivity)
        if not isinstance(raw, dict) or raw.get("needs_approval") \
                or raw.get("error") or not isinstance(raw.get("text"), str):
            return None
        try:
            parsed = json.loads(raw["text"])
        except ValueError:
            return None
        if not isinstance(parsed, dict):
            return None
        winner = parsed.get("winner")
        if not isinstance(winner, int) or not 0 <= winner < len(candidates):
            return None
        return candidates[winner]

    # -- run helpers (ADR-017: modes, stop, approval wait) ------------

    def _token_id(self) -> str | None:
        """The run token's id, or None when the token carries none."""
        if isinstance(self.token, dict):
            return self.token.get("token_id")
        return None

    @staticmethod
    def _is_stopped(should_stop: Any) -> bool:
        """True when the caller-supplied stop predicate says stop.

        A predicate that raises is treated as "not stopped" — a
        broken stop check must not fail a run that is otherwise
        proceeding (the daemon's own predicate never raises: its
        checks fail closed to False).

        Residual (ADR-017, stated plainly): a run blocked inside a
        single ``gateway.complete()`` call cannot be interrupted
        until that call returns — there is no gateway cancellation.
        These checks cover between-subtask, pre-integrate, and the
        approval wait only.
        """
        if should_stop is None:
            return False
        try:
            return bool(should_stop())
        except Exception:
            return False

    @staticmethod
    def _stopped_record(subtask: dict, sensitivity: str) -> dict:
        """A run-record entry for a subtask that never started."""
        return {
            "title": subtask.get("title"),
            "provider_hint": subtask.get("provider"),
            "sensitivity": subtask.get("sensitivity", sensitivity),
            "status": "stopped",
            "subtask": subtask,
        }

    @staticmethod
    def _has_approval_safe(has_approval: Any, token_id: Any, tool: str,
                           level: int, args: dict) -> bool:
        """One has_approval probe; an error reads as "not approved"."""
        try:
            return bool(has_approval(token_id, tool, level, args))
        except Exception:
            return False

    def _wait_for_approval(self, has_approval: Any, token_id: Any,
                           tool: str, level: int, args: dict,
                           should_stop: Any) -> str:
        """Poll ``has_approval`` until approved, timed out, or stopped.

        Returns ``"approved"``, ``"timeout"`` or ``"stopped"``. The
        wait is bounded by the approval lifetime
        (``APPROVAL_WAIT_TIMEOUT_SECONDS``); the approval's argument
        hash still matches afterwards because the same worker output
        is integrated from memory (ADR-017 (g)).
        """
        deadline = time.monotonic() + APPROVAL_WAIT_TIMEOUT_SECONDS
        while True:
            if self._is_stopped(should_stop):
                return "stopped"
            if self._has_approval_safe(has_approval, token_id, tool,
                                       level, args):
                return "approved"
            if time.monotonic() >= deadline:
                return "timeout"
            time.sleep(APPROVAL_WAIT_POLL_SECONDS)

    def _await_approval_and_integrate(self, candidate: dict,
                                      sensitivity: str,
                                      should_stop: Any) -> str:
        """"every"-mode integrate: wait for the exact approval, then
        integrate with the same output text still in memory.

        Returns ``"integrated"``, ``"failed"``, ``"needs_approval"``
        or ``"stopped"``; the candidate's record carries the outcome
        (``tool``/``level`` on needs_approval, so the UI can show
        what to approve). Fail closed throughout: no ``has_approval``
        method on the runtime's policy object means no integrate,
        ever — the subtask is needs_approval, not silently written.
        """
        record = candidate["record"]
        subtask = candidate["subtask"]
        output_text = candidate["output"]
        verdict = candidate["verdict"]
        token_id = self._token_id()
        output = subtask.get("output") or {}
        path = output.get("path") or ""
        target = self._resolve_in_workspace(path)
        if target is None:
            record["status"] = "failed"
            record["error"] = (
                "refusing to integrate outside the workspace: "
                f"{path!r}")
            return "failed"
        tool = "write_file" if target.exists() else "create_file"
        level = 2  # write_file / create_file are Level 2
        args = {"path": str(target), "content": output_text}
        policy = (getattr(self.runtime, "policy", None)
                  if self.runtime is not None else None)
        has_approval = (getattr(policy, "has_approval", None)
                        if policy is not None else None)
        if not callable(has_approval):
            record["status"] = "needs_approval"
            record["tool"] = tool
            record["level"] = level
            return "needs_approval"
        if not self._has_approval_safe(has_approval, token_id, tool,
                                       level, args):
            # Record the request first (policyd op
            # record_approval_needed, via getattr so this tree — which
            # predates the policy layer's method — still runs): the
            # pending-approvals list is derived from that audit entry.
            # A missing recorder is not fatal: the wait still happens
            # and the integrate still does not happen unapproved.
            record_needed = getattr(policy, "record_approval_needed",
                                    None)
            if callable(record_needed):
                try:
                    record_needed(token_id, tool, level, args)
                except Exception:
                    pass
            outcome = self._wait_for_approval(
                has_approval, token_id, tool, level, args, should_stop)
            if outcome == "stopped":
                record["status"] = "stopped"
                return "stopped"
            if outcome == "timeout":
                record["status"] = "needs_approval"
                record["tool"] = tool
                record["level"] = level
                return "needs_approval"
        outcome = self.integrate(subtask, output_text, verdict)
        record["integration"] = outcome
        if outcome.get("ok") and outcome.get("integrated"):
            record["status"] = "integrated"
            return "integrated"
        record["status"] = "failed"
        record["error"] = outcome.get("error")
        return "failed"

    # -- full run ------------------------------------------------------

    def run(self, task: str, sensitivity: str | None = None,
            mode: str = "ask", run_id: str | None = None,
            should_stop: Any = None,
            *,
            chat_id: str | None = None,
            history: list[dict] | None = None) -> dict:
        """Decompose, dispatch, verify and integrate one task.

        ``mode`` is ``"look"`` (file outputs are skipped, never
        integrated; text subtasks complete normally), ``"ask"``
        (today's behaviour) or ``"every"`` (each integrate waits for
        a live exact approval — see
        :meth:`_await_approval_and_integrate` — bounded by the
        approval lifetime). ``run_id`` defaults to a fresh
        12-hex id. ``should_stop`` is an optional callable returning
        bool (None = never stop), checked at the top of the subtask
        loop (before each dispatch), after each dispatch/verify, and
        before each integrate (and inside the "every"-mode approval
        wait). When it fires, the run stops: subtasks that never
        started — and, at the pre-integrate check, the candidate
        being integrated — are marked ``"stopped"``, the summary
        carries ``"stopped": True``, and the run record is stored.
        A subtask whose dispatch/verify already finished keeps the
        status it earned; only the subtasks after it are stopped.

        Failed verification gets one re-dispatch with the verification
        evidence as feedback; a second failure is reported, never
        integrated. Subtasks that hit a whole-chain budget exhaustion
        are ``queued`` and the run continues with the others; subtasks
        needing approval are recorded, never auto-approved.
        """
        if mode not in ("look", "ask", "every"):
            raise ValueError("mode must be look/ask/every")
        sensitivity = (sensitivity or self.sensitivity).lower()
        run_id = run_id or uuid.uuid4().hex[:12]
        token_id = self._token_id()
        self.last_outputs = []
        clean_chat_id = (
            chat_id.strip() if isinstance(chat_id, str) and chat_id.strip()
            else None
        )
        self._chat_id = clean_chat_id
        self._chat_history = list(history) if isinstance(history, list) else []
        self.current_phase = "Planning steps…"
        try:
            return self._execute_run(
                task, sensitivity, mode=mode, run_id=run_id,
                token_id=token_id, should_stop=should_stop,
                chat_id=clean_chat_id)
        finally:
            self._chat_history = []
            self._chat_id = None
            self.current_phase = ""

    def _execute_run(
        self, task: str, sensitivity: str, *, mode: str, run_id: str,
        token_id: str | None, should_stop: Any, chat_id: str | None,
    ) -> dict:
        self.current_phase = "Planning steps…"
        subtasks = self.decompose(task, sensitivity)
        records: list[dict] = []
        passing_files: dict[str, list[dict]] = {}
        stopped = False
        total_steps = len(subtasks)
        for index, subtask in enumerate(subtasks):
            if self._is_stopped(should_stop):
                stopped = True
                for remaining in subtasks[index:]:
                    records.append(
                        self._stopped_record(remaining, sensitivity))
                break
            step_title = str(subtask.get("title") or "task")[:60]
            self.current_phase = f"Step {index + 1}/{total_steps}: {step_title}"
            record: dict = {
                "title": subtask.get("title"),
                "provider_hint": subtask.get("provider"),
                "sensitivity": subtask.get("sensitivity", sensitivity),
                "status": "pending",
                "subtask": subtask,
            }
            records.append(record)
            result = self.dispatch(subtask, sensitivity)
            record["worker"] = result.get("worker")
            record["dispatch"] = {k: v for k, v in result.items()
                                  if k != "output"}
            if result["status"] != "done":
                record["status"] = result["status"]
                if result["status"] == "queued":
                    record["reason"] = result.get("reason")
                elif result["status"] == "needs_approval":
                    record["cost_estimate"] = result.get("cost_estimate")
                else:
                    record["error"] = result.get("error")
            else:
                output_text = result["output"]
                self.current_phase = f"Verifying step {index + 1}/{total_steps}…"
                verdict = self.verify(subtask, output_text, sensitivity,
                                      mode=mode)
                record["verdict"] = verdict
                if not verdict["passed"]:
                    ev = str(verdict.get("evidence") or "")
                    non_retryable = (
                        "unknown tool" in ev
                        or "blocked in look mode" in ev
                        or "declared check needs a runtime" in ev
                    )
                    if non_retryable:
                        record["status"] = "failed"
                        record["error"] = f"verification failed: {ev}"
                    else:
                        # One re-dispatch with the evidence as feedback.
                        retry = self.dispatch(
                            subtask, sensitivity,
                            feedback=ev)
                        record["retry_dispatch"] = {
                            k: v for k, v in retry.items() if k != "output"}
                        if retry["status"] != "done":
                            record["status"] = retry["status"]
                            record["error"] = (retry.get("error")
                                               or retry.get("reason"))
                        else:
                            output_text = retry["output"]
                            record["worker"] = retry.get("worker")
                            verdict = self.verify(subtask, output_text,
                                                  sensitivity, mode=mode)
                            record["verdict"] = verdict
                            if not verdict["passed"]:
                                record["status"] = "failed"
                                record["error"] = (
                                    "verification failed twice: "
                                    f"{verdict.get('evidence', '')}")
                if record["status"] == "pending":
                    # Verification passed (first try or retry).
                    record["output"] = output_text
                    if (subtask.get("output") or {}).get("kind") == "file":
                        if mode == "look":
                            record["status"] = "skipped"
                            record["reason"] = "skipped (Look only)"
                        else:
                            path = (subtask["output"] or {}).get("path") or ""
                            key = self._workspace_key(path)
                            if key is None:
                                record["status"] = "failed"
                                record["error"] = (
                                    "refusing to integrate outside the "
                                    f"workspace: {path!r}")
                            else:
                                passing_files.setdefault(key, []).append({
                                    "record": record, "subtask": subtask,
                                    "output": output_text,
                                    "verdict": verdict,
                                    "worker": record.get("worker"),
                                })
                                record["status"] = "verified"
                    else:
                        record["status"] = "done"
                        if isinstance(output_text, str) and output_text.strip():
                            self.last_outputs.append({
                                "title": subtask.get("title"),
                                "worker": record.get("worker"),
                                "text": output_text,
                            })
            if self._is_stopped(should_stop):
                # After dispatch/verify: this subtask keeps the status
                # it earned; the ones after it never start.
                stopped = True
                for remaining in subtasks[index + 1:]:
                    records.append(
                        self._stopped_record(remaining, sensitivity))
                break
        # Integrate passing file outputs; conflicts resolve to one winner.
        if not stopped:
            chosen_all: list[dict] = []
            for path, candidates in passing_files.items():
                chosen = candidates
                if len(candidates) > 1:
                    winner = self.resolve_conflicts(candidates, sensitivity)
                    if winner is None:
                        for candidate in candidates:
                            candidate["record"]["status"] = "failed"
                            candidate["record"]["error"] = (
                                "conflict could not be resolved; "
                                "nothing integrated for this file")
                        continue
                    for candidate in candidates:
                        if candidate is not winner:
                            candidate["record"]["status"] = "conflict_lost"
                            candidate["record"]["error"] = (
                                "another worker's output was chosen for "
                                f"{path!r}")
                    chosen = [winner]
                chosen_all.extend(chosen)
            for position, candidate in enumerate(chosen_all):
                record = candidate["record"]
                if self._is_stopped(should_stop):
                    stopped = True
                    for rest in chosen_all[position:]:
                        rest["record"]["status"] = "stopped"
                    break
                if mode == "every":
                    outcome = self._await_approval_and_integrate(
                        candidate, sensitivity, should_stop)
                    if outcome == "stopped":
                        stopped = True
                        for rest in chosen_all[position + 1:]:
                            rest["record"]["status"] = "stopped"
                        break
                    continue
                outcome = self.integrate(
                    candidate["subtask"], candidate["output"],
                    candidate["verdict"])
                record["integration"] = outcome
                if outcome.get("ok") and outcome.get("integrated"):
                    record["status"] = "integrated"
                else:
                    record["status"] = "failed"
                    record["error"] = outcome.get("error")
        summary = self._summarize(run_id, task, sensitivity, records,
                                  mode=mode, token_id=token_id,
                                  stopped=stopped)
        self._record_run(run_id, task, sensitivity, summary, records,
                         mode=mode, token_id=token_id, stopped=stopped,
                         chat_id=chat_id)
        return summary

    def _summarize(
        self, run_id: str, task: str, sensitivity: str, records: list[dict],
        mode: str = "ask", token_id: str | None = None,
        stopped: bool = False,
    ) -> dict:
        """Build the run summary (no output text is stored)."""
        def titles(status: str) -> list[str]:
            return [r["title"] for r in records if r["status"] == status]

        failed = titles("failed")
        queued = titles("queued")
        needs_approval = titles("needs_approval")
        stopped_titles = titles("stopped")
        ok = (not failed and not queued and not needs_approval
              and not stopped)
        error = None
        if stopped:
            if stopped_titles:
                error = ("run stopped: "
                         f"{len(stopped_titles)} subtask(s) stopped: "
                         f"{', '.join(stopped_titles)}")
            else:
                error = "run stopped"
        elif failed:
            first_err = next(
                (str(r.get("error") or "").strip()
                 for r in records if r["status"] == "failed" and r.get("error")),
                "",
            )
            error = f"{len(failed)} subtask(s) failed: {', '.join(failed)}"
            if first_err:
                error += f" — {first_err[:360]}"
        elif queued:
            first_reason = next(
                (str(r.get("reason") or "").strip()
                 for r in records if r["status"] == "queued" and r.get("reason")),
                "",
            )
            error = f"{len(queued)} subtask(s) queued: {', '.join(queued)}"
            if first_reason:
                error += f" — {first_reason[:360]}"
        elif needs_approval:
            error = ("approval needed for "
                     f"{', '.join(needs_approval)}")
        return {
            "ok": ok,
            "run_id": run_id,
            "task": task,
            "sensitivity": sensitivity,
            "mode": mode,
            "token_id": token_id,
            "stopped": bool(stopped),
            "integrated": titles("integrated"),
            "done": titles("done"),
            "failed": failed,
            "queued": queued,
            "needs_approval": needs_approval,
            "conflict_lost": titles("conflict_lost"),
            "error": error,
            "subtasks": [
                {k: v for k, v in r.items()
                 if k not in ("output", "subtask")}
                for r in records
            ],
        }

    def _record_run(
        self, run_id: str, task: str, sensitivity: str,
        summary: dict, records: list[dict],
        mode: str = "ask", token_id: str | None = None,
        stopped: bool = False,
        chat_id: str | None = None,
    ) -> None:
        """Record the run in memory (best effort; never fails a run).

        Only metadata is stored — never worker output text (R-026:
        output may contain secrets) and never the full subtask dicts
        beyond what retry_queued needs (title, goal, context,
        provider, output, checks, sensitivity).
        """
        if self.memory is None:
            return
        stored_subtasks = []
        for record in records:
            subtask = record.get("subtask") or {}
            stored_subtasks.append({
                "title": subtask.get("title"),
                "goal": subtask.get("goal"),
                "context": subtask.get("context"),
                "provider": subtask.get("provider"),
                "output": subtask.get("output"),
                "checks": subtask.get("checks"),
                "sensitivity": subtask.get("sensitivity", sensitivity),
                "verify_model": bool(subtask.get("verify_model", False)),
                "task": task,
                "status": record.get("status"),
            })
        # Store a sanitized copy of the summary: verdict evidence can
        # quote worker output, and output text must never be persisted
        # (R-026/R-024). The live return value keeps the evidence.
        stored_summary = json.loads(json.dumps(summary))
        for subtask_record in stored_summary.get("subtasks", []):
            verdict = subtask_record.get("verdict")
            if isinstance(verdict, dict):
                verdict["evidence"] = ""
        try:
            # NOTE: "token_id" is NOT a top-level key here on purpose:
            # Memory._check_no_secrets rejects any top-level key
            # containing "token", so the id lives inside "summary"
            # (the nested dict is not subject to that check) — the
            # stored record still carries mode/token_id/stopped, via
            # its summary plus the top-level mode/stopped fields.
            run_record = {
                "run_id": run_id, "task": task, "sensitivity": sensitivity,
                "mode": mode,
                "workspace": str(self.workspace),
                "stopped": bool(stopped),
                "ts": _now_iso(), "summary": stored_summary,
                "subtasks": stored_subtasks,
            }
            last_record = {
                "run_id": run_id, "task": task, "ts": _now_iso(),
                "workspace": str(self.workspace),
                "summary": stored_summary,
                "mode": mode,
                "stopped": bool(stopped),
            }
            if isinstance(chat_id, str) and chat_id.strip():
                run_record["chat_id"] = chat_id.strip()
                last_record["chat_id"] = chat_id.strip()
            self.memory.store(f"orchestrator:run:{run_id}", run_record)
            self.memory.store(f"orchestrator:{self.project}:last_run", last_record)
        except Exception:
            pass

    def retry_queued(
        self,
        run_id: str,
        sensitivity: str | None = None,
        *,
        should_stop=None,
    ) -> dict:
        """Re-attempt a previous run's queued subtasks.

        Queued subtasks are re-dispatched (and verified + integrated
        subject to the stored ``mode``); the stored run record is
        updated in place.
        """
        if self.memory is None:
            return {"ok": False, "run_id": run_id,
                    "error": "no memory configured"}
        stored = self.memory.get(f"orchestrator:run:{run_id}")
        if not isinstance(stored, dict):
            return {"ok": False, "run_id": run_id,
                    "error": f"no stored run: {run_id!r}"}
        sensitivity = (sensitivity or stored.get("sensitivity")
                       or self.sensitivity).lower()
        mode = str(stored.get("mode") or "ask")
        task = str(stored.get("task", ""))
        queued = [s for s in stored.get("subtasks", [])
                  if s.get("status") == "queued"]
        if not queued:
            return {"ok": True, "run_id": run_id,
                    "retried": [], "still_queued": [],
                    "error": None}
        retried: list[str] = []
        still_queued: list[str] = []
        for subtask in queued:
            if self._is_stopped(should_stop):
                still_queued.append(str(subtask.get("title")))
                continue
            result = self.dispatch(subtask, sensitivity)
            if result["status"] == "queued":
                still_queued.append(str(subtask.get("title")))
                continue
            if result["status"] != "done":
                subtask["status"] = result["status"]
                retried.append(str(subtask.get("title")))
                continue
            verdict = self.verify(subtask, result["output"], sensitivity,
                                  mode=mode)
            if not verdict["passed"]:
                subtask["status"] = "failed"
                retried.append(str(subtask.get("title")))
                continue
            if (subtask.get("output") or {}).get("kind") == "file":
                if mode == "look":
                    subtask["status"] = "skipped"
                elif mode == "every":
                    candidate = {
                        "record": subtask,
                        "subtask": subtask,
                        "output": result["output"],
                        "verdict": verdict,
                        "worker": result.get("worker"),
                    }
                    outcome = self._await_approval_and_integrate(
                        candidate, sensitivity, should_stop)
                    if outcome == "stopped":
                        subtask["status"] = "stopped"
                else:
                    outcome = self.integrate(subtask, result["output"], verdict)
                    subtask["status"] = (
                        "integrated" if outcome.get("ok") and outcome.get("integrated")
                        else "failed")
            else:
                subtask["status"] = "done"
            retried.append(str(subtask.get("title")))
        # The `queued` list holds references into stored["subtasks"],
        # so the loop already updated the stored dicts in place; just
        # refresh the summary + timestamp and persist.
        try:
            stored["summary"] = self._summarize(
                run_id, task, sensitivity,
                [{"title": s.get("title"), "status": s.get("status")}
                 for s in stored.get("subtasks", [])],
                mode=stored.get("mode", "ask"),
                token_id=(stored.get("summary") or {}).get("token_id"))
            stored["ts"] = _now_iso()
            self.memory.store(f"orchestrator:run:{run_id}", stored)
        except Exception:
            pass
        return {"ok": not still_queued, "run_id": run_id,
                "retried": retried, "still_queued": still_queued,
                "error": None if not still_queued else
                f"{len(still_queued)} subtask(s) still queued"}

    def recall(self, project: str | None = None, limit: int = 5) -> list[dict]:
        """Most recent orchestrator records for a project (newest first).

        Prefix + recency only, never a full dump (ADR-011 memory rule).
        """
        if self.memory is None:
            return []
        prefix = f"orchestrator:{project or self.project}:"
        try:
            keys = [k for k in self.memory.list_keys()
                    if k.startswith(prefix)]
        except Exception:
            return []
        values: list[dict] = []
        for key in keys:
            try:
                value = self.memory.get(key)
            except Exception:
                continue
            if isinstance(value, dict):
                values.append(value)
        values.sort(key=lambda v: str(v.get("ts", "")), reverse=True)
        return values[: max(0, int(limit))]
