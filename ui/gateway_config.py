"""Write the ``"orchestrator"`` section and provider entries of ``gateway.json`` (web UI).

The gateway config file is shared: ``core.model_gateway.load_gateway_configs``
reads its ``"providers"`` list and ``core.orchestrator.load_orchestrator_config``
reads its ``"orchestrator"`` section. The loader requires the file to be an
object with a ``"providers"`` list, so both writers always carry one --
``[]`` when no file exists yet (an empty list loads exactly the built-in
defaults).

``write_orchestrator_config`` only touches ``"orchestrator"`` and carries
provider entries over verbatim. ``write_provider_entry`` adds or replaces
one provider entry (merge by ``name``); it carries only the NAME of the
env var holding the key (``api_key_env``) -- an entry carrying an actual
key value (``api_key`` / ``key`` / ``secret`` / ``token``) is rejected
before anything is written. Keys themselves live in
``<state-dir>/secrets/<provider>.key`` (ADR-013) and never in this file.

Publish is validate-then-replace (shared ``_publish_config`` helper):
the new content is written to a temp file in the same directory, both
loaders are run against that temp file, and only then is it atomically
moved over the target with ``os.replace`` (0600). A ``.bak`` copy of the
previous file is kept. Validation happens strictly before the replace,
so a failure leaves the previous file untouched and creates no ``.bak``.

Stdlib only.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.model_gateway import (  # noqa: E402
    DEFAULT_GATEWAY_CONFIG_PATH,
    GATEWAY_CONFIG_ENV,
    load_gateway_configs,
)
from core.orchestrator import load_orchestrator_config  # noqa: E402

__all__ = [
    "gateway_config_file_path",
    "read_raw_config",
    "write_orchestrator_config",
    "write_provider_entry",
    "remove_provider_entry",
]

#: Entry fields that would carry an actual key value. A provider entry
#: may name the env var holding the key (``api_key_env``) but must
#: never carry a key itself -- those fields are rejected outright.
_KEY_VALUE_FIELDS = ("api_key", "key", "secret", "token")


def gateway_config_file_path() -> Path:
    """Path to WRITE the gateway config to.

    ``OPENCOBOT_GATEWAY_CONFIG`` when it is set to a non-empty value,
    else ``~/.config/opencobot/gateway.json``. Unlike
    ``core.model_gateway.gateway_config_path`` this never returns None:
    the file may not exist yet.
    """
    env_value = os.environ.get(GATEWAY_CONFIG_ENV)
    if env_value:
        return Path(env_value)
    return DEFAULT_GATEWAY_CONFIG_PATH


def read_raw_config(path: str | Path) -> dict:
    """Read the existing config file as a plain dict.

    Returns ``{}`` when the file is missing. Raises ValueError on
    invalid JSON or a non-dict top level. Reads with ``utf-8-sig`` so
    a leading UTF-8 BOM (Windows editors / PowerShell) is tolerated,
    like the gateway loader.
    """
    path = Path(path)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"gateway config {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"gateway config {path} must be a JSON object")
    return data


def _publish_config(data: dict, target: Path) -> None:
    """Validate-then-replace publish, shared by both writers.

    Writes ``data`` to a temp file in the target's directory (0600),
    runs BOTH loaders against that temp file, and only then moves it
    atomically over ``target`` with ``os.replace`` (0600), keeping
    the previous file as ``.bak``. On any failure the previous file
    is untouched and no ``.bak`` is created (a ``.bak`` is only
    written as part of a publish that then fails mid-replace, in
    which case the previous file is restored from it). Callers read
    the published file back through the loaders for their return
    value, so the validated content and the live content are the
    same bytes.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    bak_path = target.with_suffix(target.suffix + ".bak")
    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            dir=str(target.parent), prefix=".gateway.json.", suffix=".tmp"
        )
        tmp_path = Path(tmp_name)
        fh_owned = False
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh_owned = True
                fh.write(json.dumps(data, indent=2))
                fh.write("\n")
            os.chmod(tmp_path, 0o600)
        except BaseException:
            if not fh_owned:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise
        # Validate BEFORE publishing: both loaders must accept the
        # exact bytes that are about to go live.
        load_gateway_configs(str(tmp_path))
        load_orchestrator_config(str(tmp_path))
        # Publish atomically, keeping the previous file as .bak (0600).
        if target.is_file():
            shutil.copyfile(target, bak_path)
            try:
                os.chmod(bak_path, 0o600)
            except OSError:
                pass
        try:
            os.replace(tmp_path, target)
            tmp_path = None  # moved: no temp file left to clean up.
            os.chmod(target, 0o600)
        except BaseException:
            # The replace already happened but a later step failed:
            # restore the previous file from .bak.
            if bak_path.is_file() and target.is_file():
                os.replace(bak_path, target)
            raise
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def write_orchestrator_config(
    architect: str | None,
    workers: list[str],
    path: str | Path | None = None,
) -> dict:
    """Set the ``"orchestrator"`` section of ``gateway.json``.

    ``architect`` is a provider name string, or None to clear the
    choice; ``workers`` must be a list of provider name strings.
    Type errors raise ValueError before anything is written.

    The existing ``"providers"`` entries (and any other top-level
    keys) are carried over verbatim; when no file exists yet the file
    is created as ``{"providers": [], "orchestrator": {...}}``. The
    new content is validated with both loaders against a temp file
    before it is published atomically (0600), keeping a ``.bak``
    copy of the previous file. On any failure the previous file is
    untouched. Returns the validated orchestrator dict
    ``{"architect": ..., "workers": [...]}``.
    """
    # Validate types FIRST: nothing on disk may change on bad input.
    if architect is not None and not isinstance(architect, str):
        raise ValueError("'architect' must be a provider name string or None")
    if not isinstance(workers, list) or not all(
        isinstance(w, str) for w in workers
    ):
        raise ValueError("'workers' must be a list of provider name strings")

    target = Path(path) if path is not None else gateway_config_file_path()
    raw = read_raw_config(target)  # ValueError on corrupt file: nothing written.
    if target.is_file():
        data = copy.deepcopy(raw)
    else:
        data = {"providers": []}
        # Preserve any other top-level keys a (hypothetical) partial
        # file might carry; a missing file has none, so this is a no-op
        # in the no-file case and keeps the merge rule in one place.
        for key, value in raw.items():
            if key != "providers":
                data[key] = copy.deepcopy(value)
    data["orchestrator"] = {"architect": architect, "workers": list(workers)}

    _publish_config(data, target)
    # Read the return value back from the published file, so the
    # validated content and the live content are the same bytes.
    return load_orchestrator_config(str(target))


def write_provider_entry(entry: dict, path: str | Path | None = None) -> dict:
    """Add or replace one provider entry in ``gateway.json``.

    ``entry`` must be a dict with a non-empty string ``"name"``.
    ``"kind"`` (when present) is validated by the loaders -- an
    unknown kind, or a new name without a kind, fails validation and
    leaves the file untouched. ``"base_url"`` / ``"model"`` /
    ``"api_key_env"`` must be strings when present; ``"egress"``
    must be ``"local-only"`` or ``"cloud-backed"`` when present.

    An entry carrying an actual key value -- a field named
    ``"api_key"``, ``"key"``, ``"secret"`` or ``"token"`` -- is
    rejected with ValueError before anything is written (ADR-013:
    the entry may carry only ``api_key_env``, the NAME of the env
    var; the key itself lives in ``<state-dir>/secrets/``).

    The entry replaces the existing entry with the same ``"name"``
    or is appended; all other entries and top-level keys are
    preserved verbatim. Publishing uses the same validate-then-
    replace discipline as ``write_orchestrator_config`` (shared
    ``_publish_config``): both loaders must accept the new file,
    the previous file is kept as ``.bak``, the written file is
    0600. Returns the loader-validated provider dict for the
    written entry (``dataclasses.asdict`` of the loaded
    ``ProviderConfig``, so derived values such as ``egress`` are
    the loader's, not the raw entry's).
    """
    # Validate types FIRST: nothing on disk may change on bad input.
    if not isinstance(entry, dict):
        raise ValueError("provider entry must be a dict")
    name = entry.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("provider entry needs a non-empty string 'name'")
    for field in _KEY_VALUE_FIELDS:
        if field in entry:
            raise ValueError(
                f"provider entry must not carry a '{field}' value "
                "(keys live in <state-dir>/secrets/, never in "
                "gateway.json -- use 'api_key_env' to name the env var)"
            )
    for field in (
        "kind", "base_url", "model", "api_key_env",
        "cli_binary", "cli_prompt_via", "cli_output", "cli_output_field",
    ):
        if field in entry and not isinstance(entry[field], str):
            raise ValueError(f"provider entry {field!r} must be a string")
    for list_field in ("cli_argv_template", "cli_binary_dirs"):
        if list_field in entry:
            vals = entry[list_field]
            if not isinstance(vals, list) or not all(
                isinstance(item, str) and item.strip() for item in vals
            ):
                raise ValueError(
                    f"provider entry {list_field!r} must be a list of non-empty strings"
                )
    if "egress" in entry and entry["egress"] not in (
        "local-only",
        "cloud-backed",
    ):
        raise ValueError(
            "provider entry 'egress' must be 'local-only' or 'cloud-backed'"
        )

    target = Path(path) if path is not None else gateway_config_file_path()
    raw = read_raw_config(target)  # ValueError on corrupt file: nothing written.
    if target.is_file():
        data = copy.deepcopy(raw)
    else:
        data = {"providers": []}
        for key, value in raw.items():
            if key != "providers":
                data[key] = copy.deepcopy(value)
    providers = data.get("providers")
    if not isinstance(providers, list):
        raise ValueError("gateway config 'providers' must be a list")
    # Merge by name: replace the entry with the same name, else append.
    new_entry = copy.deepcopy(entry)
    for index, existing in enumerate(providers):
        if isinstance(existing, dict) and existing.get("name") == name:
            providers[index] = new_entry
            break
    else:
        providers.append(new_entry)

    _publish_config(data, target)
    # Loader-validated provider dict, read back from the live file.
    for config in load_gateway_configs(str(target)):
        if config.name == name:
            return asdict(config)
    raise ValueError(f"provider {name!r} was not written")


def remove_provider_entry(name: str, path: str | Path | None = None) -> list[dict]:
    """Remove one provider entry from ``gateway.json`` (ADR-017).

    ``name`` must be a non-empty string naming an existing entry;
    a missing name raises ValueError and nothing is written. All
    other entries and top-level keys are preserved verbatim.
    Publishing uses the same validate-then-replace discipline as the
    other writers (shared ``_publish_config``): both loaders must
    accept the new file, the previous file is kept as ``.bak``, the
    written file is 0600. Returns the loader-validated list of the
    REMAINING providers (``dataclasses.asdict`` of each loaded
    ``ProviderConfig``).
    """
    if not isinstance(name, str) or not name.strip():
        raise ValueError("provider entry needs a non-empty string 'name'")
    name = name.strip()
    target = Path(path) if path is not None else gateway_config_file_path()
    raw = read_raw_config(target)  # ValueError on corrupt file: nothing written.
    if not target.is_file():
        raise ValueError(f"provider {name!r} not found")
    data = copy.deepcopy(raw)
    providers = data.get("providers")
    if not isinstance(providers, list):
        raise ValueError("gateway config 'providers' must be a list")
    remaining = [p for p in providers
                 if not (isinstance(p, dict) and p.get("name") == name)]
    if len(remaining) == len(providers):
        raise ValueError(f"provider {name!r} not found")
    data["providers"] = remaining

    _publish_config(data, target)
    # Loader-validated provider dicts, read back from the live file.
    return [asdict(c) for c in load_gateway_configs(str(target))]
