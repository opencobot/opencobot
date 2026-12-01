"""Tests for ui.gateway_config: the gateway.json orchestrator writer.

The writer only touches the ``"orchestrator"`` section and carries the
``"providers"`` list over verbatim (never adding or editing provider
entries, so no API key material is ever written). Every failure path
must leave the previous file untouched and create no ``.bak``.
"""

import json
import os
import stat
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(REPO_ROOT))

from core.model_gateway import (  # noqa: E402
    DEFAULT_GATEWAY_CONFIG_PATH,
    GATEWAY_CONFIG_ENV,
    load_gateway_configs,
)
from core.orchestrator import load_orchestrator_config  # noqa: E402
from ui.gateway_config import (  # noqa: E402
    gateway_config_file_path,
    read_raw_config,
    write_orchestrator_config,
    write_provider_entry,
)


@pytest.fixture()
def cfg_path(tmp_path):
    return tmp_path / "gateway.json"


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _dir_listing(path):
    return sorted(p.name for p in path.parent.iterdir())


# ---------------------------------------------------------------------------
# gateway_config_file_path / read_raw_config
# ---------------------------------------------------------------------------


def test_file_path_uses_env_var(monkeypatch, tmp_path):
    monkeypatch.setenv(GATEWAY_CONFIG_ENV, str(tmp_path / "custom.json"))
    assert gateway_config_file_path() == tmp_path / "custom.json"


def test_file_path_defaults_when_env_unset(monkeypatch):
    monkeypatch.delenv(GATEWAY_CONFIG_ENV, raising=False)
    assert gateway_config_file_path() == DEFAULT_GATEWAY_CONFIG_PATH


def test_read_raw_config_missing_file_returns_empty(cfg_path):
    assert read_raw_config(cfg_path) == {}


def test_read_raw_config_corrupt_raises(cfg_path):
    _write(cfg_path, "{not json")
    with pytest.raises(ValueError):
        read_raw_config(cfg_path)


def test_read_raw_config_non_dict_raises(cfg_path):
    _write(cfg_path, "[1, 2, 3]")
    with pytest.raises(ValueError):
        read_raw_config(cfg_path)


def test_read_raw_config_tolerates_bom(cfg_path):
    _write(cfg_path, '{"providers": []}')
    raw = cfg_path.read_bytes()
    cfg_path.write_bytes(b"\xef\xbb\xbf" + raw)
    assert read_raw_config(cfg_path) == {"providers": []}


# ---------------------------------------------------------------------------
# write_orchestrator_config: happy paths
# ---------------------------------------------------------------------------


def test_write_no_file_creates_providers_empty_and_loaders_accept(cfg_path):
    result = write_orchestrator_config(
        "ollama-local", ["ollama-local", "my-local"], path=cfg_path)
    assert result == {
        "architect": "ollama-local",
        "workers": ["ollama-local", "my-local"],
    }
    parsed = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert parsed == {
        "providers": [],
        "orchestrator": {
            "architect": "ollama-local",
            "workers": ["ollama-local", "my-local"],
        },
    }
    # Both loaders accept the written file (empty providers == defaults).
    assert load_gateway_configs(str(cfg_path))
    assert load_orchestrator_config(str(cfg_path)) == result
    # No .bak when there was no previous file, and no temp leftovers.
    assert not (cfg_path.parent / "gateway.json.bak").exists()
    assert _dir_listing(cfg_path) == ["gateway.json"]


def test_write_creates_missing_parent_dirs(tmp_path):
    nested = tmp_path / "a" / "b" / "gateway.json"
    write_orchestrator_config("ollama-local", [], path=nested)
    assert json.loads(nested.read_text(encoding="utf-8"))["providers"] == []


def test_write_preserves_providers_verbatim_including_api_key_env(cfg_path):
    providers = [
        {"name": "ollama-local", "model": "qwen2.5:0.5b"},
        {
            "name": "my-cloud",
            "kind": "openai-compatible",
            "base_url": "https://api.example.invalid/v1",
            "model": "gpt-x",
            "api_key_env": "MY_API_KEY",
            "egress": "cloud-backed",
        },
    ]
    original = {
        "providers": providers,
        "orchestrator": {"architect": "old-arch", "workers": ["old"]},
        "custom-note": {"keep": True},
    }
    _write(cfg_path, json.dumps(original, indent=2))
    result = write_orchestrator_config("my-cloud", ["ollama-local"], path=cfg_path)
    assert result == {"architect": "my-cloud", "workers": ["ollama-local"]}
    parsed = json.loads(cfg_path.read_text(encoding="utf-8"))
    # Providers survive byte-for-byte in the parsed output, including
    # the untouched api_key_env entry; no provider entry was added.
    assert parsed["providers"] == providers
    assert parsed["providers"][1]["api_key_env"] == "MY_API_KEY"
    assert "MY_API_KEY" in cfg_path.read_text(encoding="utf-8")
    assert parsed["custom-note"] == {"keep": True}
    assert parsed["orchestrator"] == result
    assert load_gateway_configs(str(cfg_path))
    assert load_orchestrator_config(str(cfg_path)) == result


def test_write_architect_none_clears_choice(cfg_path):
    write_orchestrator_config("ollama-local", ["ollama-local"], path=cfg_path)
    result = write_orchestrator_config(None, [], path=cfg_path)
    assert result == {"architect": None, "workers": []}
    assert load_orchestrator_config(str(cfg_path)) == result


def test_write_success_keeps_bak_with_previous_content(cfg_path):
    write_orchestrator_config("first-arch", ["a"], path=cfg_path)
    first_bytes = cfg_path.read_bytes()
    write_orchestrator_config("second-arch", ["b"], path=cfg_path)
    bak = cfg_path.parent / "gateway.json.bak"
    assert bak.exists()
    assert bak.read_bytes() == first_bytes
    assert json.loads(bak.read_text(encoding="utf-8"))["orchestrator"] == {
        "architect": "first-arch",
        "workers": ["a"],
    }
    assert load_orchestrator_config(str(cfg_path)) == {
        "architect": "second-arch",
        "workers": ["b"],
    }


def test_written_file_is_0600(cfg_path):
    write_orchestrator_config("ollama-local", [], path=cfg_path)
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600


def test_write_uses_env_path_when_no_path_given(monkeypatch, tmp_path):
    target = tmp_path / "env-gateway.json"
    monkeypatch.setenv(GATEWAY_CONFIG_ENV, str(target))
    write_orchestrator_config("ollama-local", [])
    assert target.is_file()
    assert load_orchestrator_config(str(target)) == {
        "architect": "ollama-local",
        "workers": [],
    }


# ---------------------------------------------------------------------------
# write_orchestrator_config: failure paths leave the file untouched
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("architect,workers", [
    (123, []),
    (["not-a-string"], []),
    ("ollama-local", "not-a-list"),
    ("ollama-local", ["ok", 7]),
    ("ollama-local", ("tuple",)),
])
def test_bad_types_raise_before_any_write(cfg_path, architect, workers):
    _write(cfg_path, json.dumps(
        {"providers": [], "orchestrator": {"architect": "keep", "workers": []}}))
    before = cfg_path.read_bytes()
    with pytest.raises(ValueError):
        write_orchestrator_config(architect, workers, path=cfg_path)
    assert cfg_path.read_bytes() == before
    assert not (cfg_path.parent / "gateway.json.bak").exists()
    assert _dir_listing(cfg_path) == ["gateway.json"]


def test_corrupt_existing_file_raises_and_leaves_file_untouched(cfg_path):
    _write(cfg_path, "{broken json")
    before = cfg_path.read_bytes()
    with pytest.raises(ValueError):
        write_orchestrator_config("ollama-local", [], path=cfg_path)
    assert cfg_path.read_bytes() == before
    assert not (cfg_path.parent / "gateway.json.bak").exists()


def test_validation_failure_leaves_original_untouched(cfg_path):
    # An unknown provider without a "kind" is rejected by
    # load_gateway_configs, so validation of the temp file must fail
    # before anything is published.
    _write(cfg_path, json.dumps({
        "providers": [{"name": "typo-provider"}],
        "orchestrator": {"architect": "keep", "workers": []},
    }))
    before = cfg_path.read_bytes()
    with pytest.raises(ValueError):
        write_orchestrator_config("ollama-local", [], path=cfg_path)
    assert cfg_path.read_bytes() == before
    assert not (cfg_path.parent / "gateway.json.bak").exists()
    assert _dir_listing(cfg_path) == ["gateway.json"]


def test_validation_failure_bad_workers_in_existing_file(cfg_path):
    # A malformed existing "orchestrator" section is overwritten by
    # the new one, so this must succeed -- the writer repairs it.
    _write(cfg_path, json.dumps({
        "providers": [],
        "orchestrator": {"architect": 42, "workers": "nope"},
    }))
    result = write_orchestrator_config("ollama-local", [], path=cfg_path)
    assert result == {"architect": "ollama-local", "workers": []}
    assert load_orchestrator_config(str(cfg_path)) == result


# ---------------------------------------------------------------------------
# write_provider_entry: add / replace
# ---------------------------------------------------------------------------

CLOUD_ENTRY = {
    "name": "my-cloud",
    "kind": "openai-compatible",
    "base_url": "https://api.example.invalid/v1",
    "model": "gpt-x",
    "api_key_env": "MY_CLOUD_API_KEY",
    "egress": "cloud-backed",
}


def test_add_provider_entry_to_empty_file(cfg_path):
    result = write_provider_entry(dict(CLOUD_ENTRY), path=cfg_path)
    # Loader-validated dict: the loader's derived/applied values.
    assert result["name"] == "my-cloud"
    assert result["kind"] == "openai-compatible"
    assert result["base_url"] == "https://api.example.invalid/v1"
    assert result["model"] == "gpt-x"
    assert result["api_key_env"] == "MY_CLOUD_API_KEY"
    assert result["egress"] == "cloud-backed"
    # Both loaders accept the written file.
    configs = load_gateway_configs(str(cfg_path))
    assert any(c.name == "my-cloud" for c in configs)
    assert load_orchestrator_config(str(cfg_path)) == {
        "architect": None, "workers": []}
    parsed = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert parsed["providers"] == [CLOUD_ENTRY]
    assert _dir_listing(cfg_path) == ["gateway.json"]  # no .bak, no temp


def test_add_provider_entry_preserves_other_entries_and_top_level(cfg_path):
    _write(cfg_path, json.dumps({
        "providers": [{"name": "ollama-local", "model": "qwen2.5:0.5b"}],
        "orchestrator": {"architect": "ollama-local", "workers": []},
        "custom-note": {"keep": True},
    }))
    write_provider_entry(dict(CLOUD_ENTRY), path=cfg_path)
    parsed = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert parsed["providers"][0] == {
        "name": "ollama-local", "model": "qwen2.5:0.5b"}
    assert parsed["providers"][1] == CLOUD_ENTRY
    assert parsed["orchestrator"] == {
        "architect": "ollama-local", "workers": []}
    assert parsed["custom-note"] == {"keep": True}
    assert load_gateway_configs(str(cfg_path))
    assert load_orchestrator_config(str(cfg_path))["architect"] == "ollama-local"


def test_replace_provider_entry_by_name(cfg_path):
    write_provider_entry(dict(CLOUD_ENTRY), path=cfg_path)
    updated = dict(CLOUD_ENTRY, model="gpt-y", base_url="https://api2.example.invalid/v1")
    result = write_provider_entry(updated, path=cfg_path)
    assert result["model"] == "gpt-y"
    assert result["base_url"] == "https://api2.example.invalid/v1"
    parsed = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert len(parsed["providers"]) == 1  # replaced, not appended
    assert parsed["providers"][0] == updated


def test_replace_provider_entry_is_an_override_when_name_is_a_default(cfg_path):
    # A known default name without a "kind" is a loader override.
    result = write_provider_entry(
        {"name": "ollama-local", "model": "qwen2.5:0.5b"}, path=cfg_path)
    assert result["name"] == "ollama-local"
    assert result["model"] == "qwen2.5:0.5b"
    assert result["kind"] == "ollama"
    parsed = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert parsed["providers"] == [{"name": "ollama-local", "model": "qwen2.5:0.5b"}]


def test_provider_entry_success_keeps_bak_with_previous_content(cfg_path):
    write_provider_entry(dict(CLOUD_ENTRY), path=cfg_path)
    first_bytes = cfg_path.read_bytes()
    write_provider_entry(
        dict(CLOUD_ENTRY, model="gpt-y"), path=cfg_path)
    bak = cfg_path.parent / "gateway.json.bak"
    assert bak.exists()
    assert bak.read_bytes() == first_bytes
    assert json.loads(bak.read_text(encoding="utf-8"))["providers"][0]["model"] == "gpt-x"


def test_provider_entry_written_file_is_0600(cfg_path):
    write_provider_entry(dict(CLOUD_ENTRY), path=cfg_path)
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600


# ---------------------------------------------------------------------------
# write_provider_entry: rejection paths leave the file untouched
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("field", ["api_key", "key", "secret", "token"])
def test_entry_carrying_a_key_value_is_rejected(cfg_path, field):
    _write(cfg_path, json.dumps(
        {"providers": [], "orchestrator": {"architect": None, "workers": []}}))
    before = cfg_path.read_bytes()
    bad = dict(CLOUD_ENTRY)
    bad[field] = "sk-live-TEST-KEY-DO-NOT-LEAK-12345"
    with pytest.raises(ValueError):
        write_provider_entry(bad, path=cfg_path)
    # File untouched, no .bak, and the key string is nowhere on disk.
    assert cfg_path.read_bytes() == before
    assert not (cfg_path.parent / "gateway.json.bak").exists()
    assert "sk-live-TEST-KEY-DO-NOT-LEAK-12345" not in cfg_path.read_text(
        encoding="utf-8")
    assert _dir_listing(cfg_path) == ["gateway.json"]


def test_written_file_raw_text_contains_no_key_string(cfg_path):
    # A valid entry carries only the env var NAME; no key value is
    # ever written, so no test key string can appear in the raw file.
    write_provider_entry(dict(CLOUD_ENTRY), path=cfg_path)
    raw = cfg_path.read_text(encoding="utf-8")
    assert "MY_CLOUD_API_KEY" in raw  # the name is fine to store
    assert "sk-" not in raw


@pytest.mark.parametrize("entry", [
    {},
    {"name": ""},
    {"name": "   "},
    {"name": 42},
    {"name": "my-cloud", "base_url": 123},
    {"name": "my-cloud", "model": ["gpt-x"]},
    {"name": "my-cloud", "api_key_env": None},
    {"name": "my-cloud", "egress": "somewhere-else"},
    {"name": "my-cloud", "egress": 7},
    "not-a-dict",
    None,
])
def test_bad_provider_entries_raise_before_any_write(cfg_path, entry):
    _write(cfg_path, json.dumps(
        {"providers": [], "orchestrator": {"architect": "keep", "workers": []}}))
    before = cfg_path.read_bytes()
    with pytest.raises(ValueError):
        write_provider_entry(entry, path=cfg_path)
    assert cfg_path.read_bytes() == before
    assert not (cfg_path.parent / "gateway.json.bak").exists()


def test_unknown_kind_rejected_by_loaders_and_file_untouched(cfg_path):
    _write(cfg_path, json.dumps({"providers": []}))
    before = cfg_path.read_bytes()
    with pytest.raises(ValueError):
        write_provider_entry(
            {"name": "weird", "kind": "not-a-kind",
             "base_url": "https://x.invalid", "model": "m"},
            path=cfg_path)
    assert cfg_path.read_bytes() == before
    assert not (cfg_path.parent / "gateway.json.bak").exists()


def test_new_name_without_kind_rejected_by_loaders(cfg_path):
    _write(cfg_path, json.dumps({"providers": []}))
    before = cfg_path.read_bytes()
    with pytest.raises(ValueError):
        write_provider_entry({"name": "typo-provider"}, path=cfg_path)
    assert cfg_path.read_bytes() == before
    assert not (cfg_path.parent / "gateway.json.bak").exists()


def test_cli_provider_entry_validates_list_fields_and_dirs(cfg_path, tmp_path):
    _write(cfg_path, json.dumps({"providers": []}))
    before = cfg_path.read_bytes()
    for bad in (
        {"name": "c", "kind": "cli", "cli_binary": "opencode",
         "cli_binary_dirs": "/not/a/list"},
        {"name": "c", "kind": "cli", "cli_binary": "opencode",
         "cli_argv_template": ["run", 123]},
        {"name": "c", "kind": "cli", "cli_binary": "opencode",
         "cli_binary_dirs": [str(tmp_path / "missing-dir")]},
    ):
        with pytest.raises(ValueError):
            write_provider_entry(bad, path=cfg_path)
        assert cfg_path.read_bytes() == before
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    result = write_provider_entry(
        {"name": "c-ok", "kind": "cli", "cli_binary": "opencode",
         "cli_argv_template": ["run", "{prompt}"],
         "cli_binary_dirs": [str(bin_dir)], "egress": "local-only"},
        path=cfg_path)
    assert result["kind"] == "cli"
    assert result["cli_binary"] == "opencode"
    assert result["cli_binary_dirs"] == [str(bin_dir)]

