"""Regression tests for the ADR-013 file-key opt-in (audit PR3).

ADR-013 is still Proposed and contradicts SECURITY.md invariant 6
(secrets live only in the OS keychain): the UI key-entry flow stores
a cloud API key in a 0600 file under ``<state-dir>/secrets/``. Until
the maintainer accepts ADR-013, that flow is behind an explicit
opt-in (``OPENCOBOT_ALLOW_UI_KEY_STORAGE=1``) that defaults to OFF.

With the opt-in OFF (the default) the UI key-entry path must refuse
to store a key, and the gateway must not read a key file even if one
is already on disk (fail closed). With the opt-in ON the existing
behaviour still works: the key is stored 0600, the gateway reads it,
and an env var still takes precedence over the file.

ADR-017 (web UI v4) RETIRED the UI key-entry flow entirely: the
add-model form has no key field and the backend refuses a pasted key
in every case, opt-in or not. The gateway side is unchanged — it
still reads a previously stored key file (opt-in ON) and still
ignores it (opt-in OFF) — so the gateway tests below still apply,
while the UI-entry tests now assert refusal / absence in both
opt-in states.
"""

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from core.key_store import store_key  # noqa: E402
from core.model_gateway import Gateway, ProviderConfig  # noqa: E402
from tests.test_webui import _gateway_tmp, fetch_auth, server  # noqa: E402,F401
from ui.web import WebUIBackend  # noqa: E402

MESSAGES = [{"role": "user", "content": "hello"}]
FILE_KEY = "<redacted>"
ENV_KEY = "<redacted>"
OPTIN_ENV = "OPENCOBOT_ALLOW_UI_KEY_STORAGE"


def _cloud_config():
    return ProviderConfig("cloud-x", "cloud", "https://api.example.invalid/v1",
                          "big-model",
                          api_key_env="OPENCOBOT_TEST_CLOUD_KEY")


def _entry():
    return {"name": "test-cloud", "kind": "openai-compatible",
            "base_url": "https://api.example.test/v1",
            "model": "test-model", "egress": "cloud-backed"}


def _optin_off(monkeypatch):
    monkeypatch.delenv(OPTIN_ENV, raising=False)


def _optin_on(monkeypatch):
    monkeypatch.setenv(OPTIN_ENV, "1")


# -- opt-in OFF: UI key entry refuses ----------------------------------------

def test_optin_off_backend_add_provider_refuses_key(monkeypatch, tmp_path):
    _optin_off(monkeypatch)
    gw_path = _gateway_tmp(monkeypatch, tmp_path)
    state_dir = tmp_path / "state"
    backend = WebUIBackend(state_dir)
    with pytest.raises(ValueError, match="not allowed"):
        backend.add_provider(_entry(), FILE_KEY)
    # Nothing stored, and the provider entry was not written either.
    assert not (state_dir / "secrets" / "test-cloud.key").exists()
    assert not gw_path.exists()


def test_optin_off_http_add_provider_returns_400_and_stores_nothing(
        server, tmp_path, monkeypatch):
    _optin_off(monkeypatch)
    _gateway_tmp(monkeypatch, tmp_path)
    status, body = fetch_auth(server, "/api/gateway/providers",
                              method="POST",
                              data={**_entry(), "api_key": FILE_KEY})
    assert status == 400
    assert FILE_KEY not in body
    assert not (server["state_dir"] / "secrets" / "test-cloud.key").exists()


def test_optin_off_provider_without_key_still_added(monkeypatch, tmp_path):
    # The env-var way keeps working while the opt-in is off: adding a
    # provider entry with no pasted key is not a secret-storage act.
    _optin_off(monkeypatch)
    gw_path = _gateway_tmp(monkeypatch, tmp_path)
    backend = WebUIBackend(tmp_path / "state")
    result = backend.add_provider({**_entry(),
                                   "api_key_env": "OPENCOBOT_TEST_CLOUD_KEY"})
    assert result["key_stored"] is False
    assert json.loads(gw_path.read_text(encoding="utf-8"))["providers"][0][
        "name"] == "test-cloud"


# -- opt-in OFF: gateway fails closed on a key file on disk -------------------

def test_optin_off_gateway_ignores_key_file_on_disk(monkeypatch, tmp_path):
    _optin_off(monkeypatch)
    # A key file left on disk (e.g. from an earlier opt-in period).
    store_key(tmp_path, "cloud-x", FILE_KEY)
    monkeypatch.delenv("OPENCOBOT_TEST_CLOUD_KEY", raising=False)
    seen = {}

    def transport(config, payload, headers):
        seen.update(headers)
        return {"text": "ok"}

    gw = Gateway(configs=[_cloud_config()], transport=transport,
                 state_dir=str(tmp_path))
    assert gw.chat("executor", MESSAGES, preapproved=True)["ok"] is True
    assert "Authorization" not in seen


# -- opt-in ON: the UI key entry is RETIRED (ADR-017) -----------------------
# The gateway still reads a previously stored key file (tests below),
# but the UI never stores a pasted key any more -- opt-in or not.

def test_optin_on_backend_add_provider_refuses_key(monkeypatch, tmp_path):
    _optin_on(monkeypatch)
    _gateway_tmp(monkeypatch, tmp_path)
    state_dir = tmp_path / "state"
    with pytest.raises(ValueError, match="not allowed"):
        WebUIBackend(state_dir).add_provider(_entry(), FILE_KEY)
    assert not (state_dir / "secrets" / "test-cloud.key").exists()


def test_optin_on_gateway_reads_stored_key(monkeypatch, tmp_path):
    _optin_on(monkeypatch)
    store_key(tmp_path, "cloud-x", FILE_KEY)
    monkeypatch.delenv("OPENCOBOT_TEST_CLOUD_KEY", raising=False)
    seen = {}

    def transport(config, payload, headers):
        seen.update(headers)
        return {"text": "ok"}

    gw = Gateway(configs=[_cloud_config()], transport=transport,
                 state_dir=str(tmp_path))
    assert gw.chat("executor", MESSAGES, preapproved=True)["ok"] is True
    assert seen.get("Authorization") == f"Bearer {FILE_KEY}"


def test_optin_on_env_key_still_takes_precedence_over_file_key(
        monkeypatch, tmp_path):
    _optin_on(monkeypatch)
    store_key(tmp_path, "cloud-x", FILE_KEY)
    monkeypatch.setenv("OPENCOBOT_TEST_CLOUD_KEY", ENV_KEY)
    seen = {}

    def transport(config, payload, headers):
        seen.update(headers)
        return {"text": "ok"}

    gw = Gateway(configs=[_cloud_config()], transport=transport,
                 state_dir=str(tmp_path))
    assert gw.chat("executor", MESSAGES, preapproved=True)["ok"] is True
    assert seen.get("Authorization") == f"Bearer {ENV_KEY}"


# -- the form has no key field at all any more (ADR-017) ---------------------

def test_optin_off_status_page_has_no_key_field(
        server, tmp_path, monkeypatch):
    _optin_off(monkeypatch)
    status, body = fetch_auth(server, "/")
    assert status == 200
    assert "name=\"api_key\"" not in body


def test_optin_on_status_page_has_no_key_field(
        server, tmp_path, monkeypatch):
    _optin_on(monkeypatch)
    status, body = fetch_auth(server, "/")
    assert status == 200
    assert "name=\"api_key\"" not in body
