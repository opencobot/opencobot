"""Packaging regression tests (audit PR5).

After ``pip install .``, ``import ui.web`` and the MCP server failed:
``pyproject.toml`` ``packages`` listed only core, policy, tools,
adapters, adapters.linux, adapters.windows, cli — no ui/evals/mcp —
and the hyphenated ``mcp-server/`` directory could not be imported
at all.

These tests build a real wheel into a temp dir and assert the wheel
contains the missing packages and the declared console scripts.
The build runs offline with no build isolation: it invokes setuptools
directly (``setup() ... bdist_wheel``) with the interpreter that has
setuptools+wheel, so no network is needed and nothing is written
into the repo tree (egg-info and build bases are redirected into the
temp dir). The full ``pip install`` check — build with pip's build
isolation, install into a clean venv, run ``opencobot --help``,
``import ui.web`` and an MCP ``initialize`` — lives in the CI
packaging job (see the ci.yml diff delivered with this PR), not here.
"""

import json
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def _builder_python():
    """Return a Python with setuptools+wheel able to build a wheel.

    Prefers the test interpreter; falls back to ``python3`` on PATH
    (the dev venv may not have the build toolchain installed).
    Returns None when no such interpreter exists.
    """
    candidates = [sys.executable, shutil.which("python3"),
                  shutil.which("python")]
    for cand in candidates:
        if not cand:
            continue
        probe = subprocess.run(
            [cand, "-c", "import setuptools, wheel"],
            capture_output=True, timeout=30)
        if probe.returncode == 0:
            return cand
    return None


def _build_wheel(tmp_path):
    """Build the wheel into a temp dir; return its path."""
    builder = _builder_python()
    if builder is None:
        pytest.skip("no Python with setuptools+wheel available to "
                    "build a wheel")
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    cmd = [builder, "-c", "from setuptools import setup; setup()",
           "-q", "egg_info", "--egg-base", str(tmp_path),
           "build", "--build-base", str(tmp_path / "build"),
           "bdist_wheel", "-d", str(dist_dir)]
    proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True,
                          text=True, timeout=300)
    assert proc.returncode == 0, (
        f"wheel build failed:\n{proc.stdout}\n{proc.stderr}")
    wheels = list(dist_dir.glob("*.whl"))
    assert len(wheels) == 1, f"expected one wheel, got {wheels}"
    return wheels[0]


def _wheel_names(tmp_path):
    with zipfile.ZipFile(_build_wheel(tmp_path)) as zf:
        return zf.namelist()


def test_wheel_contains_ui_evals_and_mcp_server(tmp_path):
    """The wheel must ship ui/, evals/ and the MCP server package."""
    names = _wheel_names(tmp_path)
    for required in ("ui/__init__.py", "ui/web.py",
                     "ui/gateway_config.py",
                     "evals/__init__.py", "evals/record_run.py",
                     "mcp_server/__init__.py", "mcp_server/server.py"):
        assert required in names, (
            f"{required} missing from wheel; wheel holds: "
            f"{sorted(n for n in names if not n.endswith('dist-info/'))}")


def test_wheel_declares_console_scripts(tmp_path):
    """The wheel must declare opencobot + opencobot-mcp entry points."""
    with zipfile.ZipFile(_build_wheel(tmp_path)) as zf:
        dist_info = [n for n in zf.namelist()
                     if n.endswith("entry_points.txt")]
        assert len(dist_info) == 1
        entry_points = zf.read(dist_info[0]).decode()
    assert "opencobot = cli.opencobot_cli:main" in entry_points
    assert "opencobot-mcp = mcp_server.server:main" in entry_points


def test_pyproject_packages_include_ui_evals_mcp_server():
    """pyproject `packages` must list ui, evals and mcp_server."""
    with open(REPO_ROOT / "pyproject.toml", "rb") as fh:
        pyproject = tomllib.load(fh)
    packages = pyproject["tool"]["setuptools"]["packages"]
    for pkg in ("ui", "evals", "mcp_server"):
        assert pkg in packages, f"{pkg} missing from pyproject packages"
    scripts = pyproject["project"]["scripts"]
    assert scripts["opencobot"] == "cli.opencobot_cli:main"
    assert scripts["opencobot-mcp"] == "mcp_server.server:main"


def test_mcp_server_importable_as_module():
    """The MCP server must be importable (hyphenated dir was not)."""
    import mcp_server.server  # noqa: PLC0415

    assert callable(mcp_server.server.main)


def test_ui_web_and_evals_importable():
    """ui.web and evals.record_run must be importable packages."""
    import evals.record_run  # noqa: PLC0415
    import ui.web  # noqa: PLC0415

    assert callable(ui.web.main)
    assert callable(evals.record_run.main)


def test_old_mcp_server_path_still_works(tmp_path):
    """Compatibility launcher: `mcp-server/server.py` still answers.

    The old invocation path must keep working after the rename to
    the importable `mcp_server` package. Sends `initialize` over
    stdio and expects the serverInfo name `opencobot`.
    """
    shim = REPO_ROOT / "mcp-server" / "server.py"
    assert shim.is_file(), "compat launcher mcp-server/server.py missing"
    state_dir = tmp_path / "state"
    proc = subprocess.Popen(
        [sys.executable, str(shim), "--state-dir", str(state_dir)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, cwd=tmp_path)
    try:
        out, _ = proc.communicate(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                        "params": {}}) + "\n",
            timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
    first = json.loads(out.strip().splitlines()[0])
    assert first["result"]["serverInfo"]["name"] == "opencobot"
