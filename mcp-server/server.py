#!/usr/bin/env python3
"""Compatibility launcher for the old ``mcp-server/server.py`` path.

The server now lives in the importable ``mcp_server`` package; this
thin shim keeps the old invocation working. Prefer the console
script (``opencobot-mcp``) or ``python -m mcp_server.server``.

The script's own directory is on ``sys.path`` when run directly, not
the repo root, so the repo root is added explicitly before importing
the package. When installed via pip the package is already on
``sys.path`` and this file is not shipped.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcp_server.server import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
