"""OpenCobot MCP server: stdio JSON-RPC 2.0 interface to the tools."""

from .server import MCPServer, main

__all__ = ["MCPServer", "main"]
