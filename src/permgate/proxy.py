"""MCP stdio server wrapping read_file, write_file, and run_cmd via PermGate."""

from __future__ import annotations

from pathlib import Path

from permgate.executors import GateRunner
from permgate.policy import PolicyEngine, load_policy

try:
    # mcp Python SDK 2.x renamed FastMCP -> MCPServer.
    from mcp.server.mcpserver import MCPServer as _MCPServer
except ImportError:  # pragma: no cover - mcp 1.x fallback
    from mcp.server.fastmcp import FastMCP as _MCPServer


def build_server(
    policy_path: str | Path = "permgate.yaml",
    workspace_root: str | Path | None = None,
    dry_run: bool | None = None,
) -> _MCPServer:
    """Create a configured MCP stdio server guarded by PermGate."""
    config = load_policy(policy_path)
    engine = PolicyEngine(config, workspace_root=workspace_root)
    runner = GateRunner(engine=engine, dry_run=dry_run)

    mcp = _MCPServer("permgate")

    @mcp.tool()
    def read_file(path: str) -> str:
        """Read a UTF-8 text file inside allowed workspace roots."""
        return runner.run("read_file", {"path": path}).output

    @mcp.tool()
    def write_file(path: str, content: str) -> str:
        """Write text to a file (subject to policy rules and optional HITL/dry-run)."""
        return runner.run("write_file", {"path": path, "content": content}).output

    @mcp.tool()
    def run_cmd(command: str) -> str:
        """Run an allowlisted command without invoking a shell."""
        return runner.run("run_cmd", {"command": command}).output

    return mcp


def serve(
    policy_path: str | Path = "permgate.yaml",
    workspace_root: str | Path | None = None,
    dry_run: bool | None = None,
) -> None:
    """Start the PermGate MCP proxy over stdio."""
    server = build_server(
        policy_path=policy_path,
        workspace_root=workspace_root,
        dry_run=dry_run,
    )
    server.run()
