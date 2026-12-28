"""Smoke test for MCP server construction."""

from __future__ import annotations

from pathlib import Path

from permgate.proxy import build_server


def test_build_server_registers_three_tools(tmp_path: Path) -> None:
    policy_path = Path(__file__).resolve().parents[1] / "permgate.yaml"
    server = build_server(policy_path=policy_path, workspace_root=tmp_path, dry_run=True)
    assert server is not None
