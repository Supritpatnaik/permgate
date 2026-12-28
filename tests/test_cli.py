"""End-to-end smoke tests for the installed `permgate` CLI script."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest


def _find_permgate_exe() -> str | None:
    scripts_dir = Path(sys.executable).parent
    for name in ("permgate.exe", "permgate"):
        cand = scripts_dir / name
        if cand.exists():
            return str(cand)
    return shutil.which("permgate")


def test_cli_demo_and_eval_work() -> None:
    exe = _find_permgate_exe()
    if exe is None:
        pytest.skip("permgate console script not found")

    repo_root = Path(__file__).resolve().parents[1]
    for subcmd in ("demo", "eval"):
        proc = subprocess.run(
            [exe, subcmd],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert proc.returncode == 0, f"permgate {subcmd} failed:\n{proc.stderr}\n{proc.stdout}"
