"""Terminal human-in-the-loop approval prompt for ASK decisions.

Writes to stderr and reads from the controlling terminal so stdio MCP
JSON-RPC traffic on stdout is never corrupted. Fails closed when no
interactive terminal is available.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from typing import Any

from permgate.policy import PolicyResult

PromptFn = Callable[[str, dict[str, Any], PolicyResult], bool]


def _read_tty_line() -> str | None:
    """Read a line from the controlling TTY without touching MCP stdin."""
    tty_path = "CONIN$" if os.name == "nt" else "/dev/tty"
    try:
        with open(tty_path, "r", encoding="utf-8", errors="replace") as tty:
            return tty.readline()
    except OSError:
        if sys.stdin is not None and sys.stdin.isatty():
            return sys.stdin.readline()
        return None


def terminal_prompt(tool: str, args: dict[str, Any], result: PolicyResult) -> bool:
    """Ask the user [y/N] on stderr. Defaults to deny on empty input or no TTY."""
    lines = [
        "",
        "[PermGate ASK]",
        f"  tool:   {tool}",
        f"  args:   {args}",
        f"  rule:   {result.rule}",
        f"  reason: {result.reason}",
        "  Allow this action? [y/N]: ",
    ]
    sys.stderr.write("\n".join(lines))
    sys.stderr.flush()

    answer = _read_tty_line()
    if answer is None:
        sys.stderr.write("  (no interactive terminal; denying)\n")
        sys.stderr.flush()
        return False

    return answer.strip().lower() in {"y", "yes"}


def auto_deny_prompt(tool: str, args: dict[str, Any], result: PolicyResult) -> bool:
    """Non-interactive prompt handler that always denies ASK decisions."""
    return False
