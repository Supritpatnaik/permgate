"""Tool execution pipeline with dry-run previews, redaction, and audit logs."""

from __future__ import annotations

import difflib
import shlex
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from permgate.audit import AuditEvent, AuditLogger
from permgate.hitl import PromptFn, terminal_prompt
from permgate.policy import Decision, PolicyEngine
from permgate.redactor import SecretRedactor

MAX_READ_BYTES = 1_000_000
CMD_TIMEOUT_SECONDS = 15


@dataclass(frozen=True)
class GateOutcome:
    tool: str
    decision: str
    rule: str
    reason: str
    output: str
    latency_ms: float
    executed: bool
    dry_run: bool
    redactions: int
    user_action: str | None = None


def _unified_diff(path: Path, new_content: str) -> str:
    old_lines: list[str] = []
    if path.exists():
        old_lines = path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    new_lines = new_content.splitlines(keepends=True)
    diff = list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"a/{path.name}",
            tofile=f"b/{path.name}",
        )
    )
    if not diff:
        return f"[DRY-RUN] No changes to {path.name}."
    return "[DRY-RUN] Proposed diff:\n" + "".join(diff)


class GateRunner:
    """Runs tool calls through policy check, HITL prompt, execution, redaction, and audit."""

    def __init__(
        self,
        engine: PolicyEngine,
        redactor: SecretRedactor | None = None,
        audit: AuditLogger | None = None,
        prompt_fn: PromptFn | None = None,
        dry_run: bool | None = None,
    ) -> None:
        self.engine = engine
        self.redactor = redactor or SecretRedactor(
            enabled=engine.config.redaction.enabled,
            extra_patterns=engine.config.redaction.extra_patterns,
        )
        log_path = Path(engine.config.audit_log)
        if not log_path.is_absolute():
            log_path = engine.workspace_root / log_path
        self.audit = audit or AuditLogger(log_path)
        self.prompt_fn = prompt_fn or terminal_prompt
        self.dry_run = engine.config.dry_run if dry_run is None else dry_run

    def run(self, tool: str, args: dict[str, Any]) -> GateOutcome:
        start = time.perf_counter()
        result = self.engine.evaluate(tool, args)
        decision = result.decision
        user_action: str | None = None

        if decision == Decision.DENY:
            return self._finish(
                start=start,
                tool=tool,
                args=args,
                decision=Decision.DENY.value,
                rule=result.rule,
                reason=result.reason,
                output=f"[DENY] {result.reason} (rule: {result.rule})",
                executed=False,
                redactions=0,
                user_action=None,
            )

        if decision == Decision.ASK:
            approved = self.prompt_fn(tool, args, result)
            user_action = "approved" if approved else "rejected"
            if not approved:
                return self._finish(
                    start=start,
                    tool=tool,
                    args=args,
                    decision="deny",
                    rule=result.rule,
                    reason=f"User rejected ASK prompt ({result.reason})",
                    output=f"[DENY] Human rejected '{tool}' (rule: {result.rule})",
                    executed=False,
                    redactions=0,
                    user_action=user_action,
                )

        raw_output, executed = self._execute(tool, args, result.resolved_path)
        redacted = self.redactor.redact_text(raw_output)
        return self._finish(
            start=start,
            tool=tool,
            args=args,
            decision=decision.value,
            rule=result.rule,
            reason=result.reason,
            output=redacted.text,
            executed=executed,
            redactions=redacted.count,
            user_action=user_action,
        )

    def _execute(
        self,
        tool: str,
        args: dict[str, Any],
        resolved_path: str | None,
    ) -> tuple[str, bool]:
        if tool == "read_file":
            if resolved_path is None:
                return "[ERROR] Missing resolved path.", False
            path = Path(resolved_path)
            if not path.exists() or not path.is_file():
                return f"[ERROR] File not found: {args.get('path')}", False
            size = path.stat().st_size
            if size > MAX_READ_BYTES:
                return f"[ERROR] File exceeds {MAX_READ_BYTES} byte limit ({size} bytes).", False
            return path.read_text(encoding="utf-8", errors="replace"), True

        if tool == "write_file":
            if resolved_path is None:
                return "[ERROR] Missing resolved path.", False
            path = Path(resolved_path)
            content = str(args.get("content", ""))
            if self.dry_run:
                return _unified_diff(path, content), False
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            return f"[OK] Wrote {len(content)} chars to {args.get('path')}.", True

        if tool == "run_cmd":
            cmd = str(args.get("command", ""))
            if self.dry_run:
                return f"[DRY-RUN] Would run (cwd={self.engine.workspace_root}): {cmd}", False
            try:
                argv = shlex.split(cmd, posix=False)
                argv = [tok.strip("'\"") for tok in argv]
                proc = subprocess.run(
                    argv,
                    cwd=self.engine.workspace_root,
                    capture_output=True,
                    text=True,
                    timeout=CMD_TIMEOUT_SECONDS,
                    shell=False,
                    check=False,
                )
            except FileNotFoundError:
                return f"[ERROR] Executable not found for command: {cmd}", False
            except subprocess.TimeoutExpired:
                return f"[ERROR] Command timed out after {CMD_TIMEOUT_SECONDS}s.", False
            except ValueError as exc:
                return f"[ERROR] Failed to parse command: {exc}", False

            combined = proc.stdout
            if proc.stderr:
                combined = f"{combined}\n[stderr]\n{proc.stderr}" if combined else f"[stderr]\n{proc.stderr}"
            return f"[exit {proc.returncode}]\n{combined}".rstrip(), True

        return f"[ERROR] Unsupported tool '{tool}'.", False

    def _finish(
        self,
        *,
        start: float,
        tool: str,
        args: dict[str, Any],
        decision: str,
        rule: str,
        reason: str,
        output: str,
        executed: bool,
        redactions: int,
        user_action: str | None,
    ) -> GateOutcome:
        latency_ms = round((time.perf_counter() - start) * 1000, 3)
        safe_args = self.redactor.redact_value(args)
        self.audit.record(
            AuditEvent(
                tool=tool,
                args=safe_args,
                rule=rule,
                decision=decision,
                reason=reason,
                latency_ms=latency_ms,
                user_action=user_action,
                dry_run=self.dry_run,
                redactions=redactions,
                executed=executed,
            )
        )
        return GateOutcome(
            tool=tool,
            decision=decision,
            rule=rule,
            reason=reason,
            output=output,
            latency_ms=latency_ms,
            executed=executed,
            dry_run=self.dry_run,
            redactions=redactions,
            user_action=user_action,
        )
