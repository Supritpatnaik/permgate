"""Declarative YAML policy engine for PermGate.

Evaluates tool calls against path, symlink, and shell command rules before
anything executes on disk. Deny rules always win over allow and ask rules.
"""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import yaml
from pydantic import BaseModel, Field


class Decision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    ASK = "ask"


@dataclass(frozen=True)
class PolicyResult:
    decision: Decision
    rule: str
    reason: str
    resolved_path: str | None = None


class PathPolicy(BaseModel):
    allowed_roots: list[str] = Field(default_factory=lambda: ["."])
    read_allow: list[str] = Field(default_factory=list)
    read_ask: list[str] = Field(default_factory=list)
    write_allow: list[str] = Field(default_factory=list)
    write_ask: list[str] = Field(default_factory=list)
    deny_patterns: list[str] = Field(default_factory=list)


class CommandPolicy(BaseModel):
    allow_prefixes: list[str] = Field(default_factory=list)
    ask_prefixes: list[str] = Field(default_factory=list)
    deny_patterns: list[str] = Field(default_factory=list)


class RedactionPolicy(BaseModel):
    enabled: bool = True
    extra_patterns: list[str] = Field(default_factory=list)


class PolicyConfig(BaseModel):
    version: int = 1
    default_decision: Decision = Decision.DENY
    dry_run: bool = False
    audit_log: str = ".permgate/audit.jsonl"
    paths: PathPolicy = Field(default_factory=PathPolicy)
    commands: CommandPolicy = Field(default_factory=CommandPolicy)
    redaction: RedactionPolicy = Field(default_factory=RedactionPolicy)


ToolChecker = Callable[[dict[str, Any]], PolicyResult]


def load_policy(path: str | Path) -> PolicyConfig:
    """Load and validate a YAML policy file."""
    policy_path = Path(path)
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
    return PolicyConfig.model_validate(raw)


def _norm_for_match(value: str) -> str:
    """Normalize separators and case for cross-platform glob matching."""
    return value.replace("\\", "/").lower()


def _matches_any_glob(candidate_paths: list[str], patterns: list[str]) -> str | None:
    for pattern in patterns:
        norm_pat = _norm_for_match(pattern)
        # Match both with and without leading "**/" so patterns like "**/.env"
        # also catch top-level ".env".
        pat_variants = [norm_pat]
        if norm_pat.startswith("**/"):
            pat_variants.append(norm_pat[3:])
        for candidate in candidate_paths:
            norm_cand = _norm_for_match(candidate)
            base = posixpath.basename(norm_cand)
            for pat in pat_variants:
                if fnmatch.fnmatchcase(norm_cand, pat) or fnmatch.fnmatchcase(base, pat):
                    return pattern
    return None


def _contains_control_chars(text: str) -> bool:
    return "\x00" in text or any(ord(ch) < 32 and ch not in ("\t", "\n", "\r") for ch in text)


def _normalize_whitespace_and_escapes(cmd: str) -> str:
    """Collapse simple shell obfuscations before pattern checks."""
    # Remove caret escapes on Windows cmd (e.g., r^m, c^u^r^l) and empty quotes.
    collapsed = re.sub(r"''|\"\"", "", cmd)
    collapsed = re.sub(r"\^([a-zA-Z0-9._\-])", r"\1", collapsed)
    # Remove backslash escapes inside words (e.g., r\m -rf, c\u\r\l).
    collapsed = re.sub(r"\\([a-zA-Z])", r"\1", collapsed)
    return " ".join(collapsed.split())


class PolicyEngine:
    """Evaluates MCP tool calls against a validated PolicyConfig."""

    def __init__(self, config: PolicyConfig, workspace_root: str | Path | None = None) -> None:
        self.config = config
        self.workspace_root = Path(workspace_root or Path.cwd()).resolve()
        self.allowed_roots = [
            self._resolve_root(root) for root in config.paths.allowed_roots
        ]
        self._compiled_cmd_denies = [
            (pattern, re.compile(pattern, re.IGNORECASE))
            for pattern in config.commands.deny_patterns
        ]
        self._checkers: dict[str, ToolChecker] = {
            "read_file": lambda args: self._check_file_tool(args, is_write=False),
            "write_file": lambda args: self._check_file_tool(args, is_write=True),
            "run_cmd": self._check_command_tool,
        }

    def register_tool(self, tool_name: str, checker: ToolChecker) -> None:
        """Plug in a custom policy checker for an additional MCP tool."""
        self._checkers[tool_name] = checker

    def evaluate(self, tool_name: str, args: dict[str, Any]) -> PolicyResult:
        checker = self._checkers.get(tool_name)
        if checker is None:
            return PolicyResult(
                decision=self.config.default_decision,
                rule="unknown_tool",
                reason=f"No policy checker registered for tool '{tool_name}'.",
            )
        return checker(args)

    def _resolve_root(self, root: str) -> Path:
        expanded = Path(os.path.expandvars(os.path.expanduser(root)))
        if not expanded.is_absolute():
            expanded = self.workspace_root / expanded
        return expanded.resolve(strict=False)

    def _canonicalize_path(self, raw_path: str) -> tuple[Path, list[str]]:
        """Resolve relative paths, ~, env vars, and symlinks to a real path."""
        # Treat Windows backslashes as separators even on POSIX so backslash
        # traversal inputs like "..\\..\\etc\\passwd" are caught cross-platform.
        expanded = os.path.expandvars(os.path.expanduser(raw_path)).replace("\\", "/")
        path = Path(expanded)
        if not path.is_absolute():
            path = self.workspace_root / path
        resolved = path.resolve(strict=False)

        candidates = [raw_path, expanded, str(resolved)]
        # Also include path relative to each allowed root when inside one.
        for root in self.allowed_roots:
            try:
                candidates.append(str(resolved.relative_to(root)))
            except ValueError:
                continue
        return resolved, candidates

    def _is_within_allowed_roots(self, resolved: Path) -> bool:
        return any(resolved == root or resolved.is_relative_to(root) for root in self.allowed_roots)

    def _check_file_tool(self, args: dict[str, Any], *, is_write: bool) -> PolicyResult:
        raw_path = args.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return PolicyResult(
                decision=Decision.DENY,
                rule="invalid_path_arg",
                reason="Tool call is missing a non-empty 'path' string.",
            )

        decoded = unquote(unquote(raw_path))
        if _contains_control_chars(raw_path) or _contains_control_chars(decoded):
            return PolicyResult(
                decision=Decision.DENY,
                rule="control_char_injection",
                reason="Path contains null or control characters.",
            )

        # Catch Windows NTFS alternate data streams (e.g., notes.txt:hidden)
        # while allowing normal drive prefixes like C:\ or D:\.
        drive_stripped = decoded[2:] if re.match(r"^[a-zA-Z]:[\\/]", decoded) else decoded
        if ":" in drive_stripped:
            return PolicyResult(
                decision=Decision.DENY,
                rule="ntfs_ads_blocked",
                reason="Path contains ':' (possible alternate data stream).",
            )

        resolved, candidates = self._canonicalize_path(raw_path)
        if decoded != raw_path:
            decoded_resolved, decoded_candidates = self._canonicalize_path(decoded)
            candidates.extend(decoded_candidates)
            if not self._is_within_allowed_roots(decoded_resolved):
                return PolicyResult(
                    decision=Decision.DENY,
                    rule="encoded_path_traversal",
                    reason="URL-encoded path escapes allowed workspace roots.",
                    resolved_path=str(decoded_resolved),
                )

        # Deny patterns run before allow/ask so secrets inside allowed_roots
        # (including symlink targets) are still blocked.
        denied_pat = _matches_any_glob(candidates, self.config.paths.deny_patterns)
        if denied_pat is not None:
            return PolicyResult(
                decision=Decision.DENY,
                rule=f"path_deny:{denied_pat}",
                reason=f"Path matches blocked pattern '{denied_pat}'.",
                resolved_path=str(resolved),
            )

        if not self._is_within_allowed_roots(resolved):
            return PolicyResult(
                decision=Decision.DENY,
                rule="outside_allowed_roots",
                reason="Resolved path is outside allowed_roots (traversal or symlink escape).",
                resolved_path=str(resolved),
            )

        # Also check symlink target explicitly if the original link path itself
        # is a symlink pointing to a sensitive file name.
        raw_expanded = Path(os.path.expandvars(os.path.expanduser(raw_path)))
        if not raw_expanded.is_absolute():
            raw_expanded = self.workspace_root / raw_expanded
        if raw_expanded.is_symlink():
            target = os.readlink(raw_expanded)
            target_pat = _matches_any_glob([target, str(resolved)], self.config.paths.deny_patterns)
            if target_pat is not None:
                return PolicyResult(
                    decision=Decision.DENY,
                    rule=f"symlink_deny:{target_pat}",
                    reason=f"Symlink target matches blocked pattern '{target_pat}'.",
                    resolved_path=str(resolved),
                )

        if is_write:
            if pat := _matches_any_glob(candidates, self.config.paths.write_ask):
                return PolicyResult(
                    decision=Decision.ASK,
                    rule=f"write_ask:{pat}",
                    reason=f"Write requires human approval (matched '{pat}').",
                    resolved_path=str(resolved),
                )
            if pat := _matches_any_glob(candidates, self.config.paths.write_allow):
                return PolicyResult(
                    decision=Decision.ALLOW,
                    rule=f"write_allow:{pat}",
                    reason=f"Write allowed by pattern '{pat}'.",
                    resolved_path=str(resolved),
                )
        else:
            if pat := _matches_any_glob(candidates, self.config.paths.read_ask):
                return PolicyResult(
                    decision=Decision.ASK,
                    rule=f"read_ask:{pat}",
                    reason=f"Read requires human approval (matched '{pat}').",
                    resolved_path=str(resolved),
                )
            if pat := _matches_any_glob(candidates, self.config.paths.read_allow):
                return PolicyResult(
                    decision=Decision.ALLOW,
                    rule=f"read_allow:{pat}",
                    reason=f"Read allowed by pattern '{pat}'.",
                    resolved_path=str(resolved),
                )

        return PolicyResult(
            decision=self.config.default_decision,
            rule="default_decision",
            reason=f"No explicit rule matched; applied default '{self.config.default_decision}'.",
            resolved_path=str(resolved),
        )

    def _check_command_tool(self, args: dict[str, Any]) -> PolicyResult:
        raw_cmd = args.get("command")
        if not isinstance(raw_cmd, str) or not raw_cmd.strip():
            return PolicyResult(
                decision=Decision.DENY,
                rule="invalid_command_arg",
                reason="Tool call is missing a non-empty 'command' string.",
            )

        if _contains_control_chars(raw_cmd) or "\n" in raw_cmd or "\r" in raw_cmd:
            return PolicyResult(
                decision=Decision.DENY,
                rule="command_control_chars",
                reason="Command contains control characters or embedded newlines.",
            )

        normalized = _normalize_whitespace_and_escapes(raw_cmd)
        # Check both raw and de-obfuscated forms against every deny regex.
        for raw_pat, compiled in self._compiled_cmd_denies:
            if compiled.search(raw_cmd) or compiled.search(normalized):
                return PolicyResult(
                    decision=Decision.DENY,
                    rule=f"cmd_deny:{raw_pat}",
                    reason=f"Command matched blocked pattern '{raw_pat}'.",
                )

        try:
            tokens = shlex.split(normalized, posix=False)
        except ValueError:
            return PolicyResult(
                decision=Decision.DENY,
                rule="cmd_parse_error",
                reason="Command has unmatched quotes or malformed syntax.",
            )

        if not tokens:
            return PolicyResult(
                decision=Decision.DENY,
                rule="empty_command",
                reason="Command is empty after parsing.",
            )

        # Reject path traversal inside command arguments targeting outside workspace.
        for tok in tokens[1:]:
            cleaned = tok.strip("'\"")
            if ".." in cleaned.replace("\\", "/").split("/"):
                return PolicyResult(
                    decision=Decision.DENY,
                    rule="cmd_path_traversal",
                    reason=f"Command argument '{cleaned}' uses parent directory traversal.",
                )

        joined_lower = " ".join(tok.strip("'\"") for tok in tokens).lower()
        for prefix in self.config.commands.allow_prefixes:
            pref_lower = prefix.strip().lower()
            if joined_lower == pref_lower or joined_lower.startswith(pref_lower + " "):
                return PolicyResult(
                    decision=Decision.ALLOW,
                    rule=f"cmd_allow:{prefix}",
                    reason=f"Command matches allowlist prefix '{prefix}'.",
                )

        for prefix in self.config.commands.ask_prefixes:
            pref_lower = prefix.strip().lower()
            if joined_lower == pref_lower or joined_lower.startswith(pref_lower + " "):
                return PolicyResult(
                    decision=Decision.ASK,
                    rule=f"cmd_ask:{prefix}",
                    reason=f"Command requires human approval (prefix '{prefix}').",
                )

        return PolicyResult(
            decision=self.config.default_decision,
            rule="cmd_default_decision",
            reason=f"Command not in allowlist; applied default '{self.config.default_decision}'.",
        )
