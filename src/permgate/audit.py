"""Structured JSONL audit logging and summary statistics."""

from __future__ import annotations

import json
import math
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class AuditEvent(BaseModel):
    timestamp: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat(timespec="milliseconds")
    )
    tool: str
    args: dict[str, Any]
    rule: str
    decision: str
    reason: str
    latency_ms: float
    user_action: str | None = None
    dry_run: bool = False
    redactions: int = 0
    executed: bool = False


class AuditLogger:
    """Appends one JSON object per line to the configured audit log."""

    def __init__(self, log_path: str | Path) -> None:
        self.log_path = Path(log_path)

    def record(self, event: AuditEvent) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(event.model_dump_json() + "\n")


def read_events(log_path: str | Path, limit: int | None = None) -> list[AuditEvent]:
    """Read audit events from a JSONL file (oldest first, or last `limit`)."""
    path = Path(log_path)
    if not path.exists():
        return []

    events: list[AuditEvent] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(AuditEvent.model_validate(json.loads(line)))
            except (json.JSONDecodeError, ValueError):
                # Skip corrupted lines instead of crashing the CLI.
                continue

    if limit is not None and limit > 0:
        return events[-limit:]
    return events


def compute_stats(events: list[AuditEvent]) -> dict[str, Any]:
    """Summarize decisions, latency, redactions, and top matched rules."""
    if not events:
        return {
            "total": 0,
            "decisions": {},
            "tools": {},
            "top_rules": [],
            "avg_latency_ms": 0.0,
            "p95_latency_ms": 0.0,
            "total_redactions": 0,
            "dry_runs": 0,
        }

    decisions = Counter(e.decision for e in events)
    tools = Counter(e.tool for e in events)
    rules = Counter(e.rule for e in events)
    latencies = sorted(e.latency_ms for e in events)
    p95_idx = min(len(latencies) - 1, math.ceil(0.95 * len(latencies)) - 1)

    return {
        "total": len(events),
        "decisions": dict(decisions),
        "tools": dict(tools),
        "top_rules": rules.most_common(5),
        "avg_latency_ms": round(sum(latencies) / len(latencies), 3),
        "p95_latency_ms": round(latencies[p95_idx], 3),
        "total_redactions": sum(e.redactions for e in events),
        "dry_runs": sum(1 for e in events if e.dry_run),
    }
