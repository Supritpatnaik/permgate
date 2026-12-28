"""Unit tests for JSONL audit logging and stats aggregation."""

from __future__ import annotations

from pathlib import Path

from permgate.audit import AuditEvent, AuditLogger, compute_stats, read_events


def test_roundtrip_audit_log_and_stats(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_file)

    logger.record(
        AuditEvent(
            tool="read_file",
            args={"path": "README.md"},
            rule="read_allow:**",
            decision="allow",
            reason="ok",
            latency_ms=0.4,
            executed=True,
        )
    )
    logger.record(
        AuditEvent(
            tool="read_file",
            args={"path": ".env"},
            rule="path_deny:.env",
            decision="deny",
            reason="blocked",
            latency_ms=0.2,
            redactions=1,
        )
    )

    events = read_events(log_file)
    assert len(events) == 2

    stats = compute_stats(events)
    assert stats["total"] == 2
    assert stats["decisions"] == {"allow": 1, "deny": 1}
    assert stats["total_redactions"] == 1
    assert stats["avg_latency_ms"] == 0.3


def test_skips_corrupted_lines(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.jsonl"
    log_file.write_text("{not-json\n", encoding="utf-8")
    assert read_events(log_file) == []
    assert compute_stats([])["total"] == 0
