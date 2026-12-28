"""Integration tests for the GateRunner pipeline (HITL, dry-run, redaction, audit)."""

from __future__ import annotations

from pathlib import Path

from permgate.audit import AuditLogger, read_events
from permgate.executors import GateRunner
from permgate.policy import PolicyEngine, load_policy


def _make_runner(tmp_path: Path, *, dry_run: bool = False, approve: bool = False) -> GateRunner:
    (tmp_path / "notes.txt").write_text(
        "hello\nAPI_KEY=sk-proj-1234567890abcdefghijklmnop\n",
        encoding="utf-8",
    )
    config = load_policy(Path(__file__).resolve().parents[1] / "permgate.yaml")
    engine = PolicyEngine(config, workspace_root=tmp_path)
    audit = AuditLogger(tmp_path / "audit.jsonl")
    return GateRunner(
        engine=engine,
        audit=audit,
        prompt_fn=lambda tool, args, res: approve,
        dry_run=dry_run,
    )


def test_read_redacts_secrets_and_logs(tmp_path: Path) -> None:
    runner = _make_runner(tmp_path)
    outcome = runner.run("read_file", {"path": "notes.txt"})
    assert outcome.decision == "allow"
    assert outcome.executed is True
    assert "sk-proj-" not in outcome.output
    assert outcome.redactions >= 1

    events = read_events(tmp_path / "audit.jsonl")
    assert len(events) == 1
    assert events[0].redactions >= 1


def test_write_dry_run_shows_diff_without_modifying_file(tmp_path: Path) -> None:
    runner = _make_runner(tmp_path, dry_run=True, approve=True)
    target = tmp_path / "notes.txt"
    before = target.read_text(encoding="utf-8")

    outcome = runner.run("write_file", {"path": "notes.txt", "content": "updated\n"})
    assert outcome.decision == "ask"
    assert outcome.user_action == "approved"
    assert outcome.executed is False
    assert "[DRY-RUN] Proposed diff:" in outcome.output
    assert "-hello" in outcome.output
    assert "+updated" in outcome.output
    assert target.read_text(encoding="utf-8") == before


def test_write_rejected_by_human(tmp_path: Path) -> None:
    runner = _make_runner(tmp_path, dry_run=False, approve=False)
    outcome = runner.run("write_file", {"path": "new.txt", "content": "blocked"})
    assert outcome.decision == "deny"
    assert outcome.user_action == "rejected"
    assert not (tmp_path / "new.txt").exists()


def test_cmd_dry_run_does_not_execute(tmp_path: Path) -> None:
    runner = _make_runner(tmp_path, dry_run=True, approve=True)
    outcome = runner.run("run_cmd", {"command": "echo hello"})
    assert outcome.decision == "allow"
    assert outcome.executed is False
    assert "[DRY-RUN]" in outcome.output


def test_cmd_allowlisted_executes_without_shell(tmp_path: Path) -> None:
    runner = _make_runner(tmp_path, dry_run=False, approve=True)
    outcome = runner.run("run_cmd", {"command": "python --version"})
    assert outcome.decision == "allow"
    assert outcome.executed is True
    assert "Python" in outcome.output or "python" in outcome.output.lower()


def test_deny_never_triggers_prompt(tmp_path: Path) -> None:
    called = False

    def spy_prompt(tool, args, res) -> bool:
        nonlocal called
        called = True
        return True

    config = load_policy(Path(__file__).resolve().parents[1] / "permgate.yaml")
    engine = PolicyEngine(config, workspace_root=tmp_path)
    runner = GateRunner(engine=engine, audit=AuditLogger(tmp_path / "audit.jsonl"), prompt_fn=spy_prompt)
    outcome = runner.run("read_file", {"path": ".env"})
    assert outcome.decision == "deny"
    assert called is False
