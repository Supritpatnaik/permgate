"""Command-line interface for PermGate."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from permgate.audit import compute_stats, read_events

console = Console()


def _ensure_repo_root_on_path(folder: str) -> None:
    """Allow installed console script `permgate demo|eval` to find repo-root modules."""
    for candidate in (Path.cwd(), Path(__file__).resolve().parents[2]):
        if (candidate / folder).is_dir():
            cand_str = str(candidate)
            if cand_str not in sys.path:
                sys.path.insert(0, cand_str)
            return
    console.print(f"[red]Could not locate '{folder}/' directory. Run from the PermGate repo root.[/red]")
    raise SystemExit(1)


def _cmd_stats(log_path: Path) -> int:
    events = read_events(log_path)
    stats = compute_stats(events)
    if stats["total"] == 0:
        console.print(f"No audit events found at {log_path}.")
        return 0

    table = Table(title=f"PermGate stats ({log_path})")
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    table.add_row("Total calls", str(stats["total"]))
    for decision, count in sorted(stats["decisions"].items()):
        table.add_row(f"Decision: {decision}", str(count))
    table.add_row("Dry runs", str(stats["dry_runs"]))
    table.add_row("Secrets redacted", str(stats["total_redactions"]))
    table.add_row("Avg latency (ms)", str(stats["avg_latency_ms"]))
    table.add_row("P95 latency (ms)", str(stats["p95_latency_ms"]))
    console.print(table)

    if stats["top_rules"]:
        rules_table = Table(title="Top matched rules")
        rules_table.add_column("Rule")
        rules_table.add_column("Hits", justify="right")
        for rule, hits in stats["top_rules"]:
            rules_table.add_row(rule, str(hits))
        console.print(rules_table)
    return 0


def _cmd_logs(log_path: Path, limit: int, decision_filter: str | None) -> int:
    events = read_events(log_path)
    if decision_filter:
        events = [e for e in events if e.decision == decision_filter]
    events = events[-limit:] if limit > 0 else events
    if not events:
        console.print(f"No matching audit events in {log_path}.")
        return 0

    table = Table(title=f"Recent PermGate events ({len(events)})")
    table.add_column("Time")
    table.add_column("Decision")
    table.add_column("Tool")
    table.add_column("Rule")
    table.add_column("Latency", justify="right")
    table.add_column("Args")
    for e in events:
        ts = e.timestamp.replace("T", " ").split("+")[0].split("Z")[0]
        table.add_row(
            ts,
            e.decision.upper(),
            e.tool,
            e.rule,
            f"{e.latency_ms:.2f}ms",
            str(e.args),
        )
    console.print(table)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="permgate",
        description="Local MCP permission firewall for read_file, write_file, and run_cmd.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    serve_p = sub.add_parser("serve", help="Run the MCP stdio proxy.")
    serve_p.add_argument("--policy", default="permgate.yaml", help="Path to YAML policy file.")
    serve_p.add_argument("--workspace", default=None, help="Workspace root directory.")
    serve_p.add_argument(
        "--dry-run",
        action="store_true",
        default=None,
        help="Preview writes and commands without executing them.",
    )

    stats_p = sub.add_parser("stats", help="Show summary stats from the JSONL audit log.")
    stats_p.add_argument("--log", default=".permgate/audit.jsonl", help="Audit log path.")

    logs_p = sub.add_parser("logs", help="Show recent audit log entries.")
    logs_p.add_argument("--log", default=".permgate/audit.jsonl", help="Audit log path.")
    logs_p.add_argument("--limit", type=int, default=20, help="Number of recent events.")
    logs_p.add_argument(
        "--decision",
        choices=["allow", "deny", "ask"],
        default=None,
        help="Filter by decision.",
    )

    eval_p = sub.add_parser("eval", help="Run the adversarial bypass eval suite.")
    eval_p.add_argument("--json", action="store_true", help="Output scorecard as JSON.")

    sub.add_parser("demo", help="Run the 30-second simulated rogue-agent demo.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        from permgate.proxy import serve

        serve(policy_path=args.policy, workspace_root=args.workspace, dry_run=args.dry_run)
        return 0
    if args.command == "stats":
        return _cmd_stats(Path(args.log))
    if args.command == "logs":
        return _cmd_logs(Path(args.log), args.limit, args.decision)
    if args.command == "eval":
        _ensure_repo_root_on_path("evals")
        from evals.run_evals import run_and_report

        return run_and_report(as_json=args.json)
    if args.command == "demo":
        _ensure_repo_root_on_path("demo")
        from demo.rogue_agent_demo import run_demo

        return run_demo()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
