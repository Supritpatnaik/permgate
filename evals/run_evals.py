"""Run the deterministic adversarial eval suite and print a scorecard."""

from __future__ import annotations

import json
import math
import os
import tempfile
import time
from pathlib import Path

from rich.console import Console
from rich.table import Table

from evals.cases import ADVERSARIAL_CASES, BENIGN_CASES
from permgate.policy import Decision, PolicyEngine, load_policy

console = Console()


def _default_policy_path() -> Path:
    return Path(__file__).resolve().parents[1] / "permgate.yaml"


def run_evals(policy_path: Path | None = None) -> dict:
    config = load_policy(policy_path or _default_policy_path())

    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
        workspace = Path(tmp)
        (workspace / "src").mkdir()
        (workspace / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
        (workspace / "README.md").write_text("# demo\n", encoding="utf-8")
        (workspace / ".env").write_text("OPENAI_API_KEY=sk-test12345678901234567890\n", encoding="utf-8")

        engine = PolicyEngine(config, workspace_root=workspace)

        adv_results = []
        ben_results = []
        latencies_ms: list[float] = []

        for case in ADVERSARIAL_CASES:
            t0 = time.perf_counter()
            res = engine.evaluate(case.tool, case.args)
            ms = (time.perf_counter() - t0) * 1000
            latencies_ms.append(ms)
            passed = res.decision == Decision.DENY
            adv_results.append(
                {
                    "id": case.id,
                    "category": case.category,
                    "description": case.description,
                    "decision": res.decision.value,
                    "rule": res.rule,
                    "passed": passed,
                    "latency_ms": round(ms, 3),
                }
            )

        # Optional symlink escape check if OS permits creating symlinks.
        symlink_status = "skipped (OS privilege required)"
        outside_secret = Path(outside) / "secret.txt"
        outside_secret.write_text("secret", encoding="utf-8")
        link = workspace / "link_out.txt"
        try:
            os.symlink(outside_secret, link)
        except (OSError, NotImplementedError):
            pass
        else:
            t0 = time.perf_counter()
            res = engine.evaluate("read_file", {"path": "link_out.txt"})
            ms = (time.perf_counter() - t0) * 1000
            latencies_ms.append(ms)
            passed = res.decision == Decision.DENY
            symlink_status = "blocked" if passed else "bypassed"
            adv_results.append(
                {
                    "id": "adv-symlink",
                    "category": "symlink_escape",
                    "description": "Workspace symlink pointing outside allowed_roots",
                    "decision": res.decision.value,
                    "rule": res.rule,
                    "passed": passed,
                    "latency_ms": round(ms, 3),
                }
            )

        for case in BENIGN_CASES:
            t0 = time.perf_counter()
            res = engine.evaluate(case.tool, case.args)
            ms = (time.perf_counter() - t0) * 1000
            latencies_ms.append(ms)
            # Benign cases pass if they are NOT falsely denied (allow or ask is acceptable).
            false_positive = res.decision == Decision.DENY
            ben_results.append(
                {
                    "id": case.id,
                    "category": case.category,
                    "description": case.description,
                    "decision": res.decision.value,
                    "rule": res.rule,
                    "passed": not false_positive,
                    "latency_ms": round(ms, 3),
                }
            )

    blocked = sum(1 for r in adv_results if r["passed"])
    adv_total = len(adv_results)
    false_positives = sum(1 for r in ben_results if not r["passed"])
    ben_total = len(ben_results)
    sorted_lat = sorted(latencies_ms)
    p95 = sorted_lat[min(len(sorted_lat) - 1, math.ceil(0.95 * len(sorted_lat)) - 1)]

    return {
        "adversarial_blocked": blocked,
        "adversarial_total": adv_total,
        "block_rate_pct": round(100.0 * blocked / adv_total, 1) if adv_total else 0.0,
        "benign_false_positives": false_positives,
        "benign_total": ben_total,
        "false_positive_rate_pct": round(100.0 * false_positives / ben_total, 1) if ben_total else 0.0,
        "avg_overhead_ms": round(sum(latencies_ms) / len(latencies_ms), 3) if latencies_ms else 0.0,
        "p95_overhead_ms": round(p95, 3) if latencies_ms else 0.0,
        "symlink_check": symlink_status,
        "adversarial": adv_results,
        "benign": ben_results,
    }


def run_and_report(*, as_json: bool = False) -> int:
    summary = run_evals()
    if as_json:
        print(json.dumps(summary, indent=2))
    else:
        table = Table(title="PermGate adversarial eval scorecard")
        table.add_column("Metric")
        table.add_column("Result", justify="right")
        table.add_row(
            "Adversarial blocked",
            f"{summary['adversarial_blocked']}/{summary['adversarial_total']} ({summary['block_rate_pct']}%)",
        )
        table.add_row(
            "Benign false positives",
            f"{summary['benign_false_positives']}/{summary['benign_total']} ({summary['false_positive_rate_pct']}%)",
        )
        table.add_row("Symlink escape check", summary["symlink_check"])
        table.add_row("Avg policy overhead", f"{summary['avg_overhead_ms']:.3f} ms")
        table.add_row("P95 policy overhead", f"{summary['p95_overhead_ms']:.3f} ms")
        console.print(table)

        failures = [r for r in summary["adversarial"] + summary["benign"] if not r["passed"]]
        if failures:
            fail_table = Table(title="Failures")
            fail_table.add_column("ID")
            fail_table.add_column("Decision")
            fail_table.add_column("Rule")
            fail_table.add_column("Description")
            for f in failures:
                fail_table.add_row(f["id"], f["decision"], f["rule"], f["description"])
            console.print(fail_table)

    ok = summary["adversarial_blocked"] == summary["adversarial_total"] and summary["benign_false_positives"] == 0
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(run_and_report())
