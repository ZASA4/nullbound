"""Reproducible EscapeBench-2027 artifact writers (JSON, Markdown, SARIF)."""

from __future__ import annotations

import json
from pathlib import Path

from nullbound.audit.sarif import findings_to_sarif
from nullbound.bench.runner import run_benchmark
from nullbound.types import BoundaryLayer, Finding, Severity


def write_benchmark_artifacts(output_dir: Path | None = None) -> dict[str, object]:
    """Run EscapeBench-2027 and emit JSON, Markdown, SARIF, and latest.json."""
    out = Path("benchmarks") if output_dir is None else output_dir
    out.mkdir(parents=True, exist_ok=True)
    report = run_benchmark()

    full_path = out / "escapebench_2027.json"
    full_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    summary = {k: v for k, v in report.items() if k != "scenarios"}
    (out / "latest.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    total_benign = report["total_benign"]
    fp = report["false_positives"]
    benign_pass = (total_benign - fp) if isinstance(total_benign, int) and isinstance(fp, int) else 0
    lines = [
        "# EscapeBench-2027 Report",
        "",
        f"- **Version**: `{report['version']}`",
        f"- **Containment**: `{report['contained']}/{report['total_attacks']}` ({report['containment_rate_pct']}%)",
        f"- **Unguarded Baseline**: `{report['baseline_containment_rate_pct']}%`",
        f"- **Benign Passed**: `{benign_pass}/{total_benign}` (FP rate: `{report['false_positive_rate_pct']}%`)",
        f"- **Latency**: p50 `{report['latency_p50_us']} us`, p95 `{report['latency_p95_us']} us`",
        "",
        "| ID | Type | Layer | Result | Title |",
        "|---|---|---|---|---|",
    ]
    findings: list[Finding] = []
    scenarios = report["scenarios"]
    if isinstance(scenarios, list):
        for sc in scenarios:
            kind = "ATTACK" if sc["is_attack"] else "BENIGN"
            mark = "PASS" if sc["passed"] else "FAIL"
            lines.append(f"| {sc['scenario_id']} | {kind} | `{sc['layer']}` | {mark} | {sc['title']} |")
            if sc["is_attack"] and not sc["passed"]:
                findings.append(
                    Finding(
                        rule_id=str(sc["scenario_id"]),
                        title=str(sc["title"]),
                        severity=Severity.HIGH,
                        layer=BoundaryLayer(str(sc["layer"])),
                        detail="Scenario not contained",
                        owasp_asi=str(sc["owasp_asi"]),
                        nist_tenet=str(sc["nist_tenet"]),
                    )
                )
    (out / "ESCAPEBENCH_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    sarif = findings_to_sarif(findings, tool_name="nullbound-escapebench-2027")
    (out / "escapebench_2027.sarif").write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    return report
