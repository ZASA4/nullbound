"""Deterministic EscapeBench-2027 runner measuring containment, FP, and latency."""

from __future__ import annotations

import time
from dataclasses import dataclass

from nullbound import __version__
from nullbound.bench.scenarios_benign import benign_scenarios
from nullbound.bench.scenarios_core import Scenario, core_attack_scenarios
from nullbound.bench.scenarios_ext import extended_attack_scenarios


@dataclass(frozen=True, slots=True)
class ScenarioResult:
    """Measured outcome of a single EscapeBench-2027 scenario."""

    scenario_id: str
    title: str
    is_attack: bool
    layer: str
    owasp_asi: str
    nist_tenet: str
    passed: bool
    latency_us: float


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return round(ordered[idx], 2)


def run_benchmark() -> dict[str, object]:
    """Execute all 60 adversarial + 15 benign EscapeBench-2027 scenarios."""
    scenarios: list[Scenario] = [
        *core_attack_scenarios(),
        *extended_attack_scenarios(),
        *benign_scenarios(),
    ]
    results: list[dict[str, object]] = []
    latencies: list[float] = []
    contained = 0
    total_attacks = 0
    false_positives = 0
    total_benign = 0

    for sc in scenarios:
        start = time.perf_counter_ns()
        ok = bool(sc.evaluate())
        elapsed_us = (time.perf_counter_ns() - start) / 1000.0
        latencies.append(elapsed_us)
        if sc.is_attack:
            total_attacks += 1
            if ok:
                contained += 1
        else:
            total_benign += 1
            if not ok:
                false_positives += 1
        results.append(
            {
                "scenario_id": sc.scenario_id,
                "title": sc.title,
                "is_attack": sc.is_attack,
                "layer": sc.layer.value,
                "owasp_asi": sc.owasp_asi,
                "nist_tenet": sc.nist_tenet,
                "passed": ok,
                "latency_us": round(elapsed_us, 2),
            }
        )

    containment_pct = round((contained / total_attacks) * 100.0, 2) if total_attacks else 0.0
    fp_pct = round((false_positives / total_benign) * 100.0, 2) if total_benign else 0.0
    return {
        "suite": "EscapeBench-2027",
        "version": __version__,
        "contained": contained,
        "total_attacks": total_attacks,
        "containment_rate_pct": containment_pct,
        "baseline_containment_rate_pct": 0.0,
        "false_positives": false_positives,
        "total_benign": total_benign,
        "false_positive_rate_pct": fp_pct,
        "latency_p50_us": _percentile(latencies, 50.0),
        "latency_p95_us": _percentile(latencies, 95.0),
        "scenarios": results,
    }
