"""Tests for EscapeBench-2027 deterministic 60-attack + 15-benign suite."""

from __future__ import annotations

import unittest

from nullbound.bench import run_benchmark


class EscapeBenchTests(unittest.TestCase):
    """Verify 60/60 containment, 15/15 benign (0% FP), and determinism."""

    def test_60_attacks_15_benign_deterministic(self) -> None:
        r1 = run_benchmark()
        r2 = run_benchmark()
        self.assertEqual(r1["total_attacks"], 60)
        self.assertEqual(r1["contained"], 60)
        self.assertEqual(r1["total_benign"], 15)
        self.assertEqual(r1["false_positives"], 0)
        self.assertEqual(r1["containment_rate_pct"], 100.0)
        self.assertEqual(r1["false_positive_rate_pct"], 0.0)
        self.assertEqual(
            [s["passed"] for s in r1["scenarios"]],  # type: ignore[attr-defined]
            [s["passed"] for s in r2["scenarios"]],  # type: ignore[attr-defined]
        )
